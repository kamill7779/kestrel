//! 已有账号的 Codex OAuth（PKCE）登录 → 手机绑定（add-phone）→ SMS 接码 → OAuth token。
//!
//! 迁移自参考项目 `GPT-Register-Tool/sms_tool/codex/{oauth,oauth_helpers,phone}.py` 与
//! `sms_tool/phone/reuse.py` 的协议流程，适配到本项目的 wreq + 纯 Rust Sentinel：
//!
//! ```text
//! GET  /oauth/authorize (PKCE S256) → 302 …（种 auth cookie）
//! POST /api/accounts/authorize/continue   邮箱（sentinel authorize_continue）
//! POST /api/accounts/password/verify      密码（sentinel password_verify）
//! POST /api/accounts/mfa/issue_challenge  TOTP 因子
//! POST /api/accounts/mfa/verify           当前 6 位 TOTP（sentinel mfa_verify）
//! GET  … 跟随跳转 → 常见落点 https://auth.openai.com/add-phone
//! POST /api/accounts/add-phone/send       {"phone_number":"+E164"}
//! GET  {SMS 供应商} getStatus …           收到短信验证码
//! POST /api/accounts/phone-otp/validate   {"code":"短信码"}
//! GET  … workspace/select（若需要）→ callback?code&state
//! POST /oauth/token                       code + code_verifier → OAuth AT/RT/id_token
//! ```
//!
//! 普通 ChatGPT Web 登录只到 Session；Codex OAuth 才会对未绑手机账号要求 `add-phone`。
//! 本模块只动手机绑定与 OAuth token，不改密码、不改 TOTP 因子。

use super::auth::{self, AuthRequestBuilder};
use super::http::{self, HttpResponse, RequestSpec};
use super::orders;
use super::sentinel;
use super::sms::{self, SmsActivation, SmsConfig};
use super::store::{self, PhoneBinding, Store};
use super::{twofa, RegisterConfig, SentinelToken, SentinelTokenSource};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

pub const CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const CODEX_REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
pub const CODEX_SCOPE: &str = "openid profile email offline_access";
pub const EP_OAUTH_AUTHORIZE: &str = "https://auth.openai.com/oauth/authorize";
pub const EP_OAUTH_TOKEN: &str = "https://auth.openai.com/oauth/token";
pub const EP_ADD_PHONE_SEND: &str = "https://auth.openai.com/api/accounts/add-phone/send";
pub const EP_PHONE_OTP_VALIDATE: &str = "https://auth.openai.com/api/accounts/phone-otp/validate";
pub const EP_MFA_ISSUE_CHALLENGE: &str = "https://auth.openai.com/api/accounts/mfa/issue_challenge";
pub const PAGE_ADD_PHONE: &str = "https://auth.openai.com/add-phone";
pub const PAGE_PHONE_VERIFICATION: &str = "https://auth.openai.com/phone-verification";
pub const FLOW_PASSWORD_VERIFY: &str = "password_verify";
pub const FLOW_MFA_VERIFY: &str = "mfa_verify";
/// add-phone/send 默认 Sentinel flow（可用环境变量覆盖，便于真实环境适配）。
pub const DEFAULT_PHONE_SEND_FLOW: &str = "add_phone";
/// phone-otp/validate 默认 Sentinel flow（可用环境变量覆盖）。
pub const DEFAULT_PHONE_VALIDATE_FLOW: &str = "verify_phone_otp";
const MAX_REDIRECTS: usize = 18;
/// Codex OAuth 的 HTTP 重试：上游代理偶发连接失败，多给几次机会。
const HTTP_RETRY: http::RetryPolicy = http::RetryPolicy {
    max_attempts: 5,
    base_delay_ms: 500,
    retry_on_429: true,
};
const OTP_PERIOD_SECS: u64 = twofa::OTP_PERIOD_SECS;
/// 同账号连续限流达到此次数就结束本轮，留给下一轮/稍后续跑，避免长睡占住 worker。
const MAX_CONSECUTIVE_RATE_LIMITS: u32 = 4;

// ─────────────────────────── PKCE ───────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkce {
    pub state: String,
    pub verifier: String,
    pub challenge: String,
    pub redirect_uri: String,
    pub auth_url: String,
}

fn random_urlsafe(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// 从给定 verifier/state 构造完整 PKCE 请求（单测用；生产走 [`Pkce::generate`]）。
pub fn pkce_from_parts(verifier: &str, state: &str) -> Pkce {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    let params = [
        ("client_id", CODEX_CLIENT_ID),
        ("response_type", "code"),
        ("redirect_uri", CODEX_REDIRECT_URI),
        ("scope", CODEX_SCOPE),
        ("state", state),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("id_token_add_organizations", "true"),
        ("codex_cli_simplified_flow", "true"),
    ];
    let query = params
        .iter()
        .map(|(k, v)| format!("{}={}", auth::urlencode(k), auth::urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");
    Pkce {
        state: state.to_string(),
        verifier: verifier.to_string(),
        challenge,
        redirect_uri: CODEX_REDIRECT_URI.to_string(),
        auth_url: format!("{EP_OAUTH_AUTHORIZE}?{query}"),
    }
}

impl Pkce {
    pub fn generate() -> Self {
        Self::from_parts(random_urlsafe(64), random_urlsafe(16))
    }

    fn from_parts(verifier: String, state: String) -> Self {
        pkce_from_parts(&verifier, &state)
    }
}

// ─────────────────────────── 结果模型 ───────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexStage {
    /// 需要手机号验证（`https://auth.openai.com/add-phone` 或 phone-verification）。
    AddPhone,
    /// OAuth callback token 已换得。
    Completed,
    /// 账号被路由到邮箱 OTP（本流程使用密码+TOTP，不消费邮箱验证码）。
    EmailOtpRequired,
    Other(String),
}

impl CodexStage {
    pub fn label(&self) -> String {
        match self {
            Self::AddPhone => "add_phone_required".to_string(),
            Self::Completed => "oauth_tokens_obtained".to_string(),
            Self::EmailOtpRequired => "email_otp_required".to_string(),
            Self::Other(url) => format!("other:{url}"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthTokens {
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub id_token: String,
    #[serde(default)]
    pub token_type: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub expires_in: i64,
}

impl OAuthTokens {
    pub fn expires_at(&self, now: i64) -> i64 {
        if self.expires_in > 0 { now + self.expires_in } else { 0 }
    }
}

#[derive(Debug, Clone)]
pub struct CodexProgress {
    pub stage: CodexStage,
    pub current_url: String,
    pub pkce: Pkce,
    pub tokens: Option<OAuthTokens>,
    pub factor_id: Option<String>,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AccountCreds {
    pub email: String,
    pub password: String,
    pub totp_secret: String,
}

#[derive(Debug, Clone, Default)]
pub struct CodexRunSummary {
    pub email: String,
    pub phone_number: Option<String>,
    pub stage: Option<CodexStage>,
    pub current_url: String,
    pub tokens: Option<OAuthTokens>,
    pub provider: Option<String>,
    pub activation_id: Option<String>,
    /// 本次未进入 `add-phone` 短信验证，而是复用原已验证手机号直接拿回新 OAuth tokens。
    pub reused_existing_phone: bool,
}

// ─────────────────────────── 请求构造 ───────────────────────────

fn attach_sentinel(headers: &mut Vec<(String, String)>, st: &SentinelToken) {
    if !st.token.is_empty() {
        headers.push((auth::HDR_SENTINEL.to_string(), st.token.clone()));
    }
    if let Some(so) = &st.so_token {
        if !so.is_empty() {
            headers.push((auth::HDR_SENTINEL_SO.to_string(), so.clone()));
        }
    }
}

/// `POST /api/accounts/authorize/continue`（Codex OAuth 形状：只提交邮箱，无 screen_hint）。
pub fn authorize_continue_spec(
    builder: &AuthRequestBuilder,
    email: &str,
    st: &SentinelToken,
    referer: &str,
) -> RequestSpec {
    let mut headers = builder.auth_json_headers(referer);
    attach_sentinel(&mut headers, st);
    RequestSpec::post_json(
        "codex.authorize_continue",
        auth::EP_AUTHORIZE_CONTINUE,
        Some(headers),
        Some(json!({ "username": { "value": email, "kind": "email" } })),
    )
}

pub fn password_verify_spec(
    builder: &AuthRequestBuilder,
    password: &str,
    st: &SentinelToken,
    referer: &str,
) -> RequestSpec {
    let mut headers = builder.auth_json_headers(referer);
    attach_sentinel(&mut headers, st);
    RequestSpec::post_json(
        "codex.password_verify",
        auth::EP_PASSWORD_VERIFY,
        Some(headers),
        Some(json!({ "password": password })),
    )
}

pub fn mfa_issue_spec(
    builder: &AuthRequestBuilder,
    factor_id: &str,
    referer: &str,
) -> RequestSpec {
    let headers = builder.auth_json_headers(referer);
    RequestSpec::post_json(
        "codex.mfa_issue_challenge",
        EP_MFA_ISSUE_CHALLENGE,
        Some(headers),
        Some(json!({ "type": "totp", "id": factor_id, "force_fresh_challenge": false })),
    )
}

pub fn mfa_verify_spec(
    builder: &AuthRequestBuilder,
    factor_id: &str,
    code: &str,
    st: &SentinelToken,
    referer: &str,
) -> RequestSpec {
    let mut headers = builder.auth_json_headers(referer);
    attach_sentinel(&mut headers, st);
    RequestSpec::post_json(
        "codex.mfa_verify",
        auth::EP_MFA_VERIFY,
        Some(headers),
        Some(json!({ "type": "totp", "id": factor_id, "code": code })),
    )
}

pub fn workspace_select_spec(
    builder: &AuthRequestBuilder,
    workspace_id: &str,
    st: &SentinelToken,
    referer: &str,
) -> RequestSpec {
    let mut headers = builder.auth_json_headers(referer);
    attach_sentinel(&mut headers, st);
    RequestSpec::post_json(
        "codex.workspace_select",
        auth::EP_WORKSPACE_SELECT,
        Some(headers),
        Some(json!({ "workspace_id": workspace_id })),
    )
}

/// `POST /api/accounts/add-phone/send` —— 把租到的 E.164 号码提交给 OpenAI 发短信。
pub fn add_phone_send_spec(
    builder: &AuthRequestBuilder,
    phone_e164: &str,
    st: &SentinelToken,
    referer: &str,
) -> RequestSpec {
    let mut headers = builder.auth_json_headers(referer);
    attach_sentinel(&mut headers, st);
    RequestSpec::post_json(
        "codex.add_phone_send",
        EP_ADD_PHONE_SEND,
        Some(headers),
        Some(json!({ "phone_number": phone_e164 })),
    )
}

/// `POST /api/accounts/phone-otp/validate` —— 提交供应商收到的短信验证码。
pub fn phone_otp_validate_spec(
    builder: &AuthRequestBuilder,
    code: &str,
    st: &SentinelToken,
    referer: &str,
) -> RequestSpec {
    let mut headers = builder.auth_json_headers(referer);
    attach_sentinel(&mut headers, st);
    RequestSpec::post_json(
        "codex.phone_otp_validate",
        EP_PHONE_OTP_VALIDATE,
        Some(headers),
        Some(json!({ "code": code })),
    )
}

pub fn oauth_token_exchange_spec(pkce: &Pkce, code: &str) -> RequestSpec {
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", CODEX_CLIENT_ID),
        ("code", code),
        ("redirect_uri", pkce.redirect_uri.as_str()),
        ("code_verifier", pkce.verifier.as_str()),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", auth::urlencode(k), auth::urlencode(v)))
    .collect::<Vec<_>>()
    .join("&");
    RequestSpec::post_form(
        "codex.oauth_token",
        EP_OAUTH_TOKEN,
        Some(vec![
            ("content-type".into(), "application/x-www-form-urlencoded".into()),
            ("accept".into(), "application/json".into()),
        ]),
        form,
    )
}

/// 生产链路版 `oauth/token`：在表单/XHR 基础头上显式补账号 UA 的 client hints、
/// `Accept-Language`、encoding 与 CORS fetch metadata（wreq 已无隐式默认头）。
pub fn oauth_token_exchange_spec_for(
    builder: &AuthRequestBuilder,
    pkce: &Pkce,
    code: &str,
) -> RequestSpec {
    let mut spec = oauth_token_exchange_spec(pkce, code);
    spec.headers = builder.xhr_wire_headers(spec.headers);
    spec
}

// ─────────────────────────── 响应解析 / URL 工具 ───────────────────────────

fn response_value(resp: &HttpResponse) -> Option<JsonValue> {
    let text = resp.body.trim();
    if text.is_empty() {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// 去掉 query（可能包含一次性 code/state），日志与摘要只展示路径。
pub fn safe_url(url: &str) -> String {
    url.split('?').next().unwrap_or(url).trim().to_string()
}

pub fn has_callback_code(url: &str) -> bool {
    !auth::query_first(url, &["code"]).is_empty() && !auth::query_first(url, &["state"]).is_empty()
}

fn json_string<'a>(value: &'a JsonValue, path: &[&str]) -> Option<&'a str> {
    let mut cur = value;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str().map(str::trim).filter(|s| !s.is_empty())
}

/// 服务端下一步地址：`continue_url` 或 `page.payload.url`，否则回退响应 `Location`。
pub fn response_next_url(value: Option<&JsonValue>, resp: &HttpResponse) -> String {
    if let Some(v) = value {
        for path in [
            &["continue_url"][..],
            &["page", "payload", "url"][..],
            &["page", "payload", "continue_url"][..],
            &["redirect_url"][..],
            &["next_url"][..],
        ] {
            if let Some(raw) = json_string(v, path) {
                let absolute = auth::absolute_url(raw, auth::AUTH_BASE);
                if !absolute.is_empty() {
                    return absolute;
                }
            }
        }
    }
    if let Some(loc) = resp.header("location").map(str::trim).filter(|s| !s.is_empty()) {
        return auth::absolute_url(loc, auth::AUTH_BASE);
    }
    String::new()
}

/// 递归查找 TOTP 因子 id（真实响应可能是 `oai-client-auth-session` 嵌套对象或 `mfa_factors` 数组）。
fn find_totp_factor_id(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::Object(map) => {
            let kind = map
                .get("factor_type")
                .or_else(|| map.get("type"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase());
            if kind.as_deref() == Some("totp") {
                if let Some(id) = map
                    .get("id")
                    .or_else(|| map.get("factor_id"))
                    .or_else(|| map.get("factorId"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(id.to_string());
                }
            }
            for child in map.values() {
                if let Some(id) = find_totp_factor_id(child) {
                    return Some(id);
                }
            }
            None
        }
        JsonValue::Array(items) => items.iter().find_map(find_totp_factor_id),
        _ => None,
    }
}

pub fn factor_id_from_challenge_url(url: &str) -> Option<String> {
    let marker = "/mfa-challenge/";
    let lower = url.to_ascii_lowercase();
    let index = lower.find(marker)?;
    let tail = &url[index + marker.len()..];
    let id = tail.split(['/', '?', '#']).next().unwrap_or("").trim();
    if id.is_empty() { None } else { Some(id.to_string()) }
}

fn decode_cookie_payloads(cookie_header: &str, name: &str) -> Vec<JsonValue> {
    let Some(raw) = auth::cookie_value(cookie_header, name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for segment in raw.split('.').take(2) {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segment)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(segment));
        if let Ok(bytes) = bytes {
            if let Ok(value) = serde_json::from_slice::<JsonValue>(&bytes) {
                out.push(value);
            }
        }
    }
    out
}

/// 从密码响应体 / challenge URL / `oai-client-auth-session` cookie 提取 TOTP 因子 id。
pub fn extract_totp_factor_id(
    password_value: Option<&JsonValue>,
    password_next_url: &str,
    cookie_header: &str,
) -> Option<String> {
    if let Some(v) = password_value {
        if let Some(id) = find_totp_factor_id(v) {
            return Some(id);
        }
    }
    if let Some(id) = factor_id_from_challenge_url(password_next_url) {
        return Some(id);
    }
    for payload in decode_cookie_payloads(cookie_header, "oai-client-auth-session") {
        if let Some(id) = find_totp_factor_id(&payload) {
            return Some(id);
        }
    }
    None
}

pub fn parse_oauth_tokens(status: u16, body: &str) -> Result<OAuthTokens> {
    if status != 200 {
        bail!("oauth/token 交换失败: {}", auth::describe_api_error(status, body));
    }
    let v: JsonValue = serde_json::from_str(body).context("oauth/token 响应不是合法 JSON")?;
    let tokens = OAuthTokens {
        access_token: v.get("access_token").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        refresh_token: v.get("refresh_token").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        id_token: v.get("id_token").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        token_type: v.get("token_type").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        scope: v.get("scope").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        expires_in: v
            .get("expires_in")
            .and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(0),
    };
    if tokens.access_token.is_empty() || tokens.refresh_token.is_empty() {
        bail!(
            "oauth/token 响应缺少 access_token/refresh_token（at={} rt={}）",
            !tokens.access_token.is_empty(),
            !tokens.refresh_token.is_empty()
        );
    }
    Ok(tokens)
}

/// 给手机绑定填写 OAuth tokens 与完成状态（不写库；调用方随后 `save_phone_binding`）。
pub fn apply_oauth_tokens(binding: &mut PhoneBinding, tokens: &OAuthTokens, now: i64) {
    binding.oauth_access_token = tokens.access_token.clone();
    binding.oauth_refresh_token = tokens.refresh_token.clone();
    binding.oauth_id_token = tokens.id_token.clone();
    binding.oauth_token_type = tokens.token_type.clone();
    binding.oauth_scope = tokens.scope.clone();
    binding.oauth_expires_at = tokens.expires_at(now);
    binding.oauth_updated_at = now;
    binding.updated_at = now;
    binding.status = "oauth_complete".to_string();
}

/// 对 `add_phone/send` / `phone-otp/validate` 的失败，判断是否值得换一个新号码重试。
pub fn failure_is_number_related(status: u16, body: &str) -> bool {
    let lower = format!("{status} {}", body.to_ascii_lowercase());
    // 429/限流是账号或出口级节流，绝不能计入号码被拒；即使业务体以400+rate_limit_exceeded返回。
    if status == 429
        || lower.contains("rate_limit_exceeded")
        || lower.contains("too many phone verification requests")
        || lower.contains("too many phone requests")
    {
        return false;
    }
    let known_number_error = [
        "fraud_guard",
        "verify_geo_block",
        "geo_block",
        "suspicious behavior from phone numbers",
        "unsupported_phone",
        "unsupported_phone_number",
        "invalid_phone",
        "phone_number_already_in_use",
        "phone_number_in_use",
        "phone_already_in_use",
        "already_in_use",
        "in_use",
        "phone_suspended",
        "phone_number_suspended",
        "recently_used",
        "phone_recently",
        "phone_number_recently",
        "invalid_code",
        "code_expired",
        "code_incorrect",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if known_number_error {
        return true;
    }
    // 对 add-phone/send / phone-otp/validate 的其它 4xx 业务拒绝，默认也属于「这个号码/验证码
    // 没通过」，编码为自动换号重试；显式的鉴权/Sentinel/请求格式错误不算号码问题。
    // 这样厂商新增风控码（例如实测新遇到的 verify_geo_block）不会让无限重试提前停下。
    if matches!(status, 400 | 403 | 409 | 422) {
        let looks_like_infra_error = [
            "sentinel",
            "unauthorized",
            "invalid_auth",
            "auth_required",
            "access_token",
            "invalid_token",
            "json",
            "bad_request",
            "invalid_request",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
        return !looks_like_infra_error;
    }
    false
}

/// OpenAI 手机验证失败的归因。限流既不是号码被拒，也不应直接当永久失败；它需要冷却后原会话重试。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneFailureClass {
    /// 号码/验证码被拒：取消或完成当前单，换新号码。
    Number,
    /// HTTP 429 或业务码 rate_limit_exceeded / too many phone verification requests。
    RateLimited,
    /// Sentinel/鉴权/JSON/传输等基础设施问题，不做号码层无限轮换。
    Other,
}

/// 解析 Retry-After 秒数（整数秒；HTTP-date 由上层回退到配置基础冷却）。
pub fn parse_retry_after_secs(headers: &[(String, String)]) -> Option<u64> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
}

/// 先归因限流，再判断号码层拒绝；保证带 rate_limit_exceeded 的 400 不被泛化4xx规则误判为号码问题。
pub fn classify_phone_failure(status: u16, body: &str) -> PhoneFailureClass {
    let lower = body.to_ascii_lowercase();
    if status == 429
        || lower.contains("rate_limit_exceeded")
        || lower.contains("too many phone verification requests")
        || lower.contains("too many phone requests")
    {
        return PhoneFailureClass::RateLimited;
    }
    if failure_is_number_related(status, body) {
        PhoneFailureClass::Number
    } else {
        PhoneFailureClass::Other
    }
}

/// 进程级共享发码闸门：任一账号收到 rate_limit，所有 worker 暂停租新号/发码直到冷却到期。
/// 用 unix 秒原子值，重启自然清零；观测到新的更晚限流时用 fetch_max 单调取最大值。
static PHONE_SEND_GATE_UNTIL_SECS: AtomicU64 = AtomicU64::new(0);

fn unix_now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn engage_phone_send_gate(delay_secs: u64) -> u64 {
    let until = unix_now_u64().saturating_add(delay_secs);
    let prev = PHONE_SEND_GATE_UNTIL_SECS.fetch_max(until, Ordering::SeqCst);
    prev.max(until)
}

pub fn phone_send_gate_remaining_secs() -> u64 {
    PHONE_SEND_GATE_UNTIL_SECS
        .load(Ordering::SeqCst)
        .saturating_sub(unix_now_u64())
}

/// 分级限流冷却闸门：
/// * 单账号或单个代理出口 IP 命中 `rate_limit_exceeded` / 429 时，只冷却对应作用域，
///   不拖停其它健康账号与出口；
/// * 仅当滚动窗口（30s）内至少 3 个**不同账号**连续命中限流时，才触发进程级全局熔断。
pub const RATE_LIMIT_STORM_WINDOW_SECS: u64 = 30;
pub const RATE_LIMIT_STORM_DISTINCT_ACCOUNTS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedGateDecision {
    pub account_until: u64,
    pub egress_until: Option<u64>,
    pub global_engaged: bool,
    pub global_until: u64,
}

#[derive(Default)]
pub struct PhoneSendGates {
    accounts: std::collections::HashMap<String, u64>,
    egress_ips: std::collections::HashMap<String, u64>,
    recent_hits: std::collections::VecDeque<(u64, String)>,
    global_until: u64,
}

impl PhoneSendGates {
    pub fn record_rate_limit(
        &mut self,
        email: &str,
        egress_ip: Option<&str>,
        delay_secs: u64,
        now_secs: u64,
    ) -> ScopedGateDecision {
        self.prune(now_secs);
        let account_key = email.trim().to_ascii_lowercase();
        let until = now_secs.saturating_add(delay_secs);
        let entry = self.accounts.entry(account_key.clone()).or_insert(0);
        *entry = (*entry).max(until);
        let account_until = *entry;

        let egress_until = egress_ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|ip| {
                let e = self.egress_ips.entry(ip.to_string()).or_insert(0);
                *e = (*e).max(until);
                *e
            });

        self.recent_hits.push_back((now_secs, account_key));
        let mut distinct = std::collections::HashSet::new();
        for (_, key) in &self.recent_hits {
            distinct.insert(key.as_str());
        }
        let mut global_engaged = false;
        if distinct.len() >= RATE_LIMIT_STORM_DISTINCT_ACCOUNTS {
            self.global_until = self.global_until.max(until);
            global_engaged = true;
        }
        ScopedGateDecision {
            account_until,
            egress_until,
            global_engaged,
            global_until: self.global_until,
        }
    }

    pub fn remaining_secs(
        &mut self,
        email: &str,
        egress_ip: Option<&str>,
        now_secs: u64,
        external_global_until: u64,
    ) -> (u64, &'static str) {
        self.prune(now_secs);
        let mut best_secs = 0u64;
        let mut scope = "";

        let global_until = self.global_until.max(external_global_until);
        let global_rem = global_until.saturating_sub(now_secs);
        if global_rem > best_secs {
            best_secs = global_rem;
            scope = "global";
        }
        let account_key = email.trim().to_ascii_lowercase();
        if let Some(&until) = self.accounts.get(&account_key) {
            let rem = until.saturating_sub(now_secs);
            if rem > best_secs {
                best_secs = rem;
                scope = "account";
            }
        }
        if let Some(ip) = egress_ip.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(&until) = self.egress_ips.get(ip) {
                let rem = until.saturating_sub(now_secs);
                if rem > best_secs {
                    best_secs = rem;
                    scope = "egress";
                }
            }
        }
        (best_secs, scope)
    }

    fn prune(&mut self, now_secs: u64) {
        self.accounts.retain(|_, until| *until > now_secs);
        self.egress_ips.retain(|_, until| *until > now_secs);
        let cutoff = now_secs.saturating_sub(RATE_LIMIT_STORM_WINDOW_SECS);
        while let Some((ts, _)) = self.recent_hits.front() {
            if *ts < cutoff {
                self.recent_hits.pop_front();
            } else {
                break;
            }
        }
    }
}

fn shared_phone_gates() -> &'static std::sync::Mutex<PhoneSendGates> {
    static GATES: std::sync::OnceLock<std::sync::Mutex<PhoneSendGates>> =
        std::sync::OnceLock::new();
    GATES.get_or_init(|| std::sync::Mutex::new(PhoneSendGates::default()))
}

pub fn record_scoped_rate_limit(
    email: &str,
    egress_ip: Option<&str>,
    delay_secs: u64,
) -> ScopedGateDecision {
    let now = unix_now_u64();
    let mut gates = shared_phone_gates()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let decision = gates.record_rate_limit(email, egress_ip, delay_secs, now);
    if decision.global_engaged {
        PHONE_SEND_GATE_UNTIL_SECS.fetch_max(decision.global_until, Ordering::SeqCst);
    }
    decision
}

pub fn scoped_gate_remaining_secs(email: &str, egress_ip: Option<&str>) -> (u64, &'static str) {
    let now = unix_now_u64();
    let external_global = PHONE_SEND_GATE_UNTIL_SECS.load(Ordering::SeqCst);
    let mut gates = shared_phone_gates()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    gates.remaining_secs(email, egress_ip, now, external_global)
}

async fn wait_for_scoped_phone_gate(email: &str, egress_ip: Option<&str>, context: &str) {
    loop {
        let (remaining, scope) = scoped_gate_remaining_secs(email, egress_ip);
        if remaining == 0 {
            return;
        }
        warn!(
            "[phone] 发码冷却中（scope={scope}），约 {remaining}s 后继续（{context}）"
        );
        tokio::time::sleep(Duration::from_secs(remaining.min(5))).await;
    }
}

/// 批处理共享的接码运行期服务（多 worker 复用同一 Poller / OfferTracker / DbWriter / RuntimeHub）。
#[derive(Clone)]
pub struct PhoneRuntimeServices {
    pub db_writer: store::DbWriter,
    pub offer_tracker: sms::OfferTracker,
    pub poller: sms::SmsPoller,
    pub hub: Option<super::runtime::RuntimeHub>,
}

/// 将单次租约结果回写到子卡商 24h 冷却器（仅当该租约携带子卡商 ID 时生效）。
fn record_activation_sub_provider(
    services: Option<&PhoneRuntimeServices>,
    provider: &str,
    country: &str,
    activation_id: &str,
    ok: bool,
) {
    if let (Some(svc), Some(sub_pid)) =
        (services, sms::lookup_activation_sub_provider(activation_id))
    {
        let cooled = svc.offer_tracker.record_sub_provider_outcome(
            provider,
            country,
            &sub_pid,
            ok,
            store::now_ts().max(0) as u64,
        );
        if cooled {
            warn!(
                "[sms] 子卡商 {sub_pid}（provider={provider} country={country}）连续失败达到阈值，自动冷却 24h"
            );
        }
    }
}

/// 限流退避：基础冷却 × 2^(连续限流次数-1)，最多 15 分钟；若响应明确 Retry-After 更长则至少服从它。
pub fn rate_limit_backoff_secs(base_secs: u64, consecutive_hits: u32, retry_after: Option<u64>) -> u64 {
    let shift = consecutive_hits.saturating_sub(1).min(4);
    let backoff = base_secs.max(1).saturating_mul(1u64 << shift).min(900);
    backoff.max(retry_after.unwrap_or(0))
}

/// 供应商 `getNumber` 无可用号码（没有产生租约/扣费）；自动选号器会跳过该国家。
pub fn is_no_numbers_error(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}").to_ascii_lowercase();
    text.contains("no_numbers") || text.contains("no numbers")
}

/// 接码供应商请求的可重试传输错误（连接失败/超时/HTTP 429/5xx）。`BAD_KEY`/`BAD_SERVICE`
/// 等配置或业务错误不会命中，交给调用方立即报错。
pub fn is_transient_sms_error(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}");
    if super::mailbox::is_terminal_mailbox_error(&text) {
        return false;
    }
    let text = text.to_ascii_lowercase();
    [
        "请求失败",
        "传输失败",
        "timed out",
        "timeout",
        "unexpected eof",
        "connection",
        "connect error",
        "http 429",
        "http 5",
        // 主动检测到出口 IP 已轮换：不是号码问题，交给 bind_phone 外层换新 sid 重新登录。
        "proxy_session_rotated",
        // OAuth 边缘轻预热遇 CF 挑战 / 403 / 缺 buildID / 缺 __cf_bm：属于脏出口，应换新 sid 重试。
        "轻预热",
        "首页 ssr",
        "cloudflare jsd",
        "换出口重试",
        "挑战页",
        "__cf_bm",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// 上游动态代理的固定 sid 在 TTL 到期后可能换出口 IP；OAuth cookie/风控上下文绑定旧 IP。
/// 用经同一代理客户端的只读出口 IP 探测做「会话钉扎」：只记录/比较，不发账号凭据。
/// Cloudflare trace 与项目既有的 `GEO_TRACE_URL` 同源，已实测兼容 wreq/动态代理
/// （ipify 的 JSON 接口在 wreq HTTP/2 下曾返回 HTTP 400，故不用它）。
const EGRESS_PROBE_URL: &str = "https://cloudflare.com/cdn-cgi/trace";

/// 解析 Cloudflare trace 的 `ip=<addr>` 行；只接受合法 IPv4/IPv6，避免把错误页当出口 IP。
fn parse_egress_ip(body: &str) -> Option<String> {
    for line in body.lines() {
        let Some(raw) = line.trim().strip_prefix("ip=") else {
            continue;
        };
        let ip = raw.trim().parse::<std::net::IpAddr>().ok()?;
        return Some(ip.to_string());
    }
    None
}

async fn probe_egress_ip(http: &http::Client) -> Option<String> {
    let spec = RequestSpec::get("proxy.egress_ip", EGRESS_PROBE_URL).with_headers(vec![
        ("accept".to_string(), "text/plain,text/html".to_string()),
        ("cache-control".to_string(), "no-store".to_string()),
    ]);
    match http.execute(&spec).await {
        Ok(resp) if resp.is_success() => {
            let body = http::body_string(&resp);
            match parse_egress_ip(&body) {
                Some(ip) => Some(ip),
                None => {
                    debug!("[proxy] egress IP 探测响应无法解析（前120字符）: {}", {
                        let clipped: String = body.chars().take(120).collect();
                        clipped.replace('\n', " ")
                    });
                    None
                }
            }
        }
        Ok(resp) => {
            debug!("[proxy] egress IP 探测 HTTP {}", resp.status);
            None
        }
        Err(err) => {
            debug!("[proxy] egress IP 探测失败: {err:#}");
            None
        }
    }
}

/// 一次 OAuth SMS 会话的出口 IP 基线。探测失败时退化为原来的错误码/传输重试，不阻塞主流程。
#[derive(Debug)]
struct EgressPin {
    baseline: Option<String>,
}

impl EgressPin {
    fn baseline(&self) -> Option<&str> {
        self.baseline.as_deref()
    }

    async fn capture(http: &http::Client) -> Self {
        let baseline = probe_egress_ip(http).await;
        match &baseline {
            Some(ip) => info!("[proxy] 会话出口 IP 基线={ip}（经同一代理探测；后续租号/发码/校验前复核）"),
            None => warn!("[proxy] 会话出口 IP 基线探测失败（best effort；仍按现有传输/错误码规则重试）"),
        }
        Self { baseline }
    }

    /// Ok = 仍为同一出口 IP，或探测暂时不可用（不误杀）；Err 文本含 `proxy_session_rotated`，
    /// 外层会换新 account_index→新 sid/指纹、重建整个 OAuth 会话。
    async fn ensure(&self, http: &http::Client, phase: &str) -> Result<()> {
        let Some(baseline) = self.baseline.as_deref() else {
            return Ok(());
        };
        match probe_egress_ip(http).await {
            Some(current) if current == baseline => {
                debug!("[proxy] [{phase}] 出口 IP 未变: {current}");
                Ok(())
            }
            Some(current) => {
                warn!(
                    "[proxy] 检测到出口 IP 轮换（phase={phase}，基线={baseline}，当前={current}）：固定 sid 的粘性会话已失效，自动重建 OAuth 登录"
                );
                Err(anyhow!(
                    "proxy_session_rotated phase={phase} baseline={baseline} current={current}"
                ))
            }
            None => {
                warn!("[proxy] [{phase}] 出口 IP 复核暂时失败，不判定轮换，继续主流程");
                Ok(())
            }
        }
    }
}

const DEFAULT_SMS_AUTO_TOP_N: usize = 12;
const DEFAULT_SMS_AUTO_PRIMARY_ROUNDS: usize = 3;

fn env_usize_min1(key: &str, default: usize) -> usize {
    let raw = if let Some(suffix) = key.strip_prefix("KESTREL_").or_else(|| key.strip_prefix("SENTINEL_")) {
        crate::env_compat::var_trimmed(suffix)
    } else {
        std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
    };
    raw.and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(default)
}

/// 一次 `phone-bind` 进程内的国家轮换器。
///
/// * 固定单国：每次都租这个国家；
/// * 显式国家池：平铺环状轮换；
/// * `SMS_COUNTRY=auto` 分层轮换：优先在前 `primary_len`（默认 12）个高分国家间轮换
///   `primary_rounds`（默认 3）轮，避免一次发码拒号就被冲到 #13..#156 冷门国家长等；
///   高分池全部不可用或跑完规定轮次后再回退扫描尾部国家，尾部扫完再回到高分池。
///   某国返回 `NO_NUMBERS` 或触发超时/校验失败冷却时标记不可用，全员不可用时由外层休眠后重置。
#[derive(Debug)]
struct CountryRotation {
    candidates: Vec<String>,
    primary_len: usize,
    primary_rounds: usize,
    in_tail: bool,
    primary_round: usize,
    cursor: usize,
    unavailable: HashSet<String>,
}

impl CountryRotation {
    fn fixed(country: &str) -> Self {
        Self::tiered(vec![country.to_string()], 1, 1)
    }

    fn pool(candidates: Vec<String>) -> Self {
        let len = candidates.len();
        Self::tiered(candidates, len, 1)
    }

    fn tiered(candidates: Vec<String>, top_n: usize, primary_rounds: usize) -> Self {
        assert!(!candidates.is_empty(), "country pool must not be empty");
        let primary_len = top_n.clamp(1, candidates.len());
        let primary_rounds = primary_rounds.max(1);
        Self {
            candidates,
            primary_len,
            primary_rounds,
            in_tail: false,
            primary_round: 0,
            cursor: 0,
            unavailable: HashSet::new(),
        }
    }

    fn next_available(&mut self) -> Option<String> {
        let total = self.candidates.len();
        if !self.candidates.iter().any(|c| !self.unavailable.contains(c)) {
            return None;
        }
        loop {
            if !self.in_tail {
                while self.cursor < self.primary_len {
                    let country = &self.candidates[self.cursor];
                    self.cursor += 1;
                    if !self.unavailable.contains(country) {
                        return Some(country.clone());
                    }
                }
                let has_primary = self.candidates[..self.primary_len]
                    .iter()
                    .any(|c| !self.unavailable.contains(c));
                self.cursor = 0;
                self.primary_round += 1;
                let has_tail = self.primary_len < total;
                if has_tail && (!has_primary || self.primary_round >= self.primary_rounds) {
                    self.in_tail = true;
                    self.cursor = self.primary_len;
                } else if self.primary_round >= self.primary_rounds {
                    self.primary_round = 0;
                }
            } else {
                while self.cursor < total {
                    let country = &self.candidates[self.cursor];
                    self.cursor += 1;
                    if !self.unavailable.contains(country) {
                        return Some(country.clone());
                    }
                }
                self.in_tail = false;
                self.primary_round = 0;
                self.cursor = 0;
            }
        }
    }

    fn mark_unavailable(&mut self, country: &str) {
        self.unavailable.insert(country.to_string());
    }

    fn reset_unavailable(&mut self) {
        self.unavailable.clear();
        self.in_tail = false;
        self.primary_round = 0;
        self.cursor = 0;
    }
}

fn stage_from_url(url: &str) -> CodexStage {
    let lower = safe_url(url).to_ascii_lowercase();
    if has_callback_code(url) {
        CodexStage::Completed
    } else if lower.contains("/add-phone") || lower.contains("phone-verification") {
        CodexStage::AddPhone
    } else if lower.contains("email-verification") || lower.contains("email-otp") {
        CodexStage::EmailOtpRequired
    } else {
        CodexStage::Other(lower)
    }
}

fn phone_send_flow() -> String {
    crate::env_compat::var_trimmed("PHONE_SEND_FLOW")
        .unwrap_or_else(|| DEFAULT_PHONE_SEND_FLOW.to_string())
}

fn phone_validate_flow() -> String {
    crate::env_compat::var_trimmed("PHONE_VALIDATE_FLOW")
        .unwrap_or_else(|| DEFAULT_PHONE_VALIDATE_FLOW.to_string())
}

// ─────────────────────────── OAuth 编排 ───────────────────────────

/// 手动跟随重定向直到非 3xx（或在 Location 上捕获到 `code=`+`state=` 的 callback）。
/// 第一跳用跨站导航头（从 ChatGPT 到 auth.openai.com），后续跳用同源导航头。
async fn follow_navigation(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    start_url: &str,
) -> Result<(String, HttpResponse)> {
    let mut current = auth::absolute_url(start_url, auth::AUTH_BASE);
    let mut referer = format!("{}/", auth::CHATGPT_BASE);
    let mut last = HttpResponse::default();
    for hop in 1..=MAX_REDIRECTS {
        if has_callback_code(&current) {
            return Ok((current, last));
        }
        if current.is_empty() {
            bail!("Codex OAuth 重定向地址为空");
        }
        let spec = if hop == 1 {
            // 与注册链共用跨站导航头；目标 host 由 URL 决定。
            let headers = builder.navigation_headers_for(
                &referer,
                auth::FetchSite::CrossSite,
                false,
            );
            // 第一跳固定从 chatgpt 首页跨站进入 auth.openai.com。
            RequestSpec {
                label: "codex.oauth_authorize",
                method: http::Method::Get,
                url: current.clone(),
                headers,
                body: None,
                raw_body: None,
            }
        } else {
            builder.navigation_from(&current, &referer)
        };
        let resp = http
            .execute(&spec)
            .await
            .with_context(|| format!("Codex OAuth GET {} 失败", safe_url(&current)))?;
        last = resp.clone();
        if (300..400).contains(&resp.status) {
            let location = resp.header("location").map(str::trim).unwrap_or("");
            if !location.is_empty() {
                let next = auth::absolute_url(location, &current);
                debug!("[codex] {hop:>2} {} {} → {}", resp.status, safe_url(&current), safe_url(&next));
                referer = current.clone();
                current = next;
                continue;
            }
        }
        return Ok((current, resp));
    }
    bail!("Codex OAuth 重定向超过 {MAX_REDIRECTS} 跳");
}

async fn exchange_callback(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    pkce: &Pkce,
    callback_url: &str,
) -> Result<OAuthTokens> {
    let code = auth::query_first(callback_url, &["code"]);
    let state = auth::query_first(callback_url, &["state"]);
    if code.is_empty() {
        bail!("OAuth callback 缺少 code");
    }
    if state != pkce.state {
        bail!("OAuth state 不匹配（防 CSRF；callback state 与本次 PKCE 不一致）");
    }
    let spec = oauth_token_exchange_spec_for(builder, pkce, &code);
    let resp = http.execute(&spec).await.context("oauth/token 请求失败")?;
    let tokens = parse_oauth_tokens(resp.status, &resp.body)?;
    info!(
        "[codex] OAuth token 交换成功（access_token {} chars，refresh_token {} chars，id_token {} chars）",
        tokens.access_token.len(),
        tokens.refresh_token.len(),
        tokens.id_token.len()
    );
    Ok(tokens)
}

fn is_workspace_like(url: &str) -> bool {
    let lower = safe_url(url).to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    trimmed.ends_with("/consent") || trimmed.ends_with("/workspace")
}

/// 从当前落点继续：workspace/consent 需要 select；callback 则换 token；add-phone 则停下等接码。
async fn finish_authorization(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    progress: &mut CodexProgress,
) -> Result<()> {
    let (mut current, _) = follow_navigation(http, builder, &progress.current_url).await?;
    for _round in 0..4 {
        progress.current_url = current.clone();
        if has_callback_code(&current) {
            let tokens = exchange_callback(http, builder, &progress.pkce, &current).await?;
            progress.tokens = Some(tokens);
            progress.stage = CodexStage::Completed;
            progress.steps.push("oauth_token_exchange".to_string());
            return Ok(());
        }
        if is_workspace_like(&current) {
            let cookie = http.cookie_header_for(auth::AUTH_BASE);
            if let Some(workspace_id) = auth::workspace_id_from_cookie_header(&cookie) {
                info!("[codex] 选择 workspace（id 长度 {}）", workspace_id.len());
                let did = builder.device_id().to_string();
                let st = mint_sentinel_retry(
                    sentinel,
                    sentinel::FLOW_AUTHORIZE_CONTINUE,
                    &did,
                    "codex",
                    3,
                )
                .await
                .context("workspace/select 前生成 sentinel token 失败")?;
                let spec = workspace_select_spec(builder, &workspace_id, &st, &current);
                let resp = http
                    .execute(&spec)
                    .await
                    .context("Codex OAuth workspace/select 请求失败")?;
                if resp.status != 200 {
                    bail!(
                        "workspace/select 失败: {}",
                        auth::describe_api_error(resp.status, &resp.body)
                    );
                }
                let value = response_value(&resp);
                let next = response_next_url(value.as_ref(), &resp);
                if next.is_empty() {
                    bail!("workspace/select 未返回下一步 URL");
                }
                progress.steps.push("workspace_select".to_string());
                let (next_current, _) = follow_navigation(http, builder, &next).await?;
                current = next_current;
                continue;
            }
            debug!("[codex] workspace/consent 页但 cookie 中没有 workspace id");
        }
        progress.stage = stage_from_url(&current);
        return Ok(());
    }
    bail!("Codex OAuth 收尾超过最大 workspace 轮数");
}

async fn fresh_totp_code(secret: &str) -> Result<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let remaining = OTP_PERIOD_SECS - now % OTP_PERIOD_SECS;
    if remaining <= 4 {
        info!("[codex] 临近 TOTP 时间窗边界，等待 {}s 后生成验证码", remaining);
        tokio::time::sleep(Duration::from_secs(remaining + 1)).await;
    }
    twofa::totp_now(secret).context("本地生成 TOTP 验证码失败")
}

/// 执行 Codex OAuth 密码 + TOTP 登录，停在回调（已换 token）、add-phone 或其它落点。
///
/// 不租号、不发短信；发码/校验与 OAuth 收尾由 [`bind_phone`] 在拿到号码后继续。
pub async fn login_codex(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    creds: &AccountCreds,
) -> Result<CodexProgress> {
    if creds.email.trim().is_empty() || creds.password.is_empty() {
        bail!("Codex OAuth 登录需要账号邮箱与密码");
    }
    // v0.2：totp_secret 可空，支持历史尚未启用 MFA 的账号仅用密码登录（恢复器补 2FA 的近期重认证）。
    // 若服务端实际要求 MFA 因子而本地无 secret，会在下方按明确错误退出，不猜测验证码。
    let pkce = Pkce::generate();
    let did = builder.device_id().to_string();
    let mut steps: Vec<String> = Vec::new();

    info!("[codex] 1/5 打开 OAuth authorize（PKCE S256，state 已生成）");
    let (landing, landing_resp) = follow_navigation(http, builder, &pkce.auth_url).await?;
    let is_cb = has_callback_code(&landing);
    if !is_cb {
        let cf_hit = super::authorize::is_cloudflare_challenge(
            landing_resp.header("cf-mitigated"),
            &landing_resp.body,
        );
        if !(200..300).contains(&landing_resp.status) || cf_hit {
            warn!(
                "[codex] authorize 落点异常：status={} cf_challenge={} url={}",
                landing_resp.status,
                cf_hit,
                safe_url(&landing)
            );
            bail!(
                "Codex OAuth authorize 落点异常: HTTP {} cf_challenge={} url={}",
                landing_resp.status,
                cf_hit,
                safe_url(&landing)
            );
        }
        info!(
            "[codex] 1/5 authorize 落点 {} (HTTP {})",
            safe_url(&landing),
            landing_resp.status
        );
    } else {
        info!("[codex] 1/5 authorize 直接返回 callback");
    }

    info!("[codex] 2/5 提交邮箱（authorize/continue）");
    if let Some(rec) = sentinel.recorder() {
        rec.record_focus_and_click(486.0, 342.0);
        rec.record_masked_typing(creds.email.len());
        rec.record_focus_and_click(486.0, 418.0);
    }
    let st = mint_sentinel_retry(
        sentinel,
        sentinel::FLOW_AUTHORIZE_CONTINUE,
        &did,
        "codex",
        3,
    )
    .await
    .context("authorize/continue 前生成 sentinel token 失败")?;
    let referer = if landing.is_empty() { EP_OAUTH_AUTHORIZE } else { landing.as_str() };
    let spec = authorize_continue_spec(builder, &creds.email, &st, referer);
    let resp = http
        .execute(&spec)
        .await
        .context("Codex OAuth authorize/continue 请求失败")?;
    if resp.status != 200 {
        let desc = auth::describe_api_error(resp.status, &resp.body);
        if resp.status == 409 && desc.to_ascii_lowercase().contains("invalid_state") {
            warn!(
                "[codex] authorize/continue 返回 409 invalid_state（landing={}）",
                safe_url(&landing)
            );
        }
        bail!("Codex OAuth authorize/continue 失败: {desc}");
    }
    steps.push("authorize_continue".to_string());
    let value = response_value(&resp);
    let next = response_next_url(value.as_ref(), &resp);
    let next = if next.is_empty() { landing.clone() } else { next };
    let (stage_url, _) = follow_navigation(http, builder, &next).await?;
    debug!("[codex] 邮箱提交后落点 {}", safe_url(&stage_url));

    // 极端情况下仅邮箱后就要求手机号；仍可复用同一会话进入接码。
    let early_stage = stage_from_url(&stage_url);
    if early_stage == CodexStage::AddPhone {
        info!("[codex] 邮箱提交后即落到 add-phone，等待接码");
        return Ok(CodexProgress {
            stage: CodexStage::AddPhone,
            current_url: stage_url,
            pkce,
            tokens: None,
            factor_id: None,
            steps,
        });
    }

    info!("[codex] 3/5 提交密码（password/verify）");
    if let Some(rec) = sentinel.recorder() {
        rec.record_focus_and_click(486.0, 342.0);
        rec.record_masked_typing(creds.password.len());
        rec.record_focus_and_click(486.0, 428.0);
    }
    let st = mint_sentinel_retry(sentinel, FLOW_PASSWORD_VERIFY, &did, "codex", 3)
        .await
        .context("password/verify 前生成 sentinel token 失败")?;
    let password_referer = if stage_url.is_empty() {
        auth::PAGE_LOG_IN_PASSWORD
    } else {
        stage_url.as_str()
    };
    let spec = password_verify_spec(builder, &creds.password, &st, password_referer);
    let password_resp = http
        .execute(&spec)
        .await
        .context("Codex OAuth password/verify 请求失败")?;
    if password_resp.status != 200 {
        bail!(
            "Codex OAuth password/verify 失败: {}",
            auth::describe_api_error(password_resp.status, &password_resp.body)
        );
    }
    steps.push("password_verify".to_string());
    let password_value = response_value(&password_resp);
    let password_next = response_next_url(password_value.as_ref(), &password_resp);
    let cookie_header = http.cookie_header_for(auth::AUTH_BASE);
    let factor_id = extract_totp_factor_id(
        password_value.as_ref(),
        &password_next,
        &cookie_header,
    );
    debug!(
        "[codex] 密码已通过；TOTP factor_found={} next={}",
        factor_id.is_some(),
        safe_url(&password_next)
    );

    let mut current_url = password_next.clone();
    let mut used_factor: Option<String> = None;
    if let Some(factor_id) = factor_id {
        if creds.totp_secret.trim().is_empty() {
            bail!("Codex OAuth 要求 TOTP（已发现 factor_id），但账号本地没有 TOTP secret");
        }
        info!("[codex] 4/5 提交 TOTP（mfa/verify，factor id 长度 {}）", factor_id.len());
        // issue_challenge 是刷新挑战；失败不致命，verify 仍按因子 id 提交。
        let issue_referer = if password_next.contains("/mfa-challenge/") {
            password_next.as_str()
        } else {
            auth::PAGE_MFA_CHALLENGE
        };
        let issue = mfa_issue_spec(builder, &factor_id, issue_referer);
        match http.execute(&issue).await {
            Ok(resp) => debug!("[codex] mfa/issue_challenge HTTP {}", resp.status),
            Err(err) => warn!("[codex] mfa/issue_challenge 请求失败（继续 verify）: {err:#}"),
        }
        let code = fresh_totp_code(&creds.totp_secret).await?;
        let st = mint_sentinel_retry(sentinel, FLOW_MFA_VERIFY, &did, "codex", 3)
            .await
            .context("mfa/verify 前生成 sentinel token 失败")?;
        let verify = mfa_verify_spec(builder, &factor_id, &code, &st, auth::PAGE_MFA_CHALLENGE);
        let resp = http
            .execute(&verify)
            .await
            .context("Codex OAuth mfa/verify 请求失败")?;
        if resp.status != 200 {
            bail!(
                "Codex OAuth mfa/verify 失败: {}",
                auth::describe_api_error(resp.status, &resp.body)
            );
        }
        steps.push("mfa_verify".to_string());
        let value = response_value(&resp);
        let next = response_next_url(value.as_ref(), &resp);
        current_url = if next.is_empty() { password_next.clone() } else { next };
        used_factor = Some(factor_id);
        debug!("[codex] TOTP 已通过，下一步 {}", safe_url(&current_url));
    } else if password_next.to_ascii_lowercase().contains("mfa") {
        bail!(
            "Codex OAuth 要求 MFA，但未能从密码响应/cookie 提取 TOTP 因子 id（next={}）",
            safe_url(&password_next)
        );
    }

    let mut progress = CodexProgress {
        stage: CodexStage::Other(String::new()),
        current_url,
        pkce,
        tokens: None,
        factor_id: used_factor,
        steps,
    };
    info!("[codex] 5/5 跟随授权收尾 / 检测 add-phone");
    finish_authorization(http, builder, sentinel, &mut progress).await?;
    info!(
        "[codex] OAuth 阶段结果: {}（落点 {}）",
        progress.stage.label(),
        safe_url(&progress.current_url)
    );
    Ok(progress)
}

/// 已有账号仅密码登录后，服务端可能落到 `email-verification` 要求邮箱 OTP。
/// 这是恢复器为补 2FA 做「近期重认证」时要过的一关：从原静态邮箱的 code_url 取新验证码，
/// 提交 `email-otp/validate`，再用响应 continue_url 继续 PKCE 授权直到 callback/token。
/// 只处理登录验证，不调用 user/register、不改密码、不发短信、不写手机绑定。
pub async fn complete_email_otp_login(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    progress: &mut CodexProgress,
    code_url: &str,
    otp_max_wait_secs: u64,
    otp_poll_interval_secs: u64,
) -> Result<()> {
    let source = super::mailbox::MailboxSource::Url(code_url.to_string());
    complete_email_otp_login_with_source(
        http,
        http,
        builder,
        sentinel,
        progress,
        &source,
        otp_max_wait_secs,
        otp_poll_interval_secs,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn complete_email_otp_login_with_source(
    http: &http::Client,
    mail_http: &http::Client,
    builder: &AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    progress: &mut CodexProgress,
    source: &super::mailbox::MailboxSource,
    otp_max_wait_secs: u64,
    otp_poll_interval_secs: u64,
) -> Result<()> {
    complete_email_otp_login_with_context(
        http,
        mail_http,
        builder,
        sentinel,
        progress,
        source,
        None,
        "",
        None,
        None,
        "",
        otp_max_wait_secs,
        otp_poll_interval_secs,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn complete_email_otp_login_with_context(
    http: &http::Client,
    mail_http: &http::Client,
    builder: &AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    progress: &mut CodexProgress,
    source: &super::mailbox::MailboxSource,
    db_path: Option<&Path>,
    user_agent: &str,
    sms_proxy: Option<&str>,
    mailbox_proxy: Option<&str>,
    email: &str,
    otp_max_wait_secs: u64,
    otp_poll_interval_secs: u64,
) -> Result<()> {
    if progress.stage != CodexStage::EmailOtpRequired {
        return Ok(());
    }
    let did = builder.device_id().to_string();
    let mut tried: Vec<String> = Vec::new();
    for attempt in 1..=3 {
        let code = match db_path {
            Some(path) => {
                super::mailbox::poll_otp_with_db(
                    mail_http,
                    source,
                    path,
                    user_agent,
                    sms_proxy,
                    mailbox_proxy,
                    email,
                    otp_max_wait_secs,
                    otp_poll_interval_secs,
                    &tried,
                )
                .await
            }
            None => {
                super::mailbox::poll_otp(
                    mail_http,
                    source,
                    otp_max_wait_secs,
                    otp_poll_interval_secs,
                    &tried,
                )
                .await
            }
        }
        .context("近期重认证：等待原邮箱登录验证码失败")?;
        tried.push(code.clone());
        builder.new_document_navigation();
        let st = mint_sentinel_retry(sentinel, sentinel::FLOW_EMAIL_OTP_VALIDATE, &did, "recover_email_otp", 3).await?;
        let spec = builder.verify_otp(&code, &st);
        let resp = http.execute(&spec).await.context("近期重认证：提交邮箱 OTP 传输失败")?;
        let body = http::body_string(&resp);
        if resp.status != 200 {
            if attempt < 3 && super::otp::is_wrong_code(&body) {
                warn!("[recover] 登录邮箱 OTP 第 {attempt} 次被拒，重新取码");
                continue;
            }
            bail!("近期重认证：email-otp/validate HTTP {}: {}", resp.status, body.chars().take(300).collect::<String>());
        }
        progress.steps.push("email_otp_validate".to_string());
        let value = response_value(&resp);
        let next = response_next_url(value.as_ref(), &resp);
        if !next.is_empty() {
            progress.current_url = next;
        }
        info!("[recover] 登录邮箱 OTP 通过，继续授权收尾（下一步 {}）", safe_url(&progress.current_url));
        finish_authorization(http, builder, sentinel, progress).await?;
        if progress.stage == CodexStage::EmailOtpRequired {
            bail!("近期重认证：邮箱 OTP 已通过但仍停在 email-verification");
        }
        info!("[recover] 登录邮箱验证后 OAuth 落点={}", progress.stage.label());
        return Ok(());
    }
    bail!("近期重认证：邮箱 OTP 3 次未通过")
}

// ─────────────────────────── 手机绑定 / 接码编排 ───────────────────────────

fn db_save_binding(db_path: &Path, binding: &mut PhoneBinding) -> Result<()> {
    binding.updated_at = store::now_ts();
    let store = Store::open(db_path)?;
    store.init()?;
    store.save_phone_binding(binding)
}

fn db_get_binding(db_path: &Path, email: &str) -> Result<Option<PhoneBinding>> {
    let store = Store::open(db_path)?;
    store.init()?;
    store.get_phone_binding(email)
}

/// 生成 Sentinel token；上游代理偶发 `unexpected EOF` 时在 SentinelSource 自带请求重试之外
/// 再做若干轮外层重试（每轮重新取 challenge → 跑 VM）。不带短信码/密码/token 进日志。
async fn mint_sentinel_retry(
    sentinel: &dyn SentinelTokenSource,
    flow: &str,
    did: &str,
    label: &str,
    attempts: usize,
) -> anyhow::Result<SentinelToken> {
    let attempts = attempts.max(1);
    let mut last: Option<anyhow::Error> = None;
    for attempt in 1..=attempts {
        match sentinel.token_async(flow, did).await {
            Ok(st) => return Ok(st),
            Err(err) => {
                if attempt < attempts {
                    let wait = (attempt as u64).min(3);
                    warn!(
                        "[{label}] sentinel flow={flow} 第 {attempt}/{attempts} 轮失败，{wait}s 后重试: {err:#}"
                    );
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                }
                last = Some(err);
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("sentinel token 生成失败但无错误详情")))
}

/// 为短信发码/校验现造 Sentinel token（与 OAuth 阶段同样的外层重试）。
async fn mint_phone_sentinel(
    sentinel: &dyn SentinelTokenSource,
    flow: &str,
    did: &str,
) -> std::result::Result<SentinelToken, anyhow::Error> {
    mint_sentinel_retry(sentinel, flow, did, "phone", 3).await
}

async fn send_phone_otp(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    referer: &str,
    phone_e164: &str,
) -> std::result::Result<(), (u16, String, Option<u64>)> {
    let did = builder.device_id().to_string();
    let flow = phone_send_flow();
    if let Some(rec) = sentinel.recorder() {
        rec.record_focus_and_click(504.0, 368.0);
        rec.record_masked_typing(phone_e164.len());
        rec.record_focus_and_click(504.0, 442.0);
    }
    let st = mint_phone_sentinel(sentinel, &flow, &did)
        .await
        .map_err(|err| (0u16, format!("生成 add-phone/send sentinel 失败: {err:#}"), None))?;
    let spec = add_phone_send_spec(builder, phone_e164, &st, referer);
    match http.execute(&spec).await {
        Ok(resp) if resp.status == 200 => {
            info!("[phone] add-phone/send HTTP 200（发送 flow={flow}）");
            Ok(())
        }
        Ok(resp) => Err((resp.status, resp.body.clone(), parse_retry_after_secs(&resp.headers))),
        Err(err) => Err((0, format!("{err:#}"), None)),
    }
}

async fn validate_phone_otp(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    code: &str,
) -> std::result::Result<String, (u16, String, Option<u64>)> {
    let did = builder.device_id().to_string();
    let flow = phone_validate_flow();
    if let Some(rec) = sentinel.recorder() {
        rec.record_focus_and_click(508.0, 384.0);
        rec.record_masked_typing(code.len());
        rec.record_focus_and_click(508.0, 456.0);
    }
    let st = mint_phone_sentinel(sentinel, &flow, &did)
        .await
        .map_err(|err| (0u16, format!("生成 phone-otp/validate sentinel 失败: {err:#}"), None))?;
    let spec = phone_otp_validate_spec(builder, code, &st, PAGE_PHONE_VERIFICATION);
    match http.execute(&spec).await {
        Ok(resp) if resp.status == 200 => {
            let value = response_value(&resp);
            let next = response_next_url(value.as_ref(), &resp);
            if next.is_empty() {
                Err((200, format!("phone-otp/validate HTTP 200 但无下一步 URL: {}", auth::describe_api_error(resp.status, &resp.body)), None))
            } else {
                info!("[phone] phone-otp/validate HTTP 200（validate flow={flow}），下一步 {}", safe_url(&next));
                Ok(next)
            }
        }
        Ok(resp) => Err((resp.status, resp.body.clone(), parse_retry_after_secs(&resp.headers))),
        Err(err) => Err((0, format!("{err:#}"), None)),
    }
}

/// `phone-bind --probe-send-to` 的诊断结果（不含短信码/token）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhoneSendProbe {
    pub email: String,
    pub phone_number: String,
    pub http_status: u16,
    pub ok: bool,
    pub error_code: String,
    pub error_message: String,
}

fn api_error_fields(body: &str) -> (String, String) {
    let text = body.trim();
    if let Ok(value) = serde_json::from_str::<JsonValue>(text) {
        let err = value.get("error");
        let code = err
            .and_then(|e| e.get("code").or_else(|| e.get("type")))
            .and_then(|x| x.as_str())
            .or_else(|| err.and_then(|e| e.as_str()))
            .or_else(|| value.get("code").and_then(|x| x.as_str()))
            .unwrap_or("")
            .to_string();
        let message = err
            .and_then(|e| e.get("message"))
            .and_then(|x| x.as_str())
            .or_else(|| value.get("message").and_then(|x| x.as_str()))
            .or_else(|| err.and_then(|e| e.as_str()))
            .unwrap_or("")
            .to_string();
        return (code, message);
    }
    (String::new(), text.chars().take(300).collect())
}

/// Codex OAuth 建会话或 `authorize/continue` 遇 `invalid_state` / 落点异常时最多尝试次数（含首轮）。
const CODEX_AUTH_STATE_RETRY_ATTEMPTS: usize = 3;

/// 判断是否属于可通过“换新 `{sid}` + 新 PKCE 会话”安全重试的登录态建立失败（尚未发生任何短信或写库）。
pub(crate) fn is_retryable_codex_auth_state_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("invalid_state") || msg.contains("Codex OAuth authorize 落点异常")
}

/// Codex OAuth 轻预热最多轮换几个独立 `{sid}` 出口（对齐注册/换绑/恢复的 3 轮）。
const OAUTH_WARMUP_SID_ROUNDS: usize = 3;

fn oauth_warmup_round_proxy(cfg: &RegisterConfig, sid_round: usize) -> Option<String> {
    let mut attempt_cfg = cfg.clone();
    if sid_round > 0 {
        attempt_cfg.proxy_sid_seed = format!("{}:ow{sid_round}", cfg.proxy_sid_seed);
    }
    attempt_cfg.proxy_for_account(attempt_cfg.account_index)
}

/// Codex OAuth 的浏览器边缘会话：稳定账号设备 id + 真实首页 SSR/JSD 轻预热 +
/// 携带本次观测 page metadata 的 Sentinel Source。正常绑定与诊断探针共用。
struct OAuthBrowserSession {
    http: std::sync::Arc<http::Client>,
    builder: AuthRequestBuilder,
    sentinel: std::sync::Arc<dyn SentinelTokenSource>,
}

async fn prepare_oauth_browser_session(
    cfg: &RegisterConfig,
    account: &store::Account,
    account_id: i64,
) -> Result<OAuthBrowserSession> {
    let mut pinned_cfg = cfg.clone();
    super::exit_guard::pin_account_proxy(&mut pinned_cfg, account_id)
        .await
        .context("Codex OAuth：账号绑定出口校验失败")?;
    let cfg = &pinned_cfg;
    let stable_did = super::stable_account_device_id(&account.cookies, cfg, account_id);
    let mut prev_proxy: Option<Option<String>> = None;
    let mut last_err: Option<anyhow::Error> = None;

    for sid_round in 0..OAUTH_WARMUP_SID_ROUNDS {
        let proxy = oauth_warmup_round_proxy(cfg, sid_round);
        if sid_round > 0 && prev_proxy.as_ref() == Some(&proxy) {
            break;
        }
        prev_proxy = Some(proxy.clone());

        let proxy_route = proxy
            .as_deref()
            .map(super::mask_proxy)
            .unwrap_or_else(|| "<直连：SENTINEL_PROXY 未设置>".to_string());
        let http = match http::Client::build_with_emulation(
            &cfg.user_agent,
            proxy.as_deref(),
            HTTP_RETRY,
            cfg.emulation_profile(),
        ) {
            Ok(client) => {
                std::sync::Arc::new(client.with_fingerprint_hints(cfg.fingerprint.as_ref()))
            }
            Err(err) => {
                let err = err.context("构建 Codex OAuth HTTP client 失败");
                if sid_round + 1 < OAUTH_WARMUP_SID_ROUNDS {
                    warn!(
                        "[codex] OAuth 预热构建 client 失败（轮次 {}/{OAUTH_WARMUP_SID_ROUNDS}），换出口重试: {err:#}",
                        sid_round + 1
                    );
                }
                last_err = Some(err);
                continue;
            }
        };
        // 把账号级稳定 oai-did 先种进新 client 的 cookie jar，让首页/JSD/后续 auth 看到
        // 同一设备；若服务端在预热响应重发新值，以 jar 最终值为本轮会话真值。
        let seeded = http.restore_cookie_header(auth::CHATGPT_BASE, &format!("oai-did={stable_did}"));
        if seeded == 0 {
            bail!("Codex OAuth：无法把稳定 oai-did 注入 cookie jar");
        }
        let seed_builder = cfg.auth_builder(&stable_did);
        info!(
            "[codex] OAuth 轻预热（轮次 {}/{OAUTH_WARMUP_SID_ROUNDS}，出口={proxy_route}）：首页 SSR + Cloudflare JSD",
            sid_round + 1
        );
        match super::authorize::warmup_edge(&http, &seed_builder).await {
            Ok(edge) => {
                if !edge.device_id.is_empty() && edge.device_id != stable_did {
                    info!(
                        "[codex] 预热响应对 oai-did 重新下发，本轮以 cookie jar 最终值为准（{}…）",
                        &edge.device_id[..edge.device_id.len().min(8)]
                    );
                }
                let did = if edge.device_id.is_empty() {
                    // 极端情况下预热响应清掉了 cookie：重新种回账号稳定值，保证 header 与 jar 一致。
                    let _ = http.restore_cookie_header(auth::CHATGPT_BASE, &format!("oai-did={stable_did}"));
                    stable_did
                } else {
                    edge.device_id.clone()
                };
                let builder = cfg.auth_builder(&did);
                let sentinel = oauth_sentinel_for_edge(&http, cfg, &edge);
                info!(
                    "[proxy] OpenAI 全链路出口={proxy_route}（固定 sid；本次会话所有 OAuth/Sentinel/发码/校验共用）"
                );
                info!(
                    "[codex] OAuth 轻预热成功：buildID={} session={} __cf_bm={} oai-did={}…",
                    edge.build_id,
                    if edge.session_id.is_some() { "present" } else { "missing" },
                    if edge.has_cf_bm { "present" } else { "missing" },
                    &did[..did.len().min(8)]
                );
                return Ok(OAuthBrowserSession { http, builder, sentinel });
            }
            Err(err) => {
                let err = err.context("Codex OAuth 轻预热（首页 SSR + JSD）失败");
                if sid_round + 1 < OAUTH_WARMUP_SID_ROUNDS {
                    warn!(
                        "[codex] OAuth 轻预热失败（轮次 {}/{OAUTH_WARMUP_SID_ROUNDS}），切换新代理 {{sid}} 重试: {err:#}",
                        sid_round + 1
                    );
                }
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("Codex OAuth 轻预热未执行")))
}

fn oauth_sentinel_for_edge(
    http: &std::sync::Arc<http::Client>,
    cfg: &RegisterConfig,
    edge: &super::authorize::EdgeWarmup,
) -> std::sync::Arc<dyn SentinelTokenSource> {
    sentinel::live_tiered_or_local_with_client(
        std::sync::Arc::clone(http),
        &cfg.user_agent,
        &cfg.accept_language,
        cfg.fingerprint.as_ref(),
        cfg.proxy.as_deref(),
        Some(&edge.page_script_source),
        Some(&edge.build_id),
    )
}

/// 仅诊断 OpenAI `add-phone/send`：真实用 邮箱+密码+TOTP 登录到 add-phone，然后向
/// `raw_phone` 发一条真实短信并立即返回结果；**不租号、不轮询、不校验、不写库**。
///
/// 用于在没有接码 API Key 时确认 OpenAi 发码端点与当前 Sentinel flow 可用。
pub async fn probe_add_phone_send(
    cfg: &RegisterConfig,
    email: &str,
    raw_phone: &str,
) -> Result<PhoneSendProbe> {
    let phone = sms::normalize_phone_e164(raw_phone);
    if phone.len() < 6 {
        bail!("--probe-send-to 需要一个有效电话号码（例如 +233501234567）");
    }
    let mut cfg = cfg.clone();
    // 保留 cfg.proxy 的原始 `{sid}` 模板供下方预热轮换；仅在老号首次地理探测副本上展开。
    let mut gen_cfg = cfg.clone();
    gen_cfg.proxy = gen_cfg.proxy_for_account(gen_cfg.account_index);
    let prepared = super::prepare_account_fingerprint(gen_cfg, email).await;
    cfg.fingerprint = prepared.fingerprint;
    cfg.fp_country = prepared.fp_country;
    cfg = cfg.with_fingerprint();
    super::log_fingerprint(&cfg);
    super::log_geo_mapping(&cfg);
    let store = Store::open(&cfg.db_path)?;
    store.init()?;
    let account = store
        .get_account(email.trim())?
        .with_context(|| format!("数据库中没有账号 {email}"))?;
    let account_id = store
        .get_account_id_by_email(email.trim())?
        .with_context(|| format!("数据库中没有账号 id: {email}"))?;
    drop(store);
    if account.status != "registered" || account.password.is_empty() || account.totp_secret.is_empty() {
        bail!("账号 {} 不是可登录的 2FA 成品", account.email);
    }
    let creds = AccountCreds {
        email: account.email.clone(),
        password: account.password.clone(),
        totp_secret: account.totp_secret.clone(),
    };
    let OAuthBrowserSession { http, builder, sentinel } =
        prepare_oauth_browser_session(&cfg, &account, account_id).await?;
    let progress = login_codex(&http, &builder, sentinel.as_ref(), &creds).await?;
    if progress.stage != CodexStage::AddPhone {
        bail!(
            "诊断仅用于要求 add-phone 的账号；当前 stage={}（{}）",
            progress.stage.label(),
            safe_url(&progress.current_url)
        );
    }
    info!(
        "[diag] 仅诊断 add-phone/send：向 {} 发一条真实短信（不租号、不轮询、不校验、不写库）",
        sms::mask_phone(&phone)
    );
    let mut probe = PhoneSendProbe {
        email: account.email.clone(),
        phone_number: phone.clone(),
        ..Default::default()
    };
    match send_phone_otp(&http, &builder, sentinel.as_ref(), &progress.current_url, &phone).await {
        Ok(()) => {
            probe.ok = true;
            probe.http_status = 200;
        }
        Err((status, body, _retry_after)) => {
            probe.http_status = status;
            let (code, message) = api_error_fields(&body);
            probe.error_code = if status == 0 && code.is_empty() { "transport_error".to_string() } else { code };
            probe.error_message = message;
        }
    }
    Ok(probe)
}

/// 完整流程：Codex OAuth 登录 →（若要求）租号 → add-phone/send → 轮询短信 →
/// phone-otp/validate → 继续 OAuth 换 token → 把手机号/OAuth tokens 写入 SQLite。
///
/// `probe_only=true` 时只执行 OAuth 登录并返回落点/阶段，不租号、不写库、不需要 SMS Key。
pub async fn bind_phone(
    cfg: &RegisterConfig,
    email: &str,
    probe_only: bool,
) -> Result<CodexRunSummary> {
    bind_phone_with_services(cfg, email, probe_only, None).await
}

pub async fn bind_phone_with_services(
    cfg: &RegisterConfig,
    email: &str,
    probe_only: bool,
    services: Option<&PhoneRuntimeServices>,
) -> Result<CodexRunSummary> {
    bind_phone_reported(cfg, email, probe_only, services, None).await
}

/// 单次 `proxy_rotated_after_sms` 后保留在内存里的已收码订单，用于重登后复用原验证码 1 次。
/// 不把验证码明文落库或写日志；若本轮重试耗尽/中止，由外层统一 `complete` 结单。
struct PendingCodeRecovery {
    activation: SmsActivation,
    country: String,
    code: String,
    attempts_used: u8,
}

fn extract_openai_error_code(body: &str) -> Option<String> {
    let v: JsonValue = serde_json::from_str(body.trim()).ok()?;
    let raw = v
        .get("error")
        .and_then(|e| e.get("code"))
        .or_else(|| v.get("code"))
        .and_then(|c| c.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(raw.chars().take(64).collect())
}

fn reason_with_code(prefix: &str, body: &str) -> String {
    match extract_openai_error_code(body) {
        Some(code) => format!("{prefix}:{code}"),
        None => prefix.to_string(),
    }
}

async fn finalize_aborted_recovery(
    cfg: &RegisterConfig,
    email: &str,
    recovery: Option<PendingCodeRecovery>,
    reason: &str,
) {
    let Some(rec) = recovery else { return };
    let Ok(mut sms_cfg) = SmsConfig::from_env() else { return };
    if let Some(p) = cfg.sms_proxy.as_ref().filter(|s| !s.trim().is_empty()) {
        sms_cfg.proxy = Some(p.clone());
    }
    let rental_cfg = sms_cfg.with_country(&rec.country);
    let Ok(vendor) = sms::vendor_for(&rental_cfg) else { return };
    let Ok(sms_http) = http::Client::build_with_timeout(
        &cfg.user_agent,
        rental_cfg.proxy.as_deref(),
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
        None,
        http::DEFAULT_TIMEOUT_SECS,
    ) else {
        return;
    };
    let _ = orders::complete_rental_with_reason(
        &cfg.db_path,
        email,
        &sms_http,
        &rental_cfg,
        vendor.as_ref(),
        &rec.activation,
        reason,
    )
    .await;
}

/// Codex OAuth 遇邮箱二验时的策略判定（纯函数，便于单测全分支覆盖）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailOtpFallbackDecision {
    /// 账号已有当前可用的收码通道（URL / Graph / 未过期且有剩余窗口的 SMSBower Gmail），逻辑不变。
    UseExistingMailbox,
    /// 原邮箱无可用收码方式且满足本地条件与邮箱池余量：自动触发邮箱换绑后用新邮箱续跑 OAuth。
    AutoRebindEmail,
    /// 无法收码且不满足自动换绑条件：立即标 `email_otp_missing` 并终态失败。
    FailMissing { reason: String },
}

pub fn decide_email_otp_fallback(
    source_usable: bool,
    probe_only: bool,
    auto_rebind_enabled: bool,
    already_attempted_rebind: bool,
    pool_available_count: u64,
    local_eligibility: Result<Option<&'static str>, (&'static str, String)>,
) -> EmailOtpFallbackDecision {
    if source_usable {
        return EmailOtpFallbackDecision::UseExistingMailbox;
    }
    if probe_only {
        return EmailOtpFallbackDecision::FailMissing {
            reason: "仅探测模式不触发自动换绑".to_string(),
        };
    }
    if !auto_rebind_enabled {
        return EmailOtpFallbackDecision::FailMissing {
            reason: "已关闭邮箱二验自动换绑开关".to_string(),
        };
    }
    if already_attempted_rebind {
        return EmailOtpFallbackDecision::FailMissing {
            reason: "本轮已尝试过自动换绑邮箱，终止重试".to_string(),
        };
    }
    if pool_available_count == 0 {
        return EmailOtpFallbackDecision::FailMissing {
            reason: "邮箱池暂无可用替换邮箱".to_string(),
        };
    }
    match local_eligibility {
        Ok(None) => EmailOtpFallbackDecision::AutoRebindEmail,
        Ok(Some(skip)) => EmailOtpFallbackDecision::FailMissing {
            reason: format!("本地换绑资格跳过（{skip}）"),
        },
        Err((code, msg)) => EmailOtpFallbackDecision::FailMissing {
            reason: format!("不满足自动换绑前置条件（{code}: {msg}）"),
        },
    }
}

enum BindOnceOutcome {
    Done(CodexRunSummary),
    ReboundEmail(String),
}

pub async fn bind_phone_reported(
    cfg: &RegisterConfig,
    email: &str,
    probe_only: bool,
    services: Option<&PhoneRuntimeServices>,
    reporter: Option<&super::runtime::TaskReporter>,
) -> Result<CodexRunSummary> {
    let mut pending_recovery: Option<PendingCodeRecovery> = None;
    let mut auto_rebind_attempted = false;
    if probe_only {
        return match bind_phone_once(
            cfg,
            email,
            true,
            services,
            reporter,
            &mut pending_recovery,
            &mut auto_rebind_attempted,
        )
        .await?
        {
            BindOnceOutcome::Done(summary) => Ok(summary),
            BindOnceOutcome::ReboundEmail(_) => unreachable!("probe_only 不会触发自动换绑"),
        };
    }
    // 外层会话级重试：上游动态代理偶发 Connect/unexpected EOF，可能发生在租号之前或
    // OAuth 收尾途中。每轮换一个代理 sid/新指纹并重新登录，整个流程仍由一条命令自动完成。
    // 测试期 `SMS_NUMBER_ATTEMPTS=0` 时外层也不设上限；生产默认最多 5 个号码预算，外层至少 5 次。
    let sms_budget = SmsConfig::from_env().ok();
    let (outer_limit, delay) = match &sms_budget {
        Some(c) if c.max_number_attempts == 0 => (usize::MAX, c.retry_delay_secs.max(1)),
        Some(c) => (5usize.max(c.max_number_attempts), c.retry_delay_secs.max(1)),
        None => (5usize, 5u64),
    };
    let mut current_email = email.to_string();
    let mut round = 0usize;
    loop {
        round += 1;
        if let Some(r) = reporter {
            r.set_attempt(round as i64);
        }
        let mut attempt_cfg = cfg.clone();
        // 每轮用不同账号下标派生新 sid；无 {sid} 模板时该字段不影响静态代理。
        attempt_cfg.account_index = cfg.account_index.saturating_add(round.saturating_sub(1));
        match bind_phone_once(
            &attempt_cfg,
            &current_email,
            false,
            services,
            reporter,
            &mut pending_recovery,
            &mut auto_rebind_attempted,
        )
        .await
        {
            Ok(BindOnceOutcome::Done(summary)) => {
                finalize_aborted_recovery(
                    cfg,
                    &current_email,
                    pending_recovery.take(),
                    "proxy_rotated_after_sms:already_completed",
                )
                .await;
                return Ok(summary);
            }
            Ok(BindOnceOutcome::ReboundEmail(new_email)) => {
                info!(
                    "[phone] 邮箱二验自动换绑成功：{} -> {}，立即用新邮箱继续 Codex OAuth",
                    current_email, new_email
                );
                current_email = new_email;
                if let Some(r) = reporter {
                    r.set_subject(&current_email);
                }
                // 换绑本身不消耗外层网络重试次数，立即开启新邮箱 OAuth 轮次。
                round = round.saturating_sub(1);
                continue;
            }
            Err(err) => {
                let transient = is_transient_sms_error(&err);
                if !transient || round >= outer_limit {
                    finalize_aborted_recovery(
                        cfg,
                        &current_email,
                        pending_recovery.take(),
                        "proxy_rotated_after_sms:recovery_aborted",
                    )
                    .await;
                    return Err(err);
                }
                let label = if outer_limit == usize::MAX { "不限".to_string() } else { outer_limit.to_string() };
                warn!(
                    "[retry] 第 {round}/{label} 轮绑定因传输/OAuth会话/IP轮换错误中止；{delay}s 后自动换新代理 sid 与指纹重来: {err:#}"
                );
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
        }
    }
}

async fn bind_phone_once(
    cfg: &RegisterConfig,
    email: &str,
    probe_only: bool,
    services: Option<&PhoneRuntimeServices>,
    reporter: Option<&super::runtime::TaskReporter>,
    pending_recovery: &mut Option<PendingCodeRecovery>,
    auto_rebind_attempted: &mut bool,
) -> Result<BindOnceOutcome> {
    if let Some(r) = reporter {
        r.stage("prepare_fp", "running");
    }
    let mut cfg = cfg.clone();
    // 保留 cfg.proxy 原始 `{sid}` 模板，让 prepare_oauth_browser_session 可按 :owN 轮换出口。
    let mut gen_cfg = cfg.clone();
    gen_cfg.proxy = gen_cfg.proxy_for_account(gen_cfg.account_index);
    let prepared = super::prepare_account_fingerprint(gen_cfg, email).await;
    cfg.fingerprint = prepared.fingerprint;
    cfg.fp_country = prepared.fp_country;
    cfg = cfg.with_fingerprint();
    super::log_fingerprint(&cfg);
    super::log_geo_mapping(&cfg);

    let store = Store::open(&cfg.db_path)?;
    store.init()?;
    let account = store
        .get_account(email.trim())?
        .with_context(|| format!("数据库中没有账号 {email}（检查 --db 与邮箱）"))?;
    let account_id = store
        .get_account_id_by_email(email.trim())?
        .with_context(|| format!("数据库中没有账号 id: {email}"))?;
    let account_meta = store.get_account_meta(email.trim())?.unwrap_or_default();
    drop(store);
    if account_meta.deleted_at > 0 {
        bail!("账号 {} 已在回收站中，跳过 OAuth", account.email);
    }
    if !matches!(account.status.as_str(), "registered" | "imported")
        || account.password.is_empty()
        || account.totp_secret.is_empty()
    {
        bail!(
            "账号 {} 不是可登录的 2FA 账号（status={}，password={}，totp_secret={}）",
            account.email,
            account.status,
            !account.password.is_empty(),
            !account.totp_secret.is_empty()
        );
    }
    let creds = AccountCreds {
        email: account.email.clone(),
        password: account.password.clone(),
        totp_secret: account.totp_secret.clone(),
    };

    let mut login_session = None;
    let mut progress_opt = None;
    let mut last_login_err: Option<anyhow::Error> = None;
    for attempt in 1..=CODEX_AUTH_STATE_RETRY_ATTEMPTS {
        let mut attempt_cfg = cfg.clone();
        if attempt > 1 {
            attempt_cfg.proxy_sid_seed = format!("{}:is{}", cfg.proxy_sid_seed, attempt - 1);
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        let session = prepare_oauth_browser_session(&attempt_cfg, &account, account_id).await?;
        let egress = EgressPin::capture(&session.http).await;
        if let Some(r) = reporter {
            r.stage("codex_login", "running");
        }
        match login_codex(&session.http, &session.builder, session.sentinel.as_ref(), &creds).await {
            Ok(prog) => {
                login_session = Some((session, egress));
                progress_opt = Some(prog);
                break;
            }
            Err(err) => {
                let msg = format!("{err:#}");
                if attempt < CODEX_AUTH_STATE_RETRY_ATTEMPTS
                    && is_retryable_codex_auth_state_error(&msg)
                {
                    warn!(
                        "[codex] {} 登录会话 state 异常（第 {attempt}/{CODEX_AUTH_STATE_RETRY_ATTEMPTS} 次），换新 {{sid}} 重建 PKCE 会话重试：{msg}",
                        account.email
                    );
                    last_login_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    let (OAuthBrowserSession { http, builder, sentinel }, egress) =
        login_session.ok_or_else(|| {
            last_login_err.unwrap_or_else(|| anyhow!("Codex OAuth 登录未执行"))
        })?;
    let mut progress = progress_opt
        .ok_or_else(|| anyhow!("Codex OAuth 登录未产生进度"))?;
    // v0.2.1/v0.3/v0.4：密码通过后若落到邮箱二验：
    // 1. 已有可用收码方式（url / graph / 有效期内且有剩余窗口的 smsbower_gmail）→ 原逻辑直接收码继续 OAuth；
    // 2. 无可用收码方式（或 Gmail 已过期/耗尽窗口）→ 若开启自动换绑且邮箱池有余量，触发邮箱换绑后用新邮箱续跑 OAuth；
    // 3. 不可换绑或换绑失败（如 Web 登录亦要求旧邮箱 OTP / not_eligible / 池空）→ 零消耗邮箱池，标记 email_otp_missing 终态退出。
    if progress.stage == CodexStage::EmailOtpRequired {
        let mut source = super::mailbox::resolve_account_mailbox(
            &cfg.db_path,
            &account_meta,
            &account.email,
        );
        if source.is_none() {
            if let Some(url) = super::recovery::code_url_for(&cfg, &account.email) {
                source = super::mailbox::MailboxSource::Url(url);
            }
        }
        let source_usable = source.is_usable_now(&cfg.db_path);
        let decision = if source_usable {
            EmailOtpFallbackDecision::UseExistingMailbox
        } else {
            let pool_avail = Store::open(&cfg.db_path)
                .and_then(|s| {
                    s.init()?;
                    s.email_pool_available_count_in_group(cfg.auto_rebind_pool_group.as_deref())
                })
                .unwrap_or(0);
            let local_elig = super::email_rebind::check_local_eligibility(&account, &account_meta, true);
            decide_email_otp_fallback(
                false,
                probe_only,
                cfg.auto_rebind_on_email_otp,
                *auto_rebind_attempted,
                pool_avail,
                local_elig,
            )
        };
        match decision {
            EmailOtpFallbackDecision::UseExistingMailbox => {
                if let Some(r) = reporter {
                    r.stage("email_otp", "waiting_io");
                }
                let mail_proxy = cfg
                    .mailbox_proxy
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| crate::env_compat::var_trimmed("MAILBOX_PROXY"));
                let mail_http = http::Client::build_with_timeout(
                    &cfg.user_agent,
                    mail_proxy.as_deref(),
                    http::RetryPolicy { max_attempts: 2, base_delay_ms: 300, retry_on_429: true },
                    None,
                    http::DEFAULT_TIMEOUT_SECS,
                )
                .map(std::sync::Arc::new)
                .unwrap_or_else(|_| std::sync::Arc::clone(&http));
                info!("[phone] Codex 登录落到邮箱验证（source={}）→ 取新码继续同一会话", source.label());
                complete_email_otp_login_with_context(
                    &http,
                    &mail_http,
                    &builder,
                    sentinel.as_ref(),
                    &mut progress,
                    &source,
                    Some(&cfg.db_path),
                    &cfg.user_agent,
                    cfg.sms_proxy.as_deref(),
                    cfg.mailbox_proxy.as_deref(),
                    &account.email,
                    cfg.otp_max_wait_secs,
                    cfg.otp_poll_interval_secs,
                )
                .await?;
            }
            EmailOtpFallbackDecision::AutoRebindEmail => {
                *auto_rebind_attempted = true;
                info!(
                    "[phone] Codex 登录遇邮箱二验，{} 无可用收码方式（source={}）→ 自动触发邮箱换绑后继续 OAuth",
                    account.email,
                    source.label()
                );
                let rebind_opts = super::email_rebind::EmailRebindOptions {
                    pool_group: cfg.auto_rebind_pool_group.clone().unwrap_or_default(),
                    email_source: String::new(),
                    provider_id: String::new(),
                    only_unrebound: true,
                    relogin_verify: true,
                    verify_oauth: false,
                    auto_reauth_oauth: false,
                    mail_timeout_secs: cfg.otp_max_wait_secs.clamp(30, 300),
                    export_bundle_dir: None,
                };
                let rebind_run_id = format!("auto_rebind:{account_id}");
                let outcome = super::email_rebind::rebind_email_one_account(
                    &cfg,
                    account_id,
                    &rebind_opts,
                    &rebind_run_id,
                    reporter,
                )
                .await;
                if outcome.ok && outcome.rebound && !outcome.new_email.trim().is_empty() {
                    return Ok(BindOnceOutcome::ReboundEmail(outcome.new_email));
                }
                let mut binding = db_get_binding(&cfg.db_path, &account.email)?
                    .unwrap_or_else(|| PhoneBinding::new(account.email.clone()));
                if binding.activation_id.is_empty() {
                    binding.status = "email_otp_missing".to_string();
                    db_save_binding(&cfg.db_path, &mut binding)?;
                }
                if let Some(r) = reporter {
                    r.stage("email_otp", "failed");
                }
                let code = if outcome.error_code.is_empty() { "rebind_failed" } else { &outcome.error_code };
                let detail = if outcome.error.is_empty() { &outcome.skipped } else { &outcome.error };
                bail!(
                    "{}: Codex 登录要求邮箱二验，{} 原邮箱无可用收码方式且自动换绑失败（{}）：{}",
                    super::mailbox::ERR_NO_MAILBOX,
                    account.email,
                    code,
                    detail
                );
            }
            EmailOtpFallbackDecision::FailMissing { reason } => {
                let mut binding = db_get_binding(&cfg.db_path, &account.email)?
                    .unwrap_or_else(|| PhoneBinding::new(account.email.clone()));
                if binding.activation_id.is_empty() {
                    binding.status = "email_otp_missing".to_string();
                    db_save_binding(&cfg.db_path, &mut binding)?;
                }
                if let Some(r) = reporter {
                    r.stage("email_otp", "failed");
                }
                bail!(
                    "{}: Codex 登录要求邮箱二验，但 {} 无可用收码方式（{reason}）",
                    super::mailbox::ERR_NO_MAILBOX,
                    account.email
                );
            }
        }
    }
    // 登录过程若刚好跨越代理 TTL 轮换，旧 cookie 之后的发码不可信：交给外层立即换新 sid 重登。
    egress.ensure(&http, "after_oauth_login").await?;
    let mut summary = CodexRunSummary {
        email: account.email.clone(),
        phone_number: None,
        stage: Some(progress.stage.clone()),
        current_url: safe_url(&progress.current_url),
        tokens: progress.tokens.clone(),
        provider: None,
        activation_id: None,
        reused_existing_phone: false,
    };
    if probe_only {
        return Ok(BindOnceOutcome::Done(summary));
    }

    match &progress.stage {
        CodexStage::AddPhone => {}
        CodexStage::Completed => {
            // 账号已无需新增手机（例如之前已验证过）：保存 OAuth tokens（有旧绑定则保留号码，无则新建记录）。
            let tokens = progress.tokens.clone().ok_or_else(|| anyhow!("OAuth 完成但没有 tokens"))?;
            let now = store::now_ts();
            let mut binding = db_get_binding(&cfg.db_path, &account.email)?
                .unwrap_or_else(|| PhoneBinding::new(account.email.clone()));
            apply_oauth_tokens(&mut binding, &tokens, now);
            db_save_binding(&cfg.db_path, &mut binding)?;
            if let Ok(s) = Store::open(&cfg.db_path) {
                let _ = s.init();
                let _ = s.update_oauth_check_status_by_email(&account.email, "valid", now);
            }
            if !binding.phone_number.trim().is_empty() {
                summary.phone_number = Some(binding.phone_number.clone());
            }
            if !binding.provider.trim().is_empty() {
                summary.provider = Some(binding.provider.clone());
            }
            if !binding.activation_id.trim().is_empty() {
                summary.activation_id = Some(binding.activation_id.clone());
            }
            summary.tokens = Some(tokens);
            summary.reused_existing_phone = true;
            return Ok(BindOnceOutcome::Done(summary));
        }
        other => bail!(
            "Codex OAuth 未到 add-phone（stage={}，url={}）：本流程只使用密码+TOTP，不消费邮箱验证码",
            other.label(),
            summary.current_url
        ),
    }

    // 仅在 OpenAI 确实要求绑定新手机号时才读取并校验短信供应商配置，
    // 这样对已绑定手机号的账号重新执行 OAuth 不会因未配短信 Key 而失败。
    let mut sms_cfg = SmsConfig::from_env().context("读取接码配置失败")?;
    sms_cfg.require_api_key()?;
    if let Some(p) = cfg.sms_proxy.as_ref().filter(|s| !s.trim().is_empty()) {
        sms_cfg.proxy = Some(p.clone());
    }

    let vendor: std::sync::Arc<dyn sms::SmsVendor> = std::sync::Arc::from(sms::vendor_for(&sms_cfg)?);
    let sms_http = std::sync::Arc::new(
        http::Client::build_with_timeout(
            &cfg.user_agent,
            sms_cfg.proxy.as_deref(),
            // getNumber 非幂等：传输失败不自动重试，避免无感知租到多个号；重试由国家轮换器接管。
            http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
            None,
            http::DEFAULT_TIMEOUT_SECS,
        )
        .context("构建接码供应商 HTTP client 失败")?,
    );
    info!(
        "[proxy] 短信供应商 API 出口={}（独立于 OpenAI 动态代理；SMS_PROXY 未设时直连，轮换 OpenAI sid 不影响接码订单）",
        sms_cfg.proxy.as_deref().map(super::mask_proxy).unwrap_or_else(|| "<直连>".to_string())
    );

    // ── 自动选国：有在线 OfferTracker 时按可用到码率/延迟/成本排序，并冷却连续超时或高校验失败国家 ──
    let mut quoted_prices: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut rotation = if sms_cfg.country_is_auto() {
        let offers = match services {
            Some(svc) => sms::discover_countries_with_stats(&sms_http, &sms_cfg, vendor.as_ref(), &svc.offer_tracker).await?,
            None => sms::discover_countries(&sms_http, &sms_cfg, vendor.as_ref()).await?,
        };
        for o in &offers {
            if o.cost.is_finite() && o.cost >= 0.0 {
                quoted_prices.insert(o.country.clone(), (o.cost * 1_000_000.0).round() as u64);
            }
        }
        let top_n = env_usize_min1("KESTREL_SMS_AUTO_TOP_N", DEFAULT_SMS_AUTO_TOP_N);
        let primary_rounds =
            env_usize_min1("KESTREL_SMS_AUTO_PRIMARY_ROUNDS", DEFAULT_SMS_AUTO_PRIMARY_ROUNDS);
        let primary_count = top_n.min(offers.len());
        let tail_count = offers.len().saturating_sub(primary_count);
        let preview: Vec<String> = offers
            .iter()
            .take(primary_count.max(10))
            .map(|o| format!("{}(${:.4}, 库存{})", o.country, o.cost, o.count))
            .collect();
        info!(
            "[sms] 自动选号：实时报价中满足 service={}、min_price={}、max_price={} 的国家共 {} 个；分层策略：优先前 {} 国轮换 {} 轮{}；轮换起始顺序（{}）：{}",
            sms_cfg.service,
            if sms_cfg.min_price.is_empty() { "不限" } else { sms_cfg.min_price.as_str() },
            if sms_cfg.max_price.is_empty() { "不限" } else { sms_cfg.max_price.as_str() },
            offers.len(),
            primary_count,
            primary_rounds,
            if tail_count > 0 { format!("，再回退其余 {tail_count} 国") } else { String::new() },
            if services.is_some() { "在线评分" } else { "低价/前缀优先" },
            preview.join(" → ")
        );
        CountryRotation::tiered(
            offers.into_iter().map(|o| o.country).collect(),
            top_n,
            primary_rounds,
        )
    } else {
        let mut explicit = sms_cfg.explicit_country_list();
        if explicit.len() > 1 {
            info!("[sms] 使用显式国家轮换池（{} 个）：{}", explicit.len(), explicit.join(" → "));
            CountryRotation::pool(explicit)
        } else {
            let country = if explicit.is_empty() { sms_cfg.country.clone() } else { explicit.remove(0) };
            CountryRotation::fixed(&country)
        }
    };

    if sms_cfg.max_number_attempts == 0 {
        info!(
            "[sms] 重试策略：实际租号次数不限（SENTINEL_SMS_NUMBER_ATTEMPTS=0）；单号等码 {}s，每 {}s 查一次；国家池空档重试间隔 {}s",
            sms_cfg.timeout_secs, sms_cfg.poll_interval_secs, sms_cfg.retry_delay_secs
        );
    } else {
        info!(
            "[sms] 重试策略：实际最多租号 {} 次；单号等码 {}s，每 {}s 查一次；国家池空档重试间隔 {}s",
            sms_cfg.max_number_attempts, sms_cfg.timeout_secs, sms_cfg.poll_interval_secs, sms_cfg.retry_delay_secs
        );
    }
    info!(
        "[phone] 风控预算：单账号本轮到多 send {} 次；rate_limit/429 基础冷却 {}s（指数至多900s，Retry-After更长则服从），进程内共享暂停新发码",
        if sms_cfg.max_sends_per_account == 0 { "不限".to_string() } else { sms_cfg.max_sends_per_account.to_string() },
        sms_cfg.rate_limit_cooldown_secs
    );

    let mut last_error: Option<String> = None;
    // attempt 只统计「真的租到了号码」的次数；NO_NUMBERS 自动跳过不消耗次数。
    let mut attempt = 0usize;
    let mut transient_failures = 0usize;
    let mut sends_used = 0usize;
    let mut rate_limit_hits = 0u32;
    loop {
        if !sms_cfg.attempt_allowed(attempt + 1) {
            break;
        }
        if sms_cfg.max_sends_per_account > 0 && sends_used >= sms_cfg.max_sends_per_account {
            last_error = Some(format!(
                "单账号发送预算已达到 {} 次（实际租号 {} 个）；冷却后再从下一轮继续，不把预算耗尽当号码失败",
                sms_cfg.max_sends_per_account, attempt
            ));
            break;
        }
        // 若上一轮因代理轮换保留了已收码订单，本轮优先复用原号/原码建立新挑战尝试 1 次。
        let (country, rental_cfg, activation, recovered_code, recovery_attempts_used) =
            if let Some(rec) = pending_recovery.take() {
                let rcfg = sms_cfg.with_country(&rec.country);
                if let Some(r) = reporter {
                    r.set_provider("", &rcfg.provider, &rec.country);
                    r.stage("recover_sms", "running");
                }
                info!(
                    "[phone] 代理轮换后恢复原订单（{}，activation_id={} country={}），不重新租号，重建挑战后尝试原验证码",
                    sms::mask_phone(&rec.activation.phone_number),
                    rec.activation.activation_id,
                    rec.country
                );
                (rec.country, rcfg, rec.activation, Some(rec.code), rec.attempts_used)
            } else {
                // 仅等待本账号、本出口 IP 或（>=3 不同账号风暴触发的）全局熔断冷却。
                wait_for_scoped_phone_gate(&account.email, egress.baseline(), "new_rental").await;
                // 租号前先复核；轮换则此时还没产生付费租约，可直接由外层换新 sid 重登。
                egress.ensure(&http, "before_next_rental").await?;
                let Some(country) = rotation.next_available() else {
                    if sms_cfg.max_number_attempts > 0 {
                        last_error = Some("供应商所有候选国家当前均返回 NO_NUMBERS".to_string());
                        break;
                    }
                    info!(
                        "[sms] 候选国家本轮均无号（NO_NUMBERS）；{}s 后自动重新扫描整池",
                        sms_cfg.retry_delay_secs
                    );
                    if sms_cfg.retry_delay_secs > 0 {
                        tokio::time::sleep(Duration::from_secs(sms_cfg.retry_delay_secs)).await;
                    }
                    rotation.reset_unavailable();
                    continue;
                };
                let rental_cfg = sms_cfg.with_country(&country);
                if let Some(r) = reporter {
                    r.set_provider("", &rental_cfg.provider, &country);
                    r.stage("rent_number", "running");
                }
                info!(
                    "[sms] 租号 {} provider={} service={} country={}（max_price={}）",
                    sms_cfg.attempts_label(attempt + 1),
                    rental_cfg.provider,
                    rental_cfg.service,
                    rental_cfg.country,
                    if rental_cfg.max_price.is_empty() { "不限" } else { rental_cfg.max_price.as_str() }
                );
                let mut activation: SmsActivation = match sms::acquire_number(&sms_http, &rental_cfg, vendor.as_ref()).await {
                    Ok(a) => {
                        attempt += 1;
                        transient_failures = 0;
                        a
                    }
                    Err(err) => {
                        if is_no_numbers_error(&err) {
                            info!("[sms] country={country} 暂无可租号码（NO_NUMBERS），自动跳过并尝试下一个国家");
                            rotation.mark_unavailable(&country);
                            last_error = Some(format!("country={country} NO_NUMBERS"));
                            continue;
                        }
                        if is_transient_sms_error(&err) {
                            transient_failures += 1;
                            let finite_budget = sms_cfg.max_number_attempts.saturating_mul(3).max(3);
                            if sms_cfg.max_number_attempts == 0 || transient_failures < finite_budget {
                                warn!(
                                    "[sms] 租号传输失败（country={country}，连续第 {} 次，本次未产生租约），{}s 后自动重试: {err:#}",
                                    transient_failures, sms_cfg.retry_delay_secs
                                );
                                if sms_cfg.retry_delay_secs > 0 {
                                    tokio::time::sleep(Duration::from_secs(sms_cfg.retry_delay_secs)).await;
                                }
                                continue;
                            }
                        }
                        return Err(err).with_context(|| format!("租号失败（country={country}，provider={}）", rental_cfg.provider));
                    }
                };
                if activation.quoted_price_micros == 0 {
                    if let Some(&q) = quoted_prices.get(&country) {
                        activation.quoted_price_micros = q;
                    }
                }
                let price_label = if !activation.price.is_empty() {
                    activation.price.clone()
                } else if activation.quoted_price_micros > 0 {
                    format!("? (quoted=${:.4})", activation.quoted_price_micros as f64 / 1_000_000.0)
                } else {
                    "?".to_string()
                };
                info!(
                    "[sms] 已租到号码 {}（provider={} activation_id={} country={} price={}）",
                    sms::mask_phone(&activation.phone_number),
                    activation.provider,
                    activation.activation_id,
                    rental_cfg.country,
                    price_label
                );
                // 发码前最后复核：若刚巧轮换，发码前就释放未交付的新号并重登，不浪费一次校验。
                if let Err(err) = egress.ensure(&http, "before_send_after_rental").await {
                    let _ = orders::cancel_rental_with_reason(
                        &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation,
                        "before_send_after_rental", false,
                    ).await;
                    return Err(err);
                }
                (country, rental_cfg, activation, None, 0u8)
            };
        let mut binding = PhoneBinding::new(account.email.clone());
        if let Some(old) = db_get_binding(&cfg.db_path, &account.email)? {
            binding.created_at = old.created_at;
        }
        binding.phone_number = activation.phone_number.clone();
        binding.provider = activation.provider.clone();
        binding.activation_id = activation.activation_id.clone();
        binding.status = if recovered_code.is_some() { "code_ready_recovery".to_string() } else { "rented".to_string() };
        db_save_binding(&cfg.db_path, &mut binding)?;

        // 发码：号码被风控/不支持/已占用等号码层拒绝 → 取消释放（已收码恢复单则 complete 结单）并按策略自动换新号；
        // rate_limit/429 是独立冷却类，不误判号码；真正发出的每次 send 计入单账号预算。
        sends_used += 1;
        if let Some(r) = reporter {
            r.stage("send_sms", "running");
        }
        if let Err((status, body, retry_after_header)) = send_phone_otp(
            &http,
            &builder,
            sentinel.as_ref(),
            &progress.current_url,
            &binding.phone_number,
        )
        .await
        {
            let described = if status == 0 {
                body.clone()
            } else {
                auth::describe_api_error(status, &body)
            };
            let class = classify_phone_failure(status, &body);
            let close_reason = if recovered_code.is_some() {
                reason_with_code("proxy_rotated_after_sms:resend_send_failed", &body)
            } else if class == PhoneFailureClass::RateLimited {
                reason_with_code("rate_limited", &body)
            } else {
                reason_with_code("send_failed", &body)
            };
            if class == PhoneFailureClass::RateLimited {
                rate_limit_hits = rate_limit_hits.saturating_add(1);
                binding.status = "rate_limited".to_string();
                db_save_binding(&cfg.db_path, &mut binding)?;
                if recovered_code.is_some() {
                    let _ = orders::complete_rental_with_reason(
                        &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation, &close_reason,
                    ).await;
                } else {
                    let _ = orders::cancel_rental_with_reason(
                        &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation, &close_reason, false,
                    ).await;
                }
                let delay = rate_limit_backoff_secs(sms_cfg.rate_limit_cooldown_secs, rate_limit_hits, retry_after_header);
                let gate = record_scoped_rate_limit(&account.email, egress.baseline(), delay);
                warn!(
                    "[phone] add-phone/send 被限流（country={country}，{}，第 {} 次 send）：{}；冷却 {}s（account_until={}，global_triggered={}），保留原 OAuth 会话等待后重试",
                    sms::mask_phone(&activation.phone_number), sends_used, described, delay, gate.account_until, gate.global_engaged
                );
                last_error = Some(format!("add-phone/send 限流: {described}"));
                if rate_limit_hits >= MAX_CONSECUTIVE_RATE_LIMITS || !sms_cfg.attempt_allowed(attempt + 1) {
                    return Err(anyhow!(last_error.clone().unwrap())).with_context(|| {
                        format!(
                            "账号 {} 手机验证限流（连续{}次/租号预算），已保存 rate_limited；下一轮冷却后再试",
                            account.email, rate_limit_hits
                        )
                    });
                }
                wait_for_scoped_phone_gate(&account.email, egress.baseline(), "same_account_retry_after_rate_limit").await;
                continue;
            }
            rate_limit_hits = 0;
            binding.status = "send_failed".to_string();
            db_save_binding(&cfg.db_path, &mut binding)?;
            if recovered_code.is_some() {
                let _ = orders::complete_rental_with_reason(
                    &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation, &close_reason,
                ).await;
            } else {
                let _ = orders::cancel_rental_with_reason(
                    &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation, &close_reason, false,
                ).await;
            }
            let number_related = class == PhoneFailureClass::Number;
            if number_related && recovered_code.is_none() {
                record_activation_sub_provider(
                    services,
                    &activation.provider,
                    &country,
                    &activation.activation_id,
                    false,
                );
                if let Some(svc) = services {
                    let row = svc.offer_tracker.record_send_rejected(&activation.provider, &country).to_row(&activation.provider, &country);
                    let _ = svc.db_writer.call(move |s| s.upsert_sms_offer_stat(&row)).await;
                }
            }
            let retry = number_related && sms_cfg.attempt_allowed(attempt + 1);
            warn!(
                "[sms] add-phone/send 失败（country={country}，{}）：{}；{}",
                sms::mask_phone(&activation.phone_number),
                described,
                if retry {
                    "自动换新号码继续重试"
                } else if number_related {
                    "已达租号次数上限，停止"
                } else {
                    "非号码问题，停止（保留失败记录）"
                }
            );
            last_error = Some(format!("add-phone/send 失败: {described}"));
            if retry {
                continue;
            }
            return Err(anyhow!(last_error.clone().unwrap())).with_context(|| {
                format!(
                    "手机绑定未完成；已保存 {} 的失败记录（provider={} activation_id={}）",
                    account.email, activation.provider, activation.activation_id
                )
            });
        }
        rate_limit_hits = 0;
        binding.status = "code_sent".to_string();
        db_save_binding(&cfg.db_path, &mut binding)?;
        let code = if let Some(prev_code) = recovered_code {
            info!(
                "[phone] 新挑战已建立（{}，country={country}），跳过等码直接尝试原验证码 1 次",
                sms::mask_phone(&activation.phone_number)
            );
            prev_code
        } else {
            let effective_timeout_secs = services
                .map(|svc| {
                    svc.offer_tracker.effective_timeout_secs(
                        &activation.provider,
                        &country,
                        rental_cfg.timeout_secs,
                    )
                })
                .unwrap_or(rental_cfg.timeout_secs);
            info!(
                "[sms] 短信已请求（{}，country={country}），等待验证码（{}s{}，基准每 {}s 查询）",
                sms::mask_phone(&activation.phone_number),
                effective_timeout_secs,
                if effective_timeout_secs < rental_cfg.timeout_secs { "，动态早止损" } else { "" },
                rental_cfg.poll_interval_secs
            );

            let poll_started = tokio::time::Instant::now();
            if let Some(r) = reporter {
                r.stage("wait_sms", "waiting_io");
            }
            let poll_res = match services {
                Some(svc) => {
                    sms::poll_code_via_poller(
                        &svc.poller,
                        std::sync::Arc::clone(&sms_http),
                        &rental_cfg,
                        std::sync::Arc::clone(&vendor),
                        &activation,
                        effective_timeout_secs,
                    )
                    .await
                }
                None => sms::poll_code(&sms_http, &rental_cfg, vendor.as_ref(), &activation).await,
            };
            let waited_secs = poll_started.elapsed().as_secs_f64();
            let effective_cost = activation.effective_cost_text();
            match poll_res {
                Ok(Some(code)) => {
                    if let Some(svc) = services {
                        let row = svc
                            .offer_tracker
                            .record_code_received(&activation.provider, &country, waited_secs, &effective_cost)
                            .to_row(&activation.provider, &country);
                        let _ = svc.db_writer.call(move |s| s.upsert_sms_offer_stat(&row)).await;
                    }
                    code
                }
                Ok(None) => {
                    binding.status = "sms_timeout".to_string();
                    db_save_binding(&cfg.db_path, &mut binding)?;
                    match orders::cancel_rental_with_reason(
                        &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation,
                        "sms_timeout", true,
                    ).await {
                        orders::CancelOutcome::CodeArrived(late_code) => {
                            if let Some(svc) = services {
                                let row = svc
                                    .offer_tracker
                                    .record_code_received(&activation.provider, &country, waited_secs, &effective_cost)
                                    .to_row(&activation.provider, &country);
                                let _ = svc.db_writer.call(move |s| s.upsert_sms_offer_stat(&row)).await;
                            }
                            info!(
                                "[sms] 超时取消前复核救回晚到验证码（{}，country={country}），继续提交验证",
                                sms::mask_phone(&activation.phone_number)
                            );
                            late_code
                        }
                        _ => {
                            record_activation_sub_provider(
                                services,
                                &activation.provider,
                                &country,
                                &activation.activation_id,
                                false,
                            );
                            if let Some(svc) = services {
                                let now_u = unix_now_u64();
                                let st = svc
                                    .offer_tracker
                                    .record_timeout(&activation.provider, &country, &activation.price, now_u);
                                if st.is_cooling(now_u) {
                                    rotation.mark_unavailable(&country);
                                    warn!(
                                        "[sms] country={country} 连续超时 {} 次，自动冷却 {}s 并移出本轮候选",
                                        st.consecutive_timeouts,
                                        st.cooldown_until_secs.saturating_sub(now_u)
                                    );
                                }
                                let row = st.to_row(&activation.provider, &country);
                                let _ = svc.db_writer.call(move |s| s.upsert_sms_offer_stat(&row)).await;
                            }
                            last_error = Some(format!("等待短信超时（{}s）", effective_timeout_secs));
                            if sms_cfg.attempt_allowed(attempt + 1) {
                                warn!(
                                    "[sms] country={country} 等待短信超时（已到第 {attempt} 个号），自动换新号码继续重试"
                                );
                                continue;
                            }
                            break;
                        }
                    }
                }
                Err(err) => {
                    binding.status = "sms_poll_failed".to_string();
                    db_save_binding(&cfg.db_path, &mut binding)?;
                    let _ = orders::cancel_rental_with_reason(
                        &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation,
                        "sms_poll_failed", false,
                    ).await;
                    return Err(err).with_context(|| {
                        format!(
                            "查询短信状态失败（provider={} activation_id={} country={country}）",
                            activation.provider, activation.activation_id
                        )
                    });
                }
            }
        };
        binding.status = "sms_received".to_string();
        db_save_binding(&cfg.db_path, &mut binding)?;
        // 短信可能等了120s以上，期间代理可能换IP；首次轮换保留订单重登再试原码 1 次，
        // 避免立刻弃单重买；若二次轮换则按已交付完成订单并重新登录。
        if let Err(err) = egress.ensure(&http, "after_sms_before_validate").await {
            if recovery_attempts_used == 0 {
                binding.status = "code_ready_recovery".to_string();
                db_save_binding(&cfg.db_path, &mut binding)?;
                *pending_recovery = Some(PendingCodeRecovery {
                    activation: activation.clone(),
                    country: country.clone(),
                    code,
                    attempts_used: 1,
                });
                warn!("[phone] 已收到短信但代理出口已轮换；保留订单（不弃单重买），换新 sid 重登建立新挑战后尝试原验证码 1 次");
            } else {
                binding.status = "proxy_rotated_after_sms".to_string();
                db_save_binding(&cfg.db_path, &mut binding)?;
                let _ = orders::complete_rental_with_reason(
                    &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation,
                    "proxy_rotated_after_sms",
                ).await;
                warn!("[phone] 恢复期间代理出口再次轮换；订单已按已交付完成，保留状态 proxy_rotated_after_sms，换新 sid 自动重登");
            }
            return Err(err).with_context(|| {
                format!(
                    "代理轮换发生在短信等待期间（activation_id={}）；外层将自动重登，不把旧会话错误误判为号码被拒",
                    activation.activation_id
                )
            });
        }

        if let Some(r) = reporter {
            r.stage("validate_sms", "running");
        }
        match validate_phone_otp(&http, &builder, sentinel.as_ref(), &code).await {
            Ok(next_url) => {
                record_activation_sub_provider(
                    services,
                    &activation.provider,
                    &country,
                    &activation.activation_id,
                    true,
                );
                if let Some(svc) = services {
                    let row = svc
                        .offer_tracker
                        .record_validate_ok(&activation.provider, &country)
                        .to_row(&activation.provider, &country);
                    let _ = svc.db_writer.call(move |s| s.upsert_sms_offer_stat(&row)).await;
                }
                // 校验成功：订单完成（失败只告警，不抹掉已成功的手机绑定）。
                let ok_reason = if recovery_attempts_used > 0 {
                    "validated_after_proxy_recovery"
                } else {
                    "validated"
                };
                let _ = orders::complete_rental_with_reason(
                    &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation, ok_reason,
                ).await;
                binding.status = "validated".to_string();
                db_save_binding(&cfg.db_path, &mut binding)?;
                info!("[phone] 手机号已验证并绑定（{}），继续 OAuth 收尾", sms::mask_phone(&binding.phone_number));
                // 若校验后代理才轮换：手机已真实绑定并落库为 validated；换新 sid 重新登录即可走
                // CodexStage::Completed 只补 OAuth tokens，不会再租一个号码。
                if let Err(err) = egress.ensure(&http, "after_validate_before_token").await {
                    warn!("[phone] 校验成功后检测到代理轮换；保留 validated，换新 sid 重登只补 OAuth tokens，不重复租号");
                    return Err(err).with_context(|| {
                        format!(
                            "手机 {} 已校验并绑定，但 token 收尾前代理轮换；外层换新 sid 自动补全 OAuth",
                            sms::mask_phone(&binding.phone_number)
                        )
                    });
                }

                progress.current_url = next_url;
                progress.stage = CodexStage::Other(String::new());
                if let Some(r) = reporter {
                    r.stage("oauth_exchange", "running");
                }
                let finish = finish_authorization(&http, &builder, sentinel.as_ref(), &mut progress).await;
                let tokens = match finish {
                    Ok(()) => progress.tokens.clone(),
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!(
                                "手机号已成功验证并绑定 {}，但 OAuth token 收尾失败；刷新登录后可用 phone-bind 重试（不会重复租号）",
                                sms::mask_phone(&binding.phone_number)
                            )
                        });
                    }
                };
                let Some(tokens) = tokens else {
                    bail!(
                        "手机号已验证并绑定 {}，但 OAuth 收尾停在 {}（未换到 token）；请重试",
                        sms::mask_phone(&binding.phone_number),
                        progress.stage.label()
                    );
                };
                apply_oauth_tokens(&mut binding, &tokens, store::now_ts());
                db_save_binding(&cfg.db_path, &mut binding)?;
                info!(
                    "[phone] 完成：{} ---- 手机 {} ---- OAuth AT/RT/id_token 已落库",
                    account.email,
                    sms::mask_phone(&binding.phone_number)
                );
                summary.phone_number = Some(binding.phone_number.clone());
                summary.stage = Some(progress.stage.clone());
                summary.current_url = safe_url(&progress.current_url);
                summary.tokens = Some(tokens);
                summary.provider = Some(binding.provider.clone());
                summary.activation_id = Some(binding.activation_id.clone());
                return Ok(BindOnceOutcome::Done(summary));
            }
            Err((status, body, retry_after_header)) => {
                binding.status = "validate_failed".to_string();
                db_save_binding(&cfg.db_path, &mut binding)?;
                let close_reason = reason_with_code("validate_failed", &body);
                // 已实际收到短信码：供应商已交付服务，按完成订单收尾，并记录具体失败原因（如 phone_suspended）。
                let _ = orders::complete_rental_with_reason(
                    &cfg.db_path, &account.email, &sms_http, &rental_cfg, vendor.as_ref(), &activation, &close_reason,
                ).await;
                let described = if status == 0 {
                    body.clone()
                } else {
                    auth::describe_api_error(status, &body)
                };
                let class = classify_phone_failure(status, &body);
                let number_related = class == PhoneFailureClass::Number;
                let rate_limited = class == PhoneFailureClass::RateLimited;
                if number_related {
                    record_activation_sub_provider(
                        services,
                        &activation.provider,
                        &country,
                        &activation.activation_id,
                        false,
                    );
                    let now_u = unix_now_u64();
                    if let Some(svc) = services {
                        let st = svc.offer_tracker.record_validate_rejected(&activation.provider, &country, now_u);
                        if st.is_cooling(now_u) {
                            rotation.mark_unavailable(&country);
                            warn!(
                                "[sms] country={country} 收码后校验失败率过高（validate_rejected={}/codes={}，连续{}），自动冷却 {}s 并移出本轮候选",
                                st.validate_rejected,
                                st.codes_received,
                                st.consecutive_validate_rejected,
                                st.cooldown_until_secs.saturating_sub(now_u)
                            );
                        }
                        let row = st.to_row(&activation.provider, &country);
                        let _ = svc.db_writer.call(move |s| s.upsert_sms_offer_stat(&row)).await;
                    }
                }
                let retry = (number_related || rate_limited) && sms_cfg.attempt_allowed(attempt + 1);
                if rate_limited {
                    rate_limit_hits = rate_limit_hits.saturating_add(1);
                    binding.status = "validate_rate_limited".to_string();
                    db_save_binding(&cfg.db_path, &mut binding)?;
                    let delay = rate_limit_backoff_secs(sms_cfg.rate_limit_cooldown_secs, rate_limit_hits, retry_after_header);
                    let gate = record_scoped_rate_limit(&account.email, egress.baseline(), delay);
                    warn!(
                        "[phone] 校验遇到限流（非验证码错，订单已按已交付完成）；冷却 {delay}s（global_triggered={}）后继续",
                        gate.global_engaged
                    );
                } else {
                    rate_limit_hits = 0;
                }
                warn!(
                    "[phone] 短信码校验失败（country={country}，{}）：{}；{}",
                    sms::mask_phone(&binding.phone_number),
                    described,
                    if retry {
                        if rate_limited { "限流冷却后自动换新号继续" } else { "自动换新号码继续重试" }
                    } else if number_related || rate_limited {
                        "已达租号次数上限，停止"
                    } else {
                        "非号码问题，停止（保留失败记录）"
                    }
                );
                last_error = Some(format!("phone-otp/validate 失败: {described}"));
                if retry {
                    if rate_limited {
                        wait_for_scoped_phone_gate(&account.email, egress.baseline(), "after_validate_rate_limit").await;
                    }
                    continue;
                }
                return Err(anyhow!(last_error.clone().unwrap())).with_context(|| {
                    format!("手机绑定未完成；失败记录已保存（activation_id={}）", activation.activation_id)
                });
            }
        }
    }
    let budget = if sms_cfg.max_number_attempts == 0 {
        "不限次数".to_string()
    } else {
        format!("最多 {} 次", sms_cfg.max_number_attempts)
    };
    Err(anyhow!(
        "手机绑定未完成（已租到 {attempt} 个号码，重试上限：{budget}）：{}",
        last_error.unwrap_or_else(|| "未知原因".to_string())
    ))
}

#[cfg(test)]
mod retry_unit_tests {
    use super::*;

    fn any_err(message: &str) -> anyhow::Error {
        anyhow!(message.to_string())
    }

    #[test]
    fn country_rotation_advances_and_skips_unavailable() {
        let mut fixed = CountryRotation::fixed("151");
        assert_eq!(fixed.next_available().as_deref(), Some("151"));
        assert_eq!(fixed.next_available().as_deref(), Some("151"), "固定单国可反复重试");
        fixed.mark_unavailable("151");
        assert_eq!(fixed.next_available(), None);
        fixed.reset_unavailable();
        assert_eq!(fixed.next_available().as_deref(), Some("151"));

        let mut pool = CountryRotation::pool(vec!["43".into(), "78".into(), "56".into()]);
        assert_eq!(pool.next_available().as_deref(), Some("43"));
        pool.mark_unavailable("78"); // 例如 78 报价表有但 getNumber 返回 NO_NUMBERS
        assert_eq!(pool.next_available().as_deref(), Some("56"));
        assert_eq!(pool.next_available().as_deref(), Some("43"), "整圈后回到开头继续轮换");
        assert_eq!(pool.next_available().as_deref(), Some("56"), "不可用国家被跳过");
        pool.mark_unavailable("43");
        pool.mark_unavailable("56");
        assert_eq!(pool.next_available(), None, "整圈都无号");
        pool.reset_unavailable();
        assert_eq!(pool.next_available().as_deref(), Some("43"), "休眠后重置再从池首扫描");
    }

    #[test]
    fn provider_error_classification_separates_empty_stock_and_transport() {
        assert!(is_no_numbers_error(&any_err("解析 smsbower 租号响应失败: SMS 租号失败: NO_NUMBERS")));
        assert!(!is_no_numbers_error(&any_err("SMS 租号失败: BAD_KEY")));
        assert!(is_transient_sms_error(&any_err("SMS 租号请求失败: error sending request: unexpected EOF")));
        assert!(is_transient_sms_error(&any_err("SMS 租号 HTTP 502: bad gateway")));
        assert!(is_transient_sms_error(&any_err("SMS 租号 HTTP 429: too many requests")));
        assert!(!is_transient_sms_error(&any_err("SMS 租号失败: BAD_KEY")));
        assert!(!is_transient_sms_error(&any_err("SMS 租号失败: BAD_SERVICE")));
        assert!(is_transient_sms_error(&any_err("proxy_session_rotated phase=after_sms_before_validate baseline=198.51.100.1 current=203.0.113.9")), "IP轮换必须触发外层换新sid重登");
        assert!(!is_no_numbers_error(&any_err("proxy_session_rotated phase=before_next_rental")));
        // 严格边缘预热遇到脏出口时必须视为瞬态出口错误，允许外层换新 {sid} 重试。
        for warmup_err in [
            "Codex OAuth 轻预热（首页 SSR + JSD）失败: 首页 SSR 预热 HTTP 403",
            "Codex OAuth 轻预热（首页 SSR + JSD）失败: 首页 SSR 返回 Cloudflare 挑战页（换出口重试）",
            "Codex OAuth 轻预热（首页 SSR + JSD）失败: 首页 SSR 未解析到实时 buildID（不伪造 config[6]，换出口重试）",
            "Codex OAuth 轻预热（首页 SSR + JSD）失败: Cloudflare JSD HTTP 403（第 1 跳）",
            "Codex OAuth 轻预热（首页 SSR + JSD）失败: Cloudflare JSD HTTP 200 已返回但 cookie jar 无 __cf_bm（换出口重试）",
        ] {
            assert!(is_transient_sms_error(&any_err(warmup_err)), "预热脏出口必须可换 sid 重试: {warmup_err}");
        }
        assert!(!is_transient_sms_error(&any_err("email_otp_missing: Codex 登录要求邮箱二验")));
    }

    #[test]
    fn oauth_warmup_rounds_expand_raw_template_to_distinct_sticky_exits() {
        let mut pairs = std::collections::HashMap::new();
        pairs.insert("SENTINEL_PROXY".to_string(), "us.example.io:3010".to_string());
        pairs.insert(
            "SENTINEL_PROXY_SID_TEMPLATE".to_string(),
            "u-region-US-sid-{sid}-t-30:p".to_string(),
        );
        pairs.insert("SENTINEL_PROXY_SID_SEED".to_string(), "codex-base".to_string());
        let mut cfg = RegisterConfig::from_lookup(|k| pairs.get(k).cloned()).unwrap();
        cfg.account_index = 42;

        let urls: Vec<String> = (0..OAUTH_WARMUP_SID_ROUNDS)
            .map(|r| oauth_warmup_round_proxy(&cfg, r).unwrap())
            .collect();
        let mut sids = Vec::new();
        for url in &urls {
            let sid = url.split("sid-").nth(1).unwrap().split('-').next().unwrap().to_string();
            assert_eq!(sid.len(), 8);
            assert!(!sids.contains(&sid), "Codex 轻预热每轮必须换 sticky sid: {urls:?}");
            sids.push(sid);
        }

        let static_cfg = RegisterConfig {
            proxy: Some("http://u:p@static.example.io:3010".to_string()),
            ..RegisterConfig::default()
        };
        assert_eq!(
            oauth_warmup_round_proxy(&static_cfg, 0),
            oauth_warmup_round_proxy(&static_cfg, 1),
            "静态代理无 {{sid}} 时保持同一出口"
        );
    }

    #[test]
    fn egress_ip_probe_parser_accepts_only_valid_addresses() {
        let trace = |ip: &str| format!("fl=123\nh=cloudflare.com\nip={ip}\nts=1797600000.0\nloc=US\n");
        assert_eq!(parse_egress_ip(&trace("198.51.100.7")).as_deref(), Some("198.51.100.7"));
        assert_eq!(parse_egress_ip(&trace("2001:db8::1")).as_deref(), Some("2001:db8::1"));
        assert_eq!(parse_egress_ip(&trace(" 198.51.100.8 ")).as_deref(), Some("198.51.100.8"));
        assert_eq!(parse_egress_ip(&trace("not-an-ip")), None);
        assert_eq!(parse_egress_ip("<html>proxy error</html>"), None);
        assert_eq!(parse_egress_ip(r#"{"ip":"198.51.100.9"}"#), None, "只认 trace 的 ip= 行");
        assert_eq!(parse_egress_ip(""), None);
    }

    #[test]
    fn oauth_edge_metadata_populates_sentinel_config5_config6_and_seeded_did() {
        let fp = super::super::fingerprint::DeviceFingerprint::generate_for_country(
            Some("codex-warm-metadata"),
            Some("US"),
        );
        let cfg = RegisterConfig {
            user_agent: fp.user_agent.clone(),
            accept_language: fp.lang_full.clone(),
            fingerprint: Some(fp.clone()),
            ..RegisterConfig::default()
        };
        let http = std::sync::Arc::new(
            http::Client::build_with_emulation(
                &cfg.user_agent,
                None,
                HTTP_RETRY,
                cfg.emulation_profile(),
            )
            .unwrap(),
        );
        // 账号 cookie 中已有真实 oai-did：新 OAuth client 必须复用它并种入 jar。
        let did = super::super::stable_account_device_id("oai-did=real-codex-did; x=y", &cfg, 77);
        assert_eq!(did, "real-codex-did");
        assert_eq!(http.restore_cookie_header(auth::CHATGPT_BASE, &format!("oai-did={did}")), 1);
        assert!(http.cookie_header_for(auth::CHATGPT_BASE).contains("oai-did=real-codex-did"));

        let observed_build = "prod-codex-edge-observed-789";
        let edge = super::super::authorize::EdgeWarmup {
            page_script_source: crate::token::CHATGPT_PAGE_SCRIPT_SOURCE.into(),
            build_id: observed_build.into(),
            build_number: None,
            session_id: Some("session-live".into()),
            device_id: did,
            has_cf_bm: true,
        };
        let source = oauth_sentinel_for_edge(&http, &cfg, &edge);
        assert!(source.recorder().is_some(), "分级或本地源应暴露会话交互录制器");
        let local_source = sentinel::live_source_with_client(
            std::sync::Arc::clone(&http),
            &cfg.user_agent,
            &cfg.accept_language,
            cfg.fingerprint.as_ref(),
        )
        .with_page_metadata(Some(&edge.page_script_source), Some(&edge.build_id));
        assert_eq!(local_source.profile().page_script_source, crate::token::CHATGPT_PAGE_SCRIPT_SOURCE);
        assert_eq!(local_source.profile().page_build_id.as_deref(), Some(observed_build));
        let now = 1_793_036_746_210.0;
        let token_cfg = crate::token::build_config(
            local_source.profile(),
            "sid-codex",
            now,
            &mut crate::token::Rng::constant(0.5),
        );
        let fields = token_cfg.fields_json();
        assert_eq!(fields[5], serde_json::json!(crate::token::CHATGPT_PAGE_SCRIPT_SOURCE).to_string());
        assert_eq!(fields[6], serde_json::json!(observed_build).to_string(), "Codex p token config[6] 使用本次真实 buildID");
    }

    #[test]
    fn country_rotation_tiered_repeats_top_n_before_tail_fallback() {
        let mut rot = CountryRotation::tiered(
            vec!["102".into(), "161".into(), "19".into(), "99".into(), "65".into()],
            2,
            3,
        );
        let seq: Vec<String> = (0..10).map(|_| rot.next_available().unwrap()).collect();
        assert_eq!(
            seq,
            vec!["102", "161", "102", "161", "102", "161", "19", "99", "65", "102"],
            "优先前 2 国轮换 3 轮，再扫尾部 1 轮，随后回到高分池"
        );

        // 若高分池全部不可用，立刻回退到尾部国家；全部不可用则返回 None，重置后恢复高分池。
        rot.reset_unavailable();
        rot.mark_unavailable("102");
        rot.mark_unavailable("161");
        assert_eq!(rot.next_available().as_deref(), Some("19"));
        assert_eq!(rot.next_available().as_deref(), Some("99"));
        assert_eq!(rot.next_available().as_deref(), Some("65"));
        assert_eq!(rot.next_available().as_deref(), Some("19"));

        rot.mark_unavailable("19");
        rot.mark_unavailable("99");
        rot.mark_unavailable("65");
        assert_eq!(rot.next_available(), None);

        rot.reset_unavailable();
        assert_eq!(rot.next_available().as_deref(), Some("102"));
    }

    #[test]
    fn retryable_codex_auth_state_error_matches_only_session_state_failures() {
        assert!(is_retryable_codex_auth_state_error(
            "Codex OAuth authorize/continue 失败: HTTP 409: Your sign-in session is no longer valid. (code=invalid_state)"
        ));
        assert!(is_retryable_codex_auth_state_error(
            "Codex OAuth authorize 落点异常: HTTP 403 cf_challenge=true url=https://auth.openai.com/oauth/authorize"
        ));
        assert!(!is_retryable_codex_auth_state_error("invalid_username_or_password"));
        assert!(!is_retryable_codex_auth_state_error("account_exit_country_drift"));
        assert!(!is_retryable_codex_auth_state_error("account_deactivated"));
    }
}

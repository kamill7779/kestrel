//! 纯协议 2FA 换绑与换绑后 OAuth 真实状态检测（对齐 `gpt-2fa-porter-rotate-switch`）。
//!
//! 流程：
//! 1. 原生 Web 全新登录（要求 `pwd_auth_time <= 180s`），自动处理 TOTP 或邮箱 OTP（URL/Graph）；
//! 2. `rotate_secret = true` 时原子替换 TOTP 因子：`mfa_info` → `disable_in_house` → `enroll`（立即落盘 `pending_totp_secret`）
//!    → `activate_enrollment`（最多 3 次 + `mfa_info` 兜底确认）；
//!    - 若删旧后 `enroll` 失败：标 `mfa_cleared`，绝不再拿旧 TOTP 盲重试；
//!    - 若 `enroll` 后激活未确认：保留 `pending_totp_secret` 与会话、跳过全设备登出，标 `pending_activation`；
//! 3. 可选清理对话（`PATCH /backend-api/conversations`）与全设备登出（`POST /backend-api/accounts/logout_all`）；
//! 4. 真实状态检测原 OAuth 凭据（严格走一号一 IP 代理）：
//!    - 缺少 AT/RT → `missing` → `next_action = "rebind_oauth"`
//!    - `refresh_token` 交换或 AT 探测通过（刷新后立刻写回旋转后的 RT/AT）→ `valid` → `next_action = "none"`
//!    - 明确吊销/失效（`invalid_grant` / `refresh_token_reused` / 401 / 封号）→ `invalid`（标 `oauth_expired`）→ `next_action = "rebind_oauth"`
//!    - 网络/代理抖动或 CF 挑战 → `unknown` → `next_action = "recheck_oauth"`（绝不误判死号或盲目重登）

use super::auth::{self, AuthRequestBuilder};
use super::codex::{self, CODEX_CLIENT_ID, EP_OAUTH_TOKEN};
use super::http::{self, RequestSpec};
use super::store::{self, Account, AccountMeta, PhoneBinding, Store};
use super::{authorize, complete_oauth, health, mailbox, oauth_export, recovery, sentinel, twofa, RegisterConfig, SentinelTokenSource};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

const PWD_AUTH_SAFETY_MARGIN_SECS: i64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebindOptions {
    pub rotate_secret: bool,
    pub only_unrebound: bool,
    pub clear_chats: bool,
    pub logout_all: bool,
    pub verify_oauth: bool,
    pub auto_reauth_oauth: bool,
}

impl Default for RebindOptions {
    fn default() -> Self {
        Self {
            rotate_secret: true,
            only_unrebound: true,
            clear_chats: false,
            logout_all: false,
            verify_oauth: true,
            auto_reauth_oauth: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RebindOutcome {
    pub account_id: i64,
    pub email: String,
    pub ok: bool,
    /// `""` / `"already_rebound"` / `"no_rotate"`
    pub skipped: String,
    pub rebind_ok: bool,
    pub verified_via_mfa_info: bool,
    pub old_factor_count: usize,
    pub conversations_cleared: bool,
    pub logged_out: bool,
    /// `""` / `"valid"` / `"invalid"` / `"missing"` / `"unknown"`
    pub oauth_state: String,
    pub oauth_refreshed: bool,
    pub oauth_detail: String,
    /// `"none"` / `"rebind_oauth"` / `"recheck_oauth"`
    pub next_action: String,
    pub error_code: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthRefreshParsed {
    Valid {
        access_token: String,
        refresh_token: String,
        id_token: String,
        token_type: String,
        scope: String,
        expires_in: i64,
    },
    Invalid(String),
    Unknown(String),
}

/// 纯函数：解析 Codex `POST /oauth/token (grant_type=refresh_token)` 响应。
pub fn parse_oauth_refresh_response(status: u16, body: &str) -> OAuthRefreshParsed {
    let trimmed = body.trim();
    let lower = trimmed.to_ascii_lowercase();
    if (200..300).contains(&status) {
        let Ok(v) = serde_json::from_str::<JsonValue>(trimmed) else {
            return OAuthRefreshParsed::Unknown("oauth_refresh_invalid_json".to_string());
        };
        let at = v
            .get("access_token")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if at.is_empty() {
            return OAuthRefreshParsed::Unknown("oauth_refresh_missing_at".to_string());
        }
        return OAuthRefreshParsed::Valid {
            access_token: at,
            refresh_token: v.get("refresh_token").and_then(|x| x.as_str()).unwrap_or("").trim().to_string(),
            id_token: v.get("id_token").and_then(|x| x.as_str()).unwrap_or("").trim().to_string(),
            token_type: v.get("token_type").and_then(|x| x.as_str()).unwrap_or("Bearer").trim().to_string(),
            scope: v.get("scope").and_then(|x| x.as_str()).unwrap_or("").trim().to_string(),
            expires_in: v.get("expires_in").and_then(|x| x.as_i64()).unwrap_or(0),
        };
    }

    if lower.contains("cloudflare") || lower.contains("just a moment") || lower.contains("<!doctype html") {
        return OAuthRefreshParsed::Unknown("oauth_refresh_cf_challenge".to_string());
    }
    let parsed: JsonValue = serde_json::from_str(trimmed).unwrap_or(JsonValue::Null);
    let code = parsed
        .get("error")
        .and_then(|e| {
            e.as_str()
                .or_else(|| e.get("code").and_then(|x| x.as_str()))
        })
        .or_else(|| parsed.get("error_code").and_then(|x| x.as_str()))
        .or_else(|| parsed.get("code").and_then(|x| x.as_str()))
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if status == 429 || status >= 500 {
        return OAuthRefreshParsed::Unknown(format!("oauth_refresh_http_{status}"));
    }
    if matches!(
        code.as_str(),
        "invalid_grant"
            | "refresh_token_reused"
            | "refresh_token_expired"
            | "refresh_token_invalidated"
            | "token_expired"
            | "token_revoked"
            | "token_invalid"
            | "account_deactivated"
            | "account_deleted"
            | "unauthorized"
    ) || status == 401
    {
        return OAuthRefreshParsed::Invalid(if code.is_empty() { format!("http_{status}") } else { code });
    }
    if status == 400 || status == 403 {
        if lower.contains("invalid_grant")
            || lower.contains("revoked")
            || lower.contains("expired")
            || lower.contains("reused")
            || lower.contains("deactivated")
        {
            return OAuthRefreshParsed::Invalid(if code.is_empty() { format!("http_{status}") } else { code });
        }
    }
    OAuthRefreshParsed::Unknown(if code.is_empty() { format!("oauth_refresh_http_{status}") } else { code })
}

fn oauth_refresh_spec(refresh_token: &str) -> RequestSpec {
    let form = [
        ("grant_type", "refresh_token"),
        ("client_id", CODEX_CLIENT_ID),
        ("refresh_token", refresh_token),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", auth::urlencode(k), auth::urlencode(v)))
    .collect::<Vec<_>>()
    .join("&");
    RequestSpec::post_form(
        "oauth.refresh",
        EP_OAUTH_TOKEN,
        Some(vec![
            ("content-type".into(), "application/x-www-form-urlencoded".into()),
            ("accept".into(), "application/json".into()),
        ]),
        form,
    )
}

fn oauth_refresh_spec_for(builder: &AuthRequestBuilder, refresh_token: &str) -> RequestSpec {
    let mut spec = oauth_refresh_spec(refresh_token);
    spec.headers = builder.xhr_wire_headers(spec.headers);
    spec
}

fn page_type_of(value: Option<&JsonValue>) -> String {
    value
        .and_then(|v| v.pointer("/page/type").or_else(|| v.pointer("/page/payload/type")))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

/// 用最新代理 `{sid}` 探测并按需刷新原 OAuth 凭据（严格不直连）。
/// 返回 `(oauth_state, refreshed, detail, next_action)`。
pub async fn verify_or_refresh_oauth(
    base_cfg: &RegisterConfig,
    account_id: i64,
    email: &str,
    mut binding: Option<PhoneBinding>,
    after_logout_all: bool,
    run_id: &str,
) -> (String, bool, String, String) {
    let Some(mut b) = binding.take() else {
        return ("missing".into(), false, "no_phone_binding".into(), "rebind_oauth".into());
    };
    let has_at = !b.oauth_access_token.trim().is_empty();
    let has_rt = !b.oauth_refresh_token.trim().is_empty();
    if !has_at && !has_rt {
        return ("missing".into(), false, "missing_oauth_tokens".into(), "rebind_oauth".into());
    }
    // 换绑后的 OAuth 复检同样属于该账号的设备会话：AT 探测与 RT 刷新都读取账号持久化的
    // 注册设备档案，并在 pin_account_proxy 前设置本轮运行种子，确保首轮直接复用已校验通过的
    // winning_seed，仅传输层重试时再派生新 sid。
    let mut probe_cfg = base_cfg.clone();
    probe_cfg.proxy_sid_seed = format!("{run_id}:{}", if has_rt { "rt" } else { "oauth" });
    if probe_cfg.fingerprint.is_none() && !probe_cfg.has_ua_override() {
        let mut gen_cfg = probe_cfg.clone();
        gen_cfg.exit_dynamic_sid = super::exit_guard::configured_dynamic_sid(&gen_cfg);
        gen_cfg.proxy = gen_cfg.proxy_for_account(account_id.max(0) as usize);
        let resolved = super::prepare_account_fingerprint(gen_cfg, email).await;
        probe_cfg.fingerprint = resolved.fingerprint;
        probe_cfg.fp_country = resolved.fp_country;
        probe_cfg = probe_cfg.with_fingerprint();
    }
    if let Err(err) = super::exit_guard::pin_account_proxy(&mut probe_cfg, account_id).await {
        return (
            "unknown".into(),
            false,
            format!("account_route_error:{err:#}"),
            "recheck_oauth".into(),
        );
    }
    let profile_tz_offset = probe_cfg.api_timezone_offset_min();

    let origin = crate::env_compat::var_trimmed("HEALTH_ORIGIN")
        .unwrap_or_else(|| health::DEFAULT_CHATGPT_ORIGIN.to_string());

    let delays_ms = [0u64, 250, 750];
    let mut last_unknown = String::from("health_transport_failed");

    // 1) 若尚未全设备登出且只有 AT（无 RT），直接探测 AT；
    //    若已有 RT，无论是否登出，都通过 refresh_token 验证真正续期能力并回写新 RT（避免仅 AT 短期缓存误判有效）。
    if !has_rt {
        for (attempt, delay) in delays_ms.iter().enumerate() {
            if *delay > 0 {
                tokio::time::sleep(Duration::from_millis(*delay)).await;
            }
            let Some(proxy) = oauth_check_attempt_proxy(&probe_cfg, account_id, attempt) else {
                return ("unknown".into(), false, "missing_proxy".into(), "recheck_oauth".into());
            };
            let client = match http::Client::build_with_timeout(
                &probe_cfg.user_agent,
                Some(&proxy),
                http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
                probe_cfg.emulation_profile(),
                12,
            ) {
                Ok(c) => c.with_fingerprint_hints(probe_cfg.fingerprint.as_ref()),
                Err(err) => {
                    last_unknown = health::classify_transport_error(&err).to_string();
                    continue;
                }
            };
            let res = health::probe_access_token_once(
                &client,
                &origin,
                &b.oauth_access_token,
                "oauth_at",
                &probe_cfg.user_agent,
                &probe_cfg.accept_language,
                profile_tz_offset,
                store::now_ts(),
            )
            .await;
            if res.health_status == "alive" {
                return ("valid".into(), false, "at_alive_no_rt".into(), "none".into());
            }
            if res.health_status == "failed"
                || matches!(res.health_error.as_str(), "token_invalid" | "token_expired")
            {
                return ("invalid".into(), false, res.health_error, "rebind_oauth".into());
            }
            last_unknown = res.health_error;
            if !last_unknown.starts_with("health_transport_") {
                break;
            }
        }
        return ("unknown".into(), false, last_unknown, "recheck_oauth".into());
    }

    // 2) 有 RT：先做真实 refresh_token 校验；若换回新 tokens 立刻持久化！
    let _ = after_logout_all;
    for (attempt, delay) in delays_ms.iter().enumerate() {
        if *delay > 0 {
            tokio::time::sleep(Duration::from_millis(*delay)).await;
        }
        let Some(proxy) = oauth_check_attempt_proxy(&probe_cfg, account_id, attempt) else {
            return ("unknown".into(), false, "missing_proxy".into(), "recheck_oauth".into());
        };
        let client = match http::Client::build_with_timeout(
            &probe_cfg.user_agent,
            Some(&proxy),
            http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
            probe_cfg.emulation_profile(),
            15,
        ) {
            Ok(c) => c.with_fingerprint_hints(probe_cfg.fingerprint.as_ref()),
            Err(err) => {
                last_unknown = health::classify_transport_error(&err).to_string();
                continue;
            }
        };
        let builder = probe_cfg.auth_builder("");
        let spec = oauth_refresh_spec_for(&builder, &b.oauth_refresh_token);
        let resp = match client.execute(&spec).await {
            Ok(r) => r,
            Err(err) => {
                last_unknown = health::classify_transport_error(&err).to_string();
                continue;
            }
        };
        let body = http::body_string(&resp);
        match parse_oauth_refresh_response(resp.status, body) {
            OAuthRefreshParsed::Valid {
                access_token,
                refresh_token,
                id_token,
                token_type,
                scope,
                expires_in,
            } => {
                let now = store::now_ts();
                b.oauth_access_token = access_token;
                if !refresh_token.is_empty() {
                    b.oauth_refresh_token = refresh_token;
                }
                if !id_token.is_empty() {
                    b.oauth_id_token = id_token;
                }
                if !token_type.is_empty() {
                    b.oauth_token_type = token_type;
                }
                if !scope.is_empty() {
                    b.oauth_scope = scope;
                }
                if expires_in > 0 {
                    b.oauth_expires_at = now + expires_in;
                }
                b.oauth_updated_at = now;
                b.updated_at = now;
                b.status = "oauth_complete".to_string();
                if let Ok(store) = Store::open(&base_cfg.db_path) {
                    let _ = store.init();
                    let _ = store.save_phone_binding(&b);
                }
                let _ = email;
                return ("valid".into(), true, "refresh_ok".into(), "none".into());
            }
            OAuthRefreshParsed::Invalid(code) => {
                return ("invalid".into(), false, code, "rebind_oauth".into());
            }
            OAuthRefreshParsed::Unknown(reason) => {
                last_unknown = reason;
                break;
            }
        }
    }
    ("unknown".into(), false, last_unknown, "recheck_oauth".into())
}

/// 第 0 轮严格复用 `pin_account_proxy` 实测命中的 `winning_seed`，仅在传输层重试时追加 `:a{attempt}`。
fn oauth_check_attempt_proxy(
    probe_cfg: &RegisterConfig,
    account_id: i64,
    attempt: usize,
) -> Option<String> {
    let mut attempt_cfg = probe_cfg.clone();
    if attempt > 0 {
        attempt_cfg.proxy_sid_seed = format!("{}:a{attempt}", probe_cfg.proxy_sid_seed);
    }
    attempt_cfg.proxy_for_account(account_id.max(0) as usize)
}

/// `fresh_web_login` 的完整登录会话结果，供「2FA 换绑」与「邮箱换绑」共用。
pub(crate) struct WebLoginSession {
    pub http: Arc<http::Client>,
    pub source: Arc<dyn SentinelTokenSource>,
    pub builder: AuthRequestBuilder,
    pub device_id: String,
    pub handoff: auth::OAuthHandoff,
    pub cookie_header: String,
    pub account_id: String,
    pub factor_id: String,
    /// 本次真实页面预热提取的 buildID / 可选 data-seq；供 email_rebind 发
    /// `oai-client-version` / `oai-client-build-number`，不再写死历史版本。
    pub client_version: String,
    pub client_build: Option<String>,
}

/// 登录中途（密码之后，或邮箱 OTP 之后）若落到 `mfa-challenge`，用账号当前仍有效的
/// TOTP 密钥完成同一会话的 `mfa/verify`，把 `current` 推进到下一跳。返回命中的 `factor_id`。
async fn submit_rebind_totp_challenge(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    source: &dyn SentinelTokenSource,
    account: &Account,
    did: &str,
    response_value: Option<&JsonValue>,
    current: &mut String,
) -> Result<Option<String>> {
    let cookie_header = http.cookie_header_for(auth::AUTH_BASE);
    let Some(factor_id) = codex::extract_totp_factor_id(response_value, current, &cookie_header) else {
        return Ok(None);
    };
    if account.totp_secret.trim().is_empty() {
        bail!("换绑登录要求 TOTP 验证，但账号本地无原 2FA 密钥");
    }
    let issue_ref = if current.contains("/mfa-challenge/") {
        current.as_str()
    } else {
        auth::PAGE_MFA_CHALLENGE
    };
    let _ = http.execute(&codex::mfa_issue_spec(builder, &factor_id, issue_ref)).await;
    let (code, _) = twofa::fresh_totp_code(&account.totp_secret).await?;
    let st_mfa = source.token_async(codex::FLOW_MFA_VERIFY, did).await?;
    let mfa_resp = http
        .execute(&codex::mfa_verify_spec(
            builder,
            &factor_id,
            &code,
            &st_mfa,
            auth::PAGE_MFA_CHALLENGE,
        ))
        .await
        .context("换绑登录：mfa/verify 传输失败")?;
    if mfa_resp.status != 200 {
        bail!(
            "换绑登录：mfa/verify HTTP {}（原 2FA 可能已失效）",
            mfa_resp.status
        );
    }
    let mfa_val: Option<JsonValue> = serde_json::from_str(&http::body_string(&mfa_resp)).ok();
    let mfa_next = codex::response_next_url(mfa_val.as_ref(), &mfa_resp);
    if !mfa_next.is_empty() {
        *current = mfa_next;
    }
    info!(
        "[rebind] 登录 TOTP 验证通过，下一步 {}",
        codex::safe_url(current)
    );
    Ok(Some(factor_id))
}

pub(crate) async fn fresh_web_login(
    rc: &RegisterConfig,
    account: &Account,
    meta: &AccountMeta,
) -> Result<WebLoginSession> {
    // 后链路不再换新设备：2FA 换绑 / 邮箱换绑 / begin 重认证 / verify 后重登都在这里
    // 恢复账号持久化的注册画像（UA、语言、时区、屏幕、硬件、TLS/HTTP2 emulation），
    // Sentinel `p/t/so` 也由同一个 profile_from_fp 生成。老号无档案时首次懒生成并落库。
    // 保留外层原始代理模板/种子，下面每一轮仍可按 :wN 派生新 {sid}。
    let mut rc = rc.clone();
    if rc.fingerprint.is_none() && !rc.has_ua_override() {
        let mut gen_cfg = rc.clone();
        if let Some(proxy) = gen_cfg.proxy_for_account(gen_cfg.account_index) {
            gen_cfg.proxy = Some(proxy);
        }
        let prepared = super::prepare_account_fingerprint(gen_cfg, &account.email).await;
        rc.fingerprint = prepared.fingerprint;
        rc.fp_country = prepared.fp_country;
        rc = rc.with_fingerprint();
    }
    let account_id = super::store::Store::open(&rc.db_path)
        .ok()
        .and_then(|s| {
            s.init().ok()?;
            Some(s)
        })
        .and_then(|s| s.get_account_id_by_email(&account.email).ok().flatten())
        .unwrap_or(rc.account_index as i64);
    super::exit_guard::pin_account_proxy(&mut rc, account_id)
        .await
        .context("换绑登录：账号绑定出口校验失败")?;
    // 与 Codex OAuth / 资格检测保持一致：预热前先将账号持久 oai-did 种进 cookie jar，
    // 让首页/JSD/csrf 看到同一设备；若服务端在预热响应重发新值，以 cookie jar 最终值为准。
    let stable_did = super::stable_account_device_id(&account.cookies, &rc, account_id);
    // 若首个粘性代理出口在 warmup 阶段被 CF/WAF 403 拦死，轮换 {sid} 重建 client 再试（最多 3 个独立出口 IP）。
    const WARMUP_SID_ROUNDS: usize = 3;
    let mut last_warmup_err = None;
    let mut established = None;
    for sid_round in 0..WARMUP_SID_ROUNDS {
        let mut attempt_rc = rc.clone();
        if sid_round > 0 {
            attempt_rc.proxy_sid_seed = format!("{}:w{sid_round}", rc.proxy_sid_seed);
        }
        let proxy = attempt_rc
            .proxy_for_account(attempt_rc.account_index)
            .context("纯协议 Web 登录必须配置代理（禁止隐式直连）")?;
        let http = Arc::new(
            http::Client::build_with_emulation(
                &attempt_rc.user_agent,
                Some(&proxy),
                http::RetryPolicy { max_attempts: 3, base_delay_ms: 400, retry_on_429: true },
                attempt_rc.emulation_profile(),
            )
            .context("换绑登录：构建 HTTP client 失败")?
            .with_fingerprint_hints(attempt_rc.fingerprint.as_ref()),
        );
        let _ = http.restore_cookie_header(auth::CHATGPT_BASE, &format!("oai-did={stable_did}"));
        let probe = attempt_rc.auth_builder(&stable_did);
        match authorize::warmup(&http, &probe).await {
            Ok(warm) => {
                established = Some((http, warm, proxy));
                break;
            }
            Err(err) => {
                if sid_round + 1 < WARMUP_SID_ROUNDS {
                    warn!(
                        "[rebind] warmup 失败，切换新代理 {{sid}} 重试（第 {}/{WARMUP_SID_ROUNDS} 轮）: {err:#}",
                        sid_round + 2
                    );
                }
                last_warmup_err = Some(err);
            }
        }
    }
    let (http, warm, proxy) = match established {
        Some(triple) => triple,
        None => return Err(last_warmup_err.expect("warmup tried at least once")).context("换绑登录：warmup 失败"),
    };
    let source = sentinel::live_tiered_or_local_with_client(
        Arc::clone(&http),
        &rc.user_agent,
        &rc.accept_language,
        rc.fingerprint.as_ref(),
        Some(proxy.as_str()),
        warm.page_script_source.as_deref(),
        warm.build_id.as_deref(),
    );
    let did = if warm.device_id.is_empty() {
        stable_did
    } else {
        warm.device_id.clone()
    };
    let builder = rc.auth_builder(&did);
    let auth_url = authorize::fetch_existing_authorize_url(
        &http,
        &builder,
        &account.email,
        &warm.csrf_token,
        &did,
    )
    .await?;
    let init = authorize::auth_oauth_init(&http, &builder, &auth_url, &did).await?;

    let mut current = init.landing_url.clone();
    let mut stage_url = codex::safe_url(&current).to_ascii_lowercase();
    let mut factor_id = String::new();
    if !current.to_ascii_lowercase().contains("chatgpt.com") {
        builder.new_document_navigation();
        if let Some(rec) = source.recorder() {
            rec.record_focus_and_click(490.0, 340.0);
            rec.record_masked_typing(account.email.len().min(20));
            rec.record_focus_and_click(490.0, 420.0);
        }
        let st = source.token_async(codex::FLOW_PASSWORD_VERIFY, &did).await?;
        let referer = if stage_url.contains("auth.openai.com") {
            current.clone()
        } else {
            format!("{}/log-in", auth::AUTH_BASE)
        };
        let resp = http
            .execute(&builder.existing_login_continue(&account.email, &st, &referer))
            .await
            .context("换绑登录：authorize/continue 传输失败")?;
        let body = http::body_string(&resp);
        if resp.status != 200 {
            bail!("换绑登录：authorize/continue HTTP {}", resp.status);
        }
        let val = serde_json::from_str::<JsonValue>(&body).ok();
        let next = codex::response_next_url(val.as_ref(), &resp);
        if !next.is_empty() {
            current = next;
        }
        stage_url = codex::safe_url(&current).to_ascii_lowercase();
    }

    let mut wants_email_otp = stage_url.contains("email-verification") || stage_url.contains("email-otp");
    if stage_url.contains("password") || stage_url.contains("log-in") {
        if let Some(rec) = source.recorder() {
            rec.record_focus_and_click(490.0, 355.0);
            rec.record_masked_typing(account.password.len());
            rec.record_focus_and_click(490.0, 435.0);
        }
        let st = source.token_async(codex::FLOW_PASSWORD_VERIFY, &did).await?;
        let resp = http
            .execute(&builder.login_password_verify(&account.password, &st))
            .await
            .context("换绑登录：password/verify 传输失败")?;
        let body = http::body_string(&resp);
        if resp.status != 200 {
            bail!("换绑登录：password/verify HTTP {}", resp.status);
        }
        let val = serde_json::from_str::<JsonValue>(&body).ok();
        let next = codex::response_next_url(val.as_ref(), &resp);
        if !next.is_empty() {
            current = next;
        }
        stage_url = codex::safe_url(&current).to_ascii_lowercase();

        // 若响应要求 TOTP MFA 验证，用当前确认的 totp_secret 提交。
        if let Some(fid) = submit_rebind_totp_challenge(
            &http, &builder, source.as_ref(), account, &did, val.as_ref(), &mut current,
        ).await? {
            factor_id = fid;
        } else {
            if stage_url.contains("mfa") {
                bail!("换绑登录要求 MFA，但未能提取 TOTP factor_id");
            }
            wants_email_otp = stage_url.contains("email-verification")
                || stage_url.contains("email-otp")
                || (!stage_url.contains("workspace")
                    && !stage_url.contains("callback")
                    && page_type_of(val.as_ref()).contains("otp"));
        }
    }

    if wants_email_otp {
        let mut mail_src = mailbox::resolve_account_mailbox(&rc.db_path, meta, &account.email);
        if mail_src.is_none() {
            if let Some(url) = recovery::code_url_for(&rc, &account.email) {
                mail_src = mailbox::MailboxSource::Url(url);
            }
        }
        if !mail_src.is_usable_now(&rc.db_path) {
            bail!("{}: 换绑登录遇到邮箱二验，但账号无可用接码链接、Graph、IMAP 凭据或有效 Gmail 订单", mailbox::ERR_NO_MAILBOX);
        }
        let mail_proxy = rc
            .mailbox_proxy
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| crate::env_compat::var_trimmed("MAILBOX_PROXY"));
        let mail_http = http::Client::build_with_timeout(
            &rc.user_agent,
            mail_proxy.as_deref(),
            http::RetryPolicy { max_attempts: 2, base_delay_ms: 300, retry_on_429: true },
            None,
            http::DEFAULT_TIMEOUT_SECS,
        )
        .map(Arc::new)
        .unwrap_or_else(|_| Arc::clone(&http));
        let code = mailbox::poll_otp_with_db(
            &mail_http,
            &mail_src,
            &rc.db_path,
            &rc.user_agent,
            rc.sms_proxy.as_deref(),
            rc.mailbox_proxy.as_deref(),
            &account.email,
            rc.otp_max_wait_secs,
            rc.otp_poll_interval_secs,
            &[],
        )
        .await
        .context("换绑登录：等待邮箱验证码失败")?;
        builder.new_document_navigation();
        if let Some(rec) = source.recorder() {
            rec.record_focus_and_click(500.0, 385.0);
            rec.record_masked_typing(code.len());
            rec.record_focus_and_click(500.0, 460.0);
        }
        let st = source.token_async(sentinel::FLOW_EMAIL_OTP_VALIDATE, &did).await?;
        let resp = http
            .execute(&builder.verify_otp(&code, &st))
            .await
            .context("换绑登录：email-otp/validate 传输失败")?;
        if resp.status != 200 {
            bail!("换绑登录：email-otp/validate HTTP {}", resp.status);
        }
        let val = serde_json::from_str::<JsonValue>(http::body_string(&resp)).ok();
        let next = codex::response_next_url(val.as_ref(), &resp);
        if !next.is_empty() {
            current = next;
        }
        // 邮箱 OTP 通过后，真实账号常继续落到 mfa-challenge（TOTP）。
        // 与 password 分支共用同一提交逻辑，完成后才进入 complete_oauth 收尾。
        if let Some(fid) = submit_rebind_totp_challenge(
            &http, &builder, source.as_ref(), account, &did, val.as_ref(), &mut current,
        ).await? {
            factor_id = fid;
        } else {
            let stage_lower = codex::safe_url(&current).to_ascii_lowercase();
            if stage_lower.contains("mfa") {
                bail!("换绑登录：邮箱 OTP 通过后要求 MFA，但未能提取 TOTP factor_id");
            }
        }
    }

    let handoff = complete_oauth(&http, &builder, &current).await;
    if handoff.access_token.trim().is_empty() {
        bail!("换绑登录：未能获取新 Web access_token");
    }
    let cookie_header = http.cookie_header_for(auth::CHATGPT_BASE);
    let account_id = oauth_export::extract_claims(&handoff.access_token, "", 0).chatgpt_account_id;
    let client_version = super::email_rebind::client_version_for_metadata(warm.build_id.as_deref());
    let client_build = super::email_rebind::client_build_for_metadata(warm.build_number.as_deref());
    Ok(WebLoginSession {
        http,
        source,
        builder,
        device_id: did,
        handoff,
        cookie_header,
        account_id,
        factor_id,
        client_version,
        client_build,
    })
}

/// 刷新网页 AT 的结果（含新 Web AT 与合并后的 Session Cookie，供资格检测立即重试使用）。
#[derive(Clone)]
pub struct RefreshedWebToken {
    pub email: String,
    pub access_token: String,
    pub cookies: String,
    pub at_len: usize,
}

/// 纯协议 ChatGPT Web 登录刷新网页 AT 与 Session Cookie（免手机接码，不触发 Codex `add-phone`）。
/// 适用于未接码账号或原 AT 失效账号；成功写回 `accounts.access_token` 与 `accounts.cookies`，
/// 不修改 `phone_bindings`。
pub async fn refresh_web_token_once(
    base_cfg: &RegisterConfig,
    account_id: i64,
    run_id: &str,
) -> Result<RefreshedWebToken> {
    let (mut account, meta) = {
        let store = Store::open(&base_cfg.db_path)?;
        store.init()?;
        let Some((_id, acc)) = store.get_account_with_id(account_id)? else {
            bail!("账号 id={account_id} 不存在");
        };
        let meta = store.get_account_meta(&acc.email)?.unwrap_or_default();
        (acc, meta)
    };
    if account.password.trim().is_empty() {
        bail!("账号 {} 缺少密码，无法执行 Web 登录", account.email);
    }

    let mut rc = base_cfg.clone();
    rc.account_index = account_id.max(0) as usize;
    rc.proxy_sid_seed = format!("{run_id}:web{account_id}");
    let session = fresh_web_login(&rc, &account, &meta).await?;
    let merged_cookies = super::merge_cookie_headers(&[
        session.http.cookie_header_for(auth::AUTH_BASE),
        session.http.cookie_header_for(auth::CHATGPT_BASE),
    ]);
    let access_token = session.handoff.access_token.trim().to_string();
    if access_token.is_empty() {
        bail!("账号 {} Web 登录未返回 access_token", account.email);
    }
    let at_len = access_token.len();
    account.access_token = access_token.clone();
    if !merged_cookies.trim().is_empty() {
        account.cookies = merged_cookies.clone();
    }
    let cookies = account.cookies.clone();
    if account.status == "registered_no_token" {
        account.status = if account.totp_secret.trim().is_empty() {
            "registered_no_2fa".to_string()
        } else {
            "registered".to_string()
        };
    }
    account.updated_at = store::now_ts();
    let store = Store::open(&base_cfg.db_path)?;
    store.init()?;
    store.save_account(&account)?;
    info!(
        "[web_login] id={} {} 刷新网页 AT 成功（AT {} chars，已更新 Session Cookie，免接码）",
        account_id, account.email, at_len
    );
    Ok(RefreshedWebToken {
        email: account.email,
        access_token,
        cookies,
        at_len,
    })
}

async fn rebind_totp_atomic(
    db_path: &Path,
    account_id: i64,
    old_secret: &str,
    http: &http::Client,
    builder: &AuthRequestBuilder,
    access_token: &str,
    chatgpt_account_id: &str,
) -> Result<(usize, bool), (String, String)> {
    if let Some(age) = twofa::pwd_auth_age_secs(access_token, store::now_ts()) {
        if age > twofa::PWD_AUTH_WINDOW_SECS - PWD_AUTH_SAFETY_MARGIN_SECS {
            return Err((
                "pwd_auth_time_expired".to_string(),
                format!("登录凭证距今 {age}s（窗口 {}s），未改动任何 2FA", twofa::PWD_AUTH_WINDOW_SECS),
            ));
        }
    }

    let info_resp = http
        .execute(&twofa::mfa_info_ext_spec(builder, access_token, chatgpt_account_id))
        .await
        .map_err(|e| ("mfa_info_failed".to_string(), format!("读取 mfa_info 失败: {e:#}")))?;
    if info_resp.status != 200 {
        return Err(("mfa_info_failed".to_string(), format!("读取 mfa_info HTTP {}", info_resp.status)));
    }
    let info = twofa::parse_mfa_info(http::body_string(&info_resp))
        .map_err(|e| ("mfa_info_invalid".to_string(), format!("解析 mfa_info 失败: {e:#}")))?;
    let old_ids = twofa::totp_factor_ids(&info);

    for fid in &old_ids {
        let resp = http
            .execute(&twofa::disable_spec(builder, access_token, chatgpt_account_id, fid))
            .await
            .map_err(|e| ("disable_failed".to_string(), format!("卸载旧 2FA 因子失败: {e:#}")))?;
        if !resp.is_success() {
            return Err(("disable_failed".to_string(), format!("卸载旧 2FA 因子 HTTP {}", resp.status)));
        }
    }

    let enroll_resp = match http
        .execute(&twofa::enroll_settings_spec(builder, access_token, chatgpt_account_id))
        .await
    {
        Ok(r) if r.is_success() => r,
        Ok(r) => {
            if !old_ids.is_empty() {
                if let Ok(store) = Store::open(db_path) {
                    let _ = store.set_totp_rebind_status(account_id, "mfa_cleared");
                }
                return Err((
                    "mfa_cleared_enroll_failed".to_string(),
                    format!("旧 2FA 因子已移除，但 enroll HTTP {}（勿再用旧 2FA 重试）", r.status),
                ));
            }
            return Err(("enroll_failed".to_string(), format!("2FA enroll HTTP {}", r.status)));
        }
        Err(err) => {
            if !old_ids.is_empty() {
                if let Ok(store) = Store::open(db_path) {
                    let _ = store.set_totp_rebind_status(account_id, "mfa_cleared");
                }
                return Err((
                    "mfa_cleared_enroll_failed".to_string(),
                    format!("旧 2FA 因子已移除，但 enroll 传输失败: {err:#}"),
                ));
            }
            return Err(("enroll_failed".to_string(), format!("2FA enroll 传输失败: {err:#}")));
        }
    };

    let enroll_body = http::body_string(&enroll_resp);
    info!(
        "[rebind] 2FA 新因子已 enroll（secret={}B, session_id={}B），准备激活",
        twofa::parse_enroll(&enroll_body).map(|x| x.secret.len()).unwrap_or(0),
        twofa::parse_enroll(&enroll_body).map(|x| x.session_id.len()).unwrap_or(0),
    );
    let enrolled = twofa::parse_enroll(enroll_body).map_err(|e| {
        if !old_ids.is_empty() {
            if let Ok(store) = Store::open(db_path) {
                let _ = store.set_totp_rebind_status(account_id, "mfa_cleared");
            }
            ("mfa_cleared_enroll_failed".to_string(), format!("旧因子已移除但解析新秘钥失败: {e:#}"))
        } else {
            ("enroll_invalid".to_string(), format!("解析 enroll 响应失败: {e:#}"))
        }
    })?;

    // 关键保护：生成新密钥立刻持久化为 pending_totp_secret，绝不在激活失败时丢失！
    if let Ok(store) = Store::open(db_path) {
        let _ = store.save_pending_totp_secret(account_id, &enrolled.secret);
    }

    for attempt in 1..=3usize {
        let (code, _) = twofa::fresh_totp_code(&enrolled.secret)
            .await
            .map_err(|e| ("totp_gen_failed".to_string(), format!("生成新 TOTP 失败: {e:#}")))?;
        let act_res = http
            .execute(&twofa::activate_settings_spec(
                builder,
                access_token,
                chatgpt_account_id,
                &code,
                &enrolled.session_id,
            ))
            .await;
        match act_res {
            Ok(resp) => {
                let body = http::body_string(&resp);
                let val: JsonValue = serde_json::from_str(&body).unwrap_or(JsonValue::Null);
                let ok = resp.is_success()
                    && (val.get("success").and_then(|x| x.as_bool()) == Some(true)
                        || val.get("id").and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty())
                        || val.get("factor_id").and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty()));
                if ok {
                    if let Ok(store) = Store::open(db_path) {
                        let _ = store.commit_rebound_totp(account_id, old_secret, &enrolled.secret, store::now_ts());
                    }
                    info!("[rebind] 2FA 新因子激活成功（第 {attempt}/3 次）");
                    return Ok((old_ids.len(), false));
                }
                warn!(
                    "[rebind] 2FA 新因子激活未确认（第 {attempt}/3 次）：HTTP {} body={}",
                    resp.status,
                    body.chars().take(360).collect::<String>()
                );
            }
            Err(err) => warn!(
                "[rebind] 2FA 新因子激活传输失败（第 {attempt}/3 次）：{err:#}"
            ),
        }
        // 传输抖动或未明确返回时，反查 mfa_info 看是否已经落库新因子。
        if let Ok(check) = http
            .execute(&twofa::mfa_info_ext_spec(builder, access_token, chatgpt_account_id))
            .await
        {
            if check.is_success() {
                if let Ok(after) = twofa::parse_mfa_info(http::body_string(&check)) {
                    let after_ids = twofa::totp_factor_ids(&after);
                    warn!(
                        "[rebind] 激活后回查 mfa_info：mfa_enabled={} old_factors={} after_factors={}",
                        after.mfa_enabled, old_ids.len(), after_ids.len()
                    );
                    if after.mfa_enabled && after_ids.iter().any(|id| !old_ids.contains(id)) {
                        if let Ok(store) = Store::open(db_path) {
                            let _ = store.commit_rebound_totp(account_id, old_secret, &enrolled.secret, store::now_ts());
                        }
                        return Ok((old_ids.len(), true));
                    }
                }
            }
        }
        if attempt < 3 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    Err((
        "rebind_pending_activation".to_string(),
        "新 2FA 密钥已生成并保存至待激活字段，但 3 次激活未确认；已保留会话且未执行全设备登出".to_string(),
    ))
}

/// 单账号执行：换绑 2FA + 可选清对话/登出 + 真实状态检测原 OAuth 凭据并决定下一步动作。
pub async fn rebind_one_account(
    base_cfg: &RegisterConfig,
    account_id: i64,
    opts: &RebindOptions,
    run_id: &str,
) -> RebindOutcome {
    let (account, meta, binding) = {
        let Ok(store) = Store::open(&base_cfg.db_path) else {
            return RebindOutcome {
                account_id,
                error_code: "db_open_failed".into(),
                error: "打开数据库失败".into(),
                ..Default::default()
            };
        };
        let _ = store.init();
        let Ok(Some((_id, acc))) = store.get_account_with_id(account_id) else {
            return RebindOutcome {
                account_id,
                error_code: "account_not_found".into(),
                error: "账号不存在".into(),
                ..Default::default()
            };
        };
        let meta = store.get_account_meta(&acc.email).ok().flatten().unwrap_or_default();
        let binding = store.get_phone_binding(&acc.email).ok().flatten();
        (acc, meta, binding)
    };

    let mut out = RebindOutcome {
        account_id,
        email: account.email.clone(),
        next_action: "none".to_string(),
        ..Default::default()
    };

    if opts.rotate_secret && opts.only_unrebound && meta.totp_rebound_at > 0 {
        out.ok = true;
        out.skipped = "already_rebound".to_string();
        if opts.verify_oauth {
            let (st, refreshed, detail, next_act) = verify_or_refresh_oauth(
                base_cfg,
                account_id,
                &account.email,
                binding,
                false,
                run_id,
            )
            .await;
            persist_oauth_check(&base_cfg.db_path, account_id, &account.email, &st);
            out.oauth_state = st;
            out.oauth_refreshed = refreshed;
            out.oauth_detail = detail;
            out.next_action = next_act;
        }
        return out;
    }

    let need_web_login = opts.rotate_secret || opts.clear_chats || opts.logout_all;
    if need_web_login {
        let mut rc = base_cfg.clone();
        rc.account_index = account_id.max(0) as usize;
        rc.proxy_sid_seed = format!("{run_id}:rebind");
        let sess = match fresh_web_login(&rc, &account, &meta).await {
            Ok(v) => v,
            Err(err) => {
                out.error_code = "login_failed".to_string();
                out.error = format!("{err:#}").chars().take(240).collect();
                if let Ok(store) = Store::open(&base_cfg.db_path) {
                    let _ = store.set_totp_rebind_status(account_id, "failed");
                }
                return out;
            }
        };
        let http = sess.http;
        let builder = sess.builder;
        let access_token = sess.handoff.access_token;
        let chatgpt_account_id = sess.account_id;

        if opts.rotate_secret {
            match rebind_totp_atomic(
                &base_cfg.db_path,
                account_id,
                &account.totp_secret,
                &http,
                &builder,
                &access_token,
                &chatgpt_account_id,
            )
            .await
            {
                Ok((old_count, via_info)) => {
                    out.rebind_ok = true;
                    out.old_factor_count = old_count;
                    out.verified_via_mfa_info = via_info;
                    info!("[rebind] id={account_id} 2FA 换绑成功 old_factors={old_count} via_mfa_info={via_info}");
                }
                Err((code, msg)) => {
                    out.error_code = code;
                    out.error = msg;
                    return out;
                }
            }
        } else {
            out.skipped = "no_rotate".to_string();
        }

        if opts.clear_chats {
            if let Ok(r) = http
                .execute(&twofa::hide_all_conversations_spec(&builder, &access_token, &chatgpt_account_id))
                .await
            {
                out.conversations_cleared = r.is_success();
            }
        }
        if opts.logout_all {
            if let Ok(r) = http
                .execute(&twofa::logout_all_spec(&builder, &access_token, &chatgpt_account_id))
                .await
            {
                out.logged_out = r.is_success();
                if !r.is_success() {
                    warn!("[rebind] id={account_id} logout_all HTTP {}", r.status);
                }
            }
        }
    } else {
        out.skipped = "no_rotate".to_string();
    }

    out.ok = true;

    if opts.verify_oauth {
        let (st, refreshed, detail, next_act) = verify_or_refresh_oauth(
            base_cfg,
            account_id,
            &account.email,
            binding,
            out.logged_out,
            run_id,
        )
        .await;
        persist_oauth_check(&base_cfg.db_path, account_id, &account.email, &st);
        out.oauth_state = st;
        out.oauth_refreshed = refreshed;
        out.oauth_detail = detail;
        out.next_action = next_act;
    }

    out
}

fn persist_oauth_check(db_path: &Path, account_id: i64, email: &str, state: &str) {
    let now = store::now_ts();
    if let Ok(store) = Store::open(db_path) {
        let _ = store.init();
        let _ = store.update_oauth_check_status(account_id, state, now);
        if state == "invalid" {
            let _ = store.mark_phone_binding_oauth_expired(email, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_check_attempt_proxy_preserves_pinned_winning_seed_on_first_attempt_and_rotates_on_retry() {
        let mut cfg = RegisterConfig::default();
        cfg.proxy = Some("us.example.io:3010".to_string());
        cfg.proxy_sid_template = Some("u-region-{country}-sid-{sid}-t-30:p".to_string());
        cfg.fp_country = Some("US".to_string());
        cfg.proxy_sid_seed = "run-42:rt:gp2".to_string();

        let pinned = cfg.proxy_for_account(42).expect("pinned proxy");
        let a0 = oauth_check_attempt_proxy(&cfg, 42, 0).expect("attempt 0");
        let a1 = oauth_check_attempt_proxy(&cfg, 42, 1).expect("attempt 1");
        let a2 = oauth_check_attempt_proxy(&cfg, 42, 2).expect("attempt 2");

        assert_eq!(a0, pinned, "第 0 轮必须复用 pin_account_proxy 实测命中的 winning_seed");
        assert_ne!(a1, a0, "传输重试第 1 轮必须换新 sid");
        assert_ne!(a2, a0, "传输重试第 2 轮必须换新 sid");
        assert_ne!(a2, a1, "传输重试各轮 sid 必须互不相同");
    }
}

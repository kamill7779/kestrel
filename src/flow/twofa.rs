//! TOTP（RFC 6238）与 2FA enroll / activate 请求构造。
//!
//! 对齐 Python `协议/protocol_runtime/two_factor.py`：
//!   * `GET  https://chatgpt.com/backend-api/accounts/mfa_info`
//!   * `POST .../mfa/enroll`                  body `{"factor_type":"totp"}`
//!   * `POST .../mfa/user/activate_enrollment` body `{"code","factor_type","session_id"}`
//!
//! 线上实测（2026-12-18）：`mfa_info.factors.totp` 为因子数组，激活成功响应为
//! `{"success":true}`；两者均有对应的容错解析与单测。
//!
//! TOTP 实现与 Python 的 `hotp()` 完全一致：HMAC-SHA1 + base32 secret + 30s 步长。

use super::auth::AuthRequestBuilder;
use super::http::{Method, RequestSpec};
use super::SentinelToken;
use anyhow::{bail, Context, Result};
use base32::Alphabet;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha1::Sha1;

pub const MFA_BASE: &str = "https://chatgpt.com/backend-api/accounts";
pub const CHATGPT_BACKEND: &str = "https://chatgpt.com/backend-api";
pub const MFA_SECURITY_REFERER: &str = "https://chatgpt.com/#settings/Security";
pub const PWD_AUTH_WINDOW_SECS: i64 = 180;
pub const OTP_DIGITS: u32 = 6;
pub const OTP_PERIOD_SECS: u64 = 30;

// ─────────────────────────── TOTP ───────────────────────────

/// base32 secret → 原始字节（容忍空格/短横线/小写/无 padding）。
pub fn decode_secret(secret: &str) -> Result<Vec<u8>> {
    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if cleaned.is_empty() {
        bail!("TOTP secret 为空");
    }
    let padded = format!("{}{}", cleaned, "=".repeat((8 - cleaned.len() % 8) % 8));
    base32::decode(Alphabet::Rfc4648 { padding: true }, &padded)
        .or_else(|| base32::decode(Alphabet::Rfc4648 { padding: false }, &cleaned))
        .with_context(|| format!("TOTP secret 不是合法 base32: {secret}"))
}

/// RFC 4226 HOTP。
pub fn hotp(secret_b32: &str, counter: u64, digits: u32) -> Result<String> {
    let key = decode_secret(secret_b32)?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).context("HMAC-SHA1 初始化失败")?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    if digest.len() < 20 {
        bail!("HMAC-SHA1 输出长度异常: {}", digest.len());
    }
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let code = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10u32.pow(digits);
    Ok(format!("{:0width$}", code % modulo, width = digits as usize))
}

/// RFC 6238 TOTP（自定义时间点，便于用已知向量测试）。
pub fn totp_at(secret_b32: &str, unix_secs: u64, digits: u32, period_secs: u64) -> Result<String> {
    if period_secs == 0 {
        bail!("TOTP period 必须 > 0");
    }
    hotp(secret_b32, unix_secs / period_secs, digits)
}

/// 当前时间的 6 位 TOTP。
pub fn totp_now(secret_b32: &str) -> Result<String> {
    totp_at(secret_b32, now_secs(), OTP_DIGITS, OTP_PERIOD_SECS)
}

/// 校验验证码，允许 ±1 个时间窗（对齐 Python `verify_totp`）。
pub fn verify_totp_at(secret_b32: &str, code: &str, unix_secs: u64) -> Result<bool> {
    let counter = unix_secs / OTP_PERIOD_SECS;
    for delta in [-1i64, 0, 1] {
        let shifted = (counter as i64 + delta).max(0) as u64;
        if hotp(secret_b32, shifted, OTP_DIGITS)? == code {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 用当前时间校验。
pub fn verify_totp(secret_b32: &str, code: &str) -> Result<bool> {
    verify_totp_at(secret_b32, code, now_secs())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ─────────────────────────── 响应模型 ───────────────────────────

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Factor {
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct EnrollResponse {
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub factor: Option<Factor>,
}

impl EnrollResponse {
    pub fn factor_id(&self) -> &str {
        self.factor.as_ref().map(|f| f.id.as_str()).unwrap_or("")
    }
}

/// `GET mfa_info` 响应。
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MfaInfoResponse {
    #[serde(default)]
    pub mfa_enabled: bool,
    #[serde(default)]
    pub factors: Option<MfaFactors>,
}

/// `factors.totp` 在真实 `mfa_info` 响应里是**数组**（`[{"id":…}]`），
/// 旧版模型按单个对象声明，线上解析会失败。这里两种形态都兼容，
/// `null` / 缺省由外层的 `Option` 处理。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum TotpFactors {
    Many(Vec<Factor>),
    One(Factor),
}

impl TotpFactors {
    pub fn len(&self) -> usize {
        match self {
            Self::Many(list) => list.len(),
            Self::One(_) => 1,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MfaFactors {
    #[serde(default)]
    pub totp: Option<TotpFactors>,
}

/// `POST mfa/user/activate_enrollment` 响应：成功为 `{"success":true}`。
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct ActivateResponse {
    #[serde(default)]
    pub success: bool,
}

/// 解析激活响应；只有 `success == true` 才算激活成功。
pub fn parse_activate(body: &str) -> Result<ActivateResponse> {
    let parsed: ActivateResponse =
        serde_json::from_str(body).context("mfa/activate 响应不是合法 JSON")?;
    if !parsed.success {
        let shown: String = body.chars().take(300).collect();
        bail!("mfa activate 未确认成功（success != true）: {shown}");
    }
    Ok(parsed)
}

/// 解析 enroll 响应；`secret`/`session_id` 缺一即报错（与 Python 一致）。
pub fn parse_enroll(body: &str) -> Result<EnrollResponse> {
    let parsed: EnrollResponse =
        serde_json::from_str(body).context("mfa/enroll 响应不是合法 JSON")?;
    if parsed.secret.trim().is_empty() || parsed.session_id.trim().is_empty() {
        bail!("mfa/enroll 响应缺 secret/session_id");
    }
    Ok(parsed)
}

/// 解析 `mfa_info` 响应。
pub fn parse_mfa_info(body: &str) -> Result<MfaInfoResponse> {
    serde_json::from_str(body).context("mfa_info 响应不是合法 JSON")
}

/// 已经绑过 TOTP 就不要再 enroll（secret 取不回来）。
///
/// 必须同时满足 `mfa_enabled == true` 且 `factors.totp` 至少有一个因子；
/// 空数组 / `null` 都不算。
pub fn already_enrolled(info: &MfaInfoResponse) -> bool {
    info.mfa_enabled
        && info
            .factors
            .as_ref()
            .and_then(|f| f.totp.as_ref())
            .map(|t| !t.is_empty())
            .unwrap_or(false)
}

/// 提取 `mfa_info` 里全部非空 TOTP factor id（兼容数组与单对象）。
pub fn totp_factor_ids(info: &MfaInfoResponse) -> Vec<String> {
    let Some(totp) = info.factors.as_ref().and_then(|f| f.totp.as_ref()) else {
        return Vec::new();
    };
    match totp {
        TotpFactors::Many(list) => list
            .iter()
            .map(|f| f.id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect(),
        TotpFactors::One(f) => {
            let id = f.id.trim();
            if id.is_empty() { vec![] } else { vec![id.to_string()] }
        }
    }
}

/// 解码 JWT payload 中 `pwd_auth_time`（兼容秒与毫秒，缺失时回落 `iat`），返回距今秒数。
pub fn pwd_auth_age_secs(access_token: &str, now_unix: i64) -> Option<i64> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let seg = access_token.trim().split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(seg.trim_end_matches('=')).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let raw = val
        .get("pwd_auth_time")
        .or_else(|| val.get("iat"))
        .and_then(|v| v.as_f64())?;
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    let stamp_secs = if raw >= 1e12 { (raw / 1000.0) as i64 } else { raw as i64 };
    Some((now_unix - stamp_secs).max(0))
}

/// 获取安全的当前 TOTP 验证码：避开 30s 窗口最后 5s 与刚切窗的 1s（防本机时钟偏移）。
pub async fn fresh_totp_code(secret_b32: &str) -> Result<(String, u64)> {
    let now = now_secs();
    let rem = OTP_PERIOD_SECS - (now % OTP_PERIOD_SECS);
    if rem < 5 {
        tokio::time::sleep(std::time::Duration::from_secs(rem + 2)).await;
    } else if rem >= 29 {
        tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
    }
    let now2 = now_secs();
    let rem2 = OTP_PERIOD_SECS - (now2 % OTP_PERIOD_SECS);
    Ok((totp_at(secret_b32, now2, OTP_DIGITS, OTP_PERIOD_SECS)?, rem2))
}

// ─────────────────────────── 请求构造 ───────────────────────────

fn mfa_headers(
    builder: &AuthRequestBuilder,
    referer: &str,
    access_token: &str,
    with_body: bool,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("accept".to_string(), "application/json".to_string()),
        (
            "authorization".to_string(),
            format!("Bearer {access_token}"),
        ),
        ("referer".to_string(), referer.to_string()),
        (
            "accept-language".to_string(),
            builder.accept_language().to_string(),
        ),
    ];
    if with_body {
        headers.push(("origin".to_string(), "https://chatgpt.com".to_string()));
        headers.push(("content-type".to_string(), "application/json".to_string()));
    }
    builder.xhr_wire_headers(headers)
}

/// `GET /mfa_info`
pub fn mfa_info_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    _st: &SentinelToken,
) -> RequestSpec {
    let url = format!("{MFA_BASE}/mfa_info");
    RequestSpec {
        label: "2fa.mfa_info",
        method: Method::Get,
        url,
        headers: mfa_headers(builder, MFA_SECURITY_REFERER, access_token, false),
        body: None,
        raw_body: None,
    }
}

/// `POST /mfa/enroll`
pub fn enroll_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    _st: &SentinelToken,
) -> RequestSpec {
    let url = format!("{MFA_BASE}/mfa/enroll");
    RequestSpec::post_json(
        "2fa.enroll",
        url,
        Some(mfa_headers(builder, MFA_SECURITY_REFERER, access_token, true)),
        Some(json!({ "factor_type": "totp" })),
    )
}

fn mfa_headers_ext(
    builder: &AuthRequestBuilder,
    referer: &str,
    access_token: &str,
    account_id: &str,
    target_path: &str,
    with_body: bool,
) -> Vec<(String, String)> {
    let mut h = mfa_headers(builder, referer, access_token, with_body);
    h.push(("oai-device-id".to_string(), builder.device_id().to_string()));
    h.push(("x-openai-target-path".to_string(), target_path.to_string()));
    h.push(("x-openai-target-route".to_string(), target_path.to_string()));
    if !account_id.trim().is_empty() {
        h.push(("chatgpt-account-id".to_string(), account_id.trim().to_string()));
    }
    h
}

/// `GET /backend-api/accounts/mfa_info`（带 `ChatGPT-Account-ID` / `oai-device-id`）。
pub fn mfa_info_ext_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    account_id: &str,
) -> RequestSpec {
    let url = format!("{MFA_BASE}/mfa_info");
    RequestSpec {
        label: "2fa.mfa_info",
        method: Method::Get,
        url,
        headers: mfa_headers_ext(
            builder,
            MFA_SECURITY_REFERER,
            access_token,
            account_id,
            "/backend-api/accounts/mfa_info",
            false,
        ),
        body: None,
        raw_body: None,
    }
}

/// `POST /backend-api/accounts/mfa/user/disable_in_house`（卸载旧 TOTP 因子）。
pub fn disable_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    account_id: &str,
    factor_id: &str,
) -> RequestSpec {
    RequestSpec::post_json(
        "2fa.disable",
        format!("{MFA_BASE}/mfa/user/disable_in_house"),
        Some(mfa_headers_ext(
            builder,
            MFA_SECURITY_REFERER,
            access_token,
            account_id,
            "/backend-api/accounts/mfa/user/disable_in_house",
            true,
        )),
        Some(json!({ "factor_id": factor_id })),
    )
}

/// `POST /backend-api/accounts/mfa/enroll`（`source: "settings"`，对齐 `gpt-2fa-porter`）。
pub fn enroll_settings_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    account_id: &str,
) -> RequestSpec {
    RequestSpec::post_json(
        "2fa.enroll_settings",
        format!("{MFA_BASE}/mfa/enroll"),
        Some(mfa_headers_ext(
            builder,
            MFA_SECURITY_REFERER,
            access_token,
            account_id,
            "/backend-api/accounts/mfa/enroll",
            true,
        )),
        Some(json!({ "factor_type": "totp", "source": "settings" })),
    )
}

/// `POST /backend-api/accounts/mfa/user/activate_enrollment`（换绑新因子激活）。
///
/// 严格对齐已实跑成功的 `gpt-2fa-porter-rotate-switch` 的 `BackendClient.headers()`
/// 与 `activate_totp()`：浏览器同源头（`oai-language` / `sec-fetch-*`）、
/// target path/route 使用通用的 `/backend-api/`，body 保留 `source: "settings"`。
/// 2026-12-19 真实换绑中，fffc1a6 的调用处把 (account_id, code, session_id) 顺序传错，
/// 导致把 6 位验证码当账号 ID、把 session_id 当验证码、把账号 UUID 当 session_id；
/// 服务端以 HTTP 400 `invalid_request` 拒绝且 mfa_info 确认未激活。修正传参后，
/// 激活请求头也统一为参考项目已实跑成功的浏览器同源形状，不再使用具体激活路径 target 头。
pub fn activate_settings_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    account_id: &str,
    code: &str,
    session_id: &str,
) -> RequestSpec {
    let url = format!("{MFA_BASE}/mfa/user/activate_enrollment");
    let mut headers = vec![
        ("authorization".to_string(), format!("Bearer {access_token}")),
        ("content-type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "*/*".to_string()),
        ("origin".to_string(), "https://chatgpt.com".to_string()),
        ("referer".to_string(), MFA_SECURITY_REFERER.to_string()),
        ("oai-device-id".to_string(), builder.device_id().to_string()),
        ("oai-language".to_string(), builder.primary_language().to_string()),
        ("sec-fetch-site".to_string(), "same-origin".to_string()),
        ("sec-fetch-mode".to_string(), "cors".to_string()),
        ("sec-fetch-dest".to_string(), "empty".to_string()),
        ("x-openai-target-path".to_string(), "/backend-api/".to_string()),
        ("x-openai-target-route".to_string(), "/backend-api/".to_string()),
    ];
    if !account_id.trim().is_empty() {
        headers.push(("ChatGPT-Account-ID".to_string(), account_id.trim().to_string()));
    }
    let headers = builder.xhr_wire_headers(headers);
    RequestSpec::post_json(
        "2fa.activate_settings",
        url,
        Some(headers),
        Some(json!({
            "factor_type": "totp",
            "session_id": session_id,
            "code": code,
            "source": "settings",
        })),
    )
}

/// `PATCH /backend-api/conversations`（批量隐藏对话）。
pub fn hide_all_conversations_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    account_id: &str,
) -> RequestSpec {
    RequestSpec {
        label: "ops.hide_conversations",
        method: Method::Patch,
        url: format!("{CHATGPT_BACKEND}/conversations"),
        headers: mfa_headers_ext(
            builder,
            "https://chatgpt.com/",
            access_token,
            account_id,
            "/backend-api/conversations",
            true,
        ),
        body: Some(json!({ "is_visible": false })),
        raw_body: None,
    }
}

/// `POST /backend-api/accounts/logout_all`（全设备登出）。
pub fn logout_all_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    account_id: &str,
) -> RequestSpec {
    RequestSpec::post_json(
        "ops.logout_all",
        format!("{MFA_BASE}/logout_all"),
        Some(mfa_headers_ext(
            builder,
            MFA_SECURITY_REFERER,
            access_token,
            account_id,
            "/backend-api/accounts/logout_all",
            true,
        )),
        Some(json!({})),
    )
}

/// `POST /mfa/user/activate_enrollment`
pub fn activate_spec(
    builder: &AuthRequestBuilder,
    access_token: &str,
    code: &str,
    session_id: &str,
    _st: &SentinelToken,
) -> RequestSpec {
    let url = format!("{MFA_BASE}/mfa/user/activate_enrollment");
    RequestSpec::post_json(
        "2fa.activate",
        url,
        Some(mfa_headers(builder, MFA_SECURITY_REFERER, access_token, true)),
        Some(json!({
            "code": code,
            "factor_type": "totp",
            "session_id": session_id,
        })),
    )
}

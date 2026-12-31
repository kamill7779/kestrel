//! AT（Access Token）测活模块（参考 Go 版 `internal/accounts/health/probe.go` + `payload.go`）。
//!
//! * 接口：`GET {origin}/backend-api/accounts/check/v4-2023-04-27?timezone_offset_min=...`
//! * 先做本地 JWT `exp` 预检（剩 `< 30s` 直接标 `token_expired`，不打网络）；
//! * 只重试传输层错误（最多 3 次，250ms / 750ms）；HTTP 响应一律终局不重试；
//! * Cloudflare 403/HTML 挑战绝不误判为死号（保持 `unchecked` / `health_network_challenge`）。

use super::http::{self, RequestSpec};
use super::oauth_export;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::time::Duration;

pub const DEFAULT_CHATGPT_ORIGIN: &str = "https://chatgpt.com";
pub const ACCOUNTS_CHECK_PATH: &str = "/backend-api/accounts/check/v4-2023-04-27";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResult {
    /// `alive` / `failed` / `unchecked`
    pub health_status: String,
    pub plan_type: String,
    /// `eligible` / `ineligible` / `unknown`
    pub trial_eligibility: String,
    pub health_error: String,
    pub http_status: u16,
    pub token_source: String,
    pub checked_at: i64,
}

fn prefer_plan(plan: &str, candidate: &str) -> String {
    if plan.is_empty() || candidate == "team" || (plan == "free" && !candidate.is_empty()) {
        candidate.to_string()
    } else {
        plan.to_string()
    }
}

fn parse_accounts_response(raw: &str, token_claims: &oauth_export::OAuthClaims) -> Option<(String, String)> {
    let payload: JsonValue = serde_json::from_str(raw.trim()).ok()?;
    let accounts = payload.get("accounts")?.as_object()?;
    if accounts.is_empty() {
        return None;
    }

    let mut observed_plan = String::new();
    let mut claimed_item: Option<&JsonValue> = None;
    let mut default_item: Option<&JsonValue> = None;
    let mut first_item: Option<&JsonValue> = None;

    for (key, item) in accounts {
        let Some(obj) = item.as_object() else { continue };
        let acct_plan = obj
            .get("account")
            .and_then(|x| x.get("plan_type"))
            .and_then(|x| x.as_str())
            .map(oauth_export::normalize_plan)
            .unwrap_or_default();
        let ent_plan = obj
            .get("entitlement")
            .and_then(|x| x.get("subscription_plan"))
            .and_then(|x| x.as_str())
            .map(oauth_export::normalize_plan)
            .unwrap_or_default();
        let wp = prefer_plan(&acct_plan, &ent_plan);
        observed_plan = prefer_plan(&observed_plan, &wp);

        if !token_claims.chatgpt_account_id.is_empty() && key == &token_claims.chatgpt_account_id {
            claimed_item = Some(item);
        }
        if key == "default" {
            default_item = Some(item);
        } else if first_item.is_none() {
            first_item = Some(item);
        }
    }

    let selected = claimed_item.or(default_item).or(first_item)?;
    let sel_acct_plan = selected
        .get("account")
        .and_then(|x| x.get("plan_type"))
        .and_then(|x| x.as_str())
        .map(oauth_export::normalize_plan)
        .unwrap_or_default();
    let sel_ent_plan = selected
        .get("entitlement")
        .and_then(|x| x.get("subscription_plan"))
        .and_then(|x| x.as_str())
        .map(oauth_export::normalize_plan)
        .unwrap_or_default();
    let sel_plan = prefer_plan(&sel_acct_plan, &sel_ent_plan);
    let mut plan = prefer_plan(&sel_plan, &observed_plan);
    if plan.is_empty() {
        plan = token_claims.plan_type.clone();
    }
    if plan.is_empty() {
        plan = "free".to_string();
    }

    if plan != "free" {
        return Some((plan, "unknown".to_string()));
    }

    let mut eligible = false;
    if let Some(promos) = selected.get("eligible_promo_campaigns").and_then(|x| x.as_object()) {
        for (key, val) in promos {
            let key_low = key.to_ascii_lowercase();
            let cid = val
                .get("id")
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let present = val.as_bool() == Some(true) || val.as_object().is_some_and(|m| !m.is_empty());
            if present
                && (cid == "team-1-month-free"
                    || key_low == "team-1-month-free"
                    || key_low == "plus"
                    || key_low == "go"
                    || cid.starts_with("go-")
                    || key_low.starts_with("go-"))
            {
                eligible = true;
                break;
            }
        }
    }
    Some((plan, if eligible { "eligible" } else { "ineligible" }.to_string()))
}

/// 将传输层错误归类为不含敏感信息的短错误码，避免把代理 URL/凭据写入库或日志。
pub fn classify_transport_error(err: &anyhow::Error) -> &'static str {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("timeout") || msg.contains("timed out") || msg.contains("deadline") {
        "health_transport_timeout"
    } else if msg.contains("tls") || msg.contains("ssl") || msg.contains("handshake") || msg.contains("certificate") {
        "health_transport_tls"
    } else if msg.contains("proxy") || msg.contains("tunnel") || msg.contains("407") || msg.contains("502") || msg.contains("503") || msg.contains("bad gateway") {
        "health_transport_proxy"
    } else if msg.contains("connect")
        || msg.contains("refused")
        || msg.contains("reset")
        || msg.contains("closed")
        || msg.contains("broken pipe")
        || msg.contains("eof")
        || msg.contains("dns")
        || msg.contains("resolve")
    {
        "health_transport_connect"
    } else {
        "health_transport_failed"
    }
}

/// 单次探测单个账号 AT 存活状态、套餐与试用资格（不做传输层重试，供上层按需切换代理 `{sid}` 重试）。
#[allow(clippy::too_many_arguments)]
pub async fn probe_access_token_once(
    http: &http::Client,
    origin: &str,
    token: &str,
    token_source: &str,
    user_agent: &str,
    accept_language: &str,
    tz_offset_min: i32,
    now_unix: i64,
) -> HealthResult {
    probe_access_token_once_with_headers(
        http,
        origin,
        token,
        token_source,
        user_agent,
        accept_language,
        tz_offset_min,
        now_unix,
        &[],
    )
    .await
}

/// 同 [`probe_access_token_once`]，可附加调用上下文头（例如注册末段热测活必须带上
/// 与当前浏览器会话一致的 `oai-device-id` / `oai-client-version` / `oai-session-id`）。
/// 冷 Bearer 测活传空切片，保持原有线上形态。
#[allow(clippy::too_many_arguments)]
pub async fn probe_access_token_once_with_headers(
    http: &http::Client,
    origin: &str,
    token: &str,
    token_source: &str,
    user_agent: &str,
    accept_language: &str,
    tz_offset_min: i32,
    now_unix: i64,
    extra_headers: &[(String, String)],
) -> HealthResult {
    let token = token.trim();
    let claims = oauth_export::extract_claims(token, "", 0);
    let mut res = HealthResult {
        health_status: "unchecked".to_string(),
        plan_type: claims.plan_type.clone(),
        trial_eligibility: "unknown".to_string(),
        health_error: String::new(),
        http_status: 0,
        token_source: token_source.to_string(),
        checked_at: now_unix,
    };

    if token.is_empty() {
        res.health_error = "missing_access_token".to_string();
        return res;
    }
    if claims.exp_unix > 0 && claims.exp_unix <= now_unix + 30 {
        res.health_error = "token_expired".to_string();
        return res;
    }

    let origin = origin.trim().trim_end_matches('/');
    let url = format!("{origin}{ACCOUNTS_CHECK_PATH}?timezone_offset_min={tz_offset_min}");
    let oai_lang = accept_language
        .split(',')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("en-US");

    // 同源只读 GET 不发 Origin（真实 Chrome 只在 POST/跨源 CORS 发 Origin）。
    let mut headers = vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        ("user-agent".to_string(), user_agent.to_string()),
        ("accept-language".to_string(), accept_language.to_string()),
        ("oai-language".to_string(), oai_lang.to_string()),
        ("accept".to_string(), "application/json,text/plain,*/*".to_string()),
        ("referer".to_string(), "https://chatgpt.com/".to_string()),
        ("x-openai-target-path".to_string(), ACCOUNTS_CHECK_PATH.to_string()),
        ("x-openai-target-route".to_string(), "/backend-api/accounts/check/{version}".to_string()),
    ];
    if !claims.chatgpt_account_id.is_empty() {
        headers.push(("chatgpt-account-id".to_string(), claims.chatgpt_account_id.clone()));
    }
    for (name, value) in extra_headers {
        if !name.trim().is_empty() && !value.trim().is_empty() {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    // 账号级 XHR：显式带同 UA 的 client hints 与 CORS fetch metadata；不再由 wreq
    // 注入 macOS 平台值或 navigate/document/sec-fetch-user/upgrade。
    let headers = http::xhr_wire_headers(headers, user_agent, accept_language);

    let spec = RequestSpec {
        label: "health.accounts_check",
        method: http::Method::Get,
        url,
        headers,
        body: None,
        raw_body: None,
    };

    let resp = match http.execute(&spec).await {
        Ok(r) => r,
        Err(err) => {
            res.health_error = classify_transport_error(&err).to_string();
            return res;
        }
    };
    let raw = http::body_string(&resp);
    res.http_status = resp.status;
    res.checked_at = super::store::now_ts();

    if resp.status == 200 {
        let Some((plan, trial)) = parse_accounts_response(raw, &claims) else {
            res.health_error = "health_response_invalid".to_string();
            return res;
        };
        res.health_status = "alive".to_string();
        res.plan_type = plan;
        res.trial_eligibility = trial;
        res.health_error.clear();
        return res;
    }

    let body_low = raw.to_ascii_lowercase();
    let cf_mitigated = resp
        .header("cf-mitigated")
        .map(|s| s.to_ascii_lowercase().contains("challenge"))
        .unwrap_or(false);
    let is_html = resp
        .header("content-type")
        .map(|s| s.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false);
    let is_challenge = resp.status == 403
        && (cf_mitigated
            || is_html
            || body_low.contains("cloudflare")
            || body_low.contains("just a moment")
            || body_low.contains("cf-mitigated"));

    let parsed: JsonValue = serde_json::from_str(raw.trim()).unwrap_or(JsonValue::Null);
    let code = parsed
        .get("error")
        .and_then(|e| e.get("code"))
        .or_else(|| parsed.get("detail").and_then(|d| d.get("code")))
        .or_else(|| parsed.get("code"))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if is_challenge {
        res.health_error = "health_network_challenge".to_string();
    } else if (resp.status == 401 || resp.status == 403)
        && matches!(code.as_str(), "account_deactivated" | "account_deleted")
    {
        res.health_status = "failed".to_string();
        res.health_error = code;
    } else if resp.status == 401
        || (body_low.contains("token")
            && (body_low.contains("invalid")
                || body_low.contains("expired")
                || body_low.contains("revoked")))
    {
        res.health_error = "token_invalid".to_string();
    } else {
        res.health_error = format!("health_http_{}", resp.status);
    }
    res
}

/// 探测单个账号 AT 存活状态（同一 client 内仅重试传输层错误，最多 3 次）。
#[allow(clippy::too_many_arguments)]
pub async fn probe_access_token(
    http: &http::Client,
    origin: &str,
    token: &str,
    token_source: &str,
    user_agent: &str,
    accept_language: &str,
    tz_offset_min: i32,
    now_unix: i64,
) -> HealthResult {
    let delays_ms = [0u64, 250, 750];
    let mut last = HealthResult::default();
    for (idx, delay) in delays_ms.iter().enumerate() {
        if *delay > 0 {
            tokio::time::sleep(Duration::from_millis(*delay)).await;
        }
        last = probe_access_token_once(
            http,
            origin,
            token,
            token_source,
            user_agent,
            accept_language,
            tz_offset_min,
            now_unix,
        )
        .await;
        if !last.health_error.starts_with("health_transport_") || idx + 1 >= delays_ms.len() {
            return last;
        }
    }
    last
}

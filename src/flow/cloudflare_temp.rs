//! Cloudflare Temp Email 动态邮箱通道（如 `temp-mail-api.example.com`）。
//!
//! 协议（兼容 Cloudflare Temp Email Worker v1.x 公共/站密模式）：
//! - 站点鉴权：若配置了 `secret_ref`（推荐 `env:KESTREL_CFTEMP_CUSTOM_AUTH`，兼容 `SENTINEL_*`），
//!   在建箱、读信和 `/open_api/settings` 探活请求中统一附带 `x-custom-auth` 请求头。
//! - 建箱：`POST {base_url}/api/new_address`，JSON Body
//!   `{"enablePrefix": ..., "enableRandomSubdomain": ..., "name": "<rand>", "domain": "<domain>"}`，
//!   返回 `{"address": "...", "jwt": "..."}`。
//! - 持久化与复用：建箱后立即以 `mailbox_kind = "url"`、`mailbox_ref = "{base_url}/?jwt={jwt}"`
//!   写入 `email_pool`（`status = "leased"`），使注册、OAuth、找回、2FA/邮箱换绑与导出链路
//!   全部原样复用，且每次轮询都会自动按 origin 注入 `x-custom-auth`。

use super::http::{self, RequestSpec};
use super::{registry, store};
use anyhow::{bail, Context, Result};
use rand::Rng;
use serde::Serialize;
use serde_json::{json, Value as JsonValue};
use std::path::Path;

pub const PROVIDER_ID: &str = "cloudflare_temp";
pub const ERR_CFTEMP_AUTH_FAILED: &str = "CFTEMP_AUTH_FAILED";
pub const DEFAULT_BASE_URL: &str = "https://temp-mail-api.example.com";
pub const DEFAULT_PUBLIC_BASE_URL: &str = "https://example.com";
pub const PUBLIC_BASE_URL_ENV: &str = "KESTREL_MAIL_PUBLIC_BASE_URL";
pub const DEFAULT_GROUP_NAME: &str = "cloudflare_temp";
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 3;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 20;

/// 返回对外可分享收件短链的基地址（默认 `https://example.com`，
/// 可通过 `KESTREL_MAIL_PUBLIC_BASE_URL` / `SENTINEL_MAIL_PUBLIC_BASE_URL` 覆盖）。
pub fn public_mail_base_url() -> String {
    crate::env_compat::var_trimmed("MAIL_PUBLIC_BASE_URL")
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        .unwrap_or_else(|| DEFAULT_PUBLIC_BASE_URL.to_string())
}

pub fn format_pickup_url(token: &str) -> String {
    format!("{}/v1/email/{}", public_mail_base_url(), token.trim())
}

/// 判断邮箱链接是否包含 Cloudflare Temp JWT（需服务端代持 `x-custom-auth` 代理收件）。
pub fn needs_pickup_proxy(mailbox_kind: &str, mailbox_ref: &str) -> bool {
    mailbox_kind.trim().eq_ignore_ascii_case("url")
        && mailbox_ref.to_ascii_lowercase().contains("jwt=")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareTempConfig {
    pub provider_config_id: String,
    pub base_url: String,
    pub domain: String,
    pub enable_prefix: bool,
    pub enable_random_subdomain: bool,
    pub custom_auth: String,
    pub poll_interval_secs: u64,
    pub request_timeout_secs: u64,
    pub group_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloudflareTempSettings {
    pub version: String,
    pub domains: Vec<String>,
    pub enable_address_expiry: bool,
    pub enable_user_create_email: bool,
}

/// 规整 Cloudflare Temp Worker 基地址（保留可选路径前缀，去掉 query/fragment 与末尾 `/`）。
pub fn normalize_base_url(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        s = DEFAULT_BASE_URL.to_string();
    }
    if !s.contains("://") {
        s = format!("https://{s}");
    }
    let Some((scheme_raw, rest_full)) = s.split_once("://") else {
        bail!("Cloudflare Temp Base URL 无效: {raw}");
    };
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        bail!("Cloudflare Temp Base URL 仅支持 http/https: {raw}");
    }
    let no_frag = rest_full.split('#').next().unwrap_or(rest_full);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let (authority_raw, path_raw) = match no_query.find('/') {
        Some(idx) => (&no_query[..idx], &no_query[idx..]),
        None => (no_query, ""),
    };
    let authority = authority_raw.trim().trim_end_matches('/');
    if authority.is_empty() {
        bail!("Cloudflare Temp Base URL 缺少主机名: {raw}");
    }
    let path = path_raw.trim_end_matches('/');
    Ok(format!("{scheme}://{authority}{path}"))
}

/// 提取小写化的 `scheme://authority`（仅支持 `http`/`https`）。
pub fn url_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return None;
    };
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let authority = no_query.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{}", authority.to_ascii_lowercase()))
}

fn json_str(v: &JsonValue, keys: &[&str]) -> String {
    for k in keys {
        if let Some(val) = v.get(*k) {
            match val {
                JsonValue::String(s) if !s.trim().is_empty() => return s.trim().to_string(),
                JsonValue::Number(n) => return n.to_string(),
                _ => {}
            }
        }
    }
    String::new()
}

fn json_bool(v: &JsonValue, keys: &[&str], default: bool) -> bool {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if let Some(b) = val.as_bool() {
                return b;
            }
            if let Some(s) = val.as_str() {
                let low = s.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "1" | "true" | "yes" | "on" | "enabled") {
                    return true;
                }
                if matches!(low.as_str(), "0" | "false" | "no" | "off" | "disabled") {
                    return false;
                }
            }
        }
    }
    default
}

fn json_u64_clamped(v: &JsonValue, keys: &[&str], low: u64, high: u64, default: u64) -> u64 {
    for k in keys {
        if let Some(val) = v.get(*k) {
            let parsed = val
                .as_u64()
                .or_else(|| val.as_i64().and_then(|n| u64::try_from(n).ok()))
                .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()));
            if let Some(n) = parsed {
                return n.clamp(low, high);
            }
        }
    }
    default
}

impl CloudflareTempConfig {
    pub fn from_provider_row(row: &store::ProviderConfigRow) -> Result<Self> {
        if row.kind != "email" || row.vendor_id != PROVIDER_ID {
            bail!("供应商配置 {} 不是 Cloudflare Temp 邮箱通道", row.id);
        }
        let custom_auth = if row.secret_ref.trim().is_empty() {
            String::new()
        } else {
            registry::resolve_secret_ref(&row.secret_ref)
                .context("解析 Cloudflare Temp 站点口令失败")?
        };
        let settings: JsonValue =
            serde_json::from_str(&row.settings_json).unwrap_or_else(|_| json!({}));
        let base_url = normalize_base_url(&json_str(&settings, &["base_url", "baseUrl", "endpoint"]))?;
        let domain = json_str(&settings, &["domain", "default_domain"])
            .trim_start_matches('@')
            .to_ascii_lowercase();
        if domain.is_empty() {
            bail!("Cloudflare Temp 通道 {} 缺少域名配置 (domain)", row.id);
        }
        let group_name = {
            let g = json_str(&settings, &["group_name", "groupName"]);
            if g.is_empty() { DEFAULT_GROUP_NAME.to_string() } else { g }
        };
        Ok(Self {
            provider_config_id: row.id.clone(),
            base_url,
            domain,
            enable_prefix: json_bool(&settings, &["enable_prefix", "enablePrefix"], true),
            enable_random_subdomain: json_bool(
                &settings,
                &["enable_random_subdomain", "enableRandomSubdomain"],
                false,
            ),
            custom_auth,
            poll_interval_secs: json_u64_clamped(
                &settings,
                &["poll_interval_secs", "pollIntervalSecs"],
                1,
                30,
                DEFAULT_POLL_INTERVAL_SECS,
            ),
            request_timeout_secs: json_u64_clamped(
                &settings,
                &["request_timeout_secs", "requestTimeoutSecs"],
                5,
                60,
                DEFAULT_REQUEST_TIMEOUT_SECS,
            ),
            group_name,
        })
    }

    pub fn auth_headers(&self) -> Vec<(String, String)> {
        if self.custom_auth.trim().is_empty() {
            Vec::new()
        } else {
            vec![("x-custom-auth".to_string(), self.custom_auth.trim().to_string())]
        }
    }
}

/// 按指定 ID 或优先级加载已启用的 Cloudflare Temp 通道配置。
pub fn load_config_for_provider(
    db_path: &Path,
    provider_id: Option<&str>,
) -> Result<CloudflareTempConfig> {
    let store = store::Store::open(db_path)?;
    store.init()?;
    let target_id = provider_id.map(str::trim).filter(|s| !s.is_empty());
    let row = if let Some(id) = target_id {
        store
            .get_provider_config(id)?
            .filter(|r| r.kind == "email" && r.vendor_id == PROVIDER_ID)
            .with_context(|| format!("未找到 Cloudflare Temp 通道配置：{id}"))?
    } else {
        store
            .list_provider_configs(Some("email"))?
            .into_iter()
            .find(|r| r.vendor_id == PROVIDER_ID && r.enabled)
            .context("未找到已启用的 Cloudflare Temp 邮箱通道，请先在「邮箱池」中配置并启用")?
    };
    CloudflareTempConfig::from_provider_row(&row)
}

/// 为包含 `jwt=` 的取码链接按 origin 查找已启用的 Cloudflare Temp 站点口令请求头。
/// 非 JWT 链接直接返回空集合，零 SQLite 开销。
pub fn custom_auth_headers_for_url(db_path: &Path, target_url: &str) -> Vec<(String, String)> {
    if !target_url.to_ascii_lowercase().contains("jwt=") {
        return Vec::new();
    }
    let Some(target_origin) = url_origin(target_url) else {
        return Vec::new();
    };
    let Ok(store) = store::Store::open(db_path) else {
        return Vec::new();
    };
    let Ok(rows) = store.list_provider_configs(Some("email")) else {
        return Vec::new();
    };
    for row in rows {
        if !row.enabled || row.vendor_id != PROVIDER_ID {
            continue;
        }
        let Ok(cfg) = CloudflareTempConfig::from_provider_row(&row) else {
            continue;
        };
        if url_origin(&cfg.base_url).as_deref() == Some(target_origin.as_str()) {
            return cfg.auth_headers();
        }
    }
    Vec::new()
}

/// 构建访问 Cloudflare Temp Worker 的 HTTP 客户端（默认直连，若配置了 `sms_proxy` / `mailbox_proxy` 则复用）。
pub fn build_http(
    cfg: &CloudflareTempConfig,
    user_agent: &str,
    sms_proxy: Option<&str>,
    mailbox_proxy: Option<&str>,
) -> Result<http::Client> {
    let proxy = super::smsbower_gmail::resolve_gmail_proxy(sms_proxy, mailbox_proxy);
    http::Client::build_with_timeout(
        user_agent,
        proxy.as_deref(),
        http::RetryPolicy {
            max_attempts: 2,
            base_delay_ms: 300,
            retry_on_429: true,
        },
        None,
        cfg.request_timeout_secs,
    )
    .context("构建 Cloudflare Temp HTTP 客户端失败")
}

fn random_local_name() -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(10..=12);
    let mut out = String::with_capacity(len);
    out.push(LETTERS[rng.gen_range(0..LETTERS.len())] as char);
    for _ in 1..len {
        out.push(ALNUM[rng.gen_range(0..ALNUM.len())] as char);
    }
    out
}

fn build_new_address_body(cfg: &CloudflareTempConfig, name: &str) -> JsonValue {
    json!({
        "enablePrefix": cfg.enable_prefix,
        "enableRandomSubdomain": cfg.enable_random_subdomain,
        "name": name,
        "domain": cfg.domain,
    })
}

fn parse_settings_response(body: &str) -> Result<CloudflareTempSettings> {
    let parsed: JsonValue =
        serde_json::from_str(body.trim()).context("Cloudflare Temp settings 响应不是有效 JSON")?;
    let root = parsed.get("data").filter(|v| v.is_object()).unwrap_or(&parsed);
    let mut domains = Vec::new();
    for key in ["domains", "defaultDomains"] {
        if let Some(arr) = root.get(key).and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if !domains.iter().any(|d: &String| d.eq_ignore_ascii_case(s)) {
                        domains.push(s.to_string());
                    }
                }
            }
        }
    }
    Ok(CloudflareTempSettings {
        version: json_str(root, &["version"]),
        domains,
        enable_address_expiry: json_bool(root, &["enableAddressExpiry"], false),
        enable_user_create_email: json_bool(root, &["enableUserCreateEmail"], true),
    })
}

fn parse_new_address_response(base_url: &str, body: &str) -> Result<(String, String)> {
    let parsed: JsonValue =
        serde_json::from_str(body.trim()).context("Cloudflare Temp new_address 响应不是有效 JSON")?;
    let root = parsed.get("data").filter(|v| v.is_object()).unwrap_or(&parsed);
    let address = json_str(root, &["address", "email"]).to_ascii_lowercase();
    let jwt = json_str(root, &["jwt", "token"]);
    if address.is_empty() || !address.contains('@') {
        bail!(
            "Cloudflare Temp new_address 未返回有效邮箱地址：{}",
            body.chars().take(200).collect::<String>()
        );
    }
    if jwt.is_empty() {
        bail!(
            "Cloudflare Temp new_address 未返回 jwt：{}",
            body.chars().take(200).collect::<String>()
        );
    }
    let code_url = format!("{}/?jwt={jwt}", base_url.trim_end_matches('/'));
    Ok((address, code_url))
}

/// 探测 `/open_api/settings`，用于控制台「测连通」按钮与配置验证。
pub async fn check_settings(
    client: &http::Client,
    cfg: &CloudflareTempConfig,
) -> Result<CloudflareTempSettings> {
    let url = format!("{}/open_api/settings", cfg.base_url.trim_end_matches('/'));
    let mut headers = vec![("accept".to_string(), "application/json".to_string())];
    headers.extend(cfg.auth_headers());
    let spec = RequestSpec::get("cloudflare_temp.settings", url).with_headers(headers);
    let resp = client.execute(&spec).await.context("请求 Cloudflare Temp settings 失败")?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        bail!(
            "Cloudflare Temp settings 返回 HTTP {}: {}",
            resp.status,
            body.chars().take(200).collect::<String>()
        );
    }
    parse_settings_response(&body)
}

/// 调用 `POST /api/new_address` 创建新的临时邮箱，返回 `(email, "{base_url}/?jwt={jwt}")`。
pub async fn create_mailbox(
    client: &http::Client,
    cfg: &CloudflareTempConfig,
) -> Result<(String, String)> {
    let url = format!("{}/api/new_address", cfg.base_url.trim_end_matches('/'));
    let mut headers = vec![("accept".to_string(), "application/json".to_string())];
    headers.extend(cfg.auth_headers());
    let name = random_local_name();
    let payload = build_new_address_body(cfg, &name);
    let spec = RequestSpec::post_json("cloudflare_temp.new_address", url, Some(headers), Some(payload));
    let resp = client
        .execute(&spec)
        .await
        .context("请求 Cloudflare Temp new_address 失败")?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        let snippet: String = body.chars().take(200).collect();
        if resp.status == 401 || resp.status == 403 {
            bail!(
                "{ERR_CFTEMP_AUTH_FAILED}: Cloudflare Temp 创建邮箱鉴权失败 HTTP {}: {}",
                resp.status,
                snippet
            );
        }
        bail!(
            "Cloudflare Temp 创建邮箱失败 HTTP {}: {}",
            resp.status,
            snippet
        );
    }
    parse_new_address_response(&cfg.base_url, &body)
}

/// 创建新临时邮箱并立即以 `status='leased'`、`mailbox_kind='url'` 持久化至 `email_pool`。
/// 后续 OAuth、找回、2FA/邮箱换绑均可直接复用同一邮箱取码链接。
pub async fn acquire_and_persist_pool_row(
    client: &http::Client,
    cfg: &CloudflareTempConfig,
    db_path: &Path,
    group_override: Option<&str>,
) -> Result<store::EmailPoolRow> {
    let (email, code_url) = create_mailbox(client, cfg).await?;
    let group_name = group_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cfg.group_name);
    let note = format!("provider={}", cfg.provider_config_id);
    let store = store::Store::open(db_path)?;
    store.init()?;
    store.insert_email_pool_leased(&email, &code_url, PROVIDER_ID, group_name, &note, store::now_ts())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_base_url_and_origin() {
        assert_eq!(
            normalize_base_url("https://temp-mail-api.example.com/?foo=1#bar").unwrap(),
            "https://temp-mail-api.example.com"
        );
        assert_eq!(
            normalize_base_url("temp-mail-api.example.com/").unwrap(),
            "https://temp-mail-api.example.com"
        );
        assert_eq!(
            url_origin("https://TEMP-MAIL-API.example.com/?jwt=a.b.c").as_deref(),
            Some("https://temp-mail-api.example.com")
        );
        assert_eq!(
            url_origin("http://127.0.0.1:8788/api/mails?limit=20").as_deref(),
            Some("http://127.0.0.1:8788")
        );
        assert_eq!(url_origin("ftp://example.com"), None);
    }

    #[test]
    fn build_and_parse_new_address_and_settings() {
        let cfg = CloudflareTempConfig {
            provider_config_id: "cf-1".into(),
            base_url: "https://temp-mail-api.example.com".into(),
            domain: "example.com".into(),
            enable_prefix: true,
            enable_random_subdomain: false,
            custom_auth: String::new(),
            poll_interval_secs: 3,
            request_timeout_secs: 20,
            group_name: "example".into(),
        };
        let body = build_new_address_body(&cfg, "abc1234567");
        assert_eq!(body["enablePrefix"], true);
        assert_eq!(body["enableRandomSubdomain"], false);
        assert_eq!(body["name"], "abc1234567");
        assert_eq!(body["domain"], "example.com");

        let (addr, url) = parse_new_address_response(
            "https://temp-mail-api.example.com/",
            r#"{"address":"TmpAbc@example.com","jwt":"h.p.s"}"#,
        )
        .unwrap();
        assert_eq!(addr, "tmpabc@example.com");
        assert_eq!(url, "https://temp-mail-api.example.com/?jwt=h.p.s");

        let (addr2, url2) = parse_new_address_response(
            "https://temp-mail-api.example.com",
            r#"{"data":{"email":"x@example.com","token":"a.b.c"}}"#,
        )
        .unwrap();
        assert_eq!(addr2, "x@example.com");
        assert_eq!(url2, "https://temp-mail-api.example.com/?jwt=a.b.c");

        let settings = parse_settings_response(
            r#"{"version":"v1.15.0","defaultDomains":["example.com"],"domains":["example.com"],"enableAddressExpiry":false,"enableUserCreateEmail":true}"#,
        )
        .unwrap();
        assert_eq!(settings.version, "v1.15.0");
        assert_eq!(settings.domains, vec!["example.com".to_string()]);
        assert!(!settings.enable_address_expiry);
        assert!(settings.enable_user_create_email);

        assert!(needs_pickup_proxy("url", "https://temp-mail-api.example.com/?jwt=a.b.c"));
        assert!(!needs_pickup_proxy("url", "https://mail.example.org/api/m/abc"));
        assert!(!needs_pickup_proxy("graph", "{}"));
    }
}

//! 统一邮箱验证码读取器：
//! * `None`  —— 无可用取码源，立即返回带 `EMAIL_OTP_NO_MAILBOX` 标记的终态错误（不重试、不触发短信）。
//! * `Url`   —— 复用 [`super::email::poll_otp_url`] / [`super::email::poll_otp_url_avoiding`]。
//! * `Graph` —— 使用 Microsoft `client_id + refresh_token` 换取 `access_token`（双 scope + 内存缓存），
//!              轮询 `inbox` 与 `junkemail` 最新邮件并复用 [`super::otp`] 提取 6 位验证码。
//! * `Imap`  —— 复用 BoringSSL（`btls` / `tokio-btls`）直连 IMAPS（如 GMX.CH `账号:授权码`），
//!              只读巡检 `INBOX` 与 `\Junk`/`Spamverdacht` 并复用 [`super::otp`] 提取 6 位验证码。

use super::email;
use super::http::{self, RequestSpec};
use super::imap;
use super::otp;
use super::smsbower_gmail;
use super::store;
use anyhow::{bail, Context, Result};
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info};

pub const DEFAULT_MS_TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
pub const DEFAULT_MS_GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";
pub const ERR_NO_MAILBOX: &str = "EMAIL_OTP_NO_MAILBOX";
pub const ERR_GRAPH_AUTH_FAILED: &str = "EMAIL_OTP_GRAPH_AUTH_FAILED";
pub use super::imap::ERR_IMAP_AUTH_FAILED;

const GRAPH_SCOPES: [&str; 2] = [
    "https://graph.microsoft.com/.default offline_access",
    "https://graph.microsoft.com/Mail.Read offline_access",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxSource {
    None,
    Url(String),
    Graph {
        client_id: String,
        refresh_token: String,
    },
    /// 原生 IMAPS 邮箱（如 GMX.CH `账号:授权码` 或自定义 `imap.*:993`）。
    Imap {
        host: String,
        port: u16,
        username: String,
        password: String,
    },
    /// SMSBower Gmail 临时邮箱订单（仅在 25 分钟 TTL 内且剩余验证码窗口 > 0 时可用）。
    SmsBowerGmail {
        activation_row_id: i64,
    },
}

impl MailboxSource {
    /// 从 `accounts` 行解析取码源，缺少时可由调用方回退到数据库邮箱池 `code_url_for`。
    pub fn from_account(kind: &str, raw_ref: &str) -> Self {
        let raw_ref = raw_ref.trim();
        match kind.trim() {
            "url" if !raw_ref.is_empty() => Self::Url(raw_ref.to_string()),
            "graph" if !raw_ref.is_empty() => {
                let Ok(v) = serde_json::from_str::<JsonValue>(raw_ref) else {
                    return Self::None;
                };
                let cid = v
                    .get("client_id")
                    .or_else(|| v.get("clientId"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let rt = v
                    .get("refresh_token")
                    .or_else(|| v.get("refreshToken"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match (cid, rt) {
                    (Some(c), Some(r)) => Self::Graph {
                        client_id: c.to_string(),
                        refresh_token: r.to_string(),
                    },
                    _ => Self::None,
                }
            }
            "imap" if !raw_ref.is_empty() => {
                let Ok(v) = serde_json::from_str::<JsonValue>(raw_ref) else {
                    return Self::None;
                };
                let username = v
                    .get("username")
                    .or_else(|| v.get("email"))
                    .or_else(|| v.get("user"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let password = v
                    .get("password")
                    .or_else(|| v.get("auth_code"))
                    .or_else(|| v.get("app_password"))
                    .or_else(|| v.get("pass"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let (Some(user), Some(pass)) = (username, password) else {
                    return Self::None;
                };
                let default_srv = imap::default_imap_server_for_email(user);
                let host = v
                    .get("host")
                    .or_else(|| v.get("imap_host"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| default_srv.map(|(h, _)| h.to_string()));
                let port = v
                    .get("port")
                    .or_else(|| v.get("imap_port"))
                    .and_then(|x| {
                        x.as_u64()
                            .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                    })
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|&p| p > 0)
                    .or_else(|| default_srv.map(|(_, p)| p))
                    .unwrap_or(imap::DEFAULT_IMAPS_PORT);
                match host {
                    Some(h) => Self::Imap {
                        host: h,
                        port,
                        username: user.to_string(),
                        password: pass.to_string(),
                    },
                    None => Self::None,
                }
            }
            "smsbower_gmail" if !raw_ref.is_empty() => match raw_ref.parse::<i64>() {
                Ok(id) if id > 0 => Self::SmsBowerGmail { activation_row_id: id },
                _ => Self::None,
            },
            _ => Self::None,
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// 检查当前时刻该收码通道是否仍可用于收码（`Url`/`Graph`/`Imap` 恒可用；`SmsBowerGmail` 需在有效期内且尚有剩余收码窗口）。
    pub fn is_usable_now(&self, db_path: &Path) -> bool {
        match self {
            Self::None => false,
            Self::Url(_) | Self::Graph { .. } | Self::Imap { .. } => true,
            Self::SmsBowerGmail { activation_row_id } => {
                let Ok(store) = store::Store::open(db_path) else {
                    return false;
                };
                if store.init().is_err() {
                    return false;
                }
                let Ok(Some(row)) = store.get_gmail_activation(*activation_row_id) else {
                    return false;
                };
                smsbower_gmail::is_activation_usable(&row, store::now_ts())
            }
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Url(_) => "url",
            Self::Graph { .. } => "graph",
            Self::Imap { .. } => "imap",
            Self::SmsBowerGmail { .. } => "smsbower_gmail",
        }
    }
}

/// 统一解析账号当前可用的收码源（优先 `accounts` 元数据，缺失时回退 `email_pool` 的 URL / Graph / IMAP 凭证）。
pub fn resolve_account_mailbox(
    db_path: &Path,
    meta: &store::AccountMeta,
    email_addr: &str,
) -> MailboxSource {
    let from_acc = MailboxSource::from_account(&meta.mailbox_kind, &meta.mailbox_ref);
    if !from_acc.is_none() {
        return from_acc;
    }
    let Ok(store) = store::Store::open(db_path) else {
        return MailboxSource::None;
    };
    let _ = store.init();
    if let Ok(Some(pool)) = store.get_email_pool_by_email(email_addr) {
        let raw_ref = if pool.mailbox_ref.trim().is_empty() {
            pool.code_url
        } else {
            pool.mailbox_ref
        };
        let from_pool = MailboxSource::from_account(&pool.mailbox_kind, &raw_ref);
        if !from_pool.is_none() {
            return from_pool;
        }
    }
    MailboxSource::None
}

pub fn is_terminal_mailbox_error(msg: &str) -> bool {
    msg.contains(ERR_NO_MAILBOX)
        || msg.contains(ERR_GRAPH_AUTH_FAILED)
        || msg.contains(ERR_IMAP_AUTH_FAILED)
        || smsbower_gmail::is_terminal_gmail_error(msg)
}

fn token_cache() -> &'static RwLock<HashMap<String, (String, Instant)>> {
    static CACHE: OnceLock<RwLock<HashMap<String, (String, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn cache_key(token_url: &str, client_id: &str, refresh_token: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(token_url.as_bytes());
    h.update(b"|");
    h.update(client_id.as_bytes());
    h.update(b"|");
    h.update(refresh_token.as_bytes());
    format!("{:x}", h.finalize())
}

fn urlencode(s: &str) -> String {
    super::auth::urlencode(s)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_permanent_oauth_error(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("invalid_grant")
        || lower.contains("interaction_required")
        || lower.contains("unauthorized_client")
        || lower.contains("invalid_client")
}

/// 换取 Microsoft Graph `access_token`（含内存 TTL 缓存与双 scope 回退）。
pub async fn fetch_graph_token(
    http: &http::Client,
    token_url: &str,
    client_id: &str,
    refresh_token: &str,
) -> Result<String> {
    let key = cache_key(token_url, client_id, refresh_token);
    if let Some((tok, exp)) = token_cache().read().ok().and_then(|m| m.get(&key).cloned()) {
        if Instant::now() < exp {
            return Ok(tok);
        }
    }

    let mut last_err = String::new();
    for scope in GRAPH_SCOPES {
        let form = format!(
            "client_id={}&refresh_token={}&grant_type=refresh_token&scope={}",
            urlencode(client_id),
            urlencode(refresh_token),
            urlencode(scope),
        );
        let spec = RequestSpec {
            label: "mailbox.ms_token",
            method: http::Method::Post,
            url: token_url.to_string(),
            headers: vec![],
            body: None,
            raw_body: Some(http::RawBody {
                content_type: "application/x-www-form-urlencoded",
                text: form,
            }),
        };
        let resp = http.execute(&spec).await.context("Microsoft OAuth token 请求失败")?;
        let body = http::body_string(&resp);
        let parsed: JsonValue = serde_json::from_str(body.trim()).unwrap_or(JsonValue::Null);
        if resp.is_success() {
            if let Some(tok) = parsed.get("access_token").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
                let ttl_secs = parsed
                    .get("expires_in")
                    .and_then(|x| x.as_u64())
                    .map(|n| n.saturating_sub(120).max(60))
                    .unwrap_or(2700);
                if let Ok(mut map) = token_cache().write() {
                    map.insert(key, (tok.to_string(), Instant::now() + Duration::from_secs(ttl_secs)));
                }
                return Ok(tok.to_string());
            }
        }
        let desc = parsed
            .get("error_description")
            .or_else(|| parsed.get("error"))
            .and_then(|x| x.as_str())
            .unwrap_or(body.trim());
        last_err = format!("HTTP {}: {}", resp.status, desc.chars().take(200).collect::<String>());
        if is_permanent_oauth_error(&body) {
            bail!("{ERR_GRAPH_AUTH_FAILED}: Microsoft refresh_token 已失效或无权限（{last_err}）");
        }
    }
    bail!("Microsoft refresh_token 换取 Graph access_token 失败：{last_err}")
}

/// 从 Graph `inbox` 与 `junkemail` 查找最新 6 位验证码（跳过 `avoiding` 与早于 `after_ts` 的旧邮件）。
pub async fn poll_graph_otp_at(
    http: &http::Client,
    token_url: &str,
    graph_base: &str,
    client_id: &str,
    refresh_token: &str,
    max_wait_secs: u64,
    poll_interval_secs: u64,
    avoiding: &[String],
    after_ts: i64,
) -> Result<String> {
    let graph_base = graph_base.trim_end_matches('/');
    let deadline = Instant::now() + Duration::from_secs(max_wait_secs.max(1));
    let interval = Duration::from_secs(poll_interval_secs.max(1));
    let mut attempt = 0u32;

    loop {
        attempt += 1;
        let token = fetch_graph_token(http, token_url, client_id, refresh_token).await?;
        for folder in ["inbox", "junkemail"] {
            let url = format!(
                "{graph_base}/me/mailFolders/{folder}/messages?$top=25&$orderby=receivedDateTime%20desc&$select=subject,bodyPreview,body,receivedDateTime"
            );
            let spec = RequestSpec {
                label: "mailbox.ms_messages",
                method: http::Method::Get,
                url,
                headers: vec![
                    ("accept".to_string(), "application/json".to_string()),
                    ("authorization".to_string(), format!("Bearer {token}")),
                ],
                body: None,
                raw_body: None,
            };
            let resp = http.execute(&spec).await.context("Graph 邮件列表请求失败")?;
            let body = http::body_string(&resp);
            if !resp.is_success() {
                if resp.status == 401 || resp.status == 403 {
                    let key = cache_key(token_url, client_id, refresh_token);
                    if let Ok(mut map) = token_cache().write() {
                        map.remove(&key);
                    }
                    if attempt >= 2 {
                        bail!("{ERR_GRAPH_AUTH_FAILED}: Graph 读取被拒 HTTP {}", resp.status);
                    }
                }
                debug!("[mailbox] Graph {folder} HTTP {}: {}", resp.status, body.chars().take(120).collect::<String>());
                continue;
            }
            let parsed: JsonValue = serde_json::from_str(body.trim()).unwrap_or(JsonValue::Null);
            let Some(messages) = parsed.get("value").and_then(|x| x.as_array()) else {
                continue;
            };
            for msg in messages {
                let ts = msg
                    .get("receivedDateTime")
                    .and_then(|x| x.as_str())
                    .and_then(otp::parse_rfc3339_secs);
                if let Some(received) = ts {
                    if received < after_ts {
                        continue;
                    }
                }
                let subject = msg.get("subject").and_then(|x| x.as_str()).unwrap_or("");
                let preview = msg.get("bodyPreview").and_then(|x| x.as_str()).unwrap_or("");
                let content = msg
                    .get("body")
                    .and_then(|b| b.get("content"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let combined = format!("{subject}\n{preview}\n{content}");
                if let Some(code) = otp::extract_otp(&combined) {
                    if !avoiding.iter().any(|t| t == &code) {
                        info!("[mailbox] Graph 命中邮箱验证码（folder={folder}，第 {attempt} 次轮询）");
                        return Ok(code);
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            bail!("Graph 邮箱等待验证码超时（{max_wait_secs}s）");
        }
        tokio::time::sleep(interval.min(deadline.saturating_duration_since(Instant::now()))).await;
    }
}

/// 统一取码入口：按 `MailboxSource` 分发，`None` 立即返回 `EMAIL_OTP_NO_MAILBOX`。
pub async fn poll_otp(
    http: &http::Client,
    source: &MailboxSource,
    max_wait_secs: u64,
    poll_interval_secs: u64,
    avoiding: &[String],
) -> Result<String> {
    match source {
        MailboxSource::None => {
            bail!("{ERR_NO_MAILBOX}: 登录遇到邮箱二验，但该账号未配置接码链接、Graph 或 IMAP 凭据")
        }
        MailboxSource::Url(code_url) => {
            if avoiding.is_empty() {
                email::poll_otp_url(http, code_url, max_wait_secs, poll_interval_secs).await
            } else {
                email::poll_otp_url_avoiding(http, code_url, max_wait_secs, poll_interval_secs, avoiding).await
            }
        }
        MailboxSource::Graph { client_id, refresh_token } => {
            let after_ts = now_unix_secs().saturating_sub(15);
            poll_graph_otp_at(
                http,
                DEFAULT_MS_TOKEN_URL,
                DEFAULT_MS_GRAPH_BASE,
                client_id,
                refresh_token,
                max_wait_secs,
                poll_interval_secs,
                avoiding,
                after_ts,
            )
            .await
        }
        MailboxSource::Imap {
            host,
            port,
            username,
            password,
        } => {
            let after_ts = now_unix_secs().saturating_sub(15);
            let creds = imap::ImapCredentials {
                host: host.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
            };
            imap::poll_imap_otp(&creds, None, max_wait_secs, poll_interval_secs, avoiding, after_ts)
                .await
        }
        MailboxSource::SmsBowerGmail { .. } => {
            bail!("{ERR_NO_MAILBOX}: SMSBower Gmail 通道需要通过 poll_otp_with_db 传入数据库上下文")
        }
    }
}

fn shared_inbox_locks() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 当账号通过 URL 通道收码且属于 `@icloud.com` 或 `+alias` 共享收件箱时，返回按根邮箱归一化的锁键。
/// 母号与 `+alias` 子号映射到同一个键，用于在「抓基线 → 触发发码 → 取码」窗口内严格串行防串码。
pub fn shared_inbox_lock_key(email: &str, source: &MailboxSource) -> Option<String> {
    if !matches!(source, MailboxSource::Url(_)) {
        return None;
    }
    let normalized = email.trim().to_ascii_lowercase();
    let (local, domain) = normalized.split_once('@')?;
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    let is_icloud = domain == "icloud.com";
    let has_plus = local.contains('+');
    if !is_icloud && !has_plus {
        return None;
    }
    let base_local = local.split('+').next().unwrap_or(local);
    if base_local.is_empty() {
        return None;
    }
    Some(format!("url-root:{base_local}@{domain}"))
}

/// 获取同一共享 URL 根收件箱的异步互斥锁（非共享收件箱返回 `None`，零开销）。
pub async fn acquire_shared_inbox_lock(
    email: &str,
    source: &MailboxSource,
) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    let key = shared_inbox_lock_key(email, source)?;
    let lock = {
        let mut map = shared_inbox_locks().lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 2048 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        Arc::clone(
            map.entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    };
    Some(lock.lock_owned().await)
}

/// 带 SQLite 账本上下文的统一取码入口：除 `Url` / `Graph` 外完整支持 `SmsBowerGmail`（自动窗口推进与持久化）。
#[allow(clippy::too_many_arguments)]
pub async fn poll_otp_with_db(
    http: &http::Client,
    source: &MailboxSource,
    db_path: &Path,
    user_agent: &str,
    sms_proxy: Option<&str>,
    mailbox_proxy: Option<&str>,
    email: &str,
    max_wait_secs: u64,
    poll_interval_secs: u64,
    avoiding: &[String],
) -> Result<String> {
    poll_otp_with_db_and_baseline(
        http,
        source,
        db_path,
        user_agent,
        sms_proxy,
        mailbox_proxy,
        email,
        max_wait_secs,
        poll_interval_secs,
        avoiding,
        None,
    )
    .await
}

/// 同 [`poll_otp_with_db`]，支持传入 URL 收件箱发码前基线快照（预置 cursor + 排除历史旧码）。
#[allow(clippy::too_many_arguments)]
pub async fn poll_otp_with_db_and_baseline(
    http: &http::Client,
    source: &MailboxSource,
    db_path: &Path,
    user_agent: &str,
    sms_proxy: Option<&str>,
    mailbox_proxy: Option<&str>,
    email: &str,
    max_wait_secs: u64,
    poll_interval_secs: u64,
    avoiding: &[String],
    url_baseline: Option<&email::UrlOtpBaseline>,
) -> Result<String> {
    match source {
        MailboxSource::Url(code_url) => {
            let extra_headers = super::cloudflare_temp::custom_auth_headers_for_url(db_path, code_url);
            if let Some(base) = url_baseline {
                let mut merged: Vec<String> = avoiding.to_vec();
                for c in &base.codes {
                    if !merged.contains(c) {
                        merged.push(c.clone());
                    }
                }
                email::poll_otp_url_with_baseline_and_headers(
                    http,
                    code_url,
                    max_wait_secs,
                    poll_interval_secs,
                    &merged,
                    base.cursor,
                    &extra_headers,
                )
                .await
            } else {
                email::poll_otp_url_with_baseline_and_headers(
                    http,
                    code_url,
                    max_wait_secs,
                    poll_interval_secs,
                    avoiding,
                    None,
                    &extra_headers,
                )
                .await
            }
        }
        MailboxSource::Imap {
            host,
            port,
            username,
            password,
        } => {
            let after_ts = now_unix_secs().saturating_sub(15);
            let creds = imap::ImapCredentials {
                host: host.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
            };
            let proxy = mailbox_proxy
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| crate::env_compat::var_trimmed("MAILBOX_PROXY"));
            imap::poll_imap_otp(
                &creds,
                proxy.as_deref(),
                max_wait_secs,
                poll_interval_secs,
                avoiding,
                after_ts,
            )
            .await
        }
        MailboxSource::SmsBowerGmail { activation_row_id } => {
            let row = {
                let store = store::Store::open(db_path)?;
                store.init()?;
                store
                    .get_gmail_activation(*activation_row_id)?
                    .with_context(|| format!("{}: Gmail 订单不存在 (id={activation_row_id})", smsbower_gmail::ERR_GMAIL_CLOSED))?
            };
            let gmail_cfg = smsbower_gmail::load_config_for_provider(
                db_path,
                Some(&row.provider_config_id),
                None,
            )?;
            let proxy = smsbower_gmail::resolve_gmail_proxy(sms_proxy, mailbox_proxy);
            let client = smsbower_gmail::GmailMailClient::build(gmail_cfg, user_agent, proxy.as_deref())?;
            smsbower_gmail::poll_code_for_activation(
                &client,
                db_path,
                *activation_row_id,
                email,
                max_wait_secs,
                avoiding,
                smsbower_gmail::DEFAULT_INITIAL_WAIT_MS,
            )
            .await
        }
        _ => poll_otp(http, source, max_wait_secs, poll_interval_secs, avoiding).await,
    }
}

#[cfg(test)]
mod tests {
    use super::{shared_inbox_lock_key, MailboxSource};

    #[test]
    fn shared_inbox_lock_key_groups_icloud_root_and_plus_alias() {
        let url = MailboxSource::Url("http://127.0.0.1/getcode?id=1".to_string());
        assert_eq!(
            shared_inbox_lock_key("Alice.Test@icloud.com", &url),
            Some("url-root:alice.test@icloud.com".to_string())
        );
        assert_eq!(
            shared_inbox_lock_key("Alice.Test+ab12cd34@icloud.com", &url),
            Some("url-root:alice.test@icloud.com".to_string())
        );
        assert_eq!(shared_inbox_lock_key("plain@duck.com", &url), None);
        assert_eq!(
            shared_inbox_lock_key("plain+tag@duck.com", &url),
            Some("url-root:plain@duck.com".to_string())
        );
        assert_eq!(
            shared_inbox_lock_key("alice@icloud.com", &MailboxSource::None),
            None
        );
    }
}

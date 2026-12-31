//! 通用邮箱取码 API 客户端（纯 HTTP 契约，不绑定任何具体服务 / 私有凭据）。
//!
//! ### 环境变量
//! * `REG_MAIL_API_BASE_URL`（必填）—— 邮箱服务基地址，默认必须 `https://`。
//!   明文 `http://`（任意 host，含自建 `http://IP:PORT`）只有在显式设置
//!   `REG_MAIL_ALLOW_INSECURE=1` 时才放行，且每次进程只打印一次明文告警。
//! * `REG_MAIL_API_TOKEN`（可选）—— 非空时作为 `Authorization: Bearer <token>` 发送。
//! * `REG_MAIL_EMAIL_FILE`（可选）—— **一次性导入文件**，启动注册/批次时自动导入
//!   SQLite `email_pool`（并识别同名 `.used` 标记为 `registered`），不再维护双套运行态池。
//! * `REG_MAIL_ALLOW_INSECURE`（可选）—— `1` 时放行**任意 host** 的明文
//!   `http://`（`code_url` 与 `base_url` 同一开关）；未开启时明文 http 一律拒绝。
//!
//! ### 契约
//! * `POST {base}/mailboxes` → `201 {"email": "...", "code_url": "https://..."}`
//! * `GET  {code_url}`       → 取码页 HTML（最新在前，`<article>` 卡片里
//!   `<div class="meta">时间：…</div>` + `<div class="code">123456</div>`），
//!   **或** JSON（`{"code":"123456",...}` / `{"code":"no_code",...}`）
//! * `GET  {base}/health`    → 可选自检 `{"ok": true}`，只在 dry-run 请求计划里出现
//!
//! 取码逻辑复用 [`super::otp`]，本文件只做 "取 HTML/JSON"。

use super::http::{Client, RequestSpec};
use super::otp;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

pub const ENV_BASE_URL: &str = "REG_MAIL_API_BASE_URL";
pub const ENV_TOKEN: &str = "REG_MAIL_API_TOKEN";
pub const ENV_ALLOW_INSECURE: &str = "REG_MAIL_ALLOW_INSECURE";
/// 兼容环境变量：启动时一次性导入 SQLite `email_pool`（支持 URL / Graph 多格式）。
pub const ENV_EMAIL_FILE: &str = "REG_MAIL_EMAIL_FILE";

/// 邮箱 API 基地址 + 可选 bearer token。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailApiConfig {
    pub base_url: String,
    /// 空字符串表示服务端不需要鉴权（不发送 `Authorization` 头）。
    pub token: String,
    /// `REG_MAIL_ALLOW_INSECURE=1`：放行任意 host 的明文 `http://`。
    pub allow_insecure: bool,
}

impl EmailApiConfig {
    /// 从可注入的读取器解析；`REG_MAIL_API_BASE_URL` 缺失时返回 `Ok(None)`。
    pub fn from_lookup<F>(lookup: &F) -> Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String> + ?Sized,
    {
        let get = |key: &str| {
            lookup(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let allow_insecure = is_truthy(get(ENV_ALLOW_INSECURE).as_deref());
        match (get(ENV_BASE_URL), get(ENV_TOKEN)) {
            (Some(base), token) => Ok(Some(Self::validated(
                base,
                token.unwrap_or_default(),
                allow_insecure,
            )?)),
            (None, Some(_)) => bail!(
                "已设置 {ENV_TOKEN} 但缺少 {ENV_BASE_URL}（邮箱 API 基地址是必填项）"
            ),
            (None, None) => Ok(None),
        }
    }

    /// 校验 + 规范化（去掉末尾 `/`）。
    fn validated(base_url: String, token: String, allow_insecure: bool) -> Result<Self> {
        let base_url = base_url.trim().trim_end_matches('/').to_string();
        let token = token.trim().to_string();
        if base_url.is_empty() {
            bail!("邮箱 API base_url 为空（{ENV_BASE_URL}）");
        }
        if base_url.starts_with("https://") {
            // ok
        } else if base_url.starts_with("http://") {
            if !allow_insecure {
                bail!(
                    "邮箱 API base_url 必须是 https://（当前 {base_url}）；\
                     明文 http 只在显式设置 {ENV_ALLOW_INSECURE}=1 时放行\
                     （仅限可信内网/自建服务）"
                );
            }
            if url_host(&base_url).is_none() {
                bail!("邮箱 API base_url 缺少 host: {base_url}");
            }
            warn_plain_http_once(&base_url);
        } else {
            bail!("邮箱 API base_url 必须带 scheme（https:// 或放行后的 http://）: {base_url}");
        }
        Ok(Self {
            base_url,
            token,
            allow_insecure,
        })
    }

    /// 拼接端点（保证单个 `/`）。
    pub fn endpoint(&self, path: &str) -> String {
        format!("{}/{}", self.base_url.trim_end_matches('/'), path.trim_start_matches('/'))
    }

    /// 鉴权头：token 为空时不发（服务端可选鉴权）。
    fn auth_header(&self) -> Option<(String, String)> {
        if self.token.is_empty() {
            None
        } else {
            Some((
                "authorization".to_string(),
                format!("Bearer {}", self.token),
            ))
        }
    }
}

fn is_truthy(raw: Option<&str>) -> bool {
    matches!(
        raw.unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// `REG_MAIL_ALLOW_INSECURE` 是否为真（可注入读取器，供单测用）。
pub fn allow_insecure_from_lookup<F>(lookup: &F) -> bool
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    is_truthy(lookup(ENV_ALLOW_INSECURE).as_deref())
}

/// 从进程环境变量读 `REG_MAIL_ALLOW_INSECURE`。
pub fn allow_insecure_from_env() -> bool {
    allow_insecure_from_lookup(&|key: &str| std::env::var(key).ok())
}

/// 明文 http 告警只打一次（进程级）。返回 `true` 表示这次是首次。
fn warn_plain_http_once(url: &str) -> bool {
    static WARNED: OnceLock<()> = OnceLock::new();
    if WARNED.set(()).is_err() {
        return false;
    }
    let host = url_host(url).unwrap_or_else(|| url.to_string());
    warn!("邮箱取码走明文 http（{host}），仅限可信内网/自建服务");
    true
}

/// URL 的 host 部分（不解析 DNS，只看字面量；丢掉 userinfo / 端口）。
pub fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or(authority); // 丢掉 userinfo
    let host = match hostport.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => hostport.split(':').next().unwrap_or(""),
    };
    let host = host.trim();
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// URL 的主机部分是否是回环地址（不解析 DNS，只看字面量）。
pub fn is_loopback_url(url: &str) -> bool {
    match url_host(url) {
        Some(host) => {
            host == "localhost" || host == "::1" || host == "127.0.0.1" || host.starts_with("127.")
        }
        None => false,
    }
}

// ─────────────────────────── 响应模型 ───────────────────────────

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MailboxResponse {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub code_url: String,
    #[serde(default)]
    pub expires_at: Option<JsonValue>,
}

/// 领到的邮箱。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub email: String,
    pub code_url: String,
    pub expires_at: Option<String>,
}

impl Mailbox {
    pub fn from_response(raw: MailboxResponse, allow_insecure: bool) -> Result<Self> {
        let email = raw.email.trim().to_string();
        let code_url = raw.code_url.trim().to_string();
        if !email.contains('@') {
            bail!("邮箱 API 返回的 email 非法: {email:?}");
        }
        check_fetchable_url("code_url", &code_url, allow_insecure)?;
        Ok(Self {
            email,
            code_url,
            expires_at: raw.expires_at.map(|v| match v {
                JsonValue::String(s) => s,
                other => other.to_string(),
            }),
        })
    }
}

/// 取码页地址必须可安全抓取：`https://`；明文 `http://`（任意 host，含
/// `http://IP:PORT`）只有在 `REG_MAIL_ALLOW_INSECURE=1` 时才放行。
fn check_fetchable_url(field: &str, url: &str, allow_insecure: bool) -> Result<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if url.starts_with("http://") {
        if !allow_insecure {
            bail!(
                "邮箱 API 返回的 {field} 是明文 http://（{url:?}）；必须 https://，\
                 或显式设置 {ENV_ALLOW_INSECURE}=1 才放行明文（仅限可信内网/自建服务）"
            );
        }
        if url_host(url).is_none() {
            bail!("邮箱 API 返回的 {field} 缺少 host: {url:?}");
        }
        warn_plain_http_once(url);
        return Ok(());
    }
    bail!("邮箱 API 返回的 {field} 必须带 scheme（https:// 或放行后的 http://）: {url:?}")
}

/// 解析 `POST /mailboxes` 的响应（201）。
pub fn parse_mailbox_response(status: u16, body: &str, allow_insecure: bool) -> Result<Mailbox> {
    if status != 201 {
        let detail = serde_json::from_str::<JsonValue>(body)
            .ok()
            .and_then(|v| v.get("error").map(|e| e.to_string()))
            .unwrap_or_else(|| body.chars().take(200).collect());
        bail!("创建邮箱失败: HTTP {status}: {detail}");
    }
    let raw: MailboxResponse =
        serde_json::from_str(body).context("邮箱 API 响应不是合法 JSON")?;
    Mailbox::from_response(raw, allow_insecure)
}

/// 解析 `GET /health` 的响应（可选端点）。
pub fn parse_health_response(status: u16, body: &str) -> Result<JsonValue> {
    if !(200..300).contains(&status) {
        bail!("邮箱 API 健康检查失败: HTTP {status}");
    }
    let value: JsonValue =
        serde_json::from_str(body).context("健康检查响应不是合法 JSON")?;
    if value.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        bail!("邮箱 API 健康检查返回异常: {value}");
    }
    Ok(value)
}

// ─────────────────────────── 客户端 ───────────────────────────

/// 通用邮箱 API 客户端。`new_offline` 只用于 dry-run 构造请求计划。
pub struct MailApiClient<'a> {
    http: Option<&'a Client>,
    cfg: EmailApiConfig,
}

impl<'a> MailApiClient<'a> {
    pub fn new(http: &'a Client, cfg: EmailApiConfig) -> Self {
        Self {
            http: Some(http),
            cfg,
        }
    }

    pub fn new_offline(cfg: EmailApiConfig) -> Self {
        Self { http: None, cfg }
    }

    fn http(&self) -> Result<&'a Client> {
        self.http
            .context("MailApiClient 未绑定 HTTP client（offline 模式不能发请求）")
    }

    pub fn config(&self) -> &EmailApiConfig {
        &self.cfg
    }

    pub fn health_spec(&self) -> RequestSpec {
        RequestSpec::get("email.health", self.cfg.endpoint("health")).with_headers(vec![(
            "accept".to_string(),
            "application/json".to_string(),
        )])
    }

    pub fn create_mailbox_spec(
        &self,
        local_part: Option<&str>,
        subdomain: Option<&str>,
    ) -> RequestSpec {
        let mut body = serde_json::Map::new();
        if let Some(local) = local_part.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("local_part".into(), json!(local));
        }
        if let Some(sub) = subdomain.map(str::trim).filter(|s| !s.is_empty()) {
            body.insert("subdomain".into(), json!(sub));
        }
        let mut headers = vec![("accept".to_string(), "application/json".to_string())];
        if let Some(auth) = self.cfg.auth_header() {
            headers.push(auth);
        }
        RequestSpec::post_json(
            "email.create_mailbox",
            self.cfg.endpoint("mailboxes"),
            Some(headers),
            Some(JsonValue::Object(body)),
        )
    }

    pub fn inbox_spec(&self, code_url: &str) -> RequestSpec {
        inbox_spec(code_url)
    }

    pub async fn health(&self) -> Result<JsonValue> {
        let resp = self.http()?.execute(&self.health_spec()).await?;
        parse_health_response(resp.status, &resp.body)
    }

    pub async fn create_mailbox(
        &self,
        local_part: Option<&str>,
        subdomain: Option<&str>,
    ) -> Result<Mailbox> {
        let resp = self
            .http()?
            .execute(&self.create_mailbox_spec(local_part, subdomain))
            .await?;
        let mailbox = parse_mailbox_response(resp.status, &resp.body, self.cfg.allow_insecure)?;
        info!("[email] 已领取邮箱: {}", mailbox.email);
        Ok(mailbox)
    }

    pub async fn fetch_inbox(&self, code_url: &str) -> Result<String> {
        fetch_inbox_url(self.http()?, code_url).await
    }

    /// 轮询取码：`max_wait_secs` 内每 `interval_secs` 拉一次取码页。
    pub async fn poll_otp(
        &self,
        code_url: &str,
        max_wait_secs: u64,
        interval_secs: u64,
    ) -> Result<String> {
        poll_otp_url(self.http()?, code_url, max_wait_secs, interval_secs).await
    }
}

/// `GET {code_url}`，返回取码页 HTML（静态邮箱池路径也走这里）。
pub async fn fetch_inbox_url(http: &Client, code_url: &str) -> Result<String> {
    fetch_inbox_url_with_headers(http, code_url, &[]).await
}

/// 同 [`fetch_inbox_url`]，支持附加供应商鉴权头（如 Cloudflare Temp 的 `x-custom-auth`）。
pub async fn fetch_inbox_url_with_headers(
    http: &Client,
    code_url: &str,
    extra_headers: &[(String, String)],
) -> Result<String> {
    let spec = inbox_spec_with_headers(code_url, extra_headers);
    let resp = http.execute(&spec).await?;
    if !resp.is_success() {
        bail!(
            "取码页返回 HTTP {}: {}",
            resp.status,
            resp.body.chars().take(200).collect::<String>()
        );
    }
    Ok(resp.body)
}

/// 规范化取码页链接：对前端 SPA 取码站（如 `mail.oai.do`）自动补齐 `format=json`，
/// 避免直接抓回不含邮件内容的 Next.js HTML 骨架。
pub fn normalize_inbox_url(code_url: &str) -> String {
    let trimmed = code_url.trim();
    if url_host(trimmed).as_deref() != Some("mail.oai.do") {
        return trimmed.to_string();
    }
    let (before_frag, frag) = match trimmed.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (trimmed, None),
    };
    let has_format = before_frag
        .split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .any(|kv| kv.split('=').next().is_some_and(|k| k.eq_ignore_ascii_case("format")))
        })
        .unwrap_or(false);
    if has_format {
        return trimmed.to_string();
    }
    let sep = if before_frag.contains('?') { '&' } else { '?' };
    let mut out = format!("{before_frag}{sep}format=json");
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// 识别 Cloudflare Temp Email 前端 SPA 链接（`https://<domain>/?jwt=<三段式JWT>`），
/// 改写为真实读信接口 `GET https://<domain>/api/mails?limit=5&offset=0` + `Authorization: Bearer <jwt>`。
/// 不写死域名，不改动已有 `/api/...` 路径或非 JWT 链接。
fn cloudflare_temp_jwt_endpoint(code_url: &str) -> Option<(String, String)> {
    let trimmed = code_url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http://", r)
    } else {
        return None;
    };
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let (authority_and_path, query) = before_frag.split_once('?')?;
    let (authority, path) = match authority_and_path.find('/') {
        Some(idx) => (&authority_and_path[..idx], &authority_and_path[idx..]),
        None => (authority_and_path, ""),
    };
    if authority.is_empty() || (!path.is_empty() && path != "/") {
        return None;
    }
    let raw_jwt = query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        k.eq_ignore_ascii_case("jwt").then_some(v)
    })?;
    let jwt = percent_encoding::percent_decode_str(raw_jwt)
        .decode_utf8_lossy()
        .trim()
        .to_string();
    let mut parts = jwt.split('.');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    if parts.next().is_some()
        || [p1, p2, p3].iter().any(|p| {
            p.is_empty()
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
    {
        return None;
    }
    let api_url = format!("{scheme}{authority}/api/mails?limit=20&offset=0");
    Some((api_url, jwt))
}

/// 取码页的请求头（与浏览器一致的 no-cache 组合）。
///
/// `accept` 同时接受 JSON 与 HTML：静态池的取码链接可能直接是 JSON API；
/// 若链接为 Cloudflare Temp Email 的 `/?jwt=...` 前端地址，则自动改写为 `/api/mails` 并附带 Bearer JWT。
pub fn inbox_spec(code_url: &str) -> RequestSpec {
    inbox_spec_with_headers(code_url, &[])
}

/// 同 [`inbox_spec`]，额外注入自定义请求头（例如 `x-custom-auth`）。
pub fn inbox_spec_with_headers(code_url: &str, extra_headers: &[(String, String)]) -> RequestSpec {
    let mut headers = vec![
        (
            "accept".to_string(),
            "application/json, text/html;q=0.9, application/xhtml+xml;q=0.8".to_string(),
        ),
        (
            "cache-control".to_string(),
            "no-cache, no-store, max-age=0".to_string(),
        ),
        ("pragma".to_string(), "no-cache".to_string()),
    ];
    for (k, v) in extra_headers {
        if !k.trim().is_empty() && !v.trim().is_empty() {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let target_url = if let Some((api_url, jwt)) = cloudflare_temp_jwt_endpoint(code_url) {
        headers.push(("authorization".to_string(), format!("Bearer {jwt}")));
        api_url
    } else {
        normalize_inbox_url(code_url)
    };
    RequestSpec::get("email.inbox", target_url).with_headers(headers)
}

/// 发码前对共享 URL 收件箱抓取的基线快照：避免母子号共用同一 `v4/getcode` 收件箱时
/// 误读到母号或历史残留的旧验证码。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UrlOtpBaseline {
    pub cursor: Option<u64>,
    pub codes: Vec<String>,
}

/// 从单次收件箱响应提取基线游标与已有验证码（纯函数，便于单测）。
pub fn parse_url_otp_baseline(body: &str) -> UrlOtpBaseline {
    let cursor = extract_json_poll_cursor(body);
    let mut codes = Vec::new();
    let empty = HashSet::new();
    if let Some(code) = otp::select_code_from_json(body, None, &empty) {
        codes.push(code);
    }
    for card in otp::parse_cards(body) {
        if let Some(code) = card.otp() {
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
    }
    UrlOtpBaseline { cursor, codes }
}

/// 在触发 OpenAI 发码前做一次轻量基线读取（最多等 8s，失败静默退回空基线，绝不阻断注册）。
pub async fn capture_url_otp_baseline(http: &Client, code_url: &str) -> UrlOtpBaseline {
    capture_url_otp_baseline_with_headers(http, code_url, &[]).await
}

/// 同 [`capture_url_otp_baseline`]，支持附加供应商鉴权头。
pub async fn capture_url_otp_baseline_with_headers(
    http: &Client,
    code_url: &str,
    extra_headers: &[(String, String)],
) -> UrlOtpBaseline {
    let fetched = tokio::time::timeout(
        Duration::from_secs(8),
        fetch_inbox_url_with_headers(http, code_url, extra_headers),
    )
    .await;
    match fetched {
        Ok(Ok(body)) => {
            let baseline = parse_url_otp_baseline(&body);
            debug!(
                "[email] 发码前基线快照完成：cursor={:?} existing_codes={}",
                baseline.cursor,
                baseline.codes.len()
            );
            baseline
        }
        Ok(Err(err)) => {
            debug!("[email] 发码前基线读取跳过（不影响后续轮询）：{err:#}");
            UrlOtpBaseline::default()
        }
        Err(_) => {
            debug!("[email] 发码前基线读取超时（8s），退回无基线轮询");
            UrlOtpBaseline::default()
        }
    }
}

/// 轮询取码（自由函数版）：静态邮箱池没有 `EmailApiConfig`，但仍要按同一个
/// HTML 卡片 / JSON 逻辑取码，所以把轮询从客户端里摘出来。
///
/// 这类"拉一次返回当前状态"的取码接口（`{"code":"no_code",...}`）**首次请求前
/// 不 sleep**：先立刻拉一次，没有码才按 `interval_secs` 继续轮询。
pub async fn poll_otp_url(
    http: &Client,
    code_url: &str,
    max_wait_secs: u64,
    interval_secs: u64,
) -> Result<String> {
    poll_otp_url_avoiding(http, code_url, max_wait_secs, interval_secs, &[]).await
}

/// 同 [`poll_otp_url`]，但跳过 `avoid` 里已经试过的码。
///
/// 用于"验证码被服务端判错要重取"：旧码往往还留在收件箱里，不排除就会原地死循环。
pub async fn poll_otp_url_avoiding(
    http: &Client,
    code_url: &str,
    max_wait_secs: u64,
    interval_secs: u64,
    avoid: &[String],
) -> Result<String> {
    poll_otp_url_with_baseline(http, code_url, max_wait_secs, interval_secs, avoid, None).await
}

/// 同 [`poll_otp_url_avoiding`]，额外支持传入发码前抓取的 `initial_cursor`，
/// 使首次轮询即附带 `?cursor=...` 等待新邮件（防止共用 URL 收件箱读到旧码）。
pub async fn poll_otp_url_with_baseline(
    http: &Client,
    code_url: &str,
    max_wait_secs: u64,
    interval_secs: u64,
    avoid: &[String],
    initial_cursor: Option<u64>,
) -> Result<String> {
    poll_otp_url_with_baseline_and_headers(
        http,
        code_url,
        max_wait_secs,
        interval_secs,
        avoid,
        initial_cursor,
        &[],
    )
    .await
}

/// 同 [`poll_otp_url_with_baseline`]，额外支持注入自定义请求头（例如 `x-custom-auth`）。
pub async fn poll_otp_url_with_baseline_and_headers(
    http: &Client,
    code_url: &str,
    max_wait_secs: u64,
    interval_secs: u64,
    avoid: &[String],
    initial_cursor: Option<u64>,
    extra_headers: &[(String, String)],
) -> Result<String> {
    let avoid: HashSet<&str> = avoid.iter().map(String::as_str).collect();
    let started = now_ts();
    let deadline = Instant::now() + Duration::from_secs(max_wait_secs);
    let interval = Duration::from_secs(interval_secs.max(1));
    let mut baseline: Option<HashSet<String>> = None;
    let mut poll_cursor: Option<u64> = initial_cursor.filter(|&c| c > 0);
    let mut last_error = String::from("尚未出现本次请求之后的新验证码");
    let mut attempts = 0usize;

    info!(
        "[email] 开始轮询验证码：最长 {}s，间隔 {}s，取码地址 {}",
        max_wait_secs,
        interval.as_secs(),
        code_url.split('?').next().unwrap_or(code_url)
    );
    loop {
        if Instant::now() >= deadline {
            break;
        }
        attempts += 1;
        let poll_url = match poll_cursor {
            Some(c) => with_cursor_param(code_url, c),
            None => code_url.to_string(),
        };
        match fetch_inbox_url_with_headers(http, &poll_url, extra_headers).await {
            Ok(body) => {
                let empty = HashSet::new();
                // ① JSON 取码页优先：固定邮箱服务（`email----code_url`）常把取码链接
                //    做成 `{"code":"123456"}` / `{"code":"no_code","success":false}` 的
                //    JSON API；后者是"还没有码"，继续轮询而不是报错退出。
                if let Some(code) = otp::select_code_from_json(
                    &body,
                    Some(started),
                    baseline.as_ref().unwrap_or(&empty),
                ) {
                    if !avoid.contains(code.as_str()) {
                        info!(
                            "[email] 第 {attempts} 次取码：已取得验证码（来源 JSON 片段：{}）",
                            snippet(&body)
                        );
                        return Ok(code);
                    }
                    info!("[email] 第 {attempts} 次取码：{code} 已试过，继续等新码");
                }
                if let Some(next_cursor) = extract_json_poll_cursor(&body) {
                    if poll_cursor.is_none() || poll_cursor.is_some_and(|prev| next_cursor > prev) {
                        info!(
                            "[email] 第 {attempts} 次取码未命中新码，后续轮询附带 cursor={next_cursor} 等待新邮件"
                        );
                        poll_cursor = Some(next_cursor);
                    }
                }
                if let Some(reason) = otp::json_pending_reason(&body) {
                    info!(
                        "[email] 第 {attempts} 次取码：还没有验证码（{reason}，JSON 片段：{}）",
                        snippet(&body)
                    );
                }
                // ② 退回 HTML 卡片解析（原有逻辑不变）
                if baseline.is_none() {
                    baseline = Some(
                        otp::parse_cards(&body)
                            .into_iter()
                            .filter(|card| otp::card_timestamp(card).is_none())
                            .filter_map(|card| card.otp())
                            .collect(),
                    );
                }
                if let Some(code) = otp::select_fresh_otp(
                    &body,
                    Some(started),
                    baseline.as_ref().unwrap_or(&empty),
                ) {
                    if !avoid.contains(code.as_str()) {
                        info!("[email] 第 {attempts} 次取码：已取得验证码（HTML 卡片）");
                        return Ok(code);
                    }
                }
            }
            Err(err) => {
                last_error = format!("{err:#}");
                warn!("[email] 第 {attempts} 次取码失败: {last_error}");
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(interval.min(remaining)).await;
    }
    bail!("等待邮箱验证码超时（共请求 {attempts} 次）: {last_error}")
}

/// 从单码轮询 JSON（如 `v4/getcode` 的 `{"ok":true,"status":"received","cursor":1796646209410,...}`）
/// 提取正整数游标；带邮件列表数组的分页接口不提取，避免把分页 cursor 误当作等待新邮件游标。
fn extract_json_poll_cursor(body: &str) -> Option<u64> {
    if !otp::looks_like_json(body) {
        return None;
    }
    let value: JsonValue = serde_json::from_str(body).ok()?;
    let map = value.as_object()?;
    const LIST_KEYS: &[&str] = &["messages", "emails", "mails", "items", "results", "rows"];
    if LIST_KEYS.iter().any(|k| map.contains_key(*k)) {
        return None;
    }
    if map
        .get("data")
        .and_then(JsonValue::as_object)
        .is_some_and(|d| LIST_KEYS.iter().any(|k| d.contains_key(*k)))
    {
        return None;
    }
    if !map.contains_key("code") && !map.contains_key("status") {
        return None;
    }
    map.get("cursor").and_then(JsonValue::as_u64).filter(|&c| c > 0)
}

/// 为轮询 URL 附加或替换 `cursor` 查询参数（保留既有参数与 `#fragment`）。
fn with_cursor_param(url: &str, cursor: u64) -> String {
    let (before_frag, frag) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let mut out = match before_frag.split_once('?') {
        Some((base, query)) => {
            let kept: Vec<&str> = query
                .split('&')
                .filter(|kv| {
                    !kv.is_empty()
                        && !kv
                            .split('=')
                            .next()
                            .is_some_and(|k| k.eq_ignore_ascii_case("cursor"))
                })
                .collect();
            if kept.is_empty() {
                format!("{base}?cursor={cursor}")
            } else {
                format!("{base}?{}&cursor={cursor}", kept.join("&"))
            }
        }
        None => format!("{before_frag}?cursor={cursor}"),
    };
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// 日志用正文片段：压掉换行、截断到 300 字符。
fn snippet(body: &str) -> String {
    let flat: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut out: String = flat.chars().take(300).collect();
    if flat.chars().count() > 300 {
        out.push('…');
    }
    out
}

fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{extract_json_poll_cursor, inbox_spec, normalize_inbox_url, with_cursor_param};

    #[test]
    fn normalize_mail_oai_do_appends_format_json_once() {
        assert_eq!(
            normalize_inbox_url("https://mail.oai.do/?email=a%40outlook.com"),
            "https://mail.oai.do/?email=a%40outlook.com&format=json"
        );
        assert_eq!(
            normalize_inbox_url("https://mail.oai.do/?email=a%40outlook.com&format=json"),
            "https://mail.oai.do/?email=a%40outlook.com&format=json"
        );
        assert_eq!(
            normalize_inbox_url("http://23.148.180.244:28017/api/plus/v4/getcode?id=123"),
            "http://23.148.180.244:28017/api/plus/v4/getcode?id=123"
        );
    }

    #[test]
    fn json_poll_cursor_extracts_single_code_and_skips_paginated_lists() {
        assert_eq!(
            extract_json_poll_cursor(
                r#"{"ok":true,"status":"received","code":"123456","cursor":1796646209410,"received_at":1797864501}"#
            ),
            Some(1_796_646_209_410)
        );
        assert_eq!(
            extract_json_poll_cursor(r#"{"ok":true,"status":"waiting","code":null,"cursor":1796646241739}"#),
            Some(1_796_646_241_739)
        );
        assert_eq!(
            extract_json_poll_cursor(r#"{"ok":true,"status":"waiting","cursor":0}"#),
            None
        );
        assert_eq!(
            extract_json_poll_cursor(r#"{"messages":[{"body":"123456"}],"cursor":999}"#),
            None
        );
        assert_eq!(
            extract_json_poll_cursor(r#"{"data":{"items":[]},"status":"ok","cursor":999}"#),
            None
        );
    }

    #[test]
    fn with_cursor_param_appends_and_replaces_cleanly() {
        assert_eq!(
            with_cursor_param("https://mail-api.example.com/api/free/v4/getcode?id=a@icloud.com", 100),
            "https://mail-api.example.com/api/free/v4/getcode?id=a@icloud.com&cursor=100"
        );
        assert_eq!(
            with_cursor_param("https://mail-api.example.com/api/free/v4/getcode?id=a@icloud.com&cursor=100", 200),
            "https://mail-api.example.com/api/free/v4/getcode?id=a@icloud.com&cursor=200"
        );
        assert_eq!(
            with_cursor_param("https://mail-api.example.com/api/free/v4/getcode#top", 300),
            "https://mail-api.example.com/api/free/v4/getcode?cursor=300#top"
        );
    }

    #[test]
    fn inbox_spec_rewrites_cloudflare_temp_spa_jwt_url_to_api_mails_with_bearer() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJhZGRyZXNzIjoidXNlckBleGFtcGxlLmNvbSJ9.sig_123-ABC";
        let spec = inbox_spec(&format!("https://mail.example.org/?jwt={jwt}"));
        assert_eq!(spec.url, "https://mail.example.org/api/mails?limit=20&offset=0");
        assert!(spec
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == &format!("Bearer {jwt}")));

        let with_auth = super::inbox_spec_with_headers(
            &format!("https://temp-mail-api.example.com/?jwt={jwt}"),
            &[("x-custom-auth".to_string(), "pw-123".to_string())],
        );
        assert_eq!(with_auth.url, "https://temp-mail-api.example.com/api/mails?limit=20&offset=0");
        assert!(with_auth
            .headers
            .iter()
            .any(|(k, v)| k == "x-custom-auth" && v == "pw-123"));

        // 已有 /api/... 路径或非 JWT 参数不被改写
        let api_direct = inbox_spec(&format!("https://mail.example.org/api/custom?jwt={jwt}"));
        assert_eq!(api_direct.url, format!("https://mail.example.org/api/custom?jwt={jwt}"));
        assert!(!api_direct.headers.iter().any(|(k, _)| k == "authorization"));

        let non_jwt = inbox_spec("https://mail.example.org/?jwt=not-a-jwt");
        assert_eq!(non_jwt.url, "https://mail.example.org/?jwt=not-a-jwt");
        assert!(!non_jwt.headers.iter().any(|(k, _)| k == "authorization"));
    }

    #[test]
    fn parse_url_otp_baseline_captures_cursor_and_existing_code() {
        let b = super::parse_url_otp_baseline(
            r#"{"ok":true,"status":"received","code":"654321","cursor":1796646209410,"received_at":1797864501}"#,
        );
        assert_eq!(b.cursor, Some(1_796_646_209_410));
        assert_eq!(b.codes, vec!["654321".to_string()]);

        let waiting = super::parse_url_otp_baseline(
            r#"{"ok":true,"status":"waiting","code":null,"cursor":1796646241739}"#,
        );
        assert_eq!(waiting.cursor, Some(1_796_646_241_739));
        assert!(waiting.codes.is_empty());
    }
}

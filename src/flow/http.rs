//! 传输层：注册链用的 HTTP Client 包装（**wreq / BoringSSL**）。
//!
//! 上游 Python 侧走 `http_client_wreq.py`（wreq = TLS / HTTP2 指纹伪装）。本 crate
//! 现在同样走 **wreq**：TLS 用 BoringSSL（btls），默认套 Chrome 的 JA3 / JA4 /
//! HTTP/2 SETTINGS + 窗口 + 伪头顺序，不再是 reqwest 的 OpenSSL/rustls 指纹。
//!
//! 所有指纹差异都收敛在本文件里：换 emulation / 换传输库只需替换 [`Client`] 的
//! 内部实现，[`RequestSpec`] 与上层流程（`auth` / `authorize` / `mod`）不变。
//!
//! ## 构建要求
//!
//! BoringSSL 要本地编译：MSVC + nasm + Strawberry Perl + LLVM(libclang)。
//! 必须用仓库根的 `build.ps1`（自动 call `vcvars64.bat` 并设 `LIBCLANG_PATH`）。
//!
//! ## emulation
//!
//! 默认 `wreq_util::Emulation::Chrome154`（上游 wreq-util 支持 ML-DSA + GREASE sigalgs +
//! Chromium Trust Anchors 的稳定桌面档），可用环境变量 `TURB_WREQ_EMULATION` 覆盖
//! （值形如 `Chrome152` / `Chrome154` / `Chrome157`，大小写 / `_` / `-` 不敏感）。
//!
//! ⚠️ 设备指纹活跃池在 `Chrome152` / `Chrome153` / `Chrome154` / `Chrome157` 四档里
//! **按档位同版本**配 UA / `sec-ch-ua` / full-version-list（硬规则：TLS 档位必须等于
//! 声称的版本），同时继续兼容已落库账号的 `Chrome145`–`Chrome151`。
//!
//! ## 离线可测的部分（不碰网络）
//!
//!   * [`RetryPolicy`] 的 `should_retry` / `delay_ms`
//!   * [`RequestSpec`] 的构造、header 查找、日志脱敏
//!   * [`normalize_proxy_url`]、[`parse_emulation`] 与 [`Client::build`]（只构造，不发请求）

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, warn};
use wreq::cookie::{CookieStore, Cookies, Jar};
use wreq::header::{HeaderMap, HeaderName, HeaderValue, OrigHeaderMap, CONTENT_TYPE, USER_AGENT};
use percent_encoding::percent_decode_str;
use wreq_util::{Emulation, Platform, Profile};

pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// 默认 emulation（上游 wreq-util 提供的现代 Chrome 档，含 ML-DSA + Chromium Trust Anchors）。
///
/// 注意类型是 [`Profile`]：`wreq_util::Emulation::Chrome154` 是挂在 wreq-util
/// 的 `Emulation` 配置结构体上的关联常量，值的类型是 `Profile`。
pub const DEFAULT_EMULATION: Profile = Emulation::Chrome154;

/// 覆盖 emulation 的环境变量名。
pub const EMULATION_ENV: &str = "TURB_WREQ_EMULATION";

/// HTTP 方法（只用到 GET/POST，够注册链用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Patch,
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Method::Get => f.write_str("GET"),
            Method::Post => f.write_str("POST"),
            Method::Patch => f.write_str("PATCH"),
        }
    }
}

impl Method {
    fn to_wreq(self) -> wreq::Method {
        match self {
            Method::Get => wreq::Method::GET,
            Method::Post => wreq::Method::POST,
            Method::Patch => wreq::Method::PATCH,
        }
    }
}

/// 非 JSON 的请求正文（`oauth/token` 的 form、`sentinel/req` 的 text/plain）。
///
/// 之所以不复用 [`RequestSpec::body`]：`serde_json::Value` 的键序是字典序，
/// 而这些请求在 Python 侧用的是 `urlencode()` / `json.dumps(separators=(",",":"))`
/// 的**固定字段顺序**，必须原样发出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawBody {
    pub content_type: &'static str,
    pub text: String,
}

/// 一个待发送的请求：纯数据，先构造、后发送，方便离线断言。
#[derive(Debug, Clone)]
pub struct RequestSpec {
    /// 日志/计划里用的短标签，例如 `auth.user_register`。
    pub label: &'static str,
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<JsonValue>,
    /// 原始正文（与 `body` 互斥）。表单 / `text/plain` 请求走这里。
    pub raw_body: Option<RawBody>,
}

impl RequestSpec {
    pub fn get(label: &'static str, url: impl Into<String>) -> Self {
        Self {
            label,
            method: Method::Get,
            url: url.into(),
            headers: Vec::new(),
            body: None,
            raw_body: None,
        }
    }

    pub fn post_json(
        label: &'static str,
        url: impl Into<String>,
        headers: Option<Vec<(String, String)>>,
        body: Option<JsonValue>,
    ) -> Self {
        Self {
            label,
            method: Method::Post,
            url: url.into(),
            headers: headers.unwrap_or_default(),
            body,
            raw_body: None,
        }
    }

    /// POST 原始正文（自带 content-type）。用于 form 与 `text/plain` 请求。
    pub fn post_raw(
        label: &'static str,
        url: impl Into<String>,
        headers: Option<Vec<(String, String)>>,
        content_type: &'static str,
        text: impl Into<String>,
    ) -> Self {
        Self {
            label,
            method: Method::Post,
            url: url.into(),
            headers: headers.unwrap_or_default(),
            body: None,
            raw_body: Some(RawBody {
                content_type,
                text: text.into(),
            }),
        }
    }

    /// POST `x-www-form-urlencoded`（对齐 Python `urlencode()` + `data=`）。
    pub fn post_form(
        label: &'static str,
        url: impl Into<String>,
        headers: Option<Vec<(String, String)>>,
        form: impl Into<String>,
    ) -> Self {
        Self::post_raw(
            label,
            url,
            headers,
            "application/x-www-form-urlencoded",
            form,
        )
    }

    /// 原始正文（若有）。
    pub fn raw(&self) -> Option<&str> {
        self.raw_body.as_ref().map(|r| r.text.as_str())
    }

    /// 待发送字节（JSON 正文 / 原始正文 / 无）。
    pub fn payload(&self) -> Option<String> {
        match (&self.raw_body, &self.body) {
            (Some(raw), _) => Some(raw.text.clone()),
            (None, Some(body)) => Some(body.to_string()),
            (None, None) => None,
        }
    }

    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        for (name, value) in headers {
            self.set_header(&name, &value);
        }
        self
    }

    /// 同名 header 覆盖写（对齐浏览器行为，避免出现两份相同头）。
    pub fn set_header(&mut self, name: &str, value: &str) {
        if let Some(slot) = self
            .headers
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            slot.1 = value.to_string();
        } else {
            self.headers.push((name.to_string(), value.to_string()));
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// `METHOD url (label)`，dry-run 打印用。
    pub fn describe(&self) -> String {
        format!("{} {} ({})", self.method, self.url, self.label)
    }

    /// 打印用：敏感头只留前缀。
    pub fn describe_with_headers(&self) -> String {
        let mut out = self.describe();
        for (name, value) in &self.headers {
            let lower = name.to_ascii_lowercase();
            let shown = if lower.contains("token")
                || lower.contains("authorization")
                || lower.contains("cookie")
            {
                let head: String = value.chars().take(12).collect();
                format!("{head}…<redacted>")
            } else {
                value.clone()
            };
            out.push_str(&format!("\n    {name}: {shown}"));
        }
        if let Some(body) = &self.body {
            out.push_str(&format!("\n    body: {body}"));
        }
        if let Some(raw) = &self.raw_body {
            out.push_str(&format!(
                "\n    body[{}]: {}",
                raw.content_type, raw.text
            ));
        }
        out
    }
}

fn wire_header_present(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(key, value)| key.eq_ignore_ascii_case(name) && !value.trim().is_empty())
}

/// 从实际 UA 派生低熵 client hints（Windows Chrome 桌面画像）。
///
/// 关闭 wreq 隐式头后 `sec-ch-ua*` 不会自己出现；该函数保证每个浏览器请求都显式
/// 携带与当前 UA/指纹同源的三元组，而不是 wreq-util 默认的 macOS 值或另一套 GREASE。
pub fn client_hint_headers_from_ua(user_agent: &str) -> Vec<(String, String)> {
    let platform = if user_agent.contains("Windows NT") {
        "\"Windows\""
    } else if user_agent.contains("Macintosh") || user_agent.contains("Mac OS X") {
        "\"macOS\""
    } else if user_agent.contains("Android") {
        "\"Android\""
    } else if user_agent.contains("Linux") {
        "\"Linux\""
    } else {
        return Vec::new();
    };
    let Some(start) = user_agent.find("Chrome/").map(|i| i + "Chrome/".len()) else {
        return Vec::new();
    };
    let major: String = user_agent[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if major.is_empty() {
        return Vec::new();
    }
    let mobile = if user_agent.contains("Android") || user_agent.contains("Mobile") {
        "?1"
    } else {
        "?0"
    };
    let sec_ch_ua = crate::fingerprint::brand_list_for_major(&major, false).unwrap_or_else(|| {
        // 未知新版本保持旧兜底（已知 145–149 走真机版本表）。
        format!(
            "\"Chromium\";v=\"{major}\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"{major}\""
        )
    });
    vec![
        ("sec-ch-ua".to_string(), sec_ch_ua),
        ("sec-ch-ua-mobile".to_string(), mobile.to_string()),
        ("sec-ch-ua-platform".to_string(), platform.to_string()),
    ]
}

/// 给一个浏览器 XHR/JSON fetch 请求显式补齐最小但完整的线缆头：
/// `accept-language`、`accept-encoding`、`sec-fetch-site: same-origin`、
/// `sec-fetch-mode: cors`、`sec-fetch-dest: empty` 与三枚低熵 client hints。
///
/// 已有同名非空值的头保持调用方给出的值（例如不同导航上下文或高熵协商）。绝不加
/// `sec-fetch-user` 或 `upgrade-insecure-requests`：那是顶层文档导航才有的头，旧实现
/// 靠 wreq-util 默认头污染才出现在 Bearer JSON / Form 上。
pub fn xhr_wire_headers(
    mut headers: Vec<(String, String)>,
    user_agent: &str,
    accept_language: &str,
) -> Vec<(String, String)> {
    let defaults: Vec<(String, String)> = vec![
        ("accept-language".to_string(), accept_language.to_string()),
        (
            "accept-encoding".to_string(),
            "gzip, deflate, br, zstd".to_string(),
        ),
        ("sec-fetch-site".to_string(), "same-origin".to_string()),
        ("sec-fetch-mode".to_string(), "cors".to_string()),
        ("sec-fetch-dest".to_string(), "empty".to_string()),
        ("priority".to_string(), "u=1, i".to_string()),
    ];
    for (name, value) in defaults {
        if !value.trim().is_empty() && !wire_header_present(&headers, &name) {
            headers.push((name, value));
        }
    }
    for (name, value) in client_hint_headers_from_ua(user_agent) {
        if !wire_header_present(&headers, &name) {
            headers.push((name, value));
        }
    }
    headers
}

/// 对导航请求只补浏览器必有的语言/编码/client hints，不改调用方已经明确给出的
/// `sec-fetch-*`（例如 302 跟随不发 `sec-fetch-user`）。
pub fn navigation_wire_headers(
    mut headers: Vec<(String, String)>,
    user_agent: &str,
    accept_language: &str,
) -> Vec<(String, String)> {
    let defaults: Vec<(String, String)> = vec![
        ("accept-language".to_string(), accept_language.to_string()),
        (
            "accept-encoding".to_string(),
            "gzip, deflate, br, zstd".to_string(),
        ),
        ("priority".to_string(), "u=0, i".to_string()),
    ];
    for (name, value) in defaults {
        if !value.trim().is_empty() && !wire_header_present(&headers, &name) {
            headers.push((name, value));
        }
    }
    for (name, value) in client_hint_headers_from_ua(user_agent) {
        if !wire_header_present(&headers, &name) {
            headers.push((name, value));
        }
    }
    headers
}

/// 重试策略（纯逻辑，可单测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// 总尝试次数（含首次）。
    pub max_attempts: u32,
    /// 退避基数：第 n 次重试等 base * 2^(n-1)。
    pub base_delay_ms: u64,
    /// 429 是否重试。
    pub retry_on_429: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 400,
            retry_on_429: true,
        }
    }
}

impl RetryPolicy {
    /// `attempt` 是已经发生的第几次尝试（1-based）；`status` 是本次结果（None = 传输层错误）。
    pub fn should_retry(&self, attempt: u32, status: Option<u16>) -> bool {
        if attempt >= self.max_attempts {
            return false;
        }
        match status {
            None => true,
            Some(429) => self.retry_on_429,
            Some(code) => (500..600).contains(&code),
        }
    }

    /// 第 `attempt` 次尝试失败后该等多久（指数退避）。
    pub fn delay_ms(&self, attempt: u32) -> u64 {
        let exp = attempt.saturating_sub(1).min(6);
        self.base_delay_ms.saturating_mul(1u64 << exp)
    }

    /// 第 `attempt` 次尝试失败后的实际等待时长（毫秒）：
    /// 先取指数退避与 `Retry-After`（正整数秒，上限 clamp 到 120s）的较大值，
    /// 再叠加 `0..=(base / 4)` 的随机正向抖动（`base == 0` 时直接返回 `0`）。
    pub fn effective_delay_ms(&self, attempt: u32, retry_after_header: Option<&str>) -> u64 {
        let mut base = self.delay_ms(attempt);
        if let Some(secs) = retry_after_header
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&s| s > 0)
        {
            base = base.max(secs.min(120).saturating_mul(1000));
        }
        if base == 0 {
            return 0;
        }
        use rand::Rng as _;
        let jitter = rand::thread_rng().gen_range(0..=(base / 4));
        base.saturating_add(jitter)
    }
}

/// 响应：与传输库解耦，方便上层/测试断言。
#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_str(&self.body)
            .with_context(|| format!("响应 JSON 解析失败（status={}）: {}", self.status, truncate(&self.body, 300)))
    }
}

/// 便捷：拿响应正文。
pub fn body_string(resp: &HttpResponse) -> &str {
    &resp.body
}

/// 日志用 URL 脱敏：query 里的 `api_key` / `apiKey` / `key` / `*token*` 值替换为 `***`。
///
/// 接码供应商（SMS-Activate 协议族等）把 API Key 放 query；`SENTINEL_LOG=debug` 或传输
/// 失败的错误信息里绝不能原样打出。路径与非敏感参数保持不变。
pub fn mask_url_query_secrets(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let masked: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((key, _)) => {
                let lower = key.to_ascii_lowercase();
                if lower == "api_key"
                    || lower == "apikey"
                    || lower == "key"
                    || lower == "api_token"
                    || lower.ends_with("_token")
                    || lower.ends_with("token")
                {
                    format!("{key}=***")
                } else {
                    pair.to_string()
                }
            }
            None => pair.to_string(),
        })
        .collect();
    format!("{base}?{}", masked.join("&"))
}

fn mask_dump_header_value(name: &str, value: &str) -> String {
    let is_secret = name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("set-cookie")
        || name.eq_ignore_ascii_case("x-api-key");
    if !is_secret {
        return value.to_string();
    }
    if value.chars().count() > 8 {
        let head: String = value.chars().take(8).collect();
        format!("{head}...[REDACTED]")
    } else {
        "[REDACTED]".to_string()
    }
}

fn truncate(text: &str, limit: usize) -> String {
    let head: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        format!("{head}…")
    } else {
        head
    }
}

/// 把 `host:port` 补成 `http://host:port`；非法输入报错。
///
/// 用 `wreq::Uri`（http crate 的 Uri）做校验：它认任意 scheme
/// （`http` / `https` / `socks5` / `socks5h` …）和 `user:pass@` 形式的 userinfo。
pub fn normalize_proxy_url(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("代理地址为空");
    }
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let uri: wreq::Uri = with_scheme
        .parse()
        .with_context(|| format!("代理地址不是合法 URL: {with_scheme}"))?;
    let host = uri.host().unwrap_or_default();
    if host.is_empty() {
        bail!("代理地址缺少 host/port: {with_scheme}");
    }
    Ok(with_scheme)
}

/// 由规范化后的代理 URL 构造 [`wreq::Proxy`]，**userinfo 显式拆成 basic auth**。
///
/// 为什么不能只 `Proxy::all(url)`：wreq 只有在 [`wreq::Proxy::basic_auth`] 被显式调用时
/// 才置 `extra.auth`，而这个字段才是 `CONNECT` 里 `Proxy-Authorization` 的来源
/// （`conn/connector.rs` 只读它）。只给 URL 时 auth 恒为 `None`，隧道请求就是裸奔，
/// 上游一律 407/403 —— 表现为一句看不出原因的 `tunnel error: unsuccessful`。
///
/// 这里的 userinfo 允许自身带 `:`（供应商把 `sid` 写在用户里，如 `u-region-US-sid-x-t-5`），
/// 所以按**最后一个** `:` 切成 user/pass，而不是 `split_once`。
fn proxy_from_url(raw: &str) -> Result<wreq::Proxy> {
    let url = normalize_proxy_url(raw)?;
    let build = |u: &str| {
        wreq::Proxy::all(u).with_context(|| format!("代理初始化失败: {url}"))
    };
    let Some((scheme, rest)) = url.split_once("://") else {
        return build(&url);
    };
    let Some((userinfo, _hostport)) = rest.rsplit_once('@') else {
        return build(&url);
    };
    let decoded = percent_decode_str(userinfo).decode_utf8_lossy();
    let Some((user, pass)) = decoded.rsplit_once(':') else {
        return build(&url);
    };
    if user.is_empty() {
        return build(&url);
    }
    let bare = format!("{scheme}://{}", &rest[rest.rfind('@').map(|i| i + 1).unwrap_or(0)..]);
    Ok(build(&bare)?.basic_auth(user, pass))
}

/// 代理清单文件的环境变量名（每行 `host:port:user:pass` 或 URL，可选尾缀 `|权重`，自动兼容 `SENTINEL_PROXY_FILE`）。
pub const ENV_PROXY_FILE: &str = "KESTREL_PROXY_FILE";
/// 内联加权代理池的环境变量名（JSON 数组，或换行/分号分隔的多条代理，可选 `|权重|备注`，自动兼容 `SENTINEL_PROXY_POOL`）。
pub const ENV_PROXY_POOL: &str = "KESTREL_PROXY_POOL";
/// 单条代理允许的最大权重。
pub const MAX_PROXY_WEIGHT: u32 = 1000;

fn default_proxy_weight() -> u32 {
    1
}

fn default_proxy_enabled() -> bool {
    true
}

/// 代理池中的一条加权节点（支持 `{country}` / `{region}` / `{sid}` 动态占位符与固定静态代理）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WeightedProxyEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub url: String,
    #[serde(default = "default_proxy_weight")]
    pub weight: u32,
    #[serde(default = "default_proxy_enabled")]
    pub enabled: bool,
}

impl WeightedProxyEntry {
    pub fn clamped_weight(&self) -> u32 {
        self.weight.clamp(1, MAX_PROXY_WEIGHT)
    }

    pub fn has_sid(&self) -> bool {
        self.url.contains(super::SID_PLACEHOLDER)
    }

    pub fn has_country(&self) -> bool {
        super::exit_guard::proxy_has_country_placeholder(&self.url)
    }
}

const PLACEHOLDER_TOKENS: &[&str] = &[
    "{sid}",
    "{country}",
    "{COUNTRY}",
    "{region}",
    "{REGION}",
    "{country_lower}",
    "{region_lower}",
];

/// 校验并规范化可含 `{sid}` / `{country}` / `{region}` 占位符的代理 URL 或 `host:port[:user:pass]`。
///
/// 返回规范化后的模板字符串（保留原始占位符供逐账号动态展开，同时对 userinfo 中的非占位符特殊字符做 percent-encode）。
pub fn normalize_template_proxy_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("代理地址为空");
    }
    let looks_like_host_port_colon = {
        let mut p = trimmed.splitn(4, ':');
        let h = p.next().unwrap_or("").trim();
        let port = p.next().unwrap_or("").trim();
        !h.is_empty() && !h.contains('@') && !port.is_empty() && port.parse::<u16>().is_ok()
    };
    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else if !looks_like_host_port_colon && trimmed.contains('@') {
        format!("http://{trimmed}")
    } else {
        let mut parts = trimmed.splitn(4, ':');
        let host = parts.next().unwrap_or("").trim();
        let port = parts.next().unwrap_or("").trim();
        let user = parts.next().map(str::trim);
        let pass = parts.next().map(str::trim);
        if host.is_empty() || port.is_empty() {
            bail!("需要 host:port 前缀: {trimmed:?}");
        }
        if port.parse::<u16>().is_err() {
            bail!("端口不是合法数字: {trimmed:?}");
        }
        match (user, pass) {
            (Some(user), pass) if !user.is_empty() => {
                let pass = pass.unwrap_or("");
                format!(
                    "http://{}:{}@{host}:{port}",
                    encode_userinfo_preserving_placeholders(user),
                    encode_userinfo_preserving_placeholders(pass)
                )
            }
            _ => format!("http://{host}:{port}"),
        }
    };

    // 将占位符临时替换为合法字面量以执行严格的 URI 校验，校验通过后返回保留占位符的原模板。
    let sample = super::exit_guard::render_country_placeholders(
        &normalized.replace(super::SID_PLACEHOLDER, "test0000"),
        Some("US"),
    );
    normalize_proxy_url(&sample)?;
    Ok(normalized)
}

/// 拆分单行代理尾部的可选权重与备注：
/// * `proxy|5` / `proxy|5|主力住宅`
/// * `proxy w=5` / `proxy weight=5` / `proxy 5`
fn split_line_weight_and_label(line: &str) -> (&str, u32, String) {
    let trimmed = line.trim();
    if let Some((head, tail)) = trimmed.split_once('|') {
        let parts: Vec<&str> = tail.splitn(2, '|').collect();
        if let Some(w_raw) = parts.first().map(|s| s.trim()) {
            let w_num = w_raw
                .strip_prefix("w=")
                .or_else(|| w_raw.strip_prefix("weight="))
                .unwrap_or(w_raw);
            if let Ok(w) = w_num.parse::<u32>() {
                if w >= 1 {
                    let label = parts
                        .get(1)
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    return (head.trim(), w.clamp(1, MAX_PROXY_WEIGHT), label);
                }
            }
        }
    }
    // 支持空白分隔尾缀：`http://...@host:port w=5` / `weight=5` / `5`
    let mut toks = trimmed.split_whitespace();
    if let (Some(first), Some(second)) = (toks.next(), toks.next()) {
        let w_num = second
            .strip_prefix("w=")
            .or_else(|| second.strip_prefix("weight="))
            .unwrap_or(second);
        if let Ok(w) = w_num.parse::<u32>() {
            if w >= 1 {
                let label = toks.collect::<Vec<_>>().join(" ");
                return (first.trim(), w.clamp(1, MAX_PROXY_WEIGHT), label);
            }
        }
    }
    (trimmed, 1, String::new())
}

/// 平滑加权代理池（支持 Nginx Smooth Weighted Round-Robin 并发调度、主机冷却跳过与模板占位符）。
///
/// * 所有通过 `Clone` 派生的配置副本共享同一个并发安全 SWRR 调度游标（`Arc<Mutex<Vec<i64>>>`），
///   保证高并发 worker 严格按权重比例平滑交替打散到多条上游通道，不会扎堆压单条通道；
/// * 兼容原有只读取模接口 [`Self::pick`]（全等权时退化为精确 `index % len`）。
#[derive(Debug, Clone)]
pub struct ProxyPool {
    entries: Vec<String>,
    items: Vec<WeightedProxyEntry>,
    path: std::path::PathBuf,
    scheduler: Arc<Mutex<Vec<i64>>>,
}

impl PartialEq for ProxyPool {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries && self.items == other.items && self.path == other.path
    }
}

impl Eq for ProxyPool {}

impl ProxyPool {
    /// 由带权条目构造代理池（至少需要 1 条 `enabled == true` 且非空有效条目）。
    pub fn from_weighted_entries(
        raw_items: Vec<WeightedProxyEntry>,
        source_label: impl Into<std::path::PathBuf>,
    ) -> Result<Self> {
        let mut items = Vec::with_capacity(raw_items.len());
        let mut entries = Vec::new();
        for (idx, mut item) in raw_items.into_iter().enumerate() {
            item.url = normalize_template_proxy_url(&item.url)
                .with_context(|| format!("代理池第 {} 条格式无效", idx + 1))?;
            item.weight = item.weight.clamp(1, MAX_PROXY_WEIGHT);
            item.label = item.label.trim().to_string();
            if item.id.trim().is_empty() {
                item.id = format!("pool-{}", idx + 1);
            } else {
                item.id = item.id.trim().to_string();
            }
            if item.enabled {
                entries.push(item.url.clone());
            }
            items.push(item);
        }
        if entries.is_empty() {
            bail!("代理池中没有任何已启用的有效代理条目");
        }
        let state_len = items.len();
        Ok(Self {
            entries,
            items,
            path: source_label.into(),
            scheduler: Arc::new(Mutex::new(vec![0i64; state_len])),
        })
    }

    /// 读文件并逐行规范化（支持 `host:port:user:pass`、URL 模板及可选 `|权重|备注`）。
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("读取代理清单失败: {}", path.display()))?;
        let mut items = Vec::new();
        for (i, line) in text.lines().enumerate() {
            match Self::parse_weighted_line(line)
                .with_context(|| format!("代理清单第 {} 行格式不对", i + 1))?
            {
                Some((url, weight, label)) => items.push(WeightedProxyEntry {
                    id: format!("file-{}", items.len() + 1),
                    label,
                    url,
                    weight,
                    enabled: true,
                }),
                None => continue, // 空行 / 注释
            }
        }
        if items.is_empty() {
            bail!(
                "代理清单里没有任何有效行: {}（每行 host:port:user:pass 或 URL，可附 |权重）",
                path.display()
            );
        }
        let pool = Self::from_weighted_entries(items, path.clone())?;
        debug!(
            "[http] 代理清单就绪：{} 条，总权重 {}（{}）",
            pool.len(),
            pool.total_weight(),
            path.display()
        );
        Ok(pool)
    }

    /// 解析内联加权代理池配置（供 `KESTREL_PROXY_POOL` 与批量导入使用）：
    /// 支持 JSON 数组 `[{"url":..., "weight":5, "label":..., "enabled":true}]`
    /// 或换行/分号分隔的多行文本 `url|weight|label`。
    pub fn parse_inline_spec(raw: &str) -> Result<Option<Self>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.starts_with('[') {
            let parsed: Vec<WeightedProxyEntry> = serde_json::from_str(trimmed)
                .context("KESTREL_PROXY_POOL JSON 格式无效（期望数组）")?;
            if parsed.is_empty() {
                return Ok(None);
            }
            return Self::from_weighted_entries(parsed, "<env:proxy_pool>").map(Some);
        }
        let mut items = Vec::new();
        for (i, seg) in trimmed.split(['\n', '\r', ';']).enumerate() {
            match Self::parse_weighted_line(seg)
                .with_context(|| format!("代理池第 {} 项格式无效", i + 1))?
            {
                Some((url, weight, label)) => items.push(WeightedProxyEntry {
                    id: format!("env-{}", items.len() + 1),
                    label,
                    url,
                    weight,
                    enabled: true,
                }),
                None => continue,
            }
        }
        if items.is_empty() {
            return Ok(None);
        }
        Self::from_weighted_entries(items, "<env:proxy_pool>").map(Some)
    }

    /// 从可注入读取器解析代理池：优先 `KESTREL_PROXY_POOL`（兼容 `SENTINEL_PROXY_POOL`），
    /// 未设置时回退 `KESTREL_PROXY_FILE`（兼容 `SENTINEL_PROXY_FILE`）。
    pub fn from_lookup<F>(lookup: &F) -> Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String> + ?Sized,
    {
        if let Some(inline) = crate::env_compat::lookup(lookup, "PROXY_POOL") {
            if let Some(pool) = Self::parse_inline_spec(&inline)? {
                return Ok(Some(pool));
            }
        }
        let raw = crate::env_compat::lookup(lookup, "PROXY_FILE");
        match raw {
            Some(path) => Ok(Some(Self::load(path)?)),
            None => Ok(None),
        }
    }

    /// 解析一行带可选权重与备注的代理配置：`proxy` / `proxy|权重` / `proxy|权重|备注`。
    pub fn parse_weighted_line(line: &str) -> Result<Option<(String, u32, String)>> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(None);
        }
        let (raw_proxy, weight, label) = split_line_weight_and_label(trimmed);
        let url = normalize_template_proxy_url(raw_proxy)?;
        Ok(Some((url, weight, label)))
    }

    /// 解析一行：`host:port` 或 `host:port:user:pass`（也接受带 scheme 的完整 URL，支持占位符）。
    ///
    /// 空行 / `#` 注释行返回 `Ok(None)`。
    pub fn parse_line(line: &str) -> Result<Option<String>> {
        Self::parse_weighted_line(line).map(|opt| opt.map(|(url, _, _)| url))
    }

    /// 已启用的代理条目数量。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// 返回所有条目（含未启用条目，用于 UI 展示/单条定位）。
    pub fn items(&self) -> &[WeightedProxyEntry] {
        &self.items
    }

    /// 返回全部已启用条目的权重总和。
    pub fn total_weight(&self) -> u64 {
        self.items
            .iter()
            .filter(|i| i.enabled)
            .map(|i| i.clamped_weight() as u64)
            .sum()
    }

    /// 计算某条目的权重占比百分比（未启用时为 `0.0`）。
    pub fn share_pct(&self, item: &WeightedProxyEntry) -> f64 {
        if !item.enabled {
            return 0.0;
        }
        let total = self.total_weight();
        if total == 0 {
            return 0.0;
        }
        ((item.clamped_weight() as f64 / total as f64) * 1000.0).round() / 10.0
    }

    pub fn find_by_id(&self, id: &str) -> Option<&WeightedProxyEntry> {
        let needle = id.trim();
        self.items.iter().find(|i| i.id == needle)
    }

    pub fn has_sid_placeholder(&self) -> bool {
        self.items.iter().any(|i| i.enabled && i.has_sid())
    }

    pub fn has_country_placeholder(&self) -> bool {
        self.items.iter().any(|i| i.enabled && i.has_country())
    }

    /// 并发安全的平滑加权轮询（Nginx SWRR）：返回下一个选中节点。
    pub fn next_weighted(&self) -> Option<&WeightedProxyEntry> {
        self.next_weighted_filtered(|_| true)
    }

    /// 带健康过滤器的并发平滑加权轮询（如跳过处于冷却中的故障代理主机）；
    /// 若所有已启用节点均被过滤，自动兜底放开全部已启用节点避免死锁。
    pub fn next_weighted_filtered<F>(&self, mut is_allowed: F) -> Option<&WeightedProxyEntry>
    where
        F: FnMut(&WeightedProxyEntry) -> bool,
    {
        let mut eligible: Vec<usize> = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.enabled && is_allowed(item))
            .map(|(idx, _)| idx)
            .collect();
        if eligible.is_empty() {
            eligible = self
                .items
                .iter()
                .enumerate()
                .filter(|(_, item)| item.enabled)
                .map(|(idx, _)| idx)
                .collect();
        }
        if eligible.is_empty() {
            return None;
        }
        if eligible.len() == 1 {
            return self.items.get(eligible[0]);
        }

        let mut cw = self.scheduler.lock().unwrap_or_else(|e| e.into_inner());
        if cw.len() != self.items.len() {
            cw.resize(self.items.len(), 0);
        }
        let mut total_weight: i64 = 0;
        let mut best_idx = eligible[0];
        let mut best_val = i64::MIN;
        for &idx in &eligible {
            let w = self.items[idx].clamped_weight() as i64;
            cw[idx] += w;
            total_weight += w;
            if cw[idx] > best_val {
                best_val = cw[idx];
                best_idx = idx;
            }
        }
        cw[best_idx] -= total_weight;
        self.items.get(best_idx)
    }

    /// 确定性按索引取代理：全等权时退化为精确 `index % len`；带权重时按平滑加权周期序列取第 `index` 位。
    pub fn pick(&self, index: usize) -> Option<&str> {
        let active: Vec<&WeightedProxyEntry> = self.items.iter().filter(|i| i.enabled).collect();
        if active.is_empty() {
            return None;
        }
        if active.iter().all(|i| i.clamped_weight() == active[0].clamped_weight()) {
            return Some(active[index % active.len()].url.as_str());
        }
        let total: usize = active.iter().map(|i| i.clamped_weight() as usize).sum();
        if total == 0 {
            return Some(active[0].url.as_str());
        }
        let target_step = index % total;
        let mut cw = vec![0i64; active.len()];
        let total_i64 = total as i64;
        let mut chosen = 0usize;
        for _ in 0..=target_step {
            let mut best = 0usize;
            let mut best_val = i64::MIN;
            for (i, item) in active.iter().enumerate() {
                cw[i] += item.clamped_weight() as i64;
                if cw[i] > best_val {
                    best_val = cw[i];
                    best = i;
                }
            }
            cw[best] -= total_i64;
            chosen = best;
        }
        Some(active[chosen].url.as_str())
    }

    /// 全部已启用条目 URL（日志/计划用，调用方负责脱敏）。
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
}

/// userinfo 的 percent-encode：只保留 unreserved 字符，其余按 `%XX` 编码。
pub fn encode_userinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// 对 userinfo 做 percent-encode，同时原样保留 `{sid}` / `{country}` / `{region}` 等已知模板占位符。
fn encode_userinfo_preserving_placeholders(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while !rest.is_empty() {
        if let Some(tok) = PLACEHOLDER_TOKENS.iter().find(|t| rest.starts_with(**t)) {
            out.push_str(tok);
            rest = &rest[tok.len()..];
            continue;
        }
        let ch = rest.chars().next().unwrap();
        let mut buf = [0u8; 4];
        for byte in ch.encode_utf8(&mut buf).as_bytes() {
            match *byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    out.push(*byte as char)
                }
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// 把 `TURB_WREQ_EMULATION` 的字符串映射成 [`Profile`]。
///
/// 接受 `Chrome146` / `chrome_146` / `chrome-146` 这类写法（大小写与分隔符不敏感），
/// 也接受其它 profile（`Firefox148`、`Edge148`、`Safari26`… 取决于 wreq-util 版本）。
/// 未知名字返回 `None`，由调用方决定回退。
pub fn parse_emulation(raw: &str) -> Option<Profile> {
    let want = normalize_emulation_key(raw);
    if want.is_empty() {
        return None;
    }
    Profile::VARIANTS
        .iter()
        .copied()
        .find(|candidate| normalize_emulation_key(&format!("{candidate:?}")) == want)
}

fn normalize_emulation_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// 解析 emulation：环境变量优先，缺省 [`DEFAULT_EMULATION`]。
pub fn emulation_from_env() -> Profile {
    let raw = std::env::var(EMULATION_ENV).unwrap_or_default();
    if raw.trim().is_empty() {
        return DEFAULT_EMULATION;
    }
    match parse_emulation(&raw) {
        Some(emulation) => emulation,
        None => {
            warn!(
                "[http] {EMULATION_ENV}={raw:?} 不认识，回退 {:?}",
                DEFAULT_EMULATION
            );
            DEFAULT_EMULATION
        }
    }
}

/// 按 UA 派生 `wreq_util::Platform`，让 TLS/H2 与 Windows/macOS 指纹平台保持一致。
pub fn platform_from_user_agent(user_agent: &str) -> Platform {
    if user_agent.contains("Macintosh") || user_agent.contains("Mac OS X") {
        Platform::MacOS
    } else if user_agent.contains("Android") {
        Platform::Android
    } else if user_agent.contains("Linux") {
        Platform::Linux
    } else {
        Platform::Windows
    }
}

/// 高熵 Client Hints 真值表：默认不下发，仅在同源响应头 `Accept-CH` 显式索取时按项下发。
#[derive(Debug, Clone)]
pub struct HighEntropyClientHints {
    values: Vec<(&'static str, String)>,
}

impl HighEntropyClientHints {
    pub fn from_fingerprint(fp: &crate::fingerprint::DeviceFingerprint) -> Self {
        let mut values: Vec<(&'static str, String)> = Vec::with_capacity(7);
        if !fp.ua_full_version_list.trim().is_empty() {
            values.push(("sec-ch-ua-full-version-list", fp.ua_full_version_list.clone()));
        }
        if !fp.ua_platform_version.trim().is_empty() {
            let pv = fp.ua_platform_version.trim();
            let quoted = if pv.starts_with('"') && pv.ends_with('"') {
                pv.to_string()
            } else {
                format!("\"{pv}\"")
            };
            values.push(("sec-ch-ua-platform-version", quoted));
        }
        if fp.viewport_w > 0 {
            values.push(("sec-ch-viewport-width", fp.viewport_w.to_string()));
        }
        if !fp.ua_arch.trim().is_empty() {
            let arch = fp.ua_arch.trim();
            let quoted = if arch.starts_with('"') && arch.ends_with('"') {
                arch.to_string()
            } else {
                format!("\"{arch}\"")
            };
            values.push(("sec-ch-ua-arch", quoted));
        }
        if !fp.ua_bitness.trim().is_empty() {
            let bits = fp.ua_bitness.trim();
            let quoted = if bits.starts_with('"') && bits.ends_with('"') {
                bits.to_string()
            } else {
                format!("\"{bits}\"")
            };
            values.push(("sec-ch-ua-bitness", quoted));
        }
        if !fp.ua_model.trim().is_empty() {
            values.push(("sec-ch-ua-model", fp.ua_model.clone()));
        }
        if fp.sec_ch_ua_platform.contains("Windows") {
            values.push(("sec-ch-ua-wow64", "?0".to_string()));
        }
        Self { values }
    }

    pub fn value(&self, header_name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(header_name))
            .map(|(_, v)| v.as_str())
    }
}

const SUPPORTED_HIGH_ENTROPY_CH: &[&str] = &[
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-platform-version",
    "sec-ch-viewport-width",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-model",
    "sec-ch-ua-wow64",
];

/// 按安全上下文 Origin 归一化（`https://host:port`，外加本地回环 `http://127.0.0.1` / `localhost`
/// 用于安全上下文回归测试；非安全 `http://` 外网地址返回 `None`，绝不泄露高熵头）。
pub fn accept_ch_origin(target: &str) -> Option<String> {
    let uri: wreq::Uri = target.trim().parse().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let host = uri.host()?.to_ascii_lowercase();
    let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
    if scheme != "https" && !(scheme == "http" && is_loopback) {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    Some(format!("{scheme}://{host}:{port}"))
}

#[derive(Debug, Default)]
struct AcceptChPolicy {
    by_origin: Mutex<HashMap<String, Vec<&'static str>>>,
}

impl AcceptChPolicy {
    fn observe(&self, target: &str, resp_headers: &[(String, String)]) {
        let Some(origin) = accept_ch_origin(target) else {
            return;
        };
        let mut saw_header = false;
        let mut accepted: Vec<&'static str> = Vec::new();
        for (name, value) in resp_headers {
            if !name.eq_ignore_ascii_case("accept-ch") {
                continue;
            }
            saw_header = true;
            for token in value.split(',') {
                let lower = token.trim().to_ascii_lowercase();
                if let Some(&supported) = SUPPORTED_HIGH_ENTROPY_CH
                    .iter()
                    .find(|&&cand| cand == lower)
                {
                    if !accepted.contains(&supported) {
                        accepted.push(supported);
                    }
                }
            }
        }
        if !saw_header {
            return;
        }
        if let Ok(mut map) = self.by_origin.lock() {
            if accepted.is_empty() {
                map.remove(&origin);
            } else {
                map.insert(origin, accepted);
            }
        }
    }

    fn accepted_for(&self, target: &str) -> Vec<&'static str> {
        let Some(origin) = accept_ch_origin(target) else {
            return Vec::new();
        };
        self.by_origin
            .lock()
            .ok()
            .and_then(|map| map.get(&origin).cloned())
            .unwrap_or_default()
    }
}

/// wreq 包装：Chrome emulation（TLS/HTTP2 指纹）+ cookie jar + 按源 Accept-CH 协商 + 代理 + 重试。
pub struct Client {
    inner: wreq::Client,
    jar: Arc<Jar>,
    accept_ch: AcceptChPolicy,
    high_entropy_hints: Option<HighEntropyClientHints>,
    pub policy: RetryPolicy,
    pub proxy: Option<String>,
    pub user_agent: String,
    /// 实际生效的 TLS/HTTP2 emulation（`TURB_WREQ_EMULATION` 可覆盖）。
    pub emulation: Profile,
}

impl Client {
    /// 只构造，不发请求 —— 可以在离线环境调用。
    ///
    /// emulation 取 `TURB_WREQ_EMULATION` 或默认 [`DEFAULT_EMULATION`]；要按设备指纹
    /// 切档位用 [`Client::build_with_emulation`]。
    pub fn build(user_agent: &str, proxy: Option<&str>, policy: RetryPolicy) -> Result<Self> {
        Self::build_with_emulation(user_agent, proxy, policy, None)
    }

    /// 指定 emulation 的构造入口（`None` = 走环境变量 / 默认档）。
    ///
    /// 设备指纹路径用这个把 TLS/HTTP2 档位和 UA 的 Chrome 版本对齐
    /// （UA 说 145、握手按 149 就是一眼假的组合）。
    pub fn build_with_emulation(
        user_agent: &str,
        proxy: Option<&str>,
        policy: RetryPolicy,
        emulation: Option<Profile>,
    ) -> Result<Self> {
        Self::build_with_timeout(
            user_agent,
            proxy,
            policy,
            emulation,
            DEFAULT_TIMEOUT_SECS,
        )
    }

    /// 指定超时的构造入口：出口国家探测用它（Python 侧 `timeout=10`，比注册链的
    /// 30s 短，免得一个坏代理把启动卡半分钟）。
    pub fn build_with_timeout(
        user_agent: &str,
        proxy: Option<&str>,
        policy: RetryPolicy,
        emulation: Option<Profile>,
        timeout_secs: u64,
    ) -> Result<Self> {
        let timeout_secs = timeout_secs.max(1);
        let jar = Arc::new(Jar::default());
        let emulation = emulation.unwrap_or_else(emulation_from_env);

        // `Profile` 直接 into_emulation 会默认 Platform::MacOS + headers:true，
        // 把整套 macOS 导航头（sec-ch-ua-platform:"macOS"、navigate、sec-fetch-user、
        // upgrade-insecure-requests、固定 en-US…）塞进每个 client。wreq 的 ConfigService
        // 只覆盖同名请求头、不删除未提及的默认头，结果 Windows UA 与 macOS hints 同发。
        // 这里只取 Profile 的 TLS/HTTP2 档位，关闭全部隐式头；每个请求必须显式声明
        // 自己的 accept / 语言 / CORS 或导航 sec-fetch / client hints（见 request_headers）。
        let wreq_emulation = Emulation::builder()
            .profile(emulation)
            .platform(platform_from_user_agent(user_agent))
            .headers(false)
            .build();
        let mut builder = wreq::Client::builder()
            // Chrome TLS(JA3/JA4) + HTTP/2(SETTINGS/窗口/伪头顺序)，无隐式头。
            // 注意：emulation 必须在 http1/http2/tls 细调之前设置（会覆盖）。
            .emulation(wreq_emulation)
            .cookie_provider(jar.clone())
            .timeout(Duration::from_secs(timeout_secs))
            // 手动跟随重定向，注册链需要看 302 的 Location。
            .redirect(wreq::redirect::Policy::none());

        // 唯一允许留在 wreq default_headers 里的头是 UA；其余全部由 RequestSpec 显式给。
        // 没有默认头可依赖：漏传的语言/编码/hints 会直接缺失，而不是被 macOS 默认值掩盖。
        if !user_agent.trim().is_empty() {
            builder = builder.user_agent(user_agent);
        }

        if let Some(raw) = proxy {
            if !raw.trim().is_empty() {
                builder = builder.proxy(proxy_from_url(raw)?);
            }
        }

        let inner = builder.build().context("构建 wreq HTTP client 失败")?;
        debug!(
            "[http] client 就绪：emulation={emulation:?} proxy={} timeout={timeout_secs}s",
            proxy.map(str::trim).filter(|p| !p.is_empty()).unwrap_or("<直连>")
        );
        Ok(Self {
            inner,
            jar,
            accept_ch: AcceptChPolicy::default(),
            high_entropy_hints: None,
            policy,
            proxy: proxy.map(str::to_string),
            user_agent: user_agent.to_string(),
            emulation,
        })
    }

    /// 绑定当前账号指纹的高熵 Client Hints 真值表：仅在目标 Origin 响应 `Accept-CH`
    /// 明确索取且请求本身携带 `sec-ch-ua` 时按项下发，绝不跨源泄露。
    pub fn with_fingerprint_hints(
        mut self,
        fp: Option<&crate::fingerprint::DeviceFingerprint>,
    ) -> Self {
        if fp.is_some_and(|f| f.browser_family == "firefox" || f.sec_ch_ua.is_empty()) {
            self.high_entropy_hints = None;
        } else {
            self.high_entropy_hints = fp.map(HighEntropyClientHints::from_fingerprint);
        }
        self
    }

    /// 当前 jar 里对 `url` 的 Cookie 头（落库/调试用）。
    ///
    /// wreq 的 [`Jar`] 不再提供 `cookies(&url)`，改走 [`CookieStore::cookies`]：
    /// 按 HTTP/1.1 规则序列化成单条 `Cookie` 头（`a=1; b=2`），与 reqwest 时代一致。
    pub fn cookie_header_for(&self, url: &str) -> String {
        let Ok(uri) = url.parse::<wreq::Uri>() else {
            return String::new();
        };
        match self.jar.cookies(&uri, wreq::Version::HTTP_11) {
            Cookies::Compressed(value) => value.to_str().unwrap_or_default().to_string(),
            Cookies::Uncompressed(values) => values
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect::<Vec<_>>()
                .join("; "),
            _ => String::new(),
        }
    }

    /// 恢复历史持久化的 `name=value; name2=value2` Cookie 头到 jar（注册断点恢复用）。
    /// 返回成功载入的 cookie 数；空值/无等号段忽略。
    pub fn restore_cookie_header(&self, url: &str, header: &str) -> usize {
        let mut restored = 0usize;
        for part in header.split(';') {
            let part = part.trim();
            if part.is_empty() || !part.contains('=') {
                continue;
            }
            self.jar.add(part.to_string(), url);
            restored += 1;
        }
        restored
    }

    /// 发送请求（带重试）。5xx / 429 / 传输错误按 [`RetryPolicy`] 重试。
    pub async fn execute(&self, spec: &RequestSpec) -> Result<HttpResponse> {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let result = self.send_once(spec).await;

            let (retryable, status) = match &result {
                Ok(resp) => (
                    !resp.is_success() && self.policy.should_retry(attempt, Some(resp.status)),
                    Some(resp.status),
                ),
                Err(_) => (self.policy.should_retry(attempt, None), None),
            };

            if !retryable {
                return result;
            }

            let retry_after = result.as_ref().ok().and_then(|r| r.header("retry-after"));
            let delay = self.policy.effective_delay_ms(attempt, retry_after);
            match status {
                Some(code) => warn!(
                    "[http] {} 返回 {}（第 {}/{} 次），{}ms 后重试",
                    spec.label, code, attempt, self.policy.max_attempts, delay
                ),
                None => warn!(
                    "[http] {} 传输失败（第 {}/{} 次），{}ms 后重试",
                    spec.label, attempt, self.policy.max_attempts, delay
                ),
            }
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }

    async fn send_once(&self, spec: &RequestSpec) -> Result<HttpResponse> {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut headers = HeaderMap::new();
        for (name, value) in &spec.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("非法 header 名: {name}"))?;
            let value =
                HeaderValue::from_str(value).with_context(|| format!("非法 header 值: {value}"))?;
            headers.insert(name, value);
        }
        if spec
            .headers
            .iter()
            .all(|(n, _)| !n.eq_ignore_ascii_case("user-agent"))
        {
            headers.insert(
                USER_AGENT,
                HeaderValue::from_str(&self.user_agent).context("UA 非法")?,
            );
        }
        if spec.body.is_some()
            && spec
                .headers
                .iter()
                .all(|(n, _)| !n.eq_ignore_ascii_case("content-type"))
        {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        if let Some(raw) = &spec.raw_body {
            if spec
                .headers
                .iter()
                .all(|(n, _)| !n.eq_ignore_ascii_case("content-type"))
            {
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_str(raw.content_type).context("raw body content-type 非法")?,
                );
            }
        }
        // 按 Origin 动态响应服务端 `Accept-CH` 索取的高熵 Client Hints：
        // 只有携带低熵 `sec-ch-ua` 的浏览器请求才参与协商，避免污染第三方非浏览器探针。
        if let Some(hints) = self.high_entropy_hints.as_ref() {
            if headers.contains_key("sec-ch-ua") {
                for ch_name in self.accept_ch.accepted_for(&spec.url) {
                    if headers.contains_key(ch_name) {
                        continue;
                    }
                    if let Some(val) = hints.value(ch_name) {
                        if let (Ok(hn), Ok(hv)) = (
                            HeaderName::from_bytes(ch_name.as_bytes()),
                            HeaderValue::from_str(val),
                        ) {
                            headers.insert(hn, hv);
                        }
                    }
                }
            }
        }

        let orig_headers = if self.user_agent.contains("Firefox/") {
            firefox_orig_headers(&headers)
        } else {
            chrome_orig_headers(&headers)
        };
        debug!("[http] {} {}", spec.method, mask_url_query_secrets(&spec.url));
        let mut request = self
            .inner
            .request(spec.method.to_wreq(), spec.url.as_str())
            .headers(headers)
            .orig_headers(orig_headers);
        if let Some(raw) = &spec.raw_body {
            request = request.body(raw.text.clone());
        } else if let Some(body) = &spec.body {
            request = request.body(body.to_string());
        }

        let resp = request.send().await.with_context(|| {
            format!(
                "请求失败: {} {} ({})",
                spec.method,
                mask_url_query_secrets(&spec.url),
                spec.label
            )
        })?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect::<Vec<_>>();
        self.accept_ch.observe(&spec.url, &headers);
        let body = resp.text().await.context("读取响应正文失败")?;
        if matches!(
            crate::env_compat::var("LOG").unwrap_or_default().as_str(),
            "debug" | "trace"
        ) {
            let preview: String = body.chars().take(200).collect();
            eprintln!("[http] <- {} {} ({}) {}", status, spec.method, spec.label, preview);
        }
        if let Some(dir) = crate::env_compat::var_trimmed("DUMP_DIR") {
            let _ = std::fs::create_dir_all(&dir);
            let base = format!("{:03}-{}-{}", seq, spec.label, status);
            let path = std::path::Path::new(&dir).join(format!("{base}.body"));
            let _ = std::fs::write(path, body.as_bytes());
            let mut meta = format!("{} {}\n", spec.method, mask_url_query_secrets(&spec.url));
            for (k, v) in &spec.headers {
                meta.push_str(&format!("> {k}: {}\n", mask_dump_header_value(k, v)));
            }
            for (k, v) in &headers {
                meta.push_str(&format!("< {k}: {}\n", mask_dump_header_value(k, v)));
            }
            let _ = std::fs::write(std::path::Path::new(&dir).join(format!("{base}.meta")), meta);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

/// 构造贴合真实 Chrome 152–157 的线缆头顺序（用于 HTTP/2 帧头序与 JA4H 对齐）。
///
/// 关闭 `wreq-util` 默认头后 `Emulation.orig_headers` 为空；此处显式按文档导航与
/// Fetch/XHR 两种上下文排序，确保 `sec-ch-ua*` / `user-agent` / `sec-fetch-*` /
/// `accept-encoding` / `accept-language` / `cookie` / `priority` 顺序与真机一致，
/// 且所有应用自定义头（`oai-*` / `openai-sentinel-*` / `x-datadog-*` 等）稳定落于中段。
fn chrome_orig_headers(headers: &HeaderMap) -> OrigHeaderMap {
    const NAV_PREFIX: &[&str] = &[
        "host",
        "connection",
        "cache-control",
        "pragma",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "sec-ch-ua-arch",
        "sec-ch-ua-bitness",
        "sec-ch-ua-full-version-list",
        "sec-ch-ua-model",
        "sec-ch-ua-platform-version",
        "sec-ch-ua-wow64",
        "sec-ch-viewport-width",
        "upgrade-insecure-requests",
        "user-agent",
        "accept",
    ];
    const NAV_SUFFIX: &[&str] = &[
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-user",
        "sec-fetch-dest",
        "referer",
        "accept-encoding",
        "accept-language",
        "cookie",
        "priority",
    ];
    const XHR_PREFIX: &[&str] = &[
        "host",
        "connection",
        "content-length",
        "cache-control",
        "pragma",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "sec-ch-ua-arch",
        "sec-ch-ua-bitness",
        "sec-ch-ua-full-version-list",
        "sec-ch-ua-model",
        "sec-ch-ua-platform-version",
        "sec-ch-ua-wow64",
        "sec-ch-viewport-width",
        "user-agent",
        "content-type",
        "authorization",
        "accept",
    ];
    const XHR_SUFFIX: &[&str] = &[
        "origin",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "referer",
        "accept-encoding",
        "accept-language",
        "cookie",
        "priority",
    ];

    let is_nav = headers
        .get("sec-fetch-mode")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("navigate"));
    let (prefix, suffix) = if is_nav {
        (NAV_PREFIX, NAV_SUFFIX)
    } else {
        (XHR_PREFIX, XHR_SUFFIX)
    };

    let mut orig = OrigHeaderMap::with_capacity(prefix.len() + suffix.len() + headers.keys_len());
    for &name in prefix {
        orig.insert(name);
    }
    for name in headers.keys() {
        let s = name.as_str();
        if !prefix.contains(&s) && !suffix.contains(&s) {
            orig.insert(name.clone());
        }
    }
    for &name in suffix {
        orig.insert(name);
    }
    orig
}

/// 构造贴合桌面 Firefox (Gecko) 的线缆头顺序，避免与 Chromium 头序混淆。
fn firefox_orig_headers(headers: &HeaderMap) -> OrigHeaderMap {
    const PREFIX: &[&str] = &[
        "host",
        "user-agent",
        "accept",
        "accept-language",
        "accept-encoding",
        "referer",
        "content-type",
        "authorization",
        "content-length",
        "origin",
        "connection",
    ];
    const SUFFIX: &[&str] = &[
        "upgrade-insecure-requests",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
        "cookie",
        "priority",
        "te",
    ];

    let mut orig = OrigHeaderMap::with_capacity(PREFIX.len() + SUFFIX.len() + headers.keys_len());
    for &name in PREFIX {
        orig.insert(name);
    }
    for name in headers.keys() {
        let s = name.as_str();
        if !PREFIX.contains(&s) && !SUFFIX.contains(&s) {
            orig.insert(name.clone());
        }
    }
    for &name in SUFFIX {
        orig.insert(name);
    }
    orig
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_from_url_sets_explicit_basic_auth_for_percent_encoded_userinfo() {
        // 假凭据：user 内允许带冒号/百分号编码，按最后一个冒号切成 user/pass。
        let proxy = proxy_from_url(
            "http://user-region-US-sid-0123abcd-t-30:p%40ss@proxy.example.com:3010",
        )
        .unwrap();
        let debug = format!("{proxy:?}");
        assert!(
            debug.contains("auth: Some("),
            "CONNECT 必须拿到显式 Basic 凭据: {debug}"
        );
        assert!(debug.contains("proxy.example.com:3010/"), "{debug}");
        // 主机没被 userinfo 污染
        assert!(debug.contains("scheme: All(http://"), "{debug}");
    }

    #[test]
    fn proxy_from_url_without_userinfo_keeps_plain_http_proxy() {
        let proxy = proxy_from_url("proxy.example.com:3010").unwrap();
        let debug = format!("{proxy:?}");
        assert!(debug.contains("auth: None"), "{debug}");
        assert!(debug.contains("scheme: All(http://proxy.example.com:3010/)"), "{debug}");
    }

    #[test]
    fn effective_delay_ms_respects_retry_after_and_jitter_bounds() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.delay_ms(1), 400);
        for _ in 0..32 {
            let d = policy.effective_delay_ms(1, None);
            assert!((400..=500).contains(&d), "无 Retry-After 时应落在 [400, 500]: {d}");
            let r = policy.effective_delay_ms(1, Some("3"));
            assert!((3000..=3750).contains(&r), "Retry-After: 3 时应落在 [3000, 3750]: {r}");
            let capped = policy.effective_delay_ms(1, Some("999"));
            assert!((120_000..=150_000).contains(&capped), "Retry-After 上限应 clamp 至 120s: {capped}");
        }
        let zero = RetryPolicy {
            base_delay_ms: 0,
            ..RetryPolicy::default()
        };
        assert_eq!(zero.effective_delay_ms(1, None), 0);
        assert_eq!(zero.effective_delay_ms(1, Some("0")), 0);
    }

    #[test]
    fn mask_dump_header_value_redacts_sensitive_headers_only() {
        assert_eq!(mask_dump_header_value("Authorization", "Bearer abcdefghijklmn"), "Bearer a...[REDACTED]");
        assert_eq!(mask_dump_header_value("cookie", "short"), "[REDACTED]");
        assert_eq!(mask_dump_header_value("Set-Cookie", "sid=123456789; HttpOnly"), "sid=1234...[REDACTED]");
        assert_eq!(mask_dump_header_value("Proxy-Authorization", "Basic secretval"), "Basic se...[REDACTED]");
        assert_eq!(mask_dump_header_value("X-API-Key", "k_1234567890"), "k_123456...[REDACTED]");
        assert_eq!(mask_dump_header_value("Content-Type", "application/json"), "application/json");
    }
}

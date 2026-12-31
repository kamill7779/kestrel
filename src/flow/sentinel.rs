//! sentinel token 源：`requirements → /sentinel/req → turnstile t → (可选) SO`。
//!
//! 这是 Python `sentinel_py.get_sentinel_token_py()` 的 Rust 版，链路逐段对齐
//! （字段名、请求头、JSON 键序都一样）：
//!
//! | 步骤 | Python | 本模块 |
//! |---|---|---|
//! | 1. requirements token | `requirements_token(profile, sid)` | [`crate::token::requirements_token`] |
//! | 2. 换 challenge | `_fetch_challenge()` → `POST /backend-api/sentinel/req` | [`ChallengeTransport`] |
//! | 3. `p`（enforcement） | `enforcement_token(challenge, profile, sid)`，失败回退 requirements | [`crate::token::enforcement_token`] |
//! | 4. `t`（turnstile） | `_run_program(turnstile.dx, request_p)` | [`MintEngine::mint_t`] → `mint::mint_t` |
//! | 5. `so`（可选） | `collector_dx` + `snapshot_dx` | [`MintEngine::mint_so`]（**TODO：桩**） |
//! | 6. 组装 | `json.dumps({"p","t","c","id","flow"}, separators=(",",":"))` | [`token_payload_json`] / [`so_payload_json`] |
//!
//! ### 为什么同步 trait 里还能发 HTTP
//! [`SentinelTokenSource::token`] 是同步的（编排层与单测都按同步用），但 `http::Client`
//! 是 async 的。所以 [`HttpTransport`] 起一个短命线程 + 它自己的 current-thread
//! runtime 去 `block_on`，结果经 channel 回传 —— 这样既不会在调用方的 tokio runtime
//! 里嵌套 `block_on`（那会 panic），也不要求调用方是 multi-thread runtime。
//! 测试则完全绕开 HTTP：注入 [`ChallengeTransport`] / [`MintEngine`] 的闭包实现即可。
//!
//! ### 与 Python 的已知差异
//! * Python 的 `p` 用 `request_p`（requirements token）当 dx 程序的 XOR key，本模块一致。
//! * `sid` / PoW seed 每次都新铸（Python 每次调用 `uuid.uuid4()`），因此同一
//!   `flow` 连两次的 token 一定不同 —— 与线上 sdk.js 行为一致。
//! * SO token 走 [`crate::so::mint_so_with_rng`]（真随机的事件序列）；拿不到 so blob
//!   时降级为"不带 `openai-sentinel-so-token` 头"，与 Python 同路径行为一致。

use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value as JsonValue;
use tracing::{debug, info, warn};

use super::http;
use super::sentinel_guard::{
    global_metrics, global_sdk_assets, FingerprintContractGuard, SentinelMetricsObserver,
};
use super::sentinel_recorder::{RecordedInteractionEvent, SessionInteractionRecorder};
use super::sentinel_tiered::{
    browser_flows_from_env, tiered_fail_open_from_env, RemoteSentinelConfig, RemoteSentinelSource,
    TieredSentinelSource,
};
use super::{SentinelToken, SentinelTokenSource};
use crate::fingerprint::DeviceFingerprint;
use crate::mint;
use crate::token::{
    enforcement_token, json_string, requirements_token, Profile, ProfileOptions, Rng, TokenCtx,
};

// ─────────────────────────── 常量 ───────────────────────────

/// `/sentinel/req` 端点（与 Python `SENTINEL_REQ_URL` 一致）。
pub const SENTINEL_REQ_URL: &str = "https://sentinel.openai.com/backend-api/sentinel/req";
/// sentinel frame 页面（Referer 用）。
pub const SENTINEL_FRAME_URL: &str = "https://sentinel.openai.com/backend-api/sentinel/frame.html";
/// sentinel 站点 Origin。
pub const SENTINEL_ORIGIN: &str = "https://sentinel.openai.com";
/// sdk.js 版本号（与 [`crate::token::SENTINEL_VERSION`] 同一个值）。
pub const SENTINEL_VERSION: &str = crate::token::SENTINEL_VERSION;
/// 线上 `flow::sentinel` 默认使用的 SDK 版本号（离线 `crate::token::SENTINEL_VERSION` 保持不变以兼容对拍）。
pub const DEFAULT_LIVE_SENTINEL_VERSION: &str = "20261031bd56";

/// 获取当前线上生效的 Sentinel SDK 版本号（优先读取 `KESTREL_SDK_VERSION`，兼容 `SENTINEL_SDK_VERSION`）。
pub fn active_sentinel_version() -> String {
    crate::env_compat::var_trimmed("SDK_VERSION")
        .unwrap_or_else(|| DEFAULT_LIVE_SENTINEL_VERSION.to_string())
}

/// 获取当前线上生效的 Sentinel SDK 脚本 URL。
pub fn active_sentinel_sdk_url() -> String {
    format!(
        "https://sentinel.openai.com/sentinel/{}/sdk.js",
        active_sentinel_version()
    )
}

/// `/sentinel/req` 的 content-type（Python `REQ_HEADERS["content-type"]`）。
pub const REQ_CONTENT_TYPE: &str = "text/plain;charset=UTF-8";

/// 注册链用到的 flow 名（对齐 `auth_flow.py` 里的字面量）。
pub const FLOW_AUTHORIZE_CONTINUE: &str = "authorize_continue";
pub const FLOW_USERNAME_PASSWORD_CREATE: &str = "username_password_create";
pub const FLOW_EMAIL_OTP: &str = "email_otp";
pub const FLOW_EMAIL_OTP_VALIDATE: &str = "email_otp_validate";
pub const FLOW_CREATE_ACCOUNT: &str = "oauth_create_account";

/// Referer：`frame.html?sv=<sdk 版本>`。
pub fn frame_referer() -> String {
    format!("{SENTINEL_FRAME_URL}?sv={}", active_sentinel_version())
}

/// `/sentinel/req` 的请求头（对齐 Python `REQ_HEADERS`）。
///
/// 注意：这里**不**带 `user-agent`，由 [`super::http::Client`] 统一补上（保持
/// 指纹只在一处配置）。
pub fn request_headers(accept_language: &str) -> Vec<(String, String)> {
    vec![
        ("accept".to_string(), "*/*".to_string()),
        ("accept-language".to_string(), accept_language.to_string()),
        (
            "accept-encoding".to_string(),
            "gzip, deflate, br, zstd".to_string(),
        ),
        ("content-type".to_string(), REQ_CONTENT_TYPE.to_string()),
        ("origin".to_string(), SENTINEL_ORIGIN.to_string()),
        ("referer".to_string(), frame_referer()),
        ("sec-fetch-dest".to_string(), "empty".to_string()),
        ("sec-fetch-mode".to_string(), "cors".to_string()),
        ("sec-fetch-site".to_string(), "same-origin".to_string()),
    ]
}

/// `GET sentinel frame.html?sv=<version>` —— 密码页 iframe 的一次导航。
///
/// 对齐 Python `issue_password_page_bundle` 第一步的 `_sentinel_wire_headers`：
/// accept 是 HTML 列表、`sec-fetch-dest: iframe` / `mode: navigate` /
/// `site: same-site`、`sec-fetch-user: ?1`、`upgrade-insecure-requests: 1`，带
/// client hints，Referer 是 auth 根。UA 由 `http::Client` 统一补。
pub fn frame_spec(builder: &super::auth::AuthRequestBuilder) -> http::RequestSpec {
    let mut headers: Vec<(String, String)> = vec![
        (
            "accept".to_string(),
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
        ),
        ("accept-language".to_string(), builder.accept_language().to_string()),
        (
            "accept-encoding".to_string(),
            "gzip, deflate, br, zstd".to_string(),
        ),
        ("referer".to_string(), format!("{}/", super::auth::AUTH_BASE)),
        ("sec-fetch-dest".to_string(), "iframe".to_string()),
        ("sec-fetch-mode".to_string(), "navigate".to_string()),
        ("sec-fetch-site".to_string(), "same-site".to_string()),
        ("sec-fetch-user".to_string(), "?1".to_string()),
        (
            "upgrade-insecure-requests".to_string(),
            "1".to_string(),
        ),
        ("priority".to_string(), "u=0, i".to_string()),
    ];
    if let Some(hints) = builder.client_hints() {
        headers.push(("sec-ch-ua".to_string(), hints.sec_ch_ua.clone()));
        headers.push(("sec-ch-ua-mobile".to_string(), hints.sec_ch_ua_mobile.clone()));
        headers.push((
            "sec-ch-ua-platform".to_string(),
            hints.sec_ch_ua_platform.clone(),
        ));
    }
    http::RequestSpec::get(
        "sentinel.frame",
        format!("{SENTINEL_FRAME_URL}?sv={}", active_sentinel_version()),
    )
    .with_headers(headers)
}

// ─────────────────────────── JSON 组装 ───────────────────────────

/// `json.dumps(pairs, separators=(",", ":"))`：**保持给定键序**、无空格。
///
/// 字符串转义复用 [`crate::token::json_string`]（等价于 `ensure_ascii=False`）。
/// 之所以不用 `serde_json::Value`：它按键名字典序输出，`p/t/c/id/flow` 会变成
/// `c/flow/id/p/t`，与 Python 逐字节对不上。
pub fn compact_json(pairs: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(64);
    out.push('{');
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&json_string(key));
        out.push(':');
        out.push_str(&json_string(value));
    }
    out.push('}');
    out
}

/// `openai-sentinel-token` 头的载荷：
/// `{"p":<enforcement>,"t":<turnstile>,"c":<challenge.token>,"id":<device_id>,"flow":<flow>}`。
pub fn token_payload_json(
    enforcement: &str,
    t: &str,
    c: &str,
    device_id: &str,
    flow: &str,
) -> String {
    compact_json(&[
        ("p", enforcement),
        ("t", t),
        ("c", c),
        ("id", device_id),
        ("flow", flow),
    ])
}

/// `openai-sentinel-so-token` 头的载荷：
/// `{"so":<blob>,"c":<challenge.token>,"id":<device_id>,"flow":<flow>}`。
pub fn so_payload_json(so: &str, c: &str, device_id: &str, flow: &str) -> String {
    compact_json(&[("so", so), ("c", c), ("id", device_id), ("flow", flow)])
}

// ─────────────────────────── /sentinel/req ───────────────────────────

/// 一次 `/sentinel/req` 的请求：`{"p":<requirements token>,"id":<device id>,"flow":<flow>}`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeRequest {
    /// requirements token（同时是 dx 程序的 XOR key）。
    pub p: String,
    /// 设备 id（`oai-device-id` / `did`）。
    pub device_id: String,
    pub flow: String,
}

impl ChallengeRequest {
    pub fn new(
        p: impl Into<String>,
        device_id: impl Into<String>,
        flow: impl Into<String>,
    ) -> Self {
        Self {
            p: p.into(),
            device_id: device_id.into(),
            flow: flow.into(),
        }
    }

    /// 紧凑 JSON 正文（Python 的 `separators=(",",":")`，键序 `p,id,flow`）。
    pub fn body_text(&self) -> String {
        compact_json(&[
            ("p", &self.p),
            ("id", &self.device_id),
            ("flow", &self.flow),
        ])
    }

    /// 可直接交给 [`super::http::Client`] 的请求描述（离线可断言）。
    pub fn spec(&self, accept_language: &str) -> http::RequestSpec {
        http::RequestSpec::post_raw(
            "sentinel.req",
            SENTINEL_REQ_URL,
            Some(request_headers(accept_language)),
            REQ_CONTENT_TYPE,
            self.body_text(),
        )
    }
}

// ─────────────────────────── challenge ───────────────────────────

/// `/sentinel/req` 的响应（Python 侧就是那个 dict）。
#[derive(Debug, Clone)]
pub struct Challenge {
    raw: JsonValue,
}

impl Challenge {
    /// 从响应正文解析；必须是 JSON 对象（对齐 Python 的 `不是 JSON 对象` 报错）。
    pub fn from_body(body: &str) -> Result<Self> {
        let raw: JsonValue = serde_json::from_str(body)
            .with_context(|| format!("sentinel challenge 不是合法 JSON: {}", snippet(body)))?;
        Self::from_json(raw)
    }

    pub fn from_json(raw: JsonValue) -> Result<Self> {
        if !raw.is_object() {
            bail!("sentinel challenge 响应不是 JSON 对象");
        }
        Ok(Self { raw })
    }

    /// 从 sample 文件那种 `{"challenge": {...}, ...}` 结构里取 challenge。
    ///
    /// 兼容三种形态：整个 blob 就是 challenge / `/challenge` / `/sentinel`。
    pub fn from_blob(blob: &JsonValue) -> Result<Self> {
        let candidate = blob
            .get("challenge")
            .or_else(|| blob.get("sentinel"))
            .unwrap_or(blob);
        Self::from_json(candidate.clone())
    }

    pub fn raw(&self) -> &JsonValue {
        &self.raw
    }

    /// `c` 值：`challenge.token`（Python `str(challenge.get("token") or "")`）。
    pub fn c_value(&self) -> String {
        str_field(&self.raw, "token")
    }

    /// turnstile dx 程序（base64(XOR(JSON, p))）；缺失时返回 `None`。
    pub fn turnstile_dx(&self) -> Option<&str> {
        self.raw
            .pointer("/turnstile/dx")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    /// `proofofwork` 块（交给 [`crate::token::enforcement_token`]）。
    pub fn proofofwork(&self) -> Option<&JsonValue> {
        self.raw.get("proofofwork")
    }

    /// `so.required`（Python 的 `bool((challenge.get("so") or {}).get("required"))`）。
    pub fn so_required(&self) -> bool {
        truthy(self.raw.pointer("/so/required"))
    }

    /// SO collector 程序（`so.collector_dx`）。
    pub fn collector_dx(&self) -> Option<&str> {
        self.raw
            .pointer("/so/collector_dx")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    /// SO snapshot 程序（`so.snapshot_dx`）。
    pub fn snapshot_dx(&self) -> Option<&str> {
        self.raw
            .pointer("/so/snapshot_dx")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    }

    pub fn persona(&self) -> String {
        str_field(&self.raw, "persona")
    }

    pub fn expire_after(&self) -> Option<i64> {
        self.raw.get("expire_after").and_then(|v| v.as_i64())
    }
}

/// `str(value or "")`（Python 真值语义）。
fn str_field(raw: &JsonValue, key: &str) -> String {
    match raw.get(key) {
        None | Some(JsonValue::Null) => String::new(),
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Bool(b)) => b.to_string(),
        Some(JsonValue::Number(n)) => n.to_string(),
        Some(_) => String::new(),
    }
}

/// Python `bool(x)`。
fn truthy(value: Option<&JsonValue>) -> bool {
    match value {
        None | Some(JsonValue::Null) => false,
        Some(JsonValue::Bool(b)) => *b,
        Some(JsonValue::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Some(JsonValue::String(s)) => !s.is_empty(),
        Some(JsonValue::Array(a)) => !a.is_empty(),
        Some(JsonValue::Object(o)) => !o.is_empty(),
    }
}

fn snippet(body: &str) -> String {
    let head: String = body.chars().take(200).collect();
    if body.chars().count() > 200 {
        format!("{head}…")
    } else {
        head
    }
}

// ─────────────────────────── 传输抽象 ───────────────────────────

/// 把 [`ChallengeRequest`] 变成 [`Challenge`] 的传输层。
///
/// 生产实现是 [`HttpTransport`]；单测/上层可直接注入闭包（本 trait 对所有
/// `Fn(&ChallengeRequest) -> Result<Challenge>` 有 blanket impl）。
pub type BoxChallengeFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Challenge>> + Send + 'a>>;

pub trait ChallengeTransport: Send + Sync {
    fn fetch(&self, request: &ChallengeRequest) -> Result<Challenge>;

    /// 异步取 challenge。默认退回同步 `fetch`（单测闭包 / 旧实现无需改动）；
    /// [`HttpTransport`] 覆盖它为直接 `await` `http::Client::execute`，避免每次取 token
    /// 都起短命 OS 线程 + 临时 Tokio runtime。
    fn fetch_async<'a>(&'a self, request: &'a ChallengeRequest) -> BoxChallengeFuture<'a> {
        Box::pin(async move { self.fetch(request) })
    }
}

impl<F> ChallengeTransport for F
where
    F: Fn(&ChallengeRequest) -> Result<Challenge> + Send + Sync,
{
    fn fetch(&self, request: &ChallengeRequest) -> Result<Challenge> {
        self(request)
    }
}

/// 生产传输：`POST https://sentinel.openai.com/backend-api/sentinel/req`。
pub struct HttpTransport {
    client: Arc<http::Client>,
    accept_language: String,
    /// 仅测试/诊断可覆盖目标 URL；生产固定为 `SENTINEL_REQ_URL`。
    req_url: Option<String>,
}

impl HttpTransport {
    pub fn new(client: Arc<http::Client>, accept_language: impl Into<String>) -> Self {
        Self {
            client,
            accept_language: accept_language.into(),
            req_url: None,
        }
    }

    /// 把 `/sentinel/req` 指向本地回环等测试端点；不改变请求头组装逻辑。
    pub fn with_req_url(mut self, req_url: impl Into<String>) -> Self {
        self.req_url = Some(req_url.into());
        self
    }

    /// 同步/异步/首轮 bundle 的唯一最终请求组装点。wreq 隐式头关闭后，任何一条
    /// 传输分支漏掉这里都会让生产 /sentinel/req 缺 client hints；因此禁止各自直接
    /// 调用 `request.spec()`。
    fn prepared_spec(&self, request: &ChallengeRequest) -> http::RequestSpec {
        let mut spec = request.spec(&self.accept_language);
        if let Some(url) = self.req_url.as_deref() {
            spec.url = url.to_string();
        }
        spec.headers = http::xhr_wire_headers(
            spec.headers,
            &self.client.user_agent,
            &self.accept_language,
        );
        spec
    }
}

fn parse_challenge_response(response: http::HttpResponse) -> Result<Challenge> {
    if !response.is_success() {
        bail!(
            "sentinel/req HTTP {}: {}",
            response.status,
            snippet(&response.body)
        );
    }
    Challenge::from_body(&response.body)
}

impl ChallengeTransport for HttpTransport {
    fn fetch(&self, request: &ChallengeRequest) -> Result<Challenge> {
        let spec = self.prepared_spec(request);
        let client = Arc::clone(&self.client);

        // 同步 trait + 异步客户端：起一个短命线程，给它自己的 current-thread runtime。
        // 这样不会嵌套 `block_on` 到调用方的 runtime 里（那会 panic），也不要求
        // 调用方是 multi-thread runtime。
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("sentinel-req".to_string())
            .spawn(move || {
                let outcome = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(client.execute(&spec)),
                    Err(err) => Err(anyhow!("创建 sentinel/req runtime 失败: {err}")),
                };
                let _ = tx.send(outcome);
            })
            .context("启动 sentinel/req 线程失败")?;

        let response = rx
            .recv()
            .context("sentinel/req 线程无响应（发送失败）")?
            .context("sentinel/req 请求失败")?;

        parse_challenge_response(response)
    }

    fn fetch_async<'a>(&'a self, request: &'a ChallengeRequest) -> BoxChallengeFuture<'a> {
        let spec = self.prepared_spec(request);
        let client = Arc::clone(&self.client);
        Box::pin(async move {
            let response = client
                .execute(&spec)
                .await
                .context("sentinel/req 请求失败")?;
            parse_challenge_response(response)
        })
    }
}

// ─────────────────────────── PoW / VM 引擎 ───────────────────────────

/// SO token 生成结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoMint {
    /// so 模块就绪，产出了 so blob。
    Ready(String),
    /// so 模块尚未落地（当前是桩）：携带原因，调用方应降级并告警。
    NotReady(String),
    /// 没有 so 依赖（`collector_dx` 为空）。
    Skipped,
}

impl SoMint {
    pub fn is_ready(&self) -> bool {
        matches!(self, SoMint::Ready(blob) if !blob.is_empty())
    }

    /// 产出的 blob（仅 `Ready` 且非空时）。
    pub fn blob(&self) -> Option<&str> {
        match self {
            SoMint::Ready(blob) if !blob.is_empty() => Some(blob.as_str()),
            _ => None,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            SoMint::NotReady(reason) => Some(reason.as_str()),
            SoMint::Ready(_) | SoMint::Skipped => None,
        }
    }
}

/// `t` / `so` 的本地计算引擎（纯 CPU，不联网）。
///
/// 抽成 trait 是为了让单测能断言"调用顺序 + 入参"，不用真跑 dx 程序。
pub trait MintEngine: Send + Sync {
    /// 引擎名称（用于观测指标与日志区分 `vm` / `js-quickjs` / 自定义引擎）。
    fn engine_name(&self) -> &'static str {
        "custom"
    }

    /// 跑 `turnstile.dx`，得到 `t`（`p` 同时是 XOR key）。
    fn mint_t(&self, dx: &str, p: &str, profile: &Profile) -> Result<String>;
    /// 跑 SO 的 collector + snapshot，得到 so blob。
    fn mint_so(
        &self,
        collector_dx: &str,
        snapshot_dx: Option<&str>,
        p: &str,
        profile: &Profile,
    ) -> SoMint;

    /// 支持传入真实会话交互录制事件的 SO 生成方法。
    ///
    /// 默认回落至 [`Self::mint_so`]，保证已有自定义引擎与单测替身 100% 兼容。
    fn mint_so_with_events(
        &self,
        collector_dx: &str,
        snapshot_dx: Option<&str>,
        p: &str,
        profile: &Profile,
        _events: &[RecordedInteractionEvent],
    ) -> SoMint {
        self.mint_so(collector_dx, snapshot_dx, p, profile)
    }
}

/// 生产引擎：[`crate::mint::mint_t`] + [`mint_so_best_effort`]。
#[derive(Debug, Default, Clone, Copy)]
pub struct VmMintEngine;

impl MintEngine for VmMintEngine {
    fn engine_name(&self) -> &'static str {
        "vm"
    }

    fn mint_t(&self, dx: &str, p: &str, profile: &Profile) -> Result<String> {
        mint::mint_t_live(dx, p, profile).map_err(|err| anyhow!("mint_t 失败: {err}"))
    }

    fn mint_so(
        &self,
        collector_dx: &str,
        snapshot_dx: Option<&str>,
        p: &str,
        profile: &Profile,
    ) -> SoMint {
        mint_so_best_effort(collector_dx, snapshot_dx, p, profile)
    }

    fn mint_so_with_events(
        &self,
        collector_dx: &str,
        snapshot_dx: Option<&str>,
        p: &str,
        profile: &Profile,
        events: &[RecordedInteractionEvent],
    ) -> SoMint {
        mint_so_best_effort_with_events(collector_dx, snapshot_dx, p, profile, events)
    }
}

/// 当前进程生效的引擎模式字符串（缺省为最高抗风控模式 `auto`）。
pub fn active_engine_mode() -> String {
    let raw = crate::env_compat::var("ENGINE").unwrap_or_else(|_| "auto".to_string());
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "vm" | "js" | "auto" => norm,
        _ => "auto".to_string(),
    }
}

/// 按环境变量 `SENTINEL_ENGINE=vm|js|auto` 选择进程内默认引擎。
///
/// * 缺省 `auto`（最高抗风控模式：优先启用嵌入式 QuickJS 隔离引擎，未配置外部脚本或失败时自动回退 `VmMintEngine`）；
/// * 设置 `SENTINEL_ENGINE=vm` 可强制走纯内置 VM；设置 `js` 则优先 QuickJS 并按 `SENTINEL_JS_FALLBACK_VM` 决定是否降级。
pub fn default_mint_engine() -> Arc<dyn MintEngine> {
    let mode = active_engine_mode();
    match mode.as_str() {
        "js" | "auto" => {
            #[cfg(feature = "js-runtime")]
            {
                let mut cfg = crate::js_runtime::JsRuntimeConfig::from_env();
                if mode == "auto" {
                    cfg.fallback_to_vm = true;
                }
                Arc::new(crate::js_runtime::JsRuntimeMintEngine::new(cfg))
            }
            #[cfg(not(feature = "js-runtime"))]
            {
                if mode == "js" {
                    warn!(
                        mode = %mode,
                        "[sentinel] 配置了 SENTINEL_ENGINE=js 但当前二进制未启用 `js-runtime` feature，回退至内置 VmMintEngine"
                    );
                }
                Arc::new(VmMintEngine)
            }
        }
        _ => Arc::new(VmMintEngine),
    }
}

/// SO token 生成：`collector → dispatch_behavior → snapshot` → `so` blob。
///
/// 真实现是 [`crate::so::mint_so_with_rng`]（collector 与 snapshot 共用一个 VM；
/// 生产路径要真人化的事件序列，所以用真随机。要对拍时用 `so::mint_so`，
/// 它把 `random.random()` 固定在 0.5）。
///
/// 失败语义：SO 是"加分项"——`so.required` 的 flow 拿不到 SO token 时主 token 仍
/// 然可用（Python 侧同样只在 blob 非空时才发 `openai-sentinel-so-token` 头），
/// 所以这里把错误降级成 [`SoMint::NotReady`]，由调用方 WARN 后继续。
pub fn mint_so_best_effort(
    collector_dx: &str,
    snapshot_dx: Option<&str>,
    p: &str,
    profile: &Profile,
) -> SoMint {
    mint_so_best_effort_with_events(collector_dx, snapshot_dx, p, profile, &[])
}

/// 支持真实录制交互轨迹的 SO 生成封装；无录制事件时自动回退至合成行为。
pub fn mint_so_best_effort_with_events(
    collector_dx: &str,
    snapshot_dx: Option<&str>,
    p: &str,
    profile: &Profile,
    events: &[RecordedInteractionEvent],
) -> SoMint {
    if collector_dx.trim().is_empty() {
        return SoMint::Skipped;
    }
    let snapshot = snapshot_dx.unwrap_or("");
    let mut rng = Rng::system();
    match crate::so::mint_so_live_with_events(collector_dx, snapshot, p, profile, &mut rng, events) {
        Ok(blob) => SoMint::Ready(blob),
        Err(err) => SoMint::NotReady(format!("mint_so 失败: {err}")),
    }
}

// ─────────────────────────── token 源 ───────────────────────────

/// 真实 token 源：持有 profile + 传输 + 本地引擎，一次 [`SentinelTokenSource::token`]
/// 走完整条 sentinel 链。
pub struct SentinelSource {
    profile: Profile,
    transport: Arc<dyn ChallengeTransport>,
    engine: Arc<dyn MintEngine>,
    accept_language: String,
    recorder: SessionInteractionRecorder,
    observer: SentinelMetricsObserver,
}

impl SentinelSource {
    /// 用默认生产引擎（按 `SENTINEL_ENGINE=vm|js|auto` 选择，默认 `VmMintEngine`）构造。
    pub fn new(profile: Profile, transport: Arc<dyn ChallengeTransport>) -> Self {
        Self::with_engine(profile, transport, default_mint_engine())
    }

    /// 注入自定义引擎（单测 / 自定义运行时引擎）。
    pub fn with_engine(
        profile: Profile,
        transport: Arc<dyn ChallengeTransport>,
        engine: Arc<dyn MintEngine>,
    ) -> Self {
        let accept_language = profile.language.clone();
        Self {
            profile,
            transport,
            engine,
            accept_language,
            recorder: SessionInteractionRecorder::default(),
            observer: SentinelMetricsObserver::default(),
        }
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// 会话真实交互录制器（供业务流程在表单/点击/滚动节点录制轨迹并回放给 SO）。
    pub fn recorder(&self) -> &SessionInteractionRecorder {
        &self.recorder
    }

    /// 本实例维度的载荷观测器。
    pub fn observer(&self) -> &SentinelMetricsObserver {
        &self.observer
    }

    /// 注入外部共享的会话交互录制器。
    pub fn with_recorder(mut self, recorder: SessionInteractionRecorder) -> Self {
        self.recorder = recorder;
        self
    }

    pub fn record_focus_and_click(&self, x: f64, y: f64) {
        self.recorder.record_focus_and_click(x, y);
    }

    pub fn record_masked_typing(&self, char_count: usize) {
        self.recorder.record_masked_typing(char_count);
    }

    pub fn record_scroll(&self, delta_y: f64) {
        self.recorder.record_scroll(delta_y);
    }

    /// 覆盖 `accept-language`（默认取 profile.language）。
    pub fn with_accept_language(mut self, accept_language: impl Into<String>) -> Self {
        self.accept_language = accept_language.into();
        self
    }

    /// 把本次真实页面预热得到的元数据写进 token Profile：只有成功请求过 JSD 才
    /// 覆盖 `page_script_source(config[5])`，只有 SSR 解析到真实 buildID 才设置
    /// `page_build_id(config[6])`。None 保持缺省，不伪造动态值。
    pub fn with_page_metadata(
        mut self,
        page_script_source: Option<&str>,
        build_id: Option<&str>,
    ) -> Self {
        if let Some(script) = page_script_source.map(str::trim).filter(|s| !s.is_empty()) {
            self.profile.page_script_source = script.to_string();
        }
        if let Some(build) = build_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.profile.page_build_id = Some(build.to_string());
        }
        global_sdk_assets().update_page_metadata(page_script_source, build_id);
        self
    }

    /// 这一步的请求描述（dry-run 计划用；**不发请求**）。
    pub fn challenge_spec(&self, device_id: &str, flow: &str) -> http::RequestSpec {
        ChallengeRequest::new("<requirements-token>", device_id, flow).spec(&self.accept_language)
    }
}

impl SentinelSource {
    fn prepare_proof(&self, device_id: &str) -> Result<(String, String, String, f64, crate::token::Clock, u32)> {
        // 设备 id 缺省时本地铸一个（Python `str(device_id or uuid4())`）。
        let did = if device_id.trim().is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            device_id.trim().to_string()
        };
        // sdk.js 的 p[14] 是 instance sid（独立随机 UUID），不是 device_id。
        let sid = uuid::Uuid::new_v4().to_string();
        // Python 的 PoW seed 也是 `str(uuid.uuid4())`。
        let seed = uuid::Uuid::new_v4().to_string();
        let mut ctx = TokenCtx::system();

        // 1) requirements token（PoW difficulty=0）—— 同时是 dx 的 XOR key。
        let request_p = requirements_token(&self.profile, &sid, &seed, &mut ctx)
            .map_err(|err| anyhow!("requirements_token 失败: {err}"))?;
        // 拆出 Send 字段（Rng::System 含 ThreadRng，不可跨 .await 持有）。
        Ok((did, sid, request_p, ctx.now_ms, ctx.clock, ctx.max_attempts))
    }

    fn finish_password_bundle_step(
        &self,
        flow: &str,
        fetched: Result<Challenge>,
        did: &str,
        request_p: &str,
        sid: &str,
        now_ms: f64,
        clock: crate::token::Clock,
        max_attempts: u32,
    ) -> Result<Option<SentinelToken>> {
        if flow == FLOW_USERNAME_PASSWORD_CREATE {
            let challenge = fetched
                .with_context(|| format!("获取 sentinel challenge 失败（flow={flow}）"))?;
            if challenge.c_value().trim().is_empty() {
                bail!("sentinel challenge 缺少 token（c 值为空，flow={flow}）");
            }
            let mut ctx = TokenCtx {
                now_ms,
                rng: Rng::system(),
                clock,
                max_attempts,
            };
            let token = self.finish_token(&challenge, flow, did, request_p, sid, &mut ctx)?;
            return Ok(Some(token));
        }
        // 探测 flow：只要服务端认得这份 proof，失败跳过即可。
        match fetched {
            Ok(challenge) if !challenge.c_value().trim().is_empty() => {
                debug!("[sentinel] bundle probe ok flow={flow}");
            }
            Ok(_) => warn!("[sentinel] bundle 探测 {flow} 返回的 challenge 缺 token，跳过"),
            Err(err) => warn!("[sentinel] bundle 探测 {flow} 失败，跳过: {err:#}"),
        }
        Ok(None)
    }

    /// 拿到 challenge 之后的本地计算：enforcement → turnstile → 组装 → 可选 SO。
    ///
    /// `request_p` 同时充当 dx 的 XOR key；`ctx` 与生成 requirements 时同一个。
    fn finish_token(
        &self,
        challenge: &Challenge,
        flow: &str,
        did: &str,
        request_p: &str,
        sid: &str,
        ctx: &mut TokenCtx,
    ) -> Result<SentinelToken> {
        let request_p = request_p.to_string();
        let did = did.to_string();
        // 3) enforcement（p）：有 proofofwork 就跑 PoW，否则回退 requirements token。
        let enforcement = enforcement_token(challenge.raw(), &self.profile, &sid, ctx)
            .map_err(|err| anyhow!("enforcement_token 失败: {err}"))?
            .unwrap_or_else(|| request_p.clone());

        let c_value = challenge.c_value();
        let engine_name = self.engine.engine_name();
        if c_value.is_empty() {
            self.observer.record_error(flow, engine_name);
            global_metrics().record_error(flow, engine_name);
            bail!("sentinel challenge 缺少 token（c 值为空，flow={flow}）");
        }

        // 4) turnstile t：dx 程序用 request_p 当 XOR key。
        let t_value = match challenge.turnstile_dx() {
            Some(dx) => match self.engine.mint_t(dx, &request_p, &self.profile) {
                Ok(t) if !t.is_empty() => {
                    debug!("[sentinel] turnstile ok engine={engine_name} len={}", t.len());
                    t
                }
                Ok(_) => {
                    self.observer.record_error(flow, engine_name);
                    global_metrics().record_error(flow, engine_name);
                    bail!("dx VM 未产出 t（flow={flow}）");
                }
                Err(err) => {
                    self.observer.record_error(flow, engine_name);
                    global_metrics().record_error(flow, engine_name);
                    return Err(err);
                }
            },
            None => String::new(),
        };

        let token = token_payload_json(&enforcement, &t_value, &c_value, &did, flow);

        // 5) SO token（仅当 challenge 要求）：优先回放真实录制的会话交互事件。
        let mut so_token = None;
        let mut so_blob_len = None;
        if challenge.so_required() {
            let recorded_events = self.recorder.snapshot();
            match challenge.collector_dx() {
                Some(collector) => {
                    match self.engine.mint_so_with_events(
                        collector,
                        challenge.snapshot_dx(),
                        &request_p,
                        &self.profile,
                        &recorded_events,
                    ) {
                        SoMint::Ready(blob) if !blob.is_empty() => {
                            so_blob_len = Some(blob.len());
                            info!(
                                "[sentinel] so ok engine={engine_name} len={} recorded_events={} flow={flow}",
                                blob.len(),
                                recorded_events.len()
                            );
                            so_token =
                                Some(so_payload_json(&blob, &c_value, &did, flow));
                        }
                        SoMint::Ready(_) => {
                            warn!("[sentinel] so 程序跑完但 blob 为空（flow={flow}），不带 SO 头");
                        }
                        SoMint::NotReady(reason) => {
                            warn!("[sentinel] flow={flow} 需要 SO token，但{reason}");
                        }
                        SoMint::Skipped => {
                            debug!("[sentinel] flow={flow} 的 SO 程序为空，跳过");
                        }
                    }
                }
                None => warn!(
                    "[sentinel] challenge.so.required=true 但没有 collector_dx（flow={flow}），跳过 SO"
                ),
            }
        }

        self.observer.record_success(
            flow,
            engine_name,
            enforcement.len(),
            t_value.len(),
            so_blob_len,
        );
        global_metrics().record_success(
            flow,
            engine_name,
            enforcement.len(),
            t_value.len(),
            so_blob_len,
        );
        info!(
            "[sentinel] token ok engine={engine_name} flow={flow} p={} t={} so={}",
            enforcement.len(),
            t_value.len(),
            so_token.as_ref().map(|s| s.len()).unwrap_or(0)
        );
        Ok(SentinelToken { token, so_token })
    }
}

impl SentinelTokenSource for SentinelSource {
    fn recorder(&self) -> Option<&SessionInteractionRecorder> {
        Some(&self.recorder)
    }

    fn token(&self, flow: &str, device_id: &str) -> Result<SentinelToken> {
        if flow.trim().is_empty() {
            bail!("sentinel flow 不能为空");
        }
        let (did, sid, request_p, now_ms, clock, max_attempts) = self.prepare_proof(device_id)?;
        debug!(
            "[sentinel] requirements ok len={} flow={flow}",
            request_p.len()
        );

        // 2) POST /backend-api/sentinel/req → challenge
        let challenge = self
            .transport
            .fetch(&ChallengeRequest::new(
                request_p.clone(),
                did.clone(),
                flow.to_string(),
            ))
            .with_context(|| format!("获取 sentinel challenge 失败（flow={flow}）"))?;

        let mut ctx = TokenCtx {
            now_ms,
            rng: Rng::system(),
            clock,
            max_attempts,
        };
        self.finish_token(&challenge, flow, &did, &request_p, &sid, &mut ctx)
    }

    fn token_async<'a>(
        &'a self,
        flow: &'a str,
        device_id: &'a str,
    ) -> super::BoxSentinelFuture<'a> {
        Box::pin(async move {
            if flow.trim().is_empty() {
                bail!("sentinel flow 不能为空");
            }
            let (did, sid, request_p, now_ms, clock, max_attempts) =
                self.prepare_proof(device_id)?;
            debug!(
                "[sentinel] requirements ok len={} flow={flow}",
                request_p.len()
            );

            let req = ChallengeRequest::new(request_p.clone(), did.clone(), flow.to_string());
            let challenge = self
                .transport
                .fetch_async(&req)
                .await
                .with_context(|| format!("获取 sentinel challenge 失败（flow={flow}）"))?;

            let mut ctx = TokenCtx {
                now_ms,
                rng: Rng::system(),
                clock,
                max_attempts,
            };
            self.finish_token(&challenge, flow, &did, &request_p, &sid, &mut ctx)
        })
    }

    /// 密码页 Sentinal iframe 的完整 bundle：**一份** requirements proof 连发三个
    /// flow（`email_otp_validate` → `username_password_create` → `authorize_continue`）。
    ///
    /// 对齐 Python `issue_password_page_bundle`：前两个只是探测（失败吞掉），
    /// `username_password_create` 的结果就是 `user/register` 要用的 token，且它与
    /// 两个探测共用同一个 `p` —— 浏览器里就是这么发的，逐 flow 各铸一份反而假。
    /// 拿不到 `username_password_create` 时返回 `sentinel_password_bundle_incomplete`。
    fn password_page_bundle(&self, device_id: &str) -> Result<SentinelToken> {
        let (did, sid, request_p, now_ms, clock, max_attempts) = self.prepare_proof(device_id)?;
        debug!(
            "[sentinel] bundle shared requirements ok len={}（三 flow 共用）",
            request_p.len()
        );

        let mut password_token: Option<SentinelToken> = None;
        for flow in [
            FLOW_EMAIL_OTP_VALIDATE,
            FLOW_USERNAME_PASSWORD_CREATE,
            FLOW_AUTHORIZE_CONTINUE,
        ] {
            let fetched = self.transport.fetch(&ChallengeRequest::new(
                request_p.clone(),
                did.clone(),
                flow.to_string(),
            ));
            if let Some(token) = self.finish_password_bundle_step(
                flow,
                fetched,
                &did,
                &request_p,
                &sid,
                now_ms,
                clock.clone(),
                max_attempts,
            )? {
                password_token = Some(token);
            }
        }
        password_token.ok_or_else(|| anyhow!("sentinel_password_bundle_incomplete"))
    }

    fn password_page_bundle_async<'a>(
        &'a self,
        device_id: &'a str,
    ) -> super::BoxSentinelFuture<'a> {
        Box::pin(async move {
            let (did, sid, request_p, now_ms, clock, max_attempts) =
                self.prepare_proof(device_id)?;
            debug!(
                "[sentinel] bundle shared requirements ok len={}（三 flow 共用）",
                request_p.len()
            );

            let mut password_token: Option<SentinelToken> = None;
            for flow in [
                FLOW_EMAIL_OTP_VALIDATE,
                FLOW_USERNAME_PASSWORD_CREATE,
                FLOW_AUTHORIZE_CONTINUE,
            ] {
                let req = ChallengeRequest::new(request_p.clone(), did.clone(), flow.to_string());
                let fetched = self.transport.fetch_async(&req).await;
                if let Some(token) = self.finish_password_bundle_step(
                    flow,
                    fetched,
                    &did,
                    &request_p,
                    &sid,
                    now_ms,
                    clock.clone(),
                    max_attempts,
                )? {
                    password_token = Some(token);
                }
            }
            password_token.ok_or_else(|| anyhow!("sentinel_password_bundle_incomplete"))
        })
    }
}

// ─────────────────────────── 闭包源 ───────────────────────────

/// 把一个闭包包成 [`SentinelTokenSource`]（上层注入 / 单测替身用）。
#[derive(Clone)]
pub struct ClosureSource {
    f: Arc<dyn Fn(&str, &str) -> Result<SentinelToken> + Send + Sync>,
}

impl ClosureSource {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(&str, &str) -> Result<SentinelToken> + Send + Sync + 'static,
    {
        Self { f: Arc::new(f) }
    }
}

impl SentinelTokenSource for ClosureSource {
    fn token(&self, flow: &str, device_id: &str) -> Result<SentinelToken> {
        (self.f)(flow, device_id)
    }
}

// ─────────────────────────── profile / 工厂 ───────────────────────────

/// 用**设备指纹**造 profile：token 里的 `profile` 块与 HTTP 头完全同源。
///
/// UA / 屏幕 / 语言 / 平台 / vendor / 硬件 / dpr / 时区 全部取
/// [`DeviceFingerprint::profile_options`]，不存在"头说 Windows、token 说 MacIntel"
/// 这种自相矛盾。
pub fn profile_from_fp(fp: &DeviceFingerprint) -> Profile {
    let mut options = fp.profile_options();
    if options.page_script_source.is_none() {
        options.page_script_source = Some(active_sentinel_sdk_url());
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0);
    Profile::new(&options, now_ms, &mut Rng::system())
}

/// 显式 UA / 语言覆盖（无指纹）时的兜底：只从 UA + `accept-language` 推 profile。
///
/// 其余字段走 [`ProfileOptions::default`]（Python 侧同样如此），所以随机指纹路径
/// 一律用 [`profile_from_fp`]，不要走这里。
pub fn profile_for(user_agent: &str, accept_language: &str) -> Profile {
    let language = accept_language
        .split(',')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let mut options = ProfileOptions {
        user_agent: Some(user_agent.to_string()),
        lang: if language.is_empty() {
            None
        } else {
            Some(language.to_string())
        },
        languages: if accept_language.trim().is_empty() {
            None
        } else {
            Some(accept_language.to_string())
        },
        ..ProfileOptions::default()
    };
    if options.page_script_source.is_none() {
        options.page_script_source = Some(active_sentinel_sdk_url());
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0);
    Profile::new(&options, now_ms, &mut Rng::system())
}

/// 生产环境用的 token 源：自带一个独立 cookie jar 的 HTTP client。
///
/// sentinel 端点不依赖 auth cookie，所以与注册链的 client 分开是安全的；
/// 这样 [`SentinelTokenSource::token`] 保持同步签名，编排层不用改。
///
/// `fp = Some(..)` 时：profile 走 [`profile_from_fp`]，TLS/HTTP2 emulation 也切到
/// 指纹对应的 Chrome 档位（与 UA 的版本号一致）；`None` 时保持旧行为。
/// 复用调用方已建好的 `http::Client` 构造 token 源：
/// 同一账号的注册链路与 Sentinel 请求共享同一个 CookieJar、代理与 HTTP/2 连接池，
/// 避免每账号多建一份 BoringSSL client 和额外 TLS 握手。
pub fn live_source_with_client(
    client: Arc<http::Client>,
    user_agent: &str,
    accept_language: &str,
    fp: Option<&DeviceFingerprint>,
) -> SentinelSource {
    let profile = match fp {
        Some(fp) => profile_from_fp(fp),
        None => profile_for(user_agent, accept_language),
    };
    let strict = if fp.is_some() { None } else { Some(false) };
    let _ = FingerprintContractGuard::enforce(&profile, accept_language, fp, strict);
    let transport = Arc::new(HttpTransport::new(client, accept_language.to_string()));
    SentinelSource::new(profile, transport).with_accept_language(accept_language.to_string())
}

/// 带跨层契约守卫（支持 `SENTINEL_CONTRACT_STRICT=1`）与可选高敏 Flow 外部浏览器工作池路由
/// （`SENTINEL_BROWSER_URL` + `SENTINEL_BROWSER_FLOWS`）的推荐工厂入口。
///
/// 当未配置外部浏览器池或高敏 flow 集合为空时，零额外开销直接返回进程内 [`SentinelSource`]。
pub fn live_tiered_source_with_client(
    client: Arc<http::Client>,
    user_agent: &str,
    accept_language: &str,
    fp: Option<&DeviceFingerprint>,
    upstream_proxy: Option<&str>,
    page_script_source: Option<&str>,
    build_id: Option<&str>,
) -> Result<Arc<dyn SentinelTokenSource>> {
    let profile = match fp {
        Some(fp) => profile_from_fp(fp),
        None => profile_for(user_agent, accept_language),
    };
    FingerprintContractGuard::enforce(&profile, accept_language, fp, None)?;

    let local = SentinelSource::new(
        profile,
        Arc::new(HttpTransport::new(client, accept_language.to_string())),
    )
    .with_accept_language(accept_language.to_string())
    .with_page_metadata(page_script_source, build_id);

    let recorder = local.recorder().clone();
    let local_profile = local.profile().clone();
    let local_arc: Arc<dyn SentinelTokenSource> = Arc::new(local);

    let remote_cfg = RemoteSentinelConfig::from_env(
        accept_language.to_string(),
        upstream_proxy
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    );
    let browser_flows = if remote_cfg.is_some() {
        super::sentinel_tiered::effective_browser_flows_from_env()
    } else {
        browser_flows_from_env()
    };
    if !browser_flows.is_empty() {
        if let Some(cfg) = remote_cfg {
            match RemoteSentinelSource::new(cfg, Some(local_profile)) {
                Ok(remote) => {
                    let tiered = TieredSentinelSource::new(
                        local_arc,
                        Some(Arc::new(remote)),
                        browser_flows,
                        tiered_fail_open_from_env(),
                    )
                    .with_recorder(recorder);
                    return Ok(Arc::new(tiered));
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        "[sentinel-tiered] 初始化外部浏览器源失败，回退进程内 SentinelSource"
                    );
                }
            }
        }
    }

    Ok(local_arc)
}

/// 优先构建分级路由 Sentinel 源；初始化失败时记录告警并回退至本地 [`SentinelSource`]。
pub fn live_tiered_or_local_with_client(
    client: Arc<http::Client>,
    user_agent: &str,
    accept_language: &str,
    fp: Option<&DeviceFingerprint>,
    upstream_proxy: Option<&str>,
    page_script_source: Option<&str>,
    build_id: Option<&str>,
) -> Arc<dyn SentinelTokenSource> {
    match live_tiered_source_with_client(
        Arc::clone(&client),
        user_agent,
        accept_language,
        fp,
        upstream_proxy,
        page_script_source,
        build_id,
    ) {
        Ok(src) => src,
        Err(err) => {
            warn!(
                error = %err,
                "[sentinel] 初始化分级 Sentinel 源失败，回退至本地 SentinelSource"
            );
            Arc::new(
                live_source_with_client(client, user_agent, accept_language, fp)
                    .with_page_metadata(page_script_source, build_id),
            )
        }
    }
}

pub fn live_source(
    user_agent: &str,
    accept_language: &str,
    proxy: Option<&str>,
    fp: Option<&DeviceFingerprint>,
) -> Result<SentinelSource> {
    let emulation = fp.and_then(|fp| http::parse_emulation(&fp.emulation));
    let client = Arc::new(
        http::Client::build_with_emulation(
            user_agent,
            proxy,
            http::RetryPolicy::default(),
            emulation,
        )
        .context("构建 sentinel HTTP client 失败")?
        .with_fingerprint_hints(fp),
    );
    Ok(live_source_with_client(
        client,
        user_agent,
        accept_language,
        fp,
    ))
}

// ─────────────────────────── 单测（模块内小工具） ───────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_json_keeps_order_and_escapes() {
        let text = compact_json(&[("p", "a\"b"), ("t", "t1")]);
        assert_eq!(text, r#"{"p":"a\"b","t":"t1"}"#);
        assert!(text.find("\"p\"").unwrap() < text.find("\"t\"").unwrap());
    }

    #[test]
    fn challenge_accessors() {
        let raw = serde_json::json!({
            "token": "c-1",
            "turnstile": {"dx": "DX"},
            "so": {"required": true, "collector_dx": "COL", "snapshot_dx": "SNAP"},
            "proofofwork": {"required": false}
        });
        let challenge = Challenge::from_json(raw).unwrap();
        assert_eq!(challenge.c_value(), "c-1");
        assert_eq!(challenge.turnstile_dx(), Some("DX"));
        assert!(challenge.so_required());
        assert_eq!(challenge.collector_dx(), Some("COL"));
        assert_eq!(challenge.snapshot_dx(), Some("SNAP"));
        assert!(Challenge::from_json(serde_json::json!([])).is_err());
    }

    #[test]
    fn warmup_page_metadata_only_overrides_when_actually_observed() {
        let fp = DeviceFingerprint::generate_for_country(Some("metadata-profile"), Some("US"));
        let profile = profile_from_fp(&fp);
        let client = std::sync::Arc::new(
            http::Client::build_with_emulation(
                &fp.user_agent,
                None,
                http::RetryPolicy::default(),
                Some(http::DEFAULT_EMULATION),
            )
            .unwrap(),
        );
        let transport = std::sync::Arc::new(HttpTransport::new(client, fp.lang_full.clone()));
        let build = "prod-live-observed-123";
        let source = SentinelSource::new(profile, transport).with_page_metadata(
            Some(crate::token::CHATGPT_PAGE_SCRIPT_SOURCE),
            Some(build),
        );
        assert_eq!(source.profile().page_script_source, crate::token::CHATGPT_PAGE_SCRIPT_SOURCE);
        assert_eq!(source.profile().page_build_id.as_deref(), Some(build));

        // 没有观测到真实 JSD/buildID 时 config[5] 必须是 SDK 兜底，config[6]=None。
        let fp2 = DeviceFingerprint::generate_for_country(Some("metadata-profile-2"), Some("US"));
        let client2 = std::sync::Arc::new(
            http::Client::build_with_emulation(
                &fp2.user_agent,
                None,
                http::RetryPolicy::default(),
                None,
            )
            .unwrap(),
        );
        let source2 = SentinelSource::new(
            profile_from_fp(&fp2),
            std::sync::Arc::new(HttpTransport::new(client2, fp2.lang_full.clone())),
        )
        .with_page_metadata(None, None);
        assert_eq!(source2.profile().page_build_id, None);
        assert_eq!(
            source2.profile().page_script_source,
            active_sentinel_sdk_url(),
            "未真实加载 JSD 时不得伪报 Cloudflare JSD URL"
        );
        assert_ne!(
            source2.profile().page_script_source,
            crate::token::CHATGPT_PAGE_SCRIPT_SOURCE
        );
    }

    #[test]
    fn sentinel_source_forwards_recorded_events_and_updates_metrics() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CaptureEngine {
            seen_events: Arc<AtomicUsize>,
        }

        impl MintEngine for CaptureEngine {
            fn engine_name(&self) -> &'static str {
                "capture-test"
            }

            fn mint_t(&self, _dx: &str, _p: &str, _profile: &Profile) -> Result<String> {
                Ok("t".repeat(1200))
            }

            fn mint_so(
                &self,
                _collector_dx: &str,
                _snapshot_dx: Option<&str>,
                _p: &str,
                _profile: &Profile,
            ) -> SoMint {
                SoMint::Ready("s".repeat(400))
            }

            fn mint_so_with_events(
                &self,
                _collector_dx: &str,
                _snapshot_dx: Option<&str>,
                _p: &str,
                _profile: &Profile,
                events: &[RecordedInteractionEvent],
            ) -> SoMint {
                self.seen_events.store(events.len(), Ordering::SeqCst);
                SoMint::Ready("s".repeat(420))
            }
        }

        let seen = Arc::new(AtomicUsize::new(0));
        let engine = Arc::new(CaptureEngine {
            seen_events: Arc::clone(&seen),
        });
        let transport: Arc<dyn ChallengeTransport> = Arc::new(|_req: &ChallengeRequest| {
            Challenge::from_json(serde_json::json!({
                "token": "c-live-test",
                "turnstile": { "dx": "DX_PAYLOAD" },
                "so": { "required": true, "collector_dx": "COL", "snapshot_dx": "SNAP" },
                "proofofwork": { "required": false }
            }))
        });

        let fp = DeviceFingerprint::generate_for_country(Some("rec-e2e"), Some("GB"));
        let source = SentinelSource::with_engine(profile_from_fp(&fp), transport, engine);
        source.record_focus_and_click(420.0, 310.0);
        source.record_masked_typing(6);
        source.record_scroll(90.0);
        let expected_events = source.recorder().len();
        assert!(expected_events >= 12);

        let tok = source
            .token(FLOW_CREATE_ACCOUNT, "dev-rec-1")
            .expect("带录制事件的 token 签发应成功");
        assert!(tok.token.contains("\"c\":\"c-live-test\""));
        assert!(tok.so_token.is_some());
        assert_eq!(seen.load(Ordering::SeqCst), expected_events);

        let stats = source.observer().snapshot();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].flow, FLOW_CREATE_ACCOUNT);
        assert_eq!(stats[0].engine, "capture-test");
        assert_eq!(stats[0].total_calls, 1);
        assert_eq!(stats[0].error_calls, 0);
        assert_eq!(stats[0].t_min, 1200);
        assert_eq!(stats[0].so_min, 420);
    }
}

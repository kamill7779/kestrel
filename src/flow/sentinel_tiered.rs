//! 高敏 Flow 分级路由与外部常驻浏览器签名工作池接入（组件 2）。
//!
//! 职责划分：
//! * [`RemoteSentinelSource`]：通过本地回环/内网 HTTP RPC（`SENTINEL_BROWSER_URL`）
//!   向外部隔离的真浏览器工作池（Playwright / CDP / Headful Xvfb）申请 `p` / `t` / `so`，
//!   透传 `flow`、`device_id`、`profile`、`proxy` 与 `accept_language`，自带独立无代理
//!   HTTP 客户端、并发信号量限流与连续失败熔断保护；
//! * [`TieredSentinelSource`]：实现 [`SentinelTokenSource`]，根据 `SENTINEL_BROWSER_FLOWS`
//!   将高敏 flow 路由至 [`RemoteSentinelSource`]，其余高频/普通 flow 留在进程内
//!   [`super::sentinel::SentinelSource`] 高吞吐执行；当远端不可用或超时时，按
//!   `SENTINEL_TIERED_FAIL_OPEN` 决定降级回本地或 fail-closed 显式拒绝。

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value as JsonValue};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use super::http;
use super::sentinel::{so_payload_json, token_payload_json, FLOW_USERNAME_PASSWORD_CREATE};
use super::sentinel_guard::global_metrics;
use super::sentinel_recorder::SessionInteractionRecorder;
use super::{BoxSentinelFuture, SentinelToken, SentinelTokenSource};
use crate::token::Profile;

/// 当启用外部真浏览器工作池且未显式指定 `SENTINEL_BROWSER_FLOWS` 时的默认高敏 flow 集合。
pub const DEFAULT_HIGH_SENSITIVITY_FLOWS: &str =
    "oauth_create_account,username_password_create,chatgpt_checkout";

/// 外部浏览器工作池配置（通过环境变量或显式构造注入）。
#[derive(Debug, Clone)]
pub struct RemoteSentinelConfig {
    /// 目标 RPC 端点（如 `http://127.0.0.1:18910` 或 `http://127.0.0.1:18910/token`）。
    pub endpoint: String,
    /// 可选鉴权密钥（`Authorization: Bearer <key>`）。
    pub api_key: Option<String>,
    /// 单次 RPC 超时（秒，默认 25s）。
    pub timeout_secs: u64,
    /// 最大并发远端签发数（默认 4，防止打爆浏览器上下文池）。
    pub max_concurrency: usize,
    /// 连续失败达到阈值后进入熔断（默认 3 次）。
    pub circuit_failure_threshold: usize,
    /// 熔断冷却时长（毫秒，默认 30s）。
    pub circuit_cooldown_ms: u64,
    /// 可选：透传给远端浏览器工作池的业务出口代理，确保浏览器会话与当前流程同出口。
    pub upstream_proxy: Option<String>,
    /// 透传给远端的 `Accept-Language`。
    pub accept_language: String,
}

/// 解析外部浏览器工作池地址：空值及 `off` / `none` / `disabled` / `false` / `0` 均视为禁用（纯协议模式）。
pub fn parse_optional_browser_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "off" | "none" | "disabled" | "false" | "0"
        )
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// 从环境变量读取外部浏览器工作池地址；未配置或显式设为禁用值时返回 `None`（默认纯协议模式）。
pub fn remote_browser_url_from_env() -> Option<String> {
    let raw = crate::env_compat::var_trimmed("BROWSER_URL")?;
    parse_optional_browser_url(&raw)
}

impl RemoteSentinelConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: normalize_remote_endpoint(&endpoint.into()),
            api_key: None,
            timeout_secs: 25,
            max_concurrency: 4,
            circuit_failure_threshold: 3,
            circuit_cooldown_ms: 30_000,
            upstream_proxy: None,
            accept_language: "en-US,en;q=0.9".to_string(),
        }
    }

    /// 从环境变量读取外部浏览器工作池配置；未配置 `KESTREL_BROWSER_URL`（兼容 `SENTINEL_BROWSER_URL`）
    /// 或设为 `off`/`none`/`disabled`/`false`/`0` 时返回 `None`（默认纯协议模式）。
    pub fn from_env(
        accept_language: impl Into<String>,
        upstream_proxy: Option<String>,
    ) -> Option<Self> {
        let trimmed = remote_browser_url_from_env()?;
        let timeout_ms = crate::env_compat::var_trimmed("BROWSER_TIMEOUT_MS")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(25_000);
        let timeout_secs = timeout_ms.div_ceil(1000).clamp(2, 120);
        let max_concurrency = crate::env_compat::var_trimmed("BROWSER_MAX_CONCURRENCY")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(4)
            .clamp(1, 64);
        let api_key = crate::env_compat::var_trimmed("BROWSER_API_KEY");

        let mut cfg = Self::new(trimmed);
        cfg.api_key = api_key;
        cfg.timeout_secs = timeout_secs;
        cfg.max_concurrency = max_concurrency;
        cfg.upstream_proxy = upstream_proxy;
        cfg.accept_language = accept_language.into();
        Some(cfg)
    }
}

fn normalize_remote_endpoint(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.ends_with("/token") || trimmed.ends_with("/sentinel/token") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/token")
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 解析 `SENTINEL_BROWSER_FLOWS`（逗号/空白分隔的高敏 flow 集合，大小写不敏感）。
pub fn parse_browser_flows(raw: &str) -> HashSet<String> {
    raw.split([',', ';', ' '])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn browser_flows_from_env() -> HashSet<String> {
    crate::env_compat::var_trimmed("BROWSER_FLOWS")
        .map(|raw| {
            let trimmed = raw.to_ascii_lowercase();
            if trimmed == "none" || trimmed == "off" {
                HashSet::new()
            } else {
                parse_browser_flows(&raw)
            }
        })
        .unwrap_or_default()
}

/// 当启用了 `KESTREL_BROWSER_URL`（兼容 `SENTINEL_BROWSER_URL`）时生效的高敏 flow 集合：
/// 若环境变量未显式配置，自动应用 [`DEFAULT_HIGH_SENSITIVITY_FLOWS`]；设为 `none`/`off` 可显式关闭。
pub fn effective_browser_flows_from_env() -> HashSet<String> {
    match crate::env_compat::var("BROWSER_FLOWS") {
        Ok(raw) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                parse_browser_flows(DEFAULT_HIGH_SENSITIVITY_FLOWS)
            } else if trimmed == "none" || trimmed == "off" {
                HashSet::new()
            } else {
                parse_browser_flows(&raw)
            }
        }
        Err(_) => parse_browser_flows(DEFAULT_HIGH_SENSITIVITY_FLOWS),
    }
}

pub fn tiered_fail_open_from_env() -> bool {
    match crate::env_compat::var("TIERED_FAIL_OPEN") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// 外部常驻浏览器工作池 Sentinel Token 源。
///
/// 内部独立持有一个**不走业务上游代理**的 `http::Client`，确保对 `127.0.0.1` 或
/// 内网浏览器节点的 HTTP RPC 不会被外部住宅代理劫持。
pub struct RemoteSentinelSource {
    client: Arc<http::Client>,
    config: RemoteSentinelConfig,
    profile: Option<Profile>,
    semaphore: Arc<Semaphore>,
    consecutive_failures: AtomicUsize,
    circuit_open_until_ms: AtomicU64,
}

impl RemoteSentinelSource {
    pub fn new(config: RemoteSentinelConfig, profile: Option<Profile>) -> Result<Self> {
        if config.endpoint.trim().is_empty() {
            bail!("RemoteSentinelSource endpoint 不能为空");
        }
        let ua = profile
            .as_ref()
            .map(|p| p.user_agent.as_str())
            .unwrap_or(super::DEFAULT_USER_AGENT);
        // 严禁给控制面回环 RPC 挂业务代理，且禁用多余重试（由上层分级策略决定降级）。
        let client = Arc::new(
            http::Client::build_with_timeout(
                ua,
                None,
                http::RetryPolicy {
                    max_attempts: 1,
                    base_delay_ms: 0,
                    retry_on_429: false,
                },
                None,
                config.timeout_secs,
            )
            .context("构建 RemoteSentinelSource HTTP 客户端失败")?,
        );
        let permits = config.max_concurrency.max(1);
        Ok(Self {
            client,
            config,
            profile,
            semaphore: Arc::new(Semaphore::new(permits)),
            consecutive_failures: AtomicUsize::new(0),
            circuit_open_until_ms: AtomicU64::new(0),
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.config.endpoint
    }

    pub fn is_circuit_open(&self) -> bool {
        let until = self.circuit_open_until_ms.load(Ordering::Relaxed);
        until > 0 && now_epoch_ms() < until
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.circuit_open_until_ms.store(0, Ordering::Relaxed);
    }

    fn record_failure(&self) {
        let count = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if count >= self.config.circuit_failure_threshold.max(1) {
            let until = now_epoch_ms().saturating_add(self.config.circuit_cooldown_ms);
            self.circuit_open_until_ms.store(until, Ordering::Relaxed);
            warn!(
                endpoint = %self.config.endpoint,
                consecutive_failures = count,
                cooldown_ms = self.config.circuit_cooldown_ms,
                "[sentinel-tiered] 外部浏览器工作池连续失败，触发短时熔断"
            );
        }
    }

    fn build_request_spec(&self, flow: &str, device_id: &str, bundle: bool) -> http::RequestSpec {
        let mut headers = vec![
            ("accept".to_string(), "application/json".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ];
        if let Some(key) = self.config.api_key.as_deref() {
            headers.push(("authorization".to_string(), format!("Bearer {key}")));
        }

        let profile_json = self.profile.as_ref().map(|p| {
            json!({
                "user_agent": p.user_agent,
                "language": p.language,
                "languages": p.languages,
                "timezone_name": p.timezone_name,
                "timezone_offset": p.timezone_offset,
                "screen_width": p.screen_width,
                "screen_height": p.screen_height,
                "viewport_height": p.viewport_height,
                "avail_height": p.avail_height,
                "outer_height": p.outer_height,
                "platform": p.platform,
                "vendor": p.vendor,
                "hardware_concurrency": p.hardware_concurrency,
                "device_memory": p.device_memory,
                "device_pixel_ratio": p.device_pixel_ratio,
                "max_touch_points": p.max_touch_points,
                "is_mobile": p.is_mobile,
                "ua_brands": p.ua_brands.iter().map(|b| json!({"brand": b.brand, "version": b.version})).collect::<Vec<_>>(),
                "ua_platform_version": p.ua_platform_version,
                "ua_arch": p.ua_arch,
                "ua_bitness": p.ua_bitness,
                "chrome_full_version": p.chrome_full_version,
                "ua_full_version_list": p.ua_full_version_list,
                "page_script_source": p.page_script_source,
                "page_build_id": p.page_build_id,
            })
        });

        let payload = json!({
            "flow": flow,
            "device_id": device_id,
            "bundle": bundle,
            "accept_language": self.config.accept_language,
            "proxy": self.config.upstream_proxy,
            "profile": profile_json,
        });

        http::RequestSpec::post_json(
            "sentinel.remote_browser",
            self.config.endpoint.clone(),
            Some(headers),
            Some(payload),
        )
    }

    fn parse_remote_response(body: &str, flow: &str, device_id: &str) -> Result<SentinelToken> {
        let val: JsonValue = serde_json::from_str(body)
            .with_context(|| format!("外部浏览器节点返回的不是合法 JSON: {}", snippet(body)))?;

        if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
            if !err.trim().is_empty() {
                bail!("外部浏览器节点返回错误: {err}");
            }
        }

        // 优先读取完整拼装好的 token / sentinel_token；若节点返回了原始 p/t/c 字段则自动组装。
        let direct_token = val
            .get("token")
            .or_else(|| val.get("sentinel_token"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let token = match direct_token {
            Some(t) => t,
            None => {
                let p = val.get("p").and_then(|v| v.as_str()).unwrap_or("").trim();
                let t = val.get("t").and_then(|v| v.as_str()).unwrap_or("").trim();
                let c = val.get("c").and_then(|v| v.as_str()).unwrap_or("").trim();
                if p.is_empty() || c.is_empty() {
                    bail!(
                        "外部浏览器节点响应缺少 token 或 (p, c) 字段: {}",
                        snippet(body)
                    );
                }
                token_payload_json(p, t, c, device_id, flow)
            }
        };

        let so_token = val
            .get("so_token")
            .or_else(|| val.get("sentinel_so_token"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                let so = val.get("so").and_then(|v| v.as_str()).unwrap_or("").trim();
                let c = val.get("c").and_then(|v| v.as_str()).unwrap_or("").trim();
                if !so.is_empty() && !c.is_empty() {
                    Some(so_payload_json(so, c, device_id, flow))
                } else {
                    None
                }
            });

        Ok(SentinelToken { token, so_token })
    }

    async fn fetch_remote_async(
        &self,
        flow: &str,
        device_id: &str,
        bundle: bool,
    ) -> Result<SentinelToken> {
        if self.is_circuit_open() {
            bail!(
                "remote_sentinel_circuit_open: 外部浏览器节点 {} 处于熔断冷却中",
                self.config.endpoint
            );
        }

        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("remote_sentinel_semaphore_closed"))?;

        let spec = self.build_request_spec(flow, device_id, bundle);
        let response = match self.client.execute(&spec).await {
            Ok(resp) => resp,
            Err(err) => {
                self.record_failure();
                global_metrics().record_error(flow, "remote-browser");
                return Err(err).context("调用外部浏览器 Sentinel 节点失败");
            }
        };

        if !response.is_success() {
            self.record_failure();
            global_metrics().record_error(flow, "remote-browser");
            bail!(
                "外部浏览器 Sentinel 节点 HTTP {}: {}",
                response.status,
                snippet(&response.body)
            );
        }

        match Self::parse_remote_response(&response.body, flow, device_id) {
            Ok(tok) => {
                self.record_success();
                global_metrics().record_success(
                    flow,
                    "remote-browser",
                    tok.token.len(),
                    0,
                    tok.so_token.as_ref().map(|s| s.len()),
                );
                info!(
                    flow = %flow,
                    token_len = tok.token.len(),
                    so_len = tok.so_token.as_ref().map(|s| s.len()).unwrap_or(0),
                    "[sentinel-tiered] 外部浏览器工作池签发成功"
                );
                Ok(tok)
            }
            Err(err) => {
                self.record_failure();
                global_metrics().record_error(flow, "remote-browser");
                Err(err)
            }
        }
    }

    fn fetch_remote_sync(
        &self,
        flow: &str,
        device_id: &str,
        bundle: bool,
    ) -> Result<SentinelToken> {
        if self.is_circuit_open() {
            bail!(
                "remote_sentinel_circuit_open: 外部浏览器节点 {} 处于熔断冷却中",
                self.config.endpoint
            );
        }

        let spec = self.build_request_spec(flow, device_id, bundle);
        let client = Arc::clone(&self.client);
        let sem = Arc::clone(&self.semaphore);
        let flow_owned = flow.to_string();
        let did_owned = device_id.to_string();

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("sentinel-remote".to_string())
            .spawn(move || {
                let outcome = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(async move {
                        let _permit = sem
                            .acquire_owned()
                            .await
                            .map_err(|_| anyhow!("remote sentinel semaphore closed"))?;
                        client.execute(&spec).await
                    }),
                    Err(err) => Err(anyhow!("创建 sentinel-remote runtime 失败: {err}")),
                };
                let _ = tx.send(outcome);
            })
            .context("启动 sentinel-remote 线程失败")?;

        let response = match rx
            .recv()
            .context("sentinel-remote 线程无响应")?
            .context("调用外部浏览器 Sentinel 节点失败")
        {
            Ok(resp) => resp,
            Err(err) => {
                self.record_failure();
                global_metrics().record_error(&flow_owned, "remote-browser");
                return Err(err);
            }
        };

        if !response.is_success() {
            self.record_failure();
            global_metrics().record_error(&flow_owned, "remote-browser");
            bail!(
                "外部浏览器 Sentinel 节点 HTTP {}: {}",
                response.status,
                snippet(&response.body)
            );
        }

        match Self::parse_remote_response(&response.body, &flow_owned, &did_owned) {
            Ok(tok) => {
                self.record_success();
                global_metrics().record_success(
                    &flow_owned,
                    "remote-browser",
                    tok.token.len(),
                    0,
                    tok.so_token.as_ref().map(|s| s.len()),
                );
                Ok(tok)
            }
            Err(err) => {
                self.record_failure();
                global_metrics().record_error(&flow_owned, "remote-browser");
                Err(err)
            }
        }
    }
}

impl SentinelTokenSource for RemoteSentinelSource {
    fn token(&self, flow: &str, device_id: &str) -> Result<SentinelToken> {
        self.fetch_remote_sync(flow, device_id, false)
    }

    fn token_async<'a>(&'a self, flow: &'a str, device_id: &'a str) -> BoxSentinelFuture<'a> {
        Box::pin(async move { self.fetch_remote_async(flow, device_id, false).await })
    }

    fn password_page_bundle(&self, device_id: &str) -> Result<SentinelToken> {
        self.fetch_remote_sync(FLOW_USERNAME_PASSWORD_CREATE, device_id, true)
    }

    fn password_page_bundle_async<'a>(&'a self, device_id: &'a str) -> BoxSentinelFuture<'a> {
        Box::pin(async move {
            self.fetch_remote_async(FLOW_USERNAME_PASSWORD_CREATE, device_id, true)
                .await
        })
    }
}

/// 分级 Sentinel 路由器：高敏 flow 走外部常驻真浏览器池，其余高频 flow 走进程内引擎。
pub struct TieredSentinelSource {
    local: Arc<dyn SentinelTokenSource>,
    remote: Option<Arc<dyn SentinelTokenSource>>,
    browser_flows: HashSet<String>,
    fail_open: bool,
    recorder: Option<SessionInteractionRecorder>,
}

impl TieredSentinelSource {
    pub fn new(
        local: Arc<dyn SentinelTokenSource>,
        remote: Option<Arc<dyn SentinelTokenSource>>,
        browser_flows: HashSet<String>,
        fail_open: bool,
    ) -> Self {
        let normalized: HashSet<String> = browser_flows
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            local,
            remote,
            browser_flows: normalized,
            fail_open,
            recorder: None,
        }
    }

    pub fn with_recorder(mut self, recorder: SessionInteractionRecorder) -> Self {
        self.recorder = Some(recorder);
        self
    }

    pub fn recorder(&self) -> Option<&SessionInteractionRecorder> {
        self.recorder.as_ref()
    }

    pub fn should_route_remote(&self, flow: &str) -> bool {
        if self.remote.is_none() || self.browser_flows.is_empty() {
            return false;
        }
        let key = flow.trim().to_ascii_lowercase();
        self.browser_flows.contains("*") || self.browser_flows.contains(&key)
    }

    pub fn fail_open(&self) -> bool {
        self.fail_open
    }
}

impl SentinelTokenSource for TieredSentinelSource {
    fn recorder(&self) -> Option<&SessionInteractionRecorder> {
        self.recorder.as_ref().or_else(|| self.local.recorder())
    }

    fn token(&self, flow: &str, device_id: &str) -> Result<SentinelToken> {
        if self.should_route_remote(flow) {
            if let Some(remote) = self.remote.as_ref() {
                debug!(flow = %flow, "[sentinel-tiered] 命中高敏 flow，路由至外部浏览器工作池");
                match remote.token(flow, device_id) {
                    Ok(tok) => return Ok(tok),
                    Err(err) if self.fail_open => {
                        warn!(
                            flow = %flow,
                            error = %err,
                            "[sentinel-tiered] 外部浏览器工作池失败，fail-open 降级回进程内引擎"
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        self.local.token(flow, device_id)
    }

    fn token_async<'a>(&'a self, flow: &'a str, device_id: &'a str) -> BoxSentinelFuture<'a> {
        Box::pin(async move {
            if self.should_route_remote(flow) {
                if let Some(remote) = self.remote.as_ref() {
                    debug!(flow = %flow, "[sentinel-tiered] 命中高敏 flow，异步路由至外部浏览器工作池");
                    match remote.token_async(flow, device_id).await {
                        Ok(tok) => return Ok(tok),
                        Err(err) if self.fail_open => {
                            warn!(
                                flow = %flow,
                                error = %err,
                                "[sentinel-tiered] 外部浏览器工作池异步失败，fail-open 降级回进程内引擎"
                            );
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            self.local.token_async(flow, device_id).await
        })
    }

    fn password_page_bundle(&self, device_id: &str) -> Result<SentinelToken> {
        if self.should_route_remote(FLOW_USERNAME_PASSWORD_CREATE) {
            if let Some(remote) = self.remote.as_ref() {
                match remote.password_page_bundle(device_id) {
                    Ok(tok) => return Ok(tok),
                    Err(err) if self.fail_open => {
                        warn!(
                            error = %err,
                            "[sentinel-tiered] 外部浏览器 bundle 失败，fail-open 降级回进程内引擎"
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        self.local.password_page_bundle(device_id)
    }

    fn password_page_bundle_async<'a>(&'a self, device_id: &'a str) -> BoxSentinelFuture<'a> {
        Box::pin(async move {
            if self.should_route_remote(FLOW_USERNAME_PASSWORD_CREATE) {
                if let Some(remote) = self.remote.as_ref() {
                    match remote.password_page_bundle_async(device_id).await {
                        Ok(tok) => return Ok(tok),
                        Err(err) if self.fail_open => {
                            warn!(
                                error = %err,
                                "[sentinel-tiered] 外部浏览器 bundle 异步失败，fail-open 降级回进程内引擎"
                            );
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            self.local.password_page_bundle_async(device_id).await
        })
    }
}

fn snippet(body: &str) -> String {
    let head: String = body.chars().take(180).collect();
    if body.chars().count() > 180 {
        format!("{head}…")
    } else {
        head
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::sentinel::ClosureSource;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};

    #[test]
    fn parses_browser_flows_case_insensitively() {
        let flows = parse_browser_flows("ChatGPT_Checkout, oauth_create_account ; email_otp");
        assert!(flows.contains("chatgpt_checkout"));
        assert!(flows.contains("oauth_create_account"));
        assert!(flows.contains("email_otp"));
        assert_eq!(flows.len(), 3);
    }

    #[tokio::test]
    async fn tiered_routes_high_sensitivity_flow_to_remote_and_normal_to_local() {
        let app = Router::new().route(
            "/token",
            post(|Json(body): Json<JsonValue>| async move {
                let flow = body
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                Json(json!({
                    "token": format!("remote-token:{flow}"),
                    "so_token": format!("remote-so:{flow}")
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let remote_cfg = RemoteSentinelConfig::new(format!("http://{addr}"));
        let remote: Arc<dyn SentinelTokenSource> =
            Arc::new(RemoteSentinelSource::new(remote_cfg, None).unwrap());
        let local: Arc<dyn SentinelTokenSource> = Arc::new(ClosureSource::new(|flow, _did| {
            Ok(SentinelToken {
                token: format!("local-token:{flow}"),
                so_token: None,
            })
        }));

        let tiered = TieredSentinelSource::new(
            local,
            Some(remote),
            parse_browser_flows("oauth_create_account,chatgpt_checkout"),
            true,
        );

        let high = tiered
            .token_async("oauth_create_account", "did-1")
            .await
            .unwrap();
        assert_eq!(high.token, "remote-token:oauth_create_account");
        assert_eq!(
            high.so_token.as_deref(),
            Some("remote-so:oauth_create_account")
        );

        let low = tiered
            .token_async("authorize_continue", "did-1")
            .await
            .unwrap();
        assert_eq!(low.token, "local-token:authorize_continue");
        assert_eq!(low.so_token, None);

        server.abort();
    }

    #[tokio::test]
    async fn tiered_respects_fail_open_and_fail_closed_on_remote_failure() {
        let app = Router::new().route(
            "/token",
            post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "{\"error\":\"pool_busy\"}") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let local: Arc<dyn SentinelTokenSource> = Arc::new(ClosureSource::new(|flow, _did| {
            Ok(SentinelToken {
                token: format!("local-fallback:{flow}"),
                so_token: None,
            })
        }));

        let remote_open: Arc<dyn SentinelTokenSource> = Arc::new(
            RemoteSentinelSource::new(RemoteSentinelConfig::new(format!("http://{addr}")), None)
                .unwrap(),
        );
        let tiered_open = TieredSentinelSource::new(
            Arc::clone(&local),
            Some(remote_open),
            parse_browser_flows("chatgpt_checkout"),
            true,
        );
        let fallback = tiered_open
            .token_async("chatgpt_checkout", "did-2")
            .await
            .expect("fail-open 模式应安全回退本地源");
        assert_eq!(fallback.token, "local-fallback:chatgpt_checkout");

        let remote_closed: Arc<dyn SentinelTokenSource> = Arc::new(
            RemoteSentinelSource::new(RemoteSentinelConfig::new(format!("http://{addr}")), None)
                .unwrap(),
        );
        let tiered_closed = TieredSentinelSource::new(
            local,
            Some(remote_closed),
            parse_browser_flows("chatgpt_checkout"),
            false,
        );
        let err = tiered_closed
            .token_async("chatgpt_checkout", "did-2")
            .await
            .expect_err("fail-closed 模式在远端故障时必须报错");
        assert!(format!("{err:#}").contains("503"));

        server.abort();
    }

    #[test]
    fn optional_browser_url_treats_blank_and_disable_sentinels_as_protocol_mode() {
        for disabled in ["", "   ", "off", "OFF", "none", "disabled", "false", "0"] {
            assert_eq!(
                parse_optional_browser_url(disabled),
                None,
                "expected `{disabled}` to disable browser pool"
            );
        }
        assert_eq!(
            parse_optional_browser_url(" http://kestrel-browser-pool:18910 "),
            Some("http://kestrel-browser-pool:18910".to_string())
        );
    }
}

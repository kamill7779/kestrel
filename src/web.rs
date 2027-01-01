//! 内置控制台控制面：`sentinel-rs serve`（Axum HTTP API + SSE + 静态托管 `console/dist`）。
//!
//! 安全边界：
//! * 默认仅监听 `127.0.0.1:8787`；非回环监听必须显式 `--allow-remote`；
//! * 配置 `SENTINEL_CONSOLE_TOKEN`（或 `--token`）时，所有 `/api/*`（除 `/api/health`）要求鉴权；
//! * 列表/详情接口默认绝不返回明文密码、TOTP、AT/RT 或供应商 API Key。

use crate::flow::{
    batch, cloudflare_temp, codex, email, email_rebind, export, health, http, imap, import,
    mailbox, oauth_export, orders, otp, qualification, rebind, recovery, registry, runtime, sms,
    smsbower_gmail, store, RegisterConfig,
};
use anyhow::{bail, Context, Result};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, watch};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, warn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8787;

#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub host: String,
    pub port: u16,
    pub allow_remote: bool,
    pub auth_token: Option<String>,
    pub static_dir: PathBuf,
    pub db_path: PathBuf,
}

struct ActiveJob {
    run_id: String,
    #[allow(dead_code)]
    kind: String,
    drain_tx: watch::Sender<bool>,
    live_phone_queue: Option<Arc<std::sync::Mutex<batch::LivePhoneQueue>>>,
}

const SHORT_CACHE_TTL: Duration = Duration::from_secs(3);
const READ_POOL_MAX_IDLE: usize = 8;
const SSE_INITIAL_LOG_LIMIT: usize = 150;

#[derive(Default)]
struct ShortCache {
    overview_counts: Option<(Instant, store::OverviewCounts)>,
    email_stats: Option<(Instant, store::EmailPoolStats)>,
    email_groups: Option<(Instant, Vec<String>)>,
    email_group_counts: Option<(Instant, Vec<(String, u64, u64)>)>,
}

#[derive(Clone)]
pub struct AppState {
    pub base_cfg: RegisterConfig,
    pub db_path: PathBuf,
    pub db_writer: store::DbWriter,
    pub hub: runtime::RuntimeHub,
    pub auth_token: Option<String>,
    active_jobs: Arc<Mutex<HashMap<String, ActiveJob>>>,
    read_pool: Arc<std::sync::Mutex<Vec<store::Store>>>,
    short_cache: Arc<std::sync::Mutex<ShortCache>>,
    version_cache: Arc<crate::version::VersionCache>,
    proxy_pool_cache: Arc<std::sync::Mutex<Option<(String, http::ProxyPool)>>>,
}

impl AppState {
    /// 在 `spawn_blocking` 中复用只读连接池执行查询，避免每次 GET 重新建表/抢写锁或阻塞 Tokio worker。
    async fn read_db<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&store::Store) -> Result<T> + Send + 'static,
    {
        let pool = Arc::clone(&self.read_pool);
        let path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let store = {
                let mut guard = pool.lock().unwrap_or_else(|e| e.into_inner());
                guard.pop()
            };
            let store = match store {
                Some(s) => s,
                None => store::Store::open_readonly(&path)?,
            };
            let res = f(&store);
            if res.is_ok() {
                let mut guard = pool.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() < READ_POOL_MAX_IDLE {
                    guard.push(store);
                }
            }
            res
        })
        .await
        .context("只读数据库查询任务异常中断")?
    }

    fn invalidate_cache(&self) {
        if let Ok(mut c) = self.short_cache.lock() {
            *c = ShortCache::default();
        }
    }

    async fn cached_overview_counts(&self) -> Result<store::OverviewCounts> {
        if let Ok(c) = self.short_cache.lock() {
            if let Some((at, ref val)) = c.overview_counts {
                if at.elapsed() < SHORT_CACHE_TTL {
                    return Ok(val.clone());
                }
            }
        }
        let fresh = self.read_db(|s| s.overview_counts()).await?;
        if let Ok(mut c) = self.short_cache.lock() {
            c.overview_counts = Some((Instant::now(), fresh.clone()));
        }
        Ok(fresh)
    }

    async fn cached_email_meta(
        &self,
    ) -> Result<(store::EmailPoolStats, Vec<String>, Vec<(String, u64, u64)>)> {
        if let Ok(c) = self.short_cache.lock() {
            if let (Some((t1, stats)), Some((t2, groups)), Some((t3, gcounts))) = (
                c.email_stats.as_ref(),
                c.email_groups.as_ref(),
                c.email_group_counts.as_ref(),
            ) {
                if t1.elapsed() < SHORT_CACHE_TTL
                    && t2.elapsed() < SHORT_CACHE_TTL
                    && t3.elapsed() < SHORT_CACHE_TTL
                {
                    return Ok((stats.clone(), groups.clone(), gcounts.clone()));
                }
            }
        }
        let (stats, groups, gcounts) = self
            .read_db(|s| {
                Ok((
                    s.email_pool_stats()?,
                    s.list_email_pool_groups()?,
                    s.list_email_pool_group_counts()?,
                ))
            })
            .await?;
        if let Ok(mut c) = self.short_cache.lock() {
            let now = Instant::now();
            c.email_stats = Some((now, stats.clone()));
            c.email_groups = Some((now, groups.clone()));
            c.email_group_counts = Some((now, gcounts.clone()));
        }
        Ok((stats, groups, gcounts))
    }
}

async fn static_cache_middleware(req: Request<axum::body::Body>, next: Next) -> Response {
    let is_hashed_asset = req.uri().path().starts_with("/assets/");
    let mut resp = next.run(req).await;
    if is_hashed_asset && resp.status().is_success() {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
    resp
}

// ─────────────────────────── 错误响应统一封装 ───────────────────────────

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::BAD_REQUEST, message: msg.into() }
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::NOT_FOUND, message: msg.into() }
    }
    fn internal(err: anyhow::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: runtime::redact_sensitive(&format!("{err:#}")),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        Self::internal(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "ok": false, "error": self.message }))).into_response()
    }
}

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

// ─────────────────────────── 鉴权中间件 ───────────────────────────

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let Some(expected) = state.auth_token.as_deref().filter(|s| !s.is_empty()) else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    if path == "/api/health" || !path.starts_with("/api/") {
        return next.run(req).await;
    }
    let bearer_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|t| t.trim() == expected)
        .unwrap_or(false);
    let query_ok = req
        .uri()
        .query()
        .and_then(|q| {
            q.split('&')
                .find_map(|pair| pair.strip_prefix("token="))
        })
        .map(|t| t == expected)
        .unwrap_or(false);
    if bearer_ok || query_ok {
        return next.run(req).await;
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "ok": false, "error": "缺少或无效的控制台访问令牌" })),
    )
        .into_response()
}

// ─────────────────────────── 公共查询参数 ───────────────────────────

#[derive(Debug, Deserialize, Default)]
struct ListQuery {
    status: Option<String>,
    phone: Option<String>,
    provider: Option<String>,
    source: Option<String>,
    mailbox_kind: Option<String>,
    group: Option<String>,
    health: Option<String>,
    rebind: Option<String>,
    oauth_check: Option<String>,
    qualification: Option<String>,
    deleted: Option<u8>,
    sort: Option<String>,
    kind: Option<String>,
    run_id: Option<String>,
    error_kind: Option<String>,
    search: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Serialize)]
struct ProviderConfigView {
    id: String,
    kind: String,
    vendor_id: String,
    name: String,
    enabled: bool,
    priority: i64,
    settings: JsonValue,
    secret_configured: bool,
    secret_mode: &'static str,
    secret_hint: String,
    created_at: i64,
    updated_at: i64,
}

fn to_provider_view(row: store::ProviderConfigRow) -> ProviderConfigView {
    let settings = serde_json::from_str(&row.settings_json).unwrap_or_else(|_| json!({}));
    let (configured, mode, hint) = registry::describe_secret_ref(&row.secret_ref);
    ProviderConfigView {
        id: row.id,
        kind: row.kind,
        vendor_id: row.vendor_id,
        name: row.name,
        enabled: row.enabled,
        priority: row.priority,
        settings,
        secret_configured: configured,
        secret_mode: mode,
        secret_hint: hint,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

#[derive(Debug, Deserialize)]
struct UpsertProviderReq {
    id: Option<String>,
    kind: String,
    vendor_id: String,
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_priority")]
    priority: i64,
    #[serde(default)]
    settings: JsonValue,
    /// 为空或省略时保留既有 secret_ref；传入 `env:VAR` 或明文（需 SENTINEL_MASTER_KEY）。
    secret_input: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_priority() -> i64 {
    100
}

#[derive(Debug, Deserialize, Default)]
struct StartTaskReq {
    /// `"auto_run" | "register" | "phone_bind"`
    #[serde(default)]
    kind: Option<String>,
    #[serde(default = "default_true")]
    dry_run: bool,
    register_workers: Option<usize>,
    phone_workers: Option<usize>,
    max_register: Option<usize>,
    enable_2fa: Option<bool>,
    poller_min_spacing_ms: Option<u64>,
    poller_max_in_flight: Option<usize>,
    export_debounce_secs: Option<u64>,
    /// 仅针对指定账号 ID 执行 OAuth/接码（为空表示按全部待处理账号）。
    account_ids: Option<Vec<i64>>,
    /// 仅针对指定分组执行 OAuth/接码。
    group: Option<String>,
    /// 仅针对指定 `email_pool.id` 列表执行注册（或注册+OAuth）。
    email_pool_ids: Option<Vec<i64>>,
    /// 固定从 `email_pool` 指定分组领号执行注册（或注册+OAuth）。
    email_pool_group: Option<String>,
    /// 邮箱来源：`"db_pool"`（默认）、`"smsbower_gmail"` 或 `"cloudflare_temp"`。
    email_source: Option<String>,
    /// 指定动态邮箱供应商配置 ID（`cloudflare_temp` 推荐使用；`smsbower_gmail` 兼容 `gmail_provider_id`）。
    email_provider_id: Option<String>,
    /// 指定 SMSBower Gmail 供应商配置 ID（`email_source="smsbower_gmail"` 时可选，留空取首个启用配置）。
    gmail_provider_id: Option<String>,
    /// 覆盖本次任务的 SMSBower Gmail 裂变子号数（0=1:1，1=1:2，2=1:3）。
    gmail_fission_capacity: Option<u8>,
    /// 数据库邮箱池注册遇到 `@icloud.com` 母号时自动执行 1:2 分裂（1 母 + 1 `+alias` 子号）。
    #[serde(default)]
    icloud_fission: bool,
    /// 手动对已注册的 `@icloud.com` 母号 `email_pool.id` 列表执行 1:2 子号分裂。
    icloud_fission_root_pool_ids: Option<Vec<i64>>,
    /// 覆盖本次注册任务的出口国家库（两位 ISO 国家码列表，如 `["US"]` 或 `["US","GB","DE"]`）。
    /// 未传或为空时沿用系统全局配置。
    proxy_countries: Option<Vec<String>>,
    /// 可选：显式覆盖本次任务是否启用国家库模式（传入非空 `proxy_countries` 时自动生效）。
    proxy_random_country: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ImportAccountsReq {
    text: String,
    #[serde(default)]
    group_name: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default = "default_true")]
    skip_invalid: bool,
    #[serde(default)]
    restore_deleted: bool,
}

#[derive(Debug, Deserialize, Default)]
struct BatchIdsReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default)]
    hard: bool,
}

#[derive(Debug, Deserialize)]
struct BatchLockCountryReq {
    #[serde(default)]
    ids: Vec<i64>,
    country: String,
    #[serde(default = "default_true")]
    sync_fingerprint: bool,
}

#[derive(Debug, Deserialize)]
struct BatchShipReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default = "default_true")]
    ship: bool,
}

#[derive(Debug, Deserialize)]
struct BatchExportReq {
    #[serde(default)]
    ids: Vec<i64>,
    /// `credentials_2fa` | `credentials_2fa_mail` | `phone_oauth` | `oauth_tokens` | `at_lines` | `sub2api` | `cpa`
    mode: String,
    /// `txt` | `tsv` | `csv` | `json` | `zip`
    format: String,
}

#[derive(Debug, Deserialize, Default)]
struct BatchHealthReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default)]
    only_unchecked: bool,
    concurrency: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
struct BatchWebLoginReq {
    #[serde(default)]
    ids: Vec<i64>,
    concurrency: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
struct BatchQualificationReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default)]
    only_stale_non_eligible_72h: bool,
    #[serde(default)]
    only_probe_failed: bool,
    #[serde(default)]
    only_eligible: bool,
    concurrency: Option<usize>,
    /// 仅当为 true 才创建一次性 Checkout 做支付资格探测（不提交支付）。
    #[serde(default)]
    payment: bool,
    #[serde(default)]
    method: Option<String>,
    /// 支付探测账单国家；`payment=true` 时必填（两位国家码）。
    #[serde(default)]
    country: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct BatchEmailRebindReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default)]
    pool_group: String,
    #[serde(default)]
    email_source: String,
    #[serde(default)]
    provider_id: String,
    #[serde(default = "default_true")]
    only_unrebound: bool,
    #[serde(default = "default_true")]
    relogin_verify: bool,
    #[serde(default = "default_true")]
    verify_oauth: bool,
    #[serde(default = "default_true")]
    auto_reauth_oauth: bool,
    mail_timeout_secs: Option<u64>,
    concurrency: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
struct ResetCooldownReq {
    provider: Option<String>,
    country: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct RecoverReq {
    #[serde(default)]
    ids: Vec<i64>,
    limit: Option<usize>,
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Deserialize)]
struct UpdateConfigReq {
    #[serde(default)]
    settings: HashMap<String, JsonValue>,
    #[serde(default)]
    clear_proxy_keys: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct TestProxyReq {
    /// 可选临时待测代理地址；为空则测当前生效代理（池模式下按加权轮询抽测下一条）。
    proxy_url: Option<String>,
    /// 可选指定代理池条目 ID（精准测试单条节点）。
    pool_item_id: Option<String>,
}

// ─────────────────────────── 路由处理函数 ───────────────────────────

async fn health() -> impl IntoResponse {
    let browser_pool_enabled =
        crate::flow::sentinel_tiered::remote_browser_url_from_env().is_some();
    let mut browser_flows: Vec<String> = if browser_pool_enabled {
        crate::flow::sentinel_tiered::effective_browser_flows_from_env()
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };
    browser_flows.sort();

    let engine_mode = crate::flow::sentinel::active_engine_mode();
    let contract_strict = crate::flow::sentinel_guard::FingerprintContractGuard::is_strict_enabled();
    let js_runtime_compiled = cfg!(feature = "js-runtime");
    let tiered_fail_open = crate::flow::sentinel_tiered::tiered_fail_open_from_env();
    let browser_pool_active = browser_pool_enabled && !browser_flows.is_empty();
    let profile = if browser_pool_active && js_runtime_compiled && contract_strict && engine_mode != "vm" {
        "hybrid-max"
    } else if !browser_pool_active && contract_strict {
        "protocol"
    } else {
        "standard"
    };

    Json(json!({
        "ok": true,
        "name": crate::version::APP_NAME,
        "version": crate::version::CURRENT_VERSION,
        "git_sha": crate::version::short_git_sha(),
        "antifraud": {
            "mode": if browser_pool_active { "hybrid-browser-pool" } else { "protocol" },
            "profile": profile,
            "engine_mode": engine_mode,
            "js_runtime_compiled": js_runtime_compiled,
            "contract_strict": contract_strict,
            "interaction_recorder": true,
            "browser_pool_enabled": browser_pool_active,
            "browser_flows": browser_flows,
            "tiered_fail_open": tiered_fail_open,
            "metrics": crate::flow::sentinel_guard::global_metrics().snapshot(),
        }
    }))
}

#[derive(Debug, Deserialize, Default)]
struct VersionQuery {
    #[serde(default)]
    refresh: Option<String>,
}

async fn get_version(
    State(state): State<AppState>,
    Query(q): Query<VersionQuery>,
) -> impl IntoResponse {
    let force = matches!(
        q.refresh.as_deref().map(str::trim),
        Some("1" | "true" | "yes" | "on")
    );
    let status = state.version_cache.get_or_refresh(force).await;
    Json(status)
}

async fn get_registry() -> impl IntoResponse {
    Json(registry::build_registry_snapshot(sms::sms_vendor_registry()))
}

async fn get_overview(State(state): State<AppState>) -> ApiResult<JsonValue> {
    let counts = state.cached_overview_counts().await?;
    let (offers, providers, settings) = state
        .read_db(|store| {
            let offers = sms::OfferTracker::load_from_store(store)
                .map(|t| t.list_all(sms::DEFAULT_SMS_TIMEOUT_SECS, store::now_ts().max(0) as u64))
                .unwrap_or_default();
            let providers = store.list_provider_configs(None).unwrap_or_default();
            let settings = store.list_settings().unwrap_or_default();
            Ok((offers, providers, settings))
        })
        .await?;
    // 总览页不展示日志；丢弃 recent_logs 将载荷从 ~476KB 压缩到 ~4KB。
    let runtime_snap = state
        .hub
        .snapshot_with_log_limit(codex::phone_send_gate_remaining_secs(), 0);
    Ok(Json(json!({
        "counts": counts,
        "runtime": runtime_snap,
        "provider_count": providers.len(),
        "enabled_sms_providers": providers.iter().filter(|p| p.kind == "sms" && p.enabled).count(),
        "offers_top": offers.into_iter().take(8).collect::<Vec<_>>(),
        "settings": parse_settings_map(settings),
    })))
}

fn parse_settings_map(raw: HashMap<String, String>) -> HashMap<String, JsonValue> {
    let mut out = HashMap::new();
    for (k, v) in raw {
        if let Ok(parsed) = serde_json::from_str::<JsonValue>(&v) {
            out.insert(k, parsed);
        }
    }
    out
}

async fn get_runs(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<store::PageResult<store::JobRunRow>> {
    let limit = q.limit.unwrap_or(30);
    let offset = q.offset.unwrap_or(0);
    Ok(Json(state.read_db(move |s| s.list_job_runs(limit, offset)).await?))
}

async fn get_task_items(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<store::PageResult<store::TaskItemRow>> {
    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);
    Ok(Json(
        state
            .read_db(move |s| {
                s.list_task_items(
                    q.run_id.as_deref(),
                    q.status.as_deref(),
                    q.kind.as_deref(),
                    q.error_kind.as_deref(),
                    q.search.as_deref(),
                    limit,
                    offset,
                )
            })
            .await?,
    ))
}

async fn get_accounts(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<JsonValue> {
    let deleted = q.deleted.unwrap_or(0) != 0;
    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);
    let (page, groups, deleted_count) = state
        .read_db(move |store| {
            let page = store.list_accounts_page_ext(
                q.status.as_deref(),
                q.phone.as_deref(),
                q.source.as_deref(),
                q.mailbox_kind.as_deref(),
                q.group.as_deref(),
                q.health.as_deref(),
                q.rebind.as_deref(),
                q.oauth_check.as_deref(),
                q.qualification.as_deref(),
                deleted,
                q.sort.as_deref(),
                q.search.as_deref(),
                limit,
                offset,
            )?;
            let groups = store.list_account_groups()?;
            let deleted_count = store.count_deleted_accounts()?;
            Ok((page, groups, deleted_count))
        })
        .await?;
    Ok(Json(json!({
        "items": page.items,
        "total": page.total,
        "limit": page.limit,
        "offset": page.offset,
        "groups": groups,
        "deleted_count": deleted_count,
    })))
}

async fn get_account_ids(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<JsonValue> {
    let deleted = q.deleted.unwrap_or(0) != 0;
    let summary = state
        .read_db(move |store| {
            store.list_account_ids_filtered(
                q.status.as_deref(),
                q.phone.as_deref(),
                q.source.as_deref(),
                q.mailbox_kind.as_deref(),
                q.group.as_deref(),
                q.health.as_deref(),
                q.rebind.as_deref(),
                q.oauth_check.as_deref(),
                q.qualification.as_deref(),
                deleted,
                q.sort.as_deref(),
                q.search.as_deref(),
            )
        })
        .await?;
    Ok(Json(json!({
        "ok": true,
        "total": summary.total,
        "ids": summary.ids,
        "shippable_count": summary.shippable_count,
        "shipped_count": summary.shipped_count,
        "oauth_count": summary.oauth_count,
        "expired_oauth_count": summary.expired_oauth_count,
    })))
}

async fn get_account_detail(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<JsonValue> {
    let loaded = state
        .read_db(move |store| {
            let Some((row_id, acc)) = store.get_account_with_id(id)? else {
                return Ok(None);
            };
            let meta = store.get_account_meta(&acc.email)?.unwrap_or_default();
            let binding = store.get_phone_binding(&acc.email)?;
            let route = store.get_account_route(row_id)?;
            let device_profile = store.get_account_device_profile(row_id)?;
            let gmail_row = if meta.mailbox_kind == "smsbower_gmail" {
                meta.mailbox_ref
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .and_then(|gid| store.get_gmail_activation(gid).ok().flatten())
            } else {
                None
            };
            let qualification_json = store.get_qualification_snapshot(row_id)?;
            Ok(Some((row_id, acc, meta, binding, route, device_profile, gmail_row, qualification_json)))
        })
        .await?;
    let Some((row_id, acc, meta, binding, route, device_profile, gmail_row, qualification_json)) = loaded else {
        return Err(ApiError::not_found(format!("账号 id={id} 不存在")));
    };
    let oai_did_prefix = crate::flow::auth::cookie_value(&acc.cookies, "oai-did")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let prefix: String = s.chars().take(8).collect();
            if s.chars().count() > 8 { format!("{prefix}…") } else { prefix }
        })
        .unwrap_or_default();
    let route_json = route.map(|r| json!({
        "country": r.country,
        "exit_ip": r.exit_ip,
        "org": r.org,
        "proxy_mode": r.proxy_mode,
        "proxy_source": r.proxy_source,
        "last_country": r.last_country,
        "bound_at": r.bound_at,
        "last_ok_at": r.last_ok_at,
        "last_checked_at": r.last_checked_at,
    }));
    let device_profile_json = device_profile.map(|fp| json!({
        "fingerprint_id": fp.fingerprint_id,
        "country_code": fp.country_code,
        "emulation": fp.emulation,
        "chrome_major": fp.chrome_major,
        "chrome_full_version": fp.chrome_full_version,
        "platform": fp.platform,
        "sec_ch_ua_platform": fp.sec_ch_ua_platform,
        "lang": fp.lang,
        "accept_language": fp.accept_language,
        "timezone": fp.timezone,
        "screen": format!("{}x{}", fp.screen_width, fp.screen_height),
        "viewport": format!("{}x{}", fp.viewport_w, fp.viewport_h),
        "device_pixel_ratio": fp.device_pixel_ratio,
        "hardware_concurrency": fp.hardware_concurrency,
        "device_memory": fp.device_memory,
        "user_agent": fp.user_agent,
    }));
    let gmail_activation_json = gmail_row.map(|g| {
        let now = store::now_ts();
        let used_count = smsbower_gmail::parse_receipts(&g.used_codes_json).len();
        let usable = smsbower_gmail::is_activation_usable(&g, now);
        json!({
            "id": g.id,
            "provider_config_id": g.provider_config_id,
            "root_email": g.root_email,
            "is_alias": !acc.email.eq_ignore_ascii_case(&g.root_email),
            "fission_capacity": g.fission_capacity,
            "children_done": g.children_done,
            "used_codes_count": used_count,
            "max_code_windows": g.max_code_windows,
            "window_seq": g.window_seq,
            "status": g.status,
            "usable": usable,
            "expired": now >= g.expires_at || g.status != "active",
            "expires_at": g.expires_at,
            "cost_usd": g.cost_micros as f64 / 1_000_000.0,
        })
    });
    let oauth_claims = binding
        .as_ref()
        .map(|b| oauth_export::extract_claims(&b.oauth_access_token, &b.oauth_id_token, b.oauth_expires_at))
        .unwrap_or_default();
    let effective_plan_type = if !meta.plan_type.trim().is_empty() {
        meta.plan_type.clone()
    } else {
        oauth_claims.plan_type.clone()
    };
    let phone_json = binding.map(|b| json!({
        "phone_number_masked": sms::mask_phone(&b.phone_number),
        "provider": b.provider,
        "activation_id": b.activation_id,
        "status": b.status,
        "has_oauth_tokens": !b.oauth_access_token.trim().is_empty() && !b.oauth_refresh_token.trim().is_empty(),
        "at_phone_verified": oauth_claims.phone_number_verified,
        "oauth_expires_at": b.oauth_expires_at,
        "updated_at": b.updated_at,
    }));
    Ok(Json(json!({
        "id": row_id,
        "email": acc.email,
        "status": acc.status,
        "source": meta.source,
        "mailbox_kind": meta.mailbox_kind,
        "has_mailbox": !meta.mailbox_ref.trim().is_empty(),
        "mailbox_preview": import::redact_mailbox_preview(&meta.mailbox_kind, &meta.mailbox_ref),
        "group_name": meta.group_name,
        "deleted_at": meta.deleted_at,
        "health_status": meta.health_status,
        "plan_type": effective_plan_type,
        "trial_eligibility": meta.trial_eligibility,
        "health_error": meta.health_error,
        "health_checked_at": meta.health_checked_at,
        "totp_rebound_at": meta.totp_rebound_at,
        "totp_rebind_status": meta.totp_rebind_status,
        "oauth_check_status": meta.oauth_check_status,
        "oauth_checked_at": meta.oauth_checked_at,
        "prev_email": meta.prev_email,
        "pending_new_email": meta.pending_new_email,
        "email_rebound_at": meta.email_rebound_at,
        "email_rebind_status": meta.email_rebind_status,
        "trial_to_plus_at": meta.trial_to_plus_at,
        "shipped_at": meta.shipped_at,
        "has_password": !acc.password.trim().is_empty(),
        "has_totp": !acc.totp_secret.trim().is_empty(),
        "has_access_token": !acc.access_token.trim().is_empty(),
        "has_cookies": !acc.cookies.trim().is_empty(),
        "oai_did_prefix": oai_did_prefix,
        "created_at": acc.created_at,
        "updated_at": acc.updated_at,
        "phone": phone_json,
        "route": route_json,
        "device_profile": device_profile_json,
        "gmail_activation": gmail_activation_json,
        "qualification": qualification_json,
    })))
}

async fn reveal_account(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<JsonValue> {
    let store = store::Store::open(&state.db_path)?;
    store.init()?;
    let Some((row_id, acc)) = store.get_account_with_id(id)? else {
        return Err(ApiError::not_found(format!("账号 id={id} 不存在")));
    };
    let meta = store.get_account_meta(&acc.email)?.unwrap_or_default();
    let binding = store.get_phone_binding(&acc.email)?;
    Ok(Json(json!({
        "id": row_id,
        "email": acc.email,
        "password": acc.password,
        "totp_secret": acc.totp_secret,
        "prev_totp_secret": meta.prev_totp_secret,
        "pending_totp_secret": meta.pending_totp_secret,
        "access_token": acc.access_token,
        "mailbox_kind": meta.mailbox_kind,
        "mailbox_ref": meta.mailbox_ref,
        "phone_number": binding.as_ref().map(|b| b.phone_number.as_str()).unwrap_or(""),
        "oauth_access_token": binding.as_ref().map(|b| b.oauth_access_token.as_str()).unwrap_or(""),
        "oauth_refresh_token": binding.as_ref().map(|b| b.oauth_refresh_token.as_str()).unwrap_or(""),
        "oauth_id_token": binding.as_ref().map(|b| b.oauth_id_token.as_str()).unwrap_or(""),
    })))
}

async fn import_accounts(
    State(state): State<AppState>,
    Json(req): Json<ImportAccountsReq>,
) -> ApiResult<JsonValue> {
    let existing = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        store.list_existing_emails()?
    };
    let allow_insecure = std::env::var(email::ENV_ALLOW_INSECURE)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let parsed = import::parse_import_text(&req.text, allow_insecure, &existing)
        .map_err(ApiError::bad_request)?;
    if req.dry_run {
        let create_n = parsed.rows.iter().filter(|r| r.action == "create").count();
        let update_n = parsed.rows.iter().filter(|r| r.action == "update").count();
        return Ok(Json(json!({
            "ok": true,
            "dry_run": true,
            "requested": parsed.requested,
            "valid": parsed.valid,
            "created": create_n,
            "updated": update_n,
            "skipped_dup": parsed.skipped_dup,
            "error_count": parsed.error_count,
            "mailbox_counts": parsed.mailbox_counts,
            "rows": parsed.rows,
        })));
    }
    if parsed.error_count > 0 && !req.skip_invalid {
        return Err(ApiError::bad_request(format!(
            "发现 {} 行格式错误；修正后重试，或勾选跳过错误行",
            parsed.error_count
        )));
    }
    if parsed.items.is_empty() {
        return Err(ApiError::bad_request("没有可导入的有效账号行"));
    }
    let items = parsed.items.clone();
    let group_name = req.group_name.trim().to_string();
    let restore = req.restore_deleted;
    let db_path = state.db_path.clone();
    let (created, updated) = state
        .db_writer
        .call(move |_s| {
            let mut st = store::Store::open(&db_path)?;
            st.init()?;
            st.import_accounts(&items, &group_name, restore)
        })
        .await?;
    state.invalidate_cache();
    Ok(Json(json!({
        "ok": true,
        "dry_run": false,
        "requested": parsed.requested,
        "valid": parsed.valid,
        "created": created,
        "updated": updated,
        "skipped_dup": parsed.skipped_dup,
        "error_count": parsed.error_count,
        "mailbox_counts": parsed.mailbox_counts,
    })))
}

async fn batch_delete_accounts(
    State(state): State<AppState>,
    Json(req): Json<BatchIdsReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个账号"));
    }
    let mut store = store::Store::open(&state.db_path)?;
    store.init()?;
    let (deleted, blocked) = if req.hard {
        store.hard_delete_accounts(&req.ids)?
    } else {
        store.soft_delete_accounts(&req.ids)?
    };
    state.invalidate_cache();
    Ok(Json(json!({
        "ok": true,
        "hard": req.hard,
        "deleted": deleted,
        "blocked_ids": blocked,
    })))
}

async fn batch_restore_accounts(
    State(state): State<AppState>,
    Json(req): Json<BatchIdsReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个账号"));
    }
    let mut store = store::Store::open(&state.db_path)?;
    store.init()?;
    let restored = store.restore_accounts(&req.ids)?;
    state.invalidate_cache();
    Ok(Json(json!({ "ok": true, "restored": restored })))
}

async fn batch_lock_account_country(
    State(state): State<AppState>,
    Json(req): Json<BatchLockCountryReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个账号"));
    }
    if req.ids.len() > 500 {
        return Err(ApiError::bad_request("单次最多锁定 500 个账号的代理国家"));
    }
    let country = req.country.trim().to_ascii_uppercase();
    if country.len() != 2 || !country.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(ApiError::bad_request("请提供有效的两位 ISO 国家码（例如 US / JP / GB）"));
    }
    let eff_cfg = resolve_effective_cfg(&state)?;
    let default_proxy_mode = if crate::flow::exit_guard::configured_dynamic_sid(&eff_cfg) {
        crate::flow::exit_guard::ROUTE_MODE_DYNAMIC_SID.to_string()
    } else {
        crate::flow::exit_guard::ROUTE_MODE_STATIC.to_string()
    };
    let mut seen = std::collections::HashSet::new();
    let unique_ids: Vec<i64> = req.ids.into_iter().filter(|id| seen.insert(*id)).collect();
    let sync_fp = req.sync_fingerprint;
    let country_clone = country.clone();
    let (updated, skipped) = state
        .db_writer
        .call(move |s| {
            let mut updated = 0usize;
            let mut skipped = 0usize;
            for id in unique_ids {
                if s.lock_account_proxy_country(id, &country_clone, &default_proxy_mode, sync_fp)? {
                    updated += 1;
                } else {
                    skipped += 1;
                }
            }
            Ok((updated, skipped))
        })
        .await?;
    state.invalidate_cache();
    Ok(Json(json!({
        "ok": true,
        "country": country,
        "updated": updated,
        "skipped": skipped,
        "sync_fingerprint": sync_fp,
    })))
}

async fn batch_ship_accounts(
    State(state): State<AppState>,
    Json(req): Json<BatchShipReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个账号"));
    }
    if req.ids.len() > 500 {
        return Err(ApiError::bad_request("单次最多操作 500 个账号"));
    }
    let ship = req.ship;
    let ids = req.ids;
    let now = store::now_ts();
    let (updated, skipped) = state
        .db_writer
        .call(move |s| s.batch_ship_accounts(&ids, ship, now))
        .await?;
    state.invalidate_cache();
    Ok(Json(json!({
        "ok": true,
        "ship": ship,
        "updated": updated,
        "skipped": skipped,
    })))
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn tsv_escape(field: &str) -> String {
    field.replace(['\t', '\r', '\n'], " ")
}

async fn batch_export_accounts(
    State(state): State<AppState>,
    Json(req): Json<BatchExportReq>,
) -> ApiResult<JsonValue> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个账号"));
    }
    if !matches!(
        req.mode.as_str(),
        "credentials_2fa" | "credentials_2fa_mail" | "phone_oauth" | "oauth_tokens" | "at_lines" | "sub2api" | "cpa"
    ) {
        return Err(ApiError::bad_request(
            "mode 必须是 credentials_2fa / credentials_2fa_mail / phone_oauth / oauth_tokens / at_lines / sub2api / cpa",
        ));
    }
    if !matches!(req.format.as_str(), "txt" | "tsv" | "csv" | "json" | "zip") {
        return Err(ApiError::bad_request("format 必须是 txt / tsv / csv / json / zip"));
    }
    if req.mode == "at_lines" && req.format != "txt" {
        return Err(ApiError::bad_request("at_lines（1行1at）仅支持 txt 格式"));
    }
    if matches!(req.mode.as_str(), "sub2api" | "cpa")
        && !matches!(req.format.as_str(), "json" | "zip")
    {
        return Err(ApiError::bad_request("sub2api 与 cpa 仅支持 json 或 zip 格式"));
    }
    if !matches!(req.mode.as_str(), "sub2api" | "cpa") && req.format == "zip" {
        return Err(ApiError::bad_request("zip 打包仅支持 sub2api 与 cpa 导出模式"));
    }

    let store = store::Store::open(&state.db_path)?;
    store.init()?;
    let rows = store.list_accounts_for_export(&req.ids)?;

    // sub2api 与 cpa：严格仅导出完整 OAuth（access_token + refresh_token 均非空）账号，支持单 JSON 与逐号 ZIP。
    if matches!(req.mode.as_str(), "sub2api" | "cpa") {
        let now = store::now_ts();
        let mut entries: Vec<JsonValue> = Vec::new();
        let mut zip_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut used_names = std::collections::HashSet::new();
        let mut skip_missing_oauth = 0usize;
        let mut skip_oauth_expired = 0usize;

        for (_, acc, binding) in rows {
            let Some(b) = binding else {
                skip_missing_oauth += 1;
                continue;
            };
            if !oauth_export::has_oauth_pair(&b) {
                skip_missing_oauth += 1;
                continue;
            }
            let meta = store.get_account_meta(&acc.email)?.unwrap_or_default();
            if b.status == "oauth_expired" || meta.oauth_check_status == "invalid" {
                skip_oauth_expired += 1;
                continue;
            }
            let claims = oauth_export::extract_claims(
                &b.oauth_access_token,
                &b.oauth_id_token,
                b.oauth_expires_at,
            );
            let entry = if req.mode == "sub2api" {
                oauth_export::build_sub2api_entry(&acc.email, &b, &claims)
            } else {
                oauth_export::build_cpa_entry(&acc.email, &b, &claims, &meta.plan_type, now)
            };
            if req.format == "zip" {
                let prefix = if req.mode == "sub2api" { "sub2api" } else { "codex" };
                let fname = oauth_export::safe_file_name(prefix, &acc.email, &mut used_names);
                let payload = if req.mode == "sub2api" {
                    serde_json::to_vec_pretty(&json!({ "accounts": [entry.clone()] }))
                        .unwrap_or_default()
                } else {
                    serde_json::to_vec_pretty(&entry).unwrap_or_default()
                };
                zip_files.push((fname, payload));
            }
            entries.push(entry);
        }

        let exported = entries.len();
        let skipped = req.ids.len().saturating_sub(exported);
        let (filename, content, is_base64) = if req.format == "zip" {
            let bytes = oauth_export::build_zip(&zip_files);
            let name = format!("accounts_{}.zip", req.mode);
            (name, STANDARD.encode(bytes), true)
        } else if req.mode == "sub2api" {
            let body = serde_json::to_string_pretty(&json!({ "accounts": entries }))
                .unwrap_or_else(|_| r#"{"accounts":[]}"#.to_string());
            ("accounts_sub2api.json".to_string(), body, false)
        } else if entries.len() == 1 {
            let fname = oauth_export::safe_file_name(
                "codex",
                entries[0].get("email").and_then(|v| v.as_str()).unwrap_or("account"),
                &mut std::collections::HashSet::new(),
            );
            let body = serde_json::to_string_pretty(&entries[0]).unwrap_or_else(|_| "{}".to_string());
            (fname, body, false)
        } else {
            let body = serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".to_string());
            ("accounts_cpa.json".to_string(), body, false)
        };
        return Ok(Json(json!({
            "ok": true,
            "filename": filename,
            "content": content,
            "is_base64": is_base64,
            "requested": req.ids.len(),
            "exported": exported,
            "skipped": skipped,
            "skip_counts": {
                "missing_credentials": 0,
                "missing_oauth": skip_missing_oauth,
                "oauth_expired": skip_oauth_expired,
                "unavailable_or_deleted": skipped.saturating_sub(skip_missing_oauth + skip_oauth_expired),
            }
        })));
    }

    let mut headers: Vec<&str> = Vec::new();
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut json_items: Vec<JsonValue> = Vec::new();
    let mut skip_missing_creds = 0usize;
    let mut skip_missing_mailbox = 0usize;
    let mut skip_missing_oauth = 0usize;
    let mut skip_oauth_expired = 0usize;

    match req.mode.as_str() {
        "credentials_2fa" => {
            headers = vec!["email", "password", "totp_secret"];
            for (_, acc, _) in rows {
                if acc.password.trim().is_empty() || acc.totp_secret.trim().is_empty() {
                    skip_missing_creds += 1;
                    continue;
                }
                records.push(vec![acc.email.clone(), acc.password.clone(), acc.totp_secret.clone()]);
                json_items.push(json!({
                    "email": acc.email,
                    "password": acc.password,
                    "totp_secret": acc.totp_secret,
                }));
            }
        }
        "credentials_2fa_mail" => {
            // 账号 + 密码 + 2FA + 邮箱URL：Cloudflare Temp JWT 链接自动包装为对外短链 `/v1/email/{token}`，
            // 不暴露 JWT 与站密；普通公开 URL 原样导出。
            headers = vec!["email", "password", "totp_secret", "mailbox_url"];
            let now = store::now_ts();
            for (acc_id, acc, _) in rows {
                if acc.password.trim().is_empty() || acc.totp_secret.trim().is_empty() {
                    skip_missing_creds += 1;
                    continue;
                }
                let meta = store.get_account_meta(&acc.email)?.unwrap_or_default();
                let mut kind = meta.mailbox_kind.trim().to_string();
                let mut raw_ref = meta.mailbox_ref.trim().to_string();
                if raw_ref.is_empty() {
                    if let Ok(Some(pool)) = store.get_email_pool_by_email(&acc.email) {
                        kind = pool.mailbox_kind;
                        raw_ref = if pool.mailbox_ref.trim().is_empty() { pool.code_url } else { pool.mailbox_ref };
                    }
                }
                let mailbox_url = if kind.eq_ignore_ascii_case("url") && !raw_ref.trim().is_empty() {
                    if cloudflare_temp::needs_pickup_proxy(&kind, &raw_ref) {
                        let tok = store.get_or_create_mail_pickup_token(&acc.email, acc_id, now)?;
                        cloudflare_temp::format_pickup_url(&tok)
                    } else {
                        raw_ref.trim().to_string()
                    }
                } else if kind.eq_ignore_ascii_case("imap") && !raw_ref.trim().is_empty() {
                    // IMAP（如 GMX.CH 账号:授权码）同样包装为对外短链 `/v1/email/{token}`，不暴露邮箱授权码。
                    let tok = store.get_or_create_mail_pickup_token(&acc.email, acc_id, now)?;
                    cloudflare_temp::format_pickup_url(&tok)
                } else {
                    skip_missing_mailbox += 1;
                    continue;
                };
                records.push(vec![
                    acc.email.clone(),
                    acc.password.clone(),
                    acc.totp_secret.clone(),
                    mailbox_url.clone(),
                ]);
                json_items.push(json!({
                    "email": acc.email,
                    "password": acc.password,
                    "totp_secret": acc.totp_secret,
                    "mailbox_url": mailbox_url,
                }));
            }
        }
        "phone_oauth" => {
            headers = vec![
                "email", "password", "totp_secret", "phone_number",
                "oauth_access_token", "oauth_refresh_token", "oauth_id_token", "chatgpt_access_token",
            ];
            for (_, acc, binding) in rows {
                let Some(b) = binding else {
                    skip_missing_oauth += 1;
                    continue;
                };
                if b.oauth_access_token.trim().is_empty() || b.oauth_refresh_token.trim().is_empty() {
                    skip_missing_oauth += 1;
                    continue;
                }
                let meta = store.get_account_meta(&acc.email)?.unwrap_or_default();
                if b.status == "oauth_expired" || meta.oauth_check_status == "invalid" {
                    skip_oauth_expired += 1;
                    continue;
                }
                records.push(vec![
                    acc.email.clone(), acc.password.clone(), acc.totp_secret.clone(),
                    b.phone_number.clone(), b.oauth_access_token.clone(), b.oauth_refresh_token.clone(),
                    b.oauth_id_token.clone(), acc.access_token.clone(),
                ]);
                json_items.push(json!({
                    "email": acc.email,
                    "password": acc.password,
                    "totp_secret": acc.totp_secret,
                    "phone_number": b.phone_number,
                    "oauth_access_token": b.oauth_access_token,
                    "oauth_refresh_token": b.oauth_refresh_token,
                    "oauth_id_token": b.oauth_id_token,
                    "chatgpt_access_token": acc.access_token,
                }));
            }
        }
        "oauth_tokens" => {
            headers = vec!["email", "phone_number", "oauth_access_token", "oauth_refresh_token", "oauth_id_token"];
            for (_, acc, binding) in rows {
                let Some(b) = binding else {
                    skip_missing_oauth += 1;
                    continue;
                };
                if b.oauth_access_token.trim().is_empty() || b.oauth_refresh_token.trim().is_empty() {
                    skip_missing_oauth += 1;
                    continue;
                }
                let meta = store.get_account_meta(&acc.email)?.unwrap_or_default();
                if b.status == "oauth_expired" || meta.oauth_check_status == "invalid" {
                    skip_oauth_expired += 1;
                    continue;
                }
                records.push(vec![
                    acc.email.clone(), b.phone_number.clone(), b.oauth_access_token.clone(),
                    b.oauth_refresh_token.clone(), b.oauth_id_token.clone(),
                ]);
                json_items.push(json!({
                    "email": acc.email,
                    "phone_number": b.phone_number,
                    "oauth_access_token": b.oauth_access_token,
                    "oauth_refresh_token": b.oauth_refresh_token,
                    "oauth_id_token": b.oauth_id_token,
                }));
            }
        }
        "at_lines" => {
            // 1行1at：复用 qualification::token_for_account 选取最新有效 AT（OAuth 与 Web AT 二选一，优先更新且未过期）。
            headers = vec!["access_token"];
            for (_, acc, binding) in rows {
                let tok = qualification::token_for_account(&acc, binding.as_ref())
                    .replace(['\r', '\n'], "");
                if tok.trim().is_empty() {
                    skip_missing_oauth += 1;
                    continue;
                }
                records.push(vec![tok.clone()]);
                json_items.push(json!({ "access_token": tok }));
            }
        }
        _ => {}
    }

    let content = match req.format.as_str() {
        "json" => serde_json::to_string_pretty(&json_items).unwrap_or_else(|_| "[]".to_string()),
        "tsv" => {
            let mut out = vec![headers.join("\t")];
            for r in &records {
                out.push(r.iter().map(|s| tsv_escape(s)).collect::<Vec<_>>().join("\t"));
            }
            out.join("\n")
        }
        "csv" => {
            let mut out = vec![headers.join(",")];
            for r in &records {
                out.push(r.iter().map(|s| csv_escape(s)).collect::<Vec<_>>().join(","));
            }
            out.join("\n")
        }
        _ => records.iter().map(|r| r.join("----")).collect::<Vec<_>>().join("\n"),
    };

    let exported = records.len();
    let skipped = req.ids.len().saturating_sub(exported);
    let filename = format!("accounts_{}.{}", req.mode, req.format);
    Ok(Json(json!({
        "ok": true,
        "filename": filename,
        "content": content,
        "is_base64": false,
        "requested": req.ids.len(),
        "exported": exported,
        "skipped": skipped,
        "skip_counts": {
            "missing_credentials": skip_missing_creds,
            "missing_mailbox": skip_missing_mailbox,
            "missing_oauth": skip_missing_oauth,
            "oauth_expired": skip_oauth_expired,
            "unavailable_or_deleted": skipped.saturating_sub(skip_missing_creds + skip_missing_mailbox + skip_missing_oauth + skip_oauth_expired),
        }
    })))
}

#[derive(Debug, Deserialize)]
struct BatchRebindReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default = "default_true")]
    rotate_secret: bool,
    #[serde(default = "default_true")]
    only_unrebound: bool,
    #[serde(default)]
    clear_chats: bool,
    #[serde(default)]
    logout_all: bool,
    #[serde(default = "default_true")]
    verify_oauth: bool,
    #[serde(default)]
    auto_reauth_oauth: bool,
    concurrency: Option<usize>,
}

async fn batch_rebind_2fa(
    State(state): State<AppState>,
    Json(req): Json<BatchRebindReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个账号"));
    }
    if req.ids.len() > 500 {
        return Err(ApiError::bad_request("单次换绑 2FA 最多选择 500 个账号"));
    }
    let base_cfg = resolve_effective_cfg(&state)?;
    if base_cfg
        .proxy_for_account(0)
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(ApiError::bad_request(
            "换绑 2FA 与 OAuth 探测必须配置代理（禁止隐式直连），请在「系统配置」或 .env 中设置 SENTINEL_PROXY",
        ));
    }

    let targets = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        store.list_accounts_for_export(&req.ids)?
    };
    if targets.is_empty() {
        return Err(ApiError::bad_request("所选账号不可用或已在回收站"));
    }
    let busy_subjects = state.hub.active_account_mutation_subjects();
    let total_selected = targets.len();
    let targets: Vec<_> = targets
        .into_iter()
        .filter(|(_, acc, _)| !busy_subjects.contains(&acc.email.trim().to_ascii_lowercase()))
        .collect();
    let skipped_busy = total_selected.saturating_sub(targets.len());
    if targets.is_empty() {
        return Ok(Json(json!({
            "ok": true,
            "run_id": "",
            "queued": 0,
            "skipped_busy": skipped_busy,
            "status": "idle",
            "message": "所选账号当前正在执行 OAuth 或 2FA 换绑，请勿重复并发操作同一账号",
        })));
    }

    let conc = req.concurrency.unwrap_or(2).clamp(1, 5);
    let queued = targets.len();
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let (drain_tx, drain_rx) = watch::channel(false);
    let live_phone_queue = Arc::new(std::sync::Mutex::new(batch::LivePhoneQueue::default()));
    {
        let mut guard = state.active_jobs.lock().await;
        guard.insert(
            run_id.clone(),
            ActiveJob {
                run_id: run_id.clone(),
                kind: "rebind_2fa".to_string(),
                drain_tx: drain_tx.clone(),
                live_phone_queue: None,
            },
        );
    }

    let opts = rebind::RebindOptions {
        rotate_secret: req.rotate_secret,
        only_unrebound: req.only_unrebound,
        clear_chats: req.clear_chats,
        logout_all: req.logout_all,
        verify_oauth: req.verify_oauth,
        auto_reauth_oauth: req.auto_reauth_oauth,
    };
    let hub = state.hub.clone();
    let active_jobs = Arc::clone(&state.active_jobs);
    let run_id_bg = run_id.clone();

    tokio::spawn(async move {
        let started_at = store::now_ts();
        let mut run_row = store::JobRunRow {
            id: run_id_bg.clone(),
            kind: "rebind_2fa".to_string(),
            mode: "live".to_string(),
            status: "running".to_string(),
            params_json: json!({
                "queued": queued,
                "concurrency": conc,
                "rotate_secret": opts.rotate_secret,
                "only_unrebound": opts.only_unrebound,
                "clear_chats": opts.clear_chats,
                "logout_all": opts.logout_all,
                "verify_oauth": opts.verify_oauth,
                "auto_reauth_oauth": opts.auto_reauth_oauth,
            })
            .to_string(),
            summary_json: json!({
                "checked": 0, "rebound": 0, "skipped": 0, "failed": 0,
                "oauth_valid": 0, "oauth_invalid": 0, "oauth_missing": 0, "oauth_unknown": 0,
                "reauth_queued": 0, "queued": queued,
            })
            .to_string(),
            error: String::new(),
            started_at,
            finished_at: 0,
        };
        hub.start_run(run_row.clone());
        info!("[rebind] 后台任务启动 run_id={run_id_bg} queued={queued} conc={conc} rotate={} verify_oauth={} auto_reauth={}",
            opts.rotate_secret, opts.verify_oauth, opts.auto_reauth_oauth);

        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let mut set = tokio::task::JoinSet::new();
        let mut drained = false;
        let mut checked = 0usize;
        let mut rebound = 0usize;
        let mut skipped = 0usize;
        let mut failed = 0usize;
        let mut oauth_valid = 0usize;
        let mut oauth_invalid = 0usize;
        let mut oauth_missing = 0usize;
        let mut oauth_unknown = 0usize;
        let mut reauth_ids: Vec<i64> = Vec::new();

        let mut tally = |joined: Result<rebind::RebindOutcome, tokio::task::JoinError>, row: &mut store::JobRunRow| {
            if let Ok(out) = joined {
                checked += 1;
                if out.rebind_ok {
                    rebound += 1;
                } else if !out.ok {
                    failed += 1;
                } else if !out.skipped.is_empty() {
                    skipped += 1;
                }
                match out.oauth_state.as_str() {
                    "valid" => oauth_valid += 1,
                    "invalid" => oauth_invalid += 1,
                    "missing" => oauth_missing += 1,
                    "unknown" => oauth_unknown += 1,
                    _ => {}
                }
                if opts.auto_reauth_oauth && out.ok && out.next_action == "rebind_oauth" {
                    reauth_ids.push(out.account_id);
                }
                row.summary_json = json!({
                    "checked": checked, "rebound": rebound, "skipped": skipped, "failed": failed,
                    "oauth_valid": oauth_valid, "oauth_invalid": oauth_invalid,
                    "oauth_missing": oauth_missing, "oauth_unknown": oauth_unknown,
                    "reauth_queued": reauth_ids.len(), "queued": queued,
                })
                .to_string();
                hub.update_run(row.clone(), false);
            }
        };

        for (id, acc, _) in targets {
            if *drain_rx.borrow() {
                drained = true;
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            if *drain_rx.borrow() {
                drained = true;
                drop(permit);
                break;
            }
            let cfg = base_cfg.clone();
            let opts_c = opts.clone();
            let hub_t = hub.clone();
            let rid = run_id_bg.clone();
            set.spawn(async move {
                let _permit = permit;
                let rep = runtime::TaskReporter::start(&hub_t, &rid, "rebind_2fa", &acc.email, "rebind_2fa");
                let out = rebind::rebind_one_account(&cfg, id, &opts_c, &rid).await;
                if out.ok {
                    rep.finish_ok();
                } else {
                    rep.finish_err(&out.error_code, &out.error);
                }
                out
            });
            while let Some(joined) = set.try_join_next() {
                tally(joined, &mut run_row);
            }
        }

        if drained {
            run_row.status = "draining".to_string();
            hub.update_run(run_row.clone(), false);
        }
        while let Some(joined) = set.join_next().await {
            tally(joined, &mut run_row);
        }

        let chain_reauth = opts.auto_reauth_oauth && !drained && !reauth_ids.is_empty();
        run_row.status = if drained { "stopped" } else { "completed" }.to_string();
        run_row.summary_json = json!({
            "checked": checked, "rebound": rebound, "skipped": skipped, "failed": failed,
            "oauth_valid": oauth_valid, "oauth_invalid": oauth_invalid,
            "oauth_missing": oauth_missing, "oauth_unknown": oauth_unknown,
            "reauth_queued": if chain_reauth { reauth_ids.len() } else { 0 },
            "queued": queued,
        })
        .to_string();
        run_row.finished_at = store::now_ts();
        hub.update_run(run_row, true);
        info!("[rebind] 后台任务完成 run_id={run_id_bg} rebound={rebound} skipped={skipped} failed={failed} oauth(valid={oauth_valid},invalid={oauth_invalid},missing={oauth_missing},unknown={oauth_unknown}) chain_reauth={}",
            if chain_reauth { reauth_ids.len() } else { 0 });

        if chain_reauth {
            let reauth_run_id = uuid::Uuid::new_v4().simple().to_string();
            {
                let mut g = active_jobs.lock().await;
                g.remove(&run_id_bg);
                g.insert(
                    reauth_run_id.clone(),
                    ActiveJob {
                        run_id: reauth_run_id.clone(),
                        kind: "phone_bind".to_string(),
                        drain_tx,
                        live_phone_queue: Some(Arc::clone(&live_phone_queue)),
                    },
                );
            }
            let mut pb_cfg = base_cfg.clone();
            pb_cfg.dry_run = false;
            let pb_opts = batch::BatchOptions {
                register_workers: 1,
                phone_workers: 2,
                skip_register: true,
                target_account_ids: Some(reauth_ids.clone()),
                ..Default::default()
            };
            info!("[rebind] 自动衔接 OAuth 补跑 run_id={reauth_run_id}");
            let reauth_started_at = store::now_ts();
            let _ = batch::run_auto_controlled_with_hook(
                &pb_cfg,
                pb_opts,
                Some(hub.clone()),
                drain_rx,
                Some(reauth_run_id.clone()),
                Some(live_phone_queue),
            )
            .await;
            // 补跑成功后绑定已是 oauth_complete 且有新 tokens，但初始检测曾把账号
            // oauth_check_status 标成 invalid/missing。这里回写真实状态，避免界面/后续调度
            // 继续把已恢复的账号显示为 OAuth 过期。
            if let Ok(store) = store::Store::open(&pb_cfg.db_path) {
                let _ = store.init();
                for id in &reauth_ids {
                    let Ok(Some((_id, acc))) = store.get_account_with_id(*id) else { continue };
                    let Ok(Some(bind)) = store.get_phone_binding(&acc.email) else { continue };
                    if bind.status == "oauth_complete" && bind.oauth_updated_at >= reauth_started_at {
                        let now = store::now_ts();
                        if store.update_oauth_check_status(*id, "valid", now).is_ok() {
                            info!("[rebind] OAuth 补跑确认 id={id} 恢复 oauth_complete，oauth_check_status=valid");
                        }
                    }
                }
            }
            let mut g = active_jobs.lock().await;
            g.remove(&reauth_run_id);
            return;
        }

        let mut g = active_jobs.lock().await;
        g.remove(&run_id_bg);
    });

    Ok(Json(json!({
        "ok": true,
        "run_id": run_id,
        "queued": queued,
        "skipped_busy": skipped_busy,
        "concurrency": conc,
        "status": "running",
    })))
}

async fn batch_rebind_email(
    State(state): State<AppState>,
    Json(req): Json<BatchEmailRebindReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个账号"));
    }
    if req.ids.len() > 500 {
        return Err(ApiError::bad_request("单次换绑邮箱最多选择 500 个账号"));
    }
    let base_cfg = resolve_effective_cfg(&state)?;
    if base_cfg
        .proxy_for_account(0)
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(ApiError::bad_request(
            "换绑邮箱必须配置代理（禁止隐式直连），请在「系统配置」或 .env 中设置 SENTINEL_PROXY",
        ));
    }

    let pool_group = req.pool_group.trim().to_string();
    let email_source = req.email_source.trim().to_string();
    let is_cftemp = email_source.eq_ignore_ascii_case(cloudflare_temp::PROVIDER_ID);
    let mut resolved_cftemp_provider_id = req.provider_id.trim().to_string();
    if is_cftemp {
        let cf_cfg = cloudflare_temp::load_config_for_provider(
            &state.db_path,
            (!resolved_cftemp_provider_id.is_empty()).then_some(resolved_cftemp_provider_id.as_str()),
        )
        .map_err(|e| ApiError::bad_request(format!("Cloudflare Temp 通道不可用：{e:#}")))?;
        resolved_cftemp_provider_id = cf_cfg.provider_config_id;
    }
    let (targets, group_available) = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        let targets = store.list_accounts_for_export(&req.ids)?;
        let counts = store.list_email_pool_group_counts()?;
        let avail: u64 = if pool_group.is_empty() {
            counts.iter().map(|(_, a, _)| *a).sum()
        } else {
            counts
                .iter()
                .find(|(g, _, _)| g == &pool_group)
                .map(|(_, a, _)| *a)
                .unwrap_or(0)
        };
        (targets, avail)
    };
    if targets.is_empty() {
        return Err(ApiError::bad_request("所选账号不可用或已在回收站"));
    }
    let busy_subjects = state.hub.active_account_mutation_subjects();
    let total_selected = targets.len();
    let targets: Vec<_> = targets
        .into_iter()
        .filter(|(_, acc, _)| !busy_subjects.contains(&acc.email.trim().to_ascii_lowercase()))
        .collect();
    let skipped_busy = total_selected.saturating_sub(targets.len());
    if targets.is_empty() {
        return Ok(Json(json!({
            "ok": true,
            "run_id": "",
            "queued": 0,
            "skipped_busy": skipped_busy,
            "status": "idle",
            "message": "所选账号当前正在执行 OAuth / 2FA 换绑 / 邮箱换绑，请勿重复并发操作同一账号",
        })));
    }
    // 只有全部不是 relogin_pending 且选定分组余量为 0（且非动态 Cloudflare Temp）时，才在入口直接拦住并提示。
    if !is_cftemp && group_available == 0 {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        let any_relogin_only = targets.iter().any(|(_, acc, _)| {
            store
                .get_account_meta(&acc.email)
                .ok()
                .flatten()
                .is_some_and(|m| m.email_rebind_status == "relogin_pending" && m.email_rebound_at > 0)
        });
        if !any_relogin_only {
            return Err(ApiError::bad_request(if pool_group.is_empty() {
                "邮箱池中当前没有可用邮箱（status=available 且含 URL/Graph 取码凭证），请先导入邮箱池"
                    .to_string()
            } else {
                format!(
                    "邮箱池分组「{pool_group}」当前可用邮箱为 0，请先向该分组导入或划入可用邮箱"
                )
            }));
        }
    }

    let conc = req.concurrency.unwrap_or(2).clamp(1, 5);
    let queued = targets.len();
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let (drain_tx, drain_rx) = watch::channel(false);
    let live_phone_queue = Arc::new(std::sync::Mutex::new(batch::LivePhoneQueue::default()));
    {
        let mut guard = state.active_jobs.lock().await;
        guard.insert(
            run_id.clone(),
            ActiveJob {
                run_id: run_id.clone(),
                kind: "rebind_email".to_string(),
                drain_tx: drain_tx.clone(),
                live_phone_queue: None,
            },
        );
    }

    let opts = email_rebind::EmailRebindOptions {
        pool_group: pool_group.clone(),
        email_source: if is_cftemp { cloudflare_temp::PROVIDER_ID.to_string() } else { String::new() },
        provider_id: if is_cftemp { resolved_cftemp_provider_id } else { String::new() },
        only_unrebound: req.only_unrebound,
        relogin_verify: req.relogin_verify,
        verify_oauth: req.verify_oauth,
        auto_reauth_oauth: req.auto_reauth_oauth,
        mail_timeout_secs: req.mail_timeout_secs.unwrap_or(email_rebind::DEFAULT_MAIL_WAIT_SECS).clamp(20, 300),
        export_bundle_dir: None,
    };
    let hub = state.hub.clone();
    let active_jobs = Arc::clone(&state.active_jobs);
    let run_id_bg = run_id.clone();

    tokio::spawn(async move {
        let started_at = store::now_ts();
        let mut run_row = store::JobRunRow {
            id: run_id_bg.clone(),
            kind: "rebind_email".to_string(),
            mode: "live".to_string(),
            status: "running".to_string(),
            params_json: json!({
                "queued": queued,
                "concurrency": conc,
                "pool_group": opts.pool_group,
                "email_source": opts.email_source,
                "provider_id": opts.provider_id,
                "only_unrebound": opts.only_unrebound,
                "relogin_verify": opts.relogin_verify,
                "verify_oauth": opts.verify_oauth,
                "auto_reauth_oauth": opts.auto_reauth_oauth,
                "mail_timeout_secs": opts.mail_timeout_secs,
            })
            .to_string(),
            summary_json: json!({
                "checked": 0, "rebound": 0, "not_eligible": 0, "skipped": 0, "failed": 0,
                "oauth_valid": 0, "oauth_invalid": 0, "oauth_missing": 0, "oauth_unknown": 0,
                "reauth_queued": 0, "queued": queued,
            })
            .to_string(),
            error: String::new(),
            started_at,
            finished_at: 0,
        };
        hub.start_run(run_row.clone());
        info!(
            "[email_rebind] 后台任务启动 run_id={run_id_bg} queued={queued} conc={conc} pool_group={} relogin={} verify_oauth={} auto_reauth={}",
            if opts.pool_group.is_empty() { "*" } else { &opts.pool_group },
            opts.relogin_verify,
            opts.verify_oauth,
            opts.auto_reauth_oauth
        );

        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let mut set = tokio::task::JoinSet::new();
        let mut drained = false;
        let (mut checked, mut rebound, mut not_eligible, mut skipped, mut failed) = (0usize, 0usize, 0usize, 0usize, 0usize);
        let (mut oauth_valid, mut oauth_invalid, mut oauth_missing, mut oauth_unknown) = (0usize, 0usize, 0usize, 0usize);
        let mut reauth_ids: Vec<i64> = Vec::new();

        let mut tally = |joined: Result<email_rebind::EmailRebindOutcome, tokio::task::JoinError>, row: &mut store::JobRunRow| {
            if let Ok(out) = joined {
                checked += 1;
                if out.ok && out.rebound {
                    rebound += 1;
                } else if out.skipped == "not_eligible" {
                    not_eligible += 1;
                } else if !out.skipped.is_empty() && out.ok {
                    skipped += 1;
                } else if !out.ok {
                    failed += 1;
                }
                match out.oauth_state.as_str() {
                    "valid" => oauth_valid += 1,
                    "invalid" => oauth_invalid += 1,
                    "missing" => oauth_missing += 1,
                    "unknown" => oauth_unknown += 1,
                    _ => {}
                }
                // 仅对“原本有 OAuth 且换绑后实测失效”的账号自动补跑 OAuth（复用已绑手机号，零短信费用）；
                // 原本未绑过手机的 missing 账号不自动触发新租短信。
                if opts.auto_reauth_oauth && out.ok && out.oauth_state == "invalid" {
                    reauth_ids.push(out.account_id);
                }
                row.summary_json = json!({
                    "checked": checked, "rebound": rebound, "not_eligible": not_eligible,
                    "skipped": skipped, "failed": failed,
                    "oauth_valid": oauth_valid, "oauth_invalid": oauth_invalid,
                    "oauth_missing": oauth_missing, "oauth_unknown": oauth_unknown,
                    "reauth_queued": reauth_ids.len(), "queued": queued,
                })
                .to_string();
                hub.update_run(row.clone(), false);
            }
        };

        for (id, acc, _) in targets {
            if *drain_rx.borrow() {
                drained = true;
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            if *drain_rx.borrow() {
                drained = true;
                drop(permit);
                break;
            }
            let cfg = base_cfg.clone();
            let opts_c = opts.clone();
            let hub_t = hub.clone();
            let rid = run_id_bg.clone();
            set.spawn(async move {
                let _permit = permit;
                let rep = runtime::TaskReporter::start(&hub_t, &rid, "rebind_email", &acc.email, "rebind_email_login");
                let out = email_rebind::rebind_email_one_account(&cfg, id, &opts_c, &rid, Some(&rep)).await;
                if out.ok {
                    rep.finish_ok();
                } else {
                    rep.finish_err(&out.error_code, &out.error);
                }
                out
            });
            while let Some(joined) = set.try_join_next() {
                tally(joined, &mut run_row);
            }
        }

        if drained {
            run_row.status = "draining".to_string();
            hub.update_run(run_row.clone(), false);
        }
        while let Some(joined) = set.join_next().await {
            tally(joined, &mut run_row);
        }

        let chain_reauth = opts.auto_reauth_oauth && !drained && !reauth_ids.is_empty();
        run_row.status = if drained { "stopped" } else { "completed" }.to_string();
        run_row.summary_json = json!({
            "checked": checked, "rebound": rebound, "not_eligible": not_eligible,
            "skipped": skipped, "failed": failed,
            "oauth_valid": oauth_valid, "oauth_invalid": oauth_invalid,
            "oauth_missing": oauth_missing, "oauth_unknown": oauth_unknown,
            "reauth_queued": if chain_reauth { reauth_ids.len() } else { 0 },
            "queued": queued,
        })
        .to_string();
        run_row.finished_at = store::now_ts();
        hub.update_run(run_row, true);
        info!(
            "[email_rebind] 后台任务完成 run_id={run_id_bg} rebound={rebound} not_eligible={not_eligible} skipped={skipped} failed={failed} chain_reauth={}",
            if chain_reauth { reauth_ids.len() } else { 0 }
        );

        if chain_reauth {
            let reauth_run_id = uuid::Uuid::new_v4().simple().to_string();
            {
                let mut g = active_jobs.lock().await;
                g.remove(&run_id_bg);
                g.insert(
                    reauth_run_id.clone(),
                    ActiveJob {
                        run_id: reauth_run_id.clone(),
                        kind: "phone_bind".to_string(),
                        drain_tx,
                        live_phone_queue: Some(Arc::clone(&live_phone_queue)),
                    },
                );
            }
            let mut pb_cfg = base_cfg.clone();
            pb_cfg.dry_run = false;
            let pb_opts = batch::BatchOptions {
                register_workers: 1,
                phone_workers: 2,
                skip_register: true,
                target_account_ids: Some(reauth_ids.clone()),
                ..Default::default()
            };
            let reauth_started_at = store::now_ts();
            let _ = batch::run_auto_controlled_with_hook(
                &pb_cfg,
                pb_opts,
                Some(hub.clone()),
                drain_rx,
                Some(reauth_run_id.clone()),
                Some(live_phone_queue),
            )
            .await;
            if let Ok(store) = store::Store::open(&pb_cfg.db_path) {
                let _ = store.init();
                for id in &reauth_ids {
                    let Ok(Some((_id, acc))) = store.get_account_with_id(*id) else { continue };
                    let Ok(Some(bind)) = store.get_phone_binding(&acc.email) else { continue };
                    if bind.status == "oauth_complete" && bind.oauth_updated_at >= reauth_started_at {
                        let _ = store.update_oauth_check_status(*id, "valid", store::now_ts());
                    }
                }
            }
            let mut g = active_jobs.lock().await;
            g.remove(&reauth_run_id);
            return;
        }

        let mut g = active_jobs.lock().await;
        g.remove(&run_id_bg);
    });

    Ok(Json(json!({
        "ok": true,
        "run_id": run_id,
        "queued": queued,
        "skipped_busy": skipped_busy,
        "pool_group": pool_group,
        "group_available": group_available,
        "concurrency": conc,
        "status": "running",
    })))
}

async fn batch_health_check(
    State(state): State<AppState>,
    Json(req): Json<BatchHealthReq>,
) -> ApiResult<JsonValue> {
    let base_cfg = resolve_effective_cfg(&state)?;
    if base_cfg
        .proxy_for_account(0)
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(ApiError::bad_request(
            "AT 测活必须配置代理（禁止隐式直连），请在「系统配置」或 .env 中设置 SENTINEL_PROXY",
        ));
    }

    let targets = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        let ids = if req.only_unchecked || req.ids.is_empty() {
            store.list_unchecked_account_ids()?
        } else {
            req.ids.clone()
        };
        if ids.is_empty() {
            return Ok(Json(json!({
                "ok": true,
                "queued": 0,
                "run_id": "",
                "status": "idle",
                "message": "没有需要测活的账号",
            })));
        }
        if ids.len() > 2000 {
            return Err(ApiError::bad_request("单次后台 AT 测活最多 2000 个账号"));
        }
        store.list_accounts_for_export(&ids)?
    };
    if targets.is_empty() {
        return Ok(Json(json!({
            "ok": true,
            "queued": 0,
            "run_id": "",
            "status": "idle",
            "message": "所选账号不可用或已在回收站",
        })));
    }

    let conc = req.concurrency.unwrap_or(5).clamp(1, 20);
    let queued = targets.len();
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let (drain_tx, drain_rx) = watch::channel(false);
    {
        let mut guard = state.active_jobs.lock().await;
        guard.insert(
            run_id.clone(),
            ActiveJob {
                run_id: run_id.clone(),
                kind: "health_check".to_string(),
                drain_tx,
                live_phone_queue: None,
            },
        );
    }

    let origin = crate::env_compat::var_trimmed("HEALTH_ORIGIN")
        .unwrap_or_else(|| health::DEFAULT_CHATGPT_ORIGIN.to_string());
    let hub = state.hub.clone();
    let db_writer = state.db_writer.clone();
    let active_jobs = Arc::clone(&state.active_jobs);
    let run_id_bg = run_id.clone();

    let sid_isolated = base_cfg.proxy_sid_template.is_some()
        || base_cfg.proxy.as_deref().is_some_and(|p| p.contains("{sid}"))
        || base_cfg.proxy_pool.is_some();

    tokio::spawn(async move {
        let started_at = store::now_ts();
        let mut run_row = store::JobRunRow {
            id: run_id_bg.clone(),
            kind: "health_check".to_string(),
            mode: "live".to_string(),
            status: "running".to_string(),
            params_json: json!({
                "queued": queued,
                "concurrency": conc,
                "sid_isolated": sid_isolated,
            })
            .to_string(),
            summary_json: json!({ "checked": 0, "alive": 0, "failed": 0, "unchecked": 0, "queued": queued }).to_string(),
            error: String::new(),
            started_at,
            finished_at: 0,
        };
        hub.start_run(run_row.clone());
        info!("[health] 后台测活任务启动 run_id={run_id_bg} queued={queued} concurrency={conc} sid_isolated={sid_isolated}");
        if !sid_isolated {
            warn!("[health] 当前代理未含 {{sid}} 占位符或代理池，若非自动轮换网关可能多号共用同一出口 IP");
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let mut set = tokio::task::JoinSet::new();
        let mut drained = false;
        let mut checked = 0usize;
        let mut alive = 0usize;
        let mut failed = 0usize;
        let mut unchecked = 0usize;

        let mut tally = |joined: Result<health::HealthResult, tokio::task::JoinError>, run_row: &mut store::JobRunRow| {
            if let Ok(res) = joined {
                checked += 1;
                match res.health_status.as_str() {
                    "alive" => alive += 1,
                    "failed" => failed += 1,
                    _ => unchecked += 1,
                }
                run_row.summary_json = json!({
                    "checked": checked,
                    "alive": alive,
                    "failed": failed,
                    "unchecked": unchecked,
                    "queued": queued,
                })
                .to_string();
                hub.update_run(run_row.clone(), false);
            }
        };

        for (id, acc, binding) in targets {
            if *drain_rx.borrow() {
                drained = true;
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            if *drain_rx.borrow() {
                drained = true;
                drop(permit);
                break;
            }
            let origin = origin.clone();
            let task_base_cfg = base_cfg.clone();
            let writer = db_writer.clone();
            let hub_t = hub.clone();
            let rid = run_id_bg.clone();
            // 指纹读取/懒生成与绑定出口探测全移入 set.spawn：每个账号在独立任务里
            // await 自己的档案/探针，不再在派发循环里串行阻塞整批健康检查。
            set.spawn(async move {
                let _permit = permit;
                let mut cfg = task_base_cfg;
                cfg.proxy_sid_seed = format!("{rid}:a0");
                // 测活不再是“无指纹的默认 UA”：从账号档案恢复注册时同一套设备
                // （UA / Accept-Language / Client Hints 对应 emulation / 时区）。老号没有
                // 档案则用本次首个 {sid} 出口生成一次并落库，后续重试、跨任务固定复用。
                if cfg.fingerprint.is_none() && !cfg.has_ua_override() {
                    let mut first_cfg = cfg.clone();
                    first_cfg.exit_dynamic_sid = crate::flow::exit_guard::configured_dynamic_sid(&first_cfg);
                    first_cfg.proxy = first_cfg.proxy_for_account(id.max(0) as usize);
                    let resolved = crate::flow::prepare_account_fingerprint(first_cfg, &acc.email).await;
                    cfg.fingerprint = resolved.fingerprint;
                    cfg.fp_country = resolved.fp_country;
                    cfg = cfg.with_fingerprint();
                }
                let route_error = match crate::flow::exit_guard::pin_account_proxy(&mut cfg, id).await {
                    Ok(()) => None,
                    Err(err) => {
                        warn!("[health] id={id} 账号绑定出口校验失败: {err:#}");
                        Some(format!("account_route_error:{err:#}"))
                    }
                };
                // JS getTimezoneOffset 语义：东八区 -480 / 东京 -540 / 纽约 +300。
                let profile_tz_offset = cfg.api_timezone_offset_min();
                let rep = runtime::TaskReporter::start(&hub_t, &rid, "health_check", &acc.email, "probe_at");
                let (token, source) = if !acc.access_token.trim().is_empty() {
                    (acc.access_token.clone(), "web_at")
                } else if let Some(b) = binding.as_ref().filter(|b| !b.oauth_access_token.trim().is_empty()) {
                    (b.oauth_access_token.clone(), "oauth_at")
                } else {
                    (String::new(), "none")
                };
                // 每轮任务 + 每次传输层重试都派生独立 {sid}，既保持一号一 IP 隔离，又避免重试死绑同一坏节点
                let delays_ms = [0u64, 250, 750];
                let mut res = health::HealthResult::default();
                if let Some(err) = route_error {
                    res.health_status = "unchecked".to_string();
                    res.health_error = err;
                    res.token_source = "route_validation".to_string();
                    res.checked_at = store::now_ts();
                } else {
                for (attempt, delay) in delays_ms.iter().enumerate() {
                    if *delay > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(*delay)).await;
                    }
                    let mut attempt_cfg = cfg.clone();
                    if attempt > 0 {
                        attempt_cfg.proxy_sid_seed = format!("{}:a{attempt}", cfg.proxy_sid_seed);
                    }
                    let proxy = attempt_cfg.proxy_for_account(id.max(0) as usize);
                    res = match http::Client::build_with_timeout(
                        &cfg.user_agent,
                        proxy.as_deref(),
                        http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
                        cfg.emulation_profile(),
                        12,
                    ) {
                        Ok(client) => {
                            let client = client.with_fingerprint_hints(cfg.fingerprint.as_ref());
                            health::probe_access_token_once(
                                &client,
                                &origin,
                                &token,
                                source,
                                &cfg.user_agent,
                                &cfg.accept_language,
                                profile_tz_offset,
                                store::now_ts(),
                            )
                            .await
                        }
                        Err(err) => health::HealthResult {
                            health_status: "unchecked".into(),
                            health_error: health::classify_transport_error(&err).into(),
                            token_source: source.into(),
                            checked_at: store::now_ts(),
                            ..Default::default()
                        },
                    };
                    if !res.health_error.starts_with("health_transport_") || attempt + 1 >= delays_ms.len() {
                        break;
                    }
                    if sid_isolated {
                        warn!(
                            "[health] id={} 第 {}/{} 次传输失败 ({})，切换独立 {{sid}} 重试",
                            id,
                            attempt + 1,
                            delays_ms.len(),
                            res.health_error
                        );
                    }
                }
                }
                let res_save = res.clone();
                let _ = writer
                    .call(move |s| {
                        s.update_account_health(
                            id,
                            &res_save.health_status,
                            &res_save.plan_type,
                            &res_save.trial_eligibility,
                            &res_save.health_error,
                            res_save.checked_at,
                        )
                    })
                    .await;
                match res.health_status.as_str() {
                    "alive" => rep.finish_ok(),
                    "failed" => rep.finish_err("account_deactivated", &res.health_error),
                    _ => rep.finish_err("unchecked", &res.health_error),
                }
                res
            });

            // 边派发边收割已完成任务，实时刷新 run summary
            while let Some(joined) = set.try_join_next() {
                tally(joined, &mut run_row);
            }
        }

        if drained {
            run_row.status = "draining".to_string();
            hub.update_run(run_row.clone(), false);
        }
        while let Some(joined) = set.join_next().await {
            tally(joined, &mut run_row);
        }
        run_row.status = if drained { "stopped" } else { "completed" }.to_string();
        run_row.summary_json = json!({
            "checked": checked,
            "alive": alive,
            "failed": failed,
            "unchecked": unchecked,
            "queued": queued,
        })
        .to_string();
        run_row.finished_at = store::now_ts();
        hub.update_run(run_row, true);
        info!("[health] 后台测活完成 run_id={run_id_bg} checked={checked}/{queued} alive={alive} failed={failed} unchecked={unchecked} drained={drained}");

        let mut g = active_jobs.lock().await;
        g.remove(&run_id_bg);
    });

    Ok(Json(json!({
        "ok": true,
        "run_id": run_id,
        "queued": queued,
        "concurrency": conc,
        "sid_isolated": sid_isolated,
        "status": "running",
    })))
}

/// 资格检测快照：只读，不含任何凭据（优惠 + 支付 + 脱敏原始证据）。
async fn get_account_qualification(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<JsonValue> {
    match state.read_db(move |s| s.get_qualification_snapshot(id)).await? {
        Some(snap) => Ok(Json(snap)),
        None => Err(ApiError::not_found(format!("账号 id={id} 不存在"))),
    }
}

/// 批量原生 Web 登录刷新网页 AT 与 Session Cookie（后台任务；免手机接码，不触发 Codex `add-phone`）。
async fn batch_web_login(
    State(state): State<AppState>,
    Json(req): Json<BatchWebLoginReq>,
) -> ApiResult<JsonValue> {
    let base_cfg = resolve_effective_cfg(&state)?;
    if base_cfg
        .proxy_for_account(0)
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(ApiError::bad_request(
            "刷新网页 AT 必须配置代理（禁止隐式直连），请在「系统配置」或 .env 中设置 SENTINEL_PROXY",
        ));
    }
    if req.ids.is_empty() {
        return Ok(Json(json!({
            "ok": true, "queued": 0, "run_id": "", "status": "idle",
            "message": "请先选择需要刷新网页 AT 的账号",
        })));
    }
    if req.ids.len() > 500 {
        return Err(ApiError::bad_request("单次批量刷新网页 AT 最多 500 个账号"));
    }
    let targets = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        store.list_accounts_for_export(&req.ids)?
    };
    if targets.is_empty() {
        return Ok(Json(json!({
            "ok": true, "queued": 0, "run_id": "", "status": "idle",
            "message": "所选账号不可用或已在回收站",
        })));
    }
    let busy_subjects = state.hub.active_account_mutation_subjects();
    let total_selected = targets.len();
    let targets: Vec<_> = targets
        .into_iter()
        .filter(|(_, acc, _)| !busy_subjects.contains(&acc.email.trim().to_ascii_lowercase()))
        .collect();
    let skipped_busy = total_selected.saturating_sub(targets.len());
    if targets.is_empty() {
        return Ok(Json(json!({
            "ok": true, "queued": 0, "skipped_busy": skipped_busy, "run_id": "", "status": "idle",
            "message": "所选账号均正在执行其他登录/换绑任务，已跳过",
        })));
    }

    let conc = req.concurrency.unwrap_or(10).clamp(1, 50);
    let queued = targets.len();
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let (drain_tx, drain_rx) = watch::channel(false);
    {
        let mut guard = state.active_jobs.lock().await;
        guard.insert(
            run_id.clone(),
            ActiveJob {
                run_id: run_id.clone(),
                kind: "web_login".to_string(),
                drain_tx,
                live_phone_queue: None,
            },
        );
    }

    let hub = state.hub.clone();
    let active_jobs = Arc::clone(&state.active_jobs);
    let run_id_bg = run_id.clone();

    tokio::spawn(async move {
        let started_at = store::now_ts();
        let mut run_row = store::JobRunRow {
            id: run_id_bg.clone(),
            kind: "web_login".to_string(),
            mode: "live".to_string(),
            status: "running".to_string(),
            params_json: json!({ "queued": queued, "concurrency": conc }).to_string(),
            summary_json: json!({ "done": 0, "succeeded": 0, "failed": 0, "queued": queued }).to_string(),
            error: String::new(),
            started_at,
            finished_at: 0,
        };
        hub.start_run(run_row.clone());
        info!("[web_login] 后台批量刷新网页 AT 启动 run_id={run_id_bg} queued={queued} concurrency={conc}");

        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let mut set = tokio::task::JoinSet::new();
        let mut drained = false;
        let (mut done, mut succeeded, mut failed) = (0usize, 0usize, 0usize);

        let summary_of = |done: usize, succeeded: usize, failed: usize| -> String {
            json!({ "done": done, "succeeded": succeeded, "failed": failed, "queued": queued }).to_string()
        };

        for (id, acc, _binding) in targets {
            if *drain_rx.borrow() {
                drained = true;
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            if *drain_rx.borrow() {
                drained = true;
                drop(permit);
                break;
            }
            let cfg = base_cfg.clone();
            let hub_t = hub.clone();
            let rid = run_id_bg.clone();
            let email = acc.email.clone();
            set.spawn(async move {
                let _permit = permit;
                let rep = runtime::TaskReporter::start(&hub_t, &rid, "web_login", &email, "web_login");
                match rebind::refresh_web_token_once(&cfg, id, &rid).await {
                    Ok(_) => {
                        rep.finish_ok();
                        true
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        warn!("[web_login] id={id} {email} 刷新网页 AT 失败：{msg}");
                        rep.finish_err("web_login_failed", &msg);
                        false
                    }
                }
            });

            while let Some(joined) = set.try_join_next() {
                done += 1;
                if matches!(joined, Ok(true)) {
                    succeeded += 1;
                } else {
                    failed += 1;
                }
                run_row.summary_json = summary_of(done, succeeded, failed);
                hub.update_run(run_row.clone(), false);
            }
        }
        if drained {
            run_row.status = "draining".to_string();
            hub.update_run(run_row.clone(), false);
        }
        while let Some(joined) = set.join_next().await {
            done += 1;
            if matches!(joined, Ok(true)) {
                succeeded += 1;
            } else {
                failed += 1;
            }
            run_row.summary_json = summary_of(done, succeeded, failed);
            hub.update_run(run_row.clone(), false);
        }
        run_row.status = if drained { "stopped" } else { "completed" }.to_string();
        run_row.summary_json = summary_of(done, succeeded, failed);
        run_row.finished_at = store::now_ts();
        hub.update_run(run_row, true);
        info!("[web_login] 后台批量刷新网页 AT 完成 run_id={run_id_bg} succeeded={succeeded}/{queued} failed={failed} drained={drained}");

        let mut g = active_jobs.lock().await;
        g.remove(&run_id_bg);
    });

    Ok(Json(json!({
        "ok": true,
        "run_id": run_id,
        "queued": queued,
        "skipped_busy": skipped_busy,
        "concurrency": conc,
        "status": "started",
    })))
}

/// 批量资格检测（后台任务）。默认只读优惠/试用探测；`payment=true` 才创建一次性 Checkout。
async fn batch_qualification(
    State(state): State<AppState>,
    Json(req): Json<BatchQualificationReq>,
) -> ApiResult<JsonValue> {
    let base_cfg = resolve_effective_cfg(&state)?;
    if base_cfg
        .proxy_for_account(0)
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(ApiError::bad_request(
            "资格检测必须配置代理（禁止隐式直连），请在「系统配置」或 .env 中设置 SENTINEL_PROXY",
        ));
    }
    let payment = req.payment;
    let method = req
        .method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(qualification::PAYMENT_DEFAULT_METHOD)
        .to_string();
    let country = req.country.as_deref().unwrap_or("").trim().to_ascii_uppercase();
    if payment && country.len() != 2 {
        return Err(ApiError::bad_request("支付资格探测需要两位账单国家码，例如 country=US"));
    }

    let (targets, saved_settings) = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        let effective_ids = if req.only_probe_failed {
            let ids = store.list_probe_failed_account_ids(None)?;
            if ids.is_empty() {
                return Ok(Json(json!({
                    "ok": true, "queued": 0, "run_id": "", "status": "idle",
                    "message": "当前没有检测失败或 AT 失效的待复测账号",
                })));
            }
            ids
        } else if req.only_eligible {
            let ids = store.list_eligible_account_ids(None)?;
            if ids.is_empty() {
                return Ok(Json(json!({
                    "ok": true, "queued": 0, "run_id": "", "status": "idle",
                    "message": "当前没有待复测的已有资格号",
                })));
            }
            ids
        } else if req.only_stale_non_eligible_72h {
            let ids = store.list_non_eligible_72h_account_ids(store::now_ts(), None)?;
            if ids.is_empty() {
                return Ok(Json(json!({
                    "ok": true, "queued": 0, "run_id": "", "status": "idle",
                    "message": "没有满 72 小时且非 Plus/Team 资格的待测账号",
                })));
            }
            ids
        } else {
            if req.ids.is_empty() {
                return Ok(Json(json!({
                    "ok": true, "queued": 0, "run_id": "", "status": "idle",
                    "message": "没有需要检测的账号（请先选择账号）",
                })));
            }
            req.ids.clone()
        };
        let saved = parse_settings_map(store.list_settings()?);
        (store.list_accounts_for_export(&effective_ids)?, saved)
    };
    if targets.is_empty() {
        return Ok(Json(json!({
            "ok": true, "queued": 0, "run_id": "", "status": "idle",
            "message": "所选账号不可用或已在回收站",
        })));
    }

    let configured_conc = req
        .concurrency
        .or_else(|| setting_u64(&saved_settings, "qualification_concurrency").map(|n| n as usize))
        .unwrap_or(20);
    let conc = configured_conc.clamp(1, if payment { 10 } else { 1000 });
    let queued = targets.len();
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let (drain_tx, drain_rx) = watch::channel(false);
    {
        let mut guard = state.active_jobs.lock().await;
        guard.insert(
            run_id.clone(),
            ActiveJob {
                run_id: run_id.clone(),
                kind: "qualification".to_string(),
                drain_tx,
                live_phone_queue: None,
            },
        );
    }

    let hub = state.hub.clone();
    let db_writer = state.db_writer.clone();
    let active_jobs = Arc::clone(&state.active_jobs);
    let run_id_bg = run_id.clone();
    let (country_resp, method_resp) = (country.clone(), method.clone());

    let only_stale_72h = req.only_stale_non_eligible_72h;
    let only_probe_failed = req.only_probe_failed;
    let only_eligible = req.only_eligible;
    tokio::spawn(async move {
        let started_at = store::now_ts();
        let mut run_row = store::JobRunRow {
            id: run_id_bg.clone(),
            kind: "qualification".to_string(),
            mode: if payment { "live+payment" } else { "live" }.to_string(),
            status: "running".to_string(),
            params_json: json!({
                "queued": queued, "concurrency": conc, "payment": payment,
                "only_stale_non_eligible_72h": only_stale_72h,
                "only_probe_failed": only_probe_failed,
                "only_eligible": only_eligible,
                "method": method.clone(), "country": country.clone(),
            })
            .to_string(),
            summary_json: json!({
                "checked": 0, "trial_eligible": 0, "plus_trial_eligible": 0, "team_trial_eligible": 0,
                "auth_invalid": 0, "probe_failed": 0, "payment_checked": 0, "payment_eligible": 0,
                "web_refresh_attempted": 0, "web_at_refreshed": 0, "web_refresh_failed": 0,
                "web_retry_succeeded": 0,
                "queued": queued,
            })
            .to_string(),
            error: String::new(),
            started_at,
            finished_at: 0,
        };
        hub.start_run(run_row.clone());
        info!("[qualification] 后台资格检测启动 run_id={run_id_bg} queued={queued} concurrency={conc} payment={payment} country={country}");

        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let mut set = tokio::task::JoinSet::new();
        let mut drained = false;
        let (mut checked, mut trial_eligible, mut plus, mut team) = (0usize, 0usize, 0usize, 0usize);
        let (mut auth_invalid, mut probe_failed, mut pay_checked, mut pay_eligible) = (0usize, 0usize, 0usize, 0usize);
        let (mut web_refresh_attempted, mut web_at_refreshed, mut web_retry_succeeded) =
            (0usize, 0usize, 0usize);

        let summary = |checked: usize, trial_eligible: usize, plus: usize, team: usize, auth_invalid: usize,
                       probe_failed: usize, pay_checked: usize, pay_eligible: usize,
                       web_refresh_attempted: usize, web_at_refreshed: usize, web_retry_succeeded: usize|
         -> String {
            json!({
                "checked": checked, "trial_eligible": trial_eligible,
                "plus_trial_eligible": plus, "team_trial_eligible": team,
                "auth_invalid": auth_invalid, "probe_failed": probe_failed,
                "payment_checked": pay_checked, "payment_eligible": pay_eligible,
                "web_refresh_attempted": web_refresh_attempted,
                "web_at_refreshed": web_at_refreshed,
                "web_refresh_failed": web_refresh_attempted.saturating_sub(web_at_refreshed),
                "web_retry_succeeded": web_retry_succeeded,
                "queued": queued,
            })
            .to_string()
        };

        for (id, acc, binding) in targets {
            if *drain_rx.borrow() {
                drained = true;
                break;
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            if *drain_rx.borrow() {
                drained = true;
                drop(permit);
                break;
            }
            let mut cfg = base_cfg.clone();
            // 一号一 {sid}：与测活任务一致，避免多号共用同一出口触发风控。
            cfg.proxy_sid_seed = format!("{run_id_bg}:q{id}");
            let token = qualification::token_for_account(&acc, binding.as_ref());
            let initial_cookies = acc.cookies.clone();
            let writer = db_writer.clone();
            let hub_t = hub.clone();
            let rid = run_id_bg.clone();
            let method_t = method.clone();
            let country_t = country.clone();
            set.spawn(async move {
                let _permit = permit;
                let rep = runtime::TaskReporter::start(&hub_t, &rid, "qualification", &acc.email, "check_promotion");
                let attempt = qualification::probe_promotion_with_web_refresh(
                    &cfg,
                    id,
                    &token,
                    &initial_cookies,
                    &rid,
                )
                .await;
                let promo = attempt.result.clone();
                let pay = if payment {
                    let campaign = (!promo.plus_trial_campaign_id.is_empty())
                        .then_some(promo.plus_trial_campaign_id.as_str());
                    Some(
                        qualification::probe_payment_with_campaign(
                            &cfg,
                            id,
                            &attempt.effective_token,
                            &attempt.effective_cookies,
                            &method_t,
                            &country_t,
                            campaign,
                        )
                        .await,
                    )
                } else {
                    None
                };
                let promo_save = promo.clone();
                let pay_save = pay.clone();
                let writer = writer.clone();
                let saved = writer
                    .call(move |s| {
                        s.save_promotion_result(id, &promo_save)?;
                        if let Some(p) = pay_save.as_ref() {
                            s.save_payment_result(id, p)?;
                        }
                        Ok(())
                    })
                    .await;
                if let Err(err) = saved {
                    rep.finish_err("save_failed", &format!("{err:#}"));
                } else if !promo.ok {
                    let kind = if promo.promotion_state == qualification::PROMO_AUTH_INVALID {
                        "auth_invalid"
                    } else {
                        "probe_failed"
                    };
                    rep.finish_err(kind, &promo.error);
                } else {
                    rep.finish_ok();
                }
                (promo, pay, attempt.refresh_attempted, attempt.refreshed_web_at)
            });

            // 边派发边收割已完成任务，实时刷新 run summary
            while let Some(joined) = set.try_join_next() {
                if let Ok((promo, pay, refresh_attempted, refreshed_web_at)) = joined {
                    checked += 1;
                    if refresh_attempted {
                        web_refresh_attempted += 1;
                        if refreshed_web_at {
                            web_at_refreshed += 1;
                            if promo.ok {
                                web_retry_succeeded += 1;
                            }
                        }
                    }
                    if promo.promotion_state == qualification::PROMO_TRIAL_ELIGIBLE {
                        trial_eligible += 1;
                    }
                    if promo.plus_trial_eligible {
                        plus += 1;
                    }
                    if promo.team_trial_eligible {
                        team += 1;
                    }
                    if !promo.ok {
                        if promo.promotion_state == qualification::PROMO_AUTH_INVALID {
                            auth_invalid += 1;
                        } else {
                            probe_failed += 1;
                        }
                    }
                    if let Some(p) = pay {
                        pay_checked += 1;
                        if p.state == qualification::PAYMENT_ELIGIBLE {
                            pay_eligible += 1;
                        }
                    }
                    run_row.summary_json = summary(
                        checked, trial_eligible, plus, team, auth_invalid, probe_failed, pay_checked, pay_eligible,
                        web_refresh_attempted, web_at_refreshed, web_retry_succeeded,
                    );
                    hub.update_run(run_row.clone(), false);
                }
            }
        }

        if drained {
            run_row.status = "draining".to_string();
            hub.update_run(run_row.clone(), false);
        }
        while let Some(joined) = set.join_next().await {
            if let Ok((promo, pay, refresh_attempted, refreshed_web_at)) = joined {
                checked += 1;
                if refresh_attempted {
                    web_refresh_attempted += 1;
                    if refreshed_web_at {
                        web_at_refreshed += 1;
                        if promo.ok {
                            web_retry_succeeded += 1;
                        }
                    }
                }
                if promo.promotion_state == qualification::PROMO_TRIAL_ELIGIBLE {
                    trial_eligible += 1;
                }
                if promo.plus_trial_eligible {
                    plus += 1;
                }
                if promo.team_trial_eligible {
                    team += 1;
                }
                if !promo.ok {
                    if promo.promotion_state == qualification::PROMO_AUTH_INVALID {
                        auth_invalid += 1;
                    } else {
                        probe_failed += 1;
                    }
                }
                if let Some(p) = pay {
                    pay_checked += 1;
                    if p.state == qualification::PAYMENT_ELIGIBLE {
                        pay_eligible += 1;
                    }
                }
                run_row.summary_json = summary(
                    checked, trial_eligible, plus, team, auth_invalid, probe_failed, pay_checked, pay_eligible,
                    web_refresh_attempted, web_at_refreshed, web_retry_succeeded,
                );
                hub.update_run(run_row.clone(), false);
            }
        }
        run_row.status = if drained { "stopped" } else { "completed" }.to_string();
        run_row.summary_json = summary(
            checked, trial_eligible, plus, team, auth_invalid, probe_failed, pay_checked, pay_eligible,
            web_refresh_attempted, web_at_refreshed, web_retry_succeeded,
        );
        run_row.finished_at = store::now_ts();
        hub.update_run(run_row, true);
        info!("[qualification] 后台资格检测完成 run_id={run_id_bg} checked={checked}/{queued} trial_eligible={trial_eligible} plus={plus} team={team} payment_eligible={pay_eligible}/{pay_checked} web_refresh_attempted={web_refresh_attempted} web_at_refreshed={web_at_refreshed} web_retry_succeeded={web_retry_succeeded} drained={drained}");

        let mut g = active_jobs.lock().await;
        g.remove(&run_id_bg);
    });

    Ok(Json(json!({
        "ok": true,
        "run_id": run_id,
        "queued": queued,
        "concurrency": conc,
        "payment": payment,
        "method": method_resp,
        "country": country_resp,
        "status": "running",
    })))
}

async fn get_sms_offers(State(state): State<AppState>) -> ApiResult<Vec<sms::OfferStatView>> {
    let tracker = state.read_db(sms::OfferTracker::load_from_store).await?;
    let timeout = sms::SmsConfig::from_env()
        .map(|c| c.timeout_secs)
        .unwrap_or(sms::DEFAULT_SMS_TIMEOUT_SECS);
    Ok(Json(tracker.list_all(timeout, store::now_ts().max(0) as u64)))
}

async fn reset_sms_cooldown(
    State(state): State<AppState>,
    Json(req): Json<ResetCooldownReq>,
) -> ApiResult<JsonValue> {
    let p = req.provider.clone();
    let c = req.country.clone();
    let changed = state
        .db_writer
        .call(move |s| s.clear_sms_offer_cooldown(p.as_deref(), c.as_deref()))
        .await?;
    state.hub.notify_offer_updated(
        req.provider.as_deref().unwrap_or("*"),
        req.country.as_deref().unwrap_or("*"),
    );
    Ok(Json(json!({ "ok": true, "cleared": changed })))
}

async fn get_orders(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<store::PageResult<store::PhoneOrderAction>> {
    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);
    Ok(Json(
        state
            .read_db(move |s| {
                s.list_phone_order_actions_page(
                    q.status.as_deref(),
                    q.provider.as_deref(),
                    q.search.as_deref(),
                    limit,
                    offset,
                )
            })
            .await?,
    ))
}

async fn get_provider_configs(
    State(state): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Vec<ProviderConfigView>> {
    let rows = state
        .read_db(move |s| s.list_provider_configs(q.kind.as_deref()))
        .await?;
    Ok(Json(rows.into_iter().map(to_provider_view).collect()))
}

async fn upsert_provider_config(
    State(state): State<AppState>,
    Json(req): Json<UpsertProviderReq>,
) -> ApiResult<ProviderConfigView> {
    let kind = req.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "sms" | "email" | "proxy") {
        return Err(ApiError::bad_request("kind 必须是 sms / email / proxy"));
    }
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request("供应商配置名称不能为空"));
    }
    if kind == "sms" && sms::descriptor_for_vendor(&req.vendor_id).is_none() {
        return Err(ApiError::bad_request(format!("未注册的 SMS 供应商: {}", req.vendor_id)));
    }
    if kind == "email"
        && !registry::EMAIL_SOURCE_REGISTRY
            .iter()
            .any(|d| d.id == req.vendor_id.trim())
    {
        return Err(ApiError::bad_request(format!("未注册的邮箱源类型: {}", req.vendor_id)));
    }

    let id = req
        .id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());

    let existing_secret = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        store.get_provider_config(&id)?.map(|r| r.secret_ref).unwrap_or_default()
    };

    let secret_ref = match req.secret_input.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            registry::protect_secret_input(raw).map_err(|e| ApiError::bad_request(format!("{e:#}")))?
        }
        _ => existing_secret,
    };

    let row = store::ProviderConfigRow {
        id: id.clone(),
        kind,
        vendor_id: req.vendor_id.trim().to_string(),
        name: req.name.trim().to_string(),
        enabled: req.enabled,
        priority: req.priority,
        settings_json: serde_json::to_string(&req.settings).unwrap_or_else(|_| "{}".to_string()),
        secret_ref,
        created_at: 0,
        updated_at: store::now_ts(),
    };
    let row_to_save = row.clone();
    state
        .db_writer
        .call(move |s| s.upsert_provider_config(&row_to_save))
        .await?;
    Ok(Json(to_provider_view(row)))
}

async fn delete_provider_config(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<JsonValue> {
    let deleted = state
        .db_writer
        .call(move |s| s.delete_provider_config(&id))
        .await?;
    if !deleted {
        return Err(ApiError::not_found("未找到该供应商配置"));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn check_provider_balance(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<JsonValue> {
    let row = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        store.get_provider_config(&id)?
    }
    .ok_or_else(|| ApiError::not_found("未找到该供应商配置"))?;
    if row.kind == "email" && row.vendor_id == smsbower_gmail::PROVIDER_ID {
        let gmail_cfg = smsbower_gmail::SmsBowerGmailConfig::from_provider_row(&row)
            .map_err(|e| ApiError::bad_request(format!("配置无效: {e:#}")))?;
        let eff_cfg = resolve_effective_cfg(&state)?;
        let proxy = smsbower_gmail::resolve_gmail_proxy(
            eff_cfg.sms_proxy.as_deref(),
            eff_cfg.mailbox_proxy.as_deref(),
        );
        let client = smsbower_gmail::GmailMailClient::build(
            gmail_cfg,
            &eff_cfg.user_agent,
            proxy.as_deref(),
        )?;
        let balance = client.get_balance().await?;
        let price = client.get_price().await;
        return Ok(Json(json!({
            "ok": true,
            "provider": smsbower_gmail::PROVIDER_ID,
            "balance": balance,
            "price": price,
            "currency": "USD",
        })));
    }
    if row.kind == "email" && row.vendor_id == cloudflare_temp::PROVIDER_ID {
        let cf_cfg = cloudflare_temp::CloudflareTempConfig::from_provider_row(&row)
            .map_err(|e| ApiError::bad_request(format!("配置无效: {e:#}")))?;
        let eff_cfg = resolve_effective_cfg(&state)?;
        let client = cloudflare_temp::build_http(
            &cf_cfg,
            &eff_cfg.user_agent,
            eff_cfg.sms_proxy.as_deref(),
            eff_cfg.mailbox_proxy.as_deref(),
        )?;
        let settings = cloudflare_temp::check_settings(&client, &cf_cfg).await?;
        return Ok(Json(json!({
            "ok": true,
            "provider": cloudflare_temp::PROVIDER_ID,
            "version": settings.version,
            "domains": settings.domains,
            "enable_address_expiry": settings.enable_address_expiry,
            "enable_user_create_email": settings.enable_user_create_email,
        })));
    }
    if row.kind != "sms" {
        return Err(ApiError::bad_request("仅 SMS / SMSBower Gmail / Cloudflare Temp 供应商支持连通或余额探测"));
    }
    let desc = sms::descriptor_for_vendor(&row.vendor_id)
        .ok_or_else(|| ApiError::bad_request("未知 SMS 供应商"))?;
    let settings: JsonValue = serde_json::from_str(&row.settings_json).unwrap_or_else(|_| json!({}));
    let endpoint = settings
        .get("endpoint")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(desc.default_endpoint);
    let api_key = registry::resolve_secret_ref(&row.secret_ref)
        .map_err(|e| ApiError::bad_request(format!("解析秘钥失败: {e:#}")))?;
    let cfg = sms::SmsConfig {
        provider: desc.id.to_string(),
        protocol: desc.protocol.to_string(),
        key_env: desc.env_key.to_string(),
        api_key,
        endpoint: endpoint.to_string(),
        service: "dr".to_string(),
        country: "auto".to_string(),
        min_price: String::new(),
        max_price: String::new(),
        timeout_secs: sms::DEFAULT_SMS_TIMEOUT_SECS,
        poll_interval_secs: sms::DEFAULT_SMS_POLL_SECS,
        max_number_attempts: sms::DEFAULT_SMS_NUMBER_ATTEMPTS,
        retry_delay_secs: sms::DEFAULT_SMS_RETRY_DELAY_SECS,
        preferred_prefixes: Vec::new(),
        proxy: None,
        max_sends_per_account: sms::DEFAULT_PHONE_MAX_SENDS_PER_ACCOUNT,
        rate_limit_cooldown_secs: sms::DEFAULT_PHONE_RATE_LIMIT_COOLDOWN_SECS,
    };
    let vendor = sms::vendor_for(&cfg)?;
    let client = http::Client::build_with_timeout(
        &state.base_cfg.user_agent,
        cfg.proxy.as_deref(),
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
        None,
        15,
    )?;
    let balance = sms::fetch_balance(&client, &cfg, vendor.as_ref()).await?;
    Ok(Json(json!({ "ok": true, "provider": desc.id, "balance": balance })))
}

#[derive(Debug, Deserialize)]
struct EmailsQuery {
    status: Option<String>,
    mailbox_kind: Option<String>,
    oauth_done: Option<String>,
    group: Option<String>,
    fission: Option<String>,
    search: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct ImportEmailsReq {
    text: String,
    #[serde(default)]
    group_name: String,
    #[serde(default = "default_true")]
    dry_run: bool,
    #[serde(default = "default_true")]
    skip_existing: bool,
    #[serde(default = "default_true")]
    sync_accounts: bool,
    #[serde(default)]
    allow_insecure: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct EmailBatchStatusReq {
    ids: Vec<i64>,
    action: String,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Deserialize)]
struct EmailBatchExportReq {
    #[serde(default)]
    ids: Vec<i64>,
    #[serde(default)]
    only_available: bool,
    #[serde(default = "default_txt")]
    format: String,
}

fn default_txt() -> String {
    "txt".to_string()
}

async fn get_emails(
    State(state): State<AppState>,
    Query(q): Query<EmailsQuery>,
) -> ApiResult<JsonValue> {
    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);
    let (page, (stats, groups, group_counts_raw)) = tokio::try_join!(
        state.read_db(move |store| {
            store.list_email_pool_page_ext(
                q.status.as_deref(),
                q.mailbox_kind.as_deref(),
                q.oauth_done.as_deref(),
                q.group.as_deref(),
                q.fission.as_deref(),
                q.search.as_deref(),
                limit,
                offset,
            )
        }),
        state.cached_email_meta(),
    )?;
    let group_counts: Vec<JsonValue> = group_counts_raw
        .into_iter()
        .map(|(group_name, available, total)| {
            json!({ "group_name": group_name, "available": available, "total": total })
        })
        .collect();
    let items: Vec<JsonValue> = page
        .items
        .into_iter()
        .map(|row| {
            let preview = import::redact_mailbox_preview(&row.mailbox_kind, &row.mailbox_ref);
            let can_icloud_split = row.status == "registered"
                && row.parent_email_id == 0
                && row.mailbox_kind == "url"
                && !row.mailbox_ref.trim().is_empty()
                && store::is_icloud_root_email(&row.email)
                && row.fission_children == 0;
            json!({
                "id": row.id,
                "email": row.email,
                "source": row.source,
                "status": row.status,
                "mailbox_kind": row.mailbox_kind,
                "mailbox_preview": preview,
                "group_name": row.group_name,
                "oauth_done": row.oauth_done,
                "account_id": row.account_id,
                "note": row.note,
                "leased_at": row.leased_at,
                "registered_at": row.registered_at,
                "oauth_done_at": row.oauth_done_at,
                "last_used_at": row.last_used_at,
                "created_at": row.created_at,
                "updated_at": row.updated_at,
                "parent_email_id": row.parent_email_id,
                "split_index": row.split_index,
                "fission_children": row.fission_children,
                "can_icloud_split": can_icloud_split,
                "retry_count": row.retry_count,
            })
        })
        .collect();
    Ok(Json(json!({
        "items": items,
        "total": page.total,
        "limit": page.limit,
        "offset": page.offset,
        "stats": stats,
        "groups": groups,
        "group_counts": group_counts,
    })))
}

async fn import_emails(
    State(state): State<AppState>,
    Json(req): Json<ImportEmailsReq>,
) -> ApiResult<JsonValue> {
    let allow_insecure = req.allow_insecure.unwrap_or_else(email::allow_insecure_from_env);
    let store = store::Store::open(&state.db_path)?;
    store.init()?;
    let existing_pool = store.existing_email_pool_set()?;
    let empty_accounts = HashMap::new();
    let mut parsed = import::parse_email_pool_import(
        &req.text,
        &existing_pool,
        &empty_accounts,
        allow_insecure,
        req.skip_existing,
    )
    .map_err(ApiError::bad_request)?;
    let parsed_emails: Vec<String> = parsed.items.iter().map(|i| i.email.clone()).collect();
    let existing_accounts = store.existing_account_states_map(&parsed_emails)?;
    for row in &mut parsed.rows {
        if let Some((reg, oauth)) = existing_accounts.get(&row.email) {
            row.account_registered = *reg;
            row.account_oauth_done = *oauth;
        }
    }

    if req.dry_run {
        return Ok(Json(json!({
            "ok": true,
            "dry_run": true,
            "requested": parsed.requested,
            "valid": parsed.valid,
            "created": parsed.rows.iter().filter(|r| r.action == "create").count(),
            "updated": parsed.rows.iter().filter(|r| r.action == "update").count(),
            "skipped_dup": parsed.skipped_dup + parsed.rows.iter().filter(|r| r.action == "skip_dup" && r.error.is_empty()).count(),
            "error_count": parsed.error_count,
            "mailbox_counts": parsed.mailbox_counts,
            "rows": parsed.rows.iter().take(200).collect::<Vec<_>>(),
        })));
    }
    let (created, updated, skipped_existing) = store.upsert_email_pool_import(
        &parsed.items,
        &req.group_name,
        "import",
        req.skip_existing,
        req.sync_accounts,
    )?;
    state.invalidate_cache();
    Ok(Json(json!({
        "ok": true,
        "dry_run": false,
        "requested": parsed.requested,
        "valid": parsed.valid,
        "created": created,
        "updated": updated,
        "skipped_dup": parsed.skipped_dup + skipped_existing,
        "error_count": parsed.error_count,
        "mailbox_counts": parsed.mailbox_counts,
    })))
}

async fn batch_email_status(
    State(state): State<AppState>,
    Json(req): Json<EmailBatchStatusReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个邮箱"));
    }
    if !matches!(
        req.action.as_str(),
        "available" | "registered" | "oauth_done" | "oauth_undone" | "failed" | "set_group"
    ) {
        return Err(ApiError::bad_request("不支持的批量状态操作"));
    }
    let store = store::Store::open(&state.db_path)?;
    let updated = store.batch_update_email_pool_status(&req.ids, &req.action, &req.note)?;
    state.invalidate_cache();
    Ok(Json(json!({ "ok": true, "updated": updated })))
}

async fn batch_delete_emails(
    State(state): State<AppState>,
    Json(req): Json<BatchIdsReq>,
) -> ApiResult<JsonValue> {
    if req.ids.is_empty() {
        return Err(ApiError::bad_request("请至少选择一个邮箱"));
    }
    let store = store::Store::open(&state.db_path)?;
    let deleted = store.batch_delete_email_pool(&req.ids)?;
    state.invalidate_cache();
    Ok(Json(json!({ "ok": true, "deleted": deleted })))
}

async fn batch_export_emails(
    State(state): State<AppState>,
    Json(req): Json<EmailBatchExportReq>,
) -> ApiResult<JsonValue> {
    let store = store::Store::open(&state.db_path)?;
    store.init()?;
    let rows = store.list_email_pool_for_export(&req.ids, req.only_available)?;
    let fmt = req.format.trim().to_ascii_lowercase();
    let (filename, content) = if fmt == "json" {
        let items: Vec<JsonValue> = rows
            .iter()
            .map(|r| {
                json!({
                    "email": r.email,
                    "mailbox_kind": r.mailbox_kind,
                    "mailbox_ref": r.mailbox_ref,
                    "code_url": if r.mailbox_kind == "url" { r.mailbox_ref.as_str() } else { "" },
                    "group_name": r.group_name,
                    "status": r.status,
                    "oauth_done": r.oauth_done,
                    "note": r.note,
                })
            })
            .collect();
        (
            "email-pool.json".to_string(),
            serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".to_string()),
        )
    } else {
        let lines: Vec<String> = rows
            .iter()
            .map(|r| {
                if r.mailbox_kind == "graph" {
                    if let Ok(v) = serde_json::from_str::<JsonValue>(&r.mailbox_ref) {
                        let cid = v.get("client_id").and_then(|x| x.as_str()).unwrap_or("");
                        let rt = v.get("refresh_token").and_then(|x| x.as_str()).unwrap_or("");
                        if !cid.is_empty() && !rt.is_empty() {
                            return format!("{}----{}----{}", r.email, cid, rt);
                        }
                    }
                    format!("{}----{}", r.email, r.mailbox_ref)
                } else if r.mailbox_kind == "imap" {
                    if let Ok(v) = serde_json::from_str::<JsonValue>(&r.mailbox_ref) {
                        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
                        let port = v
                            .get("port")
                            .and_then(|x| x.as_u64())
                            .unwrap_or(imap::DEFAULT_IMAPS_PORT as u64) as u16;
                        let user = v
                            .get("username")
                            .and_then(|x| x.as_str())
                            .unwrap_or(r.email.as_str());
                        let pass = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
                        if !pass.is_empty() {
                            let is_default_srv = imap::default_imap_server_for_email(&r.email)
                                .is_some_and(|(dh, dp)| {
                                    dh.eq_ignore_ascii_case(host) && dp == port
                                });
                            if is_default_srv && user.eq_ignore_ascii_case(&r.email) {
                                return format!("{}:{}", r.email, pass);
                            }
                            if !host.is_empty() {
                                if user.eq_ignore_ascii_case(&r.email) {
                                    return format!("{}----{}----{}:{}", r.email, pass, host, port);
                                }
                                return format!("{}----{}----{}----{}:{}", r.email, user, pass, host, port);
                            }
                        }
                    }
                    format!("{}----{}", r.email, r.mailbox_ref)
                } else {
                    format!("{}----{}", r.email, r.mailbox_ref)
                }
            })
            .collect();
        ("email-pool.txt".to_string(), lines.join("\n"))
    };
    Ok(Json(json!({
        "ok": true,
        "filename": filename,
        "exported": rows.len(),
        "content": content,
    })))
}

async fn sync_emails_from_accounts(State(state): State<AppState>) -> ApiResult<JsonValue> {
    let store = store::Store::open(&state.db_path)?;
    store.init()?;
    let (registered_updated, oauth_updated) = store.sync_email_pool_from_accounts()?;
    state.invalidate_cache();
    Ok(Json(json!({
        "ok": true,
        "registered_updated": registered_updated,
        "oauth_updated": oauth_updated,
    })))
}

const PROXY_SETTING_KEYS: &[&str] = &[
    "proxy_url",
    "proxy_sid_template",
    "sms_proxy_url",
    "mailbox_proxy_url",
    "proxy_pool",
];

const IMPORT_CURRENT_MAIN_SENTINEL: &str = "__IMPORT_CURRENT_MAIN__";
const MAX_PROXY_POOL_ITEMS: usize = 200;

fn default_stored_proxy_weight() -> u32 {
    1
}

fn default_stored_proxy_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredProxyPoolItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    url: String,
    #[serde(default = "default_stored_proxy_weight")]
    weight: u32,
    #[serde(default = "default_stored_proxy_enabled")]
    enabled: bool,
}

fn parse_stored_proxy_pool(raw: &HashMap<String, String>) -> Vec<StoredProxyPoolItem> {
    let Some(val) = raw.get("proxy_pool") else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<StoredProxyPoolItem>>(val).unwrap_or_default()
}

fn validate_proxy_pool_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("代理地址不能为空");
    }
    if trimmed.starts_with("env:") {
        let name = trimmed.trim_start_matches("env:").trim();
        if name.is_empty() {
            bail!("env: 引用不能为空");
        }
        return Ok(format!("env:{name}"));
    }
    http::normalize_template_proxy_url(trimmed).with_context(|| {
        "代理格式无效（支持 http/https/socks5/socks5h URL 或 host:port[:user:pass]，可含 {sid}/{country}）"
    })
}

fn build_or_reuse_proxy_pool(
    state: &AppState,
    stored_items: &[StoredProxyPoolItem],
) -> Option<http::ProxyPool> {
    let mut resolved_items = Vec::new();
    let mut sig = String::new();
    for (idx, item) in stored_items.iter().enumerate() {
        let Some(url) = resolve_proxy_value(&item.url) else {
            continue;
        };
        let weight = item.weight.clamp(1, http::MAX_PROXY_WEIGHT);
        let id = if item.id.trim().is_empty() {
            format!("pool-{}", idx + 1)
        } else {
            item.id.trim().to_string()
        };
        sig.push_str(&id);
        sig.push('|');
        sig.push_str(&url);
        sig.push('|');
        sig.push_str(&weight.to_string());
        sig.push('|');
        sig.push(if item.enabled { '1' } else { '0' });
        sig.push('\n');
        resolved_items.push(http::WeightedProxyEntry {
            id,
            label: item.label.trim().to_string(),
            url,
            weight,
            enabled: item.enabled,
        });
    }
    if !resolved_items.iter().any(|i| i.enabled) {
        return None;
    }
    if let Ok(guard) = state.proxy_pool_cache.lock() {
        if let Some((ref cached_sig, ref cached_pool)) = *guard {
            if cached_sig == &sig {
                return Some(cached_pool.clone());
            }
        }
    }
    match http::ProxyPool::from_weighted_entries(resolved_items, "<settings:proxy_pool>") {
        Ok(pool) => {
            if let Ok(mut guard) = state.proxy_pool_cache.lock() {
                *guard = Some((sig, pool.clone()));
            }
            Some(pool)
        }
        Err(err) => {
            warn!(error = %err, "[config] 解析设置中的 proxy_pool 失败，回退单主代理");
            None
        }
    }
}

fn describe_proxy_pool(
    stored_items: &[StoredProxyPoolItem],
    env_pool: Option<&http::ProxyPool>,
) -> JsonValue {
    if !stored_items.is_empty() {
        let mut total_weight: u64 = 0;
        let mut enabled_count: usize = 0;
        let mut has_sid = false;
        let mut has_country = false;

        struct Prepared<'a> {
            item: &'a StoredProxyPoolItem,
            id: String,
            weight: u32,
            resolved: Option<String>,
            encrypted: bool,
        }
        let mut prepared = Vec::with_capacity(stored_items.len());
        for (idx, item) in stored_items.iter().enumerate() {
            let weight = item.weight.clamp(1, http::MAX_PROXY_WEIGHT);
            let id = if item.id.trim().is_empty() {
                format!("pool-{}", idx + 1)
            } else {
                item.id.trim().to_string()
            };
            let encrypted = item.url.starts_with("enc:v1:");
            let resolved = resolve_proxy_value(&item.url);
            if item.enabled && resolved.is_some() {
                enabled_count += 1;
                total_weight += weight as u64;
                if let Some(u) = resolved.as_deref() {
                    if u.contains("{sid}") {
                        has_sid = true;
                    }
                    if crate::flow::exit_guard::proxy_has_country_placeholder(u) {
                        has_country = true;
                    }
                }
            }
            prepared.push(Prepared {
                item,
                id,
                weight,
                resolved,
                encrypted,
            });
        }
        let items_json: Vec<JsonValue> = prepared
            .into_iter()
            .map(|p| {
                let share_pct = if p.item.enabled && p.resolved.is_some() && total_weight > 0 {
                    ((p.weight as f64 / total_weight as f64) * 1000.0).round() / 10.0
                } else {
                    0.0
                };
                let hint = p
                    .resolved
                    .as_deref()
                    .map(crate::flow::mask_proxy)
                    .unwrap_or_else(|| "<引用不可解析>".to_string());
                let item_has_sid = p.resolved.as_deref().map(|u| u.contains("{sid}")).unwrap_or(false);
                let item_has_country = p
                    .resolved
                    .as_deref()
                    .map(crate::flow::exit_guard::proxy_has_country_placeholder)
                    .unwrap_or(false);
                let cooled = p
                    .resolved
                    .as_deref()
                    .map(crate::flow::exit_guard::is_proxy_host_cooled)
                    .unwrap_or(false);
                json!({
                    "id": p.id,
                    "label": p.item.label.trim(),
                    "weight": p.weight,
                    "share_pct": share_pct,
                    "enabled": p.item.enabled,
                    "configured": p.resolved.is_some(),
                    "hint": hint,
                    "has_sid": item_has_sid,
                    "has_country": item_has_country,
                    "encrypted": p.encrypted,
                    "cooled": cooled,
                })
            })
            .collect();
        return json!({
            "active": enabled_count > 0,
            "source": "settings",
            "total_count": stored_items.len(),
            "enabled_count": enabled_count,
            "total_weight": total_weight,
            "has_sid": has_sid,
            "has_country": has_country,
            "items": items_json,
        });
    }

    if let Some(pool) = env_pool {
        let total_weight = pool.total_weight();
        let enabled_count = pool.len();
        let items_json: Vec<JsonValue> = pool
            .items()
            .iter()
            .map(|item| {
                json!({
                    "id": item.id,
                    "label": item.label,
                    "weight": item.clamped_weight(),
                    "share_pct": pool.share_pct(item),
                    "enabled": item.enabled,
                    "configured": true,
                    "hint": crate::flow::mask_proxy(&item.url),
                    "has_sid": item.has_sid(),
                    "has_country": item.has_country(),
                    "encrypted": false,
                    "cooled": crate::flow::exit_guard::is_proxy_host_cooled(&item.url),
                })
            })
            .collect();
        return json!({
            "active": enabled_count > 0,
            "source": "env",
            "total_count": pool.items().len(),
            "enabled_count": enabled_count,
            "total_weight": total_weight,
            "has_sid": pool.has_sid_placeholder(),
            "has_country": pool.has_country_placeholder(),
            "items": items_json,
        });
    }

    json!({
        "active": false,
        "source": "none",
        "total_count": 0,
        "enabled_count": 0,
        "total_weight": 0,
        "has_sid": false,
        "has_country": false,
        "items": [],
    })
}

fn setting_str(raw: &HashMap<String, String>, key: &str) -> Option<String> {
    let val = raw.get(key)?;
    let parsed: JsonValue = serde_json::from_str(val).ok()?;
    parsed.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn resolve_proxy_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("enc:v1:") || trimmed.starts_with("env:") {
        registry::resolve_secret_ref(trimmed).ok().filter(|s| !s.trim().is_empty())
    } else {
        Some(trimmed.to_string())
    }
}

fn validate_proxy_input(key: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if key == "proxy_sid_template" {
        if !trimmed.contains("{sid}") {
            bail!("proxy_sid_template 必须包含 {{sid}} 占位符");
        }
        let sample = crate::flow::exit_guard::render_country_placeholders(
            &trimmed.replace("{sid}", "test0000"),
            Some("US"),
        );
        http::normalize_proxy_url(&sample).context("proxy_sid_template 格式无效")?;
        return Ok(trimmed.to_string());
    }
    if trimmed.starts_with("env:") {
        let name = trimmed.trim_start_matches("env:").trim();
        if name.is_empty() {
            bail!("{key} 的 env: 引用不能为空");
        }
        return Ok(format!("env:{name}"));
    }
    let sample = crate::flow::exit_guard::render_country_placeholders(
        &trimmed.replace("{sid}", "test0000"),
        Some("US"),
    );
    http::normalize_proxy_url(&sample)
        .with_context(|| format!("{key} 代理格式无效（支持 http/https/socks5/socks5h URL 或 host:port，可含 {{sid}}/{{country}}）"))?;
    Ok(trimmed.to_string())
}

fn protect_proxy_storage(validated: &str) -> Result<String> {
    if validated.starts_with("env:") {
        return Ok(validated.to_string());
    }
    if registry::master_key_configured() {
        registry::protect_secret_input(validated)
    } else {
        Ok(validated.to_string())
    }
}

fn describe_proxy(stored: Option<&str>, env_fallback: Option<&str>) -> JsonValue {
    if let Some(s) = stored.filter(|v| !v.trim().is_empty()) {
        let encrypted = s.starts_with("enc:v1:");
        let resolved = resolve_proxy_value(s);
        let hint = resolved
            .as_deref()
            .map(crate::flow::mask_proxy)
            .unwrap_or_else(|| "<引用不可解析>".to_string());
        let has_sid = resolved.as_deref().map(|v| v.contains("{sid}")).unwrap_or(false);
        let has_country = resolved
            .as_deref()
            .map(crate::flow::exit_guard::proxy_has_country_placeholder)
            .unwrap_or(false);
        return json!({
            "configured": resolved.is_some(),
            "source": "settings",
            "hint": hint,
            "has_sid": has_sid,
            "has_country": has_country,
            "encrypted": encrypted,
        });
    }
    if let Some(e) = env_fallback.filter(|v| !v.trim().is_empty()) {
        return json!({
            "configured": true,
            "source": "env",
            "hint": crate::flow::mask_proxy(e),
            "has_sid": e.contains("{sid}"),
            "has_country": crate::flow::exit_guard::proxy_has_country_placeholder(e),
            "encrypted": false,
        });
    }
    json!({
        "configured": false,
        "source": "none",
        "hint": "",
        "has_sid": false,
        "has_country": false,
        "encrypted": false,
    })
}

fn resolve_effective_cfg(state: &AppState) -> Result<RegisterConfig> {
    let raw = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        store.list_settings()?
    };
    let mut cfg = state.base_cfg.clone();
    // Web 端除 start_task 显式传 dry_run=true 外，其余全部为真实后链路任务（测活/资格/换绑/恢复），
    // 不得因进程未设置 SENTINEL_LIVE_REGISTER=1 而残留 dry_run=true，导致 pin_account_proxy 被静默跳过。
    cfg.dry_run = false;
    cfg.db_path = state.db_path.clone();
    let explicit_sid_tpl = setting_str(&raw, "proxy_sid_template").and_then(|s| resolve_proxy_value(&s));
    if let Some(p) = setting_str(&raw, "proxy_url").and_then(|s| resolve_proxy_value(&s)) {
        cfg.proxy = Some(p);
    }
    if let Some(tpl) = explicit_sid_tpl.clone() {
        cfg.proxy_sid_template = Some(tpl);
    } else if let Some(p) = cfg.proxy.as_ref().filter(|v| v.contains("{sid}")) {
        cfg.proxy_sid_template = Some(p.clone());
    }
    let stored_pool = parse_stored_proxy_pool(&raw);
    if let Some(pool) = build_or_reuse_proxy_pool(state, &stored_pool) {
        cfg.proxy_pool = Some(pool);
        // 代理池中存在启用条目时接管主出口，使所有并发槽位按加权轮询调度；
        // 若显式设置了独立 proxy_sid_template，仅作用于池中的裸 host:port 条目。
        cfg.proxy = None;
        if explicit_sid_tpl.is_none() {
            cfg.proxy_sid_template = None;
        }
    }
    if let Some(sp) = setting_str(&raw, "sms_proxy_url").and_then(|s| resolve_proxy_value(&s)) {
        cfg.sms_proxy = Some(sp);
    }
    if let Some(mp) = setting_str(&raw, "mailbox_proxy_url").and_then(|s| resolve_proxy_value(&s)) {
        cfg.mailbox_proxy = Some(mp);
    }
    let parsed_settings = parse_settings_map(raw);
    if let Some(v) = parsed_settings.get("proxy_countries") {
        let countries = if let Some(arr) = v.as_array() {
            let joined = arr
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(",");
            crate::flow::exit_guard::parse_proxy_country_list(&joined)
        } else if let Some(s) = v.as_str() {
            crate::flow::exit_guard::parse_proxy_country_list(s)
        } else {
            Vec::new()
        };
        if !countries.is_empty() {
            cfg.proxy_countries = countries;
        }
    }
    if let Some(v) = parsed_settings.get("proxy_random_country") {
        if let Some(b) = v.as_bool() {
            cfg.proxy_random_country = b;
        } else if let Some(s) = v.as_str() {
            cfg.proxy_random_country = matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
    } else if crate::flow::exit_guard::has_country_placeholder(&cfg) && cfg.fp_country.is_none() {
        cfg.proxy_random_country = true;
    }
    if cfg.proxy_random_country_active() {
        // 开启随机国家池时清掉 .env 遗留的单国锁死，避免覆盖多国抽样；老号仍按各自绑定路由国家运行。
        cfg.fp_country = None;
    }
    if let Some(v) = parsed_settings.get("auto_rebind_on_email_otp") {
        if let Some(b) = v.as_bool() {
            cfg.auto_rebind_on_email_otp = b;
        } else if let Some(s) = v.as_str() {
            cfg.auto_rebind_on_email_otp = !matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            );
        }
    }
    if let Some(grp) = parsed_settings
        .get("auto_rebind_pool_group")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.auto_rebind_pool_group = Some(grp.to_string());
    }
    if let Some(v) = setting_u64(&parsed_settings, "start_interval_ms") {
        cfg.start_interval_ms = v.min(60_000);
    }
    if let Some(v) = setting_u64(&parsed_settings, "start_jitter_ms") {
        cfg.start_jitter_ms = v.min(60_000);
    }
    if let Some(v) = setting_u64(&parsed_settings, "gmail_fission_cooldown_min_secs") {
        cfg.gmail_fission_cooldown_min_secs = v.min(300);
    }
    if let Some(v) = setting_u64(&parsed_settings, "gmail_fission_cooldown_max_secs") {
        cfg.gmail_fission_cooldown_max_secs = v.min(300);
    }
    Ok(cfg)
}

async fn get_config(State(state): State<AppState>) -> ApiResult<JsonValue> {
    let raw = state.read_db(|s| s.list_settings()).await?;
    let mut stored = parse_settings_map(raw.clone());
    for k in PROXY_SETTING_KEYS {
        stored.remove(*k);
    }
    let sms_env = crate::env_compat::var_trimmed("SMS_PROXY")
        .or_else(|| std::env::var("SMS_PROXY").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
    let mail_env = crate::env_compat::var_trimmed("MAILBOX_PROXY");

    let main_stored = setting_str(&raw, "proxy_url");
    let tpl_stored = setting_str(&raw, "proxy_sid_template");
    let sms_stored = setting_str(&raw, "sms_proxy_url");
    let mail_stored = setting_str(&raw, "mailbox_proxy_url");
    let stored_pool = parse_stored_proxy_pool(&raw);
    let main_desc = describe_proxy(main_stored.as_deref(), state.base_cfg.proxy.as_deref());
    let pool_desc = describe_proxy_pool(&stored_pool, state.base_cfg.proxy_pool.as_ref());
    let pool_active = pool_desc.get("active").and_then(|v| v.as_bool()).unwrap_or(false)
        && (pool_desc.get("source").and_then(|v| v.as_str()) == Some("settings")
            || main_stored.is_none() && state.base_cfg.proxy.is_none());
    let main_configured = main_desc.get("configured").and_then(|v| v.as_bool()).unwrap_or(false);
    let proxy_mode = if pool_active {
        "pool"
    } else if main_configured {
        "single"
    } else {
        "none"
    };
    let proxy_supports_country = resolve_effective_cfg(&state)
        .map(|c| crate::flow::exit_guard::has_country_placeholder(&c))
        .unwrap_or_else(|_| crate::flow::exit_guard::has_country_placeholder(&state.base_cfg));

    Ok(Json(json!({
        "settings": stored,
        "proxy_status": {
            "mode": proxy_mode,
            "pool": pool_desc,
            "main": main_desc,
            "sid_template": describe_proxy(tpl_stored.as_deref(), state.base_cfg.proxy_sid_template.as_deref()),
            "sms": describe_proxy(sms_stored.as_deref(), sms_env.as_deref()),
            "mailbox": describe_proxy(mail_stored.as_deref(), mail_env.as_deref()),
        },
        "defaults": {
            "register_workers": 2,
            "phone_workers": 2,
            "qualification_concurrency": 20,
            "recover_concurrency": 50,
            "poller_min_spacing_ms": 200,
            "poller_max_in_flight": 16,
            "export_debounce_secs": export::DEFAULT_DEBOUNCE_SECS,
            "default_dry_run": true,
            "enable_2fa": true,
            "auto_rebind_on_email_otp": true,
            "auto_rebind_pool_group": "",
            "start_interval_ms": 500,
            "start_jitter_ms": 1500,
            "gmail_fission_cooldown_min_secs": 4,
            "gmail_fission_cooldown_max_secs": 10,
            "proxy_random_country": state.base_cfg.proxy_random_country,
            "proxy_countries": state.base_cfg.effective_proxy_countries(),
            "default_proxy_countries": crate::flow::exit_guard::DEFAULT_PROXY_COUNTRIES,
            "proxy_supports_country": proxy_supports_country,
            "email_file": std::env::var(email::ENV_EMAIL_FILE).unwrap_or_default(),
            "db_path": state.db_path.display().to_string(),
            "master_key_configured": registry::master_key_configured(),
        }
    })))
}

async fn put_config(
    State(state): State<AppState>,
    Json(req): Json<UpdateConfigReq>,
) -> ApiResult<JsonValue> {
    const ALLOWED_KEYS: &[&str] = &[
        "register_workers",
        "phone_workers",
        "qualification_concurrency",
        "recover_concurrency",
        "poller_min_spacing_ms",
        "poller_max_in_flight",
        "export_debounce_secs",
        "default_dry_run",
        "enable_2fa",
        "email_file",
        "sms_timeout_secs",
        "sms_poll_interval_secs",
        "rate_limit_cooldown_secs",
        "proxy_url",
        "proxy_sid_template",
        "sms_proxy_url",
        "mailbox_proxy_url",
        "proxy_pool",
        "proxy_random_country",
        "proxy_countries",
        "auto_rebind_on_email_otp",
        "auto_rebind_pool_group",
        "start_interval_ms",
        "start_jitter_ms",
        "gmail_fission_cooldown_min_secs",
        "gmail_fission_cooldown_max_secs",
    ];
    let existing_raw = if req.settings.contains_key("proxy_pool") {
        state.read_db(|s| s.list_settings()).await?
    } else {
        HashMap::new()
    };
    let existing_pool_by_id: HashMap<String, StoredProxyPoolItem> = parse_stored_proxy_pool(&existing_raw)
        .into_iter()
        .map(|item| (item.id.clone(), item))
        .collect();
    let mut pool_changed = false;
    let mut pairs = Vec::new();
    for (k, v) in req.settings {
        if !ALLOWED_KEYS.contains(&k.as_str()) {
            return Err(ApiError::bad_request(format!("不允许的配置项: {k}")));
        }
        if k == "proxy_pool" {
            let incoming: Vec<StoredProxyPoolItem> = serde_json::from_value(v)
                .map_err(|e| ApiError::bad_request(format!("proxy_pool 格式错误: {e}")))?;
            if incoming.len() > MAX_PROXY_POOL_ITEMS {
                return Err(ApiError::bad_request(format!(
                    "代理池最多支持 {MAX_PROXY_POOL_ITEMS} 条节点"
                )));
            }
            let mut seen_ids = std::collections::HashSet::new();
            let mut out_items = Vec::with_capacity(incoming.len());
            for (idx, item) in incoming.into_iter().enumerate() {
                let mut id = item.id.trim().to_string();
                if id.is_empty() || !seen_ids.insert(id.clone()) {
                    loop {
                        let gen = format!("pp_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
                        if seen_ids.insert(gen.clone()) {
                            id = gen;
                            break;
                        }
                    }
                }
                let raw_url = item.url.trim();
                let stored_url = if raw_url == IMPORT_CURRENT_MAIN_SENTINEL {
                    if let Some(existing_main) = setting_str(&existing_raw, "proxy_url") {
                        existing_main
                    } else if let Some(env_main) = state
                        .base_cfg
                        .proxy
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let validated = validate_proxy_pool_url(env_main)
                            .map_err(|e| ApiError::bad_request(format!("导入当前主代理失败: {e:#}")))?;
                        protect_proxy_storage(&validated)
                            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?
                    } else {
                        return Err(ApiError::bad_request("当前未配置可导入的单主代理"));
                    }
                } else if raw_url.is_empty() {
                    let Some(prev) = existing_pool_by_id.get(&id) else {
                        return Err(ApiError::bad_request(format!(
                            "代理池第 {} 条缺少代理地址",
                            idx + 1
                        )));
                    };
                    prev.url.clone()
                } else {
                    let validated = validate_proxy_pool_url(raw_url).map_err(|e| {
                        ApiError::bad_request(format!("代理池第 {} 条格式无效：{e:#}", idx + 1))
                    })?;
                    protect_proxy_storage(&validated)
                        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?
                };
                out_items.push(StoredProxyPoolItem {
                    id,
                    label: item.label.trim().chars().take(64).collect(),
                    url: stored_url,
                    weight: item.weight.clamp(1, http::MAX_PROXY_WEIGHT),
                    enabled: item.enabled,
                });
            }
            let encoded = serde_json::to_string(&out_items).unwrap_or_else(|_| "[]".to_string());
            pairs.push((k, encoded));
            pool_changed = true;
            continue;
        }
        if PROXY_SETTING_KEYS.contains(&k.as_str()) {
            let Some(raw) = v.as_str().map(str::trim) else {
                continue;
            };
            // 留空保持现有覆盖不变；清除覆盖请走 clear_proxy_keys。
            if raw.is_empty() {
                continue;
            }
            let validated = validate_proxy_input(&k, raw)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            let stored = protect_proxy_storage(&validated)
                .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
            pairs.push((k, serde_json::to_string(&stored).unwrap_or_else(|_| "\"\"".to_string())));
            continue;
        }
        if k == "proxy_countries" {
            let normalized = if let Some(arr) = v.as_array() {
                let joined = arr
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                crate::flow::exit_guard::parse_proxy_country_list(&joined)
            } else if let Some(s) = v.as_str() {
                crate::flow::exit_guard::parse_proxy_country_list(s)
            } else {
                Vec::new()
            };
            pairs.push((
                k,
                serde_json::to_string(&normalized).unwrap_or_else(|_| "[]".to_string()),
            ));
            continue;
        }
        pairs.push((k, serde_json::to_string(&v).unwrap_or_else(|_| "null".to_string())));
    }
    let clears: Vec<String> = req
        .clear_proxy_keys
        .into_iter()
        .filter(|k| PROXY_SETTING_KEYS.contains(&k.as_str()))
        .collect();
    if clears.iter().any(|k| k == "proxy_pool") {
        pool_changed = true;
    }
    state
        .db_writer
        .call(move |s| {
            for (k, v) in pairs {
                s.set_setting(&k, &v)?;
            }
            for k in clears {
                let empty_val = if k == "proxy_pool" { "[]" } else { "\"\"" };
                s.set_setting(&k, empty_val)?;
            }
            Ok(())
        })
        .await?;
    if pool_changed {
        if let Ok(mut guard) = state.proxy_pool_cache.lock() {
            *guard = None;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

async fn test_proxy(
    State(state): State<AppState>,
    Json(req): Json<TestProxyReq>,
) -> ApiResult<JsonValue> {
    let mut cfg = resolve_effective_cfg(&state)?;
    let mut test_mode = if cfg.proxy_pool.is_some() && cfg.proxy.is_none() {
        "pool"
    } else {
        "single"
    };
    let mut picked_item: Option<http::WeightedProxyEntry> = None;

    if let Some(raw) = req.proxy_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let validated = validate_proxy_pool_url(raw)
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        let resolved = resolve_proxy_value(&validated)
            .ok_or_else(|| ApiError::bad_request("环境变量引用无法解析或为空"))?;
        cfg.proxy = Some(resolved);
        cfg.proxy_pool = None;
        cfg.proxy_sid_template = cfg.proxy.as_ref().filter(|v| v.contains("{sid}")).cloned();
        test_mode = "override";
    } else if let Some(target_id) = req
        .pool_item_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw_settings = state.read_db(|s| s.list_settings()).await?;
        let stored_pool = parse_stored_proxy_pool(&raw_settings);
        let found = stored_pool
            .iter()
            .find(|i| i.id == target_id)
            .and_then(|item| {
                resolve_proxy_value(&item.url).map(|url| http::WeightedProxyEntry {
                    id: item.id.clone(),
                    label: item.label.clone(),
                    url,
                    weight: item.weight.clamp(1, http::MAX_PROXY_WEIGHT),
                    enabled: item.enabled,
                })
            })
            .or_else(|| {
                state
                    .base_cfg
                    .proxy_pool
                    .as_ref()
                    .and_then(|p| p.find_by_id(target_id))
                    .cloned()
            })
            .ok_or_else(|| ApiError::bad_request(format!("未找到代理池节点: {target_id}")))?;
        cfg.proxy = Some(found.url.clone());
        cfg.proxy_pool = None;
        picked_item = Some(found);
        test_mode = "pool_item";
    }

    let has_country = crate::flow::exit_guard::has_country_placeholder(&cfg);
    let requested_country = if has_country && cfg.fp_country.is_none() {
        let picked = cfg.pick_random_country(None);
        cfg.fp_country = picked.clone();
        picked
    } else {
        cfg.fp_country.clone()
    };
    cfg.proxy_sid_seed = uuid::Uuid::new_v4().simple().to_string();
    let (proxy, meta_item) = match cfg.proxy_for_account_with_meta(99_999) {
        Some((p, m)) if !p.trim().is_empty() => (p, m),
        _ => return Err(ApiError::bad_request("未配置代理，请先填写或保存代理池 / 主代理")),
    };
    if picked_item.is_none() {
        picked_item = meta_item;
    }
    let has_sid = picked_item
        .as_ref()
        .map(http::WeightedProxyEntry::has_sid)
        .unwrap_or_else(|| cfg.proxy.as_deref().map(|v| v.contains("{sid}")).unwrap_or(false));
    let item_has_country = picked_item
        .as_ref()
        .map(http::WeightedProxyEntry::has_country)
        .unwrap_or(has_country);

    let client = http::Client::build_with_timeout(
        &cfg.user_agent,
        Some(&proxy),
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
        None,
        12,
    )
    .map_err(|e| ApiError::bad_request(format!("构建代理客户端失败：{e:#}")))?;
    let spec = http::RequestSpec::get("proxy.test", "https://cloudflare.com/cdn-cgi/trace".to_string());
    let resp = client
        .execute(&spec)
        .await
        .map_err(|e| ApiError::bad_request(format!("代理连通性测试失败：{e:#}")))?;
    let body = http::body_string(&resp);
    let mut ip = String::new();
    let mut loc = String::new();
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc = v.trim().to_string();
        }
    }
    if !resp.is_success() || ip.is_empty() {
        return Err(ApiError::bad_request(format!("代理探测返回异常 HTTP {}", resp.status)));
    }
    Ok(Json(json!({
        "ok": true,
        "mode": test_mode,
        "egress_ip": ip,
        "loc": loc,
        "requested_country": requested_country.unwrap_or_default(),
        "hint": crate::flow::mask_proxy(&proxy),
        "has_sid": has_sid,
        "has_country": item_has_country,
        "pool_item_id": picked_item.as_ref().map(|i| i.id.as_str()).unwrap_or(""),
        "pool_item_label": picked_item.as_ref().map(|i| i.label.as_str()).unwrap_or(""),
        "pool_item_weight": picked_item.as_ref().map(http::WeightedProxyEntry::clamped_weight).unwrap_or(0),
    })))
}

fn setting_u64(map: &HashMap<String, JsonValue>, key: &str) -> Option<u64> {
    map.get(key)
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
}

async fn start_task(
    State(state): State<AppState>,
    Json(req): Json<StartTaskReq>,
) -> ApiResult<JsonValue> {
    let kind = req.kind.as_deref().unwrap_or("auto_run").trim().to_string();
    if !matches!(kind.as_str(), "auto_run" | "register" | "phone_bind") {
        return Err(ApiError::bad_request("kind 必须是 auto_run / register / phone_bind"));
    }

    // 批量/单号 OAuth：先算出目标清单；若当前已有运行中的 auto_run / phone_bind 且队列开放，
    // 直接并入共享的 phone_workers 池；否则与正在运行的测活/资格/换绑等任务并行启动新 run。
    if kind == "phone_bind" && !req.dry_run {
        let candidates = batch::list_pending_accounts_filtered(
            &state.db_path,
            req.account_ids.as_deref(),
            req.group.as_deref(),
        )?;
        if candidates.is_empty() {
            return Ok(Json(json!({
                "ok": true,
                "mode": "idle",
                "run_id": "",
                "queued": 0,
                "message": if req.account_ids.is_some() {
                    "所选账号不符合 OAuth 条件（需状态为完整 2FA 或已导入，且同时具备密码与 2FA）"
                } else {
                    "当前没有待绑定的未完成账号；如需对已完成 OAuth 的账号重新执行，请在账号台账勾选后发起"
                },
            })));
        }
        let guard = state.active_jobs.lock().await;
        for active in guard.values() {
            let Some(queue_arc) = active.live_phone_queue.as_ref() else {
                continue;
            };
            if let Ok(mut q) = queue_arc.lock() {
                if q.is_open() {
                    let mut enqueued = 0usize;
                    let mut skipped = 0usize;
                    for (id, acc) in candidates {
                        if q.enqueue(id, acc.email) {
                            enqueued += 1;
                        } else {
                            skipped += 1;
                        }
                    }
                    return Ok(Json(json!({
                        "ok": true,
                        "mode": "enqueued",
                        "run_id": active.run_id,
                        "enqueued": enqueued,
                        "skipped": skipped,
                    })));
                }
            }
        }
    }

    let saved = {
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        parse_settings_map(store.list_settings()?)
    };

    let mut target_email_pool_ids: Option<Vec<i64>> = None;
    let mut target_icloud_root_pool_ids: Option<Vec<i64>> = None;
    let mut pool_skipped = 0usize;
    let target_email_pool_group = req
        .email_pool_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let requested_icloud_manual = req
        .icloud_fission_root_pool_ids
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    let requested_cftemp_source = !requested_icloud_manual
        && req
            .email_source
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| s.eq_ignore_ascii_case(cloudflare_temp::PROVIDER_ID));
    let requested_gmail_source = !requested_icloud_manual
        && !requested_cftemp_source
        && (req
            .email_source
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| s.eq_ignore_ascii_case(smsbower_gmail::PROVIDER_ID))
            || req
                .gmail_provider_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty()));
    let mut resolved_gmail_provider_id: Option<String> = None;
    let mut resolved_cftemp_provider_id: Option<String> = None;

    if matches!(kind.as_str(), "register" | "auto_run") && requested_icloud_manual && !req.dry_run {
        let raw_ids = req.icloud_fission_root_pool_ids.as_deref().unwrap_or(&[]);
        let store = store::Store::open(&state.db_path)?;
        store.init()?;
        let splittable = store.list_splittable_icloud_root_ids(raw_ids)?;
        pool_skipped = raw_ids.len().saturating_sub(splittable.len());
        if splittable.is_empty() {
            return Ok(Json(json!({
                "ok": true,
                "mode": "idle",
                "run_id": "",
                "queued": 0,
                "skipped": pool_skipped,
                "message": "所选邮箱中无可分裂的 iCloud 母号（需已注册、含 URL 取码链接、不含 + 后缀且尚未分裂）",
            })));
        }
        target_icloud_root_pool_ids = Some(splittable);
    } else if matches!(kind.as_str(), "register" | "auto_run") && requested_cftemp_source {
        let cf_cfg = cloudflare_temp::load_config_for_provider(
            &state.db_path,
            req.email_provider_id.as_deref().or(req.gmail_provider_id.as_deref()),
        )
        .map_err(|e| ApiError::bad_request(format!("Cloudflare Temp 配置不可用：{e:#}")))?;
        resolved_cftemp_provider_id = Some(cf_cfg.provider_config_id);
    } else if matches!(kind.as_str(), "register" | "auto_run") && requested_gmail_source {
        let gmail_cfg = smsbower_gmail::load_config_for_provider(
            &state.db_path,
            req.gmail_provider_id.as_deref(),
            req.gmail_fission_capacity,
        )
        .map_err(|e| ApiError::bad_request(format!("SMSBower Gmail 配置不可用：{e:#}")))?;
        resolved_gmail_provider_id = Some(gmail_cfg.provider_config_id);
    } else if matches!(kind.as_str(), "register" | "auto_run") && !req.dry_run {
        if let Some(raw_ids) = req.email_pool_ids.as_ref().filter(|v| !v.is_empty()) {
            let store = store::Store::open(&state.db_path)?;
            store.init()?;
            let claimable = store.list_claimable_email_pool_ids(raw_ids)?;
            pool_skipped = raw_ids.len().saturating_sub(claimable.len());
            if claimable.is_empty() {
                return Ok(Json(json!({
                    "ok": true,
                    "mode": "idle",
                    "run_id": "",
                    "queued": 0,
                    "skipped": pool_skipped,
                    "message": "所选邮箱均不可用（需状态为「可用」、含 URL/Graph 取码凭证且未被账号台账占用）",
                })));
            }
            target_email_pool_ids = Some(claimable);
        } else if let Some(ref grp) = target_email_pool_group {
            let store = store::Store::open(&state.db_path)?;
            store.init()?;
            let avail: u64 = store
                .list_email_pool_group_counts()?
                .into_iter()
                .find(|(g, _, _)| g == grp)
                .map(|(_, a, _)| a)
                .unwrap_or(0);
            if avail == 0 {
                return Ok(Json(json!({
                    "ok": true,
                    "mode": "idle",
                    "run_id": "",
                    "queued": 0,
                    "message": format!("邮箱池分组「{grp}」当前可用邮箱为 0"),
                })));
            }
        }
    }

    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let mut cfg = resolve_effective_cfg(&state)?;
    cfg.dry_run = req.dry_run;
    cfg.proxy_sid_seed = format!("{run_id}:{kind}");
    if let Some(e) = req.enable_2fa {
        cfg.enable_2fa = e;
    } else if matches!(kind.as_str(), "register" | "auto_run") && !req.dry_run {
        cfg.enable_2fa = true;
    }
    let applied_country_pool = if matches!(kind.as_str(), "register" | "auto_run") {
        apply_task_country_override(
            &mut cfg,
            req.proxy_countries.as_deref(),
            req.proxy_random_country,
        )
        .map_err(ApiError::bad_request)?
    } else {
        None
    };

    let queued_pool = target_icloud_root_pool_ids
        .as_ref()
        .or(target_email_pool_ids.as_ref())
        .map(|v| v.len());
    let auto_icloud_fission = req.icloud_fission
        && resolved_gmail_provider_id.is_none()
        && resolved_cftemp_provider_id.is_none()
        && target_icloud_root_pool_ids.is_none();
    let opts = batch::BatchOptions {
        register_workers: req
            .register_workers
            .or_else(|| setting_u64(&saved, "register_workers").map(|n| n as usize))
            .unwrap_or(2)
            .clamp(1, 1000),
        phone_workers: req
            .phone_workers
            .or_else(|| setting_u64(&saved, "phone_workers").map(|n| n as usize))
            .unwrap_or(2)
            .clamp(1, 500),
        max_register: queued_pool.or(req.max_register),
        skip_register: kind == "phone_bind",
        skip_phone: kind == "register",
        export_debounce_secs: req
            .export_debounce_secs
            .or_else(|| setting_u64(&saved, "export_debounce_secs")),
        poller_min_spacing_ms: req
            .poller_min_spacing_ms
            .or_else(|| setting_u64(&saved, "poller_min_spacing_ms")),
        poller_max_in_flight: req
            .poller_max_in_flight
            .or_else(|| setting_u64(&saved, "poller_max_in_flight").map(|n| n as usize)),
        target_account_ids: req.account_ids,
        target_group: req.group,
        target_email_pool_ids,
        target_email_pool_group: if resolved_gmail_provider_id.is_some()
            || resolved_cftemp_provider_id.is_some()
            || target_icloud_root_pool_ids.is_some()
        {
            None
        } else {
            target_email_pool_group
        },
        gmail_provider_id: resolved_gmail_provider_id,
        gmail_fission_capacity: req
            .gmail_fission_capacity
            .map(|c| c.min(smsbower_gmail::MAX_FISSION_CAPACITY)),
        cloudflare_temp_provider_id: resolved_cftemp_provider_id,
        icloud_fission: auto_icloud_fission,
        icloud_fission_root_pool_ids: target_icloud_root_pool_ids,
    };

    let (drain_tx, drain_rx) = watch::channel(false);
    let live_phone_queue = Arc::new(std::sync::Mutex::new(batch::LivePhoneQueue::default()));
    {
        let mut guard = state.active_jobs.lock().await;
        guard.insert(
            run_id.clone(),
            ActiveJob {
                run_id: run_id.clone(),
                kind: kind.clone(),
                drain_tx,
                live_phone_queue: if cfg.dry_run || kind == "register" {
                    None
                } else {
                    Some(Arc::clone(&live_phone_queue))
                },
            },
        );
    }

    let hub = state.hub.clone();
    let active_jobs = Arc::clone(&state.active_jobs);
    let run_id_bg = run_id.clone();
    let country_pool_log = applied_country_pool
        .as_ref()
        .map(|list| list.join(","))
        .unwrap_or_else(|| "default".to_string());
    tokio::spawn(async move {
        info!(
            "[serve] 启动任务 run_id={run_id_bg} kind={kind} dry_run={} country_pool={country_pool_log}",
            cfg.dry_run
        );
        if let Err(err) = batch::run_auto_controlled_with_hook(
            &cfg,
            opts,
            Some(hub.clone()),
            drain_rx,
            Some(run_id_bg.clone()),
            Some(live_phone_queue),
        )
        .await
        {
            let safe = runtime::redact_sensitive(&format!("{err:#}"));
            warn!("[serve] 任务 run_id={run_id_bg} 失败: {safe}");
            hub.update_run(
                store::JobRunRow {
                    id: run_id_bg.clone(),
                    kind,
                    mode: if cfg.dry_run { "dry_run".into() } else { "live".into() },
                    status: "failed".into(),
                    params_json: "{}".into(),
                    summary_json: "{}".into(),
                    error: safe,
                    started_at: store::now_ts(),
                    finished_at: store::now_ts(),
                },
                true,
            );
        }
        let mut g = active_jobs.lock().await;
        g.remove(&run_id_bg);
    });

    Ok(Json(json!({
        "ok": true,
        "mode": "started",
        "run_id": run_id,
        "queued": queued_pool,
        "skipped": pool_skipped,
        "country_pool": applied_country_pool,
    })))
}

/// 按单次注册任务的显式国家库覆盖 `RegisterConfig`。
///
/// - 传入非空 `proxy_countries`：清洗去重为大写两位 ISO 码；当代理支持 `{country}` 占位符时
///   启用国家库抽取（池长 = 1 时母号/重试/裂变全链路稳定锁死该单国；池长 > 1 时多国随机轮换）；
///   当代理不含 `{country}` 占位符且仅指定 1 国时，对齐该国作为设备指纹国家偏好。
/// - 仅传入 `proxy_random_country` 时覆盖随机国家池开关。
pub fn apply_task_country_override(
    cfg: &mut RegisterConfig,
    proxy_countries: Option<&[String]>,
    proxy_random_country: Option<bool>,
) -> std::result::Result<Option<Vec<String>>, String> {
    if let Some(raw_list) = proxy_countries {
        if !raw_list.is_empty() {
            let normalized =
                crate::flow::exit_guard::parse_proxy_country_list(&raw_list.join(","));
            if normalized.is_empty() {
                return Err(
                    "国家库至少需要 1 个合法的两位 ISO 国家码（如 US、GB、JP）".to_string()
                );
            }
            cfg.proxy_countries = normalized.clone();
            if crate::flow::exit_guard::has_country_placeholder(cfg) {
                cfg.proxy_random_country = true;
                cfg.fp_country = None;
            } else {
                cfg.proxy_random_country = false;
                if normalized.len() == 1 {
                    cfg.fp_country = Some(normalized[0].clone());
                }
            }
            return Ok(Some(normalized));
        }
    }
    if let Some(enabled) = proxy_random_country {
        cfg.proxy_random_country = enabled;
        if cfg.proxy_random_country_active() {
            cfg.fp_country = None;
        }
    }
    Ok(None)
}

#[derive(Debug, Default, Deserialize)]
struct StopTaskReq {
    #[serde(default)]
    run_id: Option<String>,
}

async fn stop_task(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> ApiResult<JsonValue> {
    let req: StopTaskReq = serde_json::from_slice(&body).unwrap_or_default();
    let guard = state.active_jobs.lock().await;
    if guard.is_empty() {
        return Ok(Json(json!({ "ok": true, "draining": false, "stopped_count": 0, "message": "当前无运行中任务" })));
    }
    if let Some(target_id) = req.run_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let Some(active) = guard.get(target_id) else {
            return Ok(Json(json!({ "ok": true, "draining": false, "stopped_count": 0, "message": "指定任务已结束或不存在" })));
        };
        let _ = active.drain_tx.send(true);
        return Ok(Json(json!({
            "ok": true,
            "draining": true,
            "stopped_count": 1,
            "run_id": active.run_id,
            "run_ids": [active.run_id],
        })));
    }
    let mut run_ids = Vec::with_capacity(guard.len());
    for active in guard.values() {
        let _ = active.drain_tx.send(true);
        run_ids.push(active.run_id.clone());
    }
    let first = run_ids.first().cloned().unwrap_or_default();
    Ok(Json(json!({
        "ok": true,
        "draining": true,
        "stopped_count": run_ids.len(),
        "run_id": first,
        "run_ids": run_ids,
    })))
}

async fn trigger_single_phone_bind(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<JsonValue> {
    start_task(
        State(state),
        Json(StartTaskReq {
            kind: Some("phone_bind".to_string()),
            dry_run: false,
            account_ids: Some(vec![id]),
            ..Default::default()
        }),
    )
    .await
}

#[derive(Debug, Deserialize, Default)]
struct RetryFailedReq {
    #[serde(default = "default_true")]
    dry_run: bool,
    /// 仅允许重试最近多少小时内结束的任务（默认 24，硬上限 72）。
    max_age_hours: Option<u64>,
    /// 单邮箱/账号最大重试次数上限（默认 2，硬上限 5）。
    max_retries: Option<i64>,
    /// `pending_otp` 最小冷却阈值（分钟，默认 0：对已结束任务且无在途并发冲突的 `pending_otp` 支持立即一键恢复；
    /// 显式传正数时仍按该分钟数过滤新鲜占位）。
    pending_otp_ttl_mins: Option<u64>,
    /// 恢复并发数（默认 50，范围 1..=500）。
    recover_concurrency: Option<usize>,
}

/// 区分可重试的偶发/网络/中间态故障与不可重试的业务终态错误。
fn is_retryable_failure(err_text: &str) -> bool {
    let lower = err_text.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    const TERMINAL: &[&str] = &[
        "user_exists",
        "already exists",
        "已有账号",
        "unknown_country",
        "account_deactivated",
        "mfa_needs_recovery",
        "recover_blocked",
        "invalid_auth_step",
        "email_otp_no_mailbox",
        "email_otp_graph_auth_failed",
        "registration_disallowed",
        "banned",
        "suspended",
    ];
    !TERMINAL.iter().any(|m| lower.contains(m))
}

#[derive(Default)]
struct RetryPlan {
    retry_root_ids: Vec<i64>,
    split_root_ids: Vec<i64>,
    expired_pending_root_ids: Vec<(i64, i64)>,
    expired_pending_child_ids: Vec<(i64, i64)>,
    recover_account_ids: Vec<i64>,
    skipped_max_retries: usize,
    skipped_terminal_error: usize,
    skipped_already_succeeded: usize,
    skipped_fresh_pending_otp: usize,
    had_icloud_fission: bool,
    skip_phone: bool,
    email_pool_group: String,
    run_kind: String,
    proxy_countries: Option<Vec<String>>,
    proxy_random_country: Option<bool>,
}

fn build_retry_plan(
    store: &store::Store,
    run: &store::JobRunRow,
    max_retries: i64,
    pending_otp_ttl_secs: i64,
    now: i64,
    active_subjects: &std::collections::HashSet<String>,
) -> Result<RetryPlan> {
    let params: JsonValue = serde_json::from_str(&run.params_json).unwrap_or_else(|_| json!({}));
    let grp = params
        .get("email_pool_group")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let skip_phone = params
        .get("skip_phone")
        .and_then(|v| v.as_bool())
        .unwrap_or(run.kind == "register");
    let failed_items = store.list_failed_task_items_for_run(&run.id)?;
    let had_icloud_fission = params
        .get("icloud_fission")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || failed_items.iter().any(|t| t.subject.contains('+'));
    let inherited_proxy_countries: Option<Vec<String>> = params
        .get("proxy_countries")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    let inherited_proxy_random = params
        .get("proxy_random_country")
        .and_then(|v| v.as_bool());

    let mut failed_err_by_email: HashMap<String, String> = HashMap::new();
    for item in &failed_items {
        if item.subject.contains('@') {
            failed_err_by_email
                .entry(item.subject.trim().to_ascii_lowercase())
                .or_insert_with(|| item.error_detail.clone());
        }
    }

    let mut pool_rows: Vec<store::EmailPoolRow> = Vec::new();
    let mut seen_pool_ids = std::collections::HashSet::new();
    if !grp.is_empty() {
        for row in store.list_email_pool_by_group(&grp)? {
            if seen_pool_ids.insert(row.id) {
                pool_rows.push(row);
            }
        }
    }
    for email_key in failed_err_by_email.keys() {
        if let Some(row) = store.get_email_pool_row(email_key)? {
            if seen_pool_ids.insert(row.id) {
                pool_rows.push(row);
            }
        }
    }

    let mut parent_retry_map: HashMap<i64, i64> = HashMap::new();
    for row in &pool_rows {
        if row.parent_email_id == 0 {
            parent_retry_map.insert(row.id, row.retry_count);
        }
    }

    let mut plan = RetryPlan {
        had_icloud_fission: had_icloud_fission || pool_rows.iter().any(|r| r.parent_email_id > 0),
        skip_phone,
        email_pool_group: grp,
        run_kind: run.kind.clone(),
        proxy_countries: inherited_proxy_countries,
        proxy_random_country: inherited_proxy_random,
        ..Default::default()
    };

    let mut seen_retry_roots = std::collections::HashSet::new();
    let mut seen_split_roots = std::collections::HashSet::new();
    let mut seen_recover_accs = std::collections::HashSet::new();

    for row in &pool_rows {
        let email_key = row.email.trim().to_ascii_lowercase();
        let is_active_now = active_subjects.contains(&email_key);
        let err_hint = failed_err_by_email
            .get(&email_key)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&row.note);
        // 同时核对当前邮箱池的最新 note 与本轮 task_items 错误，防止后续轮次已确认终态错误（如 invalid_auth_step）后仍从旧轮次反复重试。
        let retryable = is_retryable_failure(err_hint) && is_retryable_failure(&row.note);
        let acc = store
            .get_account_with_id_by_email(&row.email)?
            .filter(|(_, a)| !a.email.is_empty());

        if row.parent_email_id == 0 {
            match acc {
                None => {
                    if row.status == "failed" {
                        if is_active_now {
                            plan.skipped_fresh_pending_otp += 1;
                        } else if !retryable {
                            plan.skipped_terminal_error += 1;
                        } else if row.retry_count >= max_retries {
                            plan.skipped_max_retries += 1;
                        } else if seen_retry_roots.insert(row.id) {
                            plan.retry_root_ids.push(row.id);
                        }
                    }
                }
                Some((aid, a)) => match a.status.as_str() {
                    "pending_otp" if a.access_token.trim().is_empty() && a.totp_secret.trim().is_empty() => {
                        // 母号在 user/register 返回 200 后不能删除重注册（远端必回 400 invalid_auth_step）；
                        // 改为保留密码/Cookie/设备档案，只要此刻不在其他活跃任务中，即可立即转入 recover 续跑 OTP + 2FA。
                        if !retryable {
                            plan.skipped_terminal_error += 1;
                        } else if is_active_now
                            || (pending_otp_ttl_secs > 0 && now.saturating_sub(a.updated_at) < pending_otp_ttl_secs)
                        {
                            plan.skipped_fresh_pending_otp += 1;
                        } else if store.recovery_attempts(&a.email).unwrap_or(0) >= max_retries {
                            plan.skipped_max_retries += 1;
                        } else if !a.password.trim().is_empty() && seen_recover_accs.insert(aid) {
                            plan.recover_account_ids.push(aid);
                        } else {
                            plan.skipped_terminal_error += 1;
                        }
                    }
                    "registered_no_token" | "registered_no_2fa" | "2fa_pending" => {
                        if is_active_now {
                            plan.skipped_fresh_pending_otp += 1;
                        } else if !retryable {
                            plan.skipped_terminal_error += 1;
                        } else if store.recovery_attempts(&a.email).unwrap_or(0) >= max_retries {
                            plan.skipped_max_retries += 1;
                        } else if !a.password.trim().is_empty() && seen_recover_accs.insert(aid) {
                            plan.recover_account_ids.push(aid);
                        }
                    }
                    "registered" => {
                        if plan.had_icloud_fission
                            && row.status == "registered"
                            && row.mailbox_kind == "url"
                            && !row.mailbox_ref.trim().is_empty()
                            && store::is_icloud_root_email(&row.email)
                            && row.fission_children == 0
                        {
                            if is_active_now {
                                plan.skipped_fresh_pending_otp += 1;
                            } else if row.retry_count >= max_retries {
                                plan.skipped_max_retries += 1;
                            } else if seen_split_roots.insert(row.id) {
                                plan.split_root_ids.push(row.id);
                            }
                        } else if failed_err_by_email.contains_key(&email_key) {
                            plan.skipped_already_succeeded += 1;
                        }
                    }
                    "mfa_needs_recovery" | "recover_blocked" => {
                        plan.skipped_terminal_error += 1;
                    }
                    _ => {}
                },
            }
        } else if let Some((aid, a)) = acc {
            let parent_retries = match parent_retry_map.get(&row.parent_email_id) {
                Some(&v) => v,
                None => store
                    .get_email_pool_by_id(row.parent_email_id)?
                    .map(|p| p.retry_count)
                    .unwrap_or(max_retries),
            };
            match a.status.as_str() {
                "pending_otp" if a.access_token.trim().is_empty() && a.totp_secret.trim().is_empty() => {
                    if !retryable {
                        plan.skipped_terminal_error += 1;
                    } else if is_active_now
                        || (pending_otp_ttl_secs > 0 && now.saturating_sub(a.updated_at) < pending_otp_ttl_secs)
                    {
                        plan.skipped_fresh_pending_otp += 1;
                    } else if parent_retries >= max_retries {
                        plan.skipped_max_retries += 1;
                    } else {
                        plan.expired_pending_child_ids.push((aid, row.parent_email_id));
                    }
                }
                "registered_no_token" | "registered_no_2fa" | "2fa_pending" => {
                    if is_active_now {
                        plan.skipped_fresh_pending_otp += 1;
                    } else if !is_retryable_failure(err_hint) {
                        plan.skipped_terminal_error += 1;
                    } else if store.recovery_attempts(&a.email).unwrap_or(0) >= max_retries {
                        plan.skipped_max_retries += 1;
                    } else if !a.password.trim().is_empty() && seen_recover_accs.insert(aid) {
                        plan.recover_account_ids.push(aid);
                    }
                }
                "registered" => {
                    if failed_err_by_email.contains_key(&email_key) {
                        plan.skipped_already_succeeded += 1;
                    }
                }
                "mfa_needs_recovery" | "recover_blocked" => {
                    plan.skipped_terminal_error += 1;
                }
                _ => {}
            }
        }
    }

    Ok(plan)
}

async fn retry_run_failed(
    State(state): State<AppState>,
    AxumPath(run_id): AxumPath<String>,
    body: axum::body::Bytes,
) -> ApiResult<JsonValue> {
    let req: RetryFailedReq = if body.is_empty() {
        RetryFailedReq::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("请求体 JSON 无效: {e}")))?
    };
    let max_age_hours = req.max_age_hours.unwrap_or(24).clamp(1, 72);
    let max_retries = req.max_retries.unwrap_or(store::MAX_RETRY_ATTEMPTS).clamp(1, 5);
    let pending_otp_ttl_mins = req.pending_otp_ttl_mins.unwrap_or(0).min(24 * 60);
    let pending_otp_ttl_secs = (pending_otp_ttl_mins * 60) as i64;
    let saved_settings = state
        .read_db(|s| Ok(parse_settings_map(s.list_settings()?)))
        .await
        .unwrap_or_default();
    let recover_conc = req
        .recover_concurrency
        .or_else(|| setting_u64(&saved_settings, "recover_concurrency").map(|n| n as usize))
        .unwrap_or(50)
        .clamp(1, 500);
    let now = store::now_ts();

    let rid = run_id.trim().to_string();
    let run = state
        .read_db(move |s| s.get_job_run(&rid))
        .await?
        .ok_or_else(|| ApiError::not_found(format!("未找到运行记录: {run_id}")))?;
    if !matches!(run.kind.as_str(), "register" | "auto_run") {
        return Err(ApiError::bad_request("仅 register / auto_run 任务支持受控失败重试"));
    }
    if matches!(run.status.as_str(), "running" | "draining") {
        return Err(ApiError::bad_request("任务仍在运行中，请等待结束或先停止后再重试"));
    }
    let ref_ts = if run.finished_at > 0 { run.finished_at } else { run.started_at };
    if now.saturating_sub(ref_ts) > max_age_hours as i64 * 3600 {
        return Err(ApiError::bad_request(format!(
            "该任务已超过 {max_age_hours} 小时时效窗口，禁止批量重跑古老任务"
        )));
    }

    let run_c = run.clone();
    let active_subjects = state.hub.active_task_subjects();
    let plan = state
        .read_db(move |s| {
            build_retry_plan(s, &run_c, max_retries, pending_otp_ttl_secs, now, &active_subjects)
        })
        .await?;

    let preview_json = json!({
        "ok": true,
        "dry_run": req.dry_run,
        "run_id": run.id,
        "run_kind": plan.run_kind,
        "email_pool_group": plan.email_pool_group,
        "had_icloud_fission": plan.had_icloud_fission,
        "max_age_hours": max_age_hours,
        "max_retries": max_retries,
        "pending_otp_ttl_mins": pending_otp_ttl_mins,
        "recover_concurrency": recover_conc,
        "buckets": {
            "retry_failed_roots": plan.retry_root_ids.len(),
            "split_unsplit_roots": plan.split_root_ids.len(),
            "expired_pending_roots": plan.expired_pending_root_ids.len(),
            "expired_pending_children": plan.expired_pending_child_ids.len(),
            "recover_intermediate": plan.recover_account_ids.len(),
        },
        "skipped": {
            "max_retries": plan.skipped_max_retries,
            "terminal_error": plan.skipped_terminal_error,
            "already_succeeded": plan.skipped_already_succeeded,
            "fresh_pending_otp": plan.skipped_fresh_pending_otp,
        },
        "total_actionable": plan.retry_root_ids.len()
            + plan.split_root_ids.len()
            + plan.expired_pending_root_ids.len()
            + plan.expired_pending_child_ids.len()
            + plan.recover_account_ids.len(),
    });

    if req.dry_run {
        return Ok(Json(preview_json));
    }

    // 1) 在写线程内原子释放未建号失败母号 + 清理已过期 pending_otp 占位
    let retry_root_ids = plan.retry_root_ids.clone();
    let expired_roots = plan.expired_pending_root_ids.clone();
    let expired_children = plan.expired_pending_child_ids.clone();
    let base_split_roots = plan.split_root_ids.clone();
    let (roots_to_register, roots_to_split, released_counts) = state
        .db_writer
        .call(move |s| {
            let mut to_reg: Vec<i64> = Vec::new();
            let mut reg_seen = std::collections::HashSet::new();
            let mut to_split: Vec<i64> = Vec::new();
            let mut split_seen = std::collections::HashSet::new();

            for pid in base_split_roots {
                if split_seen.insert(pid) {
                    to_split.push(pid);
                }
            }
            let mut rel_failed = 0usize;
            for pid in retry_root_ids {
                if s.release_failed_root_for_retry(pid, max_retries, now)? && reg_seen.insert(pid) {
                    to_reg.push(pid);
                    rel_failed += 1;
                }
            }
            let mut rel_pending_root = 0usize;
            for (aid, _pid) in expired_roots {
                if let store::PendingOtpResetOutcome::ReleasedRoot(pool_id) =
                    s.cleanup_expired_pending_otp_for_retry(aid, max_retries, pending_otp_ttl_secs, now)?
                {
                    if reg_seen.insert(pool_id) {
                        to_reg.push(pool_id);
                    }
                    rel_pending_root += 1;
                }
            }
            let mut rel_pending_child = 0usize;
            for (aid, _parent_id) in expired_children {
                if let store::PendingOtpResetOutcome::ReleasedChildForRoot(parent_id) =
                    s.cleanup_expired_pending_otp_for_retry(aid, max_retries, pending_otp_ttl_secs, now)?
                {
                    if split_seen.insert(parent_id) {
                        to_split.push(parent_id);
                    }
                    rel_pending_child += 1;
                }
            }
            Ok((to_reg, to_split, (rel_failed, rel_pending_root, rel_pending_child)))
        })
        .await?;
    state.invalidate_cache();

    let mut spawned_run_ids: Vec<JsonValue> = Vec::new();
    let launch_kind = if plan.skip_phone { "register" } else { "auto_run" };

    if !roots_to_register.is_empty() {
        let count = roots_to_register.len();
        let Json(resp) = start_task(
            State(state.clone()),
            Json(StartTaskReq {
                kind: Some(launch_kind.to_string()),
                dry_run: false,
                enable_2fa: Some(true),
                email_pool_ids: Some(roots_to_register),
                icloud_fission: plan.had_icloud_fission,
                proxy_countries: plan.proxy_countries.clone(),
                proxy_random_country: plan.proxy_random_country,
                ..Default::default()
            }),
        )
        .await?;
        if let Some(id) = resp.get("run_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            spawned_run_ids.push(json!({ "role": "retry_roots", "run_id": id, "queued": count }));
        }
    }

    if !roots_to_split.is_empty() {
        let count = roots_to_split.len();
        let Json(resp) = start_task(
            State(state.clone()),
            Json(StartTaskReq {
                kind: Some(launch_kind.to_string()),
                dry_run: false,
                enable_2fa: Some(true),
                icloud_fission_root_pool_ids: Some(roots_to_split),
                proxy_countries: plan.proxy_countries.clone(),
                proxy_random_country: plan.proxy_random_country,
                ..Default::default()
            }),
        )
        .await?;
        if let Some(id) = resp.get("run_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            spawned_run_ids.push(json!({ "role": "split_roots", "run_id": id, "queued": count }));
        }
    }

    if !plan.recover_account_ids.is_empty() {
        let rec_ids = plan.recover_account_ids.clone();
        let rec_count = rec_ids.len();
        let rec_run_id = uuid::Uuid::new_v4().simple().to_string();
        let (drain_tx, drain_rx) = watch::channel(false);
        {
            let mut guard = state.active_jobs.lock().await;
            guard.insert(
                rec_run_id.clone(),
                ActiveJob {
                    run_id: rec_run_id.clone(),
                    kind: "recover".to_string(),
                    drain_tx,
                    live_phone_queue: None,
                },
            );
        }
        let cfg_rec = resolve_effective_cfg(&state)?;
        let hub_rec = state.hub.clone();
        let active_jobs_rec = Arc::clone(&state.active_jobs);
        let rec_run_bg = rec_run_id.clone();
        tokio::spawn(async move {
            let _ = recovery::recover_incomplete_accounts_concurrent(
                &cfg_rec,
                &rec_ids,
                None,
                recover_conc,
                Some(max_retries),
                drain_rx,
                Some(hub_rec),
                rec_run_bg.clone(),
            )
            .await;
            let mut g = active_jobs_rec.lock().await;
            g.remove(&rec_run_bg);
        });
        spawned_run_ids.push(json!({
            "role": "recover_intermediate",
            "run_id": rec_run_id,
            "queued": rec_count,
        }));
    }

    Ok(Json(json!({
        "ok": true,
        "dry_run": false,
        "run_id": run.id,
        "released": {
            "failed_roots": released_counts.0,
            "expired_pending_roots": released_counts.1,
            "expired_pending_children": released_counts.2,
        },
        "skipped": preview_json["skipped"],
        "spawned": spawned_run_ids,
    })))
}

async fn trigger_recover(
    State(state): State<AppState>,
    Json(req): Json<RecoverReq>,
) -> ApiResult<JsonValue> {
    let cfg = resolve_effective_cfg(&state)?;
    let res = if req.force || !req.ids.is_empty() || req.limit.is_some() {
        recovery::recover_incomplete_accounts_force(&cfg, &req.ids, req.limit).await?
    } else {
        recovery::recover_incomplete_accounts(&cfg).await?
    };
    state.invalidate_cache();
    Ok(Json(json!({
        "ok": true,
        "attempted": res.attempted,
        "registered": res.registered,
        "failed": res.failed,
    })))
}

async fn trigger_reconcile(State(state): State<AppState>) -> ApiResult<JsonValue> {
    let res = orders::reconcile_startup(&state.db_path, &state.base_cfg.user_agent).await?;
    let eff_cfg = resolve_effective_cfg(&state)?;
    let gmail_proxy = smsbower_gmail::resolve_gmail_proxy(
        eff_cfg.sms_proxy.as_deref(),
        eff_cfg.mailbox_proxy.as_deref(),
    );
    let gmail = smsbower_gmail::reconcile_orphan_activations(
        &state.db_path,
        &eff_cfg.user_agent,
        gmail_proxy.as_deref(),
    )
    .await
    .unwrap_or_default();
    Ok(Json(json!({
        "ok": true,
        "discovered": res.discovered,
        "attempted": res.attempted,
        "confirmed": res.confirmed,
        "unresolved": res.unresolved,
        "gmail_reconcile": gmail,
    })))
}

async fn trigger_export(State(state): State<AppState>) -> ApiResult<JsonValue> {
    let summary = export::export_default(&state.db_path)?;
    Ok(Json(json!({
        "ok": true,
        "total": summary.total,
        "exported": summary.exported,
        "phone_exported": summary.phone_exported,
        "lines_path": summary.lines_path.display().to_string(),
        "tsv_path": summary.tsv_path.display().to_string(),
        "phone_json_path": summary.phone_json_path.display().to_string(),
    })))
}

async fn sse_events(
    State(state): State<AppState>,
    _headers: HeaderMap,
) -> Sse<impl tokio_stream::Stream<Item = std::result::Result<Event, Infallible>>> {
    let snapshot = state
        .hub
        .snapshot_with_log_limit(codex::phone_send_gate_remaining_secs(), SSE_INITIAL_LOG_LIMIT);
    let rx = state.hub.subscribe();
    let init_event = Event::default()
        .event("snapshot")
        .data(serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_string()));
    let init_stream = tokio_stream::once(Ok(init_event));
    let live_stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).ok()?;
            Some(Ok(Event::default().event("update").id(ev.seq.to_string()).data(data)))
        }
        Err(_) => None,
    });
    Sse::new(init_stream.chain(live_stream)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
}

// ─────────────────────────── 启动入口 ───────────────────────────

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// ─────────────────────────── 对外可分享收件短链 `/v1/email/{token}` ───────────────────────────

#[derive(Debug, Deserialize, Default)]
struct MailPickupQuery {
    #[serde(default)]
    format: String,
}

fn is_valid_pickup_token(token: &str) -> bool {
    let t = token.trim();
    (16..=64).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn wants_json_response(q: &MailPickupQuery, headers: &HeaderMap) -> bool {
    if q.format.trim().eq_ignore_ascii_case("json") {
        return true;
    }
    if q.format.trim().eq_ignore_ascii_case("html") {
        return false;
    }
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    accept.contains("application/json") && !accept.contains("text/html")
}

fn parse_pickup_messages(body: &str) -> (Option<String>, String, Vec<JsonValue>) {
    let mut messages = Vec::new();
    let mut latest_code: Option<String> = None;
    let mut latest_at = String::new();

    if let Ok(parsed) = serde_json::from_str::<JsonValue>(body.trim()) {
        if let Some(items) = parsed
            .get("results")
            .or_else(|| parsed.get("messages"))
            .and_then(JsonValue::as_array)
        {
            for item in items.iter().take(10) {
                let id = item.get("id").cloned().unwrap_or(JsonValue::Null);
                let created_at = item
                    .get("created_at")
                    .or_else(|| item.get("receivedAt"))
                    .or_else(|| item.get("received_at"))
                    .or_else(|| item.get("time"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let (from, subject, preview, code) = if let Some(raw) = item.get("raw").and_then(JsonValue::as_str) {
                    let s = otp::summarize_raw_mime(raw);
                    let from_val = if s.from.is_empty() {
                        item.get("source").and_then(JsonValue::as_str).unwrap_or("").to_string()
                    } else {
                        s.from
                    };
                    (from_val, s.subject, s.preview, s.code)
                } else {
                    let from_val = item
                        .get("source")
                        .or_else(|| item.get("from"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let subj = item.get("subject").and_then(JsonValue::as_str).unwrap_or("").to_string();
                    let prev = item
                        .get("preview")
                        .or_else(|| item.get("message"))
                        .or_else(|| item.get("text"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .chars()
                        .take(240)
                        .collect::<String>();
                    let explicit = item
                        .get("code")
                        .and_then(JsonValue::as_str)
                        .filter(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()))
                        .map(str::to_string)
                        .or_else(|| otp::extract_otp(&format!("{subj}\n{prev}")));
                    (from_val, subj, prev, explicit)
                };
                if latest_code.is_none() {
                    if let Some(c) = code.clone() {
                        latest_code = Some(c);
                        latest_at = created_at.clone();
                    }
                }
                messages.push(json!({
                    "id": id,
                    "from": from,
                    "subject": subject,
                    "code": code,
                    "preview": preview,
                    "received_at": created_at,
                }));
            }
            return (latest_code, latest_at, messages);
        }
        let empty = std::collections::HashSet::new();
        latest_code = otp::select_code_from_json(body, None, &empty);
        latest_at = parsed
            .get("received_at")
            .or_else(|| parsed.get("receivedAt"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        return (latest_code, latest_at, messages);
    }

    latest_code = otp::extract_otp(body);
    (latest_code, latest_at, messages)
}

fn render_pickup_html(email: &str, code: Option<&str>, received_at: &str, messages: &[JsonValue]) -> String {
    let email_esc = escape_html(email);
    let code_block = if let Some(c) = code {
        let c_esc = escape_html(c);
        let at_esc = escape_html(received_at);
        format!(
            r#"<div class="otp-box"><div class="otp-label">最新验证码</div><div class="otp-row"><span id="otp-val" class="otp-code">{c_esc}</span><button type="button" class="btn" onclick="copyOtp()">复制</button></div><div class="meta">{at_esc}</div></div>"#
        )
    } else {
        r#"<div class="otp-box empty"><div class="otp-label">暂未收到验证码</div><div class="meta">请稍后点击刷新</div></div>"#.to_string()
    };

    let mut rows_html = String::new();
    if messages.is_empty() {
        rows_html.push_str(r#"<div class="empty-list">暂无邮件记录</div>"#);
    } else {
        for m in messages {
            let subj = escape_html(m.get("subject").and_then(JsonValue::as_str).filter(|s| !s.is_empty()).unwrap_or("（无主题）"));
            let from = escape_html(m.get("from").and_then(JsonValue::as_str).unwrap_or("-"));
            let at = escape_html(m.get("received_at").and_then(JsonValue::as_str).unwrap_or(""));
            let prev = escape_html(m.get("preview").and_then(JsonValue::as_str).unwrap_or(""));
            let badge = m
                .get("code")
                .and_then(JsonValue::as_str)
                .map(|c| format!(r#"<span class="badge">{}</span>"#, escape_html(c)))
                .unwrap_or_default();
            rows_html.push_str(&format!(
                r#"<article class="mail-item"><div class="mail-top"><div class="mail-subj">{subj} {badge}</div><div class="meta">{at}</div></div><div class="meta">发件人：{from}</div><p class="preview">{prev}</p></article>"#
            ));
        }
    }

    format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>收件箱 - {email_esc}</title><style>
body{{margin:0;background:#f5f5f7;color:#111827;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;line-height:1.5}}
.wrap{{max-width:720px;margin:28px auto;padding:0 16px}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px;box-shadow:0 1px 2px rgba(0,0,0,.04)}}
.head{{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-bottom:16px}}
.email{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:15px;font-weight:600;word-break:break-all}}
.actions{{display:flex;gap:8px}}
.btn{{border:1px solid #d1d5db;background:#fff;color:#111827;border-radius:8px;padding:6px 12px;font-size:13px;cursor:pointer;text-decoration:none}}
.btn:hover{{background:#f9fafb}}
.otp-box{{background:#ecfdf5;border:1px solid #a7f3d0;border-radius:10px;padding:16px;margin-bottom:18px}}
.otp-box.empty{{background:#f9fafb;border-color:#e5e7eb}}
.otp-label{{font-size:12px;color:#065f46;margin-bottom:4px}}
.otp-box.empty .otp-label{{color:#6b7280}}
.otp-row{{display:flex;align-items:center;gap:12px}}
.otp-code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:32px;font-weight:700;letter-spacing:.12em;color:#064e3b}}
.mail-item{{border-top:1px solid #f3f4f6;padding:14px 0}}
.mail-top{{display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:baseline}}
.mail-subj{{font-size:14px;font-weight:600}}
.badge{{display:inline-block;margin-left:6px;padding:1px 7px;border-radius:999px;background:#dcfce7;color:#166534;font-family:ui-monospace,monospace;font-size:12px}}
.meta{{font-size:12px;color:#6b7280}}
.preview{{margin:6px 0 0;font-size:13px;color:#374151;word-break:break-word}}
.empty-list{{padding:24px 0;text-align:center;color:#6b7280;font-size:13px}}
</style></head><body><main class="wrap"><div class="card"><div class="head"><div class="email">{email_esc}</div><div class="actions"><a class="btn" href="?format=json">JSON</a><button type="button" class="btn" onclick="location.reload()">刷新</button></div></div>{code_block}{rows_html}</div></main><script>
function copyOtp(){{var el=document.getElementById('otp-val');if(!el)return;navigator.clipboard&&navigator.clipboard.writeText(el.textContent.trim());}}
</script></body></html>"#
    )
}

async fn public_mail_pickup(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Query(q): Query<MailPickupQuery>,
    headers: HeaderMap,
) -> Response {
    let want_json = wants_json_response(&q, &headers);
    let make_resp = |status: StatusCode, ctype: &'static str, body: String| -> Response {
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, ctype)
            .header(header::CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .header("referrer-policy", "no-referrer")
            .body(axum::body::Body::from(body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    };

    if !is_valid_pickup_token(&token) {
        return if want_json {
            make_resp(StatusCode::NOT_FOUND, "application/json; charset=utf-8", json!({"ok": false, "error": "invalid_token"}).to_string())
        } else {
            make_resp(StatusCode::NOT_FOUND, "text/plain; charset=utf-8", "收件链接无效".to_string())
        };
    }

    let resolved = {
        let Ok(store) = store::Store::open(&state.db_path) else {
            return make_resp(StatusCode::INTERNAL_SERVER_ERROR, "text/plain; charset=utf-8", "db error".to_string());
        };
        let _ = store.init();
        store.resolve_mail_pickup_target(&token).ok().flatten()
    };
    let Some((target_email, kind, raw_ref)) = resolved else {
        return if want_json {
            make_resp(StatusCode::NOT_FOUND, "application/json; charset=utf-8", json!({"ok": false, "error": "not_found"}).to_string())
        } else {
            make_resp(StatusCode::NOT_FOUND, "text/plain; charset=utf-8", "收件链接不存在或已失效".to_string())
        };
    };
    let eff_cfg = resolve_effective_cfg(&state).ok();
    let (code, received_at, messages) = if kind.eq_ignore_ascii_case("url") {
        let ua = eff_cfg.as_ref().map(|c| c.user_agent.as_str()).unwrap_or("Mozilla/5.0");
        let proxy = smsbower_gmail::resolve_gmail_proxy(
            eff_cfg.as_ref().and_then(|c| c.sms_proxy.as_deref()),
            eff_cfg.as_ref().and_then(|c| c.mailbox_proxy.as_deref()),
        );
        let Ok(client) = http::Client::build_with_timeout(
            ua,
            proxy.as_deref(),
            http::RetryPolicy { max_attempts: 2, base_delay_ms: 250, retry_on_429: true },
            None,
            12,
        ) else {
            return make_resp(StatusCode::BAD_GATEWAY, "application/json; charset=utf-8", json!({"ok": false, "error": "http_client_error"}).to_string());
        };

        let extra_headers = cloudflare_temp::custom_auth_headers_for_url(&state.db_path, &raw_ref);
        let body = match email::fetch_inbox_url_with_headers(&client, &raw_ref, &extra_headers).await {
            Ok(b) => b,
            Err(err) => {
                warn!("[mail_pickup] email={target_email} fetch failed: {err:#}");
                return if want_json {
                    make_resp(StatusCode::BAD_GATEWAY, "application/json; charset=utf-8", json!({"ok": false, "error": "upstream_unavailable"}).to_string())
                } else {
                    make_resp(StatusCode::BAD_GATEWAY, "text/plain; charset=utf-8", "上游收件服务暂时不可用，请稍后刷新".to_string())
                };
            }
        };
        parse_pickup_messages(&body)
    } else if kind.eq_ignore_ascii_case("imap") {
        let mailbox::MailboxSource::Imap {
            host,
            port,
            username,
            password,
        } = mailbox::MailboxSource::from_account(&kind, &raw_ref)
        else {
            return make_resp(StatusCode::BAD_REQUEST, "application/json; charset=utf-8", json!({"ok": false, "error": "invalid_imap_credentials"}).to_string());
        };
        let creds = imap::ImapCredentials {
            host,
            port,
            username,
            password,
        };
        let proxy = eff_cfg
            .as_ref()
            .and_then(|c| c.mailbox_proxy.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let rows = match imap::fetch_recent_messages(&creds, proxy, 10).await {
            Ok(list) => list,
            Err(err) => {
                warn!("[mail_pickup] email={target_email} imap fetch failed: {err:#}");
                return if want_json {
                    make_resp(StatusCode::BAD_GATEWAY, "application/json; charset=utf-8", json!({"ok": false, "error": "upstream_unavailable"}).to_string())
                } else {
                    make_resp(StatusCode::BAD_GATEWAY, "text/plain; charset=utf-8", "上游 IMAP 收件服务暂时不可用，请稍后刷新".to_string())
                };
            }
        };
        let mut latest_code: Option<String> = None;
        let mut latest_at = String::new();
        let mut msgs = Vec::with_capacity(rows.len());
        for m in rows {
            if latest_code.is_none() {
                if let Some(c) = m.code.clone() {
                    latest_code = Some(c);
                    latest_at = m.received_at_iso.clone();
                }
            }
            msgs.push(json!({
                "id": m.uid,
                "from": m.from,
                "subject": m.subject,
                "code": m.code,
                "preview": m.preview,
                "received_at": m.received_at_iso,
            }));
        }
        (latest_code, latest_at, msgs)
    } else {
        return make_resp(StatusCode::BAD_REQUEST, "application/json; charset=utf-8", json!({"ok": false, "error": "unsupported_mailbox_kind"}).to_string());
    };
    if want_json {
        let payload = json!({
            "ok": true,
            "email": target_email,
            "code": code,
            "received_at": received_at,
            "messages": messages,
            "fetched_at": store::now_ts(),
        });
        make_resp(StatusCode::OK, "application/json; charset=utf-8", payload.to_string())
    } else {
        make_resp(
            StatusCode::OK,
            "text/html; charset=utf-8",
            render_pickup_html(&target_email, code.as_deref(), &received_at, &messages),
        )
    }
}

pub fn build_router(state: AppState, static_dir: &Path) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]);

    let api = Router::new()
        .route("/health", get(health))
        .route("/version", get(get_version))
        .route("/providers/registry", get(get_registry))
        .route("/providers/configs", get(get_provider_configs).post(upsert_provider_config))
        .route("/providers/configs/{id}", delete(delete_provider_config))
        .route("/providers/configs/{id}/balance", post(check_provider_balance))
        .route("/overview", get(get_overview))
        .route("/runs", get(get_runs))
        .route("/runs/{id}/retry-failed", post(retry_run_failed))
        .route("/task-items", get(get_task_items))
        .route("/accounts", get(get_accounts))
        .route("/accounts/ids", get(get_account_ids))
        .route("/accounts/import", post(import_accounts))
        .route("/accounts/batch-delete", post(batch_delete_accounts))
        .route("/accounts/batch-restore", post(batch_restore_accounts))
        .route("/accounts/batch-lock-country", post(batch_lock_account_country))
        .route("/accounts/batch-ship", post(batch_ship_accounts))
        .route("/accounts/batch-export", post(batch_export_accounts))
        .route("/accounts/batch-health-check", post(batch_health_check))
        .route("/accounts/batch-rebind-2fa", post(batch_rebind_2fa))
        .route("/accounts/batch-rebind-email", post(batch_rebind_email))
        .route("/accounts/batch-web-login", post(batch_web_login))
        .route("/accounts/{id}", get(get_account_detail))
        .route("/accounts/{id}/qualification", get(get_account_qualification))
        .route("/accounts/{id}/reveal", post(reveal_account))
        .route("/accounts/batch-qualification", post(batch_qualification))
        .route("/accounts/{id}/phone-bind", post(trigger_single_phone_bind))
        .route("/sms/offers", get(get_sms_offers))
        .route("/sms/offers/reset-cooldown", post(reset_sms_cooldown))
        .route("/orders", get(get_orders))
        .route("/emails", get(get_emails))
        .route("/emails/import", post(import_emails))
        .route("/emails/batch-status", post(batch_email_status))
        .route("/emails/batch-delete", post(batch_delete_emails))
        .route("/emails/batch-export", post(batch_export_emails))
        .route("/emails/sync-accounts", post(sync_emails_from_accounts))
        .route("/config", get(get_config).put(put_config))
        .route("/config/test-proxy", post(test_proxy))
        .route("/tasks/start", post(start_task))
        .route("/tasks/stop", post(stop_task))
        .route("/tasks/recover", post(trigger_recover))
        .route("/tasks/reconcile", post(trigger_reconcile))
        .route("/export", post(trigger_export))
        .route("/events", get(sse_events));

    let compression = CompressionLayer::new().compress_when(
        DefaultPredicate::new().and(NotForContentType::const_new("text/event-stream")),
    );

    let mut router = Router::new()
        .route("/v1/email/{token}", get(public_mail_pickup))
        .nest("/api", api)
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .layer(cors)
        .with_state(state);

    let index_file = static_dir.join("index.html");
    if index_file.exists() {
        router = router
            .fallback_service(ServeDir::new(static_dir).fallback(ServeFile::new(index_file)))
            .layer(middleware::from_fn(static_cache_middleware));
    }
    router.layer(compression)
}

pub async fn run_serve(opts: ServeOptions, base_cfg: RegisterConfig) -> Result<()> {
    if !is_loopback_host(&opts.host) && !opts.allow_remote {
        bail!(
            "拒绝在非回环地址 {} 监听（若确需远程访问，请显式传 --allow-remote 并设置 SENTINEL_CONSOLE_TOKEN）",
            opts.host
        );
    }
    // 服务启动时仅执行一次 schema 初始化/索引补齐；运行期所有 GET 请求走只读连接池零写锁。
    {
        let store = store::Store::open(&opts.db_path)?;
        store.init()?;
    }
    let db_writer = store::DbWriter::open(&opts.db_path)?;
    let hub = runtime::RuntimeHub::new(Some(db_writer.clone()));

    let env_filter = crate::env_compat::var("LOG").unwrap_or_else(|_| "info".to_string());
    let _ = tracing_subscriber::registry()
        .with(runtime::HubTracingLayer::new(hub.clone()))
        .with(tracing_subscriber::fmt::layer().with_target(false))
        .with(tracing_subscriber::filter::LevelFilter::INFO)
        .try_init();
    let _ = env_filter;

    match db_writer.call(|s| s.cleanup_interrupted_runs(store::now_ts())).await {
        Ok((runs, tasks)) if runs > 0 || tasks > 0 => {
            warn!("[serve] 启动清理上次重启遗留的未结束任务：job_runs={runs}，task_items={tasks}");
        }
        Ok(_) => {}
        Err(err) => warn!("[serve] 启动清理遗留任务失败（不阻断启动）：{err:#}"),
    }

    let state = AppState {
        base_cfg,
        db_path: opts.db_path.clone(),
        db_writer,
        hub,
        auth_token: opts.auth_token,
        active_jobs: Arc::new(Mutex::new(HashMap::new())),
        read_pool: Arc::new(std::sync::Mutex::new(Vec::new())),
        short_cache: Arc::new(std::sync::Mutex::new(ShortCache::default())),
        version_cache: Arc::new(crate::version::VersionCache::new()),
        proxy_pool_cache: Arc::new(std::sync::Mutex::new(None)),
    };

    let addr: SocketAddr = format!("{}:{}", opts.host, opts.port)
        .parse()
        .with_context(|| format!("无效监听地址: {}:{}", opts.host, opts.port))?;
    let router = build_router(state, &opts.static_dir);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("绑定监听地址失败: {addr}"))?;

    info!(
        "Kestrel v{} 控制台已启动: http://{addr}/  (db={}, static={})",
        crate::version::CURRENT_VERSION,
        opts.db_path.display(),
        opts.static_dir.display()
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            warn!("收到退出信号，控制台 HTTP 服务正在收尾关闭");
        })
        .await
        .context("控制台 HTTP 服务异常退出")?;
    Ok(())
}

#[cfg(test)]
mod web_route_exposure_tests {
    use super::*;

    fn test_state(db_path: PathBuf) -> AppState {
        let mut base_cfg = RegisterConfig::default();
        assert!(base_cfg.dry_run, "RegisterConfig::default 应默认 dry_run=true");
        base_cfg.db_path = db_path.clone();
        let store = store::Store::open(&db_path).unwrap();
        store.init().unwrap();
        drop(store);
        let db_writer = store::DbWriter::open(&db_path).unwrap();
        let hub = runtime::RuntimeHub::new(None);
        AppState {
            base_cfg,
            db_path,
            db_writer,
            hub,
            auth_token: None,
            active_jobs: Arc::new(Mutex::new(HashMap::new())),
            read_pool: Arc::new(std::sync::Mutex::new(Vec::new())),
            short_cache: Arc::new(std::sync::Mutex::new(ShortCache::default())),
            version_cache: Arc::new(crate::version::VersionCache::new()),
            proxy_pool_cache: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[test]
    fn resolve_effective_cfg_forces_live_mode_so_post_flows_enforce_route_pinning() {
        let db_path = std::env::temp_dir().join(format!(
            "sentinel-web-live-cfg-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let state = test_state(db_path.clone());
            let eff = resolve_effective_cfg(&state).unwrap();
            assert!(!eff.dry_run, "Web 后链路必须强制 dry_run=false，避免静默跳过 pin_account_proxy");
        });
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", db_path.display(), suffix));
        }
    }

    #[test]
    fn account_detail_returns_route_and_device_profile_without_exposing_proxy_url() {
        let db_path = std::env::temp_dir().join(format!(
            "sentinel-web-detail-fp-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let state = test_state(db_path.clone());
            let store = store::Store::open(&db_path).unwrap();
            store.init().unwrap();
            let id = store
                .save_account(&store::Account {
                    email: "detail-fp@example.test".into(),
                    password: "secret-password".into(),
                    access_token: "secret-at".into(),
                    totp_secret: "JBSWY3DPEHPK3PXP".into(),
                    cookies: "oai-did=12345678-aaaa-4bbb-8ccc-dddddddddddd; __Secure-next-auth.session-token=secret-cookie".into(),
                    status: "registered".into(),
                    ..Default::default()
                })
                .unwrap();
            let fp = crate::fingerprint::DeviceFingerprint::generate_for_country(Some("web-detail"), Some("JP"));
            store.save_account_device_profile(id, &fp).unwrap();
            store
                .save_account_route(&store::AccountRoute {
                    account_id: id,
                    country: "JP".into(),
                    exit_ip: "198.51.100.88".into(),
                    org: "NTT Communications Corporation".into(),
                    proxy_mode: "static_direct".into(),
                    proxy_url: "http://proxyuser:proxypass@jp.example.invalid:9000".into(),
                    proxy_source: "registration_preflight".into(),
                    bound_at: 1_900_000_000,
                    last_ok_at: 1_900_000_100,
                    last_country: "JP".into(),
                    last_checked_at: 1_900_000_100,
                })
                .unwrap();

            let Ok(Json(body)) = get_account_detail(State(state), AxumPath(id)).await else {
                panic!("get_account_detail 应返回 Ok");
            };
            let raw = body.to_string();
            assert_eq!(body["oai_did_prefix"], "12345678…");
            assert_eq!(body["route"]["country"], "JP");
            assert_eq!(body["route"]["exit_ip"], "198.51.100.88");
            assert_eq!(body["route"]["org"], "NTT Communications Corporation");
            assert_eq!(body["route"]["proxy_mode"], "static_direct");
            assert_eq!(body["route"]["last_country"], "JP");
            assert!(body["route"].get("proxy_url").is_none(), "不得向前端暴露 proxy_url");
            assert_eq!(body["device_profile"]["fingerprint_id"], fp.fingerprint_id);
            assert_eq!(body["device_profile"]["country_code"], "JP");
            assert_eq!(body["device_profile"]["emulation"], fp.emulation);
            assert_eq!(body["device_profile"]["timezone"], fp.timezone);
            assert!(!raw.contains("proxyuser") && !raw.contains("proxypass"), "不得泄露代理凭据");
            assert!(!raw.contains("secret-cookie") && !raw.contains("secret-password"), "不得泄露敏感凭据");
        });
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", db_path.display(), suffix));
        }
    }

    #[test]
    fn batch_lock_account_country_updates_route_and_detail() {
        let db_path = std::env::temp_dir().join(format!(
            "sentinel-web-lock-country-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let state = test_state(db_path.clone());
            let store = store::Store::open(&db_path).unwrap();
            store.init().unwrap();
            let id = store
                .save_account(&store::Account {
                    email: "lock-web@example.test".into(),
                    password: "pw".into(),
                    status: "registered".into(),
                    ..Default::default()
                })
                .unwrap();
            drop(store);

            let Ok(Json(lock_res)) = batch_lock_account_country(
                State(state.clone()),
                Json(BatchLockCountryReq {
                    ids: vec![id, id],
                    country: "de".into(),
                    sync_fingerprint: true,
                }),
            )
            .await
            else {
                panic!("batch_lock_account_country 应返回 Ok");
            };
            assert_eq!(lock_res["ok"], true);
            assert_eq!(lock_res["country"], "DE");
            assert_eq!(lock_res["updated"], 1);
            assert_eq!(lock_res["skipped"], 0);

            let Ok(Json(detail)) = get_account_detail(State(state), AxumPath(id)).await else {
                panic!("get_account_detail 应返回 Ok");
            };
            assert_eq!(detail["route"]["country"], "DE");
            assert_eq!(detail["route"]["proxy_source"], "manual_lock");
            assert_eq!(detail["device_profile"]["country_code"], "DE");
            assert_eq!(detail["device_profile"]["timezone"], "Europe/Berlin");
        });
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", db_path.display(), suffix));
        }
    }

    #[test]
    fn build_retry_plan_recovers_recent_pending_otp_immediately_unless_actively_running() {
        let db_path = std::env::temp_dir().join(format!(
            "kestrel-retry-pending-otp-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let store = store::Store::open(&db_path).unwrap();
        store.init().unwrap();
        let now = store::now_ts();

        store
            .upsert_email_pool_import(
                &[
                    import::ParsedEmailPoolImport {
                        line: 1,
                        email: "idle@icloud.com".into(),
                        mailbox_kind: "url".into(),
                        mailbox_ref: "https://mail-api.example.com/show/tok/idle@icloud.com".into(),
                        note: String::new(),
                    },
                    import::ParsedEmailPoolImport {
                        line: 2,
                        email: "busy@icloud.com".into(),
                        mailbox_kind: "url".into(),
                        mailbox_ref: "https://mail-api.example.com/show/tok/busy@icloud.com".into(),
                        note: String::new(),
                    },
                ],
                "g-otp",
                "import",
                false,
                false,
            )
            .unwrap();
        for email in ["idle@icloud.com", "busy@icloud.com"] {
            store
                .save_account(&store::Account {
                    email: email.into(),
                    password: "StrongPassword!123".into(),
                    status: "pending_otp".into(),
                    created_at: now - 30,
                    updated_at: now - 30,
                    ..Default::default()
                })
                .unwrap();
        }
        let run = store::JobRunRow {
            id: "run-otp-1".into(),
            kind: "register".into(),
            mode: "live".into(),
            status: "failed".into(),
            params_json: json!({ "email_pool_group": "g-otp", "skip_phone": true }).to_string(),
            summary_json: json!({ "register_failed": 2 }).to_string(),
            error: String::new(),
            started_at: now - 60,
            finished_at: now - 10,
        };
        let active: std::collections::HashSet<String> = ["busy@icloud.com".to_string()].into();

        // 默认 pending_otp_ttl_secs=0：非活跃的刚失败 pending_otp 立即可恢复，在途活跃项被安全跳过
        let plan = build_retry_plan(&store, &run, 2, 0, now, &active).unwrap();
        assert_eq!(plan.recover_account_ids.len(), 1);
        assert_eq!(plan.skipped_fresh_pending_otp, 1);

        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", db_path.display(), suffix));
        }
    }

    #[test]
    fn proxy_pool_put_get_masks_secrets_preserves_urls_and_shares_swrr_across_requests() {
        let db_path = std::env::temp_dir().join(format!(
            "sentinel-web-proxy-pool-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let mut state = test_state(db_path.clone());
            state.base_cfg.proxy =
                Some("http://mainuser-region-{country}-sid-{sid}:mainsecret@main.example.invalid:3010".into());

            // 1) 通过 PUT /api/config 保存 2 条节点：第 1 条从当前主代理无明文导入（权重 3），第 2 条新增（权重 1）
            let mut settings = HashMap::new();
            settings.insert(
                "proxy_pool".to_string(),
                json!([
                    { "id": "p_main", "label": "主力住宅", "url": IMPORT_CURRENT_MAIN_SENTINEL, "weight": 3, "enabled": true },
                    { "id": "p_alt", "label": "备用住宅", "url": "alt.example.invalid:3020:altuser-region-{country}-sid-{sid}:altsecret", "weight": 1, "enabled": true }
                ]),
            );
            let Ok(Json(put_res)) = put_config(
                State(state.clone()),
                Json(UpdateConfigReq { settings, clear_proxy_keys: vec![] }),
            )
            .await
            else {
                panic!("put_config proxy_pool 应成功");
            };
            assert_eq!(put_res["ok"], true);

            // 2) GET /api/config 必须返回 mode=pool、精确占比且绝不泄露明文凭据
            let Ok(Json(cfg_json)) = get_config(State(state.clone())).await else {
                panic!("get_config 应成功");
            };
            let raw_text = cfg_json.to_string();
            assert!(!raw_text.contains("mainsecret") && !raw_text.contains("altsecret"), "不得向前端暴露代理密码");
            assert!(cfg_json["settings"].get("proxy_pool").is_none(), "settings 不得裸露 proxy_pool");
            assert_eq!(cfg_json["proxy_status"]["mode"], "pool");
            assert_eq!(cfg_json["proxy_status"]["pool"]["active"], true);
            assert_eq!(cfg_json["proxy_status"]["pool"]["total_weight"], 4);
            assert_eq!(cfg_json["proxy_status"]["pool"]["items"][0]["share_pct"], 75.0);
            assert_eq!(cfg_json["proxy_status"]["pool"]["items"][1]["share_pct"], 25.0);
            assert_eq!(cfg_json["defaults"]["proxy_supports_country"], true);

            // 3) 只修改权重（url 留空）必须无损保留原有密文 URL
            let mut patch = HashMap::new();
            patch.insert(
                "proxy_pool".to_string(),
                json!([
                    { "id": "p_main", "label": "主力住宅", "url": "", "weight": 2, "enabled": true },
                    { "id": "p_alt", "label": "备用住宅", "url": "", "weight": 2, "enabled": true }
                ]),
            );
            put_config(
                State(state.clone()),
                Json(UpdateConfigReq { settings: patch, clear_proxy_keys: vec![] }),
            )
            .await
            .expect("留空 url 修改权重应成功");

            // 4) 跨多次 resolve_effective_cfg 共享同一个 SWRR 游标（2:2 交替命中）
            let mut picked_ids = Vec::new();
            for slot in 0..4 {
                let eff = resolve_effective_cfg(&state).unwrap();
                assert!(eff.proxy.is_none(), "池模式生效时应接管单主代理");
                let (url, meta) = eff.proxy_for_account_with_meta(slot).unwrap();
                assert!(!url.contains('{'));
                picked_ids.push(meta.unwrap().id);
            }
            assert_eq!(picked_ids, vec!["p_main", "p_alt", "p_main", "p_alt"]);

            // 5) 清空 proxy_pool 后干净回退单主代理模式
            put_config(
                State(state.clone()),
                Json(UpdateConfigReq {
                    settings: HashMap::new(),
                    clear_proxy_keys: vec!["proxy_pool".to_string()],
                }),
            )
            .await
            .expect("清空 proxy_pool 应成功");
            let Ok(Json(after_clear)) = get_config(State(state.clone())).await else {
                panic!("get_config 应成功");
            };
            assert_eq!(after_clear["proxy_status"]["mode"], "single");
            assert_eq!(after_clear["proxy_status"]["pool"]["active"], false);
        });
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", db_path.display(), suffix));
        }
    }
}

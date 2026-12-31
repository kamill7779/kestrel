//! 无人值守批处理：消耗静态邮箱池里剩余未用邮箱完成注册 + 2FA，并实时流水线推送给
//! `phone-bind` worker。
//!
//! * 注册阶段与接码阶段并发重叠：任一账号注册且 2FA 完成后立即入队接码（去重防重），
//!   不再等全部注册结束才开始接码。
//! * 共享运行期基础设施：单一 SQLite `DbWriter`、持久化 `OfferTracker`、集中式多路复用
//!   `SmsPoller`（读取 `provider_configs` 中按供应商配置的限速参数）、后台周期订单对账协程。
//! * 可选接入 [`runtime::RuntimeHub`]：控制台模式下通过 `TaskReporter` 实时上报每个账号阶段与终态，
//!   CLI 模式传 `None` 保持零额外开销。
//! * 优雅停机（Drain）：收到 `SIGINT` / Unix `SIGTERM` 或外部 `drain_rx` 变 `true` 后，
//!   停止派发新注册与新接码，等待在途任务完成收尾并强制刷新防抖导出产物后退出。

use super::cloudflare_temp;
use super::codex;
use super::export;
use super::orders;
use super::recovery;
use super::runtime::{RuntimeHub, TaskReporter};
use super::sms;
use super::smsbower_gmail;
use super::store::{self, Account, JobRunRow, Store};
use super::{register_once_reported, RegisterConfig, RegistrationOutcome};
use anyhow::Result;
use rand::Rng;
use serde_json::json;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

const RECONCILE_INTERVAL_SECS: u64 = 30;
const POLLER_MIN_SPACING_MS: u64 = 200;
const POLLER_MAX_IN_FLIGHT: usize = 16;
const METRICS_INTERVAL_SECS: u64 = 2;

/// 轻量化进程内错峰发车门控（对齐 Go `admission/gate.go`：`interval_ms + rand(0..=jitter_ms)`）。
///
/// 不持有锁跨 `await`：首位并发任务 0 延迟直接出发，后续并发任务按 `interval + jitter`
/// 自动顺延槽位，避免 30 并发同一毫秒齐射 OpenAI / 代理 / 供应商，且收到 `drain_rx` 立即中断。
#[derive(Clone)]
pub struct StartPacer {
    interval_ms: u64,
    jitter_ms: u64,
    next_slot: Arc<tokio::sync::Mutex<Option<tokio::time::Instant>>>,
}

impl StartPacer {
    pub fn new(interval_ms: u64, jitter_ms: u64) -> Self {
        Self {
            interval_ms: interval_ms.min(60_000),
            jitter_ms: jitter_ms.min(60_000),
            next_slot: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub fn next_spacing_ms(&self) -> u64 {
        if self.interval_ms == 0 && self.jitter_ms == 0 {
            return 0;
        }
        let jitter = if self.jitter_ms == 0 {
            0
        } else {
            rand::thread_rng().gen_range(0..=self.jitter_ms)
        };
        self.interval_ms.saturating_add(jitter)
    }

    /// 申请发车时间槽；返回 `true` 表示可继续执行，`false` 表示等待期间收到了停机信号。
    pub async fn wait(&self, drain_rx: &mut tokio::sync::watch::Receiver<bool>) -> bool {
        if *drain_rx.borrow() {
            return false;
        }
        if self.interval_ms == 0 && self.jitter_ms == 0 {
            return true;
        }
        let wait_until = {
            let mut guard = self.next_slot.lock().await;
            let now = tokio::time::Instant::now();
            let scheduled = match *guard {
                Some(t) if t > now => t,
                _ => now,
            };
            let spacing = self.next_spacing_ms();
            *guard = Some(scheduled + Duration::from_millis(spacing));
            scheduled
        };
        let now = tokio::time::Instant::now();
        if wait_until <= now {
            return true;
        }
        let dur = wait_until.saturating_duration_since(now);
        debug!("[pacer] 启动错峰等待 {}ms（interval={}ms jitter={}ms）", dur.as_millis(), self.interval_ms, self.jitter_ms);
        sleep_interruptible(dur, drain_rx).await
    }
}

/// 可被优雅停机信号立即打断的异步等待；正常睡完返回 `true`，被停机打断返回 `false`。
async fn sleep_interruptible(
    dur: Duration,
    drain_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    if dur.is_zero() {
        return !*drain_rx.borrow();
    }
    if *drain_rx.borrow() {
        return false;
    }
    tokio::select! {
        _ = tokio::time::sleep(dur) => !*drain_rx.borrow(),
        changed = drain_rx.changed() => {
            if changed.is_err() || *drain_rx.borrow() {
                false
            } else {
                true
            }
        }
    }
}

pub fn pick_fission_cooldown_secs(min_secs: u64, max_secs: u64) -> u64 {
    let low = min_secs.min(max_secs).min(300);
    let high = min_secs.max(max_secs).min(300);
    if high == 0 {
        return 0;
    }
    if low == high {
        return low;
    }
    rand::thread_rng().gen_range(low..=high)
}

#[derive(Debug, Clone)]
pub struct BatchOptions {
    pub register_workers: usize,
    pub phone_workers: usize,
    /// 最多尝试消耗多少个剩余邮箱（测试/分批用）；None = 直到邮箱池耗尽。
    pub max_register: Option<usize>,
    /// 只处理已有待绑定账号，不注册新邮箱。
    pub skip_register: bool,
    /// 只执行注册（+2FA），不拉起接码 / OAuth 流水线。
    pub skip_phone: bool,
    /// 导出防抖间隔（秒）；`None` 使用默认 15s。
    pub export_debounce_secs: Option<u64>,
    /// 自定义 Poller 默认间距（ms）；`None` 使用默认 200ms。
    pub poller_min_spacing_ms: Option<u64>,
    /// 自定义 Poller 默认最大并发在途数；`None` 使用默认 16。
    pub poller_max_in_flight: Option<usize>,
    /// 仅针对指定账号 ID 执行 OAuth/接码（为空表示按全部待处理账号）。
    pub target_account_ids: Option<Vec<i64>>,
    /// 仅针对指定分组的账号执行 OAuth/接码（仅在 `skip_register` 时常用）。
    pub target_group: Option<String>,
    /// 仅注册指定的 `email_pool.id` 列表（按序领取，绝不额外消耗其他邮箱）。
    pub target_email_pool_ids: Option<Vec<i64>>,
    /// 仅从指定的 `email_pool` 分组领号注册。
    pub target_email_pool_group: Option<String>,
    /// 使用指定 SMSBower Gmail 供应商配置动态采购并裂变注册（优先级高于邮箱池）。
    pub gmail_provider_id: Option<String>,
    /// 覆盖本次任务的 SMSBower Gmail 裂变子号数（0=1:1，1=1:2，2=1:3）。
    pub gmail_fission_capacity: Option<u8>,
    /// 使用指定 Cloudflare Temp Email 供应商配置动态建箱并持久化写入 `email_pool`。
    pub cloudflare_temp_provider_id: Option<String>,
    /// 数据库邮箱池注册遇到 `@icloud.com` 母号时，是否自动在母号完成后串行分裂 1 个 `+alias` 子号（1:2）。
    pub icloud_fission: bool,
    /// 手动对已注册的 `@icloud.com` 母号 `email_pool.id` 列表执行 1:2 子号分裂（跳过母号注册）。
    pub icloud_fission_root_pool_ids: Option<Vec<i64>>,
}

/// 供控制台把新勾选的账号动态注入当前运行中的 `auto_run` 或 `phone_bind` 共享 `phone_workers` 队列。
///
/// * `in_flight` 仅记录“当前仍在排队或执行中”的邮箱（防重复并发跑同一账号）；
///   一旦该账号执行结束即移除，允许后续在同一长任务周期内再次追加 OAuth。
/// * `pending` 与 `tx` 由同一把互斥锁保护，确保“最后一条完成并关闭通道”与“并发追加新账号”之间无竞态。
#[derive(Default)]
pub struct LivePhoneQueue {
    pub tx: Option<tokio::sync::mpsc::UnboundedSender<(i64, String)>>,
    pub in_flight: HashSet<String>,
    pub pending: usize,
}

impl LivePhoneQueue {
    pub fn is_open(&self) -> bool {
        self.tx.is_some()
    }

    pub fn enqueue(&mut self, id: i64, email: String) -> bool {
        let Some(tx) = self.tx.as_ref() else {
            return false;
        };
        let key = email.trim().to_ascii_lowercase();
        if !self.in_flight.insert(key.clone()) {
            return false;
        }
        if tx.send((id, email)).is_ok() {
            self.pending = self.pending.saturating_add(1);
            true
        } else {
            self.in_flight.remove(&key);
            false
        }
    }

    pub fn mark_done(&mut self, email: &str) {
        let key = email.trim().to_ascii_lowercase();
        self.in_flight.remove(&key);
        self.pending = self.pending.saturating_sub(1);
    }
}

impl Default for BatchOptions {
    fn default() -> Self {
        Self {
            register_workers: 2,
            phone_workers: 2,
            max_register: None,
            skip_register: false,
            skip_phone: false,
            export_debounce_secs: None,
            poller_min_spacing_ms: None,
            poller_max_in_flight: None,
            target_account_ids: None,
            target_group: None,
            target_email_pool_ids: None,
            target_email_pool_group: None,
            gmail_provider_id: None,
            gmail_fission_capacity: None,
            cloudflare_temp_provider_id: None,
            icloud_fission: false,
            icloud_fission_root_pool_ids: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchSummary {
    pub registered: usize,
    pub register_failed: usize,
    pub phone_completed: usize,
    pub phone_failed: usize,
    pub drained: bool,
}

fn classify_error_kind(msg: &str) -> &'static str {
    if msg.contains(super::mailbox::ERR_NO_MAILBOX) {
        return "email_otp_no_mailbox";
    }
    if msg.contains(super::mailbox::ERR_GRAPH_AUTH_FAILED)
        || msg.contains(super::mailbox::ERR_IMAP_AUTH_FAILED)
        || msg.contains(cloudflare_temp::ERR_CFTEMP_AUTH_FAILED)
    {
        return "email_otp_auth_failed";
    }
    if msg.contains(smsbower_gmail::ERR_GMAIL_NO_BALANCE) {
        return "gmail_no_balance";
    }
    if msg.contains(smsbower_gmail::ERR_GMAIL_INVENTORY_EMPTY) {
        return "gmail_inventory_empty";
    }
    if msg.contains(smsbower_gmail::ERR_GMAIL_CODE_EXHAUSTED) {
        return "gmail_code_exhausted";
    }
    if msg.contains(smsbower_gmail::ERR_GMAIL_EXPIRED)
        || msg.contains(smsbower_gmail::ERR_GMAIL_CLOSED)
    {
        return "gmail_expired";
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("rate_limit") || lower.contains("429") || lower.contains("限流") {
        "rate_limited"
    } else if lower.contains("proxy_session_rotated") || lower.contains("出口") {
        "proxy_rotated"
    } else if lower.contains("超时") || lower.contains("timeout") || lower.contains("timed out") {
        "timeout"
    } else if lower.contains("fraud")
        || lower.contains("unsupported")
        || lower.contains("in_use")
        || lower.contains("号码")
    {
        "number_rejected"
    } else if lower.contains("connection")
        || lower.contains("eof")
        || lower.contains("传输失败")
        || lower.contains("http 5")
    {
        "transient"
    } else {
        "permanent"
    }
}

pub(crate) fn is_scoped_email_target(opts: &BatchOptions) -> bool {
    opts.target_email_pool_ids.is_some()
        || opts.icloud_fission_root_pool_ids.is_some()
        || opts
            .gmail_provider_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        || opts
            .cloudflare_temp_provider_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        || opts
            .target_email_pool_group
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
}

/// 仅在无定向邮箱目标的全池注册/流水线模式下，才在注册前后顺带执行串行全局中间态恢复。
/// Cloudflare Temp / SMSBower Gmail / 指定邮箱池分组或 ID / iCloud 手动分裂 / 仅接码任务
/// 均跳过内联全局恢复，避免被历史无关账号的串行 180s 取码轮询卡住启动与收尾。
pub(crate) fn should_run_inline_recovery(cfg: &RegisterConfig, opts: &BatchOptions) -> bool {
    !cfg.dry_run && cfg.enable_2fa && !opts.skip_register && !is_scoped_email_target(opts)
}

fn spawn_drain_listener(tx: tokio::sync::watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    warn!("[auto] 收到 SIGINT，进入优雅停机（Drain）：停止派发新任务，等待在途任务结束");
                }
                _ = async {
                    if let Some(s) = sigterm.as_mut() {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    warn!("[auto] 收到 SIGTERM，进入优雅停机（Drain）：停止派发新任务，等待在途任务结束");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            warn!("[auto] 收到 Ctrl-C，进入优雅停机（Drain）：停止派发新任务，等待在途任务结束");
        }
        let _ = tx.send(true);
    });
}

fn log_export_result(label: &str, result: Option<Result<export::ExportSummary>>) {
    if let Some(res) = result {
        match res {
            Ok(e) => info!(
                "[auto] {label}：旧 2FA 成品 {} 个，手机+OAuth 成品 {} 个 -> {} / {}",
                e.exported,
                e.phone_exported,
                e.phone_lines_path.display(),
                e.phone_json_path.display()
            ),
            Err(err) => warn!("[auto] {label}失败（DB 已落库）：{err:#}"),
        }
    }
}

fn apply_provider_poller_limits(db_path: &Path, poller: &sms::SmsPoller) {
    let Ok(store) = Store::open(db_path) else { return };
    let Ok(configs) = store.list_provider_configs(Some("sms")) else { return };
    for row in configs {
        if !row.enabled {
            continue;
        }
        let Ok(settings) = serde_json::from_str::<serde_json::Value>(&row.settings_json) else {
            continue;
        };
        let endpoint = settings
            .get("endpoint")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| sms::descriptor_for_vendor(&row.vendor_id).map(|d| d.default_endpoint.to_string()))
            .unwrap_or_default();
        if endpoint.is_empty() {
            continue;
        }
        let spacing_ms = settings
            .get("poller_min_spacing_ms")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(POLLER_MIN_SPACING_MS);
        let max_in_flight = settings
            .get("poller_max_in_flight")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(POLLER_MAX_IN_FLIGHT as u64) as usize;
        let key = format!("{}|{}", row.vendor_id, endpoint);
        poller.set_provider_limits(&key, Duration::from_millis(spacing_ms), max_in_flight);
    }
}

/// 待接码/OAuth 账号：支持 `status=registered` 或 `status=imported`。
///
/// * 自动扫描（`target_ids = None`）：跳过已完成 `is_complete()` 的账号以及 `email_otp_missing`，
///   `registered` 账号同时要求本地已有 `access_token`（避免抢跑未完结注册）。
/// * 显式点名（`target_ids = Some(...)`，如控制台「批量 OAuth / 执行 OAuth」）：
///   只要具备 `password + totp_secret` 即可入队，**允许对已完成 OAuth 的账号再次重跑 OAuth**（复用已绑手机号，不新租短信）。
pub fn list_pending_accounts(db_path: &Path) -> Result<Vec<(i64, Account)>> {
    list_pending_accounts_filtered(db_path, None, None)
}

pub fn list_pending_accounts_filtered(
    db_path: &Path,
    target_ids: Option<&[i64]>,
    target_group: Option<&str>,
) -> Result<Vec<(i64, Account)>> {
    let store = Store::open(db_path)?;
    store.init()?;
    let id_filter: Option<HashSet<i64>> = target_ids.map(|s| s.iter().copied().collect());
    let explicit_targets = id_filter.is_some();
    let group_filter = target_group.map(str::trim).filter(|s| !s.is_empty());
    let mut out = Vec::new();
    for (id, account) in store.list_accounts_with_ids_ascending()? {
        if let Some(allowed) = &id_filter {
            if !allowed.contains(&id) {
                continue;
            }
        }
        if let Some(g) = group_filter {
            let meta = store.get_account_meta(&account.email)?;
            if meta.as_ref().map(|m| m.group_name.as_str()).unwrap_or("") != g {
                continue;
            }
        }
        let has_login_creds =
            !account.password.trim().is_empty() && !account.totp_secret.trim().is_empty();
        let eligible = match account.status.as_str() {
            "registered" => {
                has_login_creds && (explicit_targets || !account.access_token.trim().is_empty())
            }
            "imported" => has_login_creds,
            _ => false,
        };
        if !eligible {
            continue;
        }
        let binding = store.get_phone_binding(&account.email)?;
        if !explicit_targets && binding.as_ref().map(|b| b.is_complete()).unwrap_or(false) {
            continue;
        }
        if !explicit_targets
            && binding.as_ref().map(|b| b.status.as_str()) == Some("email_otp_missing")
        {
            continue;
        }
        out.push((id, account));
    }
    Ok(out)
}

/// CLI 默认入口：自动挂接 `SIGINT`/`SIGTERM` 监听，不依赖控制台 `RuntimeHub`。
pub async fn run_auto(cfg: &RegisterConfig, opts: BatchOptions) -> Result<BatchSummary> {
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    spawn_drain_listener(drain_tx);
    run_auto_controlled(cfg, opts, None, drain_rx, None).await
}

/// 可受控制台管理的批处理入口：支持外部 `RuntimeHub`、外部优雅停机 `drain_rx` 与指定 `run_id`。
pub async fn run_auto_controlled(
    cfg: &RegisterConfig,
    opts: BatchOptions,
    hub: Option<RuntimeHub>,
    drain_rx: tokio::sync::watch::Receiver<bool>,
    run_id_override: Option<String>,
) -> Result<BatchSummary> {
    run_auto_controlled_with_hook(cfg, opts, hub, drain_rx, run_id_override, None).await
}

pub async fn run_auto_controlled_with_hook(
    cfg: &RegisterConfig,
    opts: BatchOptions,
    hub: Option<RuntimeHub>,
    mut drain_rx: tokio::sync::watch::Receiver<bool>,
    run_id_override: Option<String>,
    live_hook: Option<Arc<std::sync::Mutex<LivePhoneQueue>>>,
) -> Result<BatchSummary> {
    let mut summary = BatchSummary::default();
    let reg_workers = opts.register_workers.max(1);
    let phone_workers = opts.phone_workers.max(1);
    let run_id = run_id_override.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let mode = if cfg.dry_run { "dry_run" } else { "live" };
    let started_at = store::now_ts();
    let debounce_secs = opts
        .export_debounce_secs
        .unwrap_or(export::DEFAULT_DEBOUNCE_SECS)
        .max(1);

    let mut run_row = JobRunRow {
        id: run_id.clone(),
        kind: if opts.skip_register {
            "phone_bind".to_string()
        } else if opts.skip_phone {
            "register".to_string()
        } else {
            "auto_run".to_string()
        },
        mode: mode.to_string(),
        status: "running".to_string(),
        params_json: json!({
            "register_workers": reg_workers,
            "phone_workers": if opts.skip_phone { 0 } else { phone_workers },
            "max_register": opts.max_register,
            "skip_register": opts.skip_register,
            "skip_phone": opts.skip_phone,
            "email_pool_group": opts.target_email_pool_group.as_deref().unwrap_or(""),
            "email_pool_ids_count": opts.target_email_pool_ids.as_ref().map(|v| v.len()).unwrap_or(0),
            "icloud_fission": opts.icloud_fission,
            "icloud_fission_root_count": opts.icloud_fission_root_pool_ids.as_ref().map(|v| v.len()).unwrap_or(0),
            "gmail_provider_id": opts.gmail_provider_id.as_deref().unwrap_or(""),
            "gmail_fission_capacity": opts.gmail_fission_capacity,
            "cloudflare_temp_provider_id": opts.cloudflare_temp_provider_id.as_deref().unwrap_or(""),
            "proxy_random_country": cfg.proxy_random_country,
            "proxy_countries": cfg.proxy_countries,
            "fp_country": cfg.fp_country,
            "enable_2fa": cfg.enable_2fa,
            "poller_min_spacing_ms": opts.poller_min_spacing_ms.unwrap_or(POLLER_MIN_SPACING_MS),
            "poller_max_in_flight": opts.poller_max_in_flight.unwrap_or(POLLER_MAX_IN_FLIGHT),
        })
        .to_string(),
        summary_json: RuntimeHub::summary_json(0, 0, 0, 0),
        error: String::new(),
        started_at,
        finished_at: 0,
    };
    if let Some(h) = &hub {
        h.start_run(run_row.clone());
    }

    // 启动对账：先接管/关闭上次异常退出的号码订单，以及过期/挂起的 Gmail 激活订单。
    if !cfg.dry_run {
        match orders::reconcile_startup(&cfg.db_path, &cfg.user_agent).await {
            Ok(r) if r.discovered > 0 || r.attempted > 0 => info!(
                "[auto] 启动订单对账：接管 {}，尝试 {}，确认 {}，未决 {}",
                r.discovered, r.attempted, r.confirmed, r.unresolved
            ),
            Ok(_) => {}
            Err(err) => warn!("[auto] 启动订单对账未完成（不阻塞主流程，可运行 reconcile-orders 重试）：{err:#}"),
        }
        let gmail_proxy = smsbower_gmail::resolve_gmail_proxy(
            cfg.sms_proxy.as_deref(),
            cfg.mailbox_proxy.as_deref(),
        );
        match smsbower_gmail::reconcile_orphan_activations(
            &cfg.db_path,
            &cfg.user_agent,
            gmail_proxy.as_deref(),
        )
        .await
        {
            Ok(g) if g.expired > 0 || g.refunded > 0 || g.late_code_preserved > 0 => info!(
                "[auto] 启动 Gmail 订单对账：检查 {}，过期 {}，安全退单 {}，保留迟到码 {}",
                g.checked, g.expired, g.refunded, g.late_code_preserved
            ),
            Ok(_) => {}
            Err(err) => warn!("[auto] 启动 Gmail 订单对账跳过：{err:#}"),
        }
    }

    let inline_recovery_enabled = should_run_inline_recovery(cfg, &opts);

    // 在注册新邮箱前先修复上次留下的 pending_otp/no_token/no_2fa/无TOTP 中间态
    // （仅限无定向邮箱目标的全池模式；Cloudflare Temp / Gmail / 指定分组或 ID / phone_bind 跳过）。
    if inline_recovery_enabled {
        match recovery::recover_incomplete_accounts(cfg).await {
            Ok(r) if r.attempted > 0 => info!(
                "[auto] 启动中间态恢复：尝试 {}，成功转为完整2FA {}，未完成 {}",
                r.attempted, r.registered, r.failed
            ),
            Ok(_) => {}
            Err(err) => warn!("[auto] 中间态恢复跳过：{err:#}"),
        }
    }

    // 共享运行期设施：单 SQLite 写入线程、持久化接码评分器、按配置限速的集中式多路复用 Poller。
    let db_writer = store::DbWriter::open(&cfg.db_path)?;
    let offer_tracker = {
        let store = Store::open(&cfg.db_path)?;
        store.init()?;
        sms::OfferTracker::load_from_store(&store).unwrap_or_else(|err| {
            warn!("[auto] 读取历史接码评分失败（使用空统计继续）：{err:#}");
            sms::OfferTracker::new()
        })
    };
    let poller = sms::SmsPoller::new(
        Duration::from_millis(opts.poller_min_spacing_ms.unwrap_or(POLLER_MIN_SPACING_MS)),
        opts.poller_max_in_flight.unwrap_or(POLLER_MAX_IN_FLIGHT),
    );
    apply_provider_poller_limits(&cfg.db_path, &poller);

    let services = Arc::new(codex::PhoneRuntimeServices {
        db_writer,
        offer_tracker,
        poller: poller.clone(),
        hub: hub.clone(),
    });

    let (bg_stop_tx, mut bg_stop_rx) = tokio::sync::watch::channel(false);
    let reconciler_handle = if !cfg.dry_run {
        Some(tokio::spawn(orders::run_background_reconciler(
            cfg.db_path.clone(),
            cfg.user_agent.clone(),
            Duration::from_secs(RECONCILE_INTERVAL_SECS),
            bg_stop_rx.clone(),
        )))
    } else {
        None
    };

    let metrics_handle = hub.clone().map(|h| {
        let p = poller.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(METRICS_INTERVAL_SECS));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        h.update_metrics(p.queue_depths(), codex::phone_send_gate_remaining_secs());
                    }
                    changed = bg_stop_rx.changed() => {
                        if changed.is_err() || *bg_stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    });

    // 预装已有待绑手机/OAuth 账号，并立刻启动常驻 phone worker（dry_run 或 skip_phone 时跳过付费接码）。
    // 当显式指定 email_pool_ids 或 email_pool_group 启动注册+OAuth 时，仅对本轮新注册成功的账号执行 OAuth，
    // 绝不顺带把库里其他无关未完成账号拉去租号接码。
    let (phone_tx, phone_rx) = tokio::sync::mpsc::unbounded_channel::<(i64, String)>();
    let phone_rx = Arc::new(tokio::sync::Mutex::new(phone_rx));
    let seen_emails = Arc::new(std::sync::Mutex::new(HashSet::<String>::new()));
    let live_queue = live_hook.unwrap_or_else(|| Arc::new(std::sync::Mutex::new(LivePhoneQueue::default())));
    let gmail_provider_id = opts
        .gmail_provider_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let cloudflare_temp_provider_id = opts
        .cloudflare_temp_provider_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let icloud_root_pool_ids = opts.icloud_fission_root_pool_ids.clone().unwrap_or_default();
    let has_icloud_root_ids = opts.icloud_fission_root_pool_ids.is_some();
    let scoped_email_target = is_scoped_email_target(&opts);
    let mut initial_count = 0usize;
    if !cfg.dry_run && !opts.skip_phone {
        let initial_pending = if scoped_email_target {
            Vec::new()
        } else {
            list_pending_accounts_filtered(
                &cfg.db_path,
                opts.target_account_ids.as_deref(),
                opts.target_group.as_deref(),
            )?
        };
        let mut seen = seen_emails.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut q) = live_queue.lock() {
            q.tx = Some(phone_tx.clone());
            for (id, account) in initial_pending {
                let key = account.email.trim().to_ascii_lowercase();
                seen.insert(key);
                if q.enqueue(id, account.email) {
                    initial_count += 1;
                }
            }
        }
    }
    info!(
        "[auto] 实时流水线启动：mode={mode} 预装待绑手机/OAuth {initial_count} 个，register_workers={reg_workers}，phone_workers={}，导出防抖 {debounce_secs}s",
        if opts.skip_phone { 0 } else { phone_workers },
    );

    let reg_pacer = StartPacer::new(
        if cfg.dry_run { 0 } else { cfg.start_interval_ms },
        if cfg.dry_run { 0 } else { cfg.start_jitter_ms },
    );
    let phone_pacer = StartPacer::new(
        if cfg.dry_run { 0 } else { cfg.start_interval_ms },
        if cfg.dry_run { 0 } else { cfg.start_jitter_ms },
    );

    let (phone_done_tx, mut phone_done_rx) =
        tokio::sync::mpsc::unbounded_channel::<(i64, String, Result<codex::CodexRunSummary>)>();
    let mut phone_worker_set = tokio::task::JoinSet::new();
    if !cfg.dry_run && !opts.skip_phone {
        for _ in 0..phone_workers {
            let phone_rx = Arc::clone(&phone_rx);
            let phone_done_tx = phone_done_tx.clone();
            let base_cfg = cfg.clone();
            let services = Arc::clone(&services);
            let mut worker_drain = drain_rx.clone();
            let worker_pacer = phone_pacer.clone();
            let hub_clone = hub.clone();
            let run_id_clone = run_id.clone();
            phone_worker_set.spawn(async move {
                loop {
                    if *worker_drain.borrow() {
                        break;
                    }
                    let next = {
                        let mut rx = phone_rx.lock().await;
                        rx.recv().await
                    };
                    let Some((id, email)) = next else { break };
                    if !worker_pacer.wait(&mut worker_drain).await {
                        break;
                    }
                    let reporter = hub_clone
                        .as_ref()
                        .map(|h| TaskReporter::start(h, &run_id_clone, "phone_bind", &email, "prepare_fp"));
                    let mut c = base_cfg.clone();
                    c.account_index = 10_000usize.saturating_add(id.max(1) as usize);
                    c.proxy_sid_seed = format!("{run_id_clone}:pb");
                    let res = codex::bind_phone_reported(
                        &c,
                        &email,
                        false,
                        Some(&services),
                        reporter.as_ref(),
                    )
                    .await;
                    if let Some(r) = reporter {
                        match &res {
                            Ok(_) => r.finish_ok(),
                            Err(err) => {
                                let msg = format!("{err:#}");
                                r.finish_err(classify_error_kind(&msg), &msg);
                            }
                        }
                    }
                    if phone_done_tx.send((id, email, res)).is_err() {
                        break;
                    }
                }
            });
        }
    }
    drop(phone_done_tx);

    let mut exporter = export::ExportDebouncer::new(&cfg.db_path, Duration::from_secs(debounce_secs));
    let mut draining = *drain_rx.borrow();
    // 每个注册 worker 返回 `(reserved_slots, outcomes)`：常规邮箱池返回 `(1, vec![res])`，
    // SMSBower Gmail 裂变链返回 `(chain_cap, [root, child1, child2])`，链内严格串行，链结束统一入队 OAuth 防串码。
    let mut reg_set: tokio::task::JoinSet<(usize, Vec<Result<RegistrationOutcome>>)> = tokio::task::JoinSet::new();
    let mut reg_done = opts.skip_register;
    let mut phone_tx_opt = if cfg.dry_run || opts.skip_phone { None } else { Some(phone_tx) };
    let mut reg_cfg_opt: Option<RegisterConfig> = None;
    let target_pool_ids = opts.target_email_pool_ids.clone().unwrap_or_default();
    let has_explicit_pool_ids = opts.target_email_pool_ids.is_some();
    let mut budget = 0usize;
    let mut launched = 0usize;
    let mut reserved_accounts = 0usize;
    let mut chains_spawned = 0usize;
    let mut gmail_configured_fission = 0u8;
    let mut slot = cfg.account_index;
    let mut exhausted = false;

    if !opts.skip_register {
        let mut reg_cfg = cfg.clone();
        reg_cfg.count = 1;
        if let Some(pid) = gmail_provider_id.as_ref() {
            reg_cfg.gmail_provider_config_id = Some(pid.clone());
            reg_cfg.gmail_fission_capacity = opts.gmail_fission_capacity;
            if let Ok(gc) = smsbower_gmail::load_config_for_provider(
                &reg_cfg.db_path,
                Some(pid),
                opts.gmail_fission_capacity,
            ) {
                gmail_configured_fission = gc.fission_capacity.min(smsbower_gmail::MAX_FISSION_CAPACITY);
            }
        } else if let Some(pid) = cloudflare_temp_provider_id.as_ref() {
            reg_cfg.cloudflare_temp_provider_config_id = Some(pid.clone());
        } else if let Some(grp) = opts
            .target_email_pool_group
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            reg_cfg.email_pool_group = Some(grp.to_string());
        }
        if !reg_cfg.dry_run {
            if !has_icloud_root_ids {
                reg_cfg.require_live_prerequisites()?;
            }
            if gmail_provider_id.is_none()
                && cloudflare_temp_provider_id.is_none()
                && !has_icloud_root_ids
                && !has_explicit_pool_ids
                && reg_cfg.email_pool_group.is_none()
            {
                if let Some(path) = reg_cfg.email_file.as_ref() {
                    match super::import_email_file_into_db(path, &reg_cfg.db_path, reg_cfg.mail_allow_insecure) {
                        Ok((c, u, s, used)) if c > 0 || u > 0 || used > 0 => info!(
                            "[auto] 已将邮箱文件 {} 导入数据库邮箱池：新增 {c}，更新 {u}，跳过 {s}，迁移 .used {used}",
                            path.display()
                        ),
                        Ok(_) => {}
                        Err(err) => warn!("[auto] 导入邮箱文件 {} 失败：{err:#}", path.display()),
                    }
                }
            }
            if has_icloud_root_ids {
                info!(
                    "[auto] iCloud 手动 1:2 分裂模式：目标已注册母号 {} 个",
                    icloud_root_pool_ids.len()
                );
            } else if gmail_provider_id.is_some() {
                info!(
                    "[auto] 邮箱来源：SMSBower Gmail 动态采购（provider={}，裂变策略 1:{}）",
                    gmail_provider_id.as_deref().unwrap_or(""),
                    1 + gmail_configured_fission
                );
            } else if cloudflare_temp_provider_id.is_some() {
                info!(
                    "[auto] 邮箱来源：Cloudflare Temp 动态邮箱（provider={}，建箱后写入 email_pool 可复用）",
                    cloudflare_temp_provider_id.as_deref().unwrap_or("")
                );
            } else if let Ok(store) = Store::open(&reg_cfg.db_path) {
                if store.init().is_ok() {
                    if let Ok(st) = store.email_pool_stats() {
                        info!(
                            "[auto] 邮箱池起始状态：可用 {} / 总计 {}（已注册 {}，OAuth {}，iCloud 自动分裂={}）",
                            st.available, st.total, st.registered, st.oauth_done, opts.icloud_fission
                        );
                    }
                }
            }
        }
        budget = if has_icloud_root_ids {
            icloud_root_pool_ids.len()
        } else if has_explicit_pool_ids {
            target_pool_ids.len()
        } else {
            opts.max_register.unwrap_or(if reg_cfg.dry_run { 1 } else { usize::MAX })
        };
        slot = reg_cfg.account_index;
        info!(
            "[auto] 注册阶段开始：mode={mode} workers={reg_workers}，max_register={}，2FA={}",
            if budget == usize::MAX { "全部剩余".to_string() } else { budget.to_string() },
            reg_cfg.enable_2fa
        );
        while !draining && reg_set.len() < reg_workers {
            if has_icloud_root_ids {
                if launched >= budget {
                    break;
                }
                let root_pool_id = icloud_root_pool_ids[launched];
                let base_slot = slot;
                slot = slot.saturating_add(4);
                launched += 1;
                let c = reg_cfg.clone();
                let hub_clone = hub.clone();
                let run_id_clone = run_id.clone();
                let mut reg_drain = drain_rx.clone();
                let task_pacer = reg_pacer.clone();
                reg_set.spawn(async move {
                    if !task_pacer.wait(&mut reg_drain).await {
                        return (1, Vec::new());
                    }
                    let root_country = Store::open(&c.db_path)
                        .ok()
                        .and_then(|s| {
                            let _ = s.init();
                            let row = s.get_email_pool_by_id(root_pool_id).ok().flatten()?;
                            if row.account_id > 0 {
                                s.get_account_bound_country(row.account_id).ok().flatten()
                            } else {
                                s.get_account_bound_country_by_email(&row.email).ok().flatten()
                            }
                        });
                    let child_res = run_icloud_child_for_root(
                        c,
                        root_pool_id,
                        root_country,
                        base_slot,
                        false,
                        reg_drain,
                        hub_clone,
                        run_id_clone,
                    )
                    .await;
                    (1, vec![child_res])
                });
            } else if let Some(pid) = gmail_provider_id.clone() {
                if reserved_accounts >= budget || chains_spawned >= budget {
                    break;
                }
                let chain_cap = (1 + usize::from(gmail_configured_fission))
                    .min(budget.saturating_sub(reserved_accounts))
                    .max(1);
                let base_slot = slot;
                slot = slot.saturating_add(chain_cap + 4);
                reserved_accounts = reserved_accounts.saturating_add(chain_cap);
                chains_spawned = chains_spawned.saturating_add(1);
                let c = reg_cfg.clone();
                let hub_clone = hub.clone();
                let run_id_clone = run_id.clone();
                let mut chain_drain = drain_rx.clone();
                let chain_pacer = reg_pacer.clone();
                reg_set.spawn(async move {
                    if !chain_pacer.wait(&mut chain_drain).await {
                        return (chain_cap, Vec::new());
                    }
                    let outcomes = run_gmail_chain(
                        c,
                        pid,
                        chain_cap,
                        base_slot,
                        chain_drain,
                        hub_clone,
                        run_id_clone,
                    )
                    .await;
                    (chain_cap, outcomes)
                });
            } else {
                if launched >= budget {
                    break;
                }
                let mut c = reg_cfg.clone();
                let base_slot = slot;
                c.account_index = base_slot;
                let label = if has_explicit_pool_ids {
                    let pid = target_pool_ids[launched];
                    c.email_pool_id = Some(pid);
                    format!("pool-#{pid}")
                } else {
                    format!("slot-{}", c.account_index + 1)
                };
                let icloud_fission = opts.icloud_fission;
                slot = slot.saturating_add(if icloud_fission { 4 } else { 1 });
                launched += 1;
                let hub_clone = hub.clone();
                let run_id_clone = run_id.clone();
                let mut reg_drain = drain_rx.clone();
                let task_pacer = reg_pacer.clone();
                reg_set.spawn(async move {
                    if !task_pacer.wait(&mut reg_drain).await {
                        return (1, Vec::new());
                    }
                    let outcomes = run_pool_register_unit(
                        c,
                        label,
                        base_slot,
                        icloud_fission,
                        reg_drain,
                        hub_clone,
                        run_id_clone,
                    )
                    .await;
                    (1, outcomes)
                });
            }
        }
        reg_cfg_opt = Some(reg_cfg);
    }

    let mut phone_closed = phone_done_rx.is_closed();
    while !reg_done || !phone_closed {
        if !reg_done && reg_set.is_empty() {
            reg_done = true;
            if let Some(reg_cfg) = reg_cfg_opt.as_ref() {
                if let Ok(store) = Store::open(&reg_cfg.db_path) {
                    if let Ok(st) = store.email_pool_stats() {
                        info!(
                            "[auto] 注册阶段结束：成功 {}，失败尝试 {}，邮箱池已注册 {}/{}（可用 {}），剩余已耗尽={exhausted}，draining={draining}",
                            summary.registered,
                            summary.register_failed,
                            st.registered,
                            st.total,
                            st.available
                        );
                    }
                }
            }
            if !draining && inline_recovery_enabled {
                match recovery::recover_incomplete_accounts(cfg).await {
                    Ok(r) if r.attempted > 0 => info!(
                        "[auto] 注册后中间态恢复：尝试 {}，成功 {}，未完成 {}",
                        r.attempted, r.registered, r.failed
                    ),
                    Ok(_) => {}
                    Err(err) => warn!("[auto] 注册后中间态恢复跳过：{err:#}"),
                }
                if phone_tx_opt.is_some() && !scoped_email_target {
                    if let Ok(new_pending) = list_pending_accounts(&cfg.db_path) {
                        let mut seen = seen_emails.lock().unwrap_or_else(|e| e.into_inner());
                        if let Ok(mut q) = live_queue.lock() {
                            for (id, account) in new_pending {
                                let key = account.email.trim().to_ascii_lowercase();
                                if seen.insert(key) {
                                    let _ = q.enqueue(id, account.email);
                                }
                            }
                        }
                    }
                }
            }
        }
        // 原子检查：当注册已结束且当前所有排队/在途接码都已归零时，才关闭接收通道（避免与并发追加竞态）。
        if reg_done && phone_tx_opt.is_some() {
            if let Ok(mut q) = live_queue.lock() {
                if q.pending == 0 {
                    q.tx = None;
                    phone_tx_opt.take();
                }
            }
        }
        if reg_done && phone_closed {
            break;
        }

        tokio::select! {
            changed = drain_rx.changed(), if !draining => {
                if changed.is_ok() && *drain_rx.borrow() {
                    draining = true;
                    summary.drained = true;
                    if let Ok(mut q) = live_queue.lock() {
                        q.tx = None;
                    }
                    phone_tx_opt.take();
                    run_row.status = "draining".to_string();
                    if let Some(h) = &hub {
                        h.update_run(run_row.clone(), false);
                    }
                }
            }
            joined = reg_set.join_next(), if !reg_set.is_empty() => {
                if let Some(joined) = joined {
                    match joined {
                        Ok((chain_cap, outcomes)) => {
                            let mut chain_ok = 0usize;
                            for item in outcomes {
                                match item {
                                    Ok(outcome) => {
                                        chain_ok += 1;
                                        summary.registered += 1;
                                        if !outcome.dry_run {
                                            exporter.mark_dirty();
                                        }
                                        info!(
                                            "[auto] 注册成功：{} dry_run={} account_id={:?} 2fa={}（累计成功 {}，失败 {}）",
                                            outcome.email,
                                            outcome.dry_run,
                                            outcome.account_id,
                                            outcome.totp_secret.is_some(),
                                            summary.registered,
                                            summary.register_failed
                                        );
                                        if !outcome.dry_run
                                            && !draining
                                            && outcome.totp_secret.is_some()
                                            && outcome.access_token.is_some()
                                        {
                                            if phone_tx_opt.is_some() {
                                                if let Some(id) = outcome.account_id {
                                                    let key = outcome.email.trim().to_ascii_lowercase();
                                                    let fresh = seen_emails
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner())
                                                        .insert(key);
                                                    if fresh {
                                                        if let Ok(mut q) = live_queue.lock() {
                                                            let _ = q.enqueue(id, outcome.email);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        let shown = format!("{err:#}");
                                        if (!has_explicit_pool_ids
                                            && !has_icloud_root_ids
                                            && (shown.contains("邮箱池已用尽")
                                                || shown.contains("数据库邮箱池为空")
                                                || shown.contains("缺少邮箱来源")))
                                            || shown.contains(smsbower_gmail::ERR_GMAIL_NO_BALANCE)
                                            || shown.contains(smsbower_gmail::ERR_GMAIL_INVENTORY_EMPTY)
                                        {
                                            exhausted = true;
                                            warn!("[auto] 邮箱供应已耗尽或余额不足，停止派发新注册：{shown}");
                                        } else if shown.contains(cloudflare_temp::ERR_CFTEMP_AUTH_FAILED) {
                                            summary.register_failed += 1;
                                            exhausted = true;
                                            warn!("[auto] Cloudflare Temp 建箱鉴权失败，停止派发新注册：{shown}");
                                        } else {
                                            summary.register_failed += 1;
                                            warn!("[auto] 本次注册尝试失败：{shown}");
                                        }
                                    }
                                }
                            }
                            if gmail_provider_id.is_some() && !exhausted && !draining && chain_ok < chain_cap {
                                // 归还本条裂变链未产出的预留额度，由后续链补齐至目标数量（受 chains_spawned < budget 硬上限保护）。
                                reserved_accounts = reserved_accounts.saturating_sub(chain_cap - chain_ok);
                            }
                        }
                        Err(join_err) => {
                            summary.register_failed += 1;
                            warn!("[auto] 注册 worker 异常结束：{join_err}");
                        }
                    }
                    run_row.summary_json = RuntimeHub::summary_json(
                        summary.registered,
                        summary.register_failed,
                        summary.phone_completed,
                        summary.phone_failed,
                    );
                    if let Some(h) = &hub {
                        h.update_run(run_row.clone(), false);
                    }
                    if !cfg.dry_run {
                        log_export_result("产物刷新", exporter.maybe_flush());
                    }
                    if let Some(reg_cfg) = reg_cfg_opt.as_ref() {
                        while !draining && !exhausted && reg_set.len() < reg_workers {
                            if has_icloud_root_ids {
                                if launched >= budget {
                                    break;
                                }
                                let root_pool_id = icloud_root_pool_ids[launched];
                                let base_slot = slot;
                                slot = slot.saturating_add(4);
                                launched += 1;
                                let c = reg_cfg.clone();
                                let hub_clone = hub.clone();
                                let run_id_clone = run_id.clone();
                                let mut reg_drain = drain_rx.clone();
                                let task_pacer = reg_pacer.clone();
                                reg_set.spawn(async move {
                                    if !task_pacer.wait(&mut reg_drain).await {
                                        return (1, Vec::new());
                                    }
                                    let root_country = Store::open(&c.db_path)
                                        .ok()
                                        .and_then(|s| {
                                            let _ = s.init();
                                            let row = s.get_email_pool_by_id(root_pool_id).ok().flatten()?;
                                            if row.account_id > 0 {
                                                s.get_account_bound_country(row.account_id).ok().flatten()
                                            } else {
                                                s.get_account_bound_country_by_email(&row.email).ok().flatten()
                                            }
                                        });
                                    let child_res = run_icloud_child_for_root(
                                        c,
                                        root_pool_id,
                                        root_country,
                                        base_slot,
                                        false,
                                        reg_drain,
                                        hub_clone,
                                        run_id_clone,
                                    )
                                    .await;
                                    (1, vec![child_res])
                                });
                            } else if let Some(pid) = gmail_provider_id.clone() {
                                if reserved_accounts >= budget || chains_spawned >= budget {
                                    break;
                                }
                                let chain_cap = (1 + usize::from(gmail_configured_fission))
                                    .min(budget.saturating_sub(reserved_accounts))
                                    .max(1);
                                let base_slot = slot;
                                slot = slot.saturating_add(chain_cap + 4);
                                reserved_accounts = reserved_accounts.saturating_add(chain_cap);
                                chains_spawned = chains_spawned.saturating_add(1);
                                let c = reg_cfg.clone();
                                let hub_clone = hub.clone();
                                let run_id_clone = run_id.clone();
                                let mut chain_drain = drain_rx.clone();
                                let chain_pacer = reg_pacer.clone();
                                reg_set.spawn(async move {
                                    if !chain_pacer.wait(&mut chain_drain).await {
                                        return (chain_cap, Vec::new());
                                    }
                                    let outcomes = run_gmail_chain(
                                        c,
                                        pid,
                                        chain_cap,
                                        base_slot,
                                        chain_drain,
                                        hub_clone,
                                        run_id_clone,
                                    )
                                    .await;
                                    (chain_cap, outcomes)
                                });
                            } else {
                                if launched >= budget {
                                    break;
                                }
                                let mut c = reg_cfg.clone();
                                let base_slot = slot;
                                c.account_index = base_slot;
                                let label = if has_explicit_pool_ids {
                                    let pid = target_pool_ids[launched];
                                    c.email_pool_id = Some(pid);
                                    format!("pool-#{pid}")
                                } else {
                                    format!("slot-{}", c.account_index + 1)
                                };
                                let icloud_fission = opts.icloud_fission;
                                slot = slot.saturating_add(if icloud_fission { 4 } else { 1 });
                                launched += 1;
                                let hub_clone = hub.clone();
                                let run_id_clone = run_id.clone();
                                let mut reg_drain = drain_rx.clone();
                                let task_pacer = reg_pacer.clone();
                                reg_set.spawn(async move {
                                    if !task_pacer.wait(&mut reg_drain).await {
                                        return (1, Vec::new());
                                    }
                                    let outcomes = run_pool_register_unit(
                                        c,
                                        label,
                                        base_slot,
                                        icloud_fission,
                                        reg_drain,
                                        hub_clone,
                                        run_id_clone,
                                    )
                                    .await;
                                    (1, outcomes)
                                });
                            }
                        }
                    }
                }
            }
            maybe_phone = phone_done_rx.recv(), if !phone_closed => {
                match maybe_phone {
                    Some((id, email, res)) => {
                        if let Ok(mut q) = live_queue.lock() {
                            q.mark_done(&email);
                        }
                        match res {
                            Ok(done) => {
                                summary.phone_completed += 1;
                                exporter.mark_dirty();
                                let ok_label = if done.reused_existing_phone {
                                    "OAuth 刷新成功（免短信，复用原手机）"
                                } else {
                                    "手机绑定成功"
                                };
                                info!(
                                    "[auto] {ok_label}：id={} email={} phone={} provider={}（累计手机成功 {}，失败 {}）",
                                    id,
                                    done.email,
                                    sms::mask_phone(done.phone_number.as_deref().unwrap_or("")),
                                    done.provider.as_deref().unwrap_or("?"),
                                    summary.phone_completed,
                                    summary.phone_failed
                                );
                                log_export_result("手机成品刷新", exporter.maybe_flush());
                            }
                            Err(err) => {
                                summary.phone_failed += 1;
                                warn!("[auto] 账号 id={id} email={email} 本轮绑定失败（后续服务重启/下一轮会再试）：{err:#}");
                            }
                        }
                    }
                    None => {
                        phone_closed = true;
                    }
                }
                run_row.summary_json = RuntimeHub::summary_json(
                    summary.registered,
                    summary.register_failed,
                    summary.phone_completed,
                    summary.phone_failed,
                );
                if let Some(h) = &hub {
                    h.update_run(run_row.clone(), false);
                }
            }
        }
    }

    while let Some(joined) = phone_worker_set.join_next().await {
        if let Err(err) = joined {
            warn!("[auto] 接码 worker 异常结束：{err}");
        }
    }
    if !cfg.dry_run {
        log_export_result("收尾产物刷新", exporter.flush_if_dirty());
    }
    let _ = bg_stop_tx.send(true);
    if let Some(h) = reconciler_handle {
        let _ = h.await;
    }
    if let Some(h) = metrics_handle {
        let _ = h.await;
    }

    run_row.status = if draining { "stopped".to_string() } else { "completed".to_string() };
    run_row.finished_at = store::now_ts();
    run_row.summary_json = RuntimeHub::summary_json(
        summary.registered,
        summary.register_failed,
        summary.phone_completed,
        summary.phone_failed,
    );
    if let Some(h) = &hub {
        h.update_run(run_row, true);
    }

    info!(
        "[auto] 流水线结束：注册成功 {} / 失败 {}，手机成功 {} / 失败 {}（draining={draining}）",
        summary.registered, summary.register_failed, summary.phone_completed, summary.phone_failed
    );
    Ok(summary)
}

/// 单张 SMSBower Gmail 订单的完整串行生命周期：
/// 1. 母号（root）先注册（warmup 通过后才采购 Gmail）；若采购后未收码即失败则换出口重试 1 次，仍未收码则安全退单（`setStatus=2`）；
/// 2. 母号成功（且 2FA 完备）后，在剩余 TTL 与 3 次总验证码窗口内串行推进（`setStatus=5`）注册 1..=2 个 `+alias` 子号；
/// 3. 每个子号强制使用独立 `{sid}` 出口与全新设备指纹，防关联；若子号未消耗验证码即失败，直接复用当前打开窗口换新 `+alias` 重试（不发 `setStatus=5`）；
/// 4. 链结束后所有成功账号统一返回并入队 OAuth，杜绝母号 OAuth 二验与子号注册抢占同一收件箱。
async fn run_gmail_chain(
    base_cfg: RegisterConfig,
    gmail_provider_id: String,
    max_chain_accounts: usize,
    base_slot: usize,
    mut drain_rx: tokio::sync::watch::Receiver<bool>,
    hub: Option<RuntimeHub>,
    run_id: String,
) -> Vec<Result<RegistrationOutcome>> {
    let gmail_cfg = match smsbower_gmail::load_config_for_provider(
        &base_cfg.db_path,
        Some(&gmail_provider_id),
        base_cfg.gmail_fission_capacity,
    ) {
        Ok(c) => c,
        Err(err) => return vec![Err(err)],
    };
    let effective_fission = gmail_cfg
        .fission_capacity
        .min(smsbower_gmail::MAX_FISSION_CAPACITY)
        .min(max_chain_accounts.saturating_sub(1) as u8);
    let gmail_proxy = smsbower_gmail::resolve_gmail_proxy(
        base_cfg.sms_proxy.as_deref(),
        base_cfg.mailbox_proxy.as_deref(),
    );
    let gmail_client = match smsbower_gmail::GmailMailClient::build(
        gmail_cfg.clone(),
        &base_cfg.user_agent,
        gmail_proxy.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => return vec![Err(err)],
    };

    let mut outcomes: Vec<Result<RegistrationOutcome>> = Vec::new();
    let acquired_row_id = Arc::new(AtomicI64::new(0));
    let mut root_cfg = base_cfg.clone();
    root_cfg.account_index = base_slot;
    root_cfg.gmail_provider_config_id = Some(gmail_provider_id.clone());
    root_cfg.gmail_fission_capacity = Some(effective_fission);
    root_cfg.gmail_acquired_row_id = Some(Arc::clone(&acquired_row_id));
    let root_label = format!("gmail-root-{}", base_slot + 1);
    let root_reporter = hub
        .as_ref()
        .map(|h| TaskReporter::start(h, &run_id, "register", &root_label, "prepare_fp"));
    let mut root_res = register_once_reported(&root_cfg, root_reporter.as_ref()).await;
    if let Some(r) = root_reporter {
        match &root_res {
            Ok(_) => r.finish_ok(),
            Err(err) => {
                let msg = format!("{err:#}");
                r.finish_err(classify_error_kind(&msg), &msg);
            }
        }
    }

    // 母号失败但已经购得订单且尚未收码：换新 {sid} + 新指纹复用同一根邮箱重试 1 次；仍未收码则立即安全退单。
    if root_res.is_err() {
        let row_id = acquired_row_id.load(Ordering::SeqCst);
        if row_id > 0 {
            let err_text = root_res.as_ref().err().map(|e| format!("{e:#}")).unwrap_or_default();
            let maybe_row = Store::open(&base_cfg.db_path)
                .ok()
                .and_then(|s| s.get_gmail_activation(row_id).ok().flatten());
            if let Some(row) = maybe_row {
                let receipts = smsbower_gmail::parse_receipts(&row.used_codes_json);
                let remaining = row.expires_at - store::now_ts();
                let is_existing = err_text.contains("已有账号")
                    || err_text.to_ascii_lowercase().contains("user_exists");
                if receipts.is_empty()
                    && row.status == "active"
                    && remaining > 90
                    && !*drain_rx.borrow()
                    && !is_existing
                {
                    if super::is_explicit_openai_http_403(&err_text) {
                        warn!(
                            "[gmail] 母号 {} 命中 OpenAI HTTP 403 且尚未收码，5s 后切换三要素环境（新代理 sid + 新设备指纹 + 全新会话）复用原订单 row_id={row_id}",
                            row.root_email
                        );
                        if !sleep_interruptible(Duration::from_secs(5), &mut drain_rx).await {
                            let _ = smsbower_gmail::safe_refund_if_unused(
                                &gmail_client,
                                &base_cfg.db_path,
                                row_id,
                                "root_drained",
                            )
                            .await;
                            outcomes.push(Err(root_res.unwrap_err()));
                            return outcomes;
                        }
                    } else {
                        warn!(
                            "[gmail] 母号 {} 尚未收码即失败，换新三要素环境复用原订单 row_id={row_id} 重试 1 次",
                            row.root_email
                        );
                    }
                    let mut retry_cfg = base_cfg.clone();
                    retry_cfg.account_index = base_slot.saturating_add(1);
                    retry_cfg.proxy_sid_seed = format!("{}:gr1", base_cfg.proxy_sid_seed);
                    retry_cfg.fingerprint = None;
                    retry_cfg.fp_country = None;
                    retry_cfg.exit_preflight = None;
                    retry_cfg.preassigned_mailbox = Some((
                        row.root_email.clone(),
                        "smsbower_gmail".to_string(),
                        row_id.to_string(),
                    ));
                    retry_cfg.gmail_provider_config_id = None;
                    retry_cfg.gmail_acquired_row_id = None;
                    let retry_reporter = hub.as_ref().map(|h| {
                        TaskReporter::start(h, &run_id, "register", &row.root_email, "prepare_fp")
                    });
                    root_res = register_once_reported(&retry_cfg, retry_reporter.as_ref()).await;
                    if let Some(r) = retry_reporter {
                        match &root_res {
                            Ok(_) => r.finish_ok(),
                            Err(err) => {
                                let msg = format!("{err:#}");
                                r.finish_err(classify_error_kind(&msg), &msg);
                            }
                        }
                    }
                }
            }
            if root_res.is_err() {
                // 铁律内聚于 safe_refund_if_unused：已收码或复核见迟到码绝不发 setStatus=2。
                if let Err(refund_err) = smsbower_gmail::safe_refund_if_unused(
                    &gmail_client,
                    &base_cfg.db_path,
                    row_id,
                    "root_register_failed",
                )
                .await
                {
                    warn!("[gmail] 母号失败后安全退单 row_id={row_id} 异常（后台对账会兜底）: {refund_err:#}");
                }
            }
        }
    }

    let root_outcome = match root_res {
        Ok(o) => o,
        Err(err) => {
            outcomes.push(Err(err));
            return outcomes;
        }
    };
    let row_id = root_outcome.gmail_activation_row_id.unwrap_or_else(|| acquired_row_id.load(Ordering::SeqCst));
    let root_ready_for_fission = !root_outcome.dry_run
        && effective_fission > 0
        && row_id > 0
        && (!base_cfg.enable_2fa || root_outcome.totp_secret.is_some());
    outcomes.push(Ok(root_outcome));
    if !root_ready_for_fission {
        return outcomes;
    }

    // 串行裂变 1..=4 个 `+alias` 子号（最多 1:5，总验证码窗口最多 5 次；遇供应商上限自动优雅收束）。
    let mut children_done = 0u8;
    let mut consecutive_create_account_rejects = 0u8;
    let max_child_attempts = usize::from(effective_fission) * 2 + 1;
    for attempt_idx in 0..max_child_attempts {
        if children_done >= effective_fission || *drain_rx.borrow() {
            break;
        }
        // 同根 Gmail 裂变相邻号之间插入随机冷却，拉散建号节奏（受剩余 TTL 与优雅停机约束）。
        let cooldown_secs = pick_fission_cooldown_secs(
            base_cfg.gmail_fission_cooldown_min_secs,
            base_cfg.gmail_fission_cooldown_max_secs,
        );
        if cooldown_secs > 0 {
            let safe_remaining = Store::open(&base_cfg.db_path)
                .ok()
                .and_then(|s| s.get_gmail_activation(row_id).ok().flatten())
                .map(|r| (r.expires_at - store::now_ts()).max(0) as u64)
                .unwrap_or(0);
            if safe_remaining > gmail_cfg.min_remaining_secs.saturating_add(cooldown_secs) {
                info!(
                    "[gmail] 订单 row_id={row_id} 裂变随机冷却 {cooldown_secs}s 后启动下一子号（已完成 {children_done}/{effective_fission}）"
                );
                if !sleep_interruptible(Duration::from_secs(cooldown_secs), &mut drain_rx).await {
                    break;
                }
            }
        }
        let row = match Store::open(&base_cfg.db_path).and_then(|s| s.get_gmail_activation(row_id)) {
            Ok(Some(r)) => r,
            _ => break,
        };
        let now = store::now_ts();
        if row.status != "active" || now >= row.expires_at {
            info!("[gmail] 订单 row_id={row_id} 已过期或关闭，停止裂变（已完成子号 {children_done}/{effective_fission}）");
            break;
        }
        let remaining_secs = (row.expires_at - now) as u64;
        if remaining_secs < gmail_cfg.min_remaining_secs {
            info!(
                "[gmail] 订单 row_id={row_id} 剩余有效期 {remaining_secs}s < 阈值 {}s，安全停止裂变",
                gmail_cfg.min_remaining_secs
            );
            break;
        }
        let receipts_before = smsbower_gmail::parse_receipts(&row.used_codes_json);
        let max_windows = usize::from(row.max_code_windows.clamp(1, smsbower_gmail::MAX_CODE_WINDOWS));
        if receipts_before.len() >= max_windows {
            info!(
                "[gmail] 订单 row_id={row_id} 验证码窗口已用尽 ({}/{})，停止裂变",
                receipts_before.len(),
                max_windows
            );
            break;
        }

        match smsbower_gmail::advance_window_if_needed(&gmail_client, &base_cfg.db_path, row_id).await {
            Ok(smsbower_gmail::AdvanceOutcome::AlreadyOpen(w)) => {
                info!("[gmail] 订单 row_id={row_id} 复用当前未消费窗口 #{w}（跳过 setStatus=5）");
            }
            Ok(smsbower_gmail::AdvanceOutcome::Advanced(w)) => {
                info!("[gmail] 订单 row_id={row_id} 已推进到窗口 #{w}，开始注册子号 {}/{}", children_done + 1, effective_fission);
            }
            Ok(smsbower_gmail::AdvanceOutcome::Exhausted(reason)) => {
                info!("[gmail] 订单 row_id={row_id} 停止裂变：{reason}");
                break;
            }
            Err(err) => {
                warn!("[gmail] 订单 row_id={row_id} 推进窗口失败，停止继续裂变：{err:#}");
                break;
            }
        }

        let alias_email = match Store::open(&base_cfg.db_path).and_then(|s| {
            s.init()?;
            smsbower_gmail::generate_unique_alias(&s, &row.root_email)
        }) {
            Ok(a) => a,
            Err(err) => {
                warn!("[gmail] 生成唯一 +alias 失败：{err:#}");
                break;
            }
        };

        let mut child_cfg = base_cfg.clone();
        child_cfg.account_index = base_slot.saturating_add(2 + attempt_idx);
        child_cfg.proxy_sid_seed = format!(
            "{}:gc{}:a{}",
            base_cfg.proxy_sid_seed,
            children_done + 1,
            attempt_idx + 1
        );
        child_cfg.fingerprint = None;
        child_cfg.fp_country = None;
        child_cfg.exit_preflight = None;
        child_cfg.preassigned_mailbox = Some((
            alias_email.clone(),
            "smsbower_gmail".to_string(),
            row_id.to_string(),
        ));
        child_cfg.gmail_provider_config_id = None;
        child_cfg.gmail_acquired_row_id = None;

        let child_reporter = hub
            .as_ref()
            .map(|h| TaskReporter::start(h, &run_id, "register", &alias_email, "prepare_fp"));
        let child_res = register_once_reported(&child_cfg, child_reporter.as_ref()).await;
        if let Some(r) = child_reporter {
            match &child_res {
                Ok(_) => r.finish_ok(),
                Err(err) => {
                    let msg = format!("{err:#}");
                    r.finish_err(classify_error_kind(&msg), &msg);
                }
            }
        }
        match child_res {
            Ok(child_outcome) => {
                children_done = children_done.saturating_add(1);
                consecutive_create_account_rejects = 0;
                if let Ok(store) = Store::open(&base_cfg.db_path) {
                    let _ = store.increment_gmail_children_done(row_id);
                }
                info!(
                    "[gmail] 子号裂变成功：{}（row_id={row_id}，子号进度 {children_done}/{effective_fission}）",
                    child_outcome.email
                );
                outcomes.push(Ok(child_outcome));
            }
            Err(err) => {
                let err_text = format!("{err:#}");
                let codes_after = Store::open(&base_cfg.db_path)
                    .ok()
                    .and_then(|s| s.get_gmail_activation(row_id).ok().flatten())
                    .map(|r| smsbower_gmail::parse_receipts(&r.used_codes_json).len())
                    .unwrap_or(receipts_before.len());
                if codes_after == receipts_before.len() {
                    if super::is_explicit_openai_http_403(&err_text) {
                        warn!(
                            "[gmail] 子号 {alias_email} 收码前命中 OpenAI HTTP 403，5s 后切换三要素环境（新代理 sid + 新指纹 + 全新会话）复用同一窗口：{err_text}"
                        );
                        let _ = sleep_interruptible(Duration::from_secs(5), &mut drain_rx).await;
                    } else {
                        warn!(
                            "[gmail] 子号 {alias_email} 在收码前失败，未消耗验证码窗口；下一轮将换新 +alias 与新三要素环境复用同一窗口：{err_text}"
                        );
                    }
                } else {
                    warn!(
                        "[gmail] 子号 {alias_email} 收码后失败（已用窗口 {codes_after}/{max_windows}）：{err_text}"
                    );
                    if err_text.contains("create_account 失败: HTTP 4") {
                        consecutive_create_account_rejects = consecutive_create_account_rejects.saturating_add(1);
                        if consecutive_create_account_rejects >= 2 {
                            warn!(
                                "[gmail] 订单 row_id={row_id} 连续 2 个子号在 create_account 被 OpenAI 4xx 拒绝，提前结束本链裂变（节省剩余窗口）"
                            );
                            outcomes.push(Err(err));
                            break;
                        }
                    }
                }
                outcomes.push(Err(err));
            }
        }
    }
    outcomes
}

/// 单个数据库邮箱池注册单元：完成母号注册；若开启 `icloud_fission` 且母号为原始 `@icloud.com` URL 邮箱，
/// 随即冷却并串行执行 1:2 子号分裂（母子号严禁并发，各自隔离出口国家、代理 `{sid}`、设备指纹与 HTTP 会话）。
async fn run_pool_register_unit(
    cfg: RegisterConfig,
    label: String,
    base_slot: usize,
    icloud_fission: bool,
    drain_rx: tokio::sync::watch::Receiver<bool>,
    hub: Option<RuntimeHub>,
    run_id: String,
) -> Vec<Result<RegistrationOutcome>> {
    let reporter = hub
        .as_ref()
        .map(|h| TaskReporter::start(h, &run_id, "register", &label, "prepare_fp"));
    let root_res = register_once_reported(&cfg, reporter.as_ref()).await;
    if let Some(r) = reporter {
        match &root_res {
            Ok(_) => r.finish_ok(),
            Err(err) => {
                let msg = format!("{err:#}");
                if msg.contains("邮箱池已用尽") || msg.contains("数据库邮箱池为空") || msg.contains("缺少邮箱来源") {
                    r.finish_cancelled("邮箱池已用尽");
                } else {
                    r.finish_err(classify_error_kind(&msg), &msg);
                }
            }
        }
    }
    let root_outcome = match root_res {
        Ok(o) => o,
        Err(err) => return vec![Err(err)],
    };

    let should_split = icloud_fission
        && !root_outcome.dry_run
        && !*drain_rx.borrow()
        && (!cfg.enable_2fa || root_outcome.totp_secret.is_some())
        && store::is_icloud_root_email(&root_outcome.email);
    if !should_split {
        return vec![Ok(root_outcome)];
    }

    let root_pool_row = Store::open(&cfg.db_path)
        .ok()
        .and_then(|s| {
            let _ = s.init();
            s.get_email_pool_row(&root_outcome.email).ok().flatten()
        });
    let Some(root_row) = root_pool_row.filter(|r| {
        r.parent_email_id == 0
            && r.mailbox_kind == "url"
            && !r.mailbox_ref.trim().is_empty()
            && r.status == "registered"
            && r.fission_children == 0
    }) else {
        return vec![Ok(root_outcome)];
    };

    let root_country = root_outcome.exit_country.clone().or_else(|| {
        root_outcome.account_id.and_then(|aid| {
            Store::open(&cfg.db_path)
                .ok()
                .and_then(|s| s.get_account_bound_country(aid).ok().flatten())
        })
    });
    let child_res = run_icloud_child_for_root(
        cfg,
        root_row.id,
        root_country,
        base_slot,
        true,
        drain_rx,
        hub,
        run_id,
    )
    .await;
    vec![Ok(root_outcome), child_res]
}

/// 对指定的已注册 `@icloud.com` 母号执行受控 1:2 子号分裂（最多 1 个子号）。
///
/// * 建号前失败（warmup / 代理 403 / 出口门禁拒绝，未生成 `accounts` 行）：回滚删除未用占位行，
///   切换全新 `+tag`、新 `{sid}`、新指纹与会话最多重试 1 次；
/// * 已生成 `accounts` 行后失败（OTP / create_account / 2FA）：保留占位行标 `failed`，不再重裂第二子号。
#[allow(clippy::too_many_arguments)]
async fn run_icloud_child_for_root(
    base_cfg: RegisterConfig,
    root_pool_id: i64,
    root_country: Option<String>,
    base_slot: usize,
    apply_initial_cooldown: bool,
    mut drain_rx: tokio::sync::watch::Receiver<bool>,
    hub: Option<RuntimeHub>,
    run_id: String,
) -> Result<RegistrationOutcome> {
    if apply_initial_cooldown {
        let cooldown_secs = pick_fission_cooldown_secs(
            base_cfg.gmail_fission_cooldown_min_secs,
            base_cfg.gmail_fission_cooldown_max_secs,
        );
        if cooldown_secs > 0 {
            info!(
                "[icloud] 母号 pool_id={root_pool_id} 注册完成，冷却 {cooldown_secs}s 后分裂 1:2 子号"
            );
            if !sleep_interruptible(Duration::from_secs(cooldown_secs), &mut drain_rx).await {
                anyhow::bail!("收到优雅停机信号，已取消母号 pool_id={root_pool_id} 的 1:2 子号分裂");
            }
        }
    }

    const MAX_ATTEMPTS: usize = 2;
    for attempt_idx in 0..MAX_ATTEMPTS {
        if *drain_rx.borrow() {
            anyhow::bail!("收到优雅停机信号，停止 iCloud 分裂（root pool_id={root_pool_id}）");
        }
        let child_row = {
            let store = Store::open(&base_cfg.db_path)?;
            store.init()?;
            store.create_icloud_fission_child(root_pool_id, store::now_ts())?
        };
        let mut child_cfg = base_cfg.clone();
        child_cfg.account_index = base_slot.saturating_add(100 + attempt_idx);
        child_cfg.proxy_sid_seed = format!(
            "{}:ic1:r{root_pool_id}:a{}",
            base_cfg.proxy_sid_seed,
            attempt_idx + 1
        );
        child_cfg.fingerprint = None;
        child_cfg.fp_country = None;
        child_cfg.exclude_country = root_country.clone();
        child_cfg.exit_preflight = None;
        child_cfg.email_pool_id = None;
        child_cfg.email_pool_group = None;
        child_cfg.gmail_provider_config_id = None;
        child_cfg.gmail_acquired_row_id = None;
        child_cfg.preassigned_mailbox = Some((
            child_row.email.clone(),
            "url".to_string(),
            child_row.mailbox_ref.clone(),
        ));

        info!(
            "[icloud] 开始分裂子号 {}（母号 pool_id={root_pool_id}，尝试 {}/{MAX_ATTEMPTS}，避开国家={:?}）",
            child_row.email,
            attempt_idx + 1,
            root_country
        );
        let child_reporter = hub
            .as_ref()
            .map(|h| TaskReporter::start(h, &run_id, "register", &child_row.email, "prepare_fp"));
        let res = register_once_reported(&child_cfg, child_reporter.as_ref()).await;
        if let Some(r) = child_reporter {
            match &res {
                Ok(_) => r.finish_ok(),
                Err(err) => {
                    let msg = format!("{err:#}");
                    r.finish_err(classify_error_kind(&msg), &msg);
                }
            }
        }

        match res {
            Ok(outcome) => {
                if let Ok(store) = Store::open(&base_cfg.db_path) {
                    let _ = store.mark_email_pool_registered(
                        &outcome.email,
                        outcome.account_id.unwrap_or(0),
                        "",
                        store::now_ts(),
                    );
                }
                info!(
                    "[icloud] 1:2 子号分裂成功：{}（母号 pool_id={root_pool_id}，account_id={:?}，出口国家={:?}）",
                    outcome.email, outcome.account_id, outcome.exit_country
                );
                return Ok(outcome);
            }
            Err(err) => {
                let err_text = format!("{err:#}");
                let rolled_back = Store::open(&base_cfg.db_path)
                    .ok()
                    .and_then(|s| s.rollback_unused_icloud_fission_child(child_row.id).ok())
                    .unwrap_or(false);
                if rolled_back {
                    if attempt_idx + 1 < MAX_ATTEMPTS && !*drain_rx.borrow() {
                        let wait = if super::is_explicit_openai_http_403(&err_text) { 5 } else { 2 };
                        warn!(
                            "[icloud] 子号 {} 建号前失败（未占号，已回滚占位），{wait}s 后换新 +alias 与三要素环境重试：{err_text}",
                            child_row.email
                        );
                        let _ = sleep_interruptible(Duration::from_secs(wait), &mut drain_rx).await;
                        continue;
                    }
                    warn!(
                        "[icloud] 子号 {} 建号前失败且已达重试上限（已回滚占位，母号保留可分裂状态）：{err_text}",
                        child_row.email
                    );
                    return Err(err);
                }
                if let Ok(store) = Store::open(&base_cfg.db_path) {
                    let _ = store.mark_email_pool_failed(&child_row.email, &err_text, store::now_ts());
                }
                warn!(
                    "[icloud] 子号 {} 建号后失败（已锁定 1:2 名额，可在中间态恢复）：{err_text}",
                    child_row.email
                );
                return Err(err);
            }
        }
    }
    anyhow::bail!("iCloud 1:2 子号分裂未完成（root pool_id={root_pool_id}）")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live_cfg() -> RegisterConfig {
        let mut cfg = RegisterConfig::default();
        cfg.dry_run = false;
        cfg.enable_2fa = true;
        cfg
    }

    #[test]
    fn inline_recovery_is_skipped_for_cloudflare_temp_and_other_scoped_runs() {
        let cfg = live_cfg();

        // 全池无定向目标时保留内联恢复。
        let unscoped = BatchOptions::default();
        assert!(!is_scoped_email_target(&unscoped));
        assert!(should_run_inline_recovery(&cfg, &unscoped));

        // 空白占位字符串不算定向目标。
        let blank_strings = BatchOptions {
            cloudflare_temp_provider_id: Some("   ".into()),
            gmail_provider_id: Some("".into()),
            target_email_pool_group: Some(" \t ".into()),
            ..Default::default()
        };
        assert!(!is_scoped_email_target(&blank_strings));
        assert!(should_run_inline_recovery(&cfg, &blank_strings));

        // Cloudflare Temp / SMSBower Gmail / 分组 / 指定 pool_ids / iCloud 手动分裂 / phone_bind 均不得被全局恢复阻塞。
        let cf_opts = BatchOptions {
            cloudflare_temp_provider_id: Some("cloudflare-temp-default".into()),
            ..Default::default()
        };
        assert!(is_scoped_email_target(&cf_opts));
        assert!(!should_run_inline_recovery(&cfg, &cf_opts));

        let gmail_opts = BatchOptions {
            gmail_provider_id: Some("smsbower-gmail-1".into()),
            ..Default::default()
        };
        assert!(is_scoped_email_target(&gmail_opts));
        assert!(!should_run_inline_recovery(&cfg, &gmail_opts));

        let group_opts = BatchOptions {
            target_email_pool_group: Some("12-26-3".into()),
            ..Default::default()
        };
        assert!(is_scoped_email_target(&group_opts));
        assert!(!should_run_inline_recovery(&cfg, &group_opts));

        let pool_ids_opts = BatchOptions {
            target_email_pool_ids: Some(vec![1, 2]),
            ..Default::default()
        };
        assert!(is_scoped_email_target(&pool_ids_opts));
        assert!(!should_run_inline_recovery(&cfg, &pool_ids_opts));

        let icloud_root_opts = BatchOptions {
            icloud_fission_root_pool_ids: Some(vec![10]),
            ..Default::default()
        };
        assert!(is_scoped_email_target(&icloud_root_opts));
        assert!(!should_run_inline_recovery(&cfg, &icloud_root_opts));

        let phone_bind_opts = BatchOptions {
            skip_register: true,
            ..Default::default()
        };
        assert!(!should_run_inline_recovery(&cfg, &phone_bind_opts));

        let mut dry_cfg = live_cfg();
        dry_cfg.dry_run = true;
        assert!(!should_run_inline_recovery(&dry_cfg, &unscoped));

        let mut no_2fa_cfg = live_cfg();
        no_2fa_cfg.enable_2fa = false;
        assert!(!should_run_inline_recovery(&no_2fa_cfg, &unscoped));
    }

    #[test]
    fn classify_error_kind_recognizes_cloudflare_temp_auth_failure() {
        assert_eq!(
            classify_error_kind("CFTEMP_AUTH_FAILED: Cloudflare Temp 创建邮箱鉴权失败 HTTP 401"),
            "email_otp_auth_failed"
        );
    }
}

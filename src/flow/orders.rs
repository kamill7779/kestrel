//! 号码订单最终动作的持久化与启动对账。
//!
//! SMS-Activate handler 协议在收到码后必须 `setStatus(6)` 完成，未交付号用 `setStatus(8)` 取消。
//! 旧实现只在内存里 `let _ = ...`，若进程在拿到号码后崩溃、或取消/完成响应丢失，订单可能
//! 悬空。本模块在调用远端前先把意图写入 SQLite `phone_order_actions`，确认后标 done；
//! 失败保留 pending（指数级退避，8 次未确认转 needs_review），下次 `auto-run`/`reconcile-orders`
//! 先对账。只有最终动作，不改变已成功的 OAuth/导出逻辑。

use super::http;
use super::sms::{self, SmsActivation, SmsConfig, SmsVendor};
use super::store::{self, PhoneOrderAction, Store};
use anyhow::{bail, Context, Result};
use std::path::Path;
use tracing::{info, warn};

/// 第1次失败后等5s、第2次15s…；实际等待在每次记录结果时写入 DB。
const RETRY_DELAYS_SECS: [i64; 7] = [5, 15, 45, 120, 300, 600, 900];

pub fn retry_delay_secs(attempts_done: i64) -> i64 {
    let idx = attempts_done.max(0) as usize;
    RETRY_DELAYS_SECS[idx.min(RETRY_DELAYS_SECS.len() - 1)]
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrderReconcileSummary {
    pub discovered: usize,
    pub attempted: usize,
    pub confirmed: usize,
    pub unresolved: usize,
}

#[derive(Debug)]
enum Settle {
    Confirmed(String),
    Deferred { wait_secs: i64, detail: String },
    Pending(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOutcome {
    Confirmed,
    CodeArrived(String),
    Deferred,
    Unconfirmed,
}

const MAX_EARLY_CANCEL_DEFERRALS: i64 = 2;

fn activation_of(action: &PhoneOrderAction) -> SmsActivation {
    SmsActivation {
        provider: action.provider.clone(),
        activation_id: action.activation_id.clone(),
        quoted_price_micros: action.quoted_price_micros,
        ..Default::default()
    }
}

fn clipped(s: &str) -> String {
    s.chars().take(180).collect::<String>().replace(['\n', '\r'], " ")
}

/// 传输错误链可能包含带 api_key 的原始 URL；落盘/日志前按当前 key 明文字替换，防新对账路径泄漏。
fn redact_secret(detail: &str, secret: &str) -> String {
    if secret.is_empty() { detail.to_string() } else { detail.replace(secret, "***") }
}

async fn call_action(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
    action: &str,
) -> Result<std::result::Result<String, String>> {
    let (spec, label, is_ok): (_, &str, fn(&dyn SmsVendor, &str) -> bool) = match action {
        "complete" => (vendor.complete_spec(cfg, activation), "complete(setStatus6)", |v, b| v.complete_ok(b)),
        "cancel" => (vendor.cancel_spec(cfg, activation), "cancel(setStatus8)", |v, b| v.cancel_ok(b)),
        other => bail!("未知订单动作 {other}"),
    };
    let resp = http.execute(&spec).await.context("订单最终动作传输失败")?;
    let body = http::body_string(&resp);
    if resp.is_success() && is_ok(vendor, &body) {
        return Ok(Ok(format!("{label} confirmed: {}", clipped(&body))));
    }
    Ok(Err(format!("{label} HTTP {}: {}", resp.status, clipped(&body))))
}

/// 对单条已落库意图执行一次远端动作；cancel 前先查 `getStatus`，遭遇 `EARLY_CANCEL_DENIED` 延期重试。
async fn settle_one(
    db_path: &Path,
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    action: &PhoneOrderAction,
) -> Settle {
    let activation = activation_of(action);
    if action.desired_action == "cancel" {
        return match sms::cancel_rental_checked(http, cfg, vendor, &activation).await {
            sms::CancelResult::Confirmed(detail) => Settle::Confirmed(detail),
            sms::CancelResult::CodeArrived(_) => {
                // 取消前/取消失败后发现号码其实已交付短信：把意图升级为 complete 并立即尝试。
                let enqueued = (|| -> Result<()> {
                    let store = Store::open(db_path)?;
                    let reason = if action.reason.is_empty() {
                        "code_arrived_on_cancel".to_string()
                    } else {
                        format!("{}:code_arrived_on_cancel", action.reason)
                    };
                    store.enqueue_phone_order_action_ext(
                        &action.email,
                        &action.provider,
                        &action.activation_id,
                        "complete",
                        0,
                        &reason,
                        action.quoted_price_micros,
                        activation.cost_status_for("complete"),
                    )
                })();
                if let Err(err) = enqueued {
                    return Settle::Pending(format!("已交付但写 complete 意图失败: {err:#}"));
                }
                info!("[orders] activation={} cancel 复核发现 STATUS_OK 已交付 → 升级为 complete", action.activation_id);
                match call_action(http, cfg, vendor, &activation, "complete").await {
                    Ok(Ok(detail)) => Settle::Confirmed(format!("cancel → 自动升级 {detail}")),
                    Ok(Err(e2)) => Settle::Pending(format!("cancel → 升级 complete 未确认: {e2}")),
                    Err(e2) => Settle::Pending(format!("cancel → 升级 complete 传输失败: {e2:#}")),
                }
            }
            sms::CancelResult::EarlyCancelDeferred { wait_secs, detail } => {
                if action.early_cancel_deferrals < MAX_EARLY_CANCEL_DEFERRALS {
                    Settle::Deferred { wait_secs: wait_secs as i64, detail }
                } else {
                    Settle::Pending(format!("{detail}（已延期 {} 次仍被拒绝）", action.early_cancel_deferrals))
                }
            }
            sms::CancelResult::Unconfirmed(detail) => Settle::Pending(detail),
        };
    }

    match call_action(http, cfg, vendor, &activation, &action.desired_action).await {
        Ok(Ok(detail)) => Settle::Confirmed(detail),
        Ok(Err(rejection)) => {
            if rejection.to_ascii_lowercase().contains("bad_status") {
                // 完成请求重复投递：供应商可能以 BAD_STATUS 表示终态已改。对账不能无限重放；
                // 记录实际响应供审计（实际是否完成仍以供应商为准）。
                Settle::Confirmed(format!("complete 已被供应商视为终态（BAD_STATUS，幂等接受）: {rejection}"))
            } else {
                Settle::Pending(rejection)
            }
        }
        Err(err) => Settle::Pending(format!("{err:#}")),
    }
}

/// 活跃 worker 现场落意图时给予后台对账协程的宽限秒数（防止并发双打远端）。
pub const LIVE_ACTION_GRACE_SECS: i64 = 30;

/// 进程启动时调用：先接管上次未结算的 binding（无对应动作行），再执行当前到期的 pending 动作。
/// 正常运行的活跃 worker 不应做 unsettled 接管；运行中周期对账请调用 [`reconcile_due_once`]。
pub async fn reconcile_startup(db_path: &Path, user_agent: &str) -> Result<OrderReconcileSummary> {
    reconcile_inner(db_path, user_agent, true).await
}

/// 运行期安全的后台对账：只消化已落库且 `next_attempt_at <= now` 的 pending 动作，
/// **不接管** 活跃 worker 仍在等码/校验中的 `phone_bindings`。
pub async fn reconcile_due_once(db_path: &Path, user_agent: &str) -> Result<OrderReconcileSummary> {
    reconcile_inner(db_path, user_agent, false).await
}

/// 后台周期对账循环：收到 `shutdown` 变 `true` 立即退出。
pub async fn run_background_reconciler(
    db_path: std::path::PathBuf,
    user_agent: String,
    interval: std::time::Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    // 跳过启动立刻触发（reconcile_startup 刚跑完）。
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                match reconcile_due_once(&db_path, &user_agent).await {
                    Ok(r) if r.attempted > 0 => info!(
                        "[orders] 后台对账：尝试 {}，确认 {}，未决 {}",
                        r.attempted, r.confirmed, r.unresolved
                    ),
                    Ok(_) => {}
                    Err(err) => warn!("[orders] 后台对账本轮失败（下轮自动重试）：{err:#}"),
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

async fn reconcile_inner(
    db_path: &Path,
    user_agent: &str,
    include_unsettled_takeover: bool,
) -> Result<OrderReconcileSummary> {
    let mut summary = OrderReconcileSummary::default();
    let due = {
        let store = Store::open(db_path)?;
        store.init()?;
        if include_unsettled_takeover {
            for binding in store.list_unsettled_phone_bindings()? {
                if store.get_phone_order_action(&binding.activation_id)?.is_some() {
                    continue;
                }
                let desired = match binding.status.as_str() {
                    "validated" | "sms_received" | "validate_failed" | "proxy_rotated_after_sms" | "code_ready_recovery" => "complete",
                    // 未交付/已放弃/不确定阶段先意图 cancel；若实际已到码，settle_one 会经 getStatus 升级 complete。
                    _ => "cancel",
                };
                store.enqueue_phone_order_action_ext(
                    &binding.email,
                    &binding.provider,
                    &binding.activation_id,
                    desired,
                    0,
                    &format!("startup_takeover:{}", binding.status),
                    0,
                    "unknown",
                )?;
                summary.discovered += 1;
                warn!(
                    "[orders] 接管上次未结算订单：email={} activation={} binding_status={} → 先落意图 {desired}",
                    binding.email, binding.activation_id, binding.status
                );
            }
        }
        store.list_due_phone_order_actions(store::now_ts())?
    };
    if due.is_empty() {
        return Ok(summary);
    }
    let cfg_sms = SmsConfig::from_env().context("对账读取接码配置失败")?;
    cfg_sms.require_api_key()?;
    let vendor = sms::vendor_for(&cfg_sms)?;
    let sms_http = http::Client::build_with_timeout(
        user_agent,
        cfg_sms.proxy.as_deref(),
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 200, retry_on_429: false },
        None,
        http::DEFAULT_TIMEOUT_SECS,
    )
    .context("构建订单对账 HTTP client 失败")?;

    for action in &due {
        summary.attempted += 1;
        let outcome = settle_one(db_path, &sms_http, &cfg_sms, vendor.as_ref(), action).await;
        let new_attempts = action.attempts + 1;
        match outcome {
            Settle::Confirmed(detail) => {
                summary.confirmed += 1;
                let detail = redact_secret(&detail, &cfg_sms.api_key);
                let store = Store::open(db_path)?;
                store.record_phone_order_action_result(&action.activation_id, true, &detail, 0)?;
                info!("[orders] activation={} 最终动作已确认：{}", action.activation_id, detail);
            }
            Settle::Deferred { wait_secs, detail } => {
                summary.unresolved += 1;
                let detail = redact_secret(&detail, &cfg_sms.api_key);
                let store = Store::open(db_path)?;
                store.defer_phone_order_early_cancel(
                    &action.activation_id,
                    &detail,
                    store::now_ts().saturating_add(wait_secs),
                )?;
                info!(
                    "[orders] activation={} 提前取消被拒，已排期 {}s 后重试（第 {} 次延期）",
                    action.activation_id,
                    wait_secs,
                    action.early_cancel_deferrals + 1
                );
            }
            Settle::Pending(detail) => {
                summary.unresolved += 1;
                let delay = retry_delay_secs(action.attempts);
                let detail = redact_secret(&detail, &cfg_sms.api_key);
                let store = Store::open(db_path)?;
                store.record_phone_order_action_result(
                    &action.activation_id, false, &detail, store::now_ts().saturating_add(delay),
                )?;
                warn!(
                    "[orders] activation={} 动作未确认（第 {} 次尝试，{}s 后到期）：{detail}",
                    action.activation_id, new_attempts, delay
                );
            }
        }
    }
    Ok(summary)
}

/// 与 `sms::complete_rental` 行为一致，但先落 complete 意图（含原因、报价与成本状态），再执行并记录结果。
pub async fn complete_rental(
    db_path: &Path,
    email: &str,
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
) -> bool {
    complete_rental_with_reason(db_path, email, http, cfg, vendor, activation, "").await
}

pub async fn complete_rental_with_reason(
    db_path: &Path,
    email: &str,
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
    reason: &str,
) -> bool {
    persist_intent(
        db_path,
        email,
        &activation.provider,
        &activation.activation_id,
        "complete",
        reason,
        activation.effective_cost_micros(),
        activation.cost_status_for("complete"),
    );
    let ok = sms::complete_rental(http, cfg, vendor, activation).await;
    persist_result(
        db_path,
        &activation.activation_id,
        ok,
        if ok { "complete confirmed by sms::complete_rental" } else { "complete 未被确认（已尝试取消兜底），待启动对账" },
    );
    ok
}

/// 与 `sms::cancel_rental` 行为一致，但先落 cancel 意图，再执行并记录结果。
pub async fn cancel_rental(
    db_path: &Path,
    email: &str,
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
) -> bool {
    matches!(
        cancel_rental_with_reason(db_path, email, http, cfg, vendor, activation, "", false).await,
        CancelOutcome::Confirmed
    )
}

/// 取消前先查 `getStatus`：若 `allow_code_rescue=true` 且发现已来码，直接返回 `CodeArrived(code)` 供上层救回；
/// 否则升级为 `complete` 如实结单。遇到 `EARLY_CANCEL_DENIED` 则延期排队供后台对账器重试。
#[allow(clippy::too_many_arguments)]
pub async fn cancel_rental_with_reason(
    db_path: &Path,
    email: &str,
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
    reason: &str,
    allow_code_rescue: bool,
) -> CancelOutcome {
    persist_intent(
        db_path,
        email,
        &activation.provider,
        &activation.activation_id,
        "cancel",
        reason,
        activation.effective_cost_micros(),
        activation.cost_status_for("cancel"),
    );
    match sms::cancel_rental_checked(http, cfg, vendor, activation).await {
        sms::CancelResult::Confirmed(detail) => {
            let detail = redact_secret(&detail, &cfg.api_key);
            persist_result(db_path, &activation.activation_id, true, &detail);
            CancelOutcome::Confirmed
        }
        sms::CancelResult::CodeArrived(code) => {
            if allow_code_rescue {
                info!("[orders] activation={} 取消前/取消时发现已到码，保留订单并交给上层继续校验", activation.activation_id);
                return CancelOutcome::CodeArrived(code);
            }
            let upgrade_reason = if reason.is_empty() {
                "code_arrived_on_cancel".to_string()
            } else {
                format!("{reason}:code_arrived_on_cancel")
            };
            let _ = complete_rental_with_reason(db_path, email, http, cfg, vendor, activation, &upgrade_reason).await;
            CancelOutcome::Unconfirmed
        }
        sms::CancelResult::EarlyCancelDeferred { wait_secs, detail } => {
            let detail = redact_secret(&detail, &cfg.api_key);
            let next_at = store::now_ts().saturating_add(wait_secs as i64);
            let res = (|| -> Result<()> {
                let store = Store::open(db_path)?;
                store.defer_phone_order_early_cancel(&activation.activation_id, &detail, next_at)
            })();
            if let Err(err) = res {
                warn!("[orders] 记录早取消延期 activation={} 失败：{err:#}", activation.activation_id);
            }
            CancelOutcome::Deferred
        }
        sms::CancelResult::Unconfirmed(detail) => {
            let detail = redact_secret(&detail, &cfg.api_key);
            persist_result(db_path, &activation.activation_id, false, &detail);
            CancelOutcome::Unconfirmed
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_intent(
    db_path: &Path,
    email: &str,
    provider: &str,
    activation_id: &str,
    action: &str,
    reason: &str,
    quoted_price_micros: u64,
    cost_status: &str,
) {
    let result = (|| -> Result<()> {
        let store = Store::open(db_path)?;
        store.enqueue_phone_order_action_ext(
            email,
            provider,
            activation_id,
            action,
            LIVE_ACTION_GRACE_SECS,
            reason,
            quoted_price_micros,
            cost_status,
        )
    })();
    if let Err(err) = result {
        warn!("[orders] 写入最终动作意图 {action} activation={activation_id} 失败（仍继续远端动作）：{err:#}");
    }
}

fn persist_result(db_path: &Path, activation_id: &str, confirmed: bool, detail: &str) {
    let result = (|| -> Result<()> {
        let store = Store::open(db_path)?;
        let action = store.get_phone_order_action(activation_id)?;
        let attempts = action.as_ref().map(|a| a.attempts).unwrap_or(0);
        let next = if confirmed { 0 } else { store::now_ts().saturating_add(retry_delay_secs(attempts)) };
        store.record_phone_order_action_result(activation_id, confirmed, detail, next)
    })();
    if let Err(err) = result {
        warn!("[orders] 记录最终动作结果 activation={activation_id} 失败：{err:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_order_error_redacts_api_key() {
        let raw = "connect failed for https://vendor/?api_key=super-secret&action=setStatus";
        let safe = redact_secret(raw, "super-secret");
        assert!(!safe.contains("super-secret"));
        assert!(safe.contains("api_key=***&action=setStatus"));
        assert_eq!(redact_secret(raw, ""), raw);
    }

    #[test]
    fn retry_delay_is_bounded_exponential_ladder() {
        assert_eq!(retry_delay_secs(0), 5);
        assert_eq!(retry_delay_secs(1), 15);
        assert_eq!(retry_delay_secs(2), 45);
        assert_eq!(retry_delay_secs(6), 900);
        assert_eq!(retry_delay_secs(999), 900);
    }
}

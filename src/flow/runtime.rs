//! 运行期观测与事件总线（Phase 0）：
//!
//! * [`RuntimeHub`]：维护当前运行（`job_runs`）、活跃账号级任务快照（`task_items`）、
//!   2,000 行有界脱敏日志环与 `broadcast` 增量事件流，供 `GET /api/events` (SSE) 直接推送。
//! * [`TaskReporter`]：注入注册/接码/恢复/对账流程（`Option<&TaskReporter>`），
//!   阶段切换只改内存并广播（微秒级），入队/等待态切换/终态等关键节点异步落盘 `DbWriter`。
//! * [`HubTracingLayer`]：拦截全局 `tracing` 日志并统一脱敏后推送到 [`RuntimeHub`]。

use super::store::{self, DbWriter, JobRunRow, TaskItemRow};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;

pub const LOG_RING_CAPACITY: usize = 2000;
pub const BROADCAST_CAPACITY: usize = 1024;

// ─────────────────────────── 敏感信息脱敏 ───────────────────────────

/// 对日志与错误摘要做统一脱敏：隐藏 query 里的 api_key/token、Bearer 凭据与代理口令。
pub fn redact_sensitive(raw: &str) -> String {
    let mut out = raw.to_string();
    // 1) URL query secret 参数
    for needle in ["api_key=", "apikey=", "token=", "access_token=", "refresh_token=", "password="] {
        out = redact_query_param(&out, needle);
    }
    // 2) proxy / url user:pass@host
    out = redact_userinfo(&out);
    // 3) Authorization: Bearer xxx
    out = redact_bearer(&out);
    out
}

fn redact_query_param(input: &str, key_eq: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(key_eq) {
        let start = cursor + rel;
        let val_start = start + key_eq.len();
        out.push_str(&input[cursor..val_start]);
        let val_end = input[val_start..]
            .find(|c: char| matches!(c, '&' | ' ' | '"' | '\'' | ')' | ']' | '\n' | '\r' | ','))
            .map(|n| val_start + n)
            .unwrap_or(input.len());
        if val_end > val_start {
            out.push_str("***");
        }
        cursor = val_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = input[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        out.push_str(&input[cursor..scheme_end]);
        let rest_end = input[scheme_end..]
            .find(|c: char| matches!(c, '/' | ' ' | '"' | '\'' | ')' | ']' | '\n' | '\r' | ','))
            .map(|n| scheme_end + n)
            .unwrap_or(input.len());
        let authority = &input[scheme_end..rest_end];
        if let Some(at) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&authority[at + 1..]);
        } else {
            out.push_str(authority);
        }
        cursor = rest_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_bearer(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = "bearer ";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(needle) {
        let start = cursor + rel + needle.len();
        out.push_str(&input[cursor..start]);
        let end = input[start..]
            .find(|c: char| matches!(c, ' ' | '"' | '\'' | ')' | ']' | '\n' | '\r' | ','))
            .map(|n| start + n)
            .unwrap_or(input.len());
        if end > start {
            out.push_str("***");
        }
        cursor = end;
    }
    out.push_str(&input[cursor..]);
    out
}

pub fn clip_text(raw: &str, max_chars: usize) -> String {
    let safe = redact_sensitive(raw).replace(['\n', '\r'], " ");
    let trimmed = safe.trim();
    if trimmed.chars().count() > max_chars {
        let mut s: String = trimmed.chars().take(max_chars).collect();
        s.push('…');
        s
    } else {
        trimmed.to_string()
    }
}

// ─────────────────────────── 结构化事件模型 ───────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub ts: i64,
    pub level: String,
    pub target: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    pub seq: u64,
    pub active_run: Option<JobRunRow>,
    #[serde(default)]
    pub active_runs: Vec<JobRunRow>,
    pub active_tasks: Vec<TaskItemRow>,
    pub recent_logs: Vec<LogEntry>,
    pub dropped_logs: u64,
    pub poller_depths: HashMap<String, usize>,
    pub global_gate_remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuntimeEventPayload {
    RunUpdated { run: JobRunRow },
    TaskUpdated { task: TaskItemRow, removed: bool },
    Log { entry: LogEntry },
    Metrics {
        poller_depths: HashMap<String, usize>,
        global_gate_remaining_secs: u64,
        active_task_count: usize,
    },
    OfferUpdated {
        provider: String,
        country: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencedEvent {
    pub seq: u64,
    pub ts: i64,
    pub payload: RuntimeEventPayload,
}

struct HubState {
    seq: u64,
    active_runs: HashMap<String, JobRunRow>,
    active_tasks: HashMap<String, TaskItemRow>,
    logs: VecDeque<LogEntry>,
    dropped_logs: u64,
    poller_depths: HashMap<String, usize>,
}

impl Default for HubState {
    fn default() -> Self {
        Self {
            seq: 0,
            active_runs: HashMap::new(),
            active_tasks: HashMap::new(),
            logs: VecDeque::with_capacity(LOG_RING_CAPACITY.min(512)),
            dropped_logs: 0,
            poller_depths: HashMap::new(),
        }
    }
}

/// 进程内统一运行态枢纽（所有 API、SSE、tracing Layer 和 TaskReporter 共用）。
#[derive(Clone)]
pub struct RuntimeHub {
    tx: broadcast::Sender<SequencedEvent>,
    state: Arc<RwLock<HubState>>,
    db_writer: Option<DbWriter>,
}

impl Default for RuntimeHub {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RuntimeHub {
    pub fn new(db_writer: Option<DbWriter>) -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            tx,
            state: Arc::new(RwLock::new(HubState::default())),
            db_writer,
        }
    }

    pub fn with_db_writer(&self, db_writer: DbWriter) -> Self {
        Self {
            tx: self.tx.clone(),
            state: Arc::clone(&self.state),
            db_writer: Some(db_writer),
        }
    }

    pub fn db_writer(&self) -> Option<&DbWriter> {
        self.db_writer.as_ref()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SequencedEvent> {
        self.tx.subscribe()
    }

    pub fn snapshot(&self, global_gate_remaining_secs: u64) -> RuntimeSnapshot {
        self.snapshot_with_log_limit(global_gate_remaining_secs, LOG_RING_CAPACITY)
    }

    pub fn snapshot_with_log_limit(
        &self,
        global_gate_remaining_secs: u64,
        log_limit: usize,
    ) -> RuntimeSnapshot {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut active_runs: Vec<JobRunRow> = guard.active_runs.values().cloned().collect();
        active_runs.sort_by(|a, b| b.started_at.cmp(&a.started_at).then_with(|| a.id.cmp(&b.id)));
        let active_run = active_runs.first().cloned();
        let mut active_tasks: Vec<TaskItemRow> = guard.active_tasks.values().cloned().collect();
        active_tasks.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| a.id.cmp(&b.id)));
        let recent_logs = if log_limit == 0 {
            Vec::new()
        } else {
            let skip = guard.logs.len().saturating_sub(log_limit);
            guard.logs.iter().skip(skip).cloned().collect()
        };
        RuntimeSnapshot {
            seq: guard.seq,
            active_run,
            active_runs,
            active_tasks,
            recent_logs,
            dropped_logs: guard.dropped_logs,
            poller_depths: guard.poller_depths.clone(),
            global_gate_remaining_secs,
        }
    }

    pub fn active_run(&self) -> Option<JobRunRow> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .active_runs
            .values()
            .max_by(|a, b| a.started_at.cmp(&b.started_at).then_with(|| b.id.cmp(&a.id)))
            .cloned()
    }

    /// 返回当前正在执行写凭据类任务（`phone_bind` / `web_login` / `rebind_2fa` / `rebind_email`）的账号邮箱集合（小写），
    /// 用于并行追加任务时避免同一账号同时修改邮箱、2FA 与执行 OAuth/Web 登录冲突。
    pub fn active_account_mutation_subjects(&self) -> std::collections::HashSet<String> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .active_tasks
            .values()
            .filter(|t| matches!(t.kind.as_str(), "phone_bind" | "web_login" | "rebind_2fa" | "rebind_email"))
            .map(|t| t.subject.trim().to_ascii_lowercase())
            .collect()
    }

    /// 返回当前任意运行中任务正在处理的全部对象集合（小写，通常为邮箱），
    /// 用于受控失败重试时实时防并发抢跑，避免对已结束任务遗留的 `pending_otp` 机械死等。
    pub fn active_task_subjects(&self) -> std::collections::HashSet<String> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .active_tasks
            .values()
            .map(|t| t.subject.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn start_run(&self, run: JobRunRow) {
        self.emit_run(run.clone(), true);
        if let Some(writer) = &self.db_writer {
            let tx = writer.clone();
            tokio::spawn(async move {
                let _ = tx.call(move |s| s.upsert_job_run(&run)).await;
            });
        }
    }

    pub fn update_run(&self, run: JobRunRow, clear_active: bool) {
        self.emit_run(run.clone(), !clear_active);
        if let Some(writer) = &self.db_writer {
            let tx = writer.clone();
            tokio::spawn(async move {
                let _ = tx.call(move |s| s.upsert_job_run(&run)).await;
            });
        }
    }

    fn emit_run(&self, run: JobRunRow, keep_active: bool) {
        let event = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.seq += 1;
            let seq = guard.seq;
            if keep_active {
                guard.active_runs.insert(run.id.clone(), run.clone());
            } else {
                guard.active_runs.remove(&run.id);
                guard.active_tasks.retain(|_, t| t.run_id != run.id);
            }
            SequencedEvent {
                seq,
                ts: store::now_ts(),
                payload: RuntimeEventPayload::RunUpdated { run },
            }
        };
        let _ = self.tx.send(event);
    }

    pub fn upsert_task(&self, task: TaskItemRow, persist: bool, remove_from_active: bool) {
        let event = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.seq += 1;
            let seq = guard.seq;
            if remove_from_active {
                guard.active_tasks.remove(&task.id);
            } else {
                guard.active_tasks.insert(task.id.clone(), task.clone());
            }
            SequencedEvent {
                seq,
                ts: store::now_ts(),
                payload: RuntimeEventPayload::TaskUpdated {
                    task: task.clone(),
                    removed: remove_from_active,
                },
            }
        };
        let _ = self.tx.send(event);
        if persist {
            if let Some(writer) = &self.db_writer {
                let tx = writer.clone();
                tokio::spawn(async move {
                    let _ = tx.call(move |s| s.upsert_task_item(&task)).await;
                });
            }
        }
    }

    pub fn push_log(&self, level: &str, target: &str, raw_message: &str) {
        let entry = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.seq += 1;
            let seq = guard.seq;
            let run_id = if guard.active_runs.len() == 1 {
                guard.active_runs.keys().next().cloned()
            } else {
                None
            };
            let entry = LogEntry {
                seq,
                ts: store::now_ts(),
                level: level.to_ascii_lowercase(),
                target: target.to_string(),
                message: clip_text(raw_message, 1200),
                run_id,
                task_id: None,
            };
            if guard.logs.len() >= LOG_RING_CAPACITY {
                guard.logs.pop_front();
                guard.dropped_logs += 1;
            }
            guard.logs.push_back(entry.clone());
            entry
        };
        let event = SequencedEvent {
            seq: entry.seq,
            ts: entry.ts,
            payload: RuntimeEventPayload::Log { entry },
        };
        let _ = self.tx.send(event);
    }

    pub fn update_metrics(&self, poller_depths: HashMap<String, usize>, global_gate_remaining_secs: u64) {
        let event = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.seq += 1;
            let seq = guard.seq;
            guard.poller_depths = poller_depths.clone();
            SequencedEvent {
                seq,
                ts: store::now_ts(),
                payload: RuntimeEventPayload::Metrics {
                    poller_depths,
                    global_gate_remaining_secs,
                    active_task_count: guard.active_tasks.len(),
                },
            }
        };
        let _ = self.tx.send(event);
    }

    pub fn notify_offer_updated(&self, provider: &str, country: &str) {
        let event = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.seq += 1;
            let seq = guard.seq;
            SequencedEvent {
                seq,
                ts: store::now_ts(),
                payload: RuntimeEventPayload::OfferUpdated {
                    provider: provider.to_string(),
                    country: country.to_string(),
                },
            }
        };
        let _ = self.tx.send(event);
    }

    pub fn summary_json(reg_ok: usize, reg_fail: usize, phone_ok: usize, phone_fail: usize) -> String {
        json!({
            "registered": reg_ok,
            "register_failed": reg_fail,
            "phone_completed": phone_ok,
            "phone_failed": phone_fail
        })
        .to_string()
    }
}

// ─────────────────────────── TaskReporter ───────────────────────────

/// 单执行单元（某账号注册 / 某账号手机绑定 / 某次恢复）的状态上报句柄。
#[derive(Clone)]
pub struct TaskReporter {
    hub: RuntimeHub,
    row: Arc<RwLock<TaskItemRow>>,
}

impl TaskReporter {
    pub fn start(
        hub: &RuntimeHub,
        run_id: &str,
        kind: &str,
        subject: &str,
        initial_stage: &str,
    ) -> Self {
        let now = store::now_ts();
        let row = TaskItemRow {
            id: uuid::Uuid::new_v4().simple().to_string(),
            run_id: run_id.to_string(),
            kind: kind.to_string(),
            subject: subject.to_string(),
            provider_config_id: String::new(),
            vendor_id: String::new(),
            country: String::new(),
            stage: initial_stage.to_string(),
            status: "running".to_string(),
            attempt: 1,
            error_kind: String::new(),
            error_detail: String::new(),
            started_at: now,
            stage_updated_at: now,
            updated_at: now,
            finished_at: 0,
        };
        hub.upsert_task(row.clone(), true, false);
        Self {
            hub: hub.clone(),
            row: Arc::new(RwLock::new(row)),
        }
    }

    pub fn set_subject(&self, subject: &str) {
        let snapshot = {
            let mut row = self.row.write().unwrap_or_else(|e| e.into_inner());
            row.subject = subject.to_string();
            row.updated_at = store::now_ts();
            row.clone()
        };
        self.hub.upsert_task(snapshot, false, false);
    }

    pub fn set_provider(&self, provider_config_id: &str, vendor_id: &str, country: &str) {
        let snapshot = {
            let mut row = self.row.write().unwrap_or_else(|e| e.into_inner());
            row.provider_config_id = provider_config_id.to_string();
            row.vendor_id = vendor_id.to_string();
            row.country = country.to_string();
            row.updated_at = store::now_ts();
            row.clone()
        };
        self.hub.upsert_task(snapshot, false, false);
    }

    pub fn set_attempt(&self, attempt: i64) {
        let snapshot = {
            let mut row = self.row.write().unwrap_or_else(|e| e.into_inner());
            row.attempt = attempt.max(1);
            row.updated_at = store::now_ts();
            row.clone()
        };
        self.hub.upsert_task(snapshot, false, false);
    }

    pub fn stage(&self, stage: &str, status: &str) {
        let persist = status == "waiting_io";
        let snapshot = {
            let mut row = self.row.write().unwrap_or_else(|e| e.into_inner());
            let now = store::now_ts();
            if row.stage != stage {
                row.stage = stage.to_string();
                row.stage_updated_at = now;
            }
            row.status = status.to_string();
            row.updated_at = now;
            row.clone()
        };
        self.hub.upsert_task(snapshot, persist, false);
    }

    pub fn finish_ok(&self) {
        let snapshot = {
            let mut row = self.row.write().unwrap_or_else(|e| e.into_inner());
            let now = store::now_ts();
            row.stage = "done".to_string();
            row.status = "succeeded".to_string();
            row.stage_updated_at = now;
            row.updated_at = now;
            row.finished_at = now;
            row.clone()
        };
        self.hub.upsert_task(snapshot, true, true);
    }

    pub fn finish_err(&self, error_kind: &str, detail: &str) {
        let snapshot = {
            let mut row = self.row.write().unwrap_or_else(|e| e.into_inner());
            let now = store::now_ts();
            row.status = "failed".to_string();
            row.error_kind = error_kind.to_string();
            row.error_detail = clip_text(detail, 500);
            row.updated_at = now;
            row.finished_at = now;
            row.clone()
        };
        self.hub.upsert_task(snapshot, true, true);
    }

    pub fn finish_cancelled(&self, detail: &str) {
        let snapshot = {
            let mut row = self.row.write().unwrap_or_else(|e| e.into_inner());
            let now = store::now_ts();
            row.status = "cancelled".to_string();
            row.error_kind = "cancelled".to_string();
            row.error_detail = clip_text(detail, 300);
            row.updated_at = now;
            row.finished_at = now;
            row.clone()
        };
        self.hub.upsert_task(snapshot, true, true);
    }
}

// ─────────────────────────── tracing Layer ───────────────────────────

#[derive(Default)]
struct MessageVisitor {
    message: String,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else if self.message.is_empty() {
            self.message = format!("{}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else if self.message.is_empty() {
            self.message = format!("{}={value}", field.name());
        }
    }
}

pub struct HubTracingLayer {
    hub: RuntimeHub,
}

impl HubTracingLayer {
    pub fn new(hub: RuntimeHub) -> Self {
        Self { hub }
    }
}

impl<S: Subscriber> Layer<S> for HubTracingLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let meta = event.metadata();
        self.hub
            .push_log(meta.level().as_str(), meta.target(), &visitor.message);
    }
}

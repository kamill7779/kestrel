//! rusqlite 持久化：建表 + 账号落库。
//!
//! 表结构对齐 Python `core/db.py` 的 `accounts` 语义（email 唯一、状态、时间），
//! 但把常用字段（password / access_token / 2fa secret / cookies）拍平成列，
//! 便于 Rust 侧直接查询（Python 侧是 `payload` JSON 一列）。
//!
//! 时间统一存 unix 秒（`TEXT` 列里放十进制数字），避免引入 chrono。

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static INITIALIZED_DB_PATHS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn init_cache() -> &'static Mutex<HashSet<PathBuf>> {
    INITIALIZED_DB_PATHS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// v18: `email_pool` 新增 `retry_count` 护栏计数，补建 `accounts(lower(email))` /
/// `phone_bindings(lower(email))` / `email_pool` 查询加速索引，消除邮箱池与总览 O(N²) 全表扫描。
///
/// v17: `email_pool` 新增 `parent_email_id` / `split_index` 与部分唯一索引，支持 `@icloud.com` 一母一子（1:2）受控裂变。
///
/// v16: `gmail_activations` 表持久化 SMSBower Gmail 临时邮箱订单、25 分钟有效期与 3 次共享验证码窗口账本。
///
/// v15: `account_routes.proxy_mode` 区分静态直连与动态 `{sid}` 路由；动态路由只持久
/// country + 审计 exit_ip，不固化短命 sid 或明文密码，后链路按当前配置重新派生。
///
/// v14: 持久出口租约/冷却 `exit_ip_leases`、账号地理路由绑定 `account_routes`，
/// 以及注册末段同会话热测活独立证据列 `hot_health_*`。
///
/// v13: 账号级持久设备档案 `account_device_profiles`（完整 `DeviceFingerprint` JSON，
/// 按稳定的 `accounts.id` 关联；邮箱换绑只改 email，不换设备）。
///
/// v12: 账号邮箱换绑追踪字段（`prev_email`/`pending_new_email`/`email_rebound_at`/`email_rebind_status`）。
/// v19: 资格号转正 Plus 追踪 `trial_to_plus_at` 与出库标记 `shipped_at`（换绑/复测均保留）。
/// v20: 对外可分享收件短链令牌表 `mail_pickup_tokens`（映射 `/v1/email/{token}`，不暴露 JWT 或站密）。
pub const SCHEMA_VERSION: i64 = 20;

pub const MAX_RETRY_ATTEMPTS: i64 = 2;
pub const MAX_RETRY_RUN_AGE_SECS: i64 = 24 * 3600;
pub const EXPIRED_PENDING_OTP_SECS: i64 = 20 * 60;

const EMAIL_POOL_SELECT_COLS: &str = "id, email, code_url, source, status, mailbox_kind, mailbox_ref, group_name,
    oauth_done, account_id, note, leased_at, registered_at, oauth_done_at,
    last_used_at, created_at, updated_at, parent_email_id, split_index,
    CASE WHEN parent_email_id = 0 THEN (SELECT COUNT(*) FROM email_pool c WHERE c.parent_email_id = email_pool.id AND c.parent_email_id > 0) ELSE 0 END,
    retry_count";

const ACCOUNTS_FILTER_WHERE_SQL: &str = "WHERE ((?1 = 0 AND a.deleted_at = 0) OR (?1 = 1 AND a.deleted_at > 0))
                           AND (?2 = '' OR a.status = ?2)
                           AND (?3 = ''
                                OR (?3 = 'bound' AND p.status = 'oauth_complete')
                                OR (?3 = 'unbound' AND COALESCE(p.status, '') <> 'oauth_complete')
                                OR (?3 = 'oauth_expired' AND p.status = 'oauth_expired')
                                OR (?3 = 'error' AND p.status IN ('send_failed','sms_timeout','sms_poll_failed','validate_failed','rate_limited','validate_rate_limited','email_otp_missing','oauth_expired')))
                           AND (?4 = '' OR a.source = ?4)
                           AND (?5 = '' OR a.mailbox_kind = ?5)
                           AND (?6 = '' OR a.group_name = ?6)
                           AND (?7 = '' OR a.health_status = ?7)
                           AND (?8 = ''
                                OR (?8 = 'rebound' AND a.totp_rebound_at > 0 AND a.totp_rebind_status = 'rebound')
                                OR (?8 = 'unrebound' AND a.totp_rebound_at = 0)
                                OR (?8 = 'attention' AND a.totp_rebind_status IN ('pending_activation', 'mfa_cleared', 'failed'))
                                OR (?8 = 'email_rebound' AND a.email_rebound_at > 0 AND a.email_rebind_status = 'rebound')
                                OR (?8 = 'email_unrebound' AND a.email_rebound_at = 0)
                                OR (?8 = 'email_attention' AND a.email_rebind_status IN ('pending_verify', 'relogin_pending', 'not_eligible', 'failed'))
                                OR a.totp_rebind_status = ?8)
                           AND (?9 = '' OR a.oauth_check_status = ?9)
                           AND (?10 = '' OR lower(a.email) LIKE ?11 OR lower(a.prev_email) LIKE ?11 OR lower(COALESCE(p.provider,'')) LIKE ?11 OR lower(a.group_name) LIKE ?11 OR lower(COALESCE(r.country,'')) LIKE ?11 OR lower(COALESCE(r.exit_ip,'')) LIKE ?11 OR lower(COALESCE(r.org,'')) LIKE ?11)
                           AND (?12 = ''
                                OR (?12 = 'plus_or_team' AND a.promotion_state <> 'subscribed' AND a.plus_trial_eligible = 1)
                                OR (?12 = 'plan_plus' AND lower(a.plan_type) = 'plus')
                                OR (?12 = 'converted_plus' AND a.trial_to_plus_at > 0)
                                OR (?12 = 'shipped' AND a.shipped_at > 0))";

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AccountIdsSummary {
    pub total: u64,
    pub ids: Vec<i64>,
    pub shippable_count: u64,
    pub shipped_count: u64,
    pub oauth_count: u64,
    pub expired_oauth_count: u64,
}
/// 判断邮箱是否为可作为 1:2 裂变母号的原始 `@icloud.com` 地址（不含 `+` 别名后缀）。
pub fn is_icloud_root_email(email: &str) -> bool {
    let normalized = email.trim().to_ascii_lowercase();
    let Some((local, domain)) = normalized.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.contains('+')
        && !local.chars().any(char::is_whitespace)
        && domain == "icloud.com"
}

/// 一条注册结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    pub email: String,
    pub password: String,
    pub access_token: String,
    /// TOTP secret（base32）；没绑 2FA 时为空串。
    pub totp_secret: String,
    /// Cookie 头或 cookie JSON。
    pub cookies: String,
    /// `pending` / `registered` / `failed` …
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Account {
    pub fn new(email: impl Into<String>, password: impl Into<String>) -> Self {
        let now = now_ts();
        Self {
            email: email.into(),
            password: password.into(),
            status: "pending".to_string(),
            created_at: now,
            updated_at: now,
            ..Default::default()
        }
    }
}

/// 持久出口租约的原子占用结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitClaim {
    Claimed,
    AlreadyUsed,
    Cooled,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitLease {
    pub ip: String,
    pub owner: String,
    pub account_id: i64,
    pub claimed_at: i64,
    pub expires_at: i64,
    pub cooldown_until: i64,
    pub cooldown_reason: String,
}

/// 账号级地理路由绑定：实际出站代理引用 + 物理出口/国家证据。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountRoute {
    pub account_id: i64,
    pub country: String,
    pub exit_ip: String,
    pub org: String,
    /// `static_direct`：proxy_url 保存具体固定代理；`dynamic_sid`：proxy_url 为空，
    /// 仅 country/exit_ip 等非凭据元数据持久化，实际代理每次从当前配置派生。
    pub proxy_mode: String,
    pub proxy_url: String,
    pub proxy_source: String,
    pub bound_at: i64,
    pub last_ok_at: i64,
    pub last_country: String,
    pub last_checked_at: i64,
}

/// 注册末段同会话热测活独立留痕。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HotHealthSnapshot {
    pub health_status: String,
    pub plan_type: String,
    pub trial_eligibility: String,
    pub health_error: String,
    pub http_status: i64,
    pub checked_at: i64,
}

/// 一个账号的手机绑定 + Codex OAuth 结果（与 `accounts` 以 email 关联）。
///
/// 单独建表而不是给 `accounts` 加列：已有注册/导出逻辑零改动，旧库 `init()` 时
/// `CREATE TABLE IF NOT EXISTS` 即可平滑升级。号码与 OAuth token 都只存本表。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhoneBinding {
    pub email: String,
    pub phone_number: String,
    pub provider: String,
    pub activation_id: String,
    /// 租号/绑定进度：`rented` / `code_sent` / `sms_received` / `validated` /
    /// `oauth_complete`，以及失败原因标签（如 `sms_timeout` / `send_failed`）。
    pub status: String,
    pub oauth_access_token: String,
    pub oauth_refresh_token: String,
    pub oauth_id_token: String,
    pub oauth_token_type: String,
    pub oauth_scope: String,
    pub oauth_expires_at: i64,
    pub oauth_updated_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl PhoneBinding {
    pub fn new(email: impl Into<String>) -> Self {
        let now = now_ts();
        Self {
            email: email.into(),
            status: "rented".to_string(),
            created_at: now,
            updated_at: now,
            ..Default::default()
        }
    }

    /// 四要素齐全且 OAuth AT/RT 已落库的最终成品行。
    pub fn is_complete(&self) -> bool {
        self.status == "oauth_complete"
            && !self.phone_number.trim().is_empty()
            && !self.oauth_access_token.trim().is_empty()
            && !self.oauth_refresh_token.trim().is_empty()
    }
}

/// 手机号 + OAuth 成品导出行：`accounts` 的四要素与 `phone_bindings` 的绑定结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhoneAccount {
    pub account_id: i64,
    pub email: String,
    pub password: String,
    pub totp_secret: String,
    /// 注册时拿到的 ChatGPT Web access_token（原 accounts.txt 第 4 列）。
    pub chatgpt_access_token: String,
    pub phone_number: String,
    pub oauth_access_token: String,
    pub oauth_refresh_token: String,
    pub oauth_id_token: String,
    pub oauth_token_type: String,
    pub oauth_scope: String,
    pub oauth_expires_at: i64,
    pub oauth_updated_at: i64,
}

/// 运营商侧订单的最终动作：`cancel`（setStatus(8)）或 `complete`（setStatus(6)）。
/// 先落本地意图，再调用远端；网络失败/结果不确定保留 pending，启动时对账重试。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PhoneOrderAction {
    pub activation_id: String,
    pub email: String,
    pub provider: String,
    /// `cancel` / `complete`
    pub desired_action: String,
    /// `pending` / `done` / `needs_review`
    pub status: String,
    pub attempts: i64,
    pub last_error: String,
    pub next_attempt_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub done_at: i64,
    /// 结单/取消业务原因（如 `validated` / `validate_failed:phone_suspended` / `proxy_rotated_after_sms`）。
    pub reason: String,
    /// 下单时报价或返回价格（微美元）；0 表示未知。
    pub quoted_price_micros: u64,
    /// `settled` / `pending` / `unknown`
    pub cost_status: String,
    /// `EARLY_CANCEL_DENIED` / `CANNOT_BEFORE_2_MIN` 已延期次数（最多 2 次）。
    pub early_cancel_deferrals: i64,
}

impl PhoneOrderAction {
    pub fn is_done(&self) -> bool {
        self.status == "done"
    }

    pub fn needs_review(&self) -> bool {
        self.status == "needs_review"
    }
}

/// SQLite 句柄（`Connection` 不是 Sync，单线程用）。
pub struct Store {
    conn: Connection,
    db_path: Option<PathBuf>,
}

fn apply_connection_pragmas(conn: &Connection, read_only: bool) -> Result<()> {
    conn.busy_timeout(std::time::Duration::from_secs(15))
        .context("设置 SQLite busy_timeout 失败")?;
    let sql = if read_only {
        "PRAGMA cache_size = -16000; PRAGMA mmap_size = 134217728; PRAGMA temp_store = MEMORY;"
    } else {
        // 短命读写连接控制 page cache 为 4MB 且不做 256MB mmap，避免 300+ 并发下内存膨胀与 FD 抖动。
        "PRAGMA synchronous = NORMAL; PRAGMA cache_size = -4000; PRAGMA temp_store = MEMORY;"
    };
    let _ = conn.execute_batch(sql);
    Ok(())
}

impl Store {
    /// 打开文件库（自动建父目录）。
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let existed = path.exists();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("创建数据库目录失败: {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("打开 SQLite 失败: {}", path.display()))?;
        apply_connection_pragmas(&conn, false)?;
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !existed {
            if let Ok(mut guard) = init_cache().lock() {
                guard.remove(&key);
            }
        }
        Ok(Self {
            conn,
            db_path: Some(key),
        })
    }

    /// 以只读模式打开文件库（用于控制台高频 GET 查询池，避免争抢写锁与重复建表）。
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("只读打开 SQLite 失败: {}", path.display()))?;
        apply_connection_pragmas(&conn, true)?;
        Ok(Self {
            conn,
            db_path: None,
        })
    }

    /// 内存库（单测用）。
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("打开内存 SQLite 失败")?;
        Ok(Self {
            conn,
            db_path: None,
        })
    }

    /// 建表 + 索引（幂等；同一文件库在进程内仅执行一次完整 DDL，避免高并发重复跑 schema 锁表）。
    pub fn init(&self) -> Result<()> {
        if let Some(key) = &self.db_path {
            if let Ok(guard) = init_cache().lock() {
                if guard.contains(key) && self.schema_version().ok() == Some(SCHEMA_VERSION) {
                    return Ok(());
                }
            }
        }
        self.conn
            .execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;

                CREATE TABLE IF NOT EXISTS accounts (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    email         TEXT    NOT NULL UNIQUE,
                    password      TEXT    NOT NULL DEFAULT '',
                    access_token  TEXT    NOT NULL DEFAULT '',
                    totp_secret   TEXT    NOT NULL DEFAULT '',
                    cookies       TEXT    NOT NULL DEFAULT '',
                    status        TEXT    NOT NULL DEFAULT 'pending',
                    created_at    INTEGER NOT NULL DEFAULT 0,
                    updated_at    INTEGER NOT NULL DEFAULT 0,
                    source        TEXT    NOT NULL DEFAULT 'register',
                    mailbox_kind  TEXT    NOT NULL DEFAULT 'none',
                    mailbox_ref   TEXT    NOT NULL DEFAULT '',
                    group_name    TEXT    NOT NULL DEFAULT '',
                    deleted_at    INTEGER NOT NULL DEFAULT 0,
                    prev_status   TEXT    NOT NULL DEFAULT '',
                    health_status     TEXT    NOT NULL DEFAULT 'unchecked',
                    plan_type         TEXT    NOT NULL DEFAULT '',
                    trial_eligibility TEXT    NOT NULL DEFAULT '',
                    health_error      TEXT    NOT NULL DEFAULT '',
                    health_checked_at INTEGER NOT NULL DEFAULT 0,
                    prev_totp_secret    TEXT    NOT NULL DEFAULT '',
                    pending_totp_secret TEXT    NOT NULL DEFAULT '',
                    totp_rebound_at     INTEGER NOT NULL DEFAULT 0,
                    totp_rebind_status  TEXT    NOT NULL DEFAULT '',
                    oauth_check_status  TEXT    NOT NULL DEFAULT '',
                    oauth_checked_at    INTEGER NOT NULL DEFAULT 0,
                    plus_trial_eligible INTEGER NOT NULL DEFAULT 0,
                    team_trial_eligible INTEGER NOT NULL DEFAULT 0,
                    team_trial_state    TEXT    NOT NULL DEFAULT '',
                    promotion_state     TEXT    NOT NULL DEFAULT '',
                    promotion_label     TEXT    NOT NULL DEFAULT '',
                    promotion_checked_at INTEGER NOT NULL DEFAULT 0,
                    payment_qualification_state TEXT NOT NULL DEFAULT '',
                    payment_qualification_label TEXT NOT NULL DEFAULT '',
                    payment_checked_at  INTEGER NOT NULL DEFAULT 0,
                    qualification_raw_json TEXT NOT NULL DEFAULT '{}',
                    prev_email          TEXT    NOT NULL DEFAULT '',
                    pending_new_email   TEXT    NOT NULL DEFAULT '',
                    email_rebound_at    INTEGER NOT NULL DEFAULT 0,
                    email_rebind_status TEXT    NOT NULL DEFAULT '',
                    trial_to_plus_at    INTEGER NOT NULL DEFAULT 0,
                    shipped_at          INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_accounts_status  ON accounts(status, id DESC);
                CREATE INDEX IF NOT EXISTS idx_accounts_created ON accounts(created_at DESC);

                CREATE TABLE IF NOT EXISTS email_pool (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    email         TEXT    NOT NULL UNIQUE,
                    code_url      TEXT    NOT NULL DEFAULT '',
                    source        TEXT    NOT NULL DEFAULT 'mail_api',
                    status        TEXT    NOT NULL DEFAULT 'available',
                    created_at    INTEGER NOT NULL DEFAULT 0,
                    updated_at    INTEGER NOT NULL DEFAULT 0,
                    mailbox_kind  TEXT    NOT NULL DEFAULT 'url',
                    mailbox_ref   TEXT    NOT NULL DEFAULT '',
                    group_name    TEXT    NOT NULL DEFAULT '',
                    oauth_done    INTEGER NOT NULL DEFAULT 0,
                    account_id    INTEGER NOT NULL DEFAULT 0,
                    note          TEXT    NOT NULL DEFAULT '',
                    leased_at     INTEGER NOT NULL DEFAULT 0,
                    registered_at INTEGER NOT NULL DEFAULT 0,
                    oauth_done_at INTEGER NOT NULL DEFAULT 0,
                    last_used_at  INTEGER NOT NULL DEFAULT 0,
                    parent_email_id INTEGER NOT NULL DEFAULT 0,
                    split_index     INTEGER NOT NULL DEFAULT 0,
                    retry_count     INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS phone_bindings (
                    email               TEXT PRIMARY KEY,
                    phone_number        TEXT    NOT NULL DEFAULT '',
                    provider            TEXT    NOT NULL DEFAULT '',
                    activation_id       TEXT    NOT NULL DEFAULT '',
                    status              TEXT    NOT NULL DEFAULT '',
                    oauth_access_token  TEXT    NOT NULL DEFAULT '',
                    oauth_refresh_token TEXT    NOT NULL DEFAULT '',
                    oauth_id_token      TEXT    NOT NULL DEFAULT '',
                    oauth_token_type    TEXT    NOT NULL DEFAULT '',
                    oauth_scope         TEXT    NOT NULL DEFAULT '',
                    oauth_expires_at    INTEGER NOT NULL DEFAULT 0,
                    oauth_updated_at    INTEGER NOT NULL DEFAULT 0,
                    created_at          INTEGER NOT NULL DEFAULT 0,
                    updated_at          INTEGER NOT NULL DEFAULT 0
                );

                -- v4/v6：按 (provider, country) 持久化的接码质量与延迟统计，用于自适应选号、早止损与校验失败冷却。
                CREATE TABLE IF NOT EXISTS sms_offer_stats (
                    provider                      TEXT    NOT NULL,
                    country                       TEXT    NOT NULL,
                    attempts                      INTEGER NOT NULL DEFAULT 0,
                    sent_ok                       INTEGER NOT NULL DEFAULT 0,
                    codes_received                INTEGER NOT NULL DEFAULT 0,
                    timeouts                      INTEGER NOT NULL DEFAULT 0,
                    number_rejected               INTEGER NOT NULL DEFAULT 0,
                    validate_rejected             INTEGER NOT NULL DEFAULT 0,
                    consecutive_validate_rejected INTEGER NOT NULL DEFAULT 0,
                    ewma_wait_secs                REAL,
                    total_spend_micros            INTEGER NOT NULL DEFAULT 0,
                    consecutive_timeouts          INTEGER NOT NULL DEFAULT 0,
                    cooldown_until_secs           INTEGER NOT NULL DEFAULT 0,
                    updated_at                    INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (provider, country)
                );

                -- v3/v6：号码订单最终动作（complete/cancel）先写意图，再执行；记录原因、报价、成本状态与早取消延期。
                CREATE TABLE IF NOT EXISTS phone_order_actions (
                    activation_id          TEXT PRIMARY KEY,
                    email                  TEXT    NOT NULL DEFAULT '',
                    provider               TEXT    NOT NULL DEFAULT '',
                    desired_action         TEXT    NOT NULL,
                    status                 TEXT    NOT NULL DEFAULT 'pending',
                    attempts               INTEGER NOT NULL DEFAULT 0,
                    last_error             TEXT    NOT NULL DEFAULT '',
                    next_attempt_at        INTEGER NOT NULL DEFAULT 0,
                    created_at             INTEGER NOT NULL DEFAULT 0,
                    updated_at             INTEGER NOT NULL DEFAULT 0,
                    done_at                INTEGER NOT NULL DEFAULT 0,
                    reason                 TEXT    NOT NULL DEFAULT '',
                    quoted_price_micros    INTEGER NOT NULL DEFAULT 0,
                    cost_status            TEXT    NOT NULL DEFAULT '',
                    early_cancel_deferrals INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_phone_order_actions_pending
                    ON phone_order_actions(status, next_attempt_at, created_at);

                -- v0.2：中间态自动恢复的退避账本，避免空闲 auto-run 每次重启都重复登录/烧邮箱验证码。
                CREATE TABLE IF NOT EXISTS account_recovery_state (
                    email          TEXT PRIMARY KEY,
                    attempts       INTEGER NOT NULL DEFAULT 0,
                    next_retry_at  INTEGER NOT NULL DEFAULT 0,
                    last_error     TEXT    NOT NULL DEFAULT '',
                    updated_at     INTEGER NOT NULL DEFAULT 0
                );

                -- v5：控制台运行记录（极窄表，只保存状态与脱敏摘要）。
                CREATE TABLE IF NOT EXISTS job_runs (
                    id           TEXT PRIMARY KEY,
                    kind         TEXT    NOT NULL,
                    mode         TEXT    NOT NULL,
                    status       TEXT    NOT NULL,
                    params_json  TEXT    NOT NULL DEFAULT '{}',
                    summary_json TEXT    NOT NULL DEFAULT '{}',
                    error        TEXT    NOT NULL DEFAULT '',
                    started_at   INTEGER NOT NULL DEFAULT 0,
                    finished_at  INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_job_runs_started ON job_runs(started_at DESC);

                -- v5：账号/订单粒度的任务阶段明细，前端任务中心与失败归因权威源。
                CREATE TABLE IF NOT EXISTS task_items (
                    id                 TEXT PRIMARY KEY,
                    run_id             TEXT    NOT NULL,
                    kind               TEXT    NOT NULL,
                    subject            TEXT    NOT NULL DEFAULT '',
                    provider_config_id TEXT    NOT NULL DEFAULT '',
                    vendor_id          TEXT    NOT NULL DEFAULT '',
                    country            TEXT    NOT NULL DEFAULT '',
                    stage              TEXT    NOT NULL DEFAULT '',
                    status             TEXT    NOT NULL DEFAULT 'queued',
                    attempt            INTEGER NOT NULL DEFAULT 1,
                    error_kind         TEXT    NOT NULL DEFAULT '',
                    error_detail       TEXT    NOT NULL DEFAULT '',
                    started_at         INTEGER NOT NULL DEFAULT 0,
                    stage_updated_at   INTEGER NOT NULL DEFAULT 0,
                    updated_at         INTEGER NOT NULL DEFAULT 0,
                    finished_at        INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_task_items_run ON task_items(run_id, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_task_items_status ON task_items(status, updated_at DESC);

                -- v5：多供应商动态配置（支持同一供应商多个价格档/账号 Profile）。
                CREATE TABLE IF NOT EXISTS provider_configs (
                    id            TEXT PRIMARY KEY,
                    kind          TEXT    NOT NULL,
                    vendor_id     TEXT    NOT NULL,
                    name          TEXT    NOT NULL,
                    enabled       INTEGER NOT NULL DEFAULT 1,
                    priority      INTEGER NOT NULL DEFAULT 100,
                    settings_json TEXT    NOT NULL DEFAULT '{}',
                    secret_ref    TEXT    NOT NULL DEFAULT '',
                    created_at    INTEGER NOT NULL DEFAULT 0,
                    updated_at    INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_provider_configs_kind ON provider_configs(kind, priority ASC);

                -- v5：控制台运行期配置键值表。
                CREATE TABLE IF NOT EXISTS app_settings (
                    key        TEXT PRIMARY KEY,
                    value_json TEXT    NOT NULL,
                    updated_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS schema_meta (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                "#,
            )
            .context("初始化 schema 失败")?;
        // 兼容旧库平滑升级（v3/v4/v5/v6 → v7）：缺列时原地补齐，不破坏历史账本。
        ensure_column(&self.conn, "sms_offer_stats", "validate_rejected", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "sms_offer_stats", "consecutive_validate_rejected", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "phone_order_actions", "reason", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "phone_order_actions", "quoted_price_micros", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "phone_order_actions", "cost_status", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "phone_order_actions", "early_cancel_deferrals", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "source", "TEXT NOT NULL DEFAULT 'register'")?;
        ensure_column(&self.conn, "accounts", "mailbox_kind", "TEXT NOT NULL DEFAULT 'none'")?;
        ensure_column(&self.conn, "accounts", "mailbox_ref", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "group_name", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "deleted_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "prev_status", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "health_status", "TEXT NOT NULL DEFAULT 'unchecked'")?;
        ensure_column(&self.conn, "accounts", "plan_type", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "trial_eligibility", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "health_error", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "health_checked_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "prev_totp_secret", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "pending_totp_secret", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "totp_rebound_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "totp_rebind_status", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "oauth_check_status", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "oauth_checked_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "plus_trial_eligible", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "team_trial_eligible", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "team_trial_state", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "promotion_state", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "promotion_label", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "promotion_checked_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "payment_qualification_state", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "payment_qualification_label", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "payment_checked_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "qualification_raw_json", "TEXT NOT NULL DEFAULT '{}'")?;
        ensure_column(&self.conn, "accounts", "prev_email", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "pending_new_email", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "email_rebound_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "email_rebind_status", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "accounts", "trial_to_plus_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "accounts", "shipped_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "email_pool", "mailbox_kind", "TEXT NOT NULL DEFAULT 'url'")?;
        ensure_column(&self.conn, "email_pool", "mailbox_ref", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "email_pool", "group_name", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "email_pool", "oauth_done", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "email_pool", "account_id", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "email_pool", "note", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(&self.conn, "email_pool", "leased_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "email_pool", "registered_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "email_pool", "oauth_done_at", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&self.conn, "email_pool", "last_used_at", "INTEGER NOT NULL DEFAULT 0")?;
        self.conn
            .execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_accounts_deleted_group ON accounts(deleted_at, group_name, id DESC);
                 CREATE INDEX IF NOT EXISTS idx_email_pool_status_group ON email_pool(status, oauth_done, group_name, id ASC);
                 CREATE TABLE IF NOT EXISTS account_device_profiles (
                     account_id       INTEGER PRIMARY KEY,
                     fingerprint_json TEXT    NOT NULL DEFAULT '',
                     created_at       INTEGER NOT NULL DEFAULT 0,
                     updated_at       INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE IF NOT EXISTS exit_ip_leases (
                     ip              TEXT PRIMARY KEY,
                     owner           TEXT NOT NULL DEFAULT '',
                     account_id      INTEGER NOT NULL DEFAULT 0,
                     claimed_at      INTEGER NOT NULL DEFAULT 0,
                     expires_at      INTEGER NOT NULL DEFAULT 0,
                     cooldown_until  INTEGER NOT NULL DEFAULT 0,
                     cooldown_reason TEXT NOT NULL DEFAULT ''
                 );
                 CREATE INDEX IF NOT EXISTS idx_exit_ip_leases_expires ON exit_ip_leases(expires_at);
                 CREATE TABLE IF NOT EXISTS account_routes (
                     account_id     INTEGER PRIMARY KEY,
                     country        TEXT NOT NULL DEFAULT '',
                     exit_ip        TEXT NOT NULL DEFAULT '',
                     org            TEXT NOT NULL DEFAULT '',
                     proxy_mode     TEXT NOT NULL DEFAULT 'static_direct',
                     proxy_url      TEXT NOT NULL DEFAULT '',
                     proxy_source   TEXT NOT NULL DEFAULT '',
                     bound_at       INTEGER NOT NULL DEFAULT 0,
                     last_ok_at     INTEGER NOT NULL DEFAULT 0,
                     last_country   TEXT NOT NULL DEFAULT '',
                     last_checked_at INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE IF NOT EXISTS gmail_activations (
                     id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                     provider_config_id TEXT    NOT NULL DEFAULT '',
                     activation_id      TEXT    NOT NULL UNIQUE,
                     root_email         TEXT    NOT NULL,
                     root_account_id    INTEGER NOT NULL DEFAULT 0,
                     fission_capacity   INTEGER NOT NULL DEFAULT 0,
                     children_done      INTEGER NOT NULL DEFAULT 0,
                     max_code_windows   INTEGER NOT NULL DEFAULT 5,
                     window_seq         INTEGER NOT NULL DEFAULT 1,
                     used_codes_json    TEXT    NOT NULL DEFAULT '[]',
                     advance_state      TEXT    NOT NULL DEFAULT 'idle',
                     last_error         TEXT    NOT NULL DEFAULT '',
                     cost_micros        INTEGER NOT NULL DEFAULT 0,
                     status             TEXT    NOT NULL DEFAULT 'active',
                     acquired_at        INTEGER NOT NULL DEFAULT 0,
                     expires_at         INTEGER NOT NULL DEFAULT 0,
                     updated_at         INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE INDEX IF NOT EXISTS idx_gmail_activations_status ON gmail_activations(status, expires_at);",
            )
            .context("创建索引失败")?;
        for (column, ddl) in [
            ("health_source", "TEXT NOT NULL DEFAULT ''"),
            ("hot_health_status", "TEXT NOT NULL DEFAULT ''"),
            ("hot_plan_type", "TEXT NOT NULL DEFAULT ''"),
            ("hot_trial_eligibility", "TEXT NOT NULL DEFAULT ''"),
            ("hot_health_error", "TEXT NOT NULL DEFAULT ''"),
            ("hot_health_http_status", "INTEGER NOT NULL DEFAULT 0"),
            ("hot_health_checked_at", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            ensure_column(&self.conn, "accounts", column, ddl)?;
        }
        ensure_column(
            &self.conn,
            "account_routes",
            "proxy_mode",
            "TEXT NOT NULL DEFAULT 'static_direct'",
        )?;
        for (column, ddl) in [
            ("parent_email_id", "INTEGER NOT NULL DEFAULT 0"),
            ("split_index", "INTEGER NOT NULL DEFAULT 0"),
            ("retry_count", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            ensure_column(&self.conn, "email_pool", column, ddl)?;
        }
        self.conn
            .execute_batch(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_email_pool_parent_split
                 ON email_pool(parent_email_id, split_index)
                 WHERE parent_email_id > 0;
                 CREATE INDEX IF NOT EXISTS idx_accounts_lower_email
                 ON accounts(lower(email));
                 CREATE INDEX IF NOT EXISTS idx_phone_bindings_lower_email
                 ON phone_bindings(lower(email));
                 CREATE INDEX IF NOT EXISTS idx_email_pool_lower_email
                 ON email_pool(lower(email));
                 CREATE TABLE IF NOT EXISTS mail_pickup_tokens (
                     token      TEXT    PRIMARY KEY,
                     email      TEXT    NOT NULL UNIQUE,
                     account_id INTEGER NOT NULL DEFAULT 0,
                     created_at INTEGER NOT NULL DEFAULT 0,
                     revoked_at INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE INDEX IF NOT EXISTS idx_mail_pickup_tokens_account
                 ON mail_pickup_tokens(account_id);",
            )
            .context("创建 email_pool / 性能加速索引失败")?;
        self.conn
            .execute(
                "INSERT INTO schema_meta(key, value) VALUES('schema_version', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![SCHEMA_VERSION.to_string()],
            )
            .context("写入 schema_version 失败")?;
        if let Some(key) = &self.db_path {
            if let Ok(mut guard) = init_cache().lock() {
                guard.insert(key.clone());
            }
        }
        Ok(())
    }

    /// 保存账号（按 email upsert），返回行 id。
    pub fn save_account(&self, account: &Account) -> Result<i64> {
        if account.email.trim().is_empty() {
            anyhow::bail!("account.email 不能为空");
        }
        let updated_at = if account.updated_at == 0 {
            now_ts()
        } else {
            account.updated_at
        };
        let created_at = if account.created_at == 0 {
            updated_at
        } else {
            account.created_at
        };
        self.conn
            .execute(
                "INSERT INTO accounts
                    (email, password, access_token, totp_secret, cookies, status, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(email) DO UPDATE SET
                    password     = excluded.password,
                    access_token = excluded.access_token,
                    totp_secret  = excluded.totp_secret,
                    cookies      = excluded.cookies,
                    status       = excluded.status,
                    updated_at   = excluded.updated_at",
                params![
                    account.email,
                    account.password,
                    account.access_token,
                    account.totp_secret,
                    account.cookies,
                    account.status,
                    created_at,
                    updated_at,
                ],
            )
            .context("写入 accounts 失败")?;
        let id = self
            .conn
            .query_row(
                "SELECT id FROM accounts WHERE email = ?1",
                params![account.email],
                |row| row.get::<_, i64>(0),
            )
            .context("读取刚写入账号的 id 失败")?;
        if matches!(
            account.status.as_str(),
            "registered" | "registered_no_2fa" | "registered_no_token" | "2fa_pending" | "imported"
        ) {
            let _ = self.conn.execute(
                "UPDATE email_pool
                 SET status        = 'registered',
                     account_id    = ?2,
                     registered_at = CASE WHEN registered_at = 0 THEN ?3 ELSE registered_at END,
                     last_used_at  = CASE WHEN last_used_at < ?3 THEN ?3 ELSE last_used_at END,
                     updated_at    = ?3
                 WHERE lower(email) = lower(?1)",
                params![account.email.trim(), id, updated_at],
            );
        }
        Ok(id)
    }

    /// 保存/覆盖账号的设备档案（完整指纹 JSON）。按稳定的 `accounts.id` 关联，
    /// 因此邮箱换绑不改这里；重试或后续 OAuth/测活/换绑读到的都是同一套设备。
    pub fn save_account_device_profile(
        &self,
        account_id: i64,
        profile: &super::fingerprint::DeviceFingerprint,
    ) -> Result<()> {
        let json = serde_json::to_string(profile).context("序列化设备指纹失败")?;
        let now = now_ts();
        self.conn
            .execute(
                "INSERT INTO account_device_profiles(account_id, fingerprint_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT(account_id) DO UPDATE SET
                    fingerprint_json = excluded.fingerprint_json,
                    updated_at       = excluded.updated_at",
                params![account_id, json, now],
            )
            .context("保存账号设备档案失败")?;
        Ok(())
    }

    /// 仅当账号尚无档案时写入（返回是否新建）。后链路为老号首次懒生成画像时用它：
    /// 并发首用/重试沿用先到者，不把已经绑定的设备覆盖成新抽的设备。
    pub fn ensure_account_device_profile(
        &self,
        account_id: i64,
        profile: &super::fingerprint::DeviceFingerprint,
    ) -> Result<bool> {
        let json = serde_json::to_string(profile).context("序列化设备指纹失败")?;
        let now = now_ts();
        let changed = self
            .conn
            .execute(
                "INSERT INTO account_device_profiles(account_id, fingerprint_json, created_at, updated_at)
                 SELECT id, ?2, ?3, ?3 FROM accounts WHERE id = ?1
                 ON CONFLICT(account_id) DO NOTHING",
                params![account_id, json, now],
            )
            .context("首次保存账号设备档案失败")?;
        Ok(changed > 0)
    }

    pub fn get_account_device_profile(
        &self,
        account_id: i64,
    ) -> Result<Option<super::fingerprint::DeviceFingerprint>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT fingerprint_json FROM account_device_profiles WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .context("查询账号设备档案失败")?;
        let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
            return Ok(None);
        };
        let fp = serde_json::from_str(&raw).context("解析账号设备档案失败")?;
        Ok(Some(fp))
    }

    /// 按当前邮箱查档案（邮箱换绑后 accounts.email 已迁移，但 id 与档案不变）。
    pub fn get_account_device_profile_by_email(
        &self,
        email: &str,
    ) -> Result<Option<super::fingerprint::DeviceFingerprint>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT p.fingerprint_json
                 FROM accounts a JOIN account_device_profiles p ON p.account_id = a.id
                 WHERE lower(a.email) = lower(?1)
                 LIMIT 1",
                params![email.trim()],
                |r| r.get(0),
            )
            .optional()
            .context("按邮箱查询账号设备档案失败")?;
        let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
            return Ok(None);
        };
        let fp = serde_json::from_str(&raw).context("解析账号设备档案失败")?;
        Ok(Some(fp))
    }

    /// 为一个已存在的账号首次绑定设备档案；返回 `(account_id, 新建的档案)`。
    /// 若并发方已先写入，则返回数据库里的既有档案而不是覆盖。
    pub fn ensure_account_device_profile_by_email(
        &self,
        email: &str,
        profile: &super::fingerprint::DeviceFingerprint,
    ) -> Result<Option<(i64, super::fingerprint::DeviceFingerprint)>> {
        let id: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM accounts WHERE lower(email) = lower(?1) LIMIT 1",
                params![email.trim()],
                |r| r.get(0),
            )
            .optional()
            .context("按邮箱定位账号失败")?;
        let Some(id) = id else {
            return Ok(None);
        };
        self.ensure_account_device_profile(id, profile)?;
        Ok(self.get_account_device_profile(id)?.map(|fp| (id, fp)))
    }

    pub fn get_account(&self, email: &str) -> Result<Option<Account>> {
        self.conn
            .query_row(
                "SELECT email, password, access_token, totp_secret, cookies, status, created_at, updated_at
                 FROM accounts WHERE email = ?1",
                params![email],
                row_to_account,
            )
            .optional()
            .context("查询 accounts 失败")
    }

    pub fn get_account_by_id(&self, id: i64) -> Result<Option<Account>> {
        self.conn
            .query_row(
                "SELECT email, password, access_token, totp_secret, cookies, status, created_at, updated_at
                 FROM accounts WHERE id = ?1",
                params![id],
                row_to_account,
            )
            .optional()
            .context("按 id 查询 accounts 失败")
    }

    /// 邮箱→持久账号 id（Codex 等只拿到 email 的链路用于稳定设备 id 派生）。
    pub fn get_account_id_by_email(&self, email: &str) -> Result<Option<i64>> {
        self.conn
            .query_row(
                "SELECT id FROM accounts WHERE lower(email) = lower(?1) LIMIT 1",
                params![email.trim()],
                |r| r.get(0),
            )
            .optional()
            .context("按邮箱定位账号 id 失败")
    }

    pub fn list_accounts(&self, limit: usize) -> Result<Vec<Account>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT email, password, access_token, totp_secret, cookies, status, created_at, updated_at
                 FROM accounts ORDER BY id DESC LIMIT ?1",
            )
            .context("准备查询语句失败")?;
        let rows = stmt
            .query_map(params![limit as i64], row_to_account)
            .context("查询 accounts 失败")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("读取 accounts 行失败")?);
        }
        Ok(out)
    }

    /// 全部账号，按 `id` 升序（排除回收站）。供凭据产物导出使用。
    pub fn list_accounts_ascending(&self) -> Result<Vec<Account>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT email, password, access_token, totp_secret, cookies, status, created_at, updated_at
                 FROM accounts WHERE deleted_at = 0 ORDER BY id ASC",
            )
            .context("准备查询语句失败")?;
        let rows = stmt
            .query_map([], row_to_account)
            .context("查询 accounts 失败")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("读取 accounts 行失败")?);
        }
        Ok(out)
    }

    /// 读取某账号的手机绑定 / OAuth 记录。
    pub fn get_phone_binding(&self, email: &str) -> Result<Option<PhoneBinding>> {
        self.conn
            .query_row(
                "SELECT email, phone_number, provider, activation_id, status,
                        oauth_access_token, oauth_refresh_token, oauth_id_token,
                        oauth_token_type, oauth_scope, oauth_expires_at, oauth_updated_at,
                        created_at, updated_at
                 FROM phone_bindings WHERE lower(email) = lower(?1)",
                params![email.trim()],
                row_to_phone_binding,
            )
            .optional()
            .context("查询 phone_bindings 失败")
    }

    /// 按 email upsert 手机绑定/OAuth 结果（`created_at` 保留首次值）。
    pub fn save_phone_binding(&self, binding: &PhoneBinding) -> Result<()> {
        if binding.email.trim().is_empty() {
            anyhow::bail!("phone_binding.email 不能为空");
        }
        let updated_at = if binding.updated_at == 0 {
            now_ts()
        } else {
            binding.updated_at
        };
        let created_at = if binding.created_at == 0 {
            updated_at
        } else {
            binding.created_at
        };
        self.conn
            .execute(
                "INSERT INTO phone_bindings
                    (email, phone_number, provider, activation_id, status,
                     oauth_access_token, oauth_refresh_token, oauth_id_token,
                     oauth_token_type, oauth_scope, oauth_expires_at, oauth_updated_at,
                     created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(email) DO UPDATE SET
                    phone_number        = excluded.phone_number,
                    provider            = excluded.provider,
                    activation_id       = excluded.activation_id,
                    status              = excluded.status,
                    oauth_access_token  = excluded.oauth_access_token,
                    oauth_refresh_token = excluded.oauth_refresh_token,
                    oauth_id_token      = excluded.oauth_id_token,
                    oauth_token_type    = excluded.oauth_token_type,
                    oauth_scope         = excluded.oauth_scope,
                    oauth_expires_at    = excluded.oauth_expires_at,
                    oauth_updated_at    = excluded.oauth_updated_at,
                    updated_at          = excluded.updated_at",
                params![
                    binding.email.trim(),
                    binding.phone_number,
                    binding.provider,
                    binding.activation_id,
                    binding.status,
                    binding.oauth_access_token,
                    binding.oauth_refresh_token,
                    binding.oauth_id_token,
                    binding.oauth_token_type,
                    binding.oauth_scope,
                    binding.oauth_expires_at,
                    binding.oauth_updated_at,
                    created_at,
                    updated_at,
                ],
            )
            .context("写入 phone_bindings 失败")?;
        if binding.status == "oauth_complete"
            && !binding.oauth_access_token.trim().is_empty()
            && !binding.oauth_refresh_token.trim().is_empty()
        {
            let _ = self.conn.execute(
                "UPDATE email_pool
                 SET oauth_done    = 1,
                     oauth_done_at = CASE WHEN oauth_done_at = 0 THEN ?2 ELSE oauth_done_at END,
                     status        = CASE WHEN status IN ('available', 'leased', 'failed') THEN 'registered' ELSE status END,
                     last_used_at  = CASE WHEN last_used_at < ?2 THEN ?2 ELSE last_used_at END,
                     updated_at    = ?2
                 WHERE lower(email) = lower(?1)",
                params![binding.email.trim(), updated_at],
            );
        }
        Ok(())
    }

    /// **先写最终动作意图**。同一 activation 只有一个最终动作记录；已 `done` 为终态不再改。
    /// 尚未 done 时允许把 cancel 升级为 complete（例如取消失败后实际已收到短信并校验成功）。
    pub fn enqueue_phone_order_action(
        &self,
        email: &str,
        provider: &str,
        activation_id: &str,
        desired_action: &str,
    ) -> Result<()> {
        self.enqueue_phone_order_action_with_delay(email, provider, activation_id, desired_action, 0)
    }

    /// 带初始宽限延迟的意图入队：活跃 worker 现场执行 `complete/cancel` 时传 30s 宽限，
    /// 避免后台对账协程在同一毫秒并发重复打远端；worker 若崩溃，30s 后自动接管。
    pub fn enqueue_phone_order_action_with_delay(
        &self,
        email: &str,
        provider: &str,
        activation_id: &str,
        desired_action: &str,
        initial_delay_secs: i64,
    ) -> Result<()> {
        self.enqueue_phone_order_action_ext(
            email,
            provider,
            activation_id,
            desired_action,
            initial_delay_secs,
            "",
            0,
            "",
        )
    }

    /// 完整意图入队：同时记录业务原因、报价（微美元）与成本状态（`settled` / `pending` / `unknown`）。
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_phone_order_action_ext(
        &self,
        email: &str,
        provider: &str,
        activation_id: &str,
        desired_action: &str,
        initial_delay_secs: i64,
        reason: &str,
        quoted_price_micros: u64,
        cost_status: &str,
    ) -> Result<()> {
        let activation_id = activation_id.trim();
        if activation_id.is_empty() {
            anyhow::bail!("order action activation_id 不能为空");
        }
        if !matches!(desired_action, "cancel" | "complete") {
            anyhow::bail!("order action 只能是 cancel 或 complete: {desired_action:?}");
        }
        let now = now_ts();
        let next_attempt_at = if initial_delay_secs > 0 {
            now.saturating_add(initial_delay_secs)
        } else {
            0
        };
        let reason_clipped: String = reason.trim().chars().take(160).collect();
        let cost_status = cost_status.trim();
        self.conn
            .execute(
                "INSERT INTO phone_order_actions
                    (activation_id, email, provider, desired_action, status, attempts, last_error,
                     next_attempt_at, created_at, updated_at, done_at, reason, quoted_price_micros, cost_status, early_cancel_deferrals)
                 VALUES (?1, ?2, ?3, ?4, 'pending', 0, '', ?6, ?5, ?5, 0, ?7, ?8, ?9, 0)
                 ON CONFLICT(activation_id) DO UPDATE SET
                    email = CASE WHEN excluded.email <> '' THEN excluded.email ELSE phone_order_actions.email END,
                    provider = CASE WHEN excluded.provider <> '' THEN excluded.provider ELSE phone_order_actions.provider END,
                    desired_action = CASE WHEN phone_order_actions.status = 'done'
                                          THEN phone_order_actions.desired_action ELSE excluded.desired_action END,
                    reason = CASE WHEN phone_order_actions.status <> 'done' AND excluded.reason <> ''
                                  THEN excluded.reason ELSE phone_order_actions.reason END,
                    quoted_price_micros = CASE WHEN excluded.quoted_price_micros > 0
                                               THEN excluded.quoted_price_micros ELSE phone_order_actions.quoted_price_micros END,
                    cost_status = CASE WHEN phone_order_actions.status <> 'done' AND excluded.cost_status <> ''
                                       THEN excluded.cost_status ELSE phone_order_actions.cost_status END,
                    updated_at = CASE WHEN phone_order_actions.status = 'done'
                                      THEN phone_order_actions.updated_at ELSE excluded.updated_at END",
                params![
                    activation_id,
                    email.trim(),
                    provider.trim(),
                    desired_action,
                    now,
                    next_attempt_at,
                    reason_clipped,
                    quoted_price_micros as i64,
                    cost_status
                ],
            )
            .context("写入 phone_order_actions 失败")?;
        Ok(())
    }

    /// 供应商返回 `EARLY_CANCEL_DENIED` / `CANNOT_BEFORE_2_MIN` 时延期取消，不消耗常规失败重试预算。
    pub fn defer_phone_order_early_cancel(
        &self,
        activation_id: &str,
        detail: &str,
        next_attempt_at: i64,
    ) -> Result<()> {
        let now = now_ts();
        let clipped: String = detail.chars().take(800).collect();
        self.conn
            .execute(
                "UPDATE phone_order_actions SET
                    status = 'pending',
                    last_error = ?2,
                    next_attempt_at = ?3,
                    early_cancel_deferrals = early_cancel_deferrals + 1,
                    updated_at = ?4
                 WHERE activation_id = ?1 AND status <> 'done'",
                params![activation_id.trim(), clipped, next_attempt_at, now],
            )
            .context("记录早取消延期失败")?;
        Ok(())
    }

    /// 记录一次远端执行结果：confirmed→done；失败保持 pending；累计 8 次仍未确认转 needs_review。
    pub fn record_phone_order_action_result(
        &self,
        activation_id: &str,
        confirmed: bool,
        detail: &str,
        next_attempt_at: i64,
    ) -> Result<()> {
        let now = now_ts();
        let clipped: String = detail.chars().take(800).collect();
        self.conn
            .execute(
                "UPDATE phone_order_actions SET
                    status = CASE
                        WHEN ?2 = 1 THEN 'done'
                        WHEN attempts + 1 >= 8 THEN 'needs_review'
                        ELSE 'pending' END,
                    attempts = attempts + 1,
                    last_error = ?3,
                    next_attempt_at = CASE WHEN ?2 = 1 THEN 0 ELSE ?4 END,
                    updated_at = ?5,
                    done_at = CASE WHEN ?2 = 1 THEN ?5 ELSE done_at END
                 WHERE activation_id = ?1",
                params![activation_id.trim(), if confirmed { 1i64 } else { 0i64 }, clipped, next_attempt_at, now],
            )
            .context("更新 phone_order_actions 结果失败")?;
        Ok(())
    }

    /// 当前到期应执行的最终动作，按创建时间/activation 稳定排序。
    pub fn list_due_phone_order_actions(&self, now: i64) -> Result<Vec<PhoneOrderAction>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT activation_id, email, provider, desired_action, status, attempts, last_error,
                        next_attempt_at, created_at, updated_at, done_at,
                        reason, quoted_price_micros, cost_status, early_cancel_deferrals
                 FROM phone_order_actions
                 WHERE status = 'pending' AND next_attempt_at <= ?1
                 ORDER BY created_at ASC, activation_id ASC",
            )
            .context("准备查询 phone_order_actions 失败")?;
        let rows = stmt
            .query_map(params![now], row_to_phone_order_action)
            .context("查询 phone_order_actions 失败")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("读取 phone_order_actions 行失败")?);
        }
        Ok(out)
    }

    pub fn get_phone_order_action(&self, activation_id: &str) -> Result<Option<PhoneOrderAction>> {
        self.conn
            .query_row(
                "SELECT activation_id, email, provider, desired_action, status, attempts, last_error,
                        next_attempt_at, created_at, updated_at, done_at,
                        reason, quoted_price_micros, cost_status, early_cancel_deferrals
                 FROM phone_order_actions WHERE activation_id = ?1",
                params![activation_id.trim()],
                row_to_phone_order_action,
            )
            .optional()
            .context("按 activation_id 查询 phone_order_actions 失败")
    }

    /// 自动恢复是否到期：从未失败过，或 next_retry_at <= now。
    pub fn recovery_is_due(&self, email: &str, now: i64) -> Result<bool> {
        let next: Option<i64> = self
            .conn
            .query_row(
                "SELECT next_retry_at FROM account_recovery_state WHERE lower(email) = lower(?1)",
                params![email.trim()], |row| row.get(0),
            )
            .optional()
            .context("读取 account_recovery_state 失败")?;
        Ok(next.map(|t| t <= now).unwrap_or(true))
    }

    /// 当前累计失败次数（无记录为0），用于计算下一次指数退避。
    pub fn recovery_attempts(&self, email: &str) -> Result<i64> {
        let n: Option<i64> = self.conn.query_row(
            "SELECT attempts FROM account_recovery_state WHERE lower(email)=lower(?1)",
            params![email.trim()], |row| row.get(0),
        ).optional().context("读取恢复尝试次数失败")?;
        Ok(n.unwrap_or(0))
    }

    /// 记录一次恢复失败并返回累计失败次数（用于计算下一次退避）。
    pub fn record_recovery_failure(&self, email: &str, error: &str, next_retry_at: i64) -> Result<i64> {
        let now = now_ts();
        let clipped: String = error.chars().take(800).collect();
        self.conn.execute(
            "INSERT INTO account_recovery_state(email, attempts, next_retry_at, last_error, updated_at)
             VALUES (?1, 1, ?2, ?3, ?4)
             ON CONFLICT(email) DO UPDATE SET
                attempts = account_recovery_state.attempts + 1,
                next_retry_at = excluded.next_retry_at,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at",
            params![email.trim(), next_retry_at, clipped, now],
        ).context("写入 account_recovery_state 失败")?;
        self.conn.query_row(
            "SELECT attempts FROM account_recovery_state WHERE email = ?1",
            params![email.trim()], |row| row.get(0),
        ).context("回读恢复失败次数失败")
    }

    /// 恢复成功（或进入终态）后清除失败退避。
    pub fn clear_recovery_state(&self, email: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM account_recovery_state WHERE lower(email) = lower(?1)",
            params![email.trim()],
        ).context("清除 account_recovery_state 失败")?;
        Ok(())
    }

    /// 所有尚未形成最终手机成品的绑定行，供启动恢复器识别“崩溃时仍在途/未确认关闭”的订单。
    pub fn list_unsettled_phone_bindings(&self) -> Result<Vec<PhoneBinding>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT email, phone_number, provider, activation_id, status,
                        oauth_access_token, oauth_refresh_token, oauth_id_token,
                        oauth_token_type, oauth_scope, oauth_expires_at, oauth_updated_at,
                        created_at, updated_at
                 FROM phone_bindings
                 WHERE status <> 'oauth_complete' AND trim(activation_id) <> ''
                 ORDER BY created_at ASC, email ASC",
            )
            .context("准备查询未结算 phone_bindings 失败")?;
        let rows = stmt
            .query_map([], row_to_phone_binding)
            .context("查询未结算 phone_bindings 失败")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("读取未结算 phone_bindings 行失败")?);
        }
        Ok(out)
    }

    /// 全部成品：账号四要素齐全 + 手机号非空 + OAuth AT/RT 非空且状态 `oauth_complete`。
    /// 按 accounts.id 升序（注册先后）。
    pub fn list_complete_phone_accounts(&self) -> Result<Vec<PhoneAccount>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT a.id, a.email, a.password, a.totp_secret, a.access_token,
                        b.phone_number, b.oauth_access_token, b.oauth_refresh_token,
                        b.oauth_id_token, b.oauth_token_type, b.oauth_scope,
                        b.oauth_expires_at, b.oauth_updated_at
                 FROM accounts a
                 JOIN phone_bindings b ON lower(b.email) = lower(a.email)
                 WHERE a.status = 'registered'
                   AND a.deleted_at = 0
                   AND trim(a.password) <> ''
                   AND trim(a.totp_secret) <> ''
                   AND trim(a.access_token) <> ''
                   AND b.status = 'oauth_complete'
                   AND trim(b.phone_number) <> ''
                   AND trim(b.oauth_access_token) <> ''
                   AND trim(b.oauth_refresh_token) <> ''
                 ORDER BY a.id ASC",
            )
            .context("准备手机成品查询失败")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PhoneAccount {
                    account_id: row.get(0)?,
                    email: row.get(1)?,
                    password: row.get(2)?,
                    totp_secret: row.get(3)?,
                    chatgpt_access_token: row.get(4)?,
                    phone_number: row.get(5)?,
                    oauth_access_token: row.get(6)?,
                    oauth_refresh_token: row.get(7)?,
                    oauth_id_token: row.get(8)?,
                    oauth_token_type: row.get(9)?,
                    oauth_scope: row.get(10)?,
                    oauth_expires_at: row.get(11)?,
                    oauth_updated_at: row.get(12)?,
                })
            })
            .context("查询手机成品失败")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("读取手机成品行失败")?);
        }
        Ok(out)
    }

    /// 全部未删除账号连同主键 id，按 id 升序；批处理用来为每个账号分配独立代理 sid。
    pub fn list_accounts_with_ids_ascending(&self) -> Result<Vec<(i64, Account)>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, email, password, access_token, totp_secret, cookies, status, created_at, updated_at
                 FROM accounts WHERE deleted_at = 0 ORDER BY id ASC",
            )
            .context("准备查询语句失败")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    Account {
                        email: row.get(1)?,
                        password: row.get(2)?,
                        access_token: row.get(3)?,
                        totp_secret: row.get(4)?,
                        cookies: row.get(5)?,
                        status: row.get(6)?,
                        created_at: row.get(7)?,
                        updated_at: row.get(8)?,
                    },
                ))
            })
            .context("查询 accounts(id) 失败")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("读取 accounts(id) 行失败")?);
        }
        Ok(out)
    }

    pub fn count(&self) -> Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get::<_, i64>(0))
            .context("统计 accounts 失败")
    }

    pub fn schema_version(&self) -> Result<i64> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()
            .context("读取 schema_version 失败")?;
        Ok(raw.and_then(|v| v.parse().ok()).unwrap_or(0))
    }
}

fn row_to_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<Account> {
    Ok(Account {
        email: row.get(0)?,
        password: row.get(1)?,
        access_token: row.get(2)?,
        totp_secret: row.get(3)?,
        cookies: row.get(4)?,
        status: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn row_to_phone_binding(row: &rusqlite::Row<'_>) -> rusqlite::Result<PhoneBinding> {
    Ok(PhoneBinding {
        email: row.get(0)?,
        phone_number: row.get(1)?,
        provider: row.get(2)?,
        activation_id: row.get(3)?,
        status: row.get(4)?,
        oauth_access_token: row.get(5)?,
        oauth_refresh_token: row.get(6)?,
        oauth_id_token: row.get(7)?,
        oauth_token_type: row.get(8)?,
        oauth_scope: row.get(9)?,
        oauth_expires_at: row.get(10)?,
        oauth_updated_at: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
    })
}

fn row_to_phone_order_action(row: &rusqlite::Row<'_>) -> rusqlite::Result<PhoneOrderAction> {
    Ok(PhoneOrderAction {
        activation_id: row.get(0)?,
        email: row.get(1)?,
        provider: row.get(2)?,
        desired_action: row.get(3)?,
        status: row.get(4)?,
        attempts: row.get(5)?,
        last_error: row.get(6)?,
        next_attempt_at: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        done_at: row.get(10)?,
        reason: row.get(11)?,
        quoted_price_micros: row.get::<_, i64>(12)?.max(0) as u64,
        cost_status: row.get(13)?,
        early_cancel_deferrals: row.get(14)?,
    })
}

fn ensure_column(conn: &Connection, table: &str, col: &str, ddl: &str) -> Result<()> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .with_context(|| format!("读取 {table} 表结构失败"))?;
    let existing: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if existing.iter().any(|name| name.eq_ignore_ascii_case(col)) {
        return Ok(());
    }
    conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {ddl};"))
        .with_context(|| format!("为 {table} 添加列 {col} 失败"))?;
    Ok(())
}

/// 持久化接码候选 `(provider, country)` 统计行。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SmsOfferStatRow {
    pub provider: String,
    pub country: String,
    pub attempts: u64,
    pub sent_ok: u64,
    pub codes_received: u64,
    pub timeouts: u64,
    pub number_rejected: u64,
    pub validate_rejected: u64,
    pub consecutive_validate_rejected: u32,
    pub ewma_wait_secs: Option<f64>,
    pub total_spend_micros: u64,
    pub consecutive_timeouts: u32,
    pub cooldown_until_secs: u64,
}

impl Store {
    pub fn load_sms_offer_stats(&self) -> Result<Vec<SmsOfferStatRow>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT provider, country, attempts, sent_ok, codes_received, timeouts,
                        number_rejected, validate_rejected, consecutive_validate_rejected,
                        ewma_wait_secs, total_spend_micros,
                        consecutive_timeouts, cooldown_until_secs
                 FROM sms_offer_stats",
            )
            .context("准备查询 sms_offer_stats 失败")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SmsOfferStatRow {
                    provider: row.get(0)?,
                    country: row.get(1)?,
                    attempts: row.get::<_, i64>(2)?.max(0) as u64,
                    sent_ok: row.get::<_, i64>(3)?.max(0) as u64,
                    codes_received: row.get::<_, i64>(4)?.max(0) as u64,
                    timeouts: row.get::<_, i64>(5)?.max(0) as u64,
                    number_rejected: row.get::<_, i64>(6)?.max(0) as u64,
                    validate_rejected: row.get::<_, i64>(7)?.max(0) as u64,
                    consecutive_validate_rejected: row.get::<_, i64>(8)?.max(0) as u32,
                    ewma_wait_secs: row.get(9)?,
                    total_spend_micros: row.get::<_, i64>(10)?.max(0) as u64,
                    consecutive_timeouts: row.get::<_, i64>(11)?.max(0) as u32,
                    cooldown_until_secs: row.get::<_, i64>(12)?.max(0) as u64,
                })
            })
            .context("查询 sms_offer_stats 失败")?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.context("读取 sms_offer_stats 行失败")?);
        }
        Ok(out)
    }

    pub fn upsert_sms_offer_stat(&self, stat: &SmsOfferStatRow) -> Result<()> {
        let now = now_ts();
        self.conn
            .execute(
                "INSERT INTO sms_offer_stats
                    (provider, country, attempts, sent_ok, codes_received, timeouts,
                     number_rejected, validate_rejected, consecutive_validate_rejected,
                     ewma_wait_secs, total_spend_micros,
                     consecutive_timeouts, cooldown_until_secs, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(provider, country) DO UPDATE SET
                    attempts = excluded.attempts,
                    sent_ok = excluded.sent_ok,
                    codes_received = excluded.codes_received,
                    timeouts = excluded.timeouts,
                    number_rejected = excluded.number_rejected,
                    validate_rejected = excluded.validate_rejected,
                    consecutive_validate_rejected = excluded.consecutive_validate_rejected,
                    ewma_wait_secs = excluded.ewma_wait_secs,
                    total_spend_micros = excluded.total_spend_micros,
                    consecutive_timeouts = excluded.consecutive_timeouts,
                    cooldown_until_secs = excluded.cooldown_until_secs,
                    updated_at = excluded.updated_at",
                params![
                    stat.provider.trim(),
                    stat.country.trim(),
                    stat.attempts as i64,
                    stat.sent_ok as i64,
                    stat.codes_received as i64,
                    stat.timeouts as i64,
                    stat.number_rejected as i64,
                    stat.validate_rejected as i64,
                    stat.consecutive_validate_rejected as i64,
                    stat.ewma_wait_secs,
                    stat.total_spend_micros as i64,
                    stat.consecutive_timeouts as i64,
                    stat.cooldown_until_secs as i64,
                    now
                ],
            )
            .context("写入 sms_offer_stats 失败")?;
        Ok(())
    }
}

type DbJob = Box<dyn FnOnce(&Store) + Send + 'static>;

/// SQLite 单写入线程句柄（Single-Writer）：
/// 多个并发异步任务通过 channel 串行提交到同一条已初始化连接，
/// 彻底消除反复 `Store::open` / `init()` 与 `SQLITE_BUSY` 竞争抖动。
/// 当全部克隆被 drop 后，写入线程自然退出，不泄漏文件句柄。
#[derive(Clone)]
pub struct DbWriter {
    tx: tokio::sync::mpsc::UnboundedSender<DbJob>,
}

impl DbWriter {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<()>>();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<DbJob>();
        std::thread::Builder::new()
            .name("sqlite-writer".to_string())
            .spawn(move || {
                let store = match Store::open(&path).and_then(|s| {
                    s.init()?;
                    Ok(s)
                }) {
                    Ok(s) => {
                        let _ = ready_tx.send(Ok(()));
                        s
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                while let Some(job) = rx.blocking_recv() {
                    job(&store);
                }
            })
            .context("启动 SQLite single-writer 线程失败")?;
        ready_rx
            .recv()
            .context("SQLite single-writer 启动握手失败")??;
        Ok(Self { tx })
    }

    pub async fn call<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Store) -> Result<T> + Send + 'static,
    {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Box::new(move |store| {
                let _ = reply_tx.send(f(store));
            }))
            .map_err(|_| anyhow::anyhow!("SQLite single-writer 已关闭"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("SQLite single-writer 未返回结果"))?
    }
}

/// 控制台运行记录（`job_runs`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JobRunRow {
    pub id: String,
    pub kind: String,
    pub mode: String,
    pub status: String,
    pub params_json: String,
    pub summary_json: String,
    pub error: String,
    pub started_at: i64,
    pub finished_at: i64,
}

/// 账号/订单粒度任务明细（`task_items`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TaskItemRow {
    pub id: String,
    pub run_id: String,
    pub kind: String,
    pub subject: String,
    pub provider_config_id: String,
    pub vendor_id: String,
    pub country: String,
    pub stage: String,
    pub status: String,
    pub attempt: i64,
    pub error_kind: String,
    pub error_detail: String,
    pub started_at: i64,
    pub stage_updated_at: i64,
    pub updated_at: i64,
    pub finished_at: i64,
}

/// 多供应商动态配置行（`provider_configs`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProviderConfigRow {
    pub id: String,
    pub kind: String,
    pub vendor_id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: i64,
    pub settings_json: String,
    pub secret_ref: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 账号台账列表投影（联合 `accounts` + `phone_bindings`，默认不含明文凭据与 `mailbox_ref`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountListRow {
    pub id: i64,
    pub email: String,
    pub status: String,
    pub source: String,
    pub mailbox_kind: String,
    pub has_mailbox: bool,
    pub group_name: String,
    pub deleted_at: i64,
    pub has_password: bool,
    pub has_totp: bool,
    pub has_access_token: bool,
    pub has_cookies: bool,
    pub phone_number_masked: String,
    pub phone_provider: String,
    pub phone_status: String,
    pub has_oauth_tokens: bool,
    #[serde(default)]
    pub at_phone_verified: bool,
    pub health_status: String,
    pub plan_type: String,
    pub trial_eligibility: String,
    pub health_error: String,
    pub health_checked_at: i64,
    pub totp_rebound_at: i64,
    pub totp_rebind_status: String,
    pub oauth_check_status: String,
    pub oauth_checked_at: i64,
    /// 资格检测（v11）：仅 coupon 肯定答复才为真；空 state 表示尚未检测。
    pub plus_trial_eligible: bool,
    pub team_trial_eligible: bool,
    pub team_trial_state: String,
    pub promotion_state: String,
    pub promotion_label: String,
    pub promotion_checked_at: i64,
    pub payment_qualification_state: String,
    pub payment_qualification_label: String,
    pub payment_checked_at: i64,
    /// 邮箱换绑（v12）：保留原邮箱与换绑状态，便于溯源与防失联恢复。
    pub prev_email: String,
    pub pending_new_email: String,
    pub email_rebound_at: i64,
    pub email_rebind_status: String,
    /// 资格号转正为 Plus 的首次检测时间与人工出库时间（v19，换绑与复测不清除）。
    #[serde(default)]
    pub trial_to_plus_at: i64,
    #[serde(default)]
    pub shipped_at: i64,
    /// 出口路由与设备指纹摘要（v13-v15，不含代理凭据与明文 cookie）。
    #[serde(default)]
    pub route_country: String,
    #[serde(default)]
    pub route_exit_ip: String,
    #[serde(default)]
    pub route_org: String,
    #[serde(default)]
    pub route_proxy_mode: String,
    #[serde(default)]
    pub route_last_country: String,
    #[serde(default)]
    pub fp_id: String,
    #[serde(default)]
    pub fp_country: String,
    #[serde(default)]
    pub fp_emulation: String,
    #[serde(default)]
    pub fp_platform: String,
    #[serde(default)]
    pub fp_timezone: String,
    #[serde(default)]
    pub fp_lang: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 账号详情扩展元信息（不含明文密码/TOTP/mailbox_ref）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountMeta {
    pub source: String,
    pub mailbox_kind: String,
    pub mailbox_ref: String,
    pub group_name: String,
    pub deleted_at: i64,
    pub health_status: String,
    pub plan_type: String,
    pub trial_eligibility: String,
    pub health_error: String,
    pub health_checked_at: i64,
    pub prev_totp_secret: String,
    pub pending_totp_secret: String,
    pub totp_rebound_at: i64,
    pub totp_rebind_status: String,
    pub oauth_check_status: String,
    pub oauth_checked_at: i64,
    pub prev_email: String,
    pub pending_new_email: String,
    pub email_rebound_at: i64,
    pub email_rebind_status: String,
    pub trial_to_plus_at: i64,
    pub shipped_at: i64,
}

/// 总览页聚合计数（单次只读查询）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OverviewCounts {
    pub total_accounts: u64,
    pub registered_2fa: u64,
    pub phone_oauth_complete: u64,
    pub pending_recovery: u64,
    pub mfa_needs_recovery: u64,
    pub orders_pending: u64,
    pub orders_needs_review: u64,
    pub runs_total: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PageResult<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub limit: usize,
    pub offset: usize,
}

fn mask_phone_preview(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let digits: Vec<char> = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    let prefix = if trimmed.starts_with('+') { "+" } else { "" };
    if digits.len() <= 5 {
        return format!("{prefix}{}****", digits.iter().collect::<String>());
    }
    let head: String = digits.iter().take(2).collect();
    let tail: String = digits.iter().skip(digits.len() - 4).collect();
    format!("{prefix}{head}****{tail}")
}

impl Store {
    pub fn clear_sms_offer_cooldown(&self, provider: Option<&str>, country: Option<&str>) -> Result<usize> {
        let now = now_ts();
        let changed = match (provider.map(str::trim).filter(|s| !s.is_empty()), country.map(str::trim).filter(|s| !s.is_empty())) {
            (Some(p), Some(c)) => self.conn.execute(
                "UPDATE sms_offer_stats SET cooldown_until_secs = 0, consecutive_timeouts = 0, consecutive_validate_rejected = 0, updated_at = ?3
                 WHERE provider = ?1 AND country = ?2",
                params![p, c, now],
            )?,
            (Some(p), None) => self.conn.execute(
                "UPDATE sms_offer_stats SET cooldown_until_secs = 0, consecutive_timeouts = 0, consecutive_validate_rejected = 0, updated_at = ?2
                 WHERE provider = ?1",
                params![p, now],
            )?,
            _ => self.conn.execute(
                "UPDATE sms_offer_stats SET cooldown_until_secs = 0, consecutive_timeouts = 0, consecutive_validate_rejected = 0, updated_at = ?1",
                params![now],
            )?,
        };
        Ok(changed)
    }

    /// 服务启动时清理上次进程异常退出/重启遗留的 `running`/`draining` 任务与未结束子项，
    /// 避免历史运行页和任务明细长期残留僵尸“运行中”状态。
    pub fn cleanup_interrupted_runs(&self, now: i64) -> Result<(usize, usize)> {
        let runs = self
            .conn
            .execute(
                "UPDATE job_runs
                 SET status = 'stopped',
                     finished_at = CASE WHEN finished_at = 0 THEN ?1 ELSE finished_at END,
                     error = CASE WHEN trim(error) = '' THEN '服务重启中断' ELSE error END
                 WHERE status IN ('running', 'draining')",
                params![now],
            )
            .context("清理残留 job_runs 失败")?;
        let tasks = self
            .conn
            .execute(
                "UPDATE task_items
                 SET status = 'cancelled',
                     finished_at = ?1,
                     updated_at = ?1,
                     error_kind = CASE WHEN trim(error_kind) = '' THEN 'interrupted' ELSE error_kind END,
                     error_detail = CASE WHEN trim(error_detail) = '' THEN '服务重启中断' ELSE error_detail END
                 WHERE finished_at = 0",
                params![now],
            )
            .context("清理残留 task_items 失败")?;
        Ok((runs, tasks))
    }

    pub fn upsert_job_run(&self, row: &JobRunRow) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO job_runs
                    (id, kind, mode, status, params_json, summary_json, error, started_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    summary_json = excluded.summary_json,
                    error = excluded.error,
                    finished_at = excluded.finished_at",
                params![
                    row.id,
                    row.kind,
                    row.mode,
                    row.status,
                    row.params_json,
                    row.summary_json,
                    row.error,
                    row.started_at,
                    row.finished_at
                ],
            )
            .context("写入 job_runs 失败")?;
        Ok(())
    }

    pub fn get_job_run(&self, run_id: &str) -> Result<Option<JobRunRow>> {
        self.conn
            .query_row(
                "SELECT id, kind, mode, status, params_json, summary_json, error, started_at, finished_at
                 FROM job_runs WHERE id = ?1",
                params![run_id.trim()],
                |r| {
                    Ok(JobRunRow {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        mode: r.get(2)?,
                        status: r.get(3)?,
                        params_json: r.get(4)?,
                        summary_json: r.get(5)?,
                        error: r.get(6)?,
                        started_at: r.get(7)?,
                        finished_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .context("查询 job_runs 失败")
    }

    pub fn list_failed_task_items_for_run(&self, run_id: &str) -> Result<Vec<TaskItemRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, run_id, kind, subject, provider_config_id, vendor_id, country,
                    stage, status, attempt, error_kind, error_detail,
                    started_at, stage_updated_at, updated_at, finished_at
             FROM task_items
             WHERE run_id = ?1 AND status = 'failed'
             ORDER BY updated_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![run_id.trim()], |r| {
            Ok(TaskItemRow {
                id: r.get(0)?,
                run_id: r.get(1)?,
                kind: r.get(2)?,
                subject: r.get(3)?,
                provider_config_id: r.get(4)?,
                vendor_id: r.get(5)?,
                country: r.get(6)?,
                stage: r.get(7)?,
                status: r.get(8)?,
                attempt: r.get(9)?,
                error_kind: r.get(10)?,
                error_detail: r.get(11)?,
                started_at: r.get(12)?,
                stage_updated_at: r.get(13)?,
                updated_at: r.get(14)?,
                finished_at: r.get(15)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 列出指定分组（或全部）在时间窗口内处于 `failed` / `splittable` / `pending_otp` / `registered_no_token` 的 `email_pool` 记录。
    pub fn list_email_pool_by_group(&self, group_name: &str) -> Result<Vec<EmailPoolRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {EMAIL_POOL_SELECT_COLS}
             FROM email_pool
             WHERE group_name = ?1
             ORDER BY id ASC"
        ))?;
        let rows = stmt.query_map(params![group_name.trim()], row_to_email_pool)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 将未建号的失败母号原子释放为 `available` 并递增 `retry_count`（严格受 `max_retries` 保护）。
    pub fn release_failed_root_for_retry(
        &self,
        email_pool_id: i64,
        max_retries: i64,
        now: i64,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE email_pool
             SET status = 'available',
                 note = '',
                 leased_at = 0,
                 retry_count = retry_count + 1,
                 updated_at = ?2
             WHERE id = ?1
               AND parent_email_id = 0
               AND status = 'failed'
               AND retry_count < ?3
               AND NOT EXISTS (
                   SELECT 1 FROM accounts a WHERE lower(a.email) = lower(email_pool.email)
               )",
            params![email_pool_id, now, max_retries],
        )?;
        Ok(changed > 0)
    }

    /// 原子清理已过期的 `pending_otp` 占位号（仅当无 AT、无 TOTP、无 phone_bindings 且未达 `max_retries`）：
    /// * 母号：删除占位记录并将 `email_pool` 释放为 `available`、`retry_count + 1`；
    /// * 子号：删除占位记录与子号 `email_pool` 行，并递增母号 `retry_count`，让母号重新可做 1:2 分裂。
    pub fn cleanup_expired_pending_otp_for_retry(
        &self,
        account_id: i64,
        max_retries: i64,
        min_age_secs: i64,
        now: i64,
    ) -> Result<PendingOtpResetOutcome> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<PendingOtpResetOutcome> {
            let acc: Option<(String, String, String, String, i64)> = self
                .conn
                .query_row(
                    "SELECT email, status, access_token, totp_secret, updated_at
                     FROM accounts
                     WHERE id = ?1 AND deleted_at = 0",
                    params![account_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((email, status, at, totp, updated_at)) = acc else {
                return Ok(PendingOtpResetOutcome::Skipped("missing".to_string()));
            };
            if status != "pending_otp" || !at.trim().is_empty() || !totp.trim().is_empty() {
                return Ok(PendingOtpResetOutcome::Skipped("not_empty_pending_otp".to_string()));
            }
            if now.saturating_sub(updated_at) < min_age_secs {
                return Ok(PendingOtpResetOutcome::Skipped("fresh_pending_otp".to_string()));
            }
            let has_phone: i64 = self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM phone_bindings WHERE lower(email) = lower(?1))",
                params![email],
                |r| r.get(0),
            )?;
            if has_phone != 0 {
                return Ok(PendingOtpResetOutcome::Skipped("has_phone_binding".to_string()));
            }
            let pool_row: Option<(i64, i64, i64)> = self
                .conn
                .query_row(
                    "SELECT id, parent_email_id, retry_count FROM email_pool WHERE lower(email) = lower(?1) LIMIT 1",
                    params![email],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((pool_id, parent_id, retry_count)) = pool_row else {
                return Ok(PendingOtpResetOutcome::Skipped("no_pool_row".to_string()));
            };
            if parent_id > 0 {
                let parent_retries: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT retry_count FROM email_pool WHERE id = ?1",
                        params![parent_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(pr) = parent_retries else {
                    return Ok(PendingOtpResetOutcome::Skipped("missing_parent".to_string()));
                };
                if pr >= max_retries {
                    return Ok(PendingOtpResetOutcome::Skipped("max_retries".to_string()));
                }
                self.conn.execute("DELETE FROM account_device_profiles WHERE account_id = ?1", params![account_id])?;
                self.conn.execute("DELETE FROM account_routes WHERE account_id = ?1", params![account_id])?;
                self.conn.execute("DELETE FROM account_recovery_state WHERE lower(email) = lower(?1)", params![email])?;
                self.conn.execute("DELETE FROM accounts WHERE id = ?1", params![account_id])?;
                self.conn.execute("DELETE FROM email_pool WHERE id = ?1 AND status <> 'registered'", params![pool_id])?;
                self.conn.execute(
                    "UPDATE email_pool SET retry_count = retry_count + 1, updated_at = ?2 WHERE id = ?1",
                    params![parent_id, now],
                )?;
                Ok(PendingOtpResetOutcome::ReleasedChildForRoot(parent_id))
            } else {
                // 母号在 user/register 返回 200 后远端已推进注册步骤；禁止硬删本地 pending_otp
                // 或放回邮箱池重走 user/register（实测必回 400 invalid_auth_step），改为保留给 recover 续跑。
                let _ = (pool_id, retry_count);
                Ok(PendingOtpResetOutcome::Skipped("root_already_registered_step".to_string()))
            }
        })();
        match res {
            Ok(val) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn list_job_runs(&self, limit: usize, offset: usize) -> Result<PageResult<JobRunRow>> {
        let limit = limit.clamp(1, 200);
        let total: u64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM job_runs", [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, mode, status, params_json, summary_json, error, started_at, finished_at
             FROM job_runs ORDER BY started_at DESC, id DESC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt.query_map(params![limit as i64, offset as i64], |r| {
            Ok(JobRunRow {
                id: r.get(0)?,
                kind: r.get(1)?,
                mode: r.get(2)?,
                status: r.get(3)?,
                params_json: r.get(4)?,
                summary_json: r.get(5)?,
                error: r.get(6)?,
                started_at: r.get(7)?,
                finished_at: r.get(8)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(PageResult { items, total, limit, offset })
    }

    pub fn upsert_task_item(&self, row: &TaskItemRow) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO task_items
                    (id, run_id, kind, subject, provider_config_id, vendor_id, country,
                     stage, status, attempt, error_kind, error_detail,
                     started_at, stage_updated_at, updated_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT(id) DO UPDATE SET
                    subject = excluded.subject,
                    provider_config_id = excluded.provider_config_id,
                    vendor_id = excluded.vendor_id,
                    country = excluded.country,
                    stage = excluded.stage,
                    status = excluded.status,
                    attempt = excluded.attempt,
                    error_kind = excluded.error_kind,
                    error_detail = excluded.error_detail,
                    stage_updated_at = excluded.stage_updated_at,
                    updated_at = excluded.updated_at,
                    finished_at = excluded.finished_at",
                params![
                    row.id,
                    row.run_id,
                    row.kind,
                    row.subject,
                    row.provider_config_id,
                    row.vendor_id,
                    row.country,
                    row.stage,
                    row.status,
                    row.attempt,
                    row.error_kind,
                    row.error_detail,
                    row.started_at,
                    row.stage_updated_at,
                    row.updated_at,
                    row.finished_at
                ],
            )
            .context("写入 task_items 失败")?;
        Ok(())
    }

    pub fn list_task_items(
        &self,
        run_id: Option<&str>,
        status: Option<&str>,
        kind: Option<&str>,
        error_kind: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PageResult<TaskItemRow>> {
        let limit = limit.clamp(1, 200);
        let run_f = run_id.unwrap_or("").trim().to_string();
        let status_f = status.unwrap_or("").trim().to_string();
        let kind_f = kind.unwrap_or("").trim().to_string();
        let err_f = error_kind.unwrap_or("").trim().to_string();
        let q = search.unwrap_or("").trim().to_ascii_lowercase();
        let like = format!("%{q}%");

        let where_sql = "WHERE (?1 = '' OR run_id = ?1)
                           AND (?2 = '' OR status = ?2)
                           AND (?3 = '' OR kind = ?3)
                           AND (?4 = '' OR error_kind = ?4)
                           AND (?5 = '' OR lower(subject) LIKE ?6 OR lower(country) LIKE ?6 OR lower(vendor_id) LIKE ?6 OR lower(error_detail) LIKE ?6)";
        let total: u64 = self
            .conn
            .query_row(
                &format!("SELECT COUNT(*) FROM task_items {where_sql}"),
                params![run_f, status_f, kind_f, err_f, q, like],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, run_id, kind, subject, provider_config_id, vendor_id, country,
                    stage, status, attempt, error_kind, error_detail,
                    started_at, stage_updated_at, updated_at, finished_at
             FROM task_items {where_sql}
             ORDER BY updated_at DESC, id DESC LIMIT ?7 OFFSET ?8"
        ))?;
        let rows = stmt.query_map(
            params![run_f, status_f, kind_f, err_f, q, like, limit as i64, offset as i64],
            |r| {
                Ok(TaskItemRow {
                    id: r.get(0)?,
                    run_id: r.get(1)?,
                    kind: r.get(2)?,
                    subject: r.get(3)?,
                    provider_config_id: r.get(4)?,
                    vendor_id: r.get(5)?,
                    country: r.get(6)?,
                    stage: r.get(7)?,
                    status: r.get(8)?,
                    attempt: r.get(9)?,
                    error_kind: r.get(10)?,
                    error_detail: r.get(11)?,
                    started_at: r.get(12)?,
                    stage_updated_at: r.get(13)?,
                    updated_at: r.get(14)?,
                    finished_at: r.get(15)?,
                })
            },
        )?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(PageResult { items, total, limit, offset })
    }

    pub fn list_provider_configs(&self, kind: Option<&str>) -> Result<Vec<ProviderConfigRow>> {
        let kind_f = kind.unwrap_or("").trim().to_string();
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, vendor_id, name, enabled, priority, settings_json, secret_ref, created_at, updated_at
             FROM provider_configs
             WHERE (?1 = '' OR kind = ?1)
             ORDER BY kind ASC, priority ASC, name ASC",
        )?;
        let rows = stmt.query_map(params![kind_f], |r| {
            Ok(ProviderConfigRow {
                id: r.get(0)?,
                kind: r.get(1)?,
                vendor_id: r.get(2)?,
                name: r.get(3)?,
                enabled: r.get::<_, i64>(4)? != 0,
                priority: r.get(5)?,
                settings_json: r.get(6)?,
                secret_ref: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_provider_config(&self, id: &str) -> Result<Option<ProviderConfigRow>> {
        self.conn
            .query_row(
                "SELECT id, kind, vendor_id, name, enabled, priority, settings_json, secret_ref, created_at, updated_at
                 FROM provider_configs WHERE id = ?1",
                params![id.trim()],
                |r| {
                    Ok(ProviderConfigRow {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        vendor_id: r.get(2)?,
                        name: r.get(3)?,
                        enabled: r.get::<_, i64>(4)? != 0,
                        priority: r.get(5)?,
                        settings_json: r.get(6)?,
                        secret_ref: r.get(7)?,
                        created_at: r.get(8)?,
                        updated_at: r.get(9)?,
                    })
                },
            )
            .optional()
            .context("查询 provider_configs 失败")
    }

    pub fn upsert_provider_config(&self, row: &ProviderConfigRow) -> Result<()> {
        let now = now_ts();
        let created = if row.created_at > 0 { row.created_at } else { now };
        self.conn
            .execute(
                "INSERT INTO provider_configs
                    (id, kind, vendor_id, name, enabled, priority, settings_json, secret_ref, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                    vendor_id = excluded.vendor_id,
                    name = excluded.name,
                    enabled = excluded.enabled,
                    priority = excluded.priority,
                    settings_json = excluded.settings_json,
                    secret_ref = excluded.secret_ref,
                    updated_at = excluded.updated_at",
                params![
                    row.id,
                    row.kind,
                    row.vendor_id,
                    row.name,
                    if row.enabled { 1i64 } else { 0i64 },
                    row.priority,
                    row.settings_json,
                    row.secret_ref,
                    created,
                    now
                ],
            )
            .context("写入 provider_configs 失败")?;
        Ok(())
    }

    pub fn delete_provider_config(&self, id: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM provider_configs WHERE id = ?1", params![id.trim()])
            .context("删除 provider_configs 失败")?;
        Ok(changed > 0)
    }

    pub fn list_settings(&self) -> Result<std::collections::HashMap<String, String>> {
        let mut stmt = self.conn.prepare("SELECT key, value_json FROM app_settings")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn set_setting(&self, key: &str, value_json: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO app_settings(key, value_json, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![key.trim(), value_json, now_ts()],
            )
            .context("写入 app_settings 失败")?;
        Ok(())
    }

    pub fn overview_counts(&self) -> Result<OverviewCounts> {
        let (total_accounts, registered_2fa, pending_recovery, mfa_needs_recovery): (u64, u64, u64, u64) = self
            .conn
            .query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN status = 'registered' AND trim(password) <> '' AND trim(totp_secret) <> '' AND trim(access_token) <> '' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status IN ('pending_otp','registered_no_token','registered_no_2fa','2fa_pending') OR (status = 'registered' AND trim(totp_secret) = '') THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'mfa_needs_recovery' THEN 1 ELSE 0 END), 0)
                 FROM accounts WHERE deleted_at = 0",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as u64,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, i64>(3)?.max(0) as u64,
                    ))
                },
            )?;
        let phone_oauth_complete: u64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM phone_bindings b
                 JOIN accounts a ON lower(a.email) = lower(b.email) AND a.deleted_at = 0
                 WHERE b.status = 'oauth_complete' AND trim(b.phone_number) <> '' AND trim(b.oauth_access_token) <> '' AND trim(b.oauth_refresh_token) <> ''",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)?;
        let (orders_pending, orders_needs_review): (u64, u64) = self
            .conn
            .query_row(
                "SELECT
                    COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'needs_review' THEN 1 ELSE 0 END), 0)
                 FROM phone_order_actions",
                [],
                |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, i64>(1)?.max(0) as u64)),
            )?;
        let runs_total: u64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM job_runs", [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)?;
        Ok(OverviewCounts {
            total_accounts,
            registered_2fa,
            phone_oauth_complete,
            pending_recovery,
            mfa_needs_recovery,
            orders_pending,
            orders_needs_review,
            runs_total,
        })
    }

    pub fn list_existing_emails(&self) -> Result<std::collections::HashSet<String>> {
        let mut stmt = self.conn.prepare("SELECT lower(email) FROM accounts")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = std::collections::HashSet::new();
        for row in rows {
            out.insert(row?);
        }
        Ok(out)
    }

    pub fn get_account_meta(&self, email: &str) -> Result<Option<AccountMeta>> {
        self.conn
            .query_row(
                "SELECT source, mailbox_kind, mailbox_ref, group_name, deleted_at,
                        health_status, plan_type, trial_eligibility, health_error, health_checked_at,
                        prev_totp_secret, pending_totp_secret, totp_rebound_at, totp_rebind_status,
                        oauth_check_status, oauth_checked_at,
                        prev_email, pending_new_email, email_rebound_at, email_rebind_status,
                        trial_to_plus_at, shipped_at
                 FROM accounts WHERE lower(email) = lower(?1)",
                params![email.trim()],
                |r| {
                    Ok(AccountMeta {
                        source: r.get(0)?,
                        mailbox_kind: r.get(1)?,
                        mailbox_ref: r.get(2)?,
                        group_name: r.get(3)?,
                        deleted_at: r.get(4)?,
                        health_status: r.get(5)?,
                        plan_type: r.get(6)?,
                        trial_eligibility: r.get(7)?,
                        health_error: r.get(8)?,
                        health_checked_at: r.get(9)?,
                        prev_totp_secret: r.get(10)?,
                        pending_totp_secret: r.get(11)?,
                        totp_rebound_at: r.get(12)?,
                        totp_rebind_status: r.get(13)?,
                        oauth_check_status: r.get(14)?,
                        oauth_checked_at: r.get(15)?,
                        prev_email: r.get(16)?,
                        pending_new_email: r.get(17)?,
                        email_rebound_at: r.get(18)?,
                        email_rebind_status: r.get(19)?,
                        trial_to_plus_at: r.get(20)?,
                        shipped_at: r.get(21)?,
                    })
                },
            )
            .optional()
            .context("查询账号扩展元信息失败")
    }

    pub fn save_pending_new_email(&self, id: i64, pending_email: &str) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts
                 SET pending_new_email = ?2, email_rebind_status = 'pending_verify', updated_at = ?3
                 WHERE id = ?1",
                params![id, pending_email.trim(), now_ts()],
            )
            .context("写入 pending_new_email 失败")?;
        Ok(())
    }

    pub fn set_email_rebind_status(&self, id: i64, status: &str, clear_pending: bool) -> Result<()> {
        if clear_pending {
            self.conn.execute(
                "UPDATE accounts SET email_rebind_status = ?2, pending_new_email = '', updated_at = ?3 WHERE id = ?1",
                params![id, status.trim(), now_ts()],
            )?;
        } else {
            self.conn.execute(
                "UPDATE accounts SET email_rebind_status = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, status.trim(), now_ts()],
            )?;
        }
        Ok(())
    }

    /// 单事务原子提交换绑后的新邮箱：同步迁移 `accounts`、`phone_bindings`、`phone_order_actions`、
    /// 清理旧邮箱恢复状态，并更新 `email_pool` 中新旧邮箱的占用与溯源备注。
    #[allow(clippy::too_many_arguments)]
    pub fn commit_rebound_email(
        &self,
        id: i64,
        old_email: &str,
        new_email: &str,
        new_mailbox_kind: &str,
        new_mailbox_ref: &str,
        new_access_token: &str,
        new_cookies: &str,
        final_status: &str,
        rebound_at: i64,
    ) -> Result<()> {
        let old_email = old_email.trim();
        let new_email = new_email.trim();
        if new_email.is_empty() || !new_email.contains('@') {
            anyhow::bail!("新邮箱非法");
        }
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<()> {
            let occupied: Option<i64> = self
                .conn
                .query_row(
                    "SELECT id FROM accounts WHERE lower(email) = lower(?1) AND id <> ?2 LIMIT 1",
                    params![new_email, id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(other_id) = occupied {
                anyhow::bail!("新邮箱 {new_email} 已被账号 id={other_id} 占用");
            }

            self.conn.execute(
                "UPDATE accounts
                 SET prev_email          = CASE WHEN ?2 <> '' THEN ?2 ELSE prev_email END,
                     email               = ?3,
                     mailbox_kind        = CASE WHEN ?4 <> '' THEN ?4 ELSE mailbox_kind END,
                     mailbox_ref         = CASE WHEN ?5 <> '' THEN ?5 ELSE mailbox_ref END,
                     access_token        = CASE WHEN ?6 <> '' THEN ?6 ELSE access_token END,
                     cookies             = CASE WHEN ?7 <> '' THEN ?7 ELSE cookies END,
                     pending_new_email   = '',
                     email_rebound_at    = ?8,
                     email_rebind_status = ?9,
                     updated_at          = ?8
                 WHERE id = ?1",
                params![
                    id,
                    old_email,
                    new_email,
                    new_mailbox_kind.trim(),
                    new_mailbox_ref.trim(),
                    new_access_token.trim(),
                    new_cookies.trim(),
                    rebound_at,
                    final_status.trim(),
                ],
            )?;

            if !old_email.eq_ignore_ascii_case(new_email) {
                let target_binding_exists: i64 = self.conn.query_row(
                    "SELECT COUNT(*) FROM phone_bindings WHERE lower(email) = lower(?1)",
                    params![new_email],
                    |r| r.get(0),
                )?;
                if target_binding_exists == 0 {
                    self.conn.execute(
                        "UPDATE phone_bindings SET email = ?2, updated_at = ?3 WHERE lower(email) = lower(?1)",
                        params![old_email, new_email, rebound_at],
                    )?;
                }
                self.conn.execute(
                    "UPDATE phone_order_actions SET email = ?2, updated_at = ?3 WHERE lower(email) = lower(?1)",
                    params![old_email, new_email, rebound_at],
                )?;
                self.conn.execute(
                    "DELETE FROM account_recovery_state WHERE lower(email) = lower(?1)",
                    params![old_email],
                )?;
            }

            // 同步邮箱池：新邮箱标为 registered（并沿用 oauth_done 状态），旧邮箱加备注但不退回 available。
            let has_oauth: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM phone_bindings
                 WHERE lower(email) = lower(?1) AND status = 'oauth_complete'
                   AND trim(oauth_access_token) <> '' AND trim(oauth_refresh_token) <> ''",
                params![new_email],
                |r| r.get(0),
            )?;
            let new_note = format!("rebound_from:{old_email}");
            let old_note = format!("rebound_to:{new_email}");
            self.conn.execute(
                "UPDATE email_pool
                 SET status        = 'registered',
                     account_id    = ?2,
                     oauth_done    = CASE WHEN ?3 > 0 THEN 1 ELSE oauth_done END,
                     oauth_done_at = CASE WHEN ?3 > 0 AND oauth_done_at = 0 THEN ?4 ELSE oauth_done_at END,
                     registered_at = CASE WHEN registered_at = 0 THEN ?4 ELSE registered_at END,
                     note          = ?5,
                     last_used_at  = ?4,
                     updated_at    = ?4
                 WHERE lower(email) = lower(?1)",
                params![new_email, id, has_oauth, rebound_at, new_note],
            )?;
            if !old_email.is_empty() && !old_email.eq_ignore_ascii_case(new_email) {
                self.conn.execute(
                    "UPDATE email_pool
                     SET note = CASE WHEN trim(note) = '' THEN ?2 ELSE note || '; ' || ?2 END,
                         updated_at = ?3
                     WHERE lower(email) = lower(?1)",
                    params![old_email, old_note, rebound_at],
                )?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(())
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn finish_email_rebind_relogin(
        &self,
        id: i64,
        access_token: &str,
        cookies: &str,
        now: i64,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE accounts
             SET access_token = CASE WHEN ?2 <> '' THEN ?2 ELSE access_token END,
                 cookies      = CASE WHEN ?3 <> '' THEN ?3 ELSE cookies END,
                 email_rebind_status = 'rebound',
                 updated_at   = ?4
             WHERE id = ?1",
            params![id, access_token.trim(), cookies.trim(), now],
        )?;
        Ok(())
    }

    pub fn save_pending_totp_secret(&self, id: i64, pending_secret: &str) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts
                 SET pending_totp_secret = ?2, totp_rebind_status = 'pending_activation', updated_at = ?3
                 WHERE id = ?1",
                params![id, pending_secret.trim(), now_ts()],
            )
            .context("写入 pending_totp_secret 失败")?;
        Ok(())
    }

    pub fn commit_rebound_totp(&self, id: i64, old_secret: &str, new_secret: &str, rebound_at: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts
                 SET prev_totp_secret    = CASE WHEN ?2 <> '' THEN ?2 ELSE prev_totp_secret END,
                     totp_secret         = ?3,
                     pending_totp_secret = '',
                     totp_rebound_at     = ?4,
                     totp_rebind_status  = 'rebound',
                     updated_at          = ?4
                 WHERE id = ?1",
                params![id, old_secret.trim(), new_secret.trim(), rebound_at],
            )
            .context("提交新 2FA 秘钥失败")?;
        Ok(())
    }

    pub fn set_totp_rebind_status(&self, id: i64, status: &str) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts SET totp_rebind_status = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, status.trim(), now_ts()],
            )
            .context("更新 totp_rebind_status 失败")?;
        Ok(())
    }

    pub fn update_oauth_check_status(&self, id: i64, status: &str, checked_at: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts SET oauth_check_status = ?2, oauth_checked_at = ?3, updated_at = ?3 WHERE id = ?1",
                params![id, status.trim(), checked_at],
            )
            .context("更新 oauth_check_status 失败")?;
        Ok(())
    }

    pub fn update_oauth_check_status_by_email(&self, email: &str, status: &str, checked_at: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts SET oauth_check_status = ?2, oauth_checked_at = ?3, updated_at = ?3 WHERE lower(email) = lower(?1)",
                params![email.trim(), status.trim(), checked_at],
            )
            .context("按邮箱更新 oauth_check_status 失败")?;
        Ok(())
    }

    pub fn mark_phone_binding_oauth_expired(&self, email: &str, now: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE phone_bindings SET status = 'oauth_expired', updated_at = ?2 WHERE lower(email) = lower(?1)",
                params![email.trim(), now],
            )
            .context("标记 phone_bindings oauth_expired 失败")?;
        Ok(())
    }

    /// Persist an authoritative promotion probe: coupon verdicts are flattened into
    /// queryable columns, while the complete parsed evidence stays in `qualification_raw_json`.
    pub fn save_promotion_result(
        &self,
        id: i64,
        r: &super::qualification::PromotionResult,
    ) -> Result<()> {
        let raw = merge_qualification_raw(self.qualification_raw(id)?.as_deref(), "promotion", r)?;
        // 成功探测时同步刷新 accounts.trial_eligibility 与 plan_type（对齐 Go trialprobe/store.go），
        // 避免测活旧线索与资格结果字段分裂；失败时保留历史 plan/trial_eligibility 不误覆盖。
        let synced_plan = if r.ok {
            super::oauth_export::normalize_plan(&r.current_plan_type)
        } else {
            String::new()
        };
        let synced_trial = if r.ok {
            r.trial_eligibility.trim().to_string()
        } else {
            String::new()
        };
        self.conn
            .execute(
                "UPDATE accounts SET
                    trial_to_plus_at=CASE
                        WHEN trial_to_plus_at > 0 THEN trial_to_plus_at
                        WHEN lower(?9) = 'plus'
                             AND plus_trial_eligible = 1
                        THEN ?7
                        ELSE trial_to_plus_at
                    END,
                    plus_trial_eligible=?2, team_trial_eligible=?3,
                    team_trial_state=?4, promotion_state=?5, promotion_label=?6,
                    promotion_checked_at=?7, qualification_raw_json=?8,
                    plan_type=COALESCE(NULLIF(?9,''), plan_type),
                    trial_eligibility=COALESCE(NULLIF(?10,''), trial_eligibility),
                    updated_at=?7 WHERE id=?1",
                params![
                    id,
                    i64::from(r.plus_trial_eligible),
                    i64::from(r.team_trial_eligible),
                    r.team_trial_state.trim(),
                    r.promotion_state.trim(),
                    r.promotion_label.trim(),
                    r.checked_at.max(0),
                    raw,
                    synced_plan,
                    synced_trial
                ],
            )
            .context("保存优惠/试用资格结果失败")?;
        Ok(())
    }

    /// Persist payment qualification evidence (eligibility/amount/currency/visible methods).
    pub fn save_payment_result(
        &self,
        id: i64,
        r: &super::qualification::PaymentResult,
    ) -> Result<()> {
        let raw = merge_qualification_raw(self.qualification_raw(id)?.as_deref(), "payment", r)?;
        self.conn
            .execute(
                "UPDATE accounts SET payment_qualification_state=?2, payment_qualification_label=?3,
                    payment_checked_at=?4, qualification_raw_json=?5, updated_at=?4 WHERE id=?1",
                params![
                    id,
                    r.state.trim(),
                    r.label.trim(),
                    r.checked_at.max(0),
                    raw
                ],
            )
            .context("保存支付资格结果失败")?;
        Ok(())
    }

    fn qualification_raw(&self, id: i64) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT qualification_raw_json FROM accounts WHERE id=?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .context("读取 qualification_raw_json 失败")
    }

    /// Read persisted qualification columns without exposing credentials.
    pub fn get_qualification_snapshot(&self, id: i64) -> Result<Option<serde_json::Value>> {
        self.conn
            .query_row(
                "SELECT id, email, plus_trial_eligible, team_trial_eligible, team_trial_state,
                        promotion_state, promotion_label, promotion_checked_at,
                        payment_qualification_state, payment_qualification_label, payment_checked_at,
                        qualification_raw_json
                 FROM accounts WHERE id=?1",
                params![id],
                |r| {
                    let raw: String = r.get(11)?;
                    let raw_json: serde_json::Value =
                        serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                    Ok(serde_json::json!({
                        "id": r.get::<_, i64>(0)?,
                        "email": r.get::<_, String>(1)?,
                        "plus_trial_eligible": r.get::<_, i64>(2)? != 0,
                        "team_trial_eligible": r.get::<_, i64>(3)? != 0,
                        "team_trial_state": r.get::<_, String>(4)?,
                        "promotion_state": r.get::<_, String>(5)?,
                        "promotion_label": r.get::<_, String>(6)?,
                        "promotion_checked_at": r.get::<_, i64>(7)?,
                        "payment_qualification_state": r.get::<_, String>(8)?,
                        "payment_qualification_label": r.get::<_, String>(9)?,
                        "payment_checked_at": r.get::<_, i64>(10)?,
                        "raw_json": raw_json,
                    }))
                },
            )
            .optional()
            .context("查询资格检测快照失败")
    }

    /// 持久出口租约结果（物理 IP 维度，跨进程/重启生效）。
    pub fn try_claim_exit_ip(
        &self,
        ip: &str,
        owner: &str,
        account_id: i64,
        now: i64,
        ttl_secs: i64,
    ) -> Result<ExitClaim> {
        let ip = ip.trim();
        if ip.is_empty() {
            return Ok(ExitClaim::Claimed);
        }
        let expires = now.saturating_add(ttl_secs.max(1));
        let changed = self
            .conn
            .execute(
                "INSERT INTO exit_ip_leases(ip, owner, account_id, claimed_at, expires_at, cooldown_until, cooldown_reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, '')
                 ON CONFLICT(ip) DO UPDATE SET
                    owner = excluded.owner,
                    account_id = excluded.account_id,
                    claimed_at = excluded.claimed_at,
                    expires_at = excluded.expires_at,
                    cooldown_until = 0,
                    cooldown_reason = ''
                 WHERE exit_ip_leases.expires_at <= ?4 AND exit_ip_leases.cooldown_until <= ?4",
                params![ip, owner.trim(), account_id, now, expires],
            )
            .context("原子占用出口 IP 失败")?;
        if changed > 0 {
            return Ok(ExitClaim::Claimed);
        }
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT cooldown_until, cooldown_reason FROM exit_ip_leases WHERE ip = ?1",
                params![ip],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .context("读取出口租约状态失败")?;
        match row {
            Some((until, _)) if until > now => Ok(ExitClaim::Cooled),
            _ => Ok(ExitClaim::AlreadyUsed),
        }
    }

    pub fn cooldown_exit_ip(
        &self,
        ip: &str,
        reason: &str,
        now: i64,
        cooldown_secs: i64,
    ) -> Result<()> {
        let ip = ip.trim();
        if ip.is_empty() {
            return Ok(());
        }
        let until = now.saturating_add(cooldown_secs.max(1));
        self.conn
            .execute(
                "INSERT INTO exit_ip_leases(ip, owner, account_id, claimed_at, expires_at, cooldown_until, cooldown_reason)
                 VALUES (?1, '', 0, ?2, ?2, ?3, ?4)
                 ON CONFLICT(ip) DO UPDATE SET
                    cooldown_until = excluded.cooldown_until,
                    cooldown_reason = excluded.cooldown_reason",
                params![ip, now, until, reason.trim()],
            )
            .context("持久化出口 IP 冷却失败")?;
        Ok(())
    }

    pub fn get_exit_lease(&self, ip: &str) -> Result<Option<ExitLease>> {
        self.conn
            .query_row(
                "SELECT ip, owner, account_id, claimed_at, expires_at, cooldown_until, cooldown_reason
                 FROM exit_ip_leases WHERE ip = ?1",
                params![ip.trim()],
                |r| {
                    Ok(ExitLease {
                        ip: r.get(0)?,
                        owner: r.get(1)?,
                        account_id: r.get(2)?,
                        claimed_at: r.get(3)?,
                        expires_at: r.get(4)?,
                        cooldown_until: r.get(5)?,
                        cooldown_reason: r.get(6)?,
                    })
                },
            )
            .optional()
            .context("读取出口租约失败")
    }

    pub fn save_account_route(&self, route: &AccountRoute) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO account_routes(account_id, country, exit_ip, org, proxy_mode, proxy_url, proxy_source, bound_at, last_ok_at, last_country, last_checked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(account_id) DO UPDATE SET
                    country = excluded.country,
                    exit_ip = excluded.exit_ip,
                    org = excluded.org,
                    proxy_mode = excluded.proxy_mode,
                    proxy_url = excluded.proxy_url,
                    proxy_source = excluded.proxy_source,
                    bound_at = excluded.bound_at,
                    last_ok_at = excluded.last_ok_at,
                    last_country = excluded.last_country,
                    last_checked_at = excluded.last_checked_at",
                params![
                    route.account_id,
                    route.country.trim().to_ascii_uppercase(),
                    route.exit_ip.trim(),
                    route.org.trim(),
                    route.proxy_mode.trim(),
                    route.proxy_url.trim(),
                    route.proxy_source.trim(),
                    route.bound_at,
                    route.last_ok_at,
                    route.last_country.trim().to_ascii_uppercase(),
                    route.last_checked_at,
                ],
            )
            .context("保存账号出口路由绑定失败")?;
        Ok(())
    }

    /// 老号补绑只能 first-writer-wins，绝不覆盖已经存在的账号路由。
    pub fn save_account_route_if_absent(&self, route: &AccountRoute) -> Result<bool> {
        let changed = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO account_routes(account_id, country, exit_ip, org, proxy_mode, proxy_url, proxy_source, bound_at, last_ok_at, last_country, last_checked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    route.account_id,
                    route.country.trim().to_ascii_uppercase(),
                    route.exit_ip.trim(),
                    route.org.trim(),
                    route.proxy_mode.trim(),
                    route.proxy_url.trim(),
                    route.proxy_source.trim(),
                    route.bound_at,
                    route.last_ok_at,
                    route.last_country.trim().to_ascii_uppercase(),
                    route.last_checked_at,
                ],
            )
            .context("补写账号出口路由绑定失败")?;
        Ok(changed > 0)
    }

    pub fn get_account_route(&self, account_id: i64) -> Result<Option<AccountRoute>> {
        self.conn
            .query_row(
                "SELECT account_id, country, exit_ip, org, proxy_mode, proxy_url, proxy_source, bound_at, last_ok_at, last_country, last_checked_at
                 FROM account_routes WHERE account_id = ?1",
                params![account_id],
                |r| {
                    Ok(AccountRoute {
                        account_id: r.get(0)?,
                        country: r.get(1)?,
                        exit_ip: r.get(2)?,
                        org: r.get(3)?,
                        proxy_mode: r.get(4)?,
                        proxy_url: r.get(5)?,
                        proxy_source: r.get(6)?,
                        bound_at: r.get(7)?,
                        last_ok_at: r.get(8)?,
                        last_country: r.get(9)?,
                        last_checked_at: r.get(10)?,
                    })
                },
            )
            .optional()
            .context("读取账号出口路由绑定失败")
    }

    pub fn touch_account_route(
        &self,
        account_id: i64,
        observed_country: &str,
        now: i64,
        ok: bool,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE account_routes SET last_country = ?2, last_checked_at = ?3,
                    last_ok_at = CASE WHEN ?4 <> 0 THEN ?3 ELSE last_ok_at END
                 WHERE account_id = ?1",
                params![account_id, observed_country.trim().to_ascii_uppercase(), now, ok as i64],
            )
            .context("更新账号出口验证记录失败")?;
        Ok(())
    }

    /// 手动锁定/变更账号的代理出口国家，并按需同步设备指纹的区域字段（国家/时区/语言），
    /// 避免出口与设备指纹地理矛盾。返回该账号是否存在且已更新。
    pub fn lock_account_proxy_country(
        &self,
        account_id: i64,
        country: &str,
        default_proxy_mode: &str,
        sync_fingerprint: bool,
    ) -> Result<bool> {
        let upper = country.trim().to_ascii_uppercase();
        if upper.len() != 2 || !upper.chars().all(|c| c.is_ascii_alphabetic()) {
            anyhow::bail!("无效两位国家码: {country:?}");
        }
        let exists: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE id = ?1 AND deleted_at = 0)",
            params![account_id],
            |r| r.get(0),
        )?;
        if exists == 0 {
            return Ok(false);
        }
        let now = now_ts();
        let existing = self.get_account_route(account_id)?;
        let prefer_dynamic = default_proxy_mode.trim() == super::exit_guard::ROUTE_MODE_DYNAMIC_SID;
        let route = match existing {
            Some(mut prev) => {
                let country_changed = !prev.country.eq_ignore_ascii_case(&upper);
                prev.country = upper.clone();
                prev.proxy_source = "manual_lock".to_string();
                if prefer_dynamic {
                    prev.proxy_mode = super::exit_guard::ROUTE_MODE_DYNAMIC_SID.to_string();
                    prev.proxy_url.clear();
                } else if prev.proxy_mode.trim().is_empty() {
                    prev.proxy_mode = super::exit_guard::ROUTE_MODE_STATIC.to_string();
                }
                if country_changed {
                    prev.exit_ip.clear();
                    prev.org.clear();
                    prev.last_country.clear();
                    prev.last_checked_at = 0;
                }
                if prev.bound_at == 0 {
                    prev.bound_at = now;
                }
                prev
            }
            None => AccountRoute {
                account_id,
                country: upper.clone(),
                exit_ip: String::new(),
                org: String::new(),
                proxy_mode: if prefer_dynamic {
                    super::exit_guard::ROUTE_MODE_DYNAMIC_SID.to_string()
                } else {
                    super::exit_guard::ROUTE_MODE_STATIC.to_string()
                },
                proxy_url: String::new(),
                proxy_source: "manual_lock".to_string(),
                bound_at: now,
                last_ok_at: 0,
                last_country: String::new(),
                last_checked_at: 0,
            },
        };
        self.save_account_route(&route)?;
        if sync_fingerprint {
            let next_fp = match self.get_account_device_profile(account_id)? {
                Some(existing_fp) => existing_fp.with_country(&upper),
                None => super::fingerprint::DeviceFingerprint::generate_for_country(None, Some(&upper)),
            };
            self.save_account_device_profile(account_id, &next_fp)?;
        }
        Ok(true)
    }

    /// 读取账号已绑定的两位国家码（优先 `account_routes.country`，其次设备指纹 `country_code`）。
    pub fn get_account_bound_country(&self, account_id: i64) -> Result<Option<String>> {
        if account_id <= 0 {
            return Ok(None);
        }
        if let Some(route) = self.get_account_route(account_id)? {
            let c = route.country.trim().to_ascii_uppercase();
            if c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                return Ok(Some(c));
            }
        }
        if let Some(fp) = self.get_account_device_profile(account_id)? {
            let c = fp.country_code.trim().to_ascii_uppercase();
            if c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }

    /// 按邮箱定位账号并读取其已绑定的两位国家码（用于手动裂变已注册母号时避开同国出口）。
    pub fn get_account_bound_country_by_email(&self, email: &str) -> Result<Option<String>> {
        let id: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM accounts WHERE lower(email) = lower(?1) LIMIT 1",
                params![email.trim()],
                |r| r.get(0),
            )
            .optional()?;
        match id {
            Some(aid) => self.get_account_bound_country(aid),
            None => Ok(None),
        }
    }

    pub fn update_account_health(
        &self,
        id: i64,
        health_status: &str,
        plan_type: &str,
        trial_eligibility: &str,
        health_error: &str,
        checked_at: i64,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts SET
                    trial_to_plus_at = CASE
                        WHEN trial_to_plus_at > 0 THEN trial_to_plus_at
                        WHEN lower(?3) = 'plus'
                             AND plus_trial_eligible = 1
                        THEN ?6
                        ELSE trial_to_plus_at
                    END,
                    health_status = ?2,
                    plan_type = CASE WHEN ?3 <> '' THEN ?3 ELSE plan_type END,
                    trial_eligibility = CASE WHEN ?4 <> '' THEN ?4 ELSE trial_eligibility END,
                    health_error = ?5,
                    health_checked_at = ?6,
                    health_source = 'cold_bearer'
                 WHERE id = ?1",
                params![id, health_status, plan_type, trial_eligibility, health_error, checked_at],
            )
            .context("更新账号测活状态失败")?;
        Ok(())
    }

    /// 注册完成同会话热测活证据：主 health 字段与独立 hot_* 同时保存；之后的
    /// 冷 Bearer 测活可以更新主状态，但不会覆盖 hot_* 首测证据。
    #[allow(clippy::too_many_arguments)]
    pub fn update_account_hot_health(
        &self,
        id: i64,
        health_status: &str,
        plan_type: &str,
        trial_eligibility: &str,
        health_error: &str,
        http_status: i64,
        checked_at: i64,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE accounts SET
                    health_status = ?2,
                    plan_type = CASE WHEN ?3 <> '' THEN ?3 ELSE plan_type END,
                    trial_eligibility = CASE WHEN ?4 <> '' THEN ?4 ELSE trial_eligibility END,
                    health_error = ?5,
                    health_checked_at = ?6,
                    health_source = 'register_hot_session',
                    hot_health_status = ?2,
                    hot_plan_type = ?3,
                    hot_trial_eligibility = ?4,
                    hot_health_error = ?5,
                    hot_health_http_status = ?7,
                    hot_health_checked_at = ?6
                 WHERE id = ?1",
                params![id, health_status, plan_type, trial_eligibility, health_error, checked_at, http_status],
            )
            .context("更新注册同会话热测活证据失败")?;
        Ok(())
    }

    pub fn get_hot_health(&self, account_id: i64) -> Result<Option<HotHealthSnapshot>> {
        self.conn
            .query_row(
                "SELECT hot_health_status, hot_plan_type, hot_trial_eligibility, hot_health_error, hot_health_http_status, hot_health_checked_at
                 FROM accounts WHERE id = ?1 AND hot_health_checked_at > 0",
                params![account_id],
                |r| {
                    Ok(HotHealthSnapshot {
                        health_status: r.get(0)?,
                        plan_type: r.get(1)?,
                        trial_eligibility: r.get(2)?,
                        health_error: r.get(3)?,
                        http_status: r.get(4)?,
                        checked_at: r.get(5)?,
                    })
                },
            )
            .optional()
            .context("读取注册同会话热测活证据失败")
    }

    pub fn list_account_groups(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT group_name FROM accounts WHERE deleted_at = 0 AND trim(group_name) <> '' ORDER BY group_name ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 批量导入账号（单事务）：新行写 `status='imported', source='import'`；
    /// 已有行仅更新 `password/totp_secret` 及非空 `mailbox_kind/mailbox_ref/group_name`，
    /// 绝不覆盖既有的 `access_token/cookies/registered` 状态。
    pub fn import_accounts(
        &mut self,
        items: &[super::import::ParsedAccountImport],
        group_name: &str,
        restore_deleted: bool,
    ) -> Result<(usize, usize)> {
        let tx = self.conn.transaction().context("开启导入事务失败")?;
        let now = now_ts();
        let group = group_name.trim();
        let mut created = 0usize;
        let mut updated = 0usize;
        for item in items {
            let exists: Option<(i64, i64, String)> = tx
                .query_row(
                    "SELECT id, deleted_at, prev_status FROM accounts WHERE lower(email) = lower(?1)",
                    params![item.email],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((id, deleted_at, prev_status)) = exists {
                let restore_sql = deleted_at > 0 && restore_deleted;
                tx.execute(
                    "UPDATE accounts SET
                        password = ?2,
                        totp_secret = ?3,
                        mailbox_kind = CASE WHEN ?4 <> 'none' THEN ?4 ELSE mailbox_kind END,
                        mailbox_ref = CASE WHEN ?4 <> 'none' THEN ?5 ELSE mailbox_ref END,
                        group_name = CASE WHEN ?6 <> '' THEN ?6 ELSE group_name END,
                        deleted_at = CASE WHEN ?7 = 1 THEN 0 ELSE deleted_at END,
                        status = CASE WHEN ?7 = 1 AND ?8 <> '' THEN ?8 ELSE status END,
                        prev_status = CASE WHEN ?7 = 1 THEN '' ELSE prev_status END,
                        updated_at = ?9
                     WHERE id = ?1",
                    params![
                        id,
                        item.password,
                        item.totp_secret,
                        item.mailbox_kind,
                        item.mailbox_ref,
                        group,
                        if restore_sql { 1i64 } else { 0i64 },
                        prev_status,
                        now
                    ],
                )?;
                updated += 1;
            } else {
                tx.execute(
                    "INSERT INTO accounts
                        (email, password, access_token, totp_secret, cookies, status, created_at, updated_at,
                         source, mailbox_kind, mailbox_ref, group_name, deleted_at, prev_status)
                     VALUES (?1, ?2, '', ?3, '', 'imported', ?4, ?4, 'import', ?5, ?6, ?7, 0, '')",
                    params![
                        item.email,
                        item.password,
                        item.totp_secret,
                        now,
                        item.mailbox_kind,
                        item.mailbox_ref,
                        group
                    ],
                )?;
                created += 1;
            }
        }
        tx.commit().context("提交导入事务失败")?;
        Ok((created, updated))
    }

    fn has_pending_phone_order(&self, email: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM phone_order_actions WHERE lower(email) = lower(?1) AND status = 'pending'",
            params![email.trim()],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// 软删除到回收站（有未决短信订单的账号会被阻止，返回 `(deleted, blocked_ids)`）。
    pub fn soft_delete_accounts(&mut self, ids: &[i64]) -> Result<(usize, Vec<i64>)> {
        let mut blocked = Vec::new();
        let mut deletable = Vec::new();
        for &id in ids {
            if let Some((_, acc)) = self.get_account_with_id(id)? {
                if self.has_pending_phone_order(&acc.email)? {
                    blocked.push(id);
                } else {
                    deletable.push(id);
                }
            }
        }
        let now = now_ts();
        let tx = self.conn.transaction()?;
        let mut deleted = 0usize;
        for id in deletable {
            deleted += tx.execute(
                "UPDATE accounts SET prev_status = status, deleted_at = ?2, updated_at = ?2
                 WHERE id = ?1 AND deleted_at = 0",
                params![id, now],
            )?;
        }
        tx.commit()?;
        Ok((deleted, blocked))
    }

    /// 从回收站恢复，还原软删前状态。
    pub fn restore_accounts(&mut self, ids: &[i64]) -> Result<usize> {
        let now = now_ts();
        let tx = self.conn.transaction()?;
        let mut restored = 0usize;
        for &id in ids {
            restored += tx.execute(
                "UPDATE accounts SET
                    deleted_at = 0,
                    status = CASE WHEN prev_status <> '' THEN prev_status ELSE status END,
                    prev_status = '',
                    updated_at = ?2
                 WHERE id = ?1 AND deleted_at > 0",
                params![id, now],
            )?;
        }
        tx.commit()?;
        Ok(restored)
    }

    /// 彻底删除（仅允许删除已在回收站且无未决短信订单的账号，防误删）。
    pub fn hard_delete_accounts(&mut self, ids: &[i64]) -> Result<(usize, Vec<i64>)> {
        let mut blocked = Vec::new();
        let mut deletable = Vec::new();
        for &id in ids {
            let meta: Option<(String, i64)> = self
                .conn
                .query_row(
                    "SELECT email, deleted_at FROM accounts WHERE id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((email, deleted_at)) = meta {
                if deleted_at == 0 || self.has_pending_phone_order(&email)? {
                    blocked.push(id);
                } else {
                    deletable.push((id, email));
                }
            }
        }
        let tx = self.conn.transaction()?;
        let mut deleted = 0usize;
        for (id, email) in deletable {
            tx.execute("DELETE FROM phone_bindings WHERE lower(email) = lower(?1)", params![email])?;
            tx.execute("DELETE FROM account_recovery_state WHERE lower(email) = lower(?1)", params![email])?;
            deleted += tx.execute("DELETE FROM accounts WHERE id = ?1 AND deleted_at > 0", params![id])?;
        }
        tx.commit()?;
        Ok((deleted, blocked))
    }

    /// 按传入 ID 顺序读取未删除账号及其手机绑定，供控制台按需批量导出。
    pub fn list_accounts_for_export(&self, ids: &[i64]) -> Result<Vec<(i64, Account, Option<PhoneBinding>)>> {
        let mut unique_ids = Vec::with_capacity(ids.len());
        let mut seen = HashSet::with_capacity(ids.len());
        for &id in ids {
            if seen.insert(id) {
                unique_ids.push(id);
            }
        }
        if unique_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut by_id: std::collections::HashMap<i64, (Account, Option<PhoneBinding>)> =
            std::collections::HashMap::with_capacity(unique_ids.len());
        for chunk in unique_ids.chunks(400) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 1))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT a.id, a.email, a.password, a.access_token, a.totp_secret, a.cookies,
                        a.status, a.created_at, a.updated_at,
                        p.email, p.phone_number, p.provider, p.activation_id, p.status,
                        p.oauth_access_token, p.oauth_refresh_token, p.oauth_id_token,
                        p.oauth_token_type, p.oauth_scope, p.oauth_expires_at, p.oauth_updated_at,
                        p.created_at, p.updated_at
                 FROM accounts a
                 LEFT JOIN phone_bindings p ON lower(p.email) = lower(a.email)
                 WHERE a.deleted_at = 0 AND a.id IN ({placeholders})"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let params_vec: Vec<&dyn rusqlite::ToSql> =
                chunk.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
            let rows = stmt.query_map(params_vec.as_slice(), |r| {
                let row_id: i64 = r.get(0)?;
                let acc = Account {
                    email: r.get(1)?,
                    password: r.get(2)?,
                    access_token: r.get(3)?,
                    totp_secret: r.get(4)?,
                    cookies: r.get(5)?,
                    status: r.get(6)?,
                    created_at: r.get(7)?,
                    updated_at: r.get(8)?,
                };
                let pb_email: Option<String> = r.get(9)?;
                let binding = pb_email.map(|email| PhoneBinding {
                    email,
                    phone_number: r.get::<_, String>(10).unwrap_or_default(),
                    provider: r.get::<_, String>(11).unwrap_or_default(),
                    activation_id: r.get::<_, String>(12).unwrap_or_default(),
                    status: r.get::<_, String>(13).unwrap_or_default(),
                    oauth_access_token: r.get::<_, String>(14).unwrap_or_default(),
                    oauth_refresh_token: r.get::<_, String>(15).unwrap_or_default(),
                    oauth_id_token: r.get::<_, String>(16).unwrap_or_default(),
                    oauth_token_type: r.get::<_, String>(17).unwrap_or_default(),
                    oauth_scope: r.get::<_, String>(18).unwrap_or_default(),
                    oauth_expires_at: r.get::<_, i64>(19).unwrap_or(0),
                    oauth_updated_at: r.get::<_, i64>(20).unwrap_or(0),
                    created_at: r.get::<_, i64>(21).unwrap_or(0),
                    updated_at: r.get::<_, i64>(22).unwrap_or(0),
                });
                Ok((row_id, acc, binding))
            })?;
            for row in rows {
                let (row_id, acc, binding) = row?;
                by_id.entry(row_id).or_insert((acc, binding));
            }
        }
        let mut out = Vec::with_capacity(by_id.len());
        for id in unique_ids {
            if let Some((acc, binding)) = by_id.remove(&id) {
                out.push((id, acc, binding));
            }
        }
        Ok(out)
    }

    pub fn list_unchecked_account_ids(&self) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare(
            "SELECT id FROM accounts WHERE deleted_at = 0 AND health_status = 'unchecked' ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn count_deleted_accounts(&self) -> Result<u64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM accounts WHERE deleted_at > 0", [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)
            .context("统计回收站数量失败")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_accounts_page(
        &self,
        status: Option<&str>,
        phone_filter: Option<&str>,
        source: Option<&str>,
        mailbox_kind: Option<&str>,
        group: Option<&str>,
        deleted: bool,
        sort: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PageResult<AccountListRow>> {
        self.list_accounts_page_ext(
            status,
            phone_filter,
            source,
            mailbox_kind,
            group,
            None,
            None,
            None,
            None,
            deleted,
            sort,
            search,
            limit,
            offset,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_accounts_page_ext(
        &self,
        status: Option<&str>,
        phone_filter: Option<&str>,
        source: Option<&str>,
        mailbox_kind: Option<&str>,
        group: Option<&str>,
        health_filter: Option<&str>,
        rebind_filter: Option<&str>,
        oauth_check_filter: Option<&str>,
        qualification_filter: Option<&str>,
        deleted: bool,
        sort: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PageResult<AccountListRow>> {
        let limit = limit.clamp(1, 200);
        let status_f = status.unwrap_or("").trim().to_string();
        let phone_f = phone_filter.unwrap_or("").trim().to_string();
        let source_f = source.unwrap_or("").trim().to_string();
        let mb_f = mailbox_kind.unwrap_or("").trim().to_string();
        let group_f = group.unwrap_or("").trim().to_string();
        let health_f = health_filter.unwrap_or("").trim().to_string();
        let rebind_f = rebind_filter.unwrap_or("").trim().to_string();
        let oauth_check_f = oauth_check_filter.unwrap_or("").trim().to_string();
        let qual_f = qualification_filter.unwrap_or("").trim().to_string();
        let del_flag: i64 = if deleted { 1 } else { 0 };
        let q = search.unwrap_or("").trim().to_ascii_lowercase();
        let like = format!("%{q}%");

        let order_sql = match sort.unwrap_or("").trim() {
            "id_asc" => "a.id ASC",
            "updated_desc" => "a.updated_at DESC, a.id DESC",
            "email_asc" => "lower(a.email) ASC, a.id DESC",
            _ => "a.id DESC",
        };

        let where_sql = ACCOUNTS_FILTER_WHERE_SQL;
        let total: u64 = self
            .conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM accounts a
                     LEFT JOIN phone_bindings p ON lower(p.email) = lower(a.email)
                     LEFT JOIN account_routes r ON r.account_id = a.id
                     {where_sql}"
                ),
                params![del_flag, status_f, phone_f, source_f, mb_f, group_f, health_f, rebind_f, oauth_check_f, q, like, qual_f],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT a.id, a.email, a.status, a.source, a.mailbox_kind,
                    (trim(a.mailbox_ref) <> ''), a.group_name, a.deleted_at,
                    (trim(a.password) <> ''), (trim(a.totp_secret) <> ''),
                    (trim(a.access_token) <> ''), (trim(a.cookies) <> ''),
                    COALESCE(p.phone_number, ''), COALESCE(p.provider, ''),
                    COALESCE(p.status, ''), COALESCE(p.oauth_access_token, ''),
                    a.health_status, a.plan_type, a.trial_eligibility, a.health_error, a.health_checked_at,
                    a.totp_rebound_at, a.totp_rebind_status, a.oauth_check_status, a.oauth_checked_at,
                    a.plus_trial_eligible, a.team_trial_eligible, a.team_trial_state,
                    a.promotion_state, a.promotion_label, a.promotion_checked_at,
                    a.payment_qualification_state, a.payment_qualification_label, a.payment_checked_at,
                    a.prev_email, a.pending_new_email, a.email_rebound_at, a.email_rebind_status,
                    a.created_at, a.updated_at,
                    COALESCE(r.country, ''), COALESCE(r.exit_ip, ''), COALESCE(r.org, ''),
                    COALESCE(r.proxy_mode, ''), COALESCE(r.last_country, ''),
                    COALESCE(dp.fingerprint_json, ''),
                    a.trial_to_plus_at, a.shipped_at
             FROM accounts a
             LEFT JOIN phone_bindings p ON lower(p.email) = lower(a.email)
             LEFT JOIN account_routes r ON r.account_id = a.id
             LEFT JOIN account_device_profiles dp ON dp.account_id = a.id
             {where_sql}
             ORDER BY {order_sql} LIMIT ?13 OFFSET ?14"
        ))?;
        #[derive(Default, serde::Deserialize)]
        struct FpSummary {
            #[serde(default)]
            fingerprint_id: String,
            #[serde(default)]
            country_code: String,
            #[serde(default)]
            emulation: String,
            #[serde(default)]
            platform: String,
            #[serde(default)]
            timezone: String,
            #[serde(default)]
            lang: String,
        }
        let rows = stmt.query_map(
            params![del_flag, status_f, phone_f, source_f, mb_f, group_f, health_f, rebind_f, oauth_check_f, q, like, qual_f, limit as i64, offset as i64],
            |r| {
                let raw_phone: String = r.get(12)?;
                let oauth_at: String = r.get(15)?;
                let has_oauth_tokens = !oauth_at.trim().is_empty();
                let oauth_claims = if has_oauth_tokens {
                    super::oauth_export::extract_claims(&oauth_at, "", 0)
                } else {
                    super::oauth_export::OAuthClaims::default()
                };
                let mut plan_type: String = r.get(17)?;
                if plan_type.trim().is_empty() && !oauth_claims.plan_type.is_empty() {
                    plan_type = oauth_claims.plan_type;
                }
                let fp_raw: String = r.get(45)?;
                let fp: FpSummary = if fp_raw.trim().is_empty() {
                    FpSummary::default()
                } else {
                    serde_json::from_str(&fp_raw).unwrap_or_default()
                };
                Ok(AccountListRow {
                    id: r.get(0)?,
                    email: r.get(1)?,
                    status: r.get(2)?,
                    source: r.get(3)?,
                    mailbox_kind: r.get(4)?,
                    has_mailbox: r.get::<_, i64>(5)? != 0,
                    group_name: r.get(6)?,
                    deleted_at: r.get(7)?,
                    has_password: r.get::<_, i64>(8)? != 0,
                    has_totp: r.get::<_, i64>(9)? != 0,
                    has_access_token: r.get::<_, i64>(10)? != 0,
                    has_cookies: r.get::<_, i64>(11)? != 0,
                    phone_number_masked: mask_phone_preview(&raw_phone),
                    phone_provider: r.get(13)?,
                    phone_status: r.get(14)?,
                    has_oauth_tokens,
                    at_phone_verified: oauth_claims.phone_number_verified,
                    health_status: r.get(16)?,
                    plan_type,
                    trial_eligibility: r.get(18)?,
                    health_error: r.get(19)?,
                    health_checked_at: r.get(20)?,
                    totp_rebound_at: r.get(21)?,
                    totp_rebind_status: r.get(22)?,
                    oauth_check_status: r.get(23)?,
                    oauth_checked_at: r.get(24)?,
                    plus_trial_eligible: r.get::<_, i64>(25)? != 0,
                    team_trial_eligible: r.get::<_, i64>(26)? != 0,
                    team_trial_state: r.get(27)?,
                    promotion_state: r.get(28)?,
                    promotion_label: r.get(29)?,
                    promotion_checked_at: r.get(30)?,
                    payment_qualification_state: r.get(31)?,
                    payment_qualification_label: r.get(32)?,
                    payment_checked_at: r.get(33)?,
                    prev_email: r.get(34)?,
                    pending_new_email: r.get(35)?,
                    email_rebound_at: r.get(36)?,
                    email_rebind_status: r.get(37)?,
                    created_at: r.get(38)?,
                    updated_at: r.get(39)?,
                    route_country: r.get(40)?,
                    route_exit_ip: r.get(41)?,
                    route_org: r.get(42)?,
                    route_proxy_mode: r.get(43)?,
                    route_last_country: r.get(44)?,
                    fp_id: fp.fingerprint_id,
                    fp_country: fp.country_code,
                    fp_emulation: fp.emulation,
                    fp_platform: fp.platform,
                    fp_timezone: fp.timezone,
                    fp_lang: fp.lang,
                    trial_to_plus_at: r.get(46)?,
                    shipped_at: r.get(47)?,
                })
            },
        )?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(PageResult { items, total, limit, offset })
    }

    /// 返回当前筛选条件下的全部账号 ID 与聚合状态计数，供前端「跨页选中全部」使用。
    #[allow(clippy::too_many_arguments)]
    pub fn list_account_ids_filtered(
        &self,
        status: Option<&str>,
        phone_filter: Option<&str>,
        source: Option<&str>,
        mailbox_kind: Option<&str>,
        group: Option<&str>,
        health_filter: Option<&str>,
        rebind_filter: Option<&str>,
        oauth_check_filter: Option<&str>,
        qualification_filter: Option<&str>,
        deleted: bool,
        sort: Option<&str>,
        search: Option<&str>,
    ) -> Result<AccountIdsSummary> {
        let status_f = status.unwrap_or("").trim().to_string();
        let phone_f = phone_filter.unwrap_or("").trim().to_string();
        let source_f = source.unwrap_or("").trim().to_string();
        let mb_f = mailbox_kind.unwrap_or("").trim().to_string();
        let group_f = group.unwrap_or("").trim().to_string();
        let health_f = health_filter.unwrap_or("").trim().to_string();
        let rebind_f = rebind_filter.unwrap_or("").trim().to_string();
        let oauth_check_f = oauth_check_filter.unwrap_or("").trim().to_string();
        let qual_f = qualification_filter.unwrap_or("").trim().to_string();
        let del_flag: i64 = if deleted { 1 } else { 0 };
        let q = search.unwrap_or("").trim().to_ascii_lowercase();
        let like = format!("%{q}%");

        let order_sql = match sort.unwrap_or("").trim() {
            "id_asc" => "a.id ASC",
            "updated_desc" => "a.updated_at DESC, a.id DESC",
            "email_asc" => "lower(a.email) ASC, a.id DESC",
            _ => "a.id DESC",
        };

        let mut stmt = self.conn.prepare(&format!(
            "SELECT a.id,
                    a.trial_to_plus_at,
                    a.shipped_at,
                    COALESCE(p.status, ''),
                    (trim(COALESCE(p.oauth_access_token, '')) <> ''),
                    a.oauth_check_status
             FROM accounts a
             LEFT JOIN phone_bindings p ON lower(p.email) = lower(a.email)
             LEFT JOIN account_routes r ON r.account_id = a.id
             {ACCOUNTS_FILTER_WHERE_SQL}
             ORDER BY {order_sql}"
        ))?;
        let rows = stmt.query_map(
            params![del_flag, status_f, phone_f, source_f, mb_f, group_f, health_f, rebind_f, oauth_check_f, q, like, qual_f],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, String>(5)?,
                ))
            },
        )?;
        let mut summary = AccountIdsSummary::default();
        for row in rows {
            let (id, trial_to_plus_at, shipped_at, phone_status, has_oauth_at, oauth_check_status) = row?;
            summary.ids.push(id);
            if trial_to_plus_at > 0 && shipped_at == 0 {
                summary.shippable_count += 1;
            }
            if shipped_at > 0 {
                summary.shipped_count += 1;
            }
            if phone_status == "oauth_expired" || oauth_check_status == "invalid" {
                summary.expired_oauth_count += 1;
            }
            if phone_status == "oauth_complete"
                || (has_oauth_at && phone_status != "oauth_expired" && oauth_check_status != "invalid")
            {
                summary.oauth_count += 1;
            }
        }
        summary.total = summary.ids.len() as u64;
        Ok(summary)
    }

    /// 列出注册/入库满 72 小时且当前非 `plus-1-month-free` 资格、未订阅、未封停且具备 AT 的账号 ID，
    /// 供「重测 72h+ 非资格号」一键批量复测使用（含 Free / 半价 Plus / Go-only / 检测失败 / 未测）。
    pub fn list_non_eligible_72h_account_ids(&self, now: i64, limit: Option<usize>) -> Result<Vec<i64>> {
        let cutoff = now.saturating_sub(72 * 3600);
        let mut out = Vec::new();
        if let Some(lim) = limit {
            let lim = lim.max(1) as i64;
            let mut stmt = self.conn.prepare(
                "SELECT a.id
                 FROM accounts a
                 LEFT JOIN phone_bindings p ON lower(p.email) = lower(a.email)
                 WHERE a.deleted_at = 0
                   AND a.created_at > 0
                   AND a.created_at <= ?1
                   AND a.plus_trial_eligible = 0
                   AND a.promotion_state <> 'subscribed'
                   AND a.health_status <> 'failed'
                   AND (trim(a.access_token) <> '' OR trim(COALESCE(p.oauth_access_token, '')) <> '')
                 ORDER BY a.id ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![cutoff, lim], |r| r.get::<_, i64>(0))?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT a.id
                 FROM accounts a
                 LEFT JOIN phone_bindings p ON lower(p.email) = lower(a.email)
                 WHERE a.deleted_at = 0
                   AND a.created_at > 0
                   AND a.created_at <= ?1
                   AND a.plus_trial_eligible = 0
                   AND a.promotion_state <> 'subscribed'
                   AND a.health_status <> 'failed'
                   AND (trim(a.access_token) <> '' OR trim(COALESCE(p.oauth_access_token, '')) <> '')
                 ORDER BY a.id ASC",
            )?;
            let rows = stmt.query_map(params![cutoff], |r| r.get::<_, i64>(0))?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// 批量标记/撤销出库：仅允许已由资格号转为 Plus（`trial_to_plus_at > 0`）且未删除的账号出库，
    /// 避免普通账号或未转正账号被误标出库。返回 `(updated, skipped)`。
    pub fn batch_ship_accounts(&self, ids: &[i64], ship: bool, now: i64) -> Result<(usize, usize)> {
        let mut seen = std::collections::HashSet::new();
        let mut updated = 0usize;
        let mut skipped = 0usize;
        for &id in ids {
            if !seen.insert(id) {
                continue;
            }
            let n = if ship {
                self.conn.execute(
                    "UPDATE accounts SET shipped_at = ?2, updated_at = ?2
                     WHERE id = ?1 AND deleted_at = 0 AND trial_to_plus_at > 0 AND shipped_at = 0",
                    params![id, now],
                )?
            } else {
                self.conn.execute(
                    "UPDATE accounts SET shipped_at = 0, updated_at = ?2
                     WHERE id = ?1 AND deleted_at = 0 AND shipped_at > 0",
                    params![id, now],
                )?
            };
            if n > 0 {
                updated += n;
            } else {
                skipped += 1;
            }
        }
        Ok((updated, skipped))
    }

    /// 列出未删除、未封停且当前标记为 `plus-1-month-free` 资格、尚未订阅的账号 ID，
    /// 供「复测已有资格号」一键检测试用号是否已转为 Plus 或付费套餐。
    pub fn list_eligible_account_ids(&self, limit: Option<usize>) -> Result<Vec<i64>> {
        let mut out = Vec::new();
        if let Some(lim) = limit {
            let lim = lim.max(1) as i64;
            let mut stmt = self.conn.prepare(
                "SELECT id
                 FROM accounts
                 WHERE deleted_at = 0
                   AND health_status <> 'failed'
                   AND promotion_state <> 'subscribed'
                   AND plus_trial_eligible = 1
                 ORDER BY id ASC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![lim], |r| r.get::<_, i64>(0))?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id
                 FROM accounts
                 WHERE deleted_at = 0
                   AND health_status <> 'failed'
                   AND promotion_state <> 'subscribed'
                   AND plus_trial_eligible = 1
                 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// 列出未删除、未封停且上次资格检测结果为 `probe_failed` 或 `auth_invalid` 的账号 ID，
    /// 供「重测检测失败账号」一键快速复测使用（含缺 AT 的账号以便自动触发免接码 Web 刷新）。
    pub fn list_probe_failed_account_ids(&self, limit: Option<usize>) -> Result<Vec<i64>> {
        let mut out = Vec::new();
        if let Some(lim) = limit {
            let lim = lim.max(1) as i64;
            let mut stmt = self.conn.prepare(
                "SELECT id
                 FROM accounts
                 WHERE deleted_at = 0
                   AND health_status <> 'failed'
                   AND promotion_state IN ('probe_failed', 'auth_invalid')
                 ORDER BY id ASC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![lim], |r| r.get::<_, i64>(0))?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id
                 FROM accounts
                 WHERE deleted_at = 0
                   AND health_status <> 'failed'
                   AND promotion_state IN ('probe_failed', 'auth_invalid')
                 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn get_account_with_id(&self, id: i64) -> Result<Option<(i64, Account)>> {
        self.conn
            .query_row(
                "SELECT id, email, password, access_token, totp_secret, cookies, status, created_at, updated_at
                 FROM accounts WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        Account {
                            email: row.get(1)?,
                            password: row.get(2)?,
                            access_token: row.get(3)?,
                            totp_secret: row.get(4)?,
                            cookies: row.get(5)?,
                            status: row.get(6)?,
                            created_at: row.get(7)?,
                            updated_at: row.get(8)?,
                        },
                    ))
                },
            )
            .optional()
            .context("按 id 查询 accounts 失败")
    }

    pub fn get_account_with_id_by_email(&self, email: &str) -> Result<Option<(i64, Account)>> {
        self.conn
            .query_row(
                "SELECT id, email, password, access_token, totp_secret, cookies, status, created_at, updated_at
                 FROM accounts WHERE lower(email) = lower(?1) AND deleted_at = 0 LIMIT 1",
                params![email.trim()],
                |row| {
                    Ok((
                        row.get(0)?,
                        Account {
                            email: row.get(1)?,
                            password: row.get(2)?,
                            access_token: row.get(3)?,
                            totp_secret: row.get(4)?,
                            cookies: row.get(5)?,
                            status: row.get(6)?,
                            created_at: row.get(7)?,
                            updated_at: row.get(8)?,
                        },
                    ))
                },
            )
            .optional()
            .context("按 email 查询 accounts 失败")
    }

    pub fn list_phone_order_actions_page(
        &self,
        status: Option<&str>,
        provider: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PageResult<PhoneOrderAction>> {
        let limit = limit.clamp(1, 200);
        let status_f = status.unwrap_or("").trim().to_string();
        let prov_f = provider.unwrap_or("").trim().to_string();
        let q = search.unwrap_or("").trim().to_ascii_lowercase();
        let like = format!("%{q}%");

        let where_sql = "WHERE (?1 = '' OR status = ?1)
                           AND (?2 = '' OR provider = ?2)
                           AND (?3 = '' OR lower(email) LIKE ?4 OR lower(activation_id) LIKE ?4 OR lower(last_error) LIKE ?4 OR lower(reason) LIKE ?4)";
        let total: u64 = self
            .conn
            .query_row(
                &format!("SELECT COUNT(*) FROM phone_order_actions {where_sql}"),
                params![status_f, prov_f, q, like],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT activation_id, email, provider, desired_action, status, attempts, last_error,
                    next_attempt_at, created_at, updated_at, done_at,
                    reason, quoted_price_micros, cost_status, early_cancel_deferrals
             FROM phone_order_actions {where_sql}
             ORDER BY updated_at DESC, activation_id DESC LIMIT ?5 OFFSET ?6"
        ))?;
        let rows = stmt.query_map(
            params![status_f, prov_f, q, like, limit as i64, offset as i64],
            row_to_phone_order_action,
        )?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(PageResult { items, total, limit, offset })
    }

    pub fn set_account_mailbox(&self, account_id: i64, mailbox_kind: &str, mailbox_ref: &str) -> Result<()> {
        let kind = match mailbox_kind.trim() {
            "url" | "graph" | "imap" | "smsbower_gmail" => mailbox_kind.trim(),
            _ => "none",
        };
        let r = if kind == "none" { "" } else { mailbox_ref.trim() };
        self.conn
            .execute(
                "UPDATE accounts SET mailbox_kind = ?2, mailbox_ref = ?3, updated_at = ?4 WHERE id = ?1",
                params![account_id, kind, r, now_ts()],
            )
            .context("更新账号邮箱取码凭证失败")?;
        Ok(())
    }

    pub fn email_pool_available_count(&self) -> Result<u64> {
        self.email_pool_available_count_in_group(None)
    }

    pub fn email_pool_available_count_in_group(&self, group: Option<&str>) -> Result<u64> {
        let g = group.map(str::trim).filter(|s| !s.is_empty());
        let count = match g {
            Some(grp) => self.conn.query_row(
                "SELECT COUNT(*) FROM email_pool
                 WHERE status = 'available' AND mailbox_kind IN ('url', 'graph', 'imap')
                   AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                   AND group_name = ?1",
                params![grp],
                |r| r.get::<_, i64>(0),
            ),
            None => self.conn.query_row(
                "SELECT COUNT(*) FROM email_pool
                 WHERE status = 'available' AND mailbox_kind IN ('url', 'graph', 'imap')
                   AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')",
                [],
                |r| r.get::<_, i64>(0),
            ),
        };
        count
            .map(|n| n.max(0) as u64)
            .context("统计可用邮箱池数量失败")
    }

    pub fn existing_account_states_map(&self, emails: &[String]) -> Result<std::collections::HashMap<String, (bool, bool)>> {
        let mut out = std::collections::HashMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT EXISTS(SELECT 1 FROM accounts a WHERE lower(a.email) = lower(?1) AND a.deleted_at = 0),
                    EXISTS(SELECT 1 FROM phone_bindings p WHERE lower(p.email) = lower(?1)
                           AND p.status = 'oauth_complete'
                           AND trim(p.oauth_access_token) <> ''
                           AND trim(p.oauth_refresh_token) <> '')",
        )?;
        for email in emails {
            let key = email.trim().to_ascii_lowercase();
            if key.is_empty() || out.contains_key(&key) {
                continue;
            }
            if let Ok(pair) = stmt.query_row(params![&key], |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, i64>(1)? != 0))) {
                if pair.0 || pair.1 {
                    out.insert(key, pair);
                }
            }
        }
        Ok(out)
    }

    pub fn existing_email_pool_set(&self) -> Result<std::collections::HashSet<String>> {
        let mut stmt = self.conn.prepare("SELECT lower(email) FROM email_pool")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = std::collections::HashSet::new();
        for row in rows {
            out.insert(row?);
        }
        Ok(out)
    }

    pub fn upsert_email_pool_import(
        &self,
        items: &[super::import::ParsedEmailPoolImport],
        group_name: &str,
        source: &str,
        skip_existing: bool,
        sync_accounts: bool,
    ) -> Result<(usize, usize, usize)> {
        let now = now_ts();
        let group = group_name.trim();
        let tx = self.conn.unchecked_transaction()?;
        let mut created = 0usize;
        let mut updated = 0usize;
        let mut skipped = 0usize;

        for item in items {
            let email = item.email.trim().to_ascii_lowercase();
            if email.is_empty() {
                continue;
            }
            let code_url = if item.mailbox_kind == "url" { item.mailbox_ref.as_str() } else { "" };
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT id FROM email_pool WHERE lower(email) = ?1",
                    params![&email],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = exists {
                if skip_existing {
                    skipped += 1;
                    continue;
                }
                tx.execute(
                    "UPDATE email_pool
                     SET mailbox_kind = ?2,
                         mailbox_ref  = ?3,
                         code_url     = ?4,
                         group_name   = CASE WHEN ?5 <> '' THEN ?5 ELSE group_name END,
                         note         = CASE WHEN ?6 <> '' THEN ?6 ELSE note END,
                         updated_at   = ?7
                     WHERE id = ?1",
                    params![id, item.mailbox_kind, item.mailbox_ref, code_url, group, item.note, now],
                )?;
                updated += 1;
            } else {
                tx.execute(
                    "INSERT INTO email_pool
                        (email, code_url, source, status, mailbox_kind, mailbox_ref, group_name, note, created_at, updated_at)
                     VALUES (?1, ?2, ?3, 'available', ?4, ?5, ?6, ?7, ?8, ?8)",
                    params![email, code_url, source, item.mailbox_kind, item.mailbox_ref, group, item.note, now],
                )?;
                created += 1;
            }
        }
        tx.commit()?;
        if sync_accounts {
            let _ = self.sync_email_pool_from_accounts()?;
        }
        Ok((created, updated, skipped))
    }

    pub fn claim_next_email_pool(&self, now: i64) -> Result<Option<EmailPoolRow>> {
        self.claim_next_email_pool_in_group(None, now)
    }

    /// 原子领取 `email_pool` 中的下一条可用邮箱；传入 `group_name` 时固定从该分组领取，
    /// 同时自动排除已被 `accounts` 表占用的邮箱。
    pub fn claim_next_email_pool_in_group(
        &self,
        group_name: Option<&str>,
        now: i64,
    ) -> Result<Option<EmailPoolRow>> {
        let group_f = group_name.map(str::trim).unwrap_or("");
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<Option<EmailPoolRow>> {
            let picked: Option<(i64, String, String, String, String)> = self
                .conn
                .query_row(
                    "SELECT id, email, code_url, mailbox_kind, mailbox_ref
                     FROM email_pool
                     WHERE status = 'available' AND mailbox_kind IN ('url', 'graph', 'imap')
                       AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                       AND (?1 = '' OR group_name = ?1)
                       AND NOT EXISTS (SELECT 1 FROM accounts a WHERE lower(a.email) = lower(email_pool.email))
                     ORDER BY id ASC LIMIT 1",
                    params![group_f],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((id, email, code_url, kind, mref)) = picked else {
                return Ok(None);
            };
            let effective_ref = if !mref.trim().is_empty() { mref } else { code_url.clone() };
            self.conn.execute(
                "UPDATE email_pool
                 SET status = 'leased', leased_at = ?2, last_used_at = ?2, updated_at = ?2, note = ''
                 WHERE id = ?1 AND status = 'available'",
                params![id, now],
            )?;
            let row = self.conn.query_row(
                &format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE id = ?1"),
                params![id],
                row_to_email_pool,
            )?;
            let mut row = row;
            row.email = email;
            row.mailbox_kind = kind;
            row.mailbox_ref = effective_ref;
            Ok(Some(row))
        })();
        match res {
            Ok(val) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    /// 按 `email_pool.id` 原子领取指定可用邮箱（仅当 status=available、含取码凭证且未被 accounts 占用）。
    pub fn claim_email_pool_by_id(&self, id: i64, now: i64) -> Result<Option<EmailPoolRow>> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<Option<EmailPoolRow>> {
            let picked: Option<(i64, String, String, String, String)> = self
                .conn
                .query_row(
                    "SELECT id, email, code_url, mailbox_kind, mailbox_ref
                     FROM email_pool
                     WHERE id = ?1
                       AND status = 'available' AND mailbox_kind IN ('url', 'graph', 'imap')
                       AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                       AND NOT EXISTS (SELECT 1 FROM accounts a WHERE lower(a.email) = lower(email_pool.email))
                     LIMIT 1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((pid, email, code_url, kind, mref)) = picked else {
                return Ok(None);
            };
            let effective_ref = if !mref.trim().is_empty() { mref } else { code_url.clone() };
            self.conn.execute(
                "UPDATE email_pool
                 SET status = 'leased', leased_at = ?2, last_used_at = ?2, updated_at = ?2, note = ''
                 WHERE id = ?1 AND status = 'available'",
                params![pid, now],
            )?;
            let mut row = self.conn.query_row(
                &format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE id = ?1"),
                params![pid],
                row_to_email_pool,
            )?;
            row.email = email;
            row.mailbox_kind = kind;
            row.mailbox_ref = effective_ref;
            Ok(Some(row))
        })();
        match res {
            Ok(val) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    /// 过滤出给定 ID 列表中当前可领取注册的 `email_pool.id`（保序去重）。
    pub fn list_claimable_email_pool_ids(&self, ids: &[i64]) -> Result<Vec<i64>> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for &id in ids {
            if !seen.insert(id) {
                continue;
            }
            let ok: bool = self
                .conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM email_pool
                        WHERE id = ?1
                          AND status = 'available' AND mailbox_kind IN ('url', 'graph', 'imap')
                          AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                          AND NOT EXISTS (SELECT 1 FROM accounts a WHERE lower(a.email) = lower(email_pool.email))
                    )",
                    params![id],
                    |r| r.get::<_, i64>(0),
                )
                .map(|v| v != 0)?;
            if ok {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// 将动态新建的取码 URL 邮箱以 `leased` 状态持久化入 `email_pool`（便于注册/换绑/复登永久复用）。
    pub fn insert_email_pool_leased(
        &self,
        email: &str,
        code_url: &str,
        source: &str,
        group_name: &str,
        note: &str,
        now: i64,
    ) -> Result<EmailPoolRow> {
        let email = email.trim().to_ascii_lowercase();
        let code_url = code_url.trim();
        let group = group_name.trim();
        self.conn.execute(
            "INSERT INTO email_pool
                (email, code_url, source, status, mailbox_kind, mailbox_ref, group_name, note, leased_at, last_used_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'leased', 'url', ?2, ?4, ?5, ?6, ?6, ?6, ?6)",
            params![email, code_url, source.trim(), group, note.trim(), now],
        )?;
        let id = self.conn.last_insert_rowid();
        self.get_email_pool_by_id(id)?
            .context("插入动态邮箱池记录后回读失败")
    }

    /// 将尚未实际消耗（`status='leased'`）的邮箱退回 `available`，不触碰 `registered` 记录。
    pub fn release_email_pool_lease(&self, email: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE email_pool
             SET status = 'available', leased_at = 0, updated_at = ?2
             WHERE lower(email) = lower(?1) AND status = 'leased'",
            params![email.trim(), now],
        )?;
        Ok(())
    }

    /// 统计邮箱池各分组的 `(group_name, available_count, total_count)`（含未分组 `""`）。
    pub fn list_email_pool_group_counts(&self) -> Result<Vec<(String, u64, u64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT group_name,
                    COALESCE(SUM(CASE WHEN status = 'available' AND mailbox_kind IN ('url', 'graph', 'imap')
                                       AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                                       AND NOT EXISTS (SELECT 1 FROM accounts a WHERE lower(a.email) = lower(email_pool.email))
                                      THEN 1 ELSE 0 END), 0),
                    COUNT(*)
             FROM email_pool
             GROUP BY group_name
             ORDER BY CASE WHEN trim(group_name) = '' THEN 1 ELSE 0 END, group_name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.max(0) as u64,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_email_pool_row(&self, email: &str) -> Result<Option<EmailPoolRow>> {
        self.conn
            .query_row(
                &format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE lower(email) = lower(?1)"),
                params![email.trim()],
                row_to_email_pool,
            )
            .optional()
            .context("按邮箱查询 email_pool 失败")
    }

    pub fn get_email_pool_by_id(&self, id: i64) -> Result<Option<EmailPoolRow>> {
        self.conn
            .query_row(
                &format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE id = ?1"),
                params![id],
                row_to_email_pool,
            )
            .optional()
            .context("按 id 查询 email_pool 失败")
    }

    pub fn get_email_pool_by_email(&self, email: &str) -> Result<Option<EmailPoolRow>> {
        self.conn
            .query_row(
                &format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE lower(email) = lower(?1) LIMIT 1"),
                params![email.trim()],
                row_to_email_pool,
            )
            .optional()
            .context("按 email 查询 email_pool 失败")
    }

    /// 过滤出给定 ID 列表中当前可做 1:2 分裂的 `@icloud.com` 母号 `email_pool.id`（保序去重）。
    pub fn list_splittable_icloud_root_ids(&self, ids: &[i64]) -> Result<Vec<i64>> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for &id in ids {
            if !seen.insert(id) {
                continue;
            }
            let ok: bool = self
                .conn
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM email_pool
                        WHERE id = ?1
                          AND status = 'registered'
                          AND parent_email_id = 0
                          AND mailbox_kind = 'url'
                          AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                          AND lower(email) LIKE '%@icloud.com'
                          AND instr(email, '+') = 0
                          AND NOT EXISTS (
                              SELECT 1 FROM email_pool c
                              WHERE c.parent_email_id = email_pool.id
                                AND c.parent_email_id > 0
                                AND c.split_index >= 1
                          )
                    )",
                    params![id],
                    |r| r.get::<_, i64>(0),
                )
                .map(|v| v != 0)?;
            if ok {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// 为已注册的 `@icloud.com` URL 母号原子创建唯一的 1:2 子号行（`split_index = 1`，`status = 'leased'`）。
    ///
    /// 受 `BEGIN IMMEDIATE` 与部分唯一索引 `idx_email_pool_parent_split` 双重保护：
    /// 同一母号绝对不可能裂变出第 2 个子号。
    pub fn create_icloud_fission_child(&self, root_pool_id: i64, now: i64) -> Result<EmailPoolRow> {
        use rand::Rng as _;
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<EmailPoolRow> {
            let root = self
                .conn
                .query_row(
                    &format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE id = ?1"),
                    params![root_pool_id],
                    row_to_email_pool,
                )
                .optional()?
                .with_context(|| format!("iCloud 母号记录不存在 (id={root_pool_id})"))?;

            if root.parent_email_id != 0 {
                anyhow::bail!("邮箱 {} 已是分裂子号，禁止二次分裂", root.email);
            }
            if !is_icloud_root_email(&root.email) {
                anyhow::bail!("邮箱 {} 不是原始 @icloud.com 母号（不含 + 后缀）", root.email);
            }
            if root.status != "registered" {
                anyhow::bail!("iCloud 母号 {} 当前状态为 {}，仅已注册母号允许分裂", root.email, root.status);
            }
            if root.mailbox_kind != "url" || root.mailbox_ref.trim().is_empty() {
                anyhow::bail!("iCloud 母号 {} 缺少有效的 URL 取码链接", root.email);
            }
            let existing_child: i64 = self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM email_pool WHERE parent_email_id = ?1 AND split_index >= 1)",
                params![root.id],
                |r| r.get(0),
            )?;
            if existing_child != 0 {
                anyhow::bail!("iCloud 母号 {} 已完成 1:2 分裂，达到单次分裂上限", root.email);
            }

            let root_lower = root.email.trim().to_ascii_lowercase();
            let (local, domain) = root_lower
                .split_once('@')
                .ok_or_else(|| anyhow::anyhow!("母号邮箱格式无效: {}", root.email))?;
            let mut rng = rand::thread_rng();
            let mut candidate = String::new();
            for _ in 0..32 {
                let tag: String = (0..9)
                    .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
                    .collect();
                let trial = format!("{local}+{tag}@{domain}");
                let used: i64 = self.conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM accounts WHERE lower(email) = lower(?1))
                         OR EXISTS(SELECT 1 FROM email_pool WHERE lower(email) = lower(?1))",
                    params![trial],
                    |r| r.get(0),
                )?;
                if used == 0 {
                    candidate = trial;
                    break;
                }
            }
            if candidate.is_empty() {
                anyhow::bail!("未能为 {} 生成不冲突的 +alias 地址", root.email);
            }

            let effective_url = root.mailbox_ref.trim().to_string();
            let note = format!("iCloud 1:2 子号（母号 #{} {}）", root.id, root.email);
            self.conn
                .execute(
                    "INSERT INTO email_pool
                        (email, code_url, source, status, mailbox_kind, mailbox_ref, group_name,
                         note, leased_at, last_used_at, created_at, updated_at, parent_email_id, split_index)
                     VALUES (?1, ?2, 'icloud_fission', 'leased', 'url', ?2, ?3, ?4, ?5, ?5, ?5, ?5, ?6, 1)",
                    params![candidate, effective_url, root.group_name, note, now, root.id],
                )
                .context("创建 iCloud 分裂子号失败")?;
            let child_id = self.conn.last_insert_rowid();
            let child = self.conn.query_row(
                &format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE id = ?1"),
                params![child_id],
                row_to_email_pool,
            )?;
            Ok(child)
        })();
        match res {
            Ok(val) => {
                self.conn.execute_batch("COMMIT;")?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    /// 仅当子号尚未在 `accounts` 表建号（收码/落库前失败，如 warmup 403/出口拒绝）时回滚删除占位行，
    /// 释放 1:2 额度允许重试；一旦已落 `accounts`（含 `pending_otp`）则绝不回滚。
    pub fn rollback_unused_icloud_fission_child(&self, child_pool_id: i64) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM email_pool
             WHERE id = ?1
               AND parent_email_id > 0
               AND status <> 'registered'
               AND NOT EXISTS (
                   SELECT 1 FROM accounts a WHERE lower(a.email) = lower(email_pool.email)
               )",
            params![child_pool_id],
        )?;
        Ok(changed > 0)
    }

    pub fn record_email_pool_lease(
        &self,
        email: &str,
        mailbox_kind: &str,
        mailbox_ref: &str,
        source: &str,
        now: i64,
    ) -> Result<()> {
        let email = email.trim().to_ascii_lowercase();
        if email.is_empty() {
            return Ok(());
        }
        let code_url = if mailbox_kind == "url" { mailbox_ref.trim() } else { "" };
        self.conn.execute(
            "INSERT INTO email_pool
                (email, code_url, source, status, mailbox_kind, mailbox_ref, leased_at, last_used_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'leased', ?4, ?5, ?6, ?6, ?6, ?6)
             ON CONFLICT(email) DO UPDATE SET
                code_url     = CASE WHEN excluded.code_url <> '' THEN excluded.code_url ELSE email_pool.code_url END,
                mailbox_kind = excluded.mailbox_kind,
                mailbox_ref  = CASE WHEN excluded.mailbox_ref <> '' THEN excluded.mailbox_ref ELSE email_pool.mailbox_ref END,
                status       = CASE WHEN email_pool.status = 'registered' THEN email_pool.status ELSE 'leased' END,
                leased_at    = ?6,
                last_used_at = ?6,
                updated_at   = ?6",
            params![email, code_url, source, mailbox_kind, mailbox_ref.trim(), now],
        )?;
        Ok(())
    }

    pub fn mark_email_pool_registered(&self, email: &str, account_id: i64, note: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE email_pool
             SET status        = 'registered',
                 account_id    = CASE WHEN ?2 > 0 THEN ?2 ELSE account_id END,
                 note          = CASE WHEN ?3 <> '' THEN ?3 ELSE note END,
                 registered_at = CASE WHEN registered_at = 0 THEN ?4 ELSE registered_at END,
                 last_used_at  = CASE WHEN last_used_at < ?4 THEN ?4 ELSE last_used_at END,
                 updated_at    = ?4
             WHERE lower(email) = lower(?1)",
            params![email.trim(), account_id, note.trim(), now],
        )?;
        Ok(())
    }

    pub fn mark_email_pool_failed(&self, email: &str, note: &str, now: i64) -> Result<()> {
        let short_note: String = note.trim().chars().take(200).collect();
        self.conn.execute(
            "UPDATE email_pool
             SET status       = CASE WHEN status = 'registered' THEN status ELSE 'failed' END,
                 note         = ?2,
                 last_used_at = CASE WHEN last_used_at < ?3 THEN ?3 ELSE last_used_at END,
                 updated_at   = ?3
             WHERE lower(email) = lower(?1)",
            params![email.trim(), short_note, now],
        )?;
        Ok(())
    }

    pub fn sync_email_pool_from_accounts(&self) -> Result<(usize, usize)> {
        let now = now_ts();
        let reg_updated = self.conn.execute(
            "UPDATE email_pool
             SET status        = 'registered',
                 account_id    = (SELECT a.id FROM accounts a WHERE lower(a.email) = lower(email_pool.email) AND a.deleted_at = 0 LIMIT 1),
                 registered_at = CASE
                     WHEN registered_at = 0 THEN COALESCE((SELECT a.created_at FROM accounts a WHERE lower(a.email) = lower(email_pool.email) AND a.deleted_at = 0 LIMIT 1), ?1)
                     ELSE registered_at
                 END,
                 updated_at    = ?1
             WHERE EXISTS (SELECT 1 FROM accounts a WHERE lower(a.email) = lower(email_pool.email) AND a.deleted_at = 0)
               AND (status <> 'registered' OR account_id = 0)",
            params![now],
        )?;
        let oauth_updated = self.conn.execute(
            "UPDATE email_pool
             SET oauth_done    = 1,
                 oauth_done_at = CASE
                     WHEN oauth_done_at = 0 THEN COALESCE((SELECT p.oauth_updated_at FROM phone_bindings p WHERE lower(p.email) = lower(email_pool.email) LIMIT 1), ?1)
                     ELSE oauth_done_at
                 END,
                 status        = CASE WHEN status IN ('available', 'leased', 'failed') THEN 'registered' ELSE status END,
                 updated_at    = ?1
             WHERE EXISTS (
                 SELECT 1 FROM phone_bindings p
                 WHERE lower(p.email) = lower(email_pool.email)
                   AND p.status = 'oauth_complete'
                   AND trim(p.oauth_access_token) <> ''
                   AND trim(p.oauth_refresh_token) <> ''
             ) AND oauth_done = 0",
            params![now],
        )?;
        Ok((reg_updated, oauth_updated))
    }

    pub fn email_pool_stats(&self) -> Result<EmailPoolStats> {
        self.conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN status = 'available' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'leased' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'registered' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN oauth_done = 1 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN mailbox_kind = 'url' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN mailbox_kind = 'graph' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN mailbox_kind = 'imap' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN mailbox_kind = 'mail_api' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE
                    WHEN status = 'registered'
                      AND parent_email_id = 0
                      AND mailbox_kind = 'url'
                      AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                      AND lower(email) LIKE '%@icloud.com'
                      AND instr(email, '+') = 0
                      AND NOT EXISTS (
                          SELECT 1 FROM email_pool c
                          WHERE c.parent_email_id = email_pool.id
                            AND c.parent_email_id > 0
                            AND c.split_index >= 1
                      )
                    THEN 1 ELSE 0 END), 0)
             FROM email_pool",
            [],
            |r| {
                Ok(EmailPoolStats {
                    total: r.get::<_, i64>(0)? as u64,
                    available: r.get::<_, i64>(1)? as u64,
                    leased: r.get::<_, i64>(2)? as u64,
                    registered: r.get::<_, i64>(3)? as u64,
                    failed: r.get::<_, i64>(4)? as u64,
                    oauth_done: r.get::<_, i64>(5)? as u64,
                    url_count: r.get::<_, i64>(6)? as u64,
                    graph_count: r.get::<_, i64>(7)? as u64,
                    imap_count: r.get::<_, i64>(8)? as u64,
                    api_count: r.get::<_, i64>(9)? as u64,
                    icloud_splittable: r.get::<_, i64>(10)? as u64,
                })
            },
        )
        .context("统计邮箱池汇总失败")
    }

    pub fn list_email_pool_groups(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT group_name FROM email_pool WHERE trim(group_name) <> '' ORDER BY group_name ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_email_pool_page(
        &self,
        status: Option<&str>,
        mailbox_kind: Option<&str>,
        oauth_done: Option<&str>,
        group_name: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PageResult<EmailPoolRow>> {
        self.list_email_pool_page_ext(status, mailbox_kind, oauth_done, group_name, None, search, limit, offset)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_email_pool_page_ext(
        &self,
        status: Option<&str>,
        mailbox_kind: Option<&str>,
        oauth_done: Option<&str>,
        group_name: Option<&str>,
        fission: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PageResult<EmailPoolRow>> {
        let limit = limit.clamp(1, 200);
        let status_f = status.unwrap_or("").trim().to_string();
        let kind_f = mailbox_kind.unwrap_or("").trim().to_string();
        let oauth_f = match oauth_done.unwrap_or("").trim() {
            "1" | "true" | "done" => 1i64,
            "0" | "false" | "pending" => 0i64,
            _ => -1i64,
        };
        let group_f = group_name.unwrap_or("").trim().to_string();
        let fission_f = fission.unwrap_or("").trim().to_ascii_lowercase();
        let q = search.unwrap_or("").trim().to_ascii_lowercase();
        let like = format!("%{q}%");

        let fission_clause = match fission_f.as_str() {
            "splittable" => "AND status = 'registered'
                             AND parent_email_id = 0
                             AND mailbox_kind = 'url'
                             AND (trim(mailbox_ref) <> '' OR trim(code_url) <> '')
                             AND lower(email) LIKE '%@icloud.com'
                             AND instr(email, '+') = 0
                             AND NOT EXISTS (
                                 SELECT 1 FROM email_pool c
                                 WHERE c.parent_email_id = email_pool.id
                                   AND c.parent_email_id > 0
                                   AND c.split_index >= 1
                             )",
            "split_done" => "AND parent_email_id = 0
                             AND EXISTS (SELECT 1 FROM email_pool c WHERE c.parent_email_id = email_pool.id AND c.parent_email_id > 0)",
            "children" => "AND parent_email_id > 0",
            _ => "",
        };

        let where_sql = format!(
            "WHERE (?1 = '' OR status = ?1)
               AND (?2 = '' OR mailbox_kind = ?2)
               AND (?3 = -1 OR oauth_done = ?3)
               AND (?4 = '' OR group_name = ?4)
               AND (?5 = '' OR lower(email) LIKE ?6 OR lower(group_name) LIKE ?6 OR lower(note) LIKE ?6)
               {fission_clause}"
        );
        let total: u64 = self
            .conn
            .query_row(
                &format!("SELECT COUNT(*) FROM email_pool {where_sql}"),
                params![status_f, kind_f, oauth_f, group_f, q, like],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {EMAIL_POOL_SELECT_COLS}
             FROM email_pool {where_sql}
             ORDER BY id DESC LIMIT ?7 OFFSET ?8"
        ))?;
        let rows = stmt.query_map(
            params![status_f, kind_f, oauth_f, group_f, q, like, limit as i64, offset as i64],
            row_to_email_pool,
        )?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(PageResult { items, total, limit, offset })
    }

    pub fn batch_update_email_pool_status(&self, ids: &[i64], action: &str, note: &str) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let now = now_ts();
        let short_note: String = note.trim().chars().take(200).collect();
        let mut changed = 0usize;
        let tx = self.conn.unchecked_transaction()?;
        for id in ids {
            let n = match action {
                "available" => tx.execute(
                    "UPDATE email_pool SET status = 'available', note = '', leased_at = 0, updated_at = ?2 WHERE id = ?1",
                    params![id, now],
                )?,
                "registered" => tx.execute(
                    "UPDATE email_pool SET status = 'registered', registered_at = CASE WHEN registered_at = 0 THEN ?2 ELSE registered_at END, note = CASE WHEN ?3 <> '' THEN ?3 ELSE note END, updated_at = ?2 WHERE id = ?1",
                    params![id, now, short_note],
                )?,
                "oauth_done" => tx.execute(
                    "UPDATE email_pool SET oauth_done = 1, oauth_done_at = CASE WHEN oauth_done_at = 0 THEN ?2 ELSE oauth_done_at END, status = CASE WHEN status IN ('available', 'leased', 'failed') THEN 'registered' ELSE status END, updated_at = ?2 WHERE id = ?1",
                    params![id, now],
                )?,
                "oauth_undone" => tx.execute(
                    "UPDATE email_pool SET oauth_done = 0, oauth_done_at = 0, updated_at = ?2 WHERE id = ?1",
                    params![id, now],
                )?,
                "failed" => tx.execute(
                    "UPDATE email_pool SET status = 'failed', note = ?3, updated_at = ?2 WHERE id = ?1",
                    params![id, now, short_note],
                )?,
                "set_group" => tx.execute(
                    "UPDATE email_pool SET group_name = ?3, updated_at = ?2 WHERE id = ?1",
                    params![id, now, short_note],
                )?,
                _ => anyhow::bail!("不支持的邮箱池操作: {action}"),
            };
            changed += n;
        }
        tx.commit()?;
        Ok(changed)
    }

    pub fn batch_delete_email_pool(&self, ids: &[i64]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.unchecked_transaction()?;
        let mut deleted = 0usize;
        for id in ids {
            deleted += tx.execute("DELETE FROM email_pool WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(deleted)
    }

    pub fn list_email_pool_for_export(&self, ids: &[i64], only_available: bool) -> Result<Vec<EmailPoolRow>> {
        let mut out = Vec::new();
        if !ids.is_empty() {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE id = ?1"
            ))?;
            for id in ids {
                if let Some(row) = stmt.query_row(params![id], row_to_email_pool).optional()? {
                    if !only_available || row.status == "available" {
                        out.push(row);
                    }
                }
            }
            return Ok(out);
        }
        let sql = if only_available {
            format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool WHERE status = 'available' ORDER BY id ASC")
        } else {
            format!("SELECT {EMAIL_POOL_SELECT_COLS} FROM email_pool ORDER BY id ASC")
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_email_pool)?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_email_pool_url(&self, email: &str) -> Result<Option<String>> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT code_url, mailbox_ref FROM email_pool
                 WHERE lower(email) = lower(?1) AND mailbox_kind = 'url'
                 LIMIT 1",
                params![email.trim()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(code_url, mref)| {
            let v = if !mref.trim().is_empty() { mref } else { code_url };
            let trimmed = v.trim().to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        }))
    }

    pub fn mark_legacy_used_emails(&self, used_emails: &[String]) -> Result<usize> {
        if used_emails.is_empty() {
            return Ok(0);
        }
        let now = now_ts();
        let tx = self.conn.unchecked_transaction()?;
        let mut marked = 0usize;
        for email in used_emails {
            let key = email.trim().to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            marked += tx.execute(
                "UPDATE email_pool
                 SET status = 'registered',
                     registered_at = CASE WHEN registered_at = 0 THEN ?2 ELSE registered_at END,
                     note = CASE WHEN note = '' THEN 'legacy_used' ELSE note END,
                     updated_at = ?2
                 WHERE lower(email) = ?1 AND status = 'available'",
                params![key, now],
            )?;
        }
        tx.commit()?;
        Ok(marked)
    }

    // ─────────────────── SMSBower Gmail 激活订单账本（v16）───────────────────

    pub fn insert_gmail_activation(&self, row: &GmailActivationRow) -> Result<i64> {
        let now = now_ts();
        self.conn
            .execute(
                "INSERT INTO gmail_activations
                    (provider_config_id, activation_id, root_email, root_account_id,
                     fission_capacity, children_done, max_code_windows, window_seq,
                     used_codes_json, advance_state, last_error, cost_micros,
                     status, acquired_at, expires_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    row.provider_config_id.trim(),
                    row.activation_id.trim(),
                    row.root_email.trim().to_ascii_lowercase(),
                    row.root_account_id,
                    i64::from(row.fission_capacity.min(super::smsbower_gmail::MAX_FISSION_CAPACITY)),
                    i64::from(row.children_done),
                    i64::from(row.max_code_windows.clamp(1, super::smsbower_gmail::MAX_CODE_WINDOWS)),
                    i64::from(row.window_seq.max(1)),
                    if row.used_codes_json.trim().is_empty() { "[]" } else { row.used_codes_json.trim() },
                    if row.advance_state.trim().is_empty() { "idle" } else { row.advance_state.trim() },
                    row.last_error.trim(),
                    row.cost_micros as i64,
                    if row.status.trim().is_empty() { "active" } else { row.status.trim() },
                    if row.acquired_at > 0 { row.acquired_at } else { now },
                    row.expires_at,
                    now,
                ],
            )
            .context("写入 gmail_activations 失败")?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_gmail_activation(&self, id: i64) -> Result<Option<GmailActivationRow>> {
        self.conn
            .query_row(
                "SELECT id, provider_config_id, activation_id, root_email, root_account_id,
                        fission_capacity, children_done, max_code_windows, window_seq,
                        used_codes_json, advance_state, last_error, cost_micros,
                        status, acquired_at, expires_at, updated_at
                 FROM gmail_activations WHERE id = ?1",
                params![id],
                row_to_gmail_activation,
            )
            .optional()
            .context("按 id 查询 gmail_activations 失败")
    }

    pub fn update_gmail_activation_codes(
        &self,
        id: i64,
        used_codes_json: &str,
        window_seq: u8,
        advance_state: &str,
    ) -> Result<()> {
        self.conn
            .execute(
                "UPDATE gmail_activations
                 SET used_codes_json = ?2, window_seq = ?3, advance_state = ?4, updated_at = ?5
                 WHERE id = ?1",
                params![id, used_codes_json, i64::from(window_seq.max(1)), advance_state.trim(), now_ts()],
            )
            .context("更新 gmail_activations 验证码窗口账本失败")?;
        Ok(())
    }

    pub fn set_gmail_activation_advance_state(
        &self,
        id: i64,
        advance_state: &str,
        last_error: &str,
    ) -> Result<()> {
        let clipped: String = last_error.chars().take(240).collect();
        self.conn
            .execute(
                "UPDATE gmail_activations
                 SET advance_state = ?2, last_error = ?3, updated_at = ?4
                 WHERE id = ?1",
                params![id, advance_state.trim(), clipped, now_ts()],
            )
            .context("更新 gmail_activations 推进状态失败")?;
        Ok(())
    }

    pub fn update_gmail_activation_status(
        &self,
        id: i64,
        status: &str,
        last_error: &str,
    ) -> Result<()> {
        let clipped: String = last_error.chars().take(240).collect();
        self.conn
            .execute(
                "UPDATE gmail_activations
                 SET status = ?2, last_error = ?3, updated_at = ?4
                 WHERE id = ?1",
                params![id, status.trim(), clipped, now_ts()],
            )
            .context("更新 gmail_activations 订单状态失败")?;
        Ok(())
    }

    pub fn bind_gmail_root_account(&self, id: i64, root_account_id: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE gmail_activations SET root_account_id = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, root_account_id, now_ts()],
            )
            .context("关联 gmail_activations 母号 ID 失败")?;
        Ok(())
    }

    pub fn increment_gmail_children_done(&self, id: i64) -> Result<()> {
        self.conn
            .execute(
                "UPDATE gmail_activations SET children_done = children_done + 1, updated_at = ?2 WHERE id = ?1",
                params![id, now_ts()],
            )
            .context("更新 gmail_activations 子号计数失败")?;
        Ok(())
    }

    pub fn list_active_gmail_activations(&self) -> Result<Vec<GmailActivationRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, provider_config_id, activation_id, root_email, root_account_id,
                    fission_capacity, children_done, max_code_windows, window_seq,
                    used_codes_json, advance_state, last_error, cost_micros,
                    status, acquired_at, expires_at, updated_at
             FROM gmail_activations
             WHERE status = 'active'
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], row_to_gmail_activation)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn email_exists_in_accounts(&self, email: &str) -> Result<bool> {
        let exists: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE lower(email) = lower(?1))",
            params![email.trim()],
            |r| r.get(0),
        )?;
        Ok(exists != 0)
    }

    /// 获取或创建邮箱对应的对外收件短链令牌（32 位 URL-safe 随机串，幂等复用）。
    pub fn get_or_create_mail_pickup_token(
        &self,
        email: &str,
        account_id: i64,
        now: i64,
    ) -> Result<String> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use rand::RngCore as _;

        let normalized = email.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            anyhow::bail!("邮箱为空，无法生成收件短链令牌");
        }
        if let Some(existing) = self
            .conn
            .query_row(
                "SELECT token FROM mail_pickup_tokens WHERE lower(email) = ?1 AND revoked_at = 0 LIMIT 1",
                params![&normalized],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            if account_id > 0 {
                let _ = self.conn.execute(
                    "UPDATE mail_pickup_tokens SET account_id = ?2 WHERE token = ?1 AND account_id = 0",
                    params![&existing, account_id],
                );
            }
            return Ok(existing);
        }

        let mut raw = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = URL_SAFE_NO_PAD.encode(raw);
        self.conn.execute(
            "INSERT INTO mail_pickup_tokens (token, email, account_id, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, 0)
             ON CONFLICT(email) DO UPDATE SET
               token = excluded.token,
               account_id = CASE WHEN excluded.account_id > 0 THEN excluded.account_id ELSE mail_pickup_tokens.account_id END,
               created_at = excluded.created_at,
               revoked_at = 0",
            params![&token, &normalized, account_id, now],
        )?;
        Ok(token)
    }

    /// 按对外收件短链令牌解析目标邮箱当前生效的 `(email, mailbox_kind, mailbox_ref)`。
    pub fn resolve_mail_pickup_target(
        &self,
        token: &str,
    ) -> Result<Option<(String, String, String)>> {
        let token = token.trim();
        let Some((email, account_id)) = self
            .conn
            .query_row(
                "SELECT email, account_id FROM mail_pickup_tokens WHERE token = ?1 AND revoked_at = 0 LIMIT 1",
                params![token],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let from_acc = if account_id > 0 {
            self.conn
                .query_row(
                    "SELECT email, mailbox_kind, mailbox_ref FROM accounts
                     WHERE id = ?1 AND deleted_at = 0 LIMIT 1",
                    params![account_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
                )
                .optional()?
        } else {
            None
        }
        .or_else(|| {
            self.conn
                .query_row(
                    "SELECT email, mailbox_kind, mailbox_ref FROM accounts
                     WHERE lower(email) = lower(?1) AND deleted_at = 0 LIMIT 1",
                    params![&email],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
                )
                .optional()
                .ok()
                .flatten()
        });
        if let Some((e, k, r)) = from_acc {
            if !k.trim().is_empty() && !r.trim().is_empty() {
                return Ok(Some((e, k, r)));
            }
        }
        let from_pool = self
            .conn
            .query_row(
                "SELECT email, mailbox_kind, CASE WHEN trim(mailbox_ref) <> '' THEN mailbox_ref ELSE code_url END
                 FROM email_pool WHERE lower(email) = lower(?1) LIMIT 1",
                params![&email],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?;
        Ok(from_pool.filter(|(_, k, r)| !k.trim().is_empty() && !r.trim().is_empty()))
    }
}

/// SMSBower Gmail 临时邮箱订单与 3 次共享验证码窗口账本（v16）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GmailActivationRow {
    pub id: i64,
    pub provider_config_id: String,
    pub activation_id: String,
    pub root_email: String,
    pub root_account_id: i64,
    pub fission_capacity: u8,
    pub children_done: u8,
    pub max_code_windows: u8,
    pub window_seq: u8,
    pub used_codes_json: String,
    /// `idle` / `pending` / `exhausted`
    pub advance_state: String,
    pub last_error: String,
    pub cost_micros: u64,
    /// `active` / `refunded` / `expired` / `closed`
    pub status: String,
    pub acquired_at: i64,
    pub expires_at: i64,
    pub updated_at: i64,
}

fn row_to_gmail_activation(r: &rusqlite::Row<'_>) -> rusqlite::Result<GmailActivationRow> {
    Ok(GmailActivationRow {
        id: r.get(0)?,
        provider_config_id: r.get(1)?,
        activation_id: r.get(2)?,
        root_email: r.get(3)?,
        root_account_id: r.get(4)?,
        fission_capacity: r.get::<_, i64>(5)?.clamp(0, i64::from(super::smsbower_gmail::MAX_FISSION_CAPACITY)) as u8,
        children_done: r.get::<_, i64>(6)?.clamp(0, 16) as u8,
        max_code_windows: r.get::<_, i64>(7)?.clamp(1, i64::from(super::smsbower_gmail::MAX_CODE_WINDOWS)) as u8,
        window_seq: r.get::<_, i64>(8)?.clamp(1, 16) as u8,
        used_codes_json: r.get(9)?,
        advance_state: r.get(10)?,
        last_error: r.get(11)?,
        cost_micros: r.get::<_, i64>(12)?.max(0) as u64,
        status: r.get(13)?,
        acquired_at: r.get(14)?,
        expires_at: r.get(15)?,
        updated_at: r.get(16)?,
    })
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EmailPoolStats {
    pub total: u64,
    pub available: u64,
    pub leased: u64,
    pub registered: u64,
    pub failed: u64,
    pub oauth_done: u64,
    pub url_count: u64,
    pub graph_count: u64,
    #[serde(default)]
    pub imap_count: u64,
    pub api_count: u64,
    pub icloud_splittable: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EmailPoolRow {
    pub id: i64,
    pub email: String,
    pub code_url: String,
    pub source: String,
    pub status: String,
    pub mailbox_kind: String,
    pub mailbox_ref: String,
    pub group_name: String,
    pub oauth_done: bool,
    pub account_id: i64,
    pub note: String,
    pub leased_at: i64,
    pub registered_at: i64,
    pub oauth_done_at: i64,
    pub last_used_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub parent_email_id: i64,
    pub split_index: i64,
    pub fission_children: i64,
    pub retry_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingOtpResetOutcome {
    ReleasedRoot(i64),
    ReleasedChildForRoot(i64),
    Skipped(String),
}

fn row_to_email_pool(r: &rusqlite::Row<'_>) -> rusqlite::Result<EmailPoolRow> {
    let code_url: String = r.get(2)?;
    let mailbox_ref: String = r.get(6)?;
    let effective_ref = if !mailbox_ref.trim().is_empty() { mailbox_ref } else { code_url.clone() };
    Ok(EmailPoolRow {
        id: r.get(0)?,
        email: r.get(1)?,
        code_url,
        source: r.get(3)?,
        status: r.get(4)?,
        mailbox_kind: r.get(5)?,
        mailbox_ref: effective_ref,
        group_name: r.get(7)?,
        oauth_done: r.get::<_, i64>(8)? != 0,
        account_id: r.get(9)?,
        note: r.get(10)?,
        leased_at: r.get(11)?,
        registered_at: r.get(12)?,
        oauth_done_at: r.get(13)?,
        last_used_at: r.get(14)?,
        created_at: r.get(15)?,
        updated_at: r.get(16)?,
        parent_email_id: r.get(17)?,
        split_index: r.get(18)?,
        fission_children: r.get(19)?,
        retry_count: r.get(20)?,
    })
}

/// 当前 unix 秒。
pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(super) fn merge_qualification_raw<T: serde::Serialize>(
    existing: Option<&str>,
    key: &str,
    value: &T,
) -> Result<String> {
    let mut root = existing
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));
    root[key] = serde_json::to_value(value).context("序列化资格检测原始结果失败")?;
    serde_json::to_string(&root).context("序列化 qualification_raw_json 失败")
}

#[cfg(test)]
mod country_lock_and_icloud_fission_tests {
    use super::*;
    use crate::fingerprint::DeviceFingerprint;
    use crate::flow::import::ParsedEmailPoolImport;

    fn temp_store(prefix: &str) -> (Store, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "sentinel-{prefix}-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let store = Store::open(&path).unwrap();
        store.init().unwrap();
        (store, path)
    }

    fn cleanup(path: &std::path::Path) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", path.display(), suffix));
        }
    }

    #[test]
    fn lock_account_proxy_country_updates_route_and_syncs_fingerprint() {
        let (store, path) = temp_store("lock-country");
        let id = store
            .save_account(&Account {
                email: "lock-test@example.test".into(),
                password: "pw".into(),
                status: "registered".into(),
                ..Default::default()
            })
            .unwrap();
        let orig_fp = DeviceFingerprint::generate_for_country(Some("lock-fp-1"), Some("US"));
        store.save_account_device_profile(id, &orig_fp).unwrap();
        store
            .save_account_route(&AccountRoute {
                account_id: id,
                country: "US".into(),
                exit_ip: "198.51.100.10".into(),
                org: "Old ISP".into(),
                proxy_mode: "static_direct".into(),
                proxy_url: "http://old-proxy:8080".into(),
                proxy_source: "registration_preflight".into(),
                bound_at: 1_700_000_000,
                last_ok_at: 1_700_000_010,
                last_country: "US".into(),
                last_checked_at: 1_700_000_010,
            })
            .unwrap();

        let ok = store
            .lock_account_proxy_country(id, "jp", "dynamic_sid", true)
            .unwrap();
        assert!(ok);

        let route = store.get_account_route(id).unwrap().unwrap();
        assert_eq!(route.country, "JP");
        assert_eq!(route.proxy_mode, "dynamic_sid");
        assert_eq!(route.proxy_source, "manual_lock");
        assert!(route.proxy_url.is_empty(), "动态路由锁定后应清除旧静态 URL");
        assert!(route.exit_ip.is_empty(), "切换国家后应清空旧出口 IP 审计");
        assert!(route.org.is_empty());
        assert!(route.last_country.is_empty());
        assert_eq!(route.bound_at, 1_700_000_000);

        let fp = store.get_account_device_profile(id).unwrap().unwrap();
        assert_eq!(fp.country_code, "JP");
        assert_eq!(fp.timezone, "Asia/Tokyo");
        assert!(fp.lang.starts_with("ja"));
        assert_eq!(fp.fingerprint_id, orig_fp.fingerprint_id);
        assert_eq!(fp.user_agent, orig_fp.user_agent);
        assert_eq!(store.get_account_bound_country(id).unwrap().as_deref(), Some("JP"));

        // 不存在的账号返回 false；非法国家码返回 Err
        assert!(!store.lock_account_proxy_country(999_999, "DE", "dynamic_sid", true).unwrap());
        assert!(store.lock_account_proxy_country(id, "USA", "dynamic_sid", true).is_err());

        drop(store);
        cleanup(&path);
    }

    #[test]
    fn icloud_1to2_fission_enforces_single_child_and_safe_rollback() {
        let (store, path) = temp_store("icloud-fission");
        let now = 1_800_000_000;
        let items = vec![
            ParsedEmailPoolImport {
                line: 1,
                email: "root.one@icloud.com".into(),
                mailbox_kind: "url".into(),
                mailbox_ref: "http://example.invalid/api/plus/v4/getcode?id=tok1".into(),
                note: String::new(),
            },
            ParsedEmailPoolImport {
                line: 2,
                email: "already+alias@icloud.com".into(),
                mailbox_kind: "url".into(),
                mailbox_ref: "http://example.invalid/api/plus/v4/getcode?id=tok2".into(),
                note: String::new(),
            },
            ParsedEmailPoolImport {
                line: 3,
                email: "duck.user@duck.com".into(),
                mailbox_kind: "url".into(),
                mailbox_ref: "http://example.invalid/api/duck/m/tok3".into(),
                note: String::new(),
            },
        ];
        store
            .upsert_email_pool_import(&items, "ic-batch", "import", false, false)
            .unwrap();
        let root_row = store.get_email_pool_row("root.one@icloud.com").unwrap().unwrap();
        let alias_row = store.get_email_pool_row("already+alias@icloud.com").unwrap().unwrap();
        let duck_row = store.get_email_pool_row("duck.user@duck.com").unwrap().unwrap();

        // 未注册前不可分裂
        assert!(store.create_icloud_fission_child(root_row.id, now).is_err());
        assert_eq!(store.email_pool_stats().unwrap().icloud_splittable, 0);

        // 标记三者均为已注册：只有原始 root.one@icloud.com 可分裂
        store.mark_email_pool_registered(&root_row.email, 10, "", now).unwrap();
        store.mark_email_pool_registered(&alias_row.email, 11, "", now).unwrap();
        store.mark_email_pool_registered(&duck_row.email, 12, "", now).unwrap();

        assert_eq!(store.email_pool_stats().unwrap().icloud_splittable, 1);
        assert_eq!(
            store
                .list_splittable_icloud_root_ids(&[root_row.id, alias_row.id, duck_row.id, root_row.id])
                .unwrap(),
            vec![root_row.id]
        );
        assert!(store.create_icloud_fission_child(alias_row.id, now).is_err());
        assert!(store.create_icloud_fission_child(duck_row.id, now).is_err());

        // 创建子号 1 成功，且禁止再创建第 2 个子号
        let child1 = store.create_icloud_fission_child(root_row.id, now).unwrap();
        assert!(child1.email.starts_with("root.one+"));
        assert!(child1.email.ends_with("@icloud.com"));
        assert_eq!(child1.parent_email_id, root_row.id);
        assert_eq!(child1.split_index, 1);
        assert_eq!(child1.mailbox_kind, "url");
        assert_eq!(child1.mailbox_ref, root_row.mailbox_ref);
        assert_eq!(child1.group_name, "ic-batch");
        assert_eq!(store.email_pool_stats().unwrap().icloud_splittable, 0);
        assert!(store.create_icloud_fission_child(root_row.id, now + 1).is_err());

        // 筛选器验证：splittable=0，split_done=1，children=1
        assert_eq!(
            store.list_email_pool_page_ext(None, None, None, None, Some("splittable"), None, 50, 0).unwrap().total,
            0
        );
        assert_eq!(
            store.list_email_pool_page_ext(None, None, None, None, Some("split_done"), None, 50, 0).unwrap().total,
            1
        );
        assert_eq!(
            store.list_email_pool_page_ext(None, None, None, None, Some("children"), None, 50, 0).unwrap().total,
            1
        );

        // 未生成 accounts 行前可安全回滚，母号恢复可分裂
        assert!(store.rollback_unused_icloud_fission_child(child1.id).unwrap());
        assert_eq!(store.email_pool_stats().unwrap().icloud_splittable, 1);

        // 第二次创建子号并在 accounts 中建号（哪怕只是 pending_otp），回滚必须被拒绝
        let child2 = store.create_icloud_fission_child(root_row.id, now + 2).unwrap();
        assert_ne!(child2.email, child1.email);
        store
            .save_account(&Account {
                email: child2.email.clone(),
                password: "pw".into(),
                status: "pending_otp".into(),
                ..Default::default()
            })
            .unwrap();
        assert!(!store.rollback_unused_icloud_fission_child(child2.id).unwrap());
        assert_eq!(store.email_pool_stats().unwrap().icloud_splittable, 0);
        assert!(store.create_icloud_fission_child(root_row.id, now + 3).is_err());

        drop(store);
        cleanup(&path);
    }

    #[test]
    fn retry_failed_enforces_cap_and_pending_otp_ttl() {
        let (store, path) = temp_store("retry-failed-guard");
        let now = 1_800_010_000;
        let items = vec![
            ParsedEmailPoolImport {
                line: 1,
                email: "fail-root@icloud.com".into(),
                mailbox_kind: "url".into(),
                mailbox_ref: "http://example.invalid/getcode?id=1".into(),
                note: String::new(),
            },
            ParsedEmailPoolImport {
                line: 2,
                email: "expired-root@icloud.com".into(),
                mailbox_kind: "url".into(),
                mailbox_ref: "http://example.invalid/getcode?id=2".into(),
                note: String::new(),
            },
            ParsedEmailPoolImport {
                line: 3,
                email: "fresh-root@icloud.com".into(),
                mailbox_kind: "url".into(),
                mailbox_ref: "http://example.invalid/getcode?id=3".into(),
                note: String::new(),
            },
            ParsedEmailPoolImport {
                line: 4,
                email: "parent-for-child@icloud.com".into(),
                mailbox_kind: "url".into(),
                mailbox_ref: "http://example.invalid/getcode?id=4".into(),
                note: String::new(),
            },
        ];
        store
            .upsert_email_pool_import(&items, "g1", "import", false, false)
            .unwrap();

        let fail_root = store.get_email_pool_row("fail-root@icloud.com").unwrap().unwrap();
        store.mark_email_pool_failed(&fail_root.email, "timeout", now).unwrap();
        // 允许重试第 1 次与第 2 次，第 3 次必须被硬上限拦住
        assert!(store.release_failed_root_for_retry(fail_root.id, 2, now).unwrap());
        store.mark_email_pool_failed(&fail_root.email, "timeout", now + 10).unwrap();
        assert!(store.release_failed_root_for_retry(fail_root.id, 2, now + 10).unwrap());
        store.mark_email_pool_failed(&fail_root.email, "timeout", now + 20).unwrap();
        assert!(!store.release_failed_root_for_retry(fail_root.id, 2, now + 20).unwrap());
        assert_eq!(store.get_email_pool_by_id(fail_root.id).unwrap().unwrap().retry_count, 2);

        // 过期 pending_otp 母号禁止硬删或放回 available 重走 user/register，必须保留原记录供 recover 续跑
        let exp_id = store
            .save_account(&Account {
                email: "expired-root@icloud.com".into(),
                password: "pw".into(),
                status: "pending_otp".into(),
                created_at: now - 3600,
                updated_at: now - 3600,
                ..Default::default()
            })
            .unwrap();
        let exp_pool = store.get_email_pool_row("expired-root@icloud.com").unwrap().unwrap();
        assert_eq!(
            store.cleanup_expired_pending_otp_for_retry(exp_id, 2, 1200, now).unwrap(),
            PendingOtpResetOutcome::Skipped("root_already_registered_step".to_string())
        );
        assert!(store.get_account_with_id(exp_id).unwrap().is_some());
        let exp_after = store.get_email_pool_by_id(exp_pool.id).unwrap().unwrap();
        assert_eq!(exp_after.status, "available");
        assert_eq!(exp_after.retry_count, 0);

        // 新鲜 pending_otp 不得被误删
        let fresh_id = store
            .save_account(&Account {
                email: "fresh-root@icloud.com".into(),
                password: "pw".into(),
                status: "pending_otp".into(),
                created_at: now - 60,
                updated_at: now - 60,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            store.cleanup_expired_pending_otp_for_retry(fresh_id, 2, 1200, now).unwrap(),
            PendingOtpResetOutcome::Skipped("fresh_pending_otp".to_string())
        );
        assert!(store.get_account_with_id(fresh_id).unwrap().is_some());

        // 过期 pending_otp 子号：删除子号账号与占位行，并递增母号 retry_count，让母号重新可分裂
        let parent_row = store.get_email_pool_row("parent-for-child@icloud.com").unwrap().unwrap();
        store.mark_email_pool_registered(&parent_row.email, 50, "", now - 3600).unwrap();
        let child_row = store.create_icloud_fission_child(parent_row.id, now - 3600).unwrap();
        let child_acc_id = store
            .save_account(&Account {
                email: child_row.email.clone(),
                password: "pw".into(),
                status: "pending_otp".into(),
                created_at: now - 3600,
                updated_at: now - 3600,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            store.cleanup_expired_pending_otp_for_retry(child_acc_id, 2, 1200, now).unwrap(),
            PendingOtpResetOutcome::ReleasedChildForRoot(parent_row.id)
        );
        assert!(store.get_email_pool_by_id(child_row.id).unwrap().is_none());
        let parent_after = store.get_email_pool_by_id(parent_row.id).unwrap().unwrap();
        assert_eq!(parent_after.retry_count, 1);
        assert_eq!(parent_after.fission_children, 0);

        drop(store);
        cleanup(&path);
    }

    #[test]
    fn trial_to_plus_and_ship_lifecycle() {
        let (store, path) = temp_store("trial-to-plus-ship");
        let now = 1_800_020_000;
        let acc_converted = store
            .save_account(&Account {
                email: "conv@icloud.com".into(),
                password: "pw".into(),
                status: "registered".into(),
                created_at: now - 72 * 3600,
                updated_at: now - 3600,
                ..Default::default()
            })
            .unwrap();
        let acc_imported = store
            .save_account(&Account {
                email: "imp@outlook.com".into(),
                password: "pw".into(),
                status: "imported".into(),
                created_at: now - 72 * 3600,
                updated_at: now - 3600,
                ..Default::default()
            })
            .unwrap();
        // 先标为可试用资格，再转为 Plus
        store
            .save_promotion_result(
                acc_converted,
                &super::super::qualification::PromotionResult {
                    ok: true,
                    plus_trial_eligible: true,
                    current_plan_type: "free".into(),
                    promotion_state: "trial_eligible".into(),
                    promotion_label: "可试用Plus".into(),
                    checked_at: now - 1000,
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .save_promotion_result(
                acc_converted,
                &super::super::qualification::PromotionResult {
                    ok: true,
                    plus_trial_eligible: false,
                    current_plan_type: "plus".into(),
                    promotion_state: "subscribed".into(),
                    promotion_label: "已订阅·Plus".into(),
                    checked_at: now,
                    ..Default::default()
                },
            )
            .unwrap();
        // 普通导入 Plus 不得被误标 trial_to_plus_at
        store
            .save_promotion_result(
                acc_imported,
                &super::super::qualification::PromotionResult {
                    ok: true,
                    current_plan_type: "plus".into(),
                    promotion_state: "subscribed".into(),
                    promotion_label: "已订阅·Plus".into(),
                    checked_at: now,
                    ..Default::default()
                },
            )
            .unwrap();
        let conv_meta = store.get_account_meta("conv@icloud.com").unwrap().unwrap();
        assert_eq!(conv_meta.trial_to_plus_at, now);
        assert_eq!(conv_meta.shipped_at, 0);
        let imp_meta = store.get_account_meta("imp@outlook.com").unwrap().unwrap();
        assert_eq!(imp_meta.trial_to_plus_at, 0);

        // 模拟换绑邮箱与复测后仍保留 trial_to_plus_at
        store
            .conn
            .execute(
                "UPDATE accounts SET email = ?2, prev_email = ?3, email_rebound_at = ?4, email_rebind_status = 'rebound' WHERE id = ?1",
                params![acc_converted, "conv-new@outlook.com", "conv@icloud.com", now + 60],
            )
            .unwrap();
        store
            .save_promotion_result(
                acc_converted,
                &super::super::qualification::PromotionResult {
                    ok: true,
                    current_plan_type: "plus".into(),
                    promotion_state: "subscribed".into(),
                    checked_at: now + 120,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            store.get_account_meta("conv-new@outlook.com").unwrap().unwrap().trial_to_plus_at,
            now
        );

        // 出库仅放行转正账号
        assert_eq!(store.batch_ship_accounts(&[acc_converted, acc_imported], true, now + 200).unwrap(), (1, 1));
        assert_eq!(store.batch_ship_accounts(&[acc_converted], true, now + 210).unwrap(), (0, 1));

        let conv_page = store
            .list_accounts_page_ext(None, None, None, None, None, None, None, None, Some("converted_plus"), false, None, None, 50, 0)
            .unwrap();
        assert_eq!(conv_page.total, 1);
        assert_eq!(conv_page.items[0].email, "conv-new@outlook.com");
        assert_eq!(conv_page.items[0].shipped_at, now + 200);

        let shipped_page = store
            .list_accounts_page_ext(None, None, None, None, None, None, None, None, Some("shipped"), false, None, None, 50, 0)
            .unwrap();
        assert_eq!(shipped_page.total, 1);
        assert_eq!(store.batch_ship_accounts(&[acc_converted], false, now + 220).unwrap(), (1, 0));
        let shipped_after = store
            .list_accounts_page_ext(None, None, None, None, None, None, None, None, Some("shipped"), false, None, None, 50, 0)
            .unwrap();
        assert_eq!(shipped_after.total, 0);

        drop(store);
        cleanup(&path);
    }
}

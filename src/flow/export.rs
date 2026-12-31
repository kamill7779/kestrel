//! 成品凭据导出：从 SQLite 生成可直接消费的账号文件。
//!
//! 只有 **完整账号** 才会进入产物：`status == "registered"`，且
//! `email` / `password` / `totp_secret` / `access_token` 四个字段全部非空。
//!
//! * `accounts.txt`（主产物）：一行一个账号，无表头，字段顺序固定为
//!   `email----password----totp_secret----access_token`（账号 / 密码 / 2FA 密钥 / AT）。
//! * `accounts.csv`（可选表格）：带表头 `email,password,totp_secret,access_token`，按 RFC 4180 转义。
//!
//! * 手机 + OAuth 成品另写 `accounts_phone.txt` / `accounts_phone.json`：仅包含已绑手机号、
//!   且 Codex OAuth AT/RT 已落库、状态 `oauth_complete` 的账号；原有两个 2FA 产物保持兼容。
//!
//! 所有文件都含明文凭据：Unix 下权限 `0600`，写入采用同目录临时文件 + `rename` 原子替换，
//! 避免并发注册时读到半截文件。

use super::store::{Account, PhoneAccount, Store};
use anyhow::{bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// 批处理/并发模式下全量导出的默认防抖间隔（秒）。
/// 首次完成立即落盘；连续完成按间隔合并，阶段结束时强制 flush。
pub const DEFAULT_DEBOUNCE_SECS: u64 = 15;

/// 主产物默认文件名（与数据库同目录）。
pub const DEFAULT_LINES_FILE: &str = "accounts.txt";
/// CSV 产物默认文件名（与数据库同目录）。
pub const DEFAULT_CSV_FILE: &str = "accounts.csv";
/// 手机号 + OAuth 成品主产物默认文件名（与数据库同目录）。
pub const DEFAULT_PHONE_LINES_FILE: &str = "accounts_phone.txt";
/// 手机号 + OAuth 成品 JSON 默认文件名（与数据库同目录）。
pub const DEFAULT_PHONE_JSON_FILE: &str = "accounts_phone.json";
/// 行格式字段分隔符。
pub const FIELD_DELIMITER: &str = "----";
/// v0.2 无歧义 TSV 主产物（新增文件；旧 TXT 保持原格式兼容）。
pub const DEFAULT_TSV_FILE: &str = "accounts.tsv";
/// v0.2 无歧义手机成品 TSV（带表头；密码以 `-` 结尾/含 `----` 均可安全解析）。
pub const DEFAULT_PHONE_TSV_FILE: &str = "accounts_phone.tsv";
/// CSV 表头，列顺序与行格式一致。
pub const CSV_HEADER: &str = "email,password,totp_secret,access_token";
/// 手机成品行格式列名（固定 8 列）。
pub const PHONE_COLUMNS: [&str; 8] = [
    "email",
    "password",
    "totp_secret",
    "phone_number",
    "oauth_access_token",
    "oauth_refresh_token",
    "oauth_id_token",
    "chatgpt_access_token",
];

/// 一次导出的摘要（不含任何秘密值）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSummary {
    /// 数据库里的账号总数（含未完成 / 未开 2FA 的历史号）。
    pub total: usize,
    /// 写入产物的完整账号数。
    pub exported: usize,
    pub lines_path: PathBuf,
    pub csv_path: PathBuf,
    /// 写入手机 + OAuth 成品的账号数。
    pub phone_exported: usize,
    pub phone_lines_path: PathBuf,
    pub phone_json_path: PathBuf,
    /// 新增的无歧义 TSV（旧 TXT/CSV 仍同时写，兼容旧消费方）。
    pub tsv_path: PathBuf,
    pub phone_tsv_path: PathBuf,
}

/// 账号是否四要素齐全且状态为 `registered`。
pub fn is_complete(account: &Account) -> bool {
    account.status == "registered"
        && !account.email.trim().is_empty()
        && !account.password.trim().is_empty()
        && !account.totp_secret.trim().is_empty()
        && !account.access_token.trim().is_empty()
}

/// 与数据库同目录的默认主产物路径。
pub fn default_lines_path(db_path: &Path) -> PathBuf {
    sibling(db_path, DEFAULT_LINES_FILE)
}

/// 与数据库同目录的默认 CSV 路径。
pub fn default_csv_path(db_path: &Path) -> PathBuf {
    sibling(db_path, DEFAULT_CSV_FILE)
}

/// 与数据库同目录的无歧义 TSV 路径。
pub fn default_tsv_path(db_path: &Path) -> PathBuf {
    sibling(db_path, DEFAULT_TSV_FILE)
}

fn sibling(db_path: &Path, name: &str) -> PathBuf {
    match db_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

/// 渲染主产物：`email----password----totp_secret----access_token`，无表头，仅完整账号。
///
/// 字段里若含换行或分隔符 `----`，行格式会产生歧义，此时直接报错而不是悄悄截断密码。
pub fn render_lines(accounts: &[Account]) -> Result<String> {
    let mut out = String::new();
    for account in accounts.iter().filter(|a| is_complete(a)) {
        for (label, value) in fields(account) {
            if value.contains('\n') || value.contains('\r') || value.contains(FIELD_DELIMITER) {
                bail!(
                    "账号 {} 的 {} 含换行或 {}，无法用行格式导出（可改用 accounts.csv）",
                    account.email,
                    label,
                    FIELD_DELIMITER
                );
            }
        }
        let [(_, email), (_, password), (_, totp), (_, token)] = fields(account);
        out.push_str(email);
        out.push_str(FIELD_DELIMITER);
        out.push_str(password);
        out.push_str(FIELD_DELIMITER);
        out.push_str(totp);
        out.push_str(FIELD_DELIMITER);
        out.push_str(token);
        out.push('\n');
    }
    Ok(out)
}

/// TSV 字段转义：反斜杠、制表、CR/LF 才需要；普通连字符（含末尾 `-`）原样保留。
fn tsv_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn tsv_join<'a>(fields: impl IntoIterator<Item = &'a str>) -> String {
    fields.into_iter().map(tsv_escape).collect::<Vec<_>>().join("\t")
}

/// 渲染旧四要素的 TSV：显式表头 + 每行4列Tab分隔，字段内Tab/换行/反斜杠转义。
/// 与 JSON 一样逐字段无歧义；`----` 和尾部 `-` 不再影响解析。
pub fn render_accounts_tsv(accounts: &[Account]) -> String {
    let mut out = String::from("email\tpassword\ttotp_secret\taccess_token\n");
    for account in accounts.iter().filter(|a| is_complete(a)) {
        out.push_str(&tsv_join(fields(account).into_iter().map(|(_, v)| v)));
        out.push('\n');
    }
    out
}

/// 渲染 CSV：带表头，仅完整账号，字段按 RFC 4180 转义（逗号 / 引号 / 换行）。
pub fn render_csv(accounts: &[Account]) -> String {
    let mut out = String::from(CSV_HEADER);
    out.push('\n');
    for account in accounts.iter().filter(|a| is_complete(a)) {
        for (index, (_, value)) in fields(account).into_iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            push_csv_field(&mut out, value);
        }
        out.push('\n');
    }
    out
}

fn fields(account: &Account) -> [(&'static str, &str); 4] {
    [
        ("email", account.email.as_str()),
        ("password", account.password.as_str()),
        ("totp_secret", account.totp_secret.as_str()),
        ("access_token", account.access_token.as_str()),
    ]
}

fn push_csv_field(out: &mut String, value: &str) {
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(value);
    }
}

/// 与数据库同目录的手机成品主产物路径。
pub fn default_phone_lines_path(db_path: &Path) -> PathBuf {
    sibling(db_path, DEFAULT_PHONE_LINES_FILE)
}

/// 与数据库同目录的手机成品 JSON 路径。
pub fn default_phone_json_path(db_path: &Path) -> PathBuf {
    sibling(db_path, DEFAULT_PHONE_JSON_FILE)
}

/// 与数据库同目录的手机成品无歧义 TSV 路径。
pub fn default_phone_tsv_path(db_path: &Path) -> PathBuf {
    sibling(db_path, DEFAULT_PHONE_TSV_FILE)
}

/// 手机 OAuth 成品是否字段齐全（可选 id_token/type/scope 允许为空）。
pub fn is_complete_phone_account(a: &PhoneAccount) -> bool {
    !a.email.trim().is_empty()
        && !a.password.trim().is_empty()
        && !a.totp_secret.trim().is_empty()
        && !a.phone_number.trim().is_empty()
        && !a.oauth_access_token.trim().is_empty()
        && !a.oauth_refresh_token.trim().is_empty()
        && !a.chatgpt_access_token.trim().is_empty()
}

fn phone_fields(a: &PhoneAccount) -> [(&'static str, &str); 8] {
    [
        ("email", a.email.as_str()),
        ("password", a.password.as_str()),
        ("totp_secret", a.totp_secret.as_str()),
        ("phone_number", a.phone_number.as_str()),
        ("oauth_access_token", a.oauth_access_token.as_str()),
        ("oauth_refresh_token", a.oauth_refresh_token.as_str()),
        ("oauth_id_token", a.oauth_id_token.as_str()),
        ("chatgpt_access_token", a.chatgpt_access_token.as_str()),
    ]
}

/// 渲染手机 + OAuth 成品文本：一行 8 列，无表头，列顺序见 [`PHONE_COLUMNS`]。
pub fn render_phone_lines(accounts: &[PhoneAccount]) -> Result<String> {
    let mut out = String::new();
    for account in accounts.iter().filter(|a| is_complete_phone_account(a)) {
        for (label, value) in phone_fields(account) {
            if value.contains('\n') || value.contains('\r') || value.contains(FIELD_DELIMITER) {
                bail!(
                    "账号 {} 的 {} 含换行或 {}，无法用手机成品行格式导出（可改用 {}）",
                    account.email,
                    label,
                    FIELD_DELIMITER,
                    DEFAULT_PHONE_JSON_FILE
                );
            }
        }
        let values: Vec<&str> = phone_fields(account).iter().map(|(_, v)| *v).collect();
        out.push_str(&values.join(FIELD_DELIMITER));
        out.push('\n');
    }
    Ok(out)
}

/// 渲染手机 + OAuth 成品 TSV：表头与 [`PHONE_COLUMNS`] 一致，8 列Tab分隔，逐字段转义。
/// 密码以 `-` 结尾、甚至含 `----`/Tab/换行都可恢复；JSON仍是最推荐的显式字段格式。
pub fn render_phone_tsv(accounts: &[PhoneAccount]) -> String {
    let mut out = String::from(PHONE_COLUMNS.join("\t"));
    out.push('\n');
    for account in accounts.iter().filter(|a| is_complete_phone_account(a)) {
        out.push_str(&tsv_join(phone_fields(account).into_iter().map(|(_, v)| v)));
        out.push('\n');
    }
    out
}

/// 渲染手机 + OAuth 成品 JSON（字段名显式，避免长 token 与列位置混淆）。
pub fn render_phone_json(accounts: &[PhoneAccount]) -> Result<String> {
    let rows: Vec<serde_json::Value> = accounts
        .iter()
        .filter(|a| is_complete_phone_account(a))
        .map(|a| {
            serde_json::json!({
                "account_id": a.account_id,
                "email": a.email,
                "password": a.password,
                "totp_secret": a.totp_secret,
                "phone_number": a.phone_number,
                "oauth_access_token": a.oauth_access_token,
                "oauth_refresh_token": a.oauth_refresh_token,
                "oauth_id_token": a.oauth_id_token,
                "oauth_token_type": a.oauth_token_type,
                "oauth_scope": a.oauth_scope,
                "oauth_expires_at": a.oauth_expires_at,
                "oauth_updated_at": a.oauth_updated_at,
                "chatgpt_access_token": a.chatgpt_access_token,
            })
        })
        .collect();
    let mut text = serde_json::to_string_pretty(&serde_json::Value::Array(rows))
        .context("序列化手机成品 JSON 失败")?;
    text.push('\n');
    Ok(text)
}

/// 从数据库导出到默认同目录路径（`accounts.txt` + `accounts.csv`）。
pub fn export_default(db_path: &Path) -> Result<ExportSummary> {
    export_accounts(db_path, &default_lines_path(db_path), &default_csv_path(db_path))
}

/// 从数据库读取全部账号并原子写入两个凭据文件。
///
/// 数据库不存在时报错（不会悄悄新建一个空库然后导出 0 条）。
pub fn export_accounts(
    db_path: &Path,
    lines_path: &Path,
    csv_path: &Path,
) -> Result<ExportSummary> {
    if !db_path.is_file() {
        bail!("数据库不存在: {}（先运行 register --live，或检查 --db 路径）", db_path.display());
    }
    let store = Store::open(db_path)?;
    store.init()?;
    let accounts = store.list_accounts_ascending()?;
    let total = accounts.len();
    let exported = accounts.iter().filter(|a| is_complete(a)).count();
    let lines = render_lines(&accounts)?;
    let csv = render_csv(&accounts);
    let tsv = render_accounts_tsv(&accounts);
    write_sensitive_atomic(lines_path, &lines)?;
    write_sensitive_atomic(csv_path, &csv)?;
    let tsv_path = default_tsv_path(db_path);
    write_sensitive_atomic(&tsv_path, &tsv)?;
    // 手机 + OAuth 成品：始终写到数据库同目录，旧产物格式与计数不受影响。
    let phone_accounts = store.list_complete_phone_accounts()?;
    let phone_exported = phone_accounts
        .iter()
        .filter(|a| is_complete_phone_account(a))
        .count();
    let phone_lines = render_phone_lines(&phone_accounts)?;
    let phone_json = render_phone_json(&phone_accounts)?;
    let phone_lines_path = default_phone_lines_path(db_path);
    let phone_json_path = default_phone_json_path(db_path);
    let phone_tsv_path = default_phone_tsv_path(db_path);
    let phone_tsv = render_phone_tsv(&phone_accounts);
    write_sensitive_atomic(&phone_lines_path, &phone_lines)?;
    write_sensitive_atomic(&phone_json_path, &phone_json)?;
    write_sensitive_atomic(&phone_tsv_path, &phone_tsv)?;
    Ok(ExportSummary {
        total,
        exported,
        lines_path: lines_path.to_path_buf(),
        csv_path: csv_path.to_path_buf(),
        phone_exported,
        phone_lines_path,
        phone_json_path,
        tsv_path,
        phone_tsv_path,
    })
}

/// 同目录临时文件写入 → `fsync` → 设为 `0600` → 原子 `rename`。
fn write_sensitive_atomic(path: &Path, contents: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("创建导出目录失败: {}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("导出路径缺少合法文件名: {}", path.display()))?;
    let tmp = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    let write_result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("创建临时导出文件失败: {}", tmp.display()))?;
        file.write_all(contents.as_bytes())
            .with_context(|| format!("写入临时导出文件失败: {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("刷盘导出文件失败: {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("设置导出文件权限失败: {}", tmp.display()))?;
        }
        drop(file);
        fs::rename(&tmp, path)
            .with_context(|| format!("原子替换导出文件失败: {}", path.display()))?;
        // 目录 fsync：尽量保证 rename 在崩溃后也可恢复（非 Unix 平台跳过）。
        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

/// 并发批处理协调者使用的全量导出防抖器。
///
/// 每次 [`export_default`] 会全表扫描并原子重写 6 个产物文件（含 `sync_all`），
/// 逐个完成即导出在高吞吐下是 O(N²) I/O 放大。防抖器保证：
/// * 首次脏写立即导出（小批测试 / 单账号反馈及时）；
/// * 后续脏写在 `interval` 内合并为一次导出；
/// * 导出失败保留 `dirty = true`，同时推进 `last_flush` 避免故障期间空转重试；
/// * 阶段结束时调用 [`Self::flush_if_dirty`] 保证最终产物与数据库完全一致。
pub struct ExportDebouncer {
    db_path: PathBuf,
    interval: Duration,
    dirty: bool,
    last_flush: Option<Instant>,
}

impl ExportDebouncer {
    pub fn new(db_path: impl Into<PathBuf>, interval: Duration) -> Self {
        Self {
            db_path: db_path.into(),
            interval,
            dirty: false,
            last_flush: None,
        }
    }

    pub fn with_default_interval(db_path: impl Into<PathBuf>) -> Self {
        Self::new(db_path, Duration::from_secs(DEFAULT_DEBOUNCE_SECS))
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn maybe_flush(&mut self) -> Option<Result<ExportSummary>> {
        if !self.dirty {
            return None;
        }
        let due = match self.last_flush {
            None => true,
            Some(prev) => prev.elapsed() >= self.interval,
        };
        if !due {
            return None;
        }
        self.run_flush()
    }

    pub fn flush_if_dirty(&mut self) -> Option<Result<ExportSummary>> {
        if !self.dirty {
            return None;
        }
        self.run_flush()
    }

    fn run_flush(&mut self) -> Option<Result<ExportSummary>> {
        self.last_flush = Some(Instant::now());
        let res = export_default(&self.db_path);
        if res.is_ok() {
            self.dirty = false;
        }
        Some(res)
    }
}

//! 注册流程骨架（离线可编译 / 可单测 / 默认不联网）。
//!
//! 分层（每层都先产出纯数据，HTTP 只负责发送，方便离线单测）：
//!   * [`sentinel`] —— sentinel token 源（requirements → /sentinel/req → t → so）
//!   * [`auth`]  —— auth.openai.com 的请求构造 + 响应解析（含 workspace/oauth 段）
//!   * [`email`] —— 通用邮箱取码 API 客户端（纯 HTTP 契约，见该模块文档）
//!   * [`otp`]   —— 从邮件正文 / 取码页 HTML 提取 6 位验证码
//!   * [`twofa`] —— TOTP（RFC 6238）+ mfa enroll/activate 请求构造
//!   * [`store`] —— rusqlite 建表 + 账号落库
//!   * [`http`]  —— 传输层（wreq/BoringSSL，Chrome TLS+HTTP2 指纹；cookie jar / 重试 / 代理）
//!
//! ### 安全边界
//! [`RegisterConfig::dry_run`] 默认 `true`：dry-run 只构造并打印请求计划，
//! **不发任何网络请求、不注册、不发邮件、不写真实凭证**。只有显式设置
//! `SENTINEL_LIVE_REGISTER=1` 才会走真实链路。
//!
//! ### 顺序（对齐 `协议/auth_flow.py`）
//! `warmup（GET chatgpt.com/api/auth/csrf，种 oai-did）→ signin/openai（拿带
//! login_hint 的 authorize URL）→ auth_oauth_init（浏览器头 GET authorize + 跟随
//! 重定向，建立会话 state）→ 落地 URL 判定 signup/existing → GET
//! create-account/password → user/register（设密码）→ GET email-otp/send → 邮箱取码
//! → email-otp/validate → create_account → workspace/select → 跟随重定向拿 callback
//! code → chatgpt session → oauth/token 换 access_token →（可选）mfa enroll/activate
//! → 落库`
//!
//! ⚠️ **不再**用 `POST authorize/continue` 建立会话：Python 侧那个 POST 现在 0 次
//! 调用，邮箱靠 signin 的 `login_hint` 透传进 authorize URL。裸头（只发
//! Accept/Referer/UA）实测 409=3/6，补齐 client hints + 整组 `Sec-Fetch-*` 后 409=0。
//!
//! 每个需要 sentinel 的步骤前都会插一段 [`sentinel`] 生成（requirements →
//! `/backend-api/sentinel/req` → `mint_t` →（必要时）`mint_so`）。

pub mod auth;
pub mod authorize;
pub mod batch;
pub mod cloudflare_temp;
pub mod codex;
pub mod email;
pub mod email_rebind;
pub mod exit_guard;
pub mod export;
pub mod health;
pub mod http;
pub mod imap;
pub mod import;
pub mod mailbox;
pub mod oauth_export;
pub mod orders;
pub mod otp;
pub mod qualification;
pub mod recovery;
pub mod rebind;
pub mod registry;
pub mod runtime;
pub mod sentinel;
pub mod sentinel_guard;
pub mod sentinel_recorder;
pub mod sentinel_tiered;
pub mod sms;
pub mod smsbower_gmail;
pub mod store;
pub mod twofa;

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::time::Duration;
use tracing::{debug, info, warn};

use crate::fingerprint;

/// 环境变量前缀：`SENTINEL_*`。
pub const ENV_PREFIX: &str = "KESTREL_";

/// 默认 SQLite 数据库路径：优先 `data/kestrel.db`；若尚未创建且旧 `data/sentinel-rs.db` 已存在，平滑沿用旧库。
pub fn default_db_path() -> PathBuf {
    let primary = PathBuf::from("data/kestrel.db");
    let legacy = PathBuf::from("data/sentinel-rs.db");
    if !primary.exists() && legacy.exists() {
        legacy
    } else {
        primary
    }
}

/// 内置 UA：只在**显式覆盖指纹**（未启用随机指纹）时使用。
///
/// 版本必须等于 [`http::DEFAULT_EMULATION`] 的档位（`Chrome154`）—— 硬规则
/// 「TLS 档位必须等于声称的版本」，UA 与握手版本不匹配就是一眼假的组合。
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
     Chrome/154.0.0.0 Safari/537.36";

/// 内置 `accept-language`：与 [`DEFAULT_USER_AGENT`] 配套，同上。
pub const DEFAULT_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";

// ─────────────────────────── 配置 ───────────────────────────

/// 注册流程配置：全部来自环境变量 / `.env` / 命令行。
///
/// | 变量 | 含义 | 缺省 |
/// |---|---|---|
/// | `SENTINEL_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` | 代理（`host:port` 或 `http://user:pass@host:port`） | 直连 |
/// | `SENTINEL_PROXY_FILE` | 代理清单（每行 `host:port:user:pass`），按账号轮换 | 未配置 → 直连 / 单代理 |
/// | `REG_MAIL_API_BASE_URL` | 邮箱 API 基地址（必填，`https://`） | 未配置 → 不能 `--live` |
/// | `REG_MAIL_API_TOKEN` | 邮箱 API bearer token（可选） | 空 → 不发鉴权头 |
/// | `REG_MAIL_ALLOW_INSECURE` | `1` 时放行**任意 host** 的明文 `http://`（`code_url` / `base_url`） | `0`（明文 http 一律拒绝） |
/// | `REG_MAIL_EMAIL_FILE` | 静态邮箱池（每行 `email----code_url`），**优先于** API | 未配置 |
/// | `SENTINEL_ENABLE_2FA` | 注册后是否绑 TOTP | `false` |
/// | `SENTINEL_COUNT` / `REGISTER_COUNT` | 批量数量 | `1` |
/// | `SENTINEL_DB_PATH` | SQLite 路径 | `data/sentinel-rs.db` |
/// | `OTP_MAX_WAIT` / `OTP_POLL_INTERVAL` | 取码等待上限 / 轮询间隔（秒） | `180` / `3` |
/// | `SENTINEL_LIVE_REGISTER` | `1` 才真的联网注册 | `0`（dry-run） |
/// | `SENTINEL_USER_AGENT` / `SENTINEL_ACCEPT_LANGUAGE` | 指纹相关 | 内置 Chrome UA / `en-US,en;q=0.9` |
/// | `SENTINEL_FP_SEED` | 设备指纹随机种子（给定则同 seed 可复现） | 空 → 系统随机 |
/// | `SENTINEL_FP_COUNTRY` | 强制区域（`JP` / `GB` / `DE` …，见 [`fingerprint::COUNTRY_PROFILES`]） | 空 → 探测出口国家；探测失败才回落 `_DEFAULT_COUNTRY_PROFILE`（UTC + en-US） |
/// | `SENTINEL_FP_GEO_PROBE` | `0` 关闭「出口国家 → 指纹国家」探测（离线 / 单测） | `1`（开启） |
///
/// ### 设备指纹
///
/// 默认**每次注册现抽一套**自洽指纹（UA / client hints / 屏幕 / 时区 / 语言 / 硬件），
/// 见 [`fingerprint::DeviceFingerprint`]。一旦显式设置 `SENTINEL_USER_AGENT` 或
/// `SENTINEL_ACCEPT_LANGUAGE`，就**不再随机**（保持调用方给的那一套，旧行为）。
///
/// ### 邮箱来源（互斥，静态池优先）
///
/// * `REG_MAIL_EMAIL_FILE`：静态池（用户给的固定邮箱 + 取码链接），不调 `POST /mailboxes`；
/// * `REG_MAIL_API_BASE_URL`：现领邮箱 API。
///
/// ### 代理轮换
///
/// `--proxy` / `SENTINEL_PROXY` **优先**（用于"本地 10808 → 上游动态"的链式场景）；
/// 没给单代理时才用 `--proxy-file` / `SENTINEL_PROXY_FILE` 里的第 `N % len` 条。
///
/// ### 一号一 IP
///
/// 上游代理把出口 IP 绑在凭据的 `sid` 上（同一 `sid` 恒定同 IP，换 `sid` 换 IP），
/// 所以"整批共用一个 sid"会让所有账号从同一个出口出去。凭据含 `{sid}` 占位时，
/// [`Self::proxy_for_account`] 按账号下标派生出**彼此不同**的 8 位十六进制 sid
/// 填进去 —— 一号一 IP；同一账号重试仍落同一个 IP（可复现、少踩风控）。
#[derive(Debug, Clone)]
pub struct RegisterConfig {
    pub proxy: Option<String>,
    /// 代理清单（按账号下标轮换）。`--proxy` / `SENTINEL_PROXY` 优先于它。
    pub proxy_pool: Option<http::ProxyPool>,
    pub email_api: Option<email::EmailApiConfig>,
    /// 兼容环境变量（`REG_MAIL_EMAIL_FILE` / `--email-file`）：启动时一次性导入 SQLite `email_pool`（自动迁移同名 `.used`）。
    pub email_file: Option<PathBuf>,
    /// 指定领取 `email_pool` 中某条记录（按 ID 精确注册，不回退到其他邮箱或动态 API）。
    pub email_pool_id: Option<i64>,
    /// 固定从 `email_pool` 指定分组领取可用邮箱（不回退到其他分组或动态 API）。
    pub email_pool_group: Option<String>,
    /// 预分配邮箱（如 SMSBower Gmail 裂变子号或根号重试）：`(email, mailbox_kind, mailbox_ref)`，跳过 `email_pool` 领号。
    pub preassigned_mailbox: Option<(String, String, String)>,
    /// 使用指定 SMSBower Gmail 供应商配置动态采购根邮箱（warmup 通过后才发 `getActivation`）。
    pub gmail_provider_config_id: Option<String>,
    /// 覆盖本次任务的 SMSBower Gmail 裂变子号数（`0`=1:1，`1`=1:2，`2`=1:3）。
    pub gmail_fission_capacity: Option<u8>,
    /// 供调用方回读本次 `live_register_after_warmup` 新购得的 `gmail_activations.id`（即使注册失败也能准确重试或安全退单）。
    pub gmail_acquired_row_id: Option<std::sync::Arc<std::sync::atomic::AtomicI64>>,
    /// 使用指定 Cloudflare Temp Email 供应商配置动态建箱并持久化写入 `email_pool`（可复用）。
    pub cloudflare_temp_provider_config_id: Option<String>,
    /// Codex OAuth 遇邮箱二验且账号无可用收码方式时，是否自动触发邮箱换绑后继续 OAuth（默认 true）。
    pub auto_rebind_on_email_otp: bool,
    /// 自动邮箱换绑时优先取号的 `email_pool` 分组（`None` 或空串表示任意可用分组）。
    pub auto_rebind_pool_group: Option<String>,
    /// 并发任务启动基础间距（ms，默认 500；配合随机抖动打散高并发齐射，对齐 Go `start_interval_ms`）。
    pub start_interval_ms: u64,
    /// 并发任务启动随机抖动上限（ms，默认 1500；实际间距 = `interval + rand(0..=jitter)`）。
    pub start_jitter_ms: u64,
    /// 同一 Gmail 根地址裂变相邻子号间的最小冷却（秒，默认 4）。
    pub gmail_fission_cooldown_min_secs: u64,
    /// 同一 Gmail 根地址裂变相邻子号间的最大冷却（秒，默认 10）。
    pub gmail_fission_cooldown_max_secs: u64,
    /// 步骤间人类操作节拍最小等待（ms，默认 450；设为 0 可关闭）。
    pub step_pause_min_ms: u64,
    /// 步骤间人类操作节拍最大等待（ms，默认 1400；设为 0 时完全不等待）。
    pub step_pause_max_ms: u64,
    /// `REG_MAIL_ALLOW_INSECURE=1`：放行任意 host 的明文 `http://`
    /// （`code_url` 与 `REG_MAIL_API_BASE_URL` 共用同一个开关）。
    pub mail_allow_insecure: bool,
    pub enable_2fa: bool,
    /// `create_account` 返回 `registration_disallowed` 时的有界退避秒数
    /// （默认空 = 不重试，`registration_disallowed` 就是终态）。
    ///
    /// 打开（`REG_CREATE_ACCOUNT_BACKOFF=8,20,45`）：服务端刚接受 OTP 时会有一个
    /// IP/指纹风险窗口，过几秒同样条件就能通过。每轮都重铸 Sentinel 证明。
    pub create_account_backoff_secs: Vec<u64>,
    pub count: usize,
    pub db_path: PathBuf,
    pub otp_max_wait_secs: u64,
    pub otp_poll_interval_secs: u64,
    pub user_agent: String,
    pub accept_language: String,
    /// 本次注册的设备指纹。`None` = 到 [`register_once`] 时按环境现生成（每账号一套）；
    /// `Some` = 调用方指定（CLI 打印/复现时也会预先写进来，保证"打印的 == 实际用的"）。
    pub fingerprint: Option<fingerprint::DeviceFingerprint>,
    /// 当前账号下标（0 起）：决定代理清单取第几条、日志里区分批次。
    pub account_index: usize,
    /// 单代理凭据里的 `sid` 模板（`SENTINEL_PROXY_SID_TEMPLATE`）。
    ///
    /// 值是**完整凭据**，含 `{sid}` 占位，如 `user-region-US-sid-{sid}-t-30:pass`，
    /// 由 [`Self::proxy_for_account`] 逐账号替换。未设置时沿用 `proxy` 的字面值
    /// （整批共用一个出口）。
    pub proxy_sid_template: Option<String>,
    /// sid 派生种子（`SENTINEL_PROXY_SID_SEED`）：未设置时每次启动随机生成。
    pub proxy_sid_seed: String,
    /// 可选 Web 覆盖：接码供应商 API 代理（未设则读取 `SMS_PROXY`）。
    pub sms_proxy: Option<String>,
    /// 可选 Web 覆盖：邮箱取码 / Graph 代理（未设则读取 `SENTINEL_MAILBOX_PROXY`）。
    pub mailbox_proxy: Option<String>,
    /// 本次指纹要用的国家码（大写两位）：`SENTINEL_FP_COUNTRY` 显式指定 >
    /// 出口国家探测结果 > `None`（回落 `_DEFAULT_COUNTRY_PROFILE`）。
    pub fp_country: Option<String>,
    /// 随机抽取代理国家时要主动避开的两位国家码（例如 iCloud 1:2 子号避开母号所在国家）。
    pub exclude_country: Option<String>,
    /// 动态代理模板含 `{country}`/`{region}` 时，注册新号是否从国家池随机抽选国家。
    pub proxy_random_country: bool,
    /// 动态代理随机国家池（两位大写国家码）；为空时回退 `exit_guard::DEFAULT_PROXY_COUNTRIES`。
    pub proxy_countries: Vec<String>,
    /// 本次注册候选通过出口门禁后的实际观测证据（仅内存传递，账号落库时转为持久绑定）。
    pub exit_preflight: Option<exit_guard::ExitInfo>,
    /// 展开前配置含真实 `{sid}` 占位：持久路由只绑 country/审计 IP，不固化短命 URL。
    pub exit_dynamic_sid: bool,
    /// 展开前的当前配置含 `{country}`/`{region}` 占位，用于动态路由跨国判定。
    pub exit_country_placeholder: bool,
    pub dry_run: bool,
    /// 只跑 warmup → signin → authorize init（不领邮箱、不注册），验证会话建立。
    pub preflight: bool,
}

impl Default for RegisterConfig {
    fn default() -> Self {
        Self {
            proxy: None,
            proxy_pool: None,
            email_api: None,
            email_file: None,
            email_pool_id: None,
            email_pool_group: None,
            preassigned_mailbox: None,
            gmail_provider_config_id: None,
            gmail_fission_capacity: None,
            gmail_acquired_row_id: None,
            cloudflare_temp_provider_config_id: None,
            auto_rebind_on_email_otp: true,
            auto_rebind_pool_group: None,
            start_interval_ms: 500,
            start_jitter_ms: 1500,
            gmail_fission_cooldown_min_secs: 4,
            gmail_fission_cooldown_max_secs: 10,
            step_pause_min_ms: 450,
            step_pause_max_ms: 1400,
            mail_allow_insecure: false,
            enable_2fa: false,
            create_account_backoff_secs: Vec::new(),
            count: 1,
            db_path: default_db_path(),
            otp_max_wait_secs: 180,
            otp_poll_interval_secs: 3,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            accept_language: DEFAULT_ACCEPT_LANGUAGE.to_string(),
            fingerprint: None,
            account_index: 0,
            proxy_sid_template: None,
            proxy_sid_seed: String::new(),
            sms_proxy: None,
            mailbox_proxy: None,
            fp_country: None,
            exclude_country: None,
            proxy_random_country: false,
            proxy_countries: Vec::new(),
            exit_preflight: None,
            exit_dynamic_sid: false,
            exit_country_placeholder: false,
            dry_run: true,
            preflight: false,
        }
    }
}

/// 账号级稳定 `oai-device-id`：优先复用账号 cookie 中真实 `oai-did`；缺失时才按
/// `account_id + 持久指纹 id` 确定性派生 UUIDv4 形状值。资格/支付探针与 Codex OAuth
/// 共用同一规则，保证同一账号跨入口、跨轮次不会随机换设备。
pub(crate) fn stable_account_device_id(
    cookies: &str,
    cfg: &RegisterConfig,
    account_id: i64,
) -> String {
    if let Some(value) = auth::cookie_value(cookies, "oai-did") {
        let value = value.trim();
        if !value.is_empty() {
            return value.to_string();
        }
    }
    use sha2::{Digest, Sha256};
    let fp_id = cfg
        .fingerprint
        .as_ref()
        .map(|fp| fp.fingerprint_id.as_str())
        .unwrap_or("");
    let digest = Sha256::digest(
        format!("sentinel-rs/oai-device-id/v1:{account_id}:{fp_id}").as_bytes(),
    );
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // UUID v4 形状，但内容完全确定
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

impl RegisterConfig {
    /// 从进程环境变量读取（`.env` 由 `main` 里的 `dotenvy::dotenv()` 提前载入）。
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// 可注入的读取器：单测里用闭包喂假值，不污染进程环境。
    pub fn from_lookup<F>(lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |key: &str| {
            lookup(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let get_compat = |suffix: &str| crate::env_compat::lookup(&lookup, suffix);
        let parse_compat_u64 = |suffix: &str, default: u64| -> Result<u64> {
            match get_compat(suffix) {
                Some(raw) => raw
                    .parse::<u64>()
                    .with_context(|| format!("KESTREL_{suffix} 解析失败: {raw:?}")),
                None => Ok(default),
            }
        };

        let count_raw = get_compat("COUNT").or_else(|| get("REGISTER_COUNT"));
        let count = match count_raw {
            Some(raw) => raw
                .parse::<usize>()
                .with_context(|| format!("KESTREL_COUNT 解析失败（需要正整数）: {raw:?}"))?,
            None => 1,
        };
        if count == 0 {
            bail!("KESTREL_COUNT 必须 >= 1（当前 {count}）");
        }

        let otp_max_wait_secs = parse_u64(&get, "OTP_MAX_WAIT", 180)?;
        let otp_poll_interval_secs = parse_u64(&get, "OTP_POLL_INTERVAL", 3)?.max(1);

        let proxy = get_compat("PROXY")
            .or_else(|| get("HTTPS_PROXY"))
            .or_else(|| get("https_proxy"))
            .or_else(|| get("ALL_PROXY"))
            .or_else(|| get("all_proxy"));
        // 含 `{sid}` 的字面量要替换后才能过 URL 校验，这里先跳过，交给下面按 0 号账号试填。
        if let Some(raw) = &proxy {
            if !contains_sid_placeholder(raw) {
                http::normalize_proxy_url(raw).with_context(|| {
                    format!("代理配置无法解析: {raw:?}（期望 host:port 或 scheme://host:port）")
                })?;
            }
        }
        // 一号一 IP：要么模板取自 `KESTREL_PROXY_SID_TEMPLATE`（兼容 `SENTINEL_*`），要么直接写在
        // `KESTREL_PROXY` 里带 `{sid}`。模板的校验延后到逐账号替换之后。
        let proxy_sid_template = get_compat("PROXY_SID_TEMPLATE")
            .or_else(|| proxy.as_ref().filter(|p| contains_sid_placeholder(p)).cloned());
        let proxy_sid_seed = get_compat("PROXY_SID_SEED")
            .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
        if let Some(tpl) = &proxy_sid_template {
            if !contains_sid_placeholder(tpl) {
                bail!("KESTREL_PROXY_SID_TEMPLATE 缺少 {{sid}} 占位: {tpl:?}");
            }
            // 先按 0 号账号试填一遍，把拼错的模板在启动时就顶出来。
            let sample = exit_guard::render_country_placeholders(
                &render_sid(&proxy_sid_seed, tpl, 0),
                Some("US"),
            );
            http::normalize_proxy_url(&sample).with_context(|| {
                format!("KESTREL_PROXY_SID_TEMPLATE 无法解析: {tpl:?}（期望含 {{sid}} 的完整凭据）")

            })?;
        }

        let email_api = email::EmailApiConfig::from_lookup(&lookup)?;
        // 兼容字段：REG_MAIL_EMAIL_FILE 仅作一次性导入 SQLite `email_pool`（自动识别同名 `.used`）。
        let email_file = get(email::ENV_EMAIL_FILE).map(PathBuf::from);
        let mail_allow_insecure = email::allow_insecure_from_lookup(&lookup);
        let has_inline_proxy_pool = get_compat("PROXY_POOL").is_some();
        let proxy_pool = http::ProxyPool::from_lookup(&lookup)?;
        let proxy = if has_inline_proxy_pool && proxy_pool.is_some() {
            None
        } else {
            proxy
        };
        // 动态代理随机国家池（逗号/空格分隔，如 US,GB,DE,JP）
        let proxy_countries = get_compat("PROXY_COUNTRIES")
            .map(|raw| exit_guard::parse_proxy_country_list(&raw))
            .unwrap_or_default();
        // 显式指定的指纹国家（大写两位）；留空 → 交给出口国家探测或随机国家池
        let mut fp_country = get_compat("FP_COUNTRY")
            .map(|v| v.trim().to_ascii_uppercase())
            .filter(|v| !v.is_empty());
        let has_placeholder = proxy.as_deref().is_some_and(exit_guard::proxy_has_country_placeholder)
            || proxy_sid_template
                .as_deref()
                .is_some_and(exit_guard::proxy_has_country_placeholder)
            || proxy_pool
                .as_ref()
                .is_some_and(http::ProxyPool::has_country_placeholder);
        let proxy_random_country = match get_compat("PROXY_RANDOM_COUNTRY") {
            Some(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
            None => !proxy_countries.is_empty() || (has_placeholder && fp_country.is_none()),
        };
        if proxy_random_country && has_placeholder {
            fp_country = None;
        }

        let step_pause_min_ms = parse_compat_u64("STEP_PAUSE_MIN_MS", 450)?.min(60_000);
        let mut step_pause_max_ms = parse_compat_u64("STEP_PAUSE_MAX_MS", 1400)?.min(60_000);
        if step_pause_max_ms > 0 && step_pause_max_ms < step_pause_min_ms {
            step_pause_max_ms = step_pause_min_ms;
        }

        let dry_run = match get_compat("LIVE_REGISTER") {
            Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
            None => true,
        };

        Ok(Self {
            proxy,
            proxy_pool,
            proxy_sid_template,
            proxy_sid_seed,
            sms_proxy: None,
            mailbox_proxy: None,
            email_api,
            email_file,
            email_pool_id: None,
            email_pool_group: None,
            preassigned_mailbox: None,
            gmail_provider_config_id: None,
            gmail_fission_capacity: None,
            gmail_acquired_row_id: None,
            cloudflare_temp_provider_config_id: None,
            auto_rebind_on_email_otp: true,
            auto_rebind_pool_group: None,
            start_interval_ms: parse_compat_u64("START_INTERVAL_MS", 500)?.min(60_000),
            start_jitter_ms: parse_compat_u64("START_JITTER_MS", 1500)?.min(60_000),
            gmail_fission_cooldown_min_secs: parse_compat_u64("GMAIL_FISSION_COOLDOWN_MIN_SECS", 4)?.min(300),
            gmail_fission_cooldown_max_secs: parse_compat_u64("GMAIL_FISSION_COOLDOWN_MAX_SECS", 10)?.min(300),
            step_pause_min_ms,
            step_pause_max_ms,
            mail_allow_insecure,
            enable_2fa: matches!(
                get_compat("ENABLE_2FA")
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .as_str(),
                "1" | "true" | "yes" | "on"
            ),
            create_account_backoff_secs: get("REG_CREATE_ACCOUNT_BACKOFF")
                .map(|raw| parse_secs_list(&raw))
                .transpose()?
                .unwrap_or_default(),
            count,
            db_path: get_compat("DB_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(default_db_path),
            otp_max_wait_secs,
            otp_poll_interval_secs,
            user_agent: get_compat("USER_AGENT")
                .unwrap_or_else(|| DEFAULT_USER_AGENT.to_string()),
            accept_language: get_compat("ACCEPT_LANGUAGE")
                .unwrap_or_else(|| DEFAULT_ACCEPT_LANGUAGE.to_string()),
            // 指纹默认推迟到 register_once 里按账号生成（`SENTINEL_FP_SEED` /
            // `SENTINEL_FP_COUNTRY` 在生成时读取）；显式 UA / 语言覆盖时不生成。
            fingerprint: None,
            account_index: 0,
            // 显式指定的国家优先于出口探测（探测在 main / register_once 里做）
            fp_country,
            exclude_country: None,
            proxy_random_country,
            proxy_countries,
            exit_preflight: None,
            exit_dynamic_sid: false,
            exit_country_placeholder: false,
            dry_run,
            preflight: false,
        })
    }

    /// 调用方是否显式指定了 UA / 语言（此时**不做随机指纹**，保持旧行为）。
    ///
    /// 同时看两处：进程环境变量（`SENTINEL_USER_AGENT` / `SENTINEL_ACCEPT_LANGUAGE`）
    /// 和配置里的值本身（FFI 走 JSON 配置，不走进程环境）。配置里的值和内置默认
    /// 一样就视为"没覆盖"。
    pub fn has_ua_override(&self) -> bool {
        crate::env_compat::var_trimmed("USER_AGENT").is_some()
            || crate::env_compat::var_trimmed("ACCEPT_LANGUAGE").is_some()
            || self.user_agent.trim() != DEFAULT_USER_AGENT.trim()
            || self.accept_language.trim() != DEFAULT_ACCEPT_LANGUAGE
    }

    /// 本次注册要用的设备指纹：显式注入了就用它，否则按环境现生成一套。
    ///
    /// 国家优先级：`SENTINEL_FP_COUNTRY` / [`Self::fp_country`]（显式）>
    /// 出口国家探测（见 [`probe_exit_country`]）> 空 → `_DEFAULT_COUNTRY_PROFILE`
    /// （`UTC` + `en-US,en`，与 Python 完全一致）。
    ///
    /// 返回 `None` 表示"不随机"（显式 UA / 语言覆盖）。
    pub fn resolve_fingerprint(&self) -> Option<fingerprint::DeviceFingerprint> {
        if let Some(fp) = &self.fingerprint {
            return Some(fp.clone());
        }
        if self.has_ua_override() {
            return None;
        }
        let country = self
            .fp_country
            .clone()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| (!self.proxy_random_country_active()).then(fingerprint::country_from_env).flatten());
        Some(fingerprint::DeviceFingerprint::generate_for_country_avoiding(
            fingerprint::seed_from_env().as_deref(),
            country.as_deref(),
            &exit_guard::cooled_tiers(),
        ))
    }

    /// 把指纹投影到 UA / `accept-language`（token profile 与 HTTP 头共用同一份）。
    pub fn with_fingerprint(mut self) -> Self {
        if let Some(fp) = self.resolve_fingerprint() {
            self.user_agent = fp.user_agent.clone();
            self.accept_language = fp.lang_full.clone();
            self.fingerprint = Some(fp);
        }
        self
    }

    /// 指纹对应的 wreq TLS/HTTP2 emulation 档位；无指纹时返回 `None`（走 `http` 默认）。
    pub fn emulation_profile(&self) -> Option<wreq_util::Profile> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| http::parse_emulation(&fp.emulation))
    }

    /// ChatGPT `accounts/check` 的 `timezone_offset_min` 是 JS `getTimezoneOffset()`
    /// 语义：UTC 减本地时间，东八区 = `-480`、东京 = `-540`、纽约 = `+300`。
    ///
    /// token 的 `timezone_offset` 是相反数（UTC + offset = 本地时间），所以这里必须
    /// 取负。优先按持久指纹的 IANA 时区查表；无指纹（显式 UA 覆盖）时与实际
    /// [`sentinel::profile_for`] 生成的 token profile 保持一致，绝不硬编码 -480。
    pub fn api_timezone_offset_min(&self) -> i32 {
        if let Some(fp) = self.fingerprint.as_ref() {
            if let Some(tz) = crate::token::tz_table(fp.timezone.trim()) {
                return -tz.offset;
            }
        }
        -sentinel::profile_for(&self.user_agent, &self.accept_language).timezone_offset
    }

    /// 按配置造 auth 请求构造器（有指纹就把 client hints 一并对齐）。
    fn auth_builder(&self, device_id: &str) -> auth::AuthRequestBuilder {
        let builder = auth::AuthRequestBuilder::new(
            &self.user_agent,
            &self.accept_language,
            device_id,
        );
        match &self.fingerprint {
            Some(fp) => builder.with_fingerprint(fp),
            None => builder,
        }
    }

    /// 当前配置是否开启了动态代理随机国家池（需模板含 `{country}`/`{region}` 占位符）。
    pub fn proxy_random_country_active(&self) -> bool {
        self.proxy_random_country && exit_guard::has_country_placeholder(self)
    }

    /// 生效的随机国家池（为空时回退默认主流安全池）。
    pub fn effective_proxy_countries(&self) -> Vec<String> {
        if self.proxy_countries.is_empty() {
            exit_guard::DEFAULT_PROXY_COUNTRIES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            self.proxy_countries.clone()
        }
    }

    /// 从国家池随机抽选一个两位国家码（可避开刚失败的国家）。
    pub fn pick_random_country(&self, exclude: Option<&str>) -> Option<String> {
        exit_guard::pick_random_proxy_country(&self.proxy_countries, exclude)
    }

    /// 展开单个代理条目（替换 `{country}`/`{region}` 与 `{sid}`）。
    ///
    /// * `from_pool = false`（单主代理 `self.proxy`）：仅当条目不含 `{sid}` 且是裸 `host:port`（不含 `@`）时套用 `proxy_sid_template`，保留显式凭据优先；
    /// * `from_pool = true`（代理池条目）：若条目自身含 `{sid}` 则就地替换其自有模板；不含 `{sid}` 且显式配置了 `proxy_sid_template` 时注入模板 userinfo（兼容 `PROXY_FILE + PROXY_SID_TEMPLATE`）。
    pub fn expand_proxy_entry(
        &self,
        raw: &str,
        index: usize,
        country: Option<&str>,
        from_pool: bool,
    ) -> String {
        let template = self
            .proxy_sid_template
            .as_ref()
            .map(|t| exit_guard::render_country_placeholders(t, country));
        let rendered = exit_guard::render_country_placeholders(raw.trim(), country);
        match &template {
            Some(tpl)
                if !contains_sid_placeholder(&rendered)
                    && (from_pool || !rendered.contains('@')) =>
            {
                with_userinfo(&rendered, &render_sid(&self.proxy_sid_seed, tpl, index))
            }
            _ => render_sid(&self.proxy_sid_seed, &rendered, index),
        }
    }

    /// 本次账号要用的代理及命中的池节点元信息：`(展开后 URL, 可选池节点)`。
    ///
    /// * 当 `self.proxy` 非空（单主代理或单号已固定本轮出口）时使用 `self.proxy`；
    /// * 当启用加权 `proxy_pool` 时，按进程内并发共享的平滑加权轮询（Nginx SWRR）选取下一个健康节点，
    ///   自动避开冷却中的故障代理主机，并各自展开节点自己的 `{country}` / `{sid}` 模板。
    pub fn proxy_for_account_with_meta(
        &self,
        index: usize,
    ) -> Option<(String, Option<http::WeightedProxyEntry>)> {
        let country = self
            .fp_country
            .clone()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| (!self.proxy_random_country_active()).then(fingerprint::country_from_env).flatten())
            .or_else(|| {
                // 仅当代理模板带国家占位符但未指定国家时从国家池兜底抽选，绝不发出字面量 `{country}`。
                exit_guard::has_country_placeholder(self)
                    .then(|| self.pick_random_country(None))
                    .flatten()
            });
        if let Some(raw) = &self.proxy {
            if !raw.trim().is_empty() {
                return Some((self.expand_proxy_entry(raw, index, country.as_deref(), false), None));
            }
        }
        let chosen = self.proxy_pool.as_ref().and_then(|pool| {
            pool.next_weighted_filtered(|item| !exit_guard::is_proxy_host_cooled(&item.url))
        })?;
        let expanded = self.expand_proxy_entry(&chosen.url, index, country.as_deref(), true);
        Some((expanded, Some(chosen.clone())))
    }

    /// 本次账号要用的代理：`self.proxy` 优先，否则按平滑加权代理池并发轮询选取。
    pub fn proxy_for_account(&self, index: usize) -> Option<String> {
        self.proxy_for_account_with_meta(index).map(|(url, _)| url)
    }

    /// 邮箱来源描述（CLI 打印用）。
    pub fn mailbox_source(&self) -> String {
        if let Some((email, kind, _)) = &self.preassigned_mailbox {
            return format!("预分配邮箱 {email} ({kind})");
        }
        if let Some(pid) = &self.gmail_provider_config_id {
            return format!("SMSBower Gmail 动态采购 ({pid})");
        }
        if let Some(pid) = &self.cloudflare_temp_provider_config_id {
            return format!("Cloudflare Temp 动态邮箱 ({pid})");
        }
        if let Ok(store) = store::Store::open(&self.db_path) {
            if store.init().is_ok() {
                if let Ok(avail) = store.email_pool_available_count() {
                    if avail > 0 {
                        return format!("数据库邮箱池（可用 {avail} 条，支持 url/graph）");
                    }
                }
            }
        }
        if let Some(path) = &self.email_file {
            return format!(
                "待导入邮箱文件 {}（启动时一次性导入数据库邮箱池）",
                path.display()
            );
        }
        match &self.email_api {
            Some(api) => format!("邮箱 API {}", api.base_url),
            None => "<未配置：数据库邮箱池 / SMSBower Gmail / REG_MAIL_EMAIL_FILE / REG_MAIL_API_BASE_URL>".to_string(),
        }
    }

    /// 真实链路必须有的东西；dry-run 不做强制（沙箱里也能跑 `register -n 1`）。
    pub fn require_live_prerequisites(&self) -> Result<()> {
        if self.dry_run {
            return Ok(());
        }
        if self.preassigned_mailbox.is_some() {
            return Ok(());
        }
        if let Some(pid) = self.gmail_provider_config_id.as_deref() {
            let _ = smsbower_gmail::load_config_for_provider(
                &self.db_path,
                Some(pid),
                self.gmail_fission_capacity,
            )?;
            return Ok(());
        }
        if let Some(pid) = self.cloudflare_temp_provider_config_id.as_deref() {
            let _ = cloudflare_temp::load_config_for_provider(&self.db_path, Some(pid))?;
            return Ok(());
        }
        let db_available = store::Store::open(&self.db_path)
            .and_then(|s| {
                s.init()?;
                s.email_pool_available_count()
            })
            .unwrap_or(0);
        if db_available == 0 && self.email_file.is_none() && self.email_api.is_none() {
            bail!(
                "缺少邮箱来源：请在控制台「邮箱池」导入可用邮箱（支持 url/graph），或选择 SMSBower Gmail 通道，或设置 REG_MAIL_EMAIL_FILE / REG_MAIL_API_BASE_URL"
            );
        }
        Ok(())
    }
}

/// 将 `REG_MAIL_EMAIL_FILE` / `--email-file` 一次性导入 SQLite `email_pool`（自动识别同名 `.used` 并标记为 `registered`）。
pub fn import_email_file_into_db(
    path: &std::path::Path,
    db_path: &std::path::Path,
    allow_insecure: bool,
) -> Result<(usize, usize, usize, usize)> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("读取邮箱文件失败: {}", path.display()))?;
    let store = store::Store::open(db_path)?;
    store.init()?;
    let existing = store.existing_email_pool_set()?;
    let parsed = import::parse_email_pool_import(
        &text,
        &existing,
        &std::collections::HashMap::new(),
        allow_insecure,
        true,
    )
    .map_err(|e| anyhow::anyhow!("解析邮箱文件失败: {e}"))?;
    let (created, updated, skipped) = store.upsert_email_pool_import(
        &parsed.items,
        "file-import",
        "email_file",
        true,
        true,
    )?;
    let mut used_path = path.as_os_str().to_os_string();
    used_path.push(".used");
    let used_marked = if let Ok(used_text) = std::fs::read_to_string(std::path::PathBuf::from(used_path)) {
        let used_list: Vec<String> = used_text
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect();
        store.mark_legacy_used_emails(&used_list)?
    } else {
        0
    };
    Ok((created, updated, skipped, used_marked))
}

fn parse_u64(get: &dyn Fn(&str) -> Option<String>, key: &str, default: u64) -> Result<u64> {
    match get(key) {
        Some(raw) => raw
            .parse::<u64>()
            .with_context(|| format!("{key} 解析失败（需要非负整数）: {raw:?}")),
        None => Ok(default),
    }
}

/// 解析 `8,20,45` / `8 20 45` 这类秒数序列（空序列 = 不重试）。
///
/// 单值也接受（`REG_CREATE_ACCOUNT_BACKOFF=10` → `[10]`）。
fn parse_secs_list(raw: &str) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    for part in raw
        .split([',', ' ', ';'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let secs = part.parse::<u64>().with_context(|| {
            format!("REG_CREATE_ACCOUNT_BACKOFF 解析失败（需要逗号分隔的秒数）: {part:?}")
        })?;
        out.push(secs);
    }
    if out.len() > 5 {
        bail!(
            "REG_CREATE_ACCOUNT_BACKOFF 最多 5 段（当前 {}）",
            out.len()
        );
    }
    Ok(out)
}

// ─────────────────────────── sentinel token 源 ───────────────────────────

/// 凭据里 `sid` 的占位符。
pub const SID_PLACEHOLDER: &str = "{sid}";

fn contains_sid_placeholder(raw: &str) -> bool {
    raw.contains(SID_PLACEHOLDER)
}

/// `hash(seed, index)` → 定长 8 位十六进制 sid。
///
/// 种子隔离不同次启动（每次 `-n 1` 也是新 IP）；下标隔离同一次启动内的各账号。
/// FNV-1a 吸收种子与下标后再过一次 splitmix64 收尾，取高 32 位输出。
fn sid_for_index(seed: &str, index: usize) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in seed.as_bytes() {
        h ^= *byte as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= index as u64;
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
    let mut z = h;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    format!("{:08x}", (z >> 32) as u32)
}

fn render_sid(seed: &str, template: &str, index: usize) -> String {
    template.replace(
        SID_PLACEHOLDER,
        &http::encode_userinfo(&sid_for_index(seed, index)),
    )
}

/// 用 `userinfo` 换掉 `raw` 里的 userinfo，`scheme://` 与 `@host:port` 原样保留。
///
/// 用于 `--proxy` 只给了 `host:port`、sid 模板单独给的情况。
fn with_userinfo(raw: &str, userinfo: &str) -> String {
    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest.to_string()),
        None => (String::new(), raw.to_string()),
    };
    let hostport = match rest.rsplit_once('@') {
        Some((_, hostport)) => hostport.to_string(),
        None => rest,
    };
    format!("{scheme}{}@{hostport}", http::encode_userinfo(userinfo))
}

/// sentinel 一次性的主 token + SO token。
#[derive(Debug, Clone, Default)]
pub struct SentinelToken {
    pub token: String,
    pub so_token: Option<String>,
}

/// 抽象 sentinel token 生成器，隔离尚未就绪的 `mint` 模块。
/// Sentinel token 来源。
///
/// 要求 `Send + Sync`：注册流程会被放进多线程 runtime 并发执行，token 源必须
/// 能跨线程共享，否则 future 不是 `Send`，`tokio::spawn` 用不了。
/// 对象安全的异步 sentinel token future（不引入额外 `async-trait` 依赖）。
pub type BoxSentinelFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<SentinelToken>> + Send + 'a>>;

pub trait SentinelTokenSource: Send + Sync {
    fn token(&self, flow: &str, device_id: &str) -> Result<SentinelToken>;

    /// 可选：暴露会话级交互录制器，业务节点可写入真实交互节拍供 SO 阶段回放。
    fn recorder(&self) -> Option<&sentinel_recorder::SessionInteractionRecorder> {
        None
    }

    /// 异步版本：默认回落到同步 [`Self::token`]（测试替身 / 旧源无需改动）。
    /// [`sentinel::SentinelSource`] 覆盖它为真 async `http::Client::execute`，
    /// 消除每 token 一次短命 OS 线程 + 临时 Tokio runtime 的开销。
    fn token_async<'a>(&'a self, flow: &'a str, device_id: &'a str) -> BoxSentinelFuture<'a> {
        Box::pin(async move { self.token(flow, device_id) })
    }

    /// 密码页 Sentinel iframe 的 bundle：一份 requirements proof 连发
    /// `email_otp_validate / username_password_create / authorize_continue`，
    /// 返回其中的 `username_password_create` token（`user/register` 用）。
    ///
    /// 默认实现退化为单 flow 铸造（测试替身 / 旧源不受影响）；真实
    /// [`sentinel::SentinelSource`] 覆盖它为三 flow 共用 proof。
    fn password_page_bundle(&self, device_id: &str) -> Result<SentinelToken> {
        self.token(sentinel::FLOW_USERNAME_PASSWORD_CREATE, device_id)
    }

    /// [`Self::password_page_bundle`] 的异步版本。
    fn password_page_bundle_async<'a>(&'a self, device_id: &'a str) -> BoxSentinelFuture<'a> {
        Box::pin(async move { self.password_page_bundle(device_id) })
    }
}

/// 占位实现：`kestrel::mint::mint_t` 兜底实现。
///
/// 就绪后新增一个 impl 即可接上，注册链路本身不用改。
#[derive(Debug, Default, Clone, Copy)]
pub struct MissingSentinelSource;

impl SentinelTokenSource for MissingSentinelSource {
    fn token(&self, flow: &str, _device_id: &str) -> Result<SentinelToken> {
        bail!(
            "TODO(mint): sentinel token 生成器尚未就绪，无法为 flow={flow} 取 token \
             （等 kestrel::mint::mint_t 落地后实现 SentinelTokenSource）"
        )
    }
}

// ─────────────────────────── 结果 / 编排 ───────────────────────────

/// 一次注册的结果（dry-run 时只有 `plan` 有内容）。
#[derive(Debug, Clone, Default)]
pub struct RegistrationOutcome {
    pub dry_run: bool,
    pub email: String,
    pub password: String,
    pub access_token: Option<String>,
    pub totp_secret: Option<String>,
    pub account_id: Option<i64>,
    /// 当注册走 `smsbower_gmail` 通道时记录对应的 `gmail_activations.id`。
    pub gmail_activation_row_id: Option<i64>,
    /// 本次注册实际命中的两位出口国家码（供 iCloud 1:2 自动裂变避开同国出口）。
    pub exit_country: Option<String>,
    /// dry-run 打印的请求计划（method + url + label）。
    pub plan: Vec<String>,
}

/// 一次注册里的随机身份（邮箱来自邮箱 API，密码/设备 id 本地生成）。
#[derive(Debug, Clone)]
pub struct RegisterIdentity {
    pub email: String,
    pub password: String,
    pub device_id: String,
}

impl RegisterIdentity {
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            password: auth::random_password(16),
            device_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    /// dry-run 用的占位身份：不碰邮箱 API。
    pub fn placeholder() -> Self {
        let tag: String = uuid::Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(8)
            .collect();
        Self::new(format!("dryrun+{tag}@example.invalid"))
    }
}

/// 注册一次。dry-run 只产出请求计划，不联网。
///
/// 真实模式（`SENTINEL_LIVE_REGISTER=1`）用 [`sentinel::live_source`] 造真实 token 源；
/// dry-run 用 [`MissingSentinelSource`]——它一被调用就报错，而 dry-run 根本不会调它。
///
/// 进来第一件事是**定下本次的设备指纹**：UA / `accept-language` / client hints /
/// token profile / TLS emulation 全部由这一份派生，保证一个账号一套且完全自洽。
pub async fn register_once(cfg: &RegisterConfig) -> Result<RegistrationOutcome> {
    register_once_reported(cfg, None).await
}

/// 带可选 [`runtime::TaskReporter`] 的注册入口（控制台模式下实时推送每个阶段）。
pub async fn register_once_reported(
    cfg: &RegisterConfig,
    reporter: Option<&runtime::TaskReporter>,
) -> Result<RegistrationOutcome> {
    if let Some(r) = reporter {
        r.stage("prepare_fp", "running");
    }
    let base_cfg = cfg.clone();
    if base_cfg.dry_run {
        let mut cfg = base_cfg.clone();
        if cfg.fp_country.is_none() && cfg.proxy_random_country_active() {
            cfg.fp_country = cfg.pick_random_country(cfg.exclude_country.as_deref());
        }
        // 代理按账号轮换：`--proxy` 优先，否则取清单第 `index % len` 条。
        cfg.proxy = cfg.proxy_for_account(cfg.account_index);
        // 出口国家 → 指纹（先探测国家，再 generate_fingerprint(country_code=…)）。
        cfg = prepare_fingerprint(cfg).await;
        log_fingerprint(&cfg);
        log_geo_mapping(&cfg);
        if let Some(proxy) = &cfg.proxy {
            debug!("[proxy] 账号 #{} 使用 {}", cfg.account_index + 1, mask_proxy(proxy));
        }
        if let Some(r) = reporter {
            r.stage("authorize", "running");
        }
        return register_once_with(&cfg, &MissingSentinelSource).await;
    }

    // 注册 warmup 的粘性出口轮换：每轮换一个 {sid}/出口 IP，按新出口重新探测国家并
    // 生成整套指纹，再重建 HTTP client 与 Sentinel 源；轮内保留 authorize 的 4 次重试。
    // 某轮拿到 oai-did/csrf 后，该轮会话就是后续 signin/authorize/注册的唯一会话。
    let mut last_error: Option<anyhow::Error> = None;
    let mut prev_country: Option<String> = base_cfg
        .exclude_country
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
        .map(|s| s.to_ascii_uppercase());
    for round in 0..REGISTER_WARMUP_SID_ROUNDS {
        let mut attempt_cfg = base_cfg.clone();
        if round > 0 {
            attempt_cfg.proxy_sid_seed = register_warmup_sid_seed(&base_cfg.proxy_sid_seed, round);
        }
        // 必须在 proxy_for_account 展开 `{sid}`/`{country}` 之前分类，否则内联占位符已消失。
        attempt_cfg.exit_dynamic_sid = exit_guard::configured_dynamic_sid(&attempt_cfg);
        attempt_cfg.exit_country_placeholder = exit_guard::has_country_placeholder(&attempt_cfg);
        if attempt_cfg.fp_country.is_none() && attempt_cfg.proxy_random_country_active() {
            if let Some(picked) = attempt_cfg.pick_random_country(prev_country.as_deref()) {
                info!(
                    "[exit] 账号 #{} 轮次 {}/{} 从国家池随机抽选出口国家={picked}",
                    attempt_cfg.account_index + 1,
                    round + 1,
                    REGISTER_WARMUP_SID_ROUNDS
                );
                prev_country = Some(picked.clone());
                attempt_cfg.fp_country = Some(picked);
            }
        }
        let selected_pool_item = match attempt_cfg.proxy_for_account_with_meta(attempt_cfg.account_index) {
            Some((url, meta)) => {
                attempt_cfg.proxy = Some(url);
                meta
            }
            None => {
                attempt_cfg.proxy = None;
                None
            }
        };
        if let Some(item) = selected_pool_item.as_ref() {
            let tag = if item.label.is_empty() { item.id.as_str() } else { item.label.as_str() };
            info!(
                "[proxy] 账号 #{} 轮次 {}/{} 加权代理池命中节点={} (weight={})",
                attempt_cfg.account_index + 1,
                round + 1,
                REGISTER_WARMUP_SID_ROUNDS,
                tag,
                item.clamped_weight()
            );
        }
        if let Err(err) = exit_guard::preflight_registration_candidate(&mut attempt_cfg, round).await {
            if exit_guard::is_proxy_auth_or_quota_error(&err) {
                if let Some(p) = attempt_cfg.proxy.as_deref() {
                    exit_guard::cooldown_proxy_host(p, "proxy_auth_or_tunnel_failure");
                }
            }
            warn!(
                "[exit] 账号 #{} 轮次 {}/{} 出口门禁拒绝，换新 {{sid}}/候选: {err:#}",
                attempt_cfg.account_index + 1,
                round + 1,
                REGISTER_WARMUP_SID_ROUNDS
            );
            last_error = Some(err);
            continue;
        }
        attempt_cfg = prepare_fingerprint(attempt_cfg).await;
        log_fingerprint(&attempt_cfg);
        log_geo_mapping(&attempt_cfg);
        if let Some(proxy) = &attempt_cfg.proxy {
            debug!(
                "[proxy] 账号 #{} warmup 轮次 {}/{} 使用 {}",
                attempt_cfg.account_index + 1,
                round + 1,
                REGISTER_WARMUP_SID_ROUNDS,
                mask_proxy(proxy)
            );
        }
        attempt_cfg.require_live_prerequisites()?;
        if let Some(r) = reporter {
            r.stage("authorize", "running");
        }
        let http = match http::Client::build_with_emulation(
            &attempt_cfg.user_agent,
            attempt_cfg.proxy.as_deref(),
            http::RetryPolicy::default(),
            attempt_cfg.emulation_profile(),
        ) {
            Ok(client) => std::sync::Arc::new(
                client.with_fingerprint_hints(attempt_cfg.fingerprint.as_ref()),
            ),
            Err(err) if round + 1 < REGISTER_WARMUP_SID_ROUNDS => {
                warn!(
                    "[warmup] 轮次 {}/{} 构建 HTTP client 失败，将换出口重试: {err:#}",
                    round + 1,
                    REGISTER_WARMUP_SID_ROUNDS
                );
                last_error = Some(err);
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        let probe = attempt_cfg.auth_builder("");
        match authorize::warmup(&http, &probe).await {
            Ok(warm) => {
                info!(
                    "[warmup] 出口轮次 {}/{} 成功（sid 种子 {}）",
                    round + 1,
                    REGISTER_WARMUP_SID_ROUNDS,
                    attempt_cfg.proxy_sid_seed
                );
                let source = sentinel::live_tiered_source_with_client(
                    std::sync::Arc::clone(&http),
                    &attempt_cfg.user_agent,
                    &attempt_cfg.accept_language,
                    attempt_cfg.fingerprint.as_ref(),
                    attempt_cfg.proxy.as_deref(),
                    warm.page_script_source.as_deref(),
                    warm.build_id.as_deref(),
                )?;
                let result = live_register_after_warmup(&attempt_cfg, http, source.as_ref(), warm, reporter).await;
                if let Err(err) = &result {
                    if exit_guard::is_proxy_auth_or_quota_error(err) {
                        if let Some(p) = attempt_cfg.proxy.as_deref() {
                            exit_guard::cooldown_proxy_host(p, "proxy_auth_or_tunnel_failure");
                        }
                    }
                }
                if let Some(tier) = attempt_cfg.fingerprint.as_ref().map(|fp| fp.tier_key()) {
                    match &result {
                        Ok(_) => exit_guard::record_tier_success(&tier),
                        Err(err) if exit_guard::is_risk_rejection_error(err) => {
                            exit_guard::record_tier_risk_rejection(&tier);
                            exit_guard::cooldown_candidate(&attempt_cfg, "registration_risk_rejected");
                        }
                        Err(_) => {}
                    }
                }
                return result;
            }
            Err(err) => {
                warn!(
                    "[warmup] 出口轮次 {}/{} 失败，将换新 {{sid}}/出口并重抽匹配的新指纹: {err:#}",
                    round + 1,
                    REGISTER_WARMUP_SID_ROUNDS
                );
                if exit_guard::is_proxy_auth_or_quota_error(&err) {
                    if let Some(p) = attempt_cfg.proxy.as_deref() {
                        exit_guard::cooldown_proxy_host(p, "proxy_auth_or_tunnel_failure");
                    }
                }
                if exit_guard::is_risk_rejection_error(&err) {
                    exit_guard::cooldown_candidate(&attempt_cfg, "warmup_risk_rejected");
                    if let Some(tier) = attempt_cfg.fingerprint.as_ref().map(|fp| fp.tier_key()) {
                        exit_guard::record_tier_risk_rejection(&tier);
                    }
                }
                last_error = Some(err);
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| anyhow::anyhow!("warmup 未执行"))
        .context(format!(
            "注册 warmup 连续 {REGISTER_WARMUP_SID_ROUNDS} 轮 {{sid}} 出口均失败（每轮 {} 次）",
            authorize::WARMUP_ATTEMPTS
        )))
}

/// 注册 pre-warmup 最多轮换几个独立 `{sid}` 出口（每轮内部仍有 4 次短重试）。
pub(crate) const REGISTER_WARMUP_SID_ROUNDS: usize = 3;

/// 由基础 sid 种子派生第 `round` 轮出口种子：round 0 保持原值，后续追加 `:wsN`，
/// 让粘性代理返回不同出口 IP；`register_once_reported` 会在每轮按新出口重建
/// HTTP client、指纹、TLS emulation 与 Sentinel 源。
pub(crate) fn register_warmup_sid_seed(base_seed: &str, round: usize) -> String {
    if round == 0 {
        base_seed.to_string()
    } else {
        format!("{base_seed}:ws{round}")
    }
}

/// 定下本次指纹：先（必要时）探测出口国家，再生成整套画像。
///
/// 顺序必须是这样 —— 时区/语言是从国家画像里抽的，先定国家才谈得上"和出口 IP 对齐"。
pub(crate) async fn prepare_fingerprint(mut cfg: RegisterConfig) -> RegisterConfig {
    if cfg.fingerprint.is_some() || cfg.has_ua_override() {
        return cfg.with_fingerprint();
    }
    // dry-run 承诺"不联网"，所以只有真实链路才探测出口国家
    if cfg.fp_country.is_none() && !cfg.dry_run {
        cfg.fp_country = probe_exit_country_if(geo_probe_enabled(), cfg.proxy.as_deref()).await;
    }
    cfg.with_fingerprint()
}

fn apply_persisted_fingerprint(mut cfg: RegisterConfig, fp: fingerprint::DeviceFingerprint) -> RegisterConfig {
    let code = fp.country_code.trim().to_ascii_uppercase();
    cfg.fp_country = (!code.is_empty()).then_some(code);
    cfg.fingerprint = Some(fp);
    cfg.with_fingerprint()
}

/// 已有账号的设备画像解析：显式传入的 `cfg.fingerprint`/UA 覆盖优先；否则读
/// `account_device_profiles`，全流程固定复用注册时那套 UA / Client Hints / 时区 /
/// 语言 / 屏幕 / 硬件 / TLS emulation。老库没有档案的账号在第一次后链路操作时
/// 生成一次并原子落库（先到先得，并发方复用同一份），之后重试、重启、邮箱换绑
/// 都不再换设备。
///
/// 调用方若可能触发“老号首次生成”，应先给 `cfg.proxy` 设成本账号已解析的代理，
/// 这样出口国家探测与后续请求走同一出口。
pub async fn prepare_account_fingerprint(mut cfg: RegisterConfig, email: &str) -> RegisterConfig {
    if cfg.fingerprint.is_some() || cfg.has_ua_override() {
        return cfg.with_fingerprint();
    }
    if let Ok(store) = store::Store::open(&cfg.db_path) {
        if store.init().is_ok() {
            match store.get_account_device_profile_by_email(email) {
                Ok(Some(fp)) => {
                    debug!("[fp] 账号 {email} 复用已持久化设备画像 {}", fp.fingerprint_id);
                    return apply_persisted_fingerprint(cfg, fp);
                }
                Ok(None) => {}
                Err(err) => warn!("[fp] 读取账号 {email} 的设备档案失败，将重新生成: {err:#}"),
            }
        }
    }
    // 老库/既有账号首次进入后链路：按当前出口生成一次。post-registration 路径不受
    // `cfg.dry_run` 影响（注册试跑的 dry_run 不代表已有账号不能探测地区）。
    cfg.dry_run = false;
    cfg = prepare_fingerprint(cfg).await;
    let Some(generated) = cfg.fingerprint.clone() else {
        return cfg;
    };
    if let Ok(store) = store::Store::open(&cfg.db_path) {
        if store.init().is_ok() {
            match store.ensure_account_device_profile_by_email(email, &generated) {
                Ok(Some((_id, stored))) => {
                    info!(
                        "[fp] 账号 {email} 首次绑定设备画像 {}（老号懒生成后持久化）",
                        stored.fingerprint_id
                    );
                    return apply_persisted_fingerprint(cfg, stored);
                }
                Ok(None) => debug!("[fp] 账号 {email} 尚未落库，本次画像仅存内存"),
                Err(err) => warn!("[fp] 持久化账号 {email} 的设备档案失败，本次仍使用内存画像: {err:#}"),
            }
        }
    }
    cfg
}

/// 打印「出口国家 → 时区 / 语言」的落点，方便人工核对指纹与出口 IP 是否一致。
fn log_geo_mapping(cfg: &RegisterConfig) {
    let Some(fp) = &cfg.fingerprint else {
        return;
    };
    match cfg.fp_country.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(country) => info!(
            "[fp] 出口国家={country} → 时区={} / 语言={}",
            fp.timezone, fp.lang
        ),
        None => info!(
            "[fp] 出口国家未知（探测失败 / 已关闭）→ 时区={} / 语言={}",
            fp.timezone, fp.lang
        ),
    }
}

// ─────────────────────── 出口 IP 国家探测 ───────────────────────

/// 关闭出口国家探测的环境变量（`0` / `false` / `off` / `no` → 关闭，兼容 `SENTINEL_FP_GEO_PROBE`）。
pub const GEO_PROBE_ENV: &str = "KESTREL_FP_GEO_PROBE";
/// 出口国家探针端点。
pub const GEO_TRACE_URL: &str = "https://cloudflare.com/cdn-cgi/trace";
/// 探测超时秒数。
pub const GEO_PROBE_TIMEOUT_SECS: u64 = 10;

/// 出口国家探测是否开启（默认开启）。
pub fn geo_probe_enabled() -> bool {
    geo_probe_enabled_from_lookup(&|key| std::env::var(key).ok())
}

/// 可注入读取器版本（单测用，不污染进程环境）。
pub fn geo_probe_enabled_from_lookup<F>(lookup: &F) -> bool
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    match crate::env_compat::lookup(lookup, "FP_GEO_PROBE") {
        Some(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        None => true,
    }
}

/// 从 `cloudflare.com/cdn-cgi/trace` 的文本里取 `loc=XX`（Python 同样只看这一行）。
///
/// 只取两位字母/数字并转大写：`loc=IN` → `IN`；`loc=T1`（Tor）也会原样返回，
/// 落到 [`fingerprint::country_profile`] 时按未知国家回退默认画像。
pub fn parse_trace_country(body: &str) -> Option<String> {
    for line in body.lines() {
        let Some(rest) = line.trim().strip_prefix("loc=") else {
            continue;
        };
        let code = rest.trim().to_ascii_uppercase();
        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Some(code);
        }
    }
    None
}

/// Best-effort 探测代理出口国家：**任何失败都返回 `None`，绝不影响注册主流程**。
///
/// 与 Python 一致：没有代理就不探测（直连拿到的是本机国家，没有意义）。
pub async fn probe_exit_country(proxy: Option<&str>) -> Option<String> {
    let Some(proxy) = proxy.map(str::trim).filter(|p| !p.is_empty()) else {
        debug!("[fp] 没有代理，跳过出口国家探测");
        return None;
    };
    let client = match http::Client::build_with_timeout(
        DEFAULT_USER_AGENT,
        Some(proxy),
        http::RetryPolicy::default(),
        Some(http::DEFAULT_EMULATION),
        GEO_PROBE_TIMEOUT_SECS,
    ) {
        Ok(client) => client,
        Err(err) => {
            debug!("[fp] 出口国家探测跳过（客户端构造失败）: {err:#}");
            return None;
        }
    };
    let spec = http::RequestSpec::get("fp.geo_probe", GEO_TRACE_URL).with_headers(vec![
        ("accept".to_string(), "text/plain,text/html".to_string()),
        ("cache-control".to_string(), "no-cache".to_string()),
    ]);
    match client.execute(&spec).await {
        Ok(resp) => {
            if !resp.is_success() {
                debug!("[fp] 出口国家探测失败：HTTP {}", resp.status);
                return None;
            }
            let country = parse_trace_country(http::body_string(&resp));
            match &country {
                Some(code) => info!("[fp] 启动前代理国家探测: {code}"),
                None => debug!("[fp] trace 响应里没有 loc= 行"),
            }
            country
        }
        Err(err) => {
            debug!("[fp] 出口国家探测失败: {err:#}");
            None
        }
    }
}

/// `enabled=false` 时**一个请求都不发**（单测 / 离线用 `SENTINEL_FP_GEO_PROBE=0`）。
pub async fn probe_exit_country_if(enabled: bool, proxy: Option<&str>) -> Option<String> {
    if !enabled {
        debug!("[fp] {GEO_PROBE_ENV}=0：跳过出口国家探测");
        return None;
    }
    probe_exit_country(proxy).await
}

/// 打一行本次实际使用的设备画像（`SENTINEL_LOG=info` 默认可见）。
fn log_fingerprint(cfg: &RegisterConfig) {
    match &cfg.fingerprint {
        Some(fp) => info!(
            "[fp] {} ua={} ch={} lang={}",
            fp.summary(),
            fp.user_agent,
            fp.sec_ch_ua,
            fp.lang_full
        ),
        None => info!("[fp] 固定指纹（显式 UA / 语言覆盖）: ua={}", cfg.user_agent),
    }
}

/// 日志里的代理脱敏：`http://user:pass@host:port` → `http://***:***@host:port`。
///
/// 凭据里带 `sid-<hash>` 时额外把 hash 打出来（`***sid-1a2b3c4d***`）：它是出口 IP
/// 的唯一标识，排查"哪个号走了哪个 IP"必须看得见，而账号密码不必泄露。
pub fn mask_proxy(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    match rest.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            let sid = sid_in(userinfo)
                .map(|s| format!("sid-{s}"))
                .unwrap_or_else(|| "***".to_string());
            format!("{scheme}://***:{sid}@{hostport}")
        }
        None => raw.to_string(),
    }
}

/// 从 userinfo 里抠出 `sid-<值>` 的值（`-t-<n>` 之类的尾巴去掉）。
fn sid_in(userinfo: &str) -> Option<String> {
    let rest = userinfo.split("sid-").nth(1)?;
    let rest = rest.split(['-', ':', '/', '?', '&']).next().unwrap_or("");
    (!rest.is_empty()).then(|| rest.to_string())
}

/// 可注入 sentinel token 源的版本（便于接 mint，也便于测试）。
pub async fn register_once_with(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
) -> Result<RegistrationOutcome> {
    cfg.require_live_prerequisites()?;

    if cfg.dry_run {
        let identity = RegisterIdentity::placeholder();
        let steps = build_plan_steps(cfg, &identity);
        let http_count = steps.iter().filter(|step| step.is_http()).count();
        info!(
            "dry-run：仅构造请求，不会联网（共 {} 步，其中 {http_count} 个 HTTP 请求）",
            steps.len()
        );
        return Ok(RegistrationOutcome {
            dry_run: true,
            email: identity.email,
            password: identity.password,
            plan: steps.iter().map(|step| step.describe()).collect(),
            ..Default::default()
        });
    }

    let http = std::sync::Arc::new(
        http::Client::build_with_emulation(
            &cfg.user_agent,
            cfg.proxy.as_deref(),
            http::RetryPolicy::default(),
            cfg.emulation_profile(),
        )?
        .with_fingerprint_hints(cfg.fingerprint.as_ref()),
    );
    live_register_with_client(cfg, http, sentinel, None).await
}

/// 只验证 authorize 会话是否建得起来：warmup → signin → authorize init。
///
/// **不领邮箱、不注册、不发码**，所以可以随便跑：signin 用保留域名
/// `preflight+<tag>@example.com` 当 `login_hint`（Python 侧同类探测里
/// `400 invalid_username` 被视为"会话正常，只是域名被拒"）。
/// 存在的意义：链路上任何一步坏掉都会在下游 `user/register` 变成
/// 409 invalid_state，而那时邮箱已经花掉了 —— 先在这里用 0 成本把状态摸清。
pub async fn preflight_authorize(cfg: &RegisterConfig) -> Result<Vec<String>> {
    let mut cfg = cfg.clone();
    cfg.proxy = cfg.proxy_for_account(cfg.account_index);
    cfg = prepare_fingerprint(cfg).await;
    log_fingerprint(&cfg);
    log_geo_mapping(&cfg);

    let http = http::Client::build_with_emulation(
        &cfg.user_agent,
        cfg.proxy.as_deref(),
        http::RetryPolicy::default(),
        cfg.emulation_profile(),
    )?
    .with_fingerprint_hints(cfg.fingerprint.as_ref());

    let probe = cfg.auth_builder("");
    let warm = authorize::warmup(&http, &probe).await?;

    let tag: String = uuid::Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(8)
        .collect();
    let email = format!("preflight+{tag}@example.com");
    let builder = cfg.auth_builder(&warm.device_id);

    let auth_url = authorize::fetch_authorize_url(
        &http,
        &builder,
        &email,
        &warm.csrf_token,
        &warm.device_id,
    )
    .await?;
    let init = authorize::auth_oauth_init(&http, &builder, &auth_url, &warm.device_id).await?;

    let landing = init
        .landing_url
        .split('?')
        .next()
        .unwrap_or(&init.landing_url)
        .to_string();
    let verdict = auth::classify_landing(&init.landing_url, auth::Intent::Signup);

    Ok(vec![
        format!("warmup          : ok（第 {} 次）oai-did={}…", warm.attempts, &warm.device_id[..warm.device_id.len().min(8)]),
        format!("authorize hops  : {}", init.hops.join(" → ")),
        format!("authorize 落地  : {landing}"),
        format!("判定            : {verdict:?}"),
        format!("最终状态码      : {}", init.final_status),
    ])
}

/// 提交邮箱验证码，**码错/过期时重取重试**（对齐 Python `_validate_email_otp`）。
///
/// 语义边界：
/// * 200 → 通过。
/// * 404/405 → 该部署没挂主端点，按 [`auth::EP_OTP_VALIDATE_FALLBACKS`] 依次换端点，
///   某个端点 200 就收工。
/// * 业务上判为"码不对"（[`otp::is_wrong_code`]）→ 重新取码（排除已试过的码）再提交，
///   最多 [`OTP_ATTEMPTS`] 轮。旧码还留在收件箱里，不排除就会原地死循环。
/// * 其余非 200 → 立即失败，带出状态码与正文。
pub(crate) async fn submit_otp_with_source(
    http: &http::Client,
    mail_http: &http::Client,
    builder: &auth::AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    identity: &RegisterIdentity,
    mail_source: &mailbox::MailboxSource,
    first_code: &str,
    cfg: &RegisterConfig,
) -> Result<()> {
    /// 一次注册最多尝试几个验证码（含首个）。
    const OTP_ATTEMPTS: usize = 3;

    // 端点点位逐个试；主端点只有 404/405 才顺延，业务错误立即定性。
    let mut endpoints: Vec<&str> = vec![auth::EP_OTP_VALIDATE];
    endpoints.extend(auth::EP_OTP_VALIDATE_FALLBACKS.iter().copied());

    let mut tried: Vec<String> = vec![first_code.to_string()];
    let mut code = first_code.to_string();
    let mut endpoint_idx = 0usize;
    let mut attempt = 1usize;
    loop {
        // 每次提交前换一份一次性文档导航 id：重试是"同一页面里再提交一次"，
        // 沿用上一个 id 会被服务端判成重放。
        builder.new_document_navigation();
        if let Some(rec) = sentinel.recorder() {
            rec.record_focus_and_click(512.0, 388.0);
            rec.record_masked_typing(code.len());
            rec.record_focus_and_click(512.0, 462.0);
        }
        let st = sentinel
            .token_async(sentinel::FLOW_EMAIL_OTP_VALIDATE, &identity.device_id)
            .await?;
        let spec = builder.verify_otp_at(endpoints[endpoint_idx], &code, &st, false);
        let resp = http.execute(&spec).await?;
        let body = http::body_string(&resp);
        if resp.status == 200 {
            return Ok(());
        }
        if otp::is_wrong_code(&body) {
            if attempt >= OTP_ATTEMPTS {
                bail!(
                    "验证码连续 {attempt} 次被判错，放弃: HTTP {} body={}",
                    resp.status,
                    body.chars().take(600).collect::<String>()
                );
            }
            warn!(
                "[otp] 第 {attempt} 次被判错（{}），重新取码",
                otp::wrong_code_reason(&body).unwrap_or_else(|| "未知原因".into())
            );
            code = mailbox::poll_otp_with_db(
                mail_http,
                mail_source,
                &cfg.db_path,
                &cfg.user_agent,
                cfg.sms_proxy.as_deref(),
                cfg.mailbox_proxy.as_deref(),
                &identity.email,
                cfg.otp_max_wait_secs,
                cfg.otp_poll_interval_secs,
                &tried,
            )
            .await
            .context("验证码被判错后重新取码失败")?;
            tried.push(code.clone());
            attempt += 1;
            continue;
        }
        if (resp.status == 404 || resp.status == 405) && endpoint_idx + 1 < endpoints.len() {
            warn!(
                "[otp] 端点 {} 不支持（HTTP {}），换下一个",
                endpoints[endpoint_idx], resp.status
            );
            endpoint_idx += 1;
            continue;
        }
        bail!(
            "email-otp/validate 失败: HTTP {} body={}",
            resp.status,
            body.chars().take(600).collect::<String>()
        );
    }
}

/// 判断错误是否属于明确的 OpenAI HTTP 403（可触发三要素换环境重试：新代理 sid + 新指纹 + 全新会话）。
///
/// 对齐 Go `smsbower-gmail-channel.md` 403 规则：严禁把邮箱/短信供应商鉴权失败、密码错误、
/// 缺收码通道或 Gmail 资源终态混判为可换环境 403。
pub fn is_explicit_openai_http_403(msg: &str) -> bool {
    if mailbox::is_terminal_mailbox_error(msg) {
        return false;
    }
    let low = msg.to_ascii_lowercase();
    if low.contains("smsbower")
        || low.contains("graph ")
        || low.contains("microsoft")
        || low.contains("bad_key")
        || low.contains("wrong_email_or_password")
        || low.contains("invalid_credentials")
        || low.contains("user_exists")
        || low.contains("already exists")
        || msg.contains("已有账号")
    {
        return false;
    }
    low.contains("http 403")
        || low.contains("status=403")
        || low.contains("status 403")
        || low.contains("cloudflare")
        || msg.contains("挑战页")
}

/// POST `create_account`，`registration_disallowed` 时按 `cfg` 的退避阶梯重试。
///
/// 服务端刚接受 OTP 后会有一个 IP/指纹风险窗口，同样条件过几秒就能过 —— 但
/// `registration_disallowed` 同时也是"只是这个账号不行"的终态，所以：
/// * 默认（`create_account_backoff_secs` 为空）只 POST 一次，行为与以前一致；
/// * 打开后每轮**重铸 Sentinel 证明**（重放被拒的那份等于没换），
/// * 阶梯用尽仍返回**最后一次**响应，由调用方按原逻辑定性。
/// 其它非 200（`user_already_exists` 等）不重试，直接返回给调用方。
async fn human_step_pause(cfg: &RegisterConfig) {
    if cfg.step_pause_max_ms == 0 {
        return;
    }
    let min = cfg.step_pause_min_ms;
    let max = cfg.step_pause_max_ms.max(min);
    let pause_ms = if max > min {
        use rand::Rng as _;
        rand::thread_rng().gen_range(min..=max)
    } else {
        min
    };
    if pause_ms > 0 {
        tokio::time::sleep(Duration::from_millis(pause_ms)).await;
    }
}

pub(crate) async fn post_create_account(
    http: &http::Client,
    builder: &auth::AuthRequestBuilder,
    sentinel: &dyn SentinelTokenSource,
    identity: &RegisterIdentity,
    cfg: &RegisterConfig,
) -> Result<http::HttpResponse> {
    let delays = &cfg.create_account_backoff_secs;
    let mut attempt = 0usize;
    loop {
        if let Some(rec) = sentinel.recorder() {
            rec.record_scroll(64.0);
            rec.record_focus_and_click(496.0, 360.0);
            rec.record_masked_typing(8);
            rec.record_focus_and_click(496.0, 480.0);
        }
        let st = sentinel
            .token_async(sentinel::FLOW_CREATE_ACCOUNT, &identity.device_id)
            .await?;
        let name = auth::random_name_for_country(cfg.fp_country.as_deref());
        let birthdate = auth::random_birthdate();
        let spec = builder.create_account_with(&name, &birthdate, &st);
        let resp = http.execute(&spec).await?;
        if resp.status == 200 || attempt >= delays.len() {
            return Ok(resp);
        }
        let body = http::body_string(&resp);
        if !body.contains("registration_disallowed") {
            return Ok(resp);
        }
        let delay = delays[attempt];
        warn!(
            "[9/10] create_account 暂时被拒（registration_disallowed），{delay}s 后用新证明重试（{}/{}）",
            attempt + 1,
            delays.len()
        );
        tokio::time::sleep(Duration::from_secs(delay)).await;
        attempt += 1;
    }
}

/// 逐跳 GET（手动跟随 3xx）：`make_spec(&url)` 为每一跳造请求。
///
/// `wreq::Client` 关掉了自动重定向（注册链要读 302 的 Location），所以 prime
/// 密码页和 `continue_url` 的整页 GET 都走这里。返回（最终 URL, 最终响应）。
/// 最多 `max_hops` 次请求；超出或 3xx 缺 Location 就停在当前响应。
pub(crate) async fn follow_get_redirects<F>(
    http: &http::Client,
    start_url: &str,
    max_hops: usize,
    make_spec: F,
) -> Result<(String, http::HttpResponse)>
where
    F: Fn(&str) -> http::RequestSpec,
{
    let mut current = start_url.trim().to_string();
    let mut last: Option<http::HttpResponse> = None;
    for _hop in 1..=max_hops.max(1) {
        let spec = make_spec(&current);
        let resp = http
            .execute(&spec)
            .await
            .with_context(|| format!("GET {current} 失败（{}）", spec.label))?;
        if (300..400).contains(&resp.status) {
            let location = resp.header("location").map(str::trim).unwrap_or("");
            if !location.is_empty() {
                let next = auth::absolute_url(location, &current);
                debug!("[http] GET {current} → {} {next}", resp.status);
                current = next;
                last = Some(resp);
                continue;
            }
        }
        return Ok((current, resp));
    }
    Ok((current, last.unwrap_or_default()))
}

/// 真实链路（沙箱内不会执行；`SENTINEL_LIVE_REGISTER=1` 才会进入）。
/// 复用调用方传入的 `Arc<http::Client>`，让注册主请求与 Sentinel 请求共享同一个
/// CookieJar、代理与 HTTP/2 连接池。
async fn live_register_with_client(
    cfg: &RegisterConfig,
    http: std::sync::Arc<http::Client>,
    sentinel: &dyn SentinelTokenSource,
    reporter: Option<&runtime::TaskReporter>,
) -> Result<RegistrationOutcome> {
    cfg.require_live_prerequisites()?;

    if let Some(r) = reporter {
        r.stage("authorize", "running");
    }

    // 0) warmup：GET chatgpt.com/api/auth/csrf —— 种 oai-did。
    //    Python run_register 的第一件事，且必须在领邮箱之前拦掉：没有 oai-did 的会话
    //    在 signin 阶段拿不到 auth.openai.com 的 authorize URL，后续必 409，别为注定
    //    失败的轮次浪费一个邮箱。
    let probe = cfg.auth_builder("");
    let warm = authorize::warmup(&http, &probe).await?;
    live_register_after_warmup(cfg, http, sentinel, warm, reporter).await
}

/// 已经拿到 warmup 产物的注册主链：沿用该客户端的 CookieJar / 代理 / HTTP2 连接池
/// 与同轮指纹，绝不在成功后又重建 session。由单轮 [`live_register_with_client`] 与
/// 带 `{sid}` 出口轮换的 [`register_once_reported`] 共用。
async fn live_register_after_warmup(
    cfg: &RegisterConfig,
    http: std::sync::Arc<http::Client>,
    sentinel: &dyn SentinelTokenSource,
    warm: authorize::Warmup,
    reporter: Option<&runtime::TaskReporter>,
) -> Result<RegistrationOutcome> {
    use auth::Intent;

    // 现领邮箱 API 客户端（静态池模式下不构造：那种模式没有 API 基地址）。
    let mail = cfg
        .email_api
        .as_ref()
        .map(|api| email::MailApiClient::new(http.as_ref(), api.clone()));

    // 1) 建/领邮箱：优先支持预分配邮箱 / SMSBower Gmail 动态采购 / 指定 email_pool_id / 固定 email_pool_group；否则走全池/动态 API
    let now_claim = store::now_ts();
    let (claimed_email, mailbox_kind, mailbox_ref, pool_source) = if let Some((e, k, r)) = &cfg.preassigned_mailbox {
        (e.clone(), k.clone(), r.clone(), if k == "smsbower_gmail" { "smsbower_gmail" } else { "preassigned" })
    } else if let Some(pid) = cfg.gmail_provider_config_id.as_deref() {
        let gmail_cfg = smsbower_gmail::load_config_for_provider(
            &cfg.db_path,
            Some(pid),
            cfg.gmail_fission_capacity,
        )?;
        let gmail_proxy = smsbower_gmail::resolve_gmail_proxy(
            cfg.sms_proxy.as_deref(),
            cfg.mailbox_proxy.as_deref(),
        );
        let gmail_client = smsbower_gmail::GmailMailClient::build(
            gmail_cfg,
            &cfg.user_agent,
            gmail_proxy.as_deref(),
        )?;
        let row = smsbower_gmail::acquire_and_persist_root(&gmail_client, &cfg.db_path).await?;
        if let Some(slot) = &cfg.gmail_acquired_row_id {
            slot.store(row.id, std::sync::atomic::Ordering::SeqCst);
        }
        (
            row.root_email,
            "smsbower_gmail".to_string(),
            row.id.to_string(),
            "smsbower_gmail",
        )
    } else if let Some(pid) = cfg.cloudflare_temp_provider_config_id.as_deref() {
        let cf_cfg = cloudflare_temp::load_config_for_provider(&cfg.db_path, Some(pid))?;
        let cf_http = cloudflare_temp::build_http(
            &cf_cfg,
            &cfg.user_agent,
            cfg.sms_proxy.as_deref(),
            cfg.mailbox_proxy.as_deref(),
        )?;
        let row = cloudflare_temp::acquire_and_persist_pool_row(
            &cf_http,
            &cf_cfg,
            &cfg.db_path,
            cfg.email_pool_group.as_deref(),
        )
        .await?;
        (row.email, row.mailbox_kind, row.mailbox_ref, "cloudflare_temp")
    } else if let Some(target_pool_id) = cfg.email_pool_id {
        let store = store::Store::open(&cfg.db_path)?;
        store.init()?;
        let row = store
            .claim_email_pool_by_id(target_pool_id, now_claim)?
            .with_context(|| format!("指定邮箱（id={target_pool_id}）不可用或已被占用"))?;
        (row.email, row.mailbox_kind, row.mailbox_ref, "db_pool")
    } else if let Some(grp) = cfg
        .email_pool_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let store = store::Store::open(&cfg.db_path)?;
        store.init()?;
        let row = store
            .claim_next_email_pool_in_group(Some(grp), now_claim)?
            .with_context(|| format!("邮箱池已用尽（分组「{grp}」无可用邮箱）"))?;
        (row.email, row.mailbox_kind, row.mailbox_ref, "db_pool")
    } else {
        let mut db_claimed = {
            let store = store::Store::open(&cfg.db_path)?;
            store.init()?;
            store.claim_next_email_pool(now_claim)?
        };
        if db_claimed.is_none() {
            if let Some(path) = &cfg.email_file {
                if let Ok((c, _, _, used)) = import_email_file_into_db(path, &cfg.db_path, cfg.mail_allow_insecure) {
                    if c > 0 || used > 0 {
                        info!("[email] 已从 {} 自动导入 DB 邮箱池：新增 {c}，迁移 .used {used}", path.display());
                        let store = store::Store::open(&cfg.db_path)?;
                        db_claimed = store.claim_next_email_pool(now_claim)?;
                    }
                }
            }
        }
        if let Some(row) = db_claimed {
            (row.email, row.mailbox_kind, row.mailbox_ref, "db_pool")
        } else {
            let mb = mail
                .as_ref()
                .context("缺少邮箱来源（数据库邮箱池为空，且未配置 REG_MAIL_EMAIL_FILE / REG_MAIL_API_BASE_URL）")?
                .create_mailbox(None, None)
                .await
                .context("创建邮箱失败")?;
            let store = store::Store::open(&cfg.db_path)?;
            store.init()?;
            let _ = store.record_email_pool_lease(&mb.email, "url", &mb.code_url, "mail_api", now_claim);
            (mb.email, "url".to_string(), mb.code_url, "mail_api")
        }
    };
    let mail_source = mailbox::MailboxSource::from_account(&mailbox_kind, &mailbox_ref);
    let mut identity = RegisterIdentity::new(claimed_email.clone());
    if let Some(r) = reporter {
        r.set_subject(&identity.email);
        r.set_provider(
            "",
            pool_source,
            cfg.fp_country.as_deref().unwrap_or(""),
        );
    }
    let mail_proxy = cfg
        .mailbox_proxy
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| crate::env_compat::var_trimmed("MAILBOX_PROXY"));
    let mail_http = http::Client::build_with_timeout(
        &cfg.user_agent,
        mail_proxy.as_deref(),
        http::RetryPolicy { max_attempts: 2, base_delay_ms: 300, retry_on_429: true },
        None,
        http::DEFAULT_TIMEOUT_SECS,
    )
    .map(std::sync::Arc::new)
    .unwrap_or_else(|_| std::sync::Arc::clone(&http));
    let body_res: Result<RegistrationOutcome> = async {
    // oai-did 必须用 warmup 种下的那个（Python `_resolve_device_id`：cookie 优先，
    // 凭空 uuid4 服务端不认这个会话 —— 那正是 409 invalid_state 的上游根因）
    identity.device_id = warm.device_id.clone();
    let builder = cfg.auth_builder(&identity.device_id);

    // 2) signin → authorize URL。邮箱靠 login_hint 透传进去；
    //    Python 当前**不再 POST authorize/continue**（那个 POST 0 次调用）。
    let auth_url = authorize::fetch_authorize_url(
        &http,
        &builder,
        &identity.email,
        &warm.csrf_token,
        &identity.device_id,
    )
    .await?;

    // 3) authorize init：整套浏览器头 GET + 跟随重定向 → 建立后续步骤要用的 state
    let init = authorize::auth_oauth_init(&http, &builder, &auth_url, &identity.device_id).await?;
    info!(
        "[authorize] 状态码序列: {}",
        init.hops.join(" → ")
    );

    // 4) 判定新账号 / 已有账号：**只看 authorize 落地 URL**
    //    （Python `_classify_authorize_landing`；authorize/continue 的 page.type 已失效）
    let mut verdict = auth::classify_landing(&init.landing_url, Intent::Signup);
    if verdict == auth::Landing::Unknown {
        // 落地 URL 判不出时才回退到已废弃的 authorize/continue 探测（Python 同样兜底）
        warn!("[signup] authorize 落地 URL 无法判定，回退 authorize/continue 探测");
            let st = sentinel
                .token_async("authorize_continue", &identity.device_id)
                .await?;
        let spec = builder.authorize_continue(&identity.email, &st.token, "signup");
        let resp = http.execute(&spec).await?;
        if resp.status >= 400 {
            warn!(
                "authorize/continue 探测返回 {}: {}",
                resp.status,
                http::body_string(&resp).chars().take(300).collect::<String>()
            );
        } else {
            let landing = auth::parse_authorize_continue(&http::body_string(&resp))?;
            if let Some(page) = landing.page.as_ref() {
                info!("authorize/continue page.type = {}", page.kind);
            }
            verdict = auth::classify_landing(&landing.continue_url, Intent::Signup);
        }
    }
    match verdict {
        auth::Landing::New => info!(
            "[signup] 判定为新账号（落地 {}）",
            init.landing_url.split('?').next().unwrap_or("")
        ),
        auth::Landing::Existing => bail!(
            "authorize 落地判定为已有账号（{}），本轮不进入注册密码流程",
            init.landing_url.split('?').next().unwrap_or("")
        ),
        auth::Landing::Unknown => warn!("[signup] 仍判不出新/已有账号，保守按新注册继续"),
    }

    // 5) 密码页 prime —— 对齐 reference_lane 的顺序：
    //    prime 密码页（带重定向跟随、以**落点**判定）→ sentinel iframe → 三 flow
    //    共用一份 p 的 bundle → 才 POST user/register。
    //
    //    Referer 是当前所在页面（authorize 落地的 /email-verification?...）。
    //    prime GET 与随后的 POST 属于同一个文档：**不要**在中间换
    //    document-navigation-id —— 实测换了会 400 invalid_auth_step。
    let prime_referer = if init.landing_url.starts_with(auth::AUTH_BASE) {
        init.landing_url.clone()
    } else {
        format!("{}/", auth::AUTH_BASE)
    };
    if auth::is_signup_password_page(&init.landing_url) {
        debug!("[signup] authorize 已直接落在密码页，跳过 prime GET");
    } else {
        let (prime_url, prime_resp) = follow_get_redirects(
            &http,
            auth::PAGE_CREATE_ACCOUNT_PASSWORD,
            8,
            |url| {
                let mut spec = builder.create_account_password_page_from(&prime_referer);
                spec.url = url.to_string();
                spec
            },
        )
        .await?;
        info!(
            "[4/10] create-account/password 页面 status={}（落点 {}，referer {}）",
            prime_resp.status,
            prime_url.split('?').next().unwrap_or(""),
            prime_referer.split('?').next().unwrap_or("")
        );
        // 判据是落点，不是状态码：2xx 但不在密码步 ⇒ 密码页状态没建立，别浪费 POST。
        if !(200..400).contains(&prime_resp.status) || !auth::is_signup_password_page(&prime_url) {
            bail!(
                "password_page_not_reached:{} (HTTP {})",
                prime_url.split('?').next().unwrap_or(""),
                prime_resp.status
            );
        }
    }

    // 到达密码页 prime 成功后、提交 user/register 前模拟人工停顿与填表节拍。
    human_step_pause(cfg).await;

    // sentinel frame.html 作为 iframe 导航加载（浏览器里密码页 iframe 打开时的那一步）
    let frame = sentinel::frame_spec(&builder);
    match http.execute(&frame).await {
        Ok(resp) => debug!("[sentinel] frame status={} ({}B)", resp.status, resp.body.len()),
        Err(err) => warn!("[sentinel] frame 加载失败（继续 bundle）: {err:#}"),
    }

    // 在密码页表单交互前录制脱敏输入与提交节拍（严禁写入明文密码）。
    if let Some(rec) = sentinel.recorder() {
        rec.record_focus_and_click(486.0, 342.0);
        rec.record_masked_typing(identity.password.len());
        rec.record_focus_and_click(486.0, 428.0);
    }

    // 三 flow 共用一份 requirements proof 的密码页 bundle；只要
    // username_password_create 那一份作为 user/register 的 sentinel 头。
    let st = sentinel
        .password_page_bundle_async(&identity.device_id)
        .await?;

    // 6) user/register 设密码 —— 服务端账号在这一步真正建立
    if let Some(r) = reporter {
        r.stage("user_register", "running");
    }
    let spec = builder.register_password(&identity.email, &identity.password, &st);
    let resp = http.execute(&spec).await?;
    if resp.status != 200 {
        let body = http::body_string(&resp).chars().take(600).collect::<String>();
        let hint = if resp.status == 409 {
            "（会话 state 没建立时这里必 409 invalid_state）"
        } else if resp.status == 400 && body.contains("invalid_auth_step") {
            "（远端该邮箱可能已完成过 user/register 或认证步骤已推进，请勿重复调用 user/register）"
        } else {
            ""
        };
        bail!("user/register 失败: HTTP {} body={}{}", resp.status, body, hint);
    }
    info!("[5/10] 密码注册成功（账号已在服务端建立）");

    // ⚠️ 立刻落库并立即释放 SQLite 连接：避免在后续 180s 邮箱取码等待期间长期占着 FD 与 WAL 读快照。
    let pending = store::Account {
        email: identity.email.clone(),
        password: identity.password.clone(),
        cookies: merge_cookie_headers(&[
            http.cookie_header_for(auth::AUTH_BASE),
            http.cookie_header_for(auth::CHATGPT_BASE),
        ]),
        status: "pending_otp".to_string(),
        created_at: store::now_ts(),
        updated_at: store::now_ts(),
        ..Default::default()
    };
    {
        let store = store::Store::open(&cfg.db_path)?;
        store.init()?;
        let pending_id = store.save_account(&pending)?;
        if !mail_source.is_none() {
            let _ = store.set_account_mailbox(pending_id, &mailbox_kind, &mailbox_ref);
        }
        // 注册画像从落库这一刻起成为该账号的终身设备档案；后续 2FA / OAuth / 测活 /
        // 邮箱换绑都按 account_id 读同一份。以本次实际完成 warmup 的画像为准覆盖写入，
        // 避免同邮箱重新注册时“本次用 B、库里留 A”；后续流程只用 ensure 首绑不覆盖。
        if let Some(fp) = cfg.fingerprint.as_ref() {
            store
                .save_account_device_profile(pending_id, fp)
                .context("保存注册设备档案失败")?;
        }
        // pending_otp 已落库即同步建立地理路由绑定；后续 OTP/2FA 失败或进程中断时，
        // 恢复器仍能读到绑定。最终 registered 落库后会再次以最新证据刷新。
        if let Err(err) = exit_guard::bind_registration_route(cfg, pending_id) {
            warn!("[exit] pending_otp 账号 id={pending_id} 路由绑定落库失败（不丢 pending 账号）: {err:#}");
        }
    }

    // 7) 发码 + 取码：若属于共享 URL 根收件箱（@icloud.com 或 +alias），
    //    在「抓基线 → 触发发码 → 轮询取码 → 提交验证」窗口内持有根收件箱异步互斥锁，
    //    并预抓取 cursor + 历史验证码基线，杜绝母子号串码或误读旧码。
    let shared_inbox_guard = mailbox::acquire_shared_inbox_lock(&identity.email, &mail_source).await;
    let url_baseline = match &mail_source {
        mailbox::MailboxSource::Url(url) if shared_inbox_guard.is_some() => {
            let extra_headers = cloudflare_temp::custom_auth_headers_for_url(&cfg.db_path, url);
            Some(email::capture_url_otp_baseline_with_headers(&mail_http, url, &extra_headers).await)
        }
        _ => None,
    };

    // user/register 的 200 响应体点名了 continue_url（email-otp/send），
    // 按它整页 GET 并跟随重定向；只有响应体没给时才回退固定端点。
    let reg_body = http::body_string(&resp);
    let continue_url = auth::parse_register_continue_url(&reg_body);
    if continue_url.is_empty() {
        warn!("user/register 200 响应体没有 continue_url，回退固定发码端点");
        builder.new_document_navigation();
        let st = sentinel
            .token_async(sentinel::FLOW_EMAIL_OTP, &identity.device_id)
            .await?;
        let spec = builder.send_otp(&st);
        let resp = http.execute(&spec).await?;
        if resp.status != 200 {
            bail!(
                "发送 OTP 失败: HTTP {} body={}",
                resp.status,
                http::body_string(&resp).chars().take(600).collect::<String>()
            );
        }
    } else {
        let otp_url = auth::absolute_url(&continue_url, auth::AUTH_BASE);
        let otp_resp = follow_get_redirects(&http, &otp_url, 8, |url| {
            builder.continue_get(url, auth::PAGE_CREATE_ACCOUNT_PASSWORD)
        })
        .await?;
        info!(
            "[6/10] 发码 GET {} → {} {}（{}B）",
            otp_url.split('?').next().unwrap_or(""),
            otp_resp.0.split('?').next().unwrap_or(""),
            otp_resp.1.status,
            otp_resp.1.body.len()
        );
        if !matches!(otp_resp.1.status, 200 | 202 | 204) {
            bail!(
                "发送 OTP 失败: HTTP {} body={}",
                otp_resp.1.status,
                otp_resp.1.body.chars().take(600).collect::<String>()
            );
        }
    }
    info!("[6/10] OTP 已发送");

    // 6) 取码（统一走 MailboxSource：支持 url、Microsoft Graph 与 SMSBower Gmail）
    if let Some(r) = reporter {
        r.stage("wait_email_otp", "waiting_io");
    }
    let code = mailbox::poll_otp_with_db_and_baseline(
        &mail_http,
        &mail_source,
        &cfg.db_path,
        &cfg.user_agent,
        cfg.sms_proxy.as_deref(),
        cfg.mailbox_proxy.as_deref(),
        &identity.email,
        cfg.otp_max_wait_secs,
        cfg.otp_poll_interval_secs,
        &[],
        url_baseline.as_ref(),
    )
    .await
    .context("等待邮箱验证码失败")?;
    info!("已取得邮箱验证码（source={}）", mail_source.label());

    // 8) 验证 OTP（该 flow 服务端要求 SO token）
    if let Some(r) = reporter {
        r.stage("verify_otp", "running");
    }
    submit_otp_with_source(
        &http,
        &mail_http,
        &builder,
        sentinel,
        &identity,
        &mail_source,
        &code,
        cfg,
    )
    .await?;
    drop(shared_inbox_guard);
    info!("[7/10] OTP 验证成功");

    // 9) 创建账户（姓名/生日；该 flow 服务端要求 SO token）
    human_step_pause(cfg).await;
    if let Some(r) = reporter {
        r.stage("create_account", "running");
    }
    let resp = post_create_account(&http, &builder, sentinel, &identity, cfg).await?;
    let create_body = http::body_string(&resp).to_string();
    if resp.status != 200 {
        let described = auth::describe_api_error(resp.status, &create_body);
        bail!(
            "create_account 失败: HTTP {} ({described}) body={}",
            resp.status,
            create_body.chars().take(600).collect::<String>()
        );
    }
    let created = auth::parse_create_account(&create_body)?;
    info!(
        "[8/10] create_account ok（HTTP 200，continue_url={}）",
        if created.continue_url.is_empty() { "空" } else { "有" }
    );
    if created.continue_url.is_empty() {
        warn!("create_account 返回 HTTP 200 但缺少 continue_url，尝试 cookie workspace select 与 /api/auth/session 补救");
    }

    // 9) workspace select → 跟随重定向 → callback code → session → token 交换
    //    （对齐 auth_flow.create_account() 之后的 9/10 步；尽力而为，失败不丢号）
    if let Some(r) = reporter {
        r.stage("oauth_handoff", "running");
    }
    let handoff = complete_oauth(&http, &builder, &created.continue_url).await;

    // 10) 拿到 AT 后立刻落库：密码 / AT / cookies 先保住，然后再做可选的 TOTP 2FA。
    //     状态机：
    //       registered_no_token —— OAuth 没换到 AT（账号可能已建）
    //       registered          —— 拿到 AT，且（关闭 2FA 或 2FA 已激活）
    //       2fa_pending         —— 已拿到 AT，2FA 正在 enroll/activate（中途崩溃也留有 AT）
    //       registered_no_2fa   —— 已拿到 AT，但 enroll/activate 失败，不是完整成品
    //     产物导出只认 `registered` 且四要素非空，因此中间态绝不会被误导出。
    let has_token = !handoff.access_token.is_empty();
    let mut account = store::Account {
        email: identity.email.clone(),
        password: identity.password.clone(),
        access_token: handoff.access_token.clone(),
        totp_secret: String::new(),
        cookies: merge_cookie_headers(&[
            http.cookie_header_for(auth::AUTH_BASE),
            http.cookie_header_for(auth::CHATGPT_BASE),
        ]),
        status: if !has_token {
            "registered_no_token".to_string()
        } else if cfg.enable_2fa {
            "2fa_pending".to_string()
        } else {
            "registered".to_string()
        },
        created_at: store::now_ts(),
        updated_at: store::now_ts(),
    };
    let account_id = {
        let store = store::Store::open(&cfg.db_path)?;
        let id = store.save_account(&account)?;
        if !mail_source.is_none() {
            let _ = store.set_account_mailbox(id, &mailbox_kind, &mailbox_ref);
        }
        id
    };
    if let Err(err) = exit_guard::bind_registration_route(cfg, account_id) {
        warn!("[exit] 账号 id={account_id} 注册路由绑定落库失败（不丢已注册账号）: {err:#}");
    }
    if has_token {
        info!(
            "[9/10] AT/cookies 已落库 id={account_id}（{}）",
            if cfg.enable_2fa { "2fa_pending，继续绑定 TOTP" } else { "registered" }
        );
    }

    // 11) 可选 2FA：enroll → 本地算 TOTP → activate（用刚拿到的真 access_token）
    let mut totp_secret = None;
    if cfg.enable_2fa && has_token {
        // enroll 成功即把 secret 落库（状态仍是 2fa_pending）：即使 activate 阶段网络/进程
        // 出问题，secret 也不会只留在内存里；但未激活前不算完整成品。
        let attempt: Result<String> = async {
            human_step_pause(cfg).await;
            if let Some(r) = reporter {
                r.stage("enroll_2fa", "running");
            }
            let access_token = account.access_token.clone();
            let empty_st = SentinelToken {
                token: String::new(),
                so_token: None,
            };
            let spec = twofa::enroll_spec(&builder, &access_token, &empty_st);
            let resp = http.execute(&spec).await.context("2FA enroll 请求失败")?;
            let body = http::body_string(&resp);
            if resp.status != 200 {
                bail!(
                    "2FA enroll 失败: HTTP {} body={}",
                    resp.status,
                    body.chars().take(600).collect::<String>()
                );
            }
            let enrolled = twofa::parse_enroll(body).context("解析 2FA enroll 响应失败")?;
            account.totp_secret = enrolled.secret.clone();
            account.updated_at = store::now_ts();
            // 注意：rusqlite::Connection 不是 Sync，&Store 不能跨 await 持有，否则
            // live_register 的 future 会变成 !Send（并发 JoinSet::spawn 编译失败）。
            // 每次落库短暂开连接、用完即释放。
            {
                let store = store::Store::open(&cfg.db_path)?;
                store
                    .save_account(&account)
                    .context("保存 2FA secret 到 SQLite 失败")?;
            }
            info!("[2FA] enroll 成功，secret 已落库，准备激活");

            // 临近 30s 时间窗边界时等进新窗口，避免验证码在激活途中过期。
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let remaining = twofa::OTP_PERIOD_SECS - now % twofa::OTP_PERIOD_SECS;
            if remaining <= 3 {
                info!("[2FA] 临近 TOTP 时间窗边界，等待 {}s 后生成验证码", remaining);
                tokio::time::sleep(Duration::from_secs(remaining + 1)).await;
            }
            let code = twofa::totp_now(&enrolled.secret).context("本地生成 TOTP 验证码失败")?;
            if let Some(r) = reporter {
                r.stage("activate_2fa", "running");
            }
            let empty_st = SentinelToken {
                token: String::new(),
                so_token: None,
            };
            let spec = twofa::activate_spec(
                &builder,
                &access_token,
                &code,
                &enrolled.session_id,
                &empty_st,
            );
            let resp = http.execute(&spec).await.context("2FA activate 请求失败")?;
            let body = http::body_string(&resp);
            if resp.status != 200 {
                bail!(
                    "2FA activate 失败: HTTP {} body={}",
                    resp.status,
                    body.chars().take(600).collect::<String>()
                );
            }
            twofa::parse_activate(body).context("2FA activate 未被服务端确认")?;
            match http
                .execute(&twofa::mfa_info_spec(&builder, &access_token, &empty_st))
                .await
            {
                Ok(info_resp) if info_resp.status == 200 => {
                    match twofa::parse_mfa_info(http::body_string(&info_resp)) {
                        Ok(info) if !twofa::already_enrolled(&info) => {
                            bail!("2FA activate 返回成功但 mfa_info 未确认活动 TOTP 因子");
                        }
                        Ok(_) => {
                            info!("[2FA] mfa_info 独立复核已确认活动 TOTP 因子");
                        }
                        Err(err) => {
                            warn!(
                                "[2FA] activate 后 mfa_info 解析失败，暂信任 activate 结果: {err:#}"
                            );
                        }
                    }
                }
                Ok(info_resp) => {
                    warn!(
                        "[2FA] activate 后 mfa_info 返回非 200 状态 HTTP {}，暂信任 activate 结果",
                        info_resp.status
                    );
                }
                Err(err) => {
                    warn!(
                        "[2FA] activate 后 mfa_info 复核请求失败，暂信任 activate 结果: {err:#}"
                    );
                }
            }
            Ok(enrolled.secret)
        }
        .await;

        match attempt {
            Ok(secret) => {
                account.totp_secret = secret.clone();
                account.status = "registered".to_string();
                account.updated_at = store::now_ts();
                {
                    let store = store::Store::open(&cfg.db_path)?;
                    store
                        .save_account(&account)
                        .context("保存 2FA 激活状态到 SQLite 失败")?;
                }
                info!("[2FA] activate 成功（success=true），状态 registered，2FA 已完成");
                totp_secret = Some(secret);
            }
            Err(err) => {
                account.status = "registered_no_2fa".to_string();
                account.updated_at = store::now_ts();
                let saved = (|| -> Result<i64> {
                    let store = store::Store::open(&cfg.db_path)?;
                    Ok(store.save_account(&account)?)
                })();
                let state = match &saved {
                    Ok(_) => format!("状态 registered_no_2fa，AT/cookies 已保留 id={account_id}"),
                    Err(save_err) => format!(
                        "且状态回写失败: {save_err:#}（AT/cookies 仍在 id={account_id} 的 2fa_pending 行）"
                    ),
                };
                return Err(err).with_context(|| {
                    format!("2FA 未完成，账号不是完整成品（{state}）；可稍后重新检查/补绑")
                });
            }
        }
    }

    if cfg.enable_2fa && !has_token {
        // 已经落库 registered_no_token；明确告诉调用方这次没有完整产物。
        return Err(anyhow::anyhow!(
            "2FA 未完成：OAuth 未返回 access_token；账号密码已保存在 id={account_id}（registered_no_token）"
        ));
    }

    // 注册末段同会话热测活：2FA（如需）已激活且 AT/cookie 仍在这个 Arc<Client> 的
    // 同一 TLS/Cookie 会话里，立刻读一次账号状态；有界超时、best-effort，失败绝不
    // 回滚注册产物。证据写入独立 hot_* 列，后续冷 Bearer 测活不会覆盖它。
    if has_token && account.status == "registered" {
        let hot_enabled = !matches!(
            crate::env_compat::var("HOT_HEALTH").unwrap_or_default().trim().to_ascii_lowercase().as_str(),
            "0" | "off" | "false" | "no"
        );
        if hot_enabled {
            let checked_at = store::now_ts();
            // 与注册浏览器会话同一身份头：设备 id 来自本次真实 builder；client-version
            // 取本次 SSR 的真实 buildID（环境变量优先）；session id 优先用 SSR 提取的
            // sessionId，缺失时再回退 builder 的 auth_session_logging_id。
            let hot_session_id = warm
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| builder.auth_session_logging_id());
            let mut hot_headers = vec![
                ("oai-device-id".to_string(), builder.device_id().to_string()),
                (
                    "oai-client-version".to_string(),
                    email_rebind::client_version_for_metadata(warm.build_id.as_deref()),
                ),
                ("oai-session-id".to_string(), hot_session_id.to_string()),
            ];
            if let Some(build) = email_rebind::client_build_for_metadata(warm.build_number.as_deref()) {
                hot_headers.push(("oai-client-build-number".to_string(), build));
            }
            let res = probe_hot_health(&http, &cfg, &account.access_token, checked_at, &hot_headers).await;
            if let Ok(store) = store::Store::open(&cfg.db_path) {
                if let Err(err) = store.update_account_hot_health(
                    account_id,
                    &res.health_status,
                    &res.plan_type,
                    &res.trial_eligibility,
                    &res.health_error,
                    res.http_status as i64,
                    res.checked_at,
                ) {
                    warn!("[hot_health] id={account_id} 热测活证据落库失败（不回滚注册）: {err:#}");
                }
            }
            info!(
                "[hot_health] id={account_id} 注册同会话首测 source={} status={} http={} plan={} trial={} error={}",
                res.token_source,
                res.health_status,
                res.http_status,
                if res.plan_type.is_empty() { "-" } else { &res.plan_type },
                res.trial_eligibility,
                if res.health_error.is_empty() { "-" } else { &res.health_error },
            );
        }
    }

    let gmail_activation_row_id = if mailbox_kind == "smsbower_gmail" {
        mailbox_ref.trim().parse::<i64>().ok()
    } else {
        None
    };
    if let Some(row_id) = gmail_activation_row_id {
        if let Ok(store) = store::Store::open(&cfg.db_path) {
            if let Ok(Some(row)) = store.get_gmail_activation(row_id) {
                if row.root_account_id == 0 && row.root_email.eq_ignore_ascii_case(&identity.email) {
                    let _ = store.bind_gmail_root_account(row_id, account_id);
                }
            }
        }
    }

    let exit_country = cfg
        .exit_preflight
        .as_ref()
        .map(|e| e.country.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2)
        .or_else(|| {
            cfg.fp_country
                .as_deref()
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| c.len() == 2)
        });

    Ok(RegistrationOutcome {
        dry_run: false,
        email: identity.email,
        password: identity.password,
        access_token: Some(account.access_token).filter(|token| !token.is_empty()),
        totp_secret,
        account_id: Some(account_id),
        gmail_activation_row_id,
        exit_country,
        plan: Vec::new(),
    })
    }
    .await;
    if let Err(err) = &body_res {
        if matches!(pool_source, "db_pool" | "mail_api" | "cloudflare_temp") {
            let msg = format!("{err:#}");
            let lower = msg.to_ascii_lowercase();
            if let Ok(store) = store::Store::open(&cfg.db_path) {
                let now = store::now_ts();
                if lower.contains("user_exists") || lower.contains("already exists") || msg.contains("已存在") {
                    let _ = store.mark_email_pool_registered(&claimed_email, 0, "user_exists", now);
                } else if pool_source == "cloudflare_temp"
                    && !store.email_exists_in_accounts(&claimed_email).unwrap_or(false)
                {
                    let _ = store.release_email_pool_lease(&claimed_email, now);
                } else {
                    let _ = store.mark_email_pool_failed(&claimed_email, &msg, now);
                }
            }
        }
    }
    body_res
}

/// 合并多个 `Cookie:` 头字符串（去空、去重名）。
pub(crate) fn merge_cookie_headers(headers: &[String]) -> String {
    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for header in headers {
        for part in header.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let name = part.split_once('=').map(|(n, _)| n.trim()).unwrap_or(part);
            if seen.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                continue;
            }
            seen.push(name.to_string());
            out.push(part.to_string());
        }
    }
    out.join("; ")
}

/// 注册末段热测活的实际请求：复用调用方的 Arc<Client>（同 TLS/cookie jar），
/// 只读 accounts/check，10 秒有界超时；任何错误都折叠为 HealthResult，不返回 Err。
async fn probe_hot_health(
    http: &http::Client,
    cfg: &RegisterConfig,
    access_token: &str,
    checked_at: i64,
    hot_headers: &[(String, String)],
) -> health::HealthResult {
    let origin = crate::env_compat::var_trimmed("HEALTH_ORIGIN")
        .unwrap_or_else(|| health::DEFAULT_CHATGPT_ORIGIN.to_string());
    probe_hot_health_at(http, cfg, access_token, checked_at, &origin, hot_headers).await
}

async fn probe_hot_health_at(
    http: &http::Client,
    cfg: &RegisterConfig,
    access_token: &str,
    checked_at: i64,
    origin: &str,
    hot_headers: &[(String, String)],
) -> health::HealthResult {
    let probe = health::probe_access_token_once_with_headers(
        http,
        origin,
        access_token,
        "register_hot_session",
        &cfg.user_agent,
        &cfg.accept_language,
        cfg.api_timezone_offset_min(),
        checked_at,
        hot_headers,
    );
    match tokio::time::timeout(std::time::Duration::from_secs(10), probe).await {
        Ok(r) => r,
        Err(_) => health::HealthResult {
            health_status: "unchecked".to_string(),
            health_error: "hot_health_timeout".to_string(),
            http_status: 0,
            token_source: "register_hot_session".to_string(),
            checked_at,
            ..Default::default()
        },
    }
}

// ─────────────────── create_account 之后（workspace / callback / oauth）───────────────────

/// `create_account` 之后的收尾：workspace/select → 跟随重定向拿 callback →
/// 消费 callback 种 session cookie → `chatgpt/api/auth/session` → `oauth/token`。
///
/// 全部**尽力而为**：任何一步失败只打 WARN，账号本身已经建好了，不能因为拿不到
/// access_token 就把号丢掉（Python 侧这里会抛，故意放宽）。
pub(crate) async fn complete_oauth(
    http: &http::Client,
    builder: &auth::AuthRequestBuilder,
    continue_url: &str,
) -> auth::OAuthHandoff {
    let mut out = auth::OAuthHandoff::default();
    let mut next = auth::absolute_url(continue_url, auth::AUTH_BASE);

    // 1) 没有 continue_url、或落地在 /workspace 页面 → 用 workspace id 主动 select
    if next.is_empty() || auth::is_workspace_page(&next) {
        let workspace_id = auth::workspace_id_from_url(&next).or_else(|| {
            auth::workspace_id_from_cookie_header(&http.cookie_header_for(auth::AUTH_BASE))
        });
        match workspace_id {
            Some(workspace_id) => {
                info!("workspace/select: workspace_id={workspace_id}");
                let spec = builder.select_workspace(&workspace_id);
                match http.execute(&spec).await {
                    Ok(resp) => match auth::parse_workspace_select(resp.status, &resp.body) {
                        Ok(parsed) if !parsed.continue_url.is_empty() => {
                            next = auth::absolute_url(&parsed.continue_url, auth::AUTH_BASE);
                            debug!("workspace/select → {next}");
                        }
                        Ok(_) => warn!("workspace/select 未返回 continue_url"),
                        Err(err) => warn!("workspace/select 解析失败: {err:#}"),
                    },
                    Err(err) => warn!("workspace/select 请求失败: {err:#}"),
                }
            }
            None => warn!(
                "没拿到 workspace id（continue_url 为空，且 cookie 里没有 oai-client-auth-session）"
            ),
        }
    }
    out.continue_url = next.clone();
    if next.is_empty() {
        // 对齐 Go `web.go::recoverProfile`：create_account 200 但无 continue_url 时，
        // 跳过重定向链，仍同会话探测一次 `/api/auth/session` 核实是否已签发 Web access_token。
        warn!("OAuth 重定向跳过（没有可用的 continue_url），直接探测 /api/auth/session 核实 Web 会话");
    } else {
        // 2) 逐跳跟随，直到捕获 NextAuth callback（带 code）
        match follow_redirect_chain(http, builder, &next).await {
            Ok((callback, final_url)) => {
                if callback.is_empty() {
                    warn!("重定向链未捕获 callback code（final={final_url}）");
                } else {
                    out.callback_url = callback.clone();
                    out.code = auth::callback_code(&callback).unwrap_or_default();
                    info!("捕获 callback（未消费）: code={}", !out.code.is_empty());
                    // 3) 主动消费 callback：让 chatgpt.com 种 __Secure-next-auth.session-token
                    let spec = builder.navigation_from(&callback, &format!("{}/", auth::AUTH_BASE));
                    let _ = http.execute(&spec).await;
                }
            }
            Err(err) => warn!("跟随重定向链失败: {err:#}"),
        }
    }

    // 4) chatgpt 会话（accessToken 的权威来源）
    let spec = builder.chat_session();
    match http.execute(&spec).await {
        Ok(resp) => match auth::parse_chat_session(&resp.body) {
            Ok(session) => {
                if !session.access_token.is_empty() {
                    out.access_token = session.access_token;
                }
                if !session.session_token.is_empty() {
                    out.session_token = session.session_token;
                }
                if !session.email.is_empty() {
                    out.session_email = session.email;
                }
                if !session.user_id.is_empty() {
                    out.user_id = session.user_id;
                }
                if !session.expires.is_empty() {
                    out.session_expires = session.expires;
                }
                if resp.is_success() && !resp.body.trim().is_empty() {
                    out.session_json = resp.body.clone();
                }
                debug!(
                    "chatgpt session: at={} st={}",
                    !out.access_token.is_empty(),
                    !out.session_token.is_empty()
                );
            }
            Err(err) => warn!("chatgpt session 解析失败: {err:#}"),
        },
        Err(err) => warn!("chatgpt session 请求失败: {err:#}"),
    }
    if out.session_token.is_empty() {
        out.session_token = auth::cookie_value(
            &http.cookie_header_for(auth::CHATGPT_BASE),
            "__Secure-next-auth.session-token",
        )
        .unwrap_or_default();
    }

    // 5) code → access_token / refresh_token（尽力；与 session 互为兜底）
    //
    // ⚠️ 正常流程走到这里时，access_token 已经在第 4 步由 chatgpt session 拿到；
    // 此时再打 oauth/token 必然 401 invalid_client —— 我们这条链路没有 PKCE
    // code_verifier，且该 code 已被 NextAuth 消费。这种情况直接跳过，不再刷 WARN。
    if !out.access_token.is_empty() {
        debug!("已有 session access_token，跳过 oauth/token 交换（预期行为）");
    } else if out.code.is_empty() {
        warn!("既没有 callback code 也没有 session AT，无法获取 access_token");
    } else {
        let params = auth::OAuthParams::default();
        let spec = auth::exchange_code_for_token_for(builder, &out.code, &params);
        match http.execute(&spec).await {
            Ok(resp) => match auth::parse_token_exchange(resp.status, &resp.body) {
                Ok(token) => {
                    if out.access_token.is_empty() {
                        out.access_token = token.access_token;
                    }
                    out.refresh_token = token.refresh_token;
                    info!(
                        "oauth/token ok: at={} rt={}",
                        !out.access_token.is_empty(),
                        !out.refresh_token.is_empty()
                    );
                }
                Err(err) => warn!("oauth/token 交换失败: {err:#}"),
            },
            Err(err) => warn!("oauth/token 请求失败: {err:#}"),
        }
    }
    out
}

/// 逐跳 GET 跟随 3xx，返回 `(callback_url, final_url)`。
///
/// 对齐 Python `follow_redirect_chain()` 的关键约定：**不主动 GET callback**，
/// 只记录它（`code` 被消费前留给后面的交换）。`/workspace` 页面（200）会主动
/// 调 `workspace/select` 换下一跳。
async fn follow_redirect_chain(
    http: &http::Client,
    builder: &auth::AuthRequestBuilder,
    start: &str,
) -> Result<(String, String)> {

    // 逐跳 GET 跟随 3xx，返回 `(callback_url, final_url)`。
    const MAX_HOPS: usize = 12;
    let mut current = start.to_string();
    let mut referer = format!("{}/", auth::AUTH_BASE);

    for hop in 1..=MAX_HOPS {
        if auth::is_callback_url(&current) && auth::callback_code(&current).is_some() {
            return Ok((current.clone(), current));
        }
        let spec = builder.navigation_from(&current, &referer);
        let resp = http
            .execute(&spec)
            .await
            .with_context(|| format!("第 {hop} 跳请求失败: {current}"))?;
        let status = resp.status;

        if (300..400).contains(&status) {
            let location = resp.header("location").map(str::trim).unwrap_or("");
            if location.is_empty() {
                debug!("第 {hop} 跳 {status} 但没有 Location，结束");
                break;
            }
            let next = auth::absolute_url(location, &current);
            referer = current.clone();
            if auth::is_callback_url(&next) && auth::callback_code(&next).is_some() {
                return Ok((next.clone(), next));
            }
            debug!("第 {hop} 跳 {status} → {next}");
            current = next;
            continue;
        }

        if status == 200 && auth::is_workspace_page(&current) {
            let workspace_id =
                auth::workspace_id_from_cookie_header(&http.cookie_header_for(auth::AUTH_BASE))
                    .or_else(|| auth::workspace_id_from_html(&resp.body));
            if let Some(workspace_id) = workspace_id {
                let spec = builder.select_workspace(&workspace_id);
                if let Ok(selected) = http.execute(&spec).await {
                    if let Ok(parsed) =
                        auth::parse_workspace_select(selected.status, &selected.body)
                    {
                        if !parsed.continue_url.is_empty() {
                            referer = current.clone();
                            current = auth::absolute_url(&parsed.continue_url, &current);
                            info!("workspace 页面 → workspace/select → {current}");
                            continue;
                        }
                    }
                }
            }
        }

        debug!("第 {hop} 跳 status={status}，终止");
        break;
    }
    Ok((String::new(), current))
}

// ─────────────────────────── dry-run 计划 ───────────────────────────

/// dry-run 计划里的一步：要么是 HTTP 请求，要么是**本地计算**（PoW / dx VM / 落库）。
///
/// 之所以要区分：sentinel 链里真正的"重活"（requirements 的 PoW、`mint_t` 的 VM）
/// 不发请求，但它们是计划里最关键的步骤——只打印 HTTP 会让人以为少了 sentinel。
#[derive(Debug, Clone)]
pub enum PlanStep {
    /// 一个待发送的 HTTP 请求。
    Http(http::RequestSpec),
    /// 本地计算 / 本地动作（不联网）。
    Local {
        label: &'static str,
        detail: String,
    },
}

impl PlanStep {
    pub fn local(label: &'static str, detail: impl Into<String>) -> Self {
        PlanStep::Local {
            label,
            detail: detail.into(),
        }
    }

    pub fn is_http(&self) -> bool {
        matches!(self, PlanStep::Http(_))
    }

    pub fn label(&self) -> &'static str {
        match self {
            PlanStep::Http(spec) => spec.label,
            PlanStep::Local { label, .. } => label,
        }
    }

    /// 一行可读描述（`register -n 1` 打印用）。
    pub fn describe(&self) -> String {
        match self {
            PlanStep::Http(spec) => spec.describe(),
            PlanStep::Local { label, detail } => format!("[本地] {label}: {detail}"),
        }
    }

    /// 带头的详细描述（HTTP 步骤会打印脱敏后的头 + body）。
    pub fn describe_with_headers(&self) -> String {
        match self {
            PlanStep::Http(spec) => spec.describe_with_headers(),
            PlanStep::Local { .. } => self.describe(),
        }
    }

    pub fn as_http(&self) -> Option<&http::RequestSpec> {
        match self {
            PlanStep::Http(spec) => Some(spec),
            PlanStep::Local { .. } => None,
        }
    }
}

/// 一个 sentinel 生成块：requirements（本地）→ `/sentinel/req`（HTTP）→ t/so（本地）。
///
/// `sentinel.req` 的 `p` 在 dry-run 里是占位符（真值要跑 PoW，且属于一次性凭证）。
fn sentinel_steps(flow: &str, device_id: &str, accept_language: &str) -> Vec<PlanStep> {
    vec![
        PlanStep::local(
            "sentinel.requirements",
            format!(
                "requirements_token(profile, sid) → gAAAAAC…~S（PoW difficulty=0，flow={flow}，\
                 id={device_id}；随后 POST 体 = {{\"p\":<该 token>,\"id\":<id>,\"flow\":\"{flow}\"}}）"
            ),
        ),
        PlanStep::Http(sentinel::ChallengeRequest::new("<requirements-token>", device_id, flow).spec(
            accept_language,
        )),
        PlanStep::local(
            "sentinel.turnstile",
            format!(
                "mint_t(turnstile.dx, p=requirements token) → t；若 challenge.so.required 再 \
                 mint_so(collector_dx, snapshot_dx) → so（so 依赖 TODO，flow={flow}）"
            ),
        ),
    ]
}

/// 构造 dry-run 的**完整**计划（含 sentinel 本地步骤，纯函数，不发请求）。
pub fn build_plan_steps(cfg: &RegisterConfig, identity: &RegisterIdentity) -> Vec<PlanStep> {
    // 指纹若已在配置里（register_once / main 预先生成），计划里的头就跟着指纹走。
    let builder = cfg.auth_builder(&identity.device_id);
    let st = SentinelToken {
        token: "<sentinel-token>".to_string(),
        so_token: Some("<sentinel-so-token>".to_string()),
    };
    let did = identity.device_id.as_str();
    let lang = cfg.accept_language.as_str();

    let mut steps: Vec<PlanStep> = Vec::new();

    // 邮箱：有配置就用真实端点，没有就写占位，方便看清楚缺哪一段。
    match &cfg.email_api {
        Some(api) => {
            let mail = email::MailApiClient::new_offline(api.clone());
            steps.push(PlanStep::Http(mail.health_spec()));
            steps.push(PlanStep::Http(mail.create_mailbox_spec(None, None)));
            steps.push(PlanStep::Http(
                mail.inbox_spec("<code_url from create_mailbox response>"),
            ));
        }
        None => {
            steps.push(PlanStep::Http(http::RequestSpec::get(
                "email.health",
                "<未配置邮箱 API：设置 REG_MAIL_API_BASE_URL>/health",
            )));
            steps.push(PlanStep::Http(http::RequestSpec::post_json(
                "email.create_mailbox",
                "<未配置邮箱 API：POST {REG_MAIL_API_BASE_URL}/mailboxes>",
                None,
                None,
            )));
        }
    }

    // 1.5) 建立 authorize 会话状态的三步（缺任一步，下游 user/register 必 409）
    steps.push(PlanStep::Http(builder.warmup_spec()));
    steps.push(PlanStep::Http(builder.signin_openai_spec(
        &identity.email,
        "<csrfToken from warmup>",
        did,
        builder.auth_session_logging_id(),
    )));
    steps.push(PlanStep::Http(
        builder.authorize_init_spec("<authorize URL from signin（已补 login_hint/ccaps）>"),
    ));

    // 2) authorize/continue（**仅**落地 URL 判不出时的兜底探测；Python 主链路 0 次调用）
    steps.extend(sentinel_steps(
        sentinel::FLOW_AUTHORIZE_CONTINUE,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.authorize_continue(
        &identity.email,
        &st.token,
        "signup",
    )));

    // 3) 打开 create-account/password 文档
    steps.push(PlanStep::Http(
        builder.navigation(auth::PAGE_CREATE_ACCOUNT_PASSWORD),
    ));

    // 4) 设密码（sentinel: username_password_create）
    steps.extend(sentinel_steps(
        sentinel::FLOW_USERNAME_PASSWORD_CREATE,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.register_password(
        &identity.email,
        &identity.password,
        &st,
    )));

    // 5) 发码（sentinel: email_otp）
    steps.extend(sentinel_steps(sentinel::FLOW_EMAIL_OTP, did, lang));
    steps.push(PlanStep::Http(builder.send_otp(&st)));

    // 6) 取码（轮询邮箱，纯本地等待）
    steps.push(PlanStep::local(
        "email.wait_otp",
        format!(
            "轮询邮箱取 6 位验证码（最多 {}s，间隔 {}s）",
            cfg.otp_max_wait_secs, cfg.otp_poll_interval_secs
        ),
    ));

    // 7) 验证 OTP（sentinel: email_otp_validate，服务端要求 SO token）
    steps.extend(sentinel_steps(
        sentinel::FLOW_EMAIL_OTP_VALIDATE,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.verify_otp("<6 位邮箱验证码>", &st)));

    // 8) 创建账户（sentinel: oauth_create_account，要求 SO token）
    steps.extend(sentinel_steps(
        sentinel::FLOW_CREATE_ACCOUNT,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.create_account(&st)));

    // 9) workspace select → 跟随重定向 → callback → session → oauth/token
    steps.push(PlanStep::local(
        "auth.workspace",
        "取 create_account.continue_url；为空或落在 /workspace 时用 cookie \
         oai-client-auth-session（或页面 HTML）里的 workspace_id 调 workspace/select",
    ));
    steps.push(PlanStep::Http(
        builder.select_workspace("<workspace_id>"),
    ));
    steps.push(PlanStep::local(
        "auth.follow_redirect",
        "从 continue_url 逐跳 GET（最多 12 跳），捕获 /api/auth/callback/openai?code=…（不主动消费）",
    ));
    steps.push(PlanStep::Http(builder.navigation_from(
        "<continue_url from create_account>",
        &format!("{}/", auth::AUTH_BASE),
    )));
    steps.push(PlanStep::Http(builder.navigation_from(
        "<callback_url with code>",
        &format!("{}/", auth::AUTH_BASE),
    )));
    steps.push(PlanStep::Http(builder.chat_session()));
    steps.push(PlanStep::Http(auth::exchange_code_for_token(
        "<code from callback>",
        &auth::OAuthParams::default(),
    )));
    steps.push(PlanStep::local(
        "auth.access_token",
        "解析 oauth/token 的 access_token / id_token / refresh_token（缺失时回退 chatgpt session）",
    ));

    // 10) 可选 2FA
    if cfg.enable_2fa {
        steps.push(PlanStep::Http(twofa::mfa_info_spec(
            &builder,
            "<access_token>",
            &st,
        )));
        steps.push(PlanStep::Http(twofa::enroll_spec(
            &builder,
            "<access_token>",
            &st,
        )));
        steps.push(PlanStep::Local {
            label: "2fa.totp",
            detail: "用 enroll 返回的 secret 本地算 TOTP（RFC 6238）".to_string(),
        });
        steps.push(PlanStep::Http(twofa::activate_spec(
            &builder,
            "<access_token>",
            "<TOTP>",
            "<session_id>",
            &st,
        )));
    }

    // 11) 落库
    steps.push(PlanStep::local(
        "store.save_account",
        format!("写入 SQLite（{}）", cfg.db_path.display()),
    ));

    steps
}

/// 构造 dry-run 的 **HTTP** 请求计划（纯函数，不发请求）。
///
/// 只保留 HTTP 步骤（历史 API，`tests/flow_tests.rs` 依赖它）；要看含 sentinel
/// 本地步骤的完整计划请用 [`build_plan_steps`]。
pub fn build_plan(cfg: &RegisterConfig, identity: &RegisterIdentity) -> Vec<http::RequestSpec> {
    build_plan_steps(cfg, identity)
        .into_iter()
        .filter_map(|step| match step {
            PlanStep::Http(spec) => Some(spec),
            PlanStep::Local { .. } => None,
        })
        .collect()
}

#[cfg(test)]
mod warmup_rotation_tests {
    use super::*;

    #[test]
    fn warmup_rounds_change_sticky_sid_and_never_mutate_base() {
        let mut pairs = std::collections::HashMap::new();
        pairs.insert("SENTINEL_PROXY".to_string(), "us.example.io:3010".to_string());
        pairs.insert(
            "SENTINEL_PROXY_SID_TEMPLATE".to_string(),
            "u-region-US-sid-{sid}-t-30:p".to_string(),
        );
        pairs.insert("SENTINEL_PROXY_SID_SEED".to_string(), "account-base".to_string());
        pairs.insert("SENTINEL_LIVE_REGISTER".to_string(), "1".to_string());
        let base = RegisterConfig::from_lookup(|k| pairs.get(k).cloned()).unwrap();

        assert_eq!(REGISTER_WARMUP_SID_ROUNDS, 3);
        let seeds: Vec<String> = (0..REGISTER_WARMUP_SID_ROUNDS)
            .map(|round| register_warmup_sid_seed(&base.proxy_sid_seed, round))
            .collect();
        assert_eq!(seeds[0], "account-base");
        assert_eq!(seeds[1], "account-base:ws1");
        assert_eq!(seeds[2], "account-base:ws2");
        assert_eq!(base.proxy_sid_seed, "account-base", "基础配置不得被轮次污染");

        let mut sids = Vec::new();
        for (round, seed) in seeds.iter().enumerate() {
            let mut attempt = base.clone();
            attempt.proxy_sid_seed = seed.clone();
            attempt.proxy = attempt.proxy_for_account(attempt.account_index);
            let url = attempt.proxy.unwrap();
            let sid = url.split("sid-").nth(1).unwrap().split('-').next().unwrap().to_string();
            assert_eq!(sid.len(), 8);
            assert!(!sids.contains(&sid), "round {round} 必须得到新 sticky sid");
            sids.push(sid);
        }
    }

    #[test]
    fn api_timezone_offset_uses_js_sign_for_all_stored_timezones() {
        let cases = [
            ("Asia/Shanghai", -480),
            ("Asia/Tokyo", -540),
            ("America/New_York", 300),
            ("America/Los_Angeles", 480),
        ];
        for (tz, want) in cases {
            let mut fp = fingerprint::DeviceFingerprint::generate_for_country(Some("tz-test"), Some("US"));
            fp.timezone = tz.to_string();
            let cfg = RegisterConfig {
                fingerprint: Some(fp),
                ..RegisterConfig::default()
            };
            assert_eq!(cfg.api_timezone_offset_min(), want, "JS offset for {tz}");
        }
        // 无指纹（显式 UA 覆盖）时与 token 实际 fallback profile 一致：默认 Asia/Tokyo。
        let cfg = RegisterConfig::default();
        let fallback = sentinel::profile_for(&cfg.user_agent, &cfg.accept_language);
        assert_eq!(fallback.timezone_offset, 540);
        assert_eq!(cfg.api_timezone_offset_min(), -540);
    }

    #[test]
    fn stable_account_device_id_prefers_real_cookie_and_is_deterministic_across_oauth_and_qualification() {
        let fp1 = fingerprint::DeviceFingerprint::generate_for_country(Some("shared-did-a"), Some("US"));
        let fp2 = fingerprint::DeviceFingerprint::generate_for_country(Some("shared-did-b"), Some("US"));
        let cfg1 = RegisterConfig { fingerprint: Some(fp1), ..RegisterConfig::default() };
        let cfg2 = RegisterConfig { fingerprint: Some(fp2), ..RegisterConfig::default() };
        // 账号真实 cookie 永远优先，不因入口/轮次变化。
        assert_eq!(stable_account_device_id("foo=1; oai-did=real-device-42; bar=2", &cfg1, 7), "real-device-42");
        let first = stable_account_device_id("", &cfg1, 7);
        assert_eq!(first, stable_account_device_id("other=1", &cfg1, 7), "同账号同指纹必须稳定");
        assert_eq!(first.chars().nth(14), Some('4'), "派生值保持 UUIDv4 形状");
        assert!(matches!(first.chars().nth(19), Some('8' | '9' | 'a' | 'b')), "UUID variant bits: {first}");
        assert_ne!(first, stable_account_device_id("", &cfg1, 8), "不同账号不能共用设备");
        assert_ne!(first, stable_account_device_id("", &cfg2, 7), "不同账号指纹不能共用设备");
        assert_eq!(
            qualification::stable_probe_device_id("", &cfg1, 7),
            first,
            "资格探针与 Codex 必须复用同一共享 helper"
        );
    }

    #[test]
    fn hot_health_reuses_the_same_cookie_session_and_reports_alive_plan_trial() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;
        let fp = fingerprint::DeviceFingerprint::generate_for_country(Some("hot-wire-session"), Some("US"));
        let cfg = RegisterConfig {
            fingerprint: Some(fp.clone()),
            fp_country: Some("US".into()),
            ..RegisterConfig::default()
        };
        let client = http::Client::build_with_emulation(
            &fp.user_agent,
            None,
            http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
            cfg.emulation_profile(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        assert_eq!(
            client.restore_cookie_header(&origin, "oai-did=hot-cookie-did"),
            1,
            "注册同会话的 cookie jar 必须可注入并复用"
        );
        let body = r#"{"accounts":{"ws-1":{"account":{"plan_type":"free"},"entitlement":{"subscription_plan":"chatgptfreeplan"},"eligible_promo_campaigns":{"team-1-month-free":{"id":"team-1-month-free"}}}}}"#;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 { break; }
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") { break; }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            let _ = stream.write_all(response.as_bytes());
            String::from_utf8_lossy(&raw).into_owned()
        });
        use base64::Engine as _;
        let enc = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text.as_bytes());
        let claims = format!(
            "{}.{}.{}",
            enc(r#"{"alg":"none","typ":"JWT"}"#),
            enc(r#"{"exp":2000000000,"https://api.openai.com/auth":{"chatgpt_account_id":"ws-1"}}"#),
            enc("sig")
        );
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let hot_headers = vec![
            ("oai-device-id".to_string(), "hot-test-device-did".to_string()),
            ("oai-client-version".to_string(), "prod-hot-test-build".to_string()),
            ("oai-session-id".to_string(), "11111111-2222-4333-8444-555555555555".to_string()),
        ];
        let res = rt.block_on(probe_hot_health_at(&client, &cfg, &claims, 1_000_000_000, &origin, &hot_headers));
        assert_eq!(res.health_status, "alive", "{:?}", res.health_error);
        assert_eq!(res.plan_type, "free");
        assert_eq!(res.trial_eligibility, "eligible");
        assert_eq!(res.http_status, 200);
        assert_eq!(res.token_source, "register_hot_session");
        let raw = server.join().unwrap().to_ascii_lowercase();
        assert!(raw.starts_with("get /backend-api/accounts/check/v4-2023-04-27?timezone_offset_min="), "{raw}");
        assert!(raw.contains("cookie: oai-did=hot-cookie-did"), "必须实际复用注册 jar 的 cookie: {raw}");
        assert!(raw.contains("authorization: bearer "), "必须使用刚换到的 AT: {raw}");
        assert!(raw.contains("oai-device-id: hot-test-device-did\r\n"), "热测活必须携带当前注册会话设备 id: {raw}");
        assert!(raw.contains("oai-client-version: prod-hot-test-build\r\n"), "热测活必须携带当前 SSR client version: {raw}");
        assert!(raw.contains("oai-session-id: 11111111-2222-4333-8444-555555555555\r\n"), "热测活必须携带本次 auth session id: {raw}");
        assert!(raw.contains(&format!("timezone_offset_min={}", cfg.api_timezone_offset_min())), "{raw}");
        assert!(raw.contains("sec-ch-ua-platform: \"") && raw.contains("sec-fetch-dest: empty"), "{raw}");
        assert!(!raw.contains("\r\norigin:"), "同源 GET accounts/check 不得携带 Origin 头: {raw}");
    }
}

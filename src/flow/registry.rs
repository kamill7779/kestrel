//! 后端自描述能力注册表 + 秘钥引用解析（供动态控制台 UI 与多供应商扩展共用）。
//!
//! * 新增 SMS / 邮箱供应商时，只需实现对应 trait 并在本模块注册一份 Descriptor，
//!   前端控制台通过 `GET /api/providers/registry` 自动渲染表单、能力徽章与筛选器。
//! * 秘钥引用格式：
//!   - `env:VAR_NAME` —— 从进程环境变量读取（默认推荐）；
//!   - `enc:v1:<nonce_b64>:<ct_b64>` —— 用 `SENTINEL_MASTER_KEY`（32 字节 hex/base64）解密。
//!   前端接口只返回 `configured: bool` 与掩码摘要，绝不回显明文。

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use base64::Engine;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const MASTER_KEY_ENV: &str = "KESTREL_MASTER_KEY";

#[derive(Debug, Clone, Serialize)]
pub struct FieldOption {
    pub value: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigFieldSpec {
    pub key: &'static str,
    pub label: &'static str,
    /// `"text" | "secret" | "number" | "select" | "bool"`
    pub field_type: &'static str,
    pub required: bool,
    pub default_value: &'static str,
    pub help: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<&'static [FieldOption]>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct SmsVendorCapabilities {
    pub auto_prices: bool,
    pub balance: bool,
    pub operator_filter: bool,
    pub resend_sms: bool,
    pub batch_poll: bool,
    pub min_cancel_wait_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmsVendorDescriptor {
    pub id: &'static str,
    pub display_name: &'static str,
    pub protocol: &'static str,
    pub default_endpoint: &'static str,
    pub env_key: &'static str,
    pub capabilities: SmsVendorCapabilities,
    pub config_fields: &'static [ConfigFieldSpec],
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct EmailSourceCapabilities {
    pub dynamic_allocate: bool,
    pub file_pool_inspect: bool,
    pub custom_endpoint: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmailSourceDescriptor {
    pub id: &'static str,
    pub display_name: &'static str,
    pub capabilities: EmailSourceCapabilities,
    pub config_fields: &'static [ConfigFieldSpec],
}

#[derive(Debug, Clone, Serialize)]
pub struct StageMeta {
    pub id: &'static str,
    pub label: &'static str,
    pub flow: &'static str,
    pub order: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegistrySnapshot {
    pub sms_vendors: &'static [SmsVendorDescriptor],
    pub email_sources: &'static [EmailSourceDescriptor],
    pub stages: &'static [StageMeta],
    pub error_kinds: &'static [FieldOption],
    pub master_key_configured: bool,
}

pub const STAGES: &[StageMeta] = &[
    StageMeta { id: "prepare_fp", label: "画像/代理探测", flow: "register", order: 1 },
    StageMeta { id: "authorize", label: "授权初始化", flow: "register", order: 2 },
    StageMeta { id: "user_register", label: "提交密码注册", flow: "register", order: 3 },
    StageMeta { id: "wait_email_otp", label: "等待邮箱验证码", flow: "register", order: 4 },
    StageMeta { id: "verify_otp", label: "校验邮箱验证码", flow: "register", order: 5 },
    StageMeta { id: "create_account", label: "创建账户资料", flow: "register", order: 6 },
    StageMeta { id: "oauth_handoff", label: "换取会话 AT", flow: "register", order: 7 },
    StageMeta { id: "enroll_2fa", label: "绑定 2FA", flow: "register", order: 8 },
    StageMeta { id: "activate_2fa", label: "激活 2FA", flow: "register", order: 9 },
    StageMeta { id: "codex_login", label: "Codex 登录", flow: "phone_bind", order: 1 },
    StageMeta { id: "email_otp", label: "邮箱二验", flow: "phone_bind", order: 2 },
    StageMeta { id: "rent_number", label: "租用手机号", flow: "phone_bind", order: 3 },
    StageMeta { id: "send_sms", label: "请求发送短信", flow: "phone_bind", order: 4 },
    StageMeta { id: "wait_sms", label: "等待短信验证码", flow: "phone_bind", order: 5 },
    StageMeta { id: "validate_sms", label: "校验短信验证码", flow: "phone_bind", order: 6 },
    StageMeta { id: "oauth_exchange", label: "交换 OAuth Token", flow: "phone_bind", order: 7 },
    StageMeta { id: "probe_at", label: "AT 测活探测", flow: "health_check", order: 1 },
    StageMeta { id: "check_promotion", label: "资格检测", flow: "qualification", order: 1 },
    StageMeta { id: "rebind_2fa", label: "换绑 2FA 与 OAuth 核验", flow: "rebind_2fa", order: 1 },
    StageMeta { id: "rebind_email_login", label: "旧邮箱登录", flow: "rebind_email", order: 1 },
    StageMeta { id: "rebind_email_eligibility", label: "检测换绑资格", flow: "rebind_email", order: 2 },
    StageMeta { id: "rebind_email_begin", label: "发起换绑发码", flow: "rebind_email", order: 3 },
    StageMeta { id: "rebind_email_wait_otp", label: "等待新邮箱验证码", flow: "rebind_email", order: 4 },
    StageMeta { id: "rebind_email_verify", label: "提交验证码换绑", flow: "rebind_email", order: 5 },
    StageMeta { id: "rebind_email_relogin", label: "新邮箱重登验收", flow: "rebind_email", order: 6 },
    StageMeta { id: "mfa_check", label: "核对远端 2FA", flow: "recover", order: 1 },
    StageMeta { id: "reauth", label: "近期重认证", flow: "recover", order: 2 },
    StageMeta { id: "ensure_totp", label: "补全 TOTP", flow: "recover", order: 3 },
    StageMeta { id: "order_settle", label: "订单结算对账", flow: "order_reconcile", order: 1 },
    StageMeta { id: "done", label: "已完成", flow: "all", order: 99 },
];

pub const ERROR_KINDS: &[FieldOption] = &[
    FieldOption { value: "rate_limited", label: "限流冷却" },
    FieldOption { value: "timeout", label: "等待超时" },
    FieldOption { value: "number_rejected", label: "号码被拒" },
    FieldOption { value: "proxy_rotated", label: "出口漂移" },
    FieldOption { value: "transient", label: "临时网络错误" },
    FieldOption { value: "permanent", label: "不可恢复错误" },
    FieldOption { value: "cancelled", label: "已取消/Drain" },
    FieldOption { value: "login_failed", label: "协议登录失败" },
    FieldOption { value: "pwd_auth_time_expired", label: "凭证超 180s 窗口" },
    FieldOption { value: "rebind_pending_activation", label: "新 2FA 待激活" },
    FieldOption { value: "mfa_cleared_enroll_failed", label: "旧因子已清、生成失败" },
    FieldOption { value: "account_deactivated", label: "账号已封停" },
    FieldOption { value: "unchecked", label: "网络/代理未决" },
    FieldOption { value: "email_otp_no_mailbox", label: "缺邮箱取码凭证" },
    FieldOption { value: "email_otp_auth_failed", label: "Graph / IMAP 授权失效" },
    FieldOption { value: "not_eligible", label: "不支持换绑邮箱" },
    FieldOption { value: "pool_exhausted", label: "邮箱池分组耗尽" },
    FieldOption { value: "reauth_failed", label: "近期重认证失败" },
    FieldOption { value: "mail_timeout", label: "新邮箱收码超时" },
    FieldOption { value: "verify_failed", label: "换绑验证码失败" },
    FieldOption { value: "verify_uncertain", label: "换绑结果待核实" },
    FieldOption { value: "relogin_failed", label: "新邮箱重登失败" },
    FieldOption { value: "account_incomplete", label: "账号非完整态" },
    FieldOption { value: "totp_state_unsafe", label: "2FA 处于异常中间态" },
    FieldOption { value: "gmail_expired", label: "Gmail 订单已过期/关闭" },
    FieldOption { value: "gmail_code_exhausted", label: "Gmail 收码窗口已用尽" },
    FieldOption { value: "gmail_inventory_empty", label: "Gmail 渠道暂无库存" },
    FieldOption { value: "gmail_no_balance", label: "Gmail 渠道余额不足" },
];

pub const SMS_HANDLER_FIELDS: &[ConfigFieldSpec] = &[
    ConfigFieldSpec {
        key: "endpoint",
        label: "API 端点",
        field_type: "text",
        required: true,
        default_value: "",
        help: "handler_api.php 地址；留空使用供应商默认端点",
        options: None,
    },
    ConfigFieldSpec {
        key: "service",
        label: "服务代码",
        field_type: "text",
        required: true,
        default_value: "dr",
        help: "OpenAI 对应服务码（通常为 dr）",
        options: None,
    },
    ConfigFieldSpec {
        key: "country",
        label: "国家策略",
        field_type: "text",
        required: true,
        default_value: "auto",
        help: "支持 auto、逗号分隔国家池或单个国家 ID",
        options: None,
    },
    ConfigFieldSpec {
        key: "min_price",
        label: "最低价格",
        field_type: "number",
        required: false,
        default_value: "",
        help: "留空不限制下限",
        options: None,
    },
    ConfigFieldSpec {
        key: "max_price",
        label: "最高价格",
        field_type: "number",
        required: false,
        default_value: "0.06",
        help: "单号价格上限（防止误买高价号）",
        options: None,
    },
    ConfigFieldSpec {
        key: "preferred_prefixes",
        label: "优先号段前缀",
        field_type: "text",
        required: false,
        default_value: "25,21",
        help: "逗号分隔国际前缀（不含 +），冷启动优先；填 none 关闭",
        options: None,
    },
    ConfigFieldSpec {
        key: "timeout_secs",
        label: "单号等码上限 (秒)",
        field_type: "number",
        required: true,
        default_value: "180",
        help: "样本充足时会被动态早止损收敛至 max(60, ewma×2.5)",
        options: None,
    },
    ConfigFieldSpec {
        key: "poll_interval_secs",
        label: "基准轮询间隔 (秒)",
        field_type: "number",
        required: true,
        default_value: "5",
        help: "配合非线性曲线：高峰期密查，超时后逐步退避",
        options: None,
    },
    ConfigFieldSpec {
        key: "poller_min_spacing_ms",
        label: "Poller 最小请求间距 (ms)",
        field_type: "number",
        required: true,
        default_value: "200",
        help: "按供应商配置独立限速；200ms=5 RPS，50ms=20 RPS，20ms=50 RPS",
        options: None,
    },
    ConfigFieldSpec {
        key: "poller_max_in_flight",
        label: "Poller 最大在途查码数",
        field_type: "number",
        required: true,
        default_value: "16",
        help: "同时允许发出的 getStatus 并发数，避免慢响应拖住定时器",
        options: None,
    },
];

pub const API_EMAIL_FIELDS: &[ConfigFieldSpec] = &[
    ConfigFieldSpec {
        key: "base_url",
        label: "邮箱 API 基地址",
        field_type: "text",
        required: true,
        default_value: "",
        help: "支持 POST /mailboxes 返回 email + code_url 的通用契约服务",
        options: None,
    },
    ConfigFieldSpec {
        key: "allow_insecure",
        label: "允许明文 http",
        field_type: "bool",
        required: false,
        default_value: "false",
        help: "仅在可信内网环境下开启",
        options: None,
    },
];

pub const DB_EMAIL_FIELDS: &[ConfigFieldSpec] = &[
    ConfigFieldSpec {
        key: "group_name",
        label: "默认分组",
        field_type: "text",
        required: false,
        default_value: "",
        help: "支持在邮箱池页面多格式导入取码链接(URL)、Microsoft Graph 与 IMAP(如 GMX.CH 账号:授权码)邮箱，注册及 OAuth 自动标记生命周期",
        options: None,
    },
];

pub const SMSBOWER_GMAIL_FISSION_OPTIONS: &[FieldOption] = &[
    FieldOption { value: "0", label: "独立 1:1（不裂变）" },
    FieldOption { value: "1", label: "一拖二 1:2（1 母号 + 1 +alias 子号）" },
    FieldOption { value: "2", label: "一拖三 1:3（1 母号 + 2 +alias 子号）" },
    FieldOption { value: "3", label: "一拖四 1:4（1 母号 + 3 +alias 子号）" },
    FieldOption { value: "4", label: "一拖五 1:5（1 母号 + 4 +alias 子号）" },
];

pub const SMSBOWER_GMAIL_FIELDS: &[ConfigFieldSpec] = &[
    ConfigFieldSpec {
        key: "base_url",
        label: "Mail API 基地址",
        field_type: "text",
        required: true,
        default_value: "https://smsbower.page/api/mail",
        help: "支持 smsbower.page/api/mail（填 smsbower.app 会自动规整）",
        options: None,
    },
    ConfigFieldSpec {
        key: "service",
        label: "服务代码",
        field_type: "text",
        required: true,
        default_value: "dr",
        help: "OpenAI 对应服务码（默认 dr，填 openai/chatgpt 会自动规整为 dr）",
        options: None,
    },
    ConfigFieldSpec {
        key: "max_price",
        label: "单号最高限价 (USD)",
        field_type: "number",
        required: false,
        default_value: "",
        help: "可选；限制单张 Gmail 订单的最高采购价，留空不限制",
        options: None,
    },
    ConfigFieldSpec {
        key: "fission_capacity",
        label: "默认裂变策略",
        field_type: "select",
        required: true,
        default_value: "2",
        help: "最高支持 1:5（1 母 + 4 子），同链严格串行并隔离 IP 与指纹；若供应商单单收码达上限则自动优雅止步",
        options: Some(SMSBOWER_GMAIL_FISSION_OPTIONS),
    },
    ConfigFieldSpec {
        key: "activation_ttl_secs",
        label: "订单有效期上限 (秒)",
        field_type: "number",
        required: true,
        default_value: "1500",
        help: "默认 1500 秒（25 分钟）",
        options: None,
    },
    ConfigFieldSpec {
        key: "min_remaining_secs",
        label: "停止裂变剩余时长阈值 (秒)",
        field_type: "number",
        required: true,
        default_value: "120",
        help: "订单剩余时间低于该阈值时不再继续裂变新子号，防止中途过期",
        options: None,
    },
    ConfigFieldSpec {
        key: "poll_interval_secs",
        label: "查码轮询间隔 (秒)",
        field_type: "number",
        required: true,
        default_value: "10",
        help: "建议 5~10 秒（首轮前默认等待 4 秒发信缓冲）",
        options: None,
    },
];

pub const CLOUDFLARE_TEMP_FIELDS: &[ConfigFieldSpec] = &[
    ConfigFieldSpec {
        key: "base_url",
        label: "Worker API 基地址",
        field_type: "text",
        required: true,
        default_value: "https://temp-mail-api.example.com",
        help: "Cloudflare Temp Email Worker 地址（如 https://temp-mail-api.example.com）",
        options: None,
    },
    ConfigFieldSpec {
        key: "domain",
        label: "邮箱域名",
        field_type: "text",
        required: true,
        default_value: "example.com",
        help: "用于创建临时邮箱的域名（不含 @）",
        options: None,
    },
    ConfigFieldSpec {
        key: "enable_prefix",
        label: "启用默认前缀",
        field_type: "bool",
        required: false,
        default_value: "true",
        help: "按 Worker 配置自动添加前缀（如 tmp）",
        options: None,
    },
    ConfigFieldSpec {
        key: "enable_random_subdomain",
        label: "随机子域名",
        field_type: "bool",
        required: false,
        default_value: "false",
        help: "仅在 Worker 开启随机子域名时打开",
        options: None,
    },
    ConfigFieldSpec {
        key: "poll_interval_secs",
        label: "轮询间隔 (秒)",
        field_type: "number",
        required: false,
        default_value: "3",
        help: "建议 2~5 秒",
        options: None,
    },
    ConfigFieldSpec {
        key: "group_name",
        label: "邮箱池分组名",
        field_type: "text",
        required: false,
        default_value: "cloudflare_temp",
        help: "新建邮箱会持久化写入数据库邮箱池该分组，便于后续复登、OAuth 与换绑复用",
        options: None,
    },
];

pub const EMAIL_SOURCE_REGISTRY: &[EmailSourceDescriptor] = &[
    EmailSourceDescriptor {
        id: "db_pool",
        display_name: "数据库邮箱池 (URL / Graph / IMAP)",
        capabilities: EmailSourceCapabilities {
            dynamic_allocate: true,
            file_pool_inspect: false,
            custom_endpoint: false,
        },
        config_fields: DB_EMAIL_FIELDS,
    },
    EmailSourceDescriptor {
        id: "smsbower_gmail",
        display_name: "SMSBower Gmail 动态接码（最高 1:5）",
        capabilities: EmailSourceCapabilities {
            dynamic_allocate: true,
            file_pool_inspect: false,
            custom_endpoint: true,
        },
        config_fields: SMSBOWER_GMAIL_FIELDS,
    },
    EmailSourceDescriptor {
        id: "cloudflare_temp",
        display_name: "Cloudflare Temp 动态邮箱（可复用）",
        capabilities: EmailSourceCapabilities {
            dynamic_allocate: true,
            file_pool_inspect: false,
            custom_endpoint: true,
        },
        config_fields: CLOUDFLARE_TEMP_FIELDS,
    },
    EmailSourceDescriptor {
        id: "mail_api",
        display_name: "通用邮箱 API",
        capabilities: EmailSourceCapabilities {
            dynamic_allocate: true,
            file_pool_inspect: false,
            custom_endpoint: true,
        },
        config_fields: API_EMAIL_FIELDS,
    },
];

pub fn master_key_configured() -> bool {
    crate::env_compat::var_trimmed("MASTER_KEY").is_some()
}

fn derive_master_key() -> Result<[u8; 32]> {
    let raw = crate::env_compat::var_trimmed("MASTER_KEY")
        .context("未设置 KESTREL_MASTER_KEY（兼容 SENTINEL_MASTER_KEY），无法加密/解密 enc:v1 秘钥；请改用 env:VAR_NAME 引用或配置主密钥")?;
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    Ok(key)
}

/// 将用户提交的明文秘钥安全编码为 `secret_ref`（若以 `env:` 开头则保留引用，否则要求主密钥 AES-256-GCM 加密）。
pub fn protect_secret_input(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with("env:") || trimmed.starts_with("enc:v1:") {
        return Ok(trimmed.to_string());
    }
    let key = derive_master_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).context("初始化 AES-256-GCM 失败")?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, trimmed.as_bytes())
        .map_err(|_| anyhow::anyhow!("加密秘钥失败"))?;
    let engine = base64::engine::general_purpose::STANDARD;
    Ok(format!(
        "enc:v1:{}:{}",
        engine.encode(nonce_bytes),
        engine.encode(ct)
    ))
}

/// 解析 `secret_ref` 为运行时明文秘钥（仅在服务端发起供应商请求时调用，绝不返回前端）。
pub fn resolve_secret_ref(secret_ref: &str) -> Result<String> {
    let trimmed = secret_ref.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(var_name) = trimmed.strip_prefix("env:") {
        return Ok(crate::env_compat::resolve_env_ref(var_name).unwrap_or_default());
    }
    if let Some(rest) = trimmed.strip_prefix("enc:v1:") {
        let (nonce_b64, ct_b64) = rest
            .split_once(':')
            .context("enc:v1 秘钥引用格式损坏")?;
        let key = derive_master_key()?;
        let cipher = Aes256Gcm::new_from_slice(&key).context("初始化 AES-256-GCM 失败")?;
        let engine = base64::engine::general_purpose::STANDARD;
        let nonce_bytes = engine
            .decode(nonce_b64)
            .context("enc:v1 nonce base64 解码失败")?;
        if nonce_bytes.len() != 12 {
            bail!("enc:v1 nonce 长度无效");
        }
        let ct = engine
            .decode(ct_b64)
            .context("enc:v1 密文 base64 解码失败")?;
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_ref())
            .map_err(|_| anyhow::anyhow!("enc:v1 解密失败（检查 KESTREL_MASTER_KEY / SENTINEL_MASTER_KEY 是否变化）"))?;
        return String::from_utf8(pt).context("enc:v1 明文不是合法 UTF-8");
    }
    bail!("不支持的 secret_ref 格式（仅支持 env:VAR_NAME 或 enc:v1:...）")
}

/// 返回前端安全展示用的状态：`configured` + `mode` + 脱敏提示。
pub fn describe_secret_ref(secret_ref: &str) -> (bool, &'static str, String) {
    let trimmed = secret_ref.trim();
    if trimmed.is_empty() {
        return (false, "none", String::new());
    }
    if let Some(var_name) = trimmed.strip_prefix("env:") {
        let set = crate::env_compat::resolve_env_ref(var_name).is_some();
        return (set, "env", format!("env:{}", var_name.trim()));
    }
    if trimmed.starts_with("enc:v1:") {
        return (true, "encrypted", "已加密存储 (AES-256-GCM)".to_string());
    }
    (false, "invalid", "无效引用".to_string())
}

pub fn build_registry_snapshot(sms_vendors: &'static [SmsVendorDescriptor]) -> RegistrySnapshot {
    RegistrySnapshot {
        sms_vendors,
        email_sources: EMAIL_SOURCE_REGISTRY,
        stages: STAGES,
        error_kinds: ERROR_KINDS,
        master_key_configured: master_key_configured(),
    }
}

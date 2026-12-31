//! SMSBower Gmail 临时邮箱接码通道（对齐 `gpt-management-go-backend/backend/internal/providers/gmail`）。
//!
//! ### 核心协议与业务铁律
//! 1. **独立端点**：默认 `https://smsbower.page/api/mail/{getBalance,getPriceRests,getActivation,getCode,getStatus,setStatus}`，
//!    统一走 `sms_proxy` / `mailbox_proxy`（默认直连，绝不消耗 OpenAI 住宅代理）。
//! 2. **25 分钟有效期 + 共享验证码窗口**：单张订单默认 1500s TTL，最多支持 5 次共享收码窗口，
//!    支持 0..=4 个 `+alias` 裂变子号（1:1 / 1:2 / 1:3 / 1:4 / 1:5）；若供应商侧提前达上限则优雅止步。
//! 3. **母号优先 + 同链串行**：同一根订单先完成母号注册与 2FA，再按窗口推进（`setStatus=5`）串行创建子号；
//!    母子号绝不并发，且每个子号使用独立 `{sid}` 出口与独立设备指纹。
//! 4. **窗口级幂等与安全对账**：`setStatus=5` 前先落 `advance_state='pending'`；响应丢失时通过
//!    `getStatus`（`status==6 && available_to_get_next_code`）与 `getCode` 对账，不盲目重发 `status=5`。
//!    若上一子号尚未发码/未收码即失败，直接复用当前窗口换新 `+alias`，不发 `setStatus=5`。
//! 5. **已收码永不主动关单**：只要 `used_codes` 非空，禁止发送 `setStatus=2/3`（等待 25 分钟自然过期）；
//!    仅全程未收码且再次 `getCode` 复核无迟到码后，才发 `setStatus=2` 申请退款。

use super::http::{self, RequestSpec};
use super::{auth, otp, registry, store};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

pub const PROVIDER_ID: &str = "smsbower_gmail";
pub const DEFAULT_BASE_URL: &str = "https://smsbower.page/api/mail";
pub const DEFAULT_SERVICE: &str = "dr";
pub const DEFAULT_DOMAIN: &str = "gmail.com";
pub const MAX_TTL_SECS: u64 = 1500; // 25 minutes
pub const MAX_CODE_WINDOWS: u8 = 5;
pub const MAX_FISSION_CAPACITY: u8 = 4;
pub const DEFAULT_MIN_REMAINING_SECS: u64 = 120;
pub const DEFAULT_INITIAL_WAIT_MS: u64 = 4_000;

pub const ERR_GMAIL_EXPIRED: &str = "GMAIL_RESOURCE_EXPIRED";
pub const ERR_GMAIL_CLOSED: &str = "GMAIL_RESOURCE_CLOSED";
pub const ERR_GMAIL_CODE_EXHAUSTED: &str = "GMAIL_CODE_EXHAUSTED";
pub const ERR_GMAIL_INVENTORY_EMPTY: &str = "GMAIL_INVENTORY_EMPTY";
pub const ERR_GMAIL_NO_BALANCE: &str = "GMAIL_PROVIDER_BALANCE";

const PRICE_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsBowerGmailConfig {
    pub provider_config_id: String,
    pub base_url: String,
    pub api_key: String,
    pub service: String,
    pub domain: String,
    pub max_price: Option<String>,
    /// 0 = 独立 1:1，1 = 一拖二，2 = 一拖三，3 = 一拖四，4 = 一拖五。
    pub fission_capacity: u8,
    pub max_code_windows: u8,
    pub activation_ttl_secs: u64,
    pub min_remaining_secs: u64,
    pub poll_interval_secs: u64,
    pub request_timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailCodeReceipt {
    pub window: u8,
    pub code: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub received_at: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActivationReceipt {
    pub activation_id: String,
    pub email: String,
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodePollOutcome {
    Pending,
    Code { code: String, arrival_ms: Option<i64> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvanceOutcome {
    AlreadyOpen(u8),
    Advanced(u8),
    Exhausted(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefundOutcome {
    SkippedUsed,
    LateCodeObserved(String),
    Refunded,
    AlreadyClosed,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GmailReconcileSummary {
    pub checked: usize,
    pub expired: usize,
    pub refunded: usize,
    pub late_code_preserved: usize,
    pub failed: usize,
}

/// 规整 SMSBower Mail Base URL：
/// - 空则使用 `https://smsbower.page/api/mail`；
/// - `smsbower.app` 自动切换为 `smsbower.page`；
/// - 自动去除末尾误填的 `/getActivation`/`/getCode`/`/setStatus`/`/getBalance`；
/// - 若路径为空或以 `/api` 结尾，自动补齐 `/api/mail`。
pub fn normalize_base_url(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return Ok(DEFAULT_BASE_URL.to_string());
    }
    if !s.contains("://") {
        s = format!("https://{s}");
    }
    let Some((scheme_raw, rest_full)) = s.split_once("://") else {
        bail!("SMSBower Gmail Base URL 无效: {raw}");
    };
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        bail!("SMSBower Gmail Base URL 仅支持 http/https: {raw}");
    }
    // 去掉 query / fragment
    let rest_no_frag = rest_full.split('#').next().unwrap_or(rest_full);
    let rest_no_query = rest_no_frag.split('?').next().unwrap_or(rest_no_frag);
    let (authority_raw, path_raw) = match rest_no_query.find('/') {
        Some(idx) => (&rest_no_query[..idx], &rest_no_query[idx..]),
        None => (rest_no_query, ""),
    };
    let authority_trimmed = authority_raw.trim();
    if authority_trimmed.is_empty() {
        bail!("SMSBower Gmail Base URL 缺少主机名: {raw}");
    }
    // 将 smsbower.app（含可选端口）自动切到 smsbower.page
    let authority = match authority_trimmed.split_once(':') {
        Some((h, port)) if h.eq_ignore_ascii_case("smsbower.app") => format!("smsbower.page:{port}"),
        None if authority_trimmed.eq_ignore_ascii_case("smsbower.app") => "smsbower.page".to_string(),
        _ => authority_trimmed.to_string(),
    };
    let mut path = path_raw.trim_end_matches('/').to_string();
    for suffix in ["/getactivation", "/getcode", "/setstatus", "/getbalance", "/getstatus", "/getpricerests"] {
        if path.to_ascii_lowercase().ends_with(suffix) {
            let cut = path.len() - suffix.len();
            path.truncate(cut);
            break;
        }
    }
    if path.is_empty() || path == "/" {
        path = "/api/mail".to_string();
    } else if path.to_ascii_lowercase().ends_with("/api") {
        path.push_str("/mail");
    }
    Ok(format!("{scheme}://{authority}{path}"))
}

pub fn normalize_service(raw: &str) -> String {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() || matches!(t.as_str(), "openai" | "chatgpt" | "chat-gpt" | "oa") {
        DEFAULT_SERVICE.to_string()
    } else {
        t
    }
}

fn json_str(v: &JsonValue, keys: &[&str]) -> String {
    for k in keys {
        if let Some(val) = v.get(*k) {
            match val {
                JsonValue::String(s) if !s.trim().is_empty() => return s.trim().to_string(),
                JsonValue::Number(n) => return n.to_string(),
                JsonValue::Bool(b) => return b.to_string(),
                _ => {}
            }
        }
    }
    String::new()
}

fn json_u64_clamped(v: &JsonValue, keys: &[&str], low: u64, high: u64, default: u64) -> u64 {
    for k in keys {
        if let Some(val) = v.get(*k) {
            let parsed = val
                .as_u64()
                .or_else(|| val.as_i64().and_then(|n| u64::try_from(n).ok()))
                .or_else(|| val.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64))
                .or_else(|| val.as_str().and_then(|s| s.trim().parse::<f64>().ok()).filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64));
            if let Some(n) = parsed {
                return n.clamp(low, high);
            }
        }
    }
    default
}

fn json_bool(v: &JsonValue, keys: &[&str]) -> Option<bool> {
    for k in keys {
        if let Some(val) = v.get(*k) {
            if let Some(b) = val.as_bool() {
                return Some(b);
            }
            if let Some(s) = val.as_str() {
                let low = s.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "1" | "true" | "yes" | "on" | "enabled") {
                    return Some(true);
                }
                if matches!(low.as_str(), "0" | "false" | "no" | "off" | "disabled") {
                    return Some(false);
                }
            }
        }
    }
    None
}

impl SmsBowerGmailConfig {
    pub fn from_provider_row(row: &store::ProviderConfigRow) -> Result<Self> {
        if row.kind != "email" || row.vendor_id != PROVIDER_ID {
            bail!("供应商配置 {} 不是 SMSBower Gmail 邮箱通道", row.id);
        }
        let api_key = registry::resolve_secret_ref(&row.secret_ref)
            .context("解析 SMSBower Gmail API Key 失败")?;
        if api_key.trim().is_empty() {
            bail!("SMSBower Gmail API Key 未配置");
        }
        let settings: JsonValue =
            serde_json::from_str(&row.settings_json).unwrap_or_else(|_| serde_json::json!({}));
        let base_url = normalize_base_url(&json_str(&settings, &["base_url", "baseUrl", "endpoint"]))?;
        let service = normalize_service(&json_str(&settings, &["service"]));
        let raw_domain = json_str(&settings, &["domain", "email_suffix", "emailSuffix"])
            .trim_start_matches('@')
            .to_ascii_lowercase();
        let domain = if raw_domain.is_empty() {
            DEFAULT_DOMAIN.to_string()
        } else {
            raw_domain
        };
        if domain != DEFAULT_DOMAIN {
            bail!("SMSBower Gmail 邮箱域名仅支持 gmail.com（收到 {domain}）");
        }
        let max_price = Some(json_str(&settings, &["max_price", "maxPrice"]))
            .filter(|s| !s.is_empty());
        let fission_enabled = json_bool(&settings, &["fission_enabled", "fissionEnabled", "split_enabled"]);
        let raw_cap = json_u64_clamped(
            &settings,
            &["fission_capacity", "fissionCapacity", "fission_count", "split_count"],
            0,
            u64::from(MAX_FISSION_CAPACITY),
            0,
        ) as u8;
        let fission_capacity = match fission_enabled {
            Some(false) => 0,
            Some(true) => raw_cap.max(1).min(MAX_FISSION_CAPACITY),
            None => raw_cap.min(MAX_FISSION_CAPACITY),
        };
        let raw_max_windows = json_u64_clamped(
            &settings,
            &["max_code_windows", "maxCodeWindows"],
            1,
            u64::from(MAX_CODE_WINDOWS),
            u64::from(MAX_CODE_WINDOWS),
        ) as u8;
        let max_code_windows = raw_max_windows
            .max(fission_capacity.saturating_add(1))
            .min(MAX_CODE_WINDOWS);
        let activation_ttl_secs = json_u64_clamped(
            &settings,
            &["activation_ttl_secs", "activation_ttl_seconds", "activationTtlSeconds"],
            60,
            MAX_TTL_SECS,
            MAX_TTL_SECS,
        );
        let min_remaining_secs = json_u64_clamped(
            &settings,
            &["min_remaining_secs", "minimum_remaining_seconds", "minimumRemainingSeconds"],
            0,
            900,
            DEFAULT_MIN_REMAINING_SECS,
        );
        let poll_interval_secs = json_u64_clamped(
            &settings,
            &["poll_interval_secs", "pollIntervalSecs"],
            1,
            15,
            10,
        );
        let request_timeout_secs = json_u64_clamped(
            &settings,
            &["request_timeout_secs", "requestTimeoutSecs"],
            5,
            120,
            30,
        );
        Ok(Self {
            provider_config_id: row.id.clone(),
            base_url,
            api_key: api_key.trim().to_string(),
            service,
            domain,
            max_price,
            fission_capacity,
            max_code_windows,
            activation_ttl_secs,
            min_remaining_secs,
            poll_interval_secs,
            request_timeout_secs,
        })
    }
}

/// 生成 Gmail `+alias` 地址（对齐 Go `inventory.go::CreateAlias`）。
pub fn create_alias(root_email: &str, raw_tag: &str) -> Result<String> {
    let normalized = root_email.trim().to_ascii_lowercase();
    let Some((local_full, domain)) = normalized.rsplit_once('@') else {
        bail!("SMSBower Gmail 根邮箱无效: {root_email}");
    };
    if local_full.is_empty() || domain.is_empty() {
        bail!("SMSBower Gmail 根邮箱无效: {root_email}");
    }
    let local = local_full.split('+').next().unwrap_or(local_full);
    let tag: String = raw_tag
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(20)
        .collect();
    if tag.is_empty() {
        bail!("SMSBower Gmail 裂变标签无效");
    }
    Ok(format!("{local}+{tag}@{domain}"))
}

/// 生成在本地 `accounts` 表中尚未出现过的随机 Gmail `+alias`。
pub fn generate_unique_alias(store: &store::Store, root_email: &str) -> Result<String> {
    let mut rng = rand::thread_rng();
    for _ in 0..30 {
        let mut bytes = [0u8; 5];
        rng.fill_bytes(&mut bytes);
        let raw_tag = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        if let Ok(candidate) = create_alias(root_email, &raw_tag) {
            if !store.email_exists_in_accounts(&candidate)? {
                return Ok(candidate);
            }
        }
    }
    bail!("SMSBower Gmail 裂变失败：无法为 {root_email} 生成唯一子邮箱")
}

pub fn parse_receipts(raw_json: &str) -> Vec<GmailCodeReceipt> {
    serde_json::from_str::<Vec<GmailCodeReceipt>>(raw_json.trim()).unwrap_or_default()
}

pub fn is_activation_usable(row: &store::GmailActivationRow, now: i64) -> bool {
    if row.status != "active" || now >= row.expires_at || row.advance_state == "exhausted" {
        return false;
    }
    let receipts = parse_receipts(&row.used_codes_json);
    receipts.len() < usize::from(row.max_code_windows.clamp(1, MAX_CODE_WINDOWS))
}

fn unwrap_object<'a>(val: &'a JsonValue) -> &'a JsonValue {
    if let Some(m) = val.as_object() {
        for key in ["data", "result", "activation", "mail", "item", "response"] {
            if let Some(nested) = m.get(key).filter(|x| x.is_object() && !x.as_object().unwrap().is_empty()) {
                return nested;
            }
        }
    }
    val
}

fn parse_non_negative_f64(val: &JsonValue) -> Option<f64> {
    match val {
        JsonValue::Number(n) => n.as_f64().filter(|f| f.is_finite() && *f >= 0.0),
        JsonValue::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite() && *f >= 0.0),
        _ => None,
    }
}

fn parse_cost_from_obj(val: &JsonValue) -> Option<f64> {
    for key in ["cost", "price", "amount", "mailCost", "mail_cost", "mailPrice", "mail_price"] {
        if let Some(n) = val.get(key).and_then(parse_non_negative_f64) {
            return Some(n);
        }
    }
    None
}

fn is_valid_email(s: &str) -> bool {
    let t = s.trim();
    if let Some((local, domain)) = t.split_once('@') {
        !local.is_empty() && domain.contains('.') && !t.chars().any(char::is_whitespace)
    } else {
        false
    }
}

/// 解析 `getActivation` 响应（兼容 `ACCESS_ACTIVATION:<id>:<email>`、`<id>:<email>` 及 JSON）。
pub fn parse_activation_response(raw: &str) -> Result<ActivationReceipt> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("SMSBower Gmail getActivation 返回空响应");
    }
    if let Ok(val) = serde_json::from_str::<JsonValue>(trimmed) {
        if val.is_object() {
            check_json_rejection("getActivation", &val)?;
            let inner = unwrap_object(&val);
            let id = json_str(inner, &["id", "activation_id", "activationId", "mail_id", "mailId"]);
            let email = json_str(inner, &["email", "mail", "address", "login"]).to_ascii_lowercase();
            if id.is_empty() || !is_valid_email(&email) {
                bail!("SMSBower Gmail 获取邮箱返回格式异常");
            }
            let cost_usd = parse_cost_from_obj(inner).or_else(|| parse_cost_from_obj(&val));
            return Ok(ActivationReceipt { activation_id: id, email, cost_usd });
        }
    }
    check_text_rejection("getActivation", trimmed)?;
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() == 3 && parts[0].to_ascii_uppercase().starts_with("ACCESS") {
        let id = parts[1].trim().to_string();
        let email = parts[2].trim().to_ascii_lowercase();
        if !id.is_empty() && is_valid_email(&email) {
            return Ok(ActivationReceipt { activation_id: id, email, cost_usd: None });
        }
    } else if parts.len() == 2 {
        let id = parts[0].trim().to_string();
        let email = parts[1].trim().to_ascii_lowercase();
        if !id.is_empty() && is_valid_email(&email) {
            return Ok(ActivationReceipt { activation_id: id, email, cost_usd: None });
        }
    }
    bail!("SMSBower Gmail 获取邮箱返回格式异常")
}

/// 解析 `getBalance` 响应（兼容纯数字、`ACCESS_BALANCE:1.23` 与嵌套 JSON）。
pub fn parse_balance_response(raw: &str) -> Result<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("SMSBower Gmail 余额响应为空");
    }
    if let Ok(mut val) = serde_json::from_str::<JsonValue>(trimmed) {
        if let Some(n) = parse_non_negative_f64(&val) {
            return Ok(n);
        }
        for _ in 0..4 {
            if let Some(obj) = val.as_object() {
                check_json_rejection("getBalance", &val)?;
                for key in ["balance", "money", "amount", "credits"] {
                    if let Some(n) = obj.get(key).and_then(parse_non_negative_f64) {
                        return Ok(n);
                    }
                }
                if let Some(next) = obj.get("data").or_else(|| obj.get("result")).cloned() {
                    val = next;
                    continue;
                }
            }
            break;
        }
        if let Some(s) = val.as_str() {
            if let Some(n) = first_number_in_text(s) {
                return Ok(n);
            }
        }
        bail!("SMSBower Gmail 余额响应无法识别");
    }
    check_text_rejection("getBalance", trimmed)?;
    first_number_in_text(trimmed).ok_or_else(|| anyhow!("SMSBower Gmail 余额响应无法识别"))
}

fn first_number_in_text(s: &str) -> Option<f64> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() || (bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            i += 1;
            let mut dot = false;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || (bytes[i] == b'.' && !dot)) {
                if bytes[i] == b'.' {
                    dot = true;
                }
                i += 1;
            }
            if let Ok(n) = s[start..i].parse::<f64>() {
                if n.is_finite() {
                    return Some(n);
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

/// 解析 `getPriceRests` 单价（兼容 service->domain、domain->service 与扁平对象）。
pub fn parse_price_rests(raw: &str, service: &str, domain: &str) -> Option<f64> {
    let val: JsonValue = serde_json::from_str(raw.trim()).ok()?;
    let root = unwrap_object(&val);
    let obj = root.as_object()?;
    let svc = service.trim().to_ascii_lowercase();
    let dom = domain.trim().to_ascii_lowercase();
    fn lookup<'a>(m: &'a serde_json::Map<String, JsonValue>, target: &str) -> Option<&'a JsonValue> {
        m.iter().find(|(k, _)| k.trim().eq_ignore_ascii_case(target)).map(|(_, v)| v)
    }
    fn extract(v: &JsonValue) -> Option<f64> {
        if v.is_object() {
            parse_cost_from_obj(v)
        } else {
            parse_non_negative_f64(v)
        }
    }
    if let Some(sv) = lookup(obj, &svc) {
        if let Some(sm) = sv.as_object() {
            if let Some(p) = lookup(sm, &dom).and_then(extract) {
                return Some(p);
            }
        }
        if let Some(p) = extract(sv) {
            return Some(p);
        }
    }
    if let Some(dv) = lookup(obj, &dom) {
        if let Some(dm) = dv.as_object() {
            if let Some(p) = lookup(dm, &svc).and_then(extract) {
                return Some(p);
            }
        }
        if let Some(p) = extract(dv) {
            return Some(p);
        }
    }
    extract(root)
}

fn check_text_rejection(action: &str, trimmed: &str) -> Result<()> {
    let upper = trimmed.to_ascii_uppercase();
    if action == "getActivation"
        && matches!(upper.trim_end_matches(['.', '!']), "NO_MAILS" | "NO_EMAILS" | "NO MAILS YET")
    {
        bail!("{ERR_GMAIL_INVENTORY_EMPTY}: SMSBower Gmail 暂无可用邮箱库存");
    }
    if action == "getActivation" && matches!(upper.trim_end_matches(['.', '!']), "NO_BALANCE" | "INSUFFICIENT BALANCE") {
        bail!("{ERR_GMAIL_NO_BALANCE}: SMSBower Gmail 余额不足");
    }
    if upper.starts_with("BAD_") || upper.starts_with("NO_") || upper.starts_with("ERROR") || upper.starts_with("STATUS_CANCEL") {
        bail!("SMSBower Gmail {action} 失败: {}", trimmed.chars().take(160).collect::<String>());
    }
    Ok(())
}

fn check_json_rejection(action: &str, val: &JsonValue) -> Result<()> {
    let remote_status = json_str(val, &["status", "success", "code"]).to_ascii_lowercase();
    let msg = json_str(val, &["message", "error", "error_msg", "msg"]);
    let rejected = matches!(remote_status.as_str(), "0" | "false" | "error");
    if !rejected {
        return Ok(());
    }
    let low = msg.to_ascii_lowercase();
    if action == "getActivation"
        && (low.contains("no_mails") || low.contains("no_emails") || low.contains("no mails"))
    {
        bail!("{ERR_GMAIL_INVENTORY_EMPTY}: SMSBower Gmail 暂无可用邮箱库存");
    }
    if action == "getActivation" && (low.contains("insufficient balance") || low.contains("no_balance")) {
        bail!("{ERR_GMAIL_NO_BALANCE}: SMSBower Gmail 余额不足");
    }
    if !msg.is_empty() {
        bail!("SMSBower Gmail {action} 失败: {}", msg.chars().take(160).collect::<String>());
    }
    Ok(())
}

pub fn is_code_pending_text(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    [
        "no_code",
        "no_message",
        "status_wait",
        "status_wait_code",
        "code has not been received",
        "try again later",
        "no code",
        "code not received",
        "not received yet",
        "暂未收到",
    ]
    .iter()
    .any(|m| low.contains(m))
}

pub fn is_code_capacity_exhausted(msg: &str) -> bool {
    msg.to_ascii_lowercase().contains("maximum number of codes reached")
}

pub fn is_already_terminal(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("already")
        || low.contains("expired")
        || low.contains("status_cancel")
        || low.contains("bad_status")
        || low.contains("not found")
        || low.contains("no_activation")
}

pub fn is_terminal_gmail_error(msg: &str) -> bool {
    msg.contains(ERR_GMAIL_EXPIRED)
        || msg.contains(ERR_GMAIL_CLOSED)
        || msg.contains(ERR_GMAIL_CODE_EXHAUSTED)
        || msg.contains(ERR_GMAIL_NO_BALANCE)
        || msg.contains(ERR_GMAIL_INVENTORY_EMPTY)
}

fn extract_digit_code(s: &str, min_len: usize, max_len: usize) -> Option<String> {
    if let Some(six) = otp::extract_otp(s) {
        return Some(six);
    }
    // 兼容 4..8 位纯数字回执（优先 6 位，上述 extract_otp 已覆盖）。
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let len = i - start;
            if (min_len..=max_len).contains(&len) {
                let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
                let next_ok = i == bytes.len() || !bytes[i].is_ascii_alphanumeric();
                if prev_ok && next_ok {
                    return Some(s[start..i].to_string());
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn arrival_ms_from_obj(val: &JsonValue) -> Option<i64> {
    let inner = unwrap_object(val);
    for key in [
        "arrivedAt", "arrivalAt", "receivedAt", "createdAt", "updatedAt",
        "arrival_time", "received_at", "created_at", "updated_at", "date", "time", "timestamp",
    ] {
        let Some(v) = inner.get(key) else { continue };
        if let Some(n) = parse_non_negative_f64(v) {
            let ms = if n < 10_000_000_000.0 { (n * 1000.0) as i64 } else { n as i64 };
            return Some(ms);
        }
        if let Some(s) = v.as_str() {
            if let Some(secs) = otp::parse_rfc3339_secs(s) {
                return Some(secs * 1000);
            }
        }
    }
    None
}

/// 从 `getCode` 响应提取验证码与可选到达毫秒时间戳（对齐 Go `code_policy.go`）。
pub fn extract_code_and_arrival(raw: &str) -> Option<(String, Option<i64>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_code_pending_text(trimmed) {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<JsonValue>(trimmed) {
        if val.is_object() {
            let inner = unwrap_object(&val);
            for key in ["code", "sms", "text", "body", "message", "value"] {
                if let Some(s) = inner.get(key).and_then(|x| x.as_str()) {
                    if is_code_pending_text(s) {
                        continue;
                    }
                    if let Some(code) = extract_digit_code(s, 4, 8) {
                        return Some((code, arrival_ms_from_obj(&val)));
                    }
                } else if let Some(n) = inner.get(key).and_then(|x| x.as_u64()) {
                    let s = n.to_string();
                    if (4..=8).contains(&s.len()) {
                        return Some((s, arrival_ms_from_obj(&val)));
                    }
                }
            }
            return None;
        }
    }
    if let Some(rest) = trimmed
        .strip_prefix("STATUS_OK:")
        .or_else(|| trimmed.strip_prefix("status_ok:"))
    {
        if let Some(code) = extract_digit_code(rest, 4, 8) {
            return Some((code, None));
        }
    }
    otp::extract_otp(trimmed).map(|c| (c, None))
}

/// 对齐 Go `code_policy.go::CanReplayPendingAdvance`：
/// `getStatus` 返回 `status==6` 且 `available_to_get_next_code` 为真且 `last_code` 为空或已消费，
/// 则可安全重放一次 `setStatus=5`。
pub fn can_replay_pending_advance(payload: &JsonValue, used_codes: &[String]) -> bool {
    let data = unwrap_object(payload);
    let status = data
        .get("status")
        .or_else(|| data.get("activation_status"))
        .or_else(|| data.get("activationStatus"))
        .or_else(|| data.get("state"))
        .and_then(parse_non_negative_f64)
        .map(|n| n as i64)
        .unwrap_or(0);
    let allowed = json_bool(
        data,
        &["available_to_get_next_code", "availableToGetNextCode", "can_get_next_code"],
    )
    .unwrap_or(false);
    let last_raw = json_str(data, &["last_code", "lastCode", "code", "sms"]);
    let last = extract_digit_code(&last_raw, 4, 8).unwrap_or_default();
    status == 6 && allowed && (last.is_empty() || used_codes.iter().any(|c| c == &last))
}

// ─────────────────────────── HTTP 客户端 ───────────────────────────

fn price_cache() -> &'static Mutex<HashMap<String, (f64, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (f64, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 进程内按 `gmail_activations.id` 串行化窗口推进/轮询/退单，杜绝同一订单并发查码串码。
fn activation_lock(row_id: i64) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<i64, Weak<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let map_lock = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = map.get(&row_id).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(row_id, Arc::downgrade(&created));
    created
}

/// 解析 SMSBower Gmail API 代理：独立于 OpenAI 动态住宅代理（默认直连）。
/// 优先级：`cfg.sms_proxy` > `SMS_PROXY` > `cfg.mailbox_proxy` > `SENTINEL_MAILBOX_PROXY` > 直连。
pub fn resolve_gmail_proxy(sms_proxy: Option<&str>, mailbox_proxy: Option<&str>) -> Option<String> {
    let pick = |opt: Option<&str>| {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    pick(sms_proxy)
        .or_else(|| std::env::var("SMS_PROXY").ok().and_then(|s| pick(Some(&s))))
        .or_else(|| pick(mailbox_proxy))
        .or_else(|| crate::env_compat::var_trimmed("MAILBOX_PROXY").and_then(|s| pick(Some(&s))))
}

#[derive(Clone)]
pub struct GmailMailClient {
    pub cfg: SmsBowerGmailConfig,
    http: std::sync::Arc<http::Client>,
}

impl GmailMailClient {
    pub fn build(
        cfg: SmsBowerGmailConfig,
        user_agent: &str,
        proxy: Option<&str>,
    ) -> Result<Self> {
        let proxy = proxy.map(str::trim).filter(|s| !s.is_empty());
        let client = http::Client::build_with_timeout(
            user_agent,
            proxy,
            http::RetryPolicy { max_attempts: 2, base_delay_ms: 300, retry_on_429: true },
            None,
            cfg.request_timeout_secs,
        )
        .context("构建 SMSBower Gmail HTTP 客户端失败")?;
        Ok(Self { cfg, http: std::sync::Arc::new(client) })
    }

    fn build_url(&self, action: &str, params: &[(&str, &str)]) -> String {
        let mut pairs = vec![format!("api_key={}", auth::urlencode(&self.cfg.api_key))];
        for (k, v) in params {
            if !v.trim().is_empty() {
                pairs.push(format!("{}={}", auth::urlencode(k), auth::urlencode(v.trim())));
            }
        }
        format!("{}/{}?{}", self.cfg.base_url.trim_end_matches('/'), action.trim_start_matches('/'), pairs.join("&"))
    }

    async fn request_raw(&self, action: &str, params: &[(&str, &str)]) -> Result<String> {
        let url = self.build_url(action, params);
        let spec = RequestSpec::get("smsbower_gmail.api", url).with_headers(vec![(
            "accept".to_string(),
            "application/json, text/plain;q=0.9".to_string(),
        )]);
        let resp = self
            .http
            .execute(&spec)
            .await
            .with_context(|| format!("SMSBower Gmail {action} 请求失败"))?;
        let body = http::body_string(&resp).to_string();
        if !(200..300).contains(&resp.status) {
            let safe: String = body.trim().chars().take(200).collect();
            bail!("SMSBower Gmail {action} HTTP {}: {safe}", resp.status);
        }
        Ok(body)
    }

    fn origin_of_base_url(&self) -> Option<String> {
        let trimmed = self.cfg.base_url.trim();
        let (scheme, rest) = trimmed.split_once("://")?;
        let authority = rest.split('/').next()?.trim();
        if authority.is_empty() {
            return None;
        }
        Some(format!("{scheme}://{authority}"))
    }

    pub async fn get_balance(&self) -> Result<f64> {
        match self.request_raw("getBalance", &[]).await {
            Ok(raw) => parse_balance_response(&raw),
            Err(primary_err) => {
                // 实测 smsbower.page 主站余额接口挂载在 `/stubs/handler_api.php?action=getBalance`，
                // `/api/mail/getBalance` 会返回 HTTP 404；遇 404 / 路由不存在时自动回退标准余额接口。
                let msg = format!("{primary_err:#}");
                let route_missing = msg.contains("HTTP 404") || msg.to_ascii_lowercase().contains("could not be found");
                if !route_missing {
                    return Err(primary_err);
                }
                let Some(origin) = self.origin_of_base_url() else {
                    return Err(primary_err);
                };
                let fallback_url = format!(
                    "{origin}/stubs/handler_api.php?api_key={}&action=getBalance",
                    auth::urlencode(&self.cfg.api_key)
                );
                let spec = RequestSpec::get("smsbower_gmail.balance_fallback", fallback_url)
                    .with_headers(vec![(
                        "accept".to_string(),
                        "application/json, text/plain;q=0.9".to_string(),
                    )]);
                let resp = self
                    .http
                    .execute(&spec)
                    .await
                    .context("SMSBower Gmail 余额回退接口 (stubs/handler_api.php) 请求失败")?;
                let body = http::body_string(&resp).to_string();
                if !(200..300).contains(&resp.status) {
                    let safe: String = body.trim().chars().take(200).collect();
                    bail!("SMSBower Gmail 余额回退接口 HTTP {}: {safe}", resp.status);
                }
                parse_balance_response(&body)
            }
        }
    }

    pub async fn get_price(&self) -> Option<f64> {
        let key = format!("{}|{}|{}", self.cfg.base_url, self.cfg.service, self.cfg.domain);
        if let Ok(g) = price_cache().lock() {
            if let Some((price, exp)) = g.get(&key) {
                if Instant::now() < *exp {
                    return Some(*price);
                }
            }
        }
        let raw = self.request_raw("getPriceRests", &[("domain", &self.cfg.domain)]).await.ok()?;
        let price = parse_price_rests(&raw, &self.cfg.service, &self.cfg.domain)?;
        if let Ok(mut g) = price_cache().lock() {
            g.insert(key, (price, Instant::now() + PRICE_CACHE_TTL));
        }
        Some(price)
    }

    pub async fn create_activation(&self) -> Result<ActivationReceipt> {
        let max_price = self.cfg.max_price.as_deref().unwrap_or("");
        let raw = self
            .request_raw(
                "getActivation",
                &[
                    ("service", &self.cfg.service),
                    ("domain", &self.cfg.domain),
                    ("maxPrice", max_price),
                    ("max_price", max_price),
                ],
            )
            .await?;
        let mut receipt = parse_activation_response(&raw)?;
        if !receipt.email.ends_with("@gmail.com") {
            bail!("SMSBower Gmail 返回非 gmail.com 地址: {}", receipt.email);
        }
        if receipt.cost_usd.is_none() {
            receipt.cost_usd = self.get_price().await;
        }
        Ok(receipt)
    }

    pub async fn get_code_once(&self, activation_id: &str) -> Result<CodePollOutcome> {
        let raw = self.request_raw("getCode", &[("mailId", activation_id)]).await?;
        if is_code_pending_text(&raw) {
            return Ok(CodePollOutcome::Pending);
        }
        if let Some((code, arrival_ms)) = extract_code_and_arrival(&raw) {
            return Ok(CodePollOutcome::Code { code, arrival_ms });
        }
        if let Ok(val) = serde_json::from_str::<JsonValue>(raw.trim()) {
            if val.is_object() {
                if let Err(err) = check_json_rejection("getCode", &val) {
                    if is_code_pending_text(&err.to_string()) {
                        return Ok(CodePollOutcome::Pending);
                    }
                    return Err(err);
                }
                return Ok(CodePollOutcome::Pending);
            }
        }
        if let Err(err) = check_text_rejection("getCode", raw.trim()) {
            if is_code_pending_text(&err.to_string()) {
                return Ok(CodePollOutcome::Pending);
            }
            return Err(err);
        }
        Ok(CodePollOutcome::Pending)
    }

    pub async fn get_status(&self, activation_id: &str) -> Result<JsonValue> {
        let raw = self
            .request_raw("getStatus", &[("id", activation_id), ("mailId", activation_id)])
            .await?;
        Ok(serde_json::from_str::<JsonValue>(raw.trim()).unwrap_or_else(|_| JsonValue::String(raw)))
    }

    pub async fn set_status(&self, activation_id: &str, status: u8) -> Result<()> {
        let st = status.to_string();
        let raw = self
            .request_raw(
                "setStatus",
                &[("id", activation_id), ("mailId", activation_id), ("status", &st)],
            )
            .await?;
        if let Ok(val) = serde_json::from_str::<JsonValue>(raw.trim()) {
            if val.is_object() {
                check_json_rejection("setStatus", &val)?;
            }
        } else {
            check_text_rejection("setStatus", raw.trim())?;
        }
        Ok(())
    }
}

// ─────────────────────────── 订单账本与状态机操作 ───────────────────────────

/// 从 `provider_configs` 读取并构建 SMSBower Gmail 配置（支持指定 ID 或取首个启用配置）。
pub fn load_config_for_provider(
    db_path: &Path,
    provider_config_id: Option<&str>,
    fission_override: Option<u8>,
) -> Result<SmsBowerGmailConfig> {
    let store = store::Store::open(db_path)?;
    store.init()?;
    let row = if let Some(id) = provider_config_id.map(str::trim).filter(|s| !s.is_empty()) {
        store
            .get_provider_config(id)?
            .with_context(|| format!("未找到 SMSBower Gmail 供应商配置: {id}"))?
    } else {
        store
            .list_provider_configs(Some("email"))?
            .into_iter()
            .find(|r| r.enabled && r.vendor_id == PROVIDER_ID)
            .context("未找到已启用的 SMSBower Gmail 邮箱供应商配置，请先在「邮箱池」配置")?
    };
    let mut cfg = SmsBowerGmailConfig::from_provider_row(&row)?;
    if let Some(cap) = fission_override {
        cfg.fission_capacity = cap.min(MAX_FISSION_CAPACITY);
        cfg.max_code_windows = cfg
            .max_code_windows
            .max(cfg.fission_capacity.saturating_add(1))
            .min(MAX_CODE_WINDOWS);
    }
    Ok(cfg)
}

/// 购买一张新 Gmail 订单并立即持久化到 `gmail_activations`（确保崩溃后仍可对账退款）。
pub async fn acquire_and_persist_root(
    client: &GmailMailClient,
    db_path: &Path,
) -> Result<store::GmailActivationRow> {
    let receipt = client.create_activation().await?;
    let now = store::now_ts();
    let ttl = client.cfg.activation_ttl_secs.clamp(60, MAX_TTL_SECS) as i64;
    let cost_micros = receipt
        .cost_usd
        .map(|usd| (usd.max(0.0) * 1_000_000.0).round() as u64)
        .unwrap_or(0);
    let mut row = store::GmailActivationRow {
        id: 0,
        provider_config_id: client.cfg.provider_config_id.clone(),
        activation_id: receipt.activation_id.clone(),
        root_email: receipt.email.clone(),
        root_account_id: 0,
        fission_capacity: client.cfg.fission_capacity.min(MAX_FISSION_CAPACITY),
        children_done: 0,
        max_code_windows: client.cfg.max_code_windows.clamp(1, MAX_CODE_WINDOWS),
        window_seq: 1,
        used_codes_json: "[]".to_string(),
        advance_state: "idle".to_string(),
        last_error: String::new(),
        cost_micros,
        status: "active".to_string(),
        acquired_at: now,
        expires_at: now + ttl,
        updated_at: now,
    };
    let store = store::Store::open(db_path)?;
    store.init()?;
    if store.email_exists_in_accounts(&row.root_email)? {
        // 极端情况供应商返回已注册重复邮箱：立即安全退单防止扣费。
        let _ = client.set_status(&row.activation_id, 2).await;
        bail!("SMSBower Gmail 返回已存在邮箱 {}，已退单", row.root_email);
    }
    row.id = store.insert_gmail_activation(&row)?;
    info!(
        "[gmail] 已租用根邮箱 {}（row_id={}，裂变名额={}，有效期={}s，估价=${:.4}）",
        row.root_email,
        row.id,
        row.fission_capacity,
        ttl,
        cost_micros as f64 / 1_000_000.0
    );
    Ok(row)
}

/// 若当前窗口已消费过验证码，则安全推进到下一窗口（`setStatus=5` + 丢响应对账）；
/// 若当前窗口尚未消费（例如上一子号发码前失败），直接返回 `AlreadyOpen` 复用当前窗口。
pub async fn advance_window_if_needed(
    client: &GmailMailClient,
    db_path: &Path,
    row_id: i64,
) -> Result<AdvanceOutcome> {
    let lock = activation_lock(row_id);
    let _guard = lock.lock().await;
    advance_window_if_needed_locked(client, db_path, row_id).await
}

async fn advance_window_if_needed_locked(
    client: &GmailMailClient,
    db_path: &Path,
    row_id: i64,
) -> Result<AdvanceOutcome> {
    let row = {
        let store = store::Store::open(db_path)?;
        store.init()?;
        store
            .get_gmail_activation(row_id)?
            .with_context(|| format!("gmail_activations id={row_id} 不存在"))?
    };
    if row.status != "active" {
        bail!("{ERR_GMAIL_CLOSED}: Gmail 订单已结束（status={}）", row.status);
    }
    let now = store::now_ts();
    if now >= row.expires_at {
        let store = store::Store::open(db_path)?;
        let _ = store.update_gmail_activation_status(row_id, "expired", "order_expired");
        bail!("{ERR_GMAIL_EXPIRED}: Gmail 订单已超过 25 分钟有效期");
    }
    let receipts = parse_receipts(&row.used_codes_json);
    let current_settled = receipts.iter().any(|r| r.window == row.window_seq);
    if !current_settled {
        return Ok(AdvanceOutcome::AlreadyOpen(row.window_seq));
    }
    if receipts.len() >= usize::from(row.max_code_windows.clamp(1, MAX_CODE_WINDOWS))
        || row.advance_state == "exhausted"
    {
        let reason = format!(
            "SMSBower Gmail 验证码窗口已耗尽 ({}/{})",
            receipts.len(),
            row.max_code_windows
        );
        let store = store::Store::open(db_path)?;
        let _ = store.set_gmail_activation_advance_state(row_id, "exhausted", &reason);
        return Ok(AdvanceOutcome::Exhausted(reason));
    }

    let reconcile = row.advance_state == "pending";
    if !reconcile {
        let store = store::Store::open(db_path)?;
        store.set_gmail_activation_advance_state(row_id, "pending", "")?;
    }

    let used_codes: Vec<String> = receipts.iter().map(|r| r.code.clone()).collect();
    let advance_res: Result<()> = if !reconcile {
        client.set_status(&row.activation_id, 5).await
    } else {
        // 上次推进响应丢失：先用 getStatus + getCode 对账，不盲目重发 status=5。
        let replay = match client.get_status(&row.activation_id).await {
            Ok(st) => can_replay_pending_advance(&st, &used_codes),
            Err(_) => false,
        };
        match client.get_code_once(&row.activation_id).await {
            Ok(CodePollOutcome::Code { code, .. }) if !used_codes.iter().any(|c| c == &code) => {
                // 供应商已产出尚未消费的新码，说明推进已在远端生效！
                Ok(())
            }
            Ok(CodePollOutcome::Pending) => {
                if replay {
                    client.set_status(&row.activation_id, 5).await
                } else {
                    Ok(())
                }
            }
            Ok(CodePollOutcome::Code { .. }) => {
                if replay {
                    client.set_status(&row.activation_id, 5).await
                } else {
                    bail!("SMSBower Gmail 推进对账待平台确认（旧码仍在当前窗口）")
                }
            }
            Err(err) => {
                if replay {
                    client.set_status(&row.activation_id, 5).await
                } else {
                    Err(err)
                }
            }
        }
    };

    match advance_res {
        Ok(()) => {
            let next_seq = row.window_seq.saturating_add(1);
            let store = store::Store::open(db_path)?;
            store.update_gmail_activation_codes(row_id, &row.used_codes_json, next_seq, "idle")?;
            info!(
                "[gmail] 订单 row_id={} ({}) 已推进验证码窗口 {} -> {}",
                row_id, row.root_email, row.window_seq, next_seq
            );
            Ok(AdvanceOutcome::Advanced(next_seq))
        }
        Err(err) => {
            let msg = format!("{err:#}");
            let store = store::Store::open(db_path)?;
            if is_code_capacity_exhausted(&msg) {
                let _ = store.set_gmail_activation_advance_state(row_id, "exhausted", &msg);
                return Ok(AdvanceOutcome::Exhausted(msg));
            }
            let _ = store.set_gmail_activation_advance_state(row_id, "pending", &msg);
            Err(err)
        }
    }
}

/// 从 SMSBower Gmail 激活订单轮询当前窗口的新验证码，并原子写入 `used_codes_json`。
/// 若当前窗口已消费过验证码（如 OAuth 二验复用同一订单），会自动先调 [`advance_window_if_needed`]。
pub async fn poll_code_for_activation(
    client: &GmailMailClient,
    db_path: &Path,
    row_id: i64,
    email: &str,
    max_wait_secs: u64,
    avoiding: &[String],
    initial_delay_ms: u64,
) -> Result<String> {
    let lock = activation_lock(row_id);
    let _guard = lock.lock().await;
    // 给发码到进入轮询的 HTTP 往返留 20 秒余量，防止秒到验证码被误判为过期旧码。
    let requested_after_ms = store::now_ts().saturating_sub(20) * 1000;
    let mut row = {
        let store = store::Store::open(db_path)?;
        store.init()?;
        store
            .get_gmail_activation(row_id)?
            .with_context(|| format!("gmail_activations id={row_id} 不存在"))?
    };
    if row.status != "active" {
        bail!("{ERR_GMAIL_CLOSED}: Gmail 订单已关闭（status={}）", row.status);
    }
    let now = store::now_ts();
    if now >= row.expires_at {
        let store = store::Store::open(db_path)?;
        let _ = store.update_gmail_activation_status(row_id, "expired", "order_expired");
        bail!("{ERR_GMAIL_EXPIRED}: Gmail 订单已过期");
    }
    // 如果当前窗口已有已消费回执（例如同一订单的第二次取码），先安全推进到下一窗口。
    if parse_receipts(&row.used_codes_json).iter().any(|r| r.window == row.window_seq) {
        match advance_window_if_needed_locked(client, db_path, row_id).await? {
            AdvanceOutcome::AlreadyOpen(_) | AdvanceOutcome::Advanced(_) => {
                let store = store::Store::open(db_path)?;
                row = store
                    .get_gmail_activation(row_id)?
                    .with_context(|| format!("gmail_activations id={row_id} 不存在"))?;
            }
            AdvanceOutcome::Exhausted(reason) => {
                bail!("{ERR_GMAIL_CODE_EXHAUSTED}: {reason}");
            }
        }
    }

    let remaining_ttl = (row.expires_at - store::now_ts()).max(1) as u64;
    let effective_wait = max_wait_secs.max(1).min(remaining_ttl);
    let deadline = Instant::now() + Duration::from_secs(effective_wait);
    let poll_interval = Duration::from_secs(client.cfg.poll_interval_secs.clamp(1, 15));

    if initial_delay_ms > 0 {
        let wait = Duration::from_millis(initial_delay_ms).min(deadline.saturating_duration_since(Instant::now()));
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    let mut attempt = 0u32;
    let mut advanced_stale: Vec<String> = Vec::new();
    loop {
        attempt += 1;
        match client.get_code_once(&row.activation_id).await {
            Ok(CodePollOutcome::Pending) => {}
            Ok(CodePollOutcome::Code { code, arrival_ms }) => {
                let mut receipts = parse_receipts(&row.used_codes_json);
                let prev_receipt = receipts
                    .iter()
                    .find(|r| r.window < row.window_seq && r.code == code);
                // 上一窗口已消费的旧码残留在新窗口缓冲里：除非到达时间戳严格晚于上次回执，
                // 否则视为暂未收到新邮件继续等待（不重复发 setStatus=5）。
                if let Some(prev) = prev_receipt {
                    let strictly_newer = arrival_ms.is_some_and(|ms| ms > prev.received_at * 1000 + 1_000);
                    if !strictly_newer {
                        debug!(
                            "[gmail] 忽略上一窗口旧码缓存（window {} -> {}，继续等待新邮件）",
                            prev.window, row.window_seq
                        );
                        // 落到循环末尾按 poll_interval 等待
                        if Instant::now() >= deadline {
                            if store::now_ts() >= row.expires_at {
                                let store = store::Store::open(db_path)?;
                                let _ = store.update_gmail_activation_status(row_id, "expired", "order_expired");
                                bail!("{ERR_GMAIL_EXPIRED}: Gmail 订单 25 分钟有效期已耗尽（{email}）");
                            }
                            bail!("SMSBower Gmail 等待验证码超时（{effective_wait}s，{email}）");
                        }
                        let sleep_for = poll_interval.min(deadline.saturating_duration_since(Instant::now()));
                        if !sleep_for.is_zero() {
                            tokio::time::sleep(sleep_for).await;
                        }
                        continue;
                    }
                }
                let already_in_window = receipts
                    .iter()
                    .any(|r| r.window == row.window_seq && r.code == code);
                let locally_avoided = avoiding.iter().any(|c| c == &code);
                let stale_by_time = arrival_ms.is_some_and(|ms| ms < requested_after_ms);

                if (already_in_window || locally_avoided || stale_by_time)
                    && !advanced_stale.iter().any(|c| c == &code)
                {
                    // 当前窗口旧码/错码仍滞留：若尚未登记则补记后推进窗口（对齐 Go CodeDisposition）。
                    if !already_in_window && (locally_avoided || stale_by_time) {
                        receipts.push(GmailCodeReceipt {
                            window: row.window_seq,
                            code: code.clone(),
                            email: email.to_string(),
                            received_at: store::now_ts(),
                        });
                        let json = serde_json::to_string(&receipts).unwrap_or_else(|_| "[]".to_string());
                        let store = store::Store::open(db_path)?;
                        store.update_gmail_activation_codes(row_id, &json, row.window_seq, &row.advance_state)?;
                    }
                    advanced_stale.push(code);
                    match advance_window_if_needed_locked(client, db_path, row_id).await? {
                        AdvanceOutcome::Exhausted(reason) => {
                            bail!("{ERR_GMAIL_CODE_EXHAUSTED}: {reason}");
                        }
                        _ => {
                            let store = store::Store::open(db_path)?;
                            if let Some(fresh) = store.get_gmail_activation(row_id)? {
                                row = fresh;
                            }
                        }
                    }
                } else if !already_in_window && !locally_avoided {
                    // 命中新验证码：先持久化到账本再返回，保证已收码订单永不被误退款/关单！
                    receipts.push(GmailCodeReceipt {
                        window: row.window_seq,
                        code: code.clone(),
                        email: email.trim().to_ascii_lowercase(),
                        received_at: store::now_ts(),
                    });
                    let json = serde_json::to_string(&receipts).unwrap_or_else(|_| "[]".to_string());
                    let store = store::Store::open(db_path)?;
                    store.update_gmail_activation_codes(row_id, &json, row.window_seq, "idle")?;
                    info!(
                        "[gmail] 命中验证码（email={}，window={}/{}，已用={}/{}，第 {attempt} 次轮询）",
                        email,
                        row.window_seq,
                        row.max_code_windows,
                        receipts.len(),
                        row.max_code_windows
                    );
                    return Ok(code);
                }
            }
            Err(err) => {
                let msg = format!("{err:#}");
                if is_already_terminal(&msg) {
                    let store = store::Store::open(db_path)?;
                    let _ = store.update_gmail_activation_status(row_id, "closed", &msg);
                    bail!("{ERR_GMAIL_CLOSED}: {msg}");
                }
                debug!("[gmail] getCode 临时失败（第 {attempt} 次，继续轮询）: {msg}");
            }
        }

        if Instant::now() >= deadline {
            if store::now_ts() >= row.expires_at {
                let store = store::Store::open(db_path)?;
                let _ = store.update_gmail_activation_status(row_id, "expired", "order_expired");
                bail!("{ERR_GMAIL_EXPIRED}: Gmail 订单 25 分钟有效期已耗尽（{email}）");
            }
            bail!("SMSBower Gmail 等待验证码超时（{effective_wait}s，{email}）");
        }
        let sleep_for = poll_interval.min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }
}

/// 安全退单铁律（对齐 Go `finalizer.go`）：
/// * 只要 `used_codes` 非空 → 绝不发 `setStatus=2/3`，直接保留等待远端自然过期；
/// * 未收码时先再查一次 `getCode`：若捕获迟到码，立即登记账本且不发 `setStatus=2`；
/// * 仅确认全程无码时才发 `setStatus=2` 申请退款并记 `refunded`。
pub async fn safe_refund_if_unused(
    client: &GmailMailClient,
    db_path: &Path,
    row_id: i64,
    reason: &str,
) -> Result<RefundOutcome> {
    let lock = activation_lock(row_id);
    let _guard = lock.lock().await;
    let row = {
        let store = store::Store::open(db_path)?;
        store.init()?;
        let Some(r) = store.get_gmail_activation(row_id)? else {
            return Ok(RefundOutcome::AlreadyClosed);
        };
        r
    };
    if row.status != "active" {
        return Ok(RefundOutcome::AlreadyClosed);
    }
    let mut receipts = parse_receipts(&row.used_codes_json);
    if !receipts.is_empty() {
        return Ok(RefundOutcome::SkippedUsed);
    }
    // 退单前复核一次 getCode，防止迟到短信/邮件已被供应商交付。
    match client.get_code_once(&row.activation_id).await {
        Ok(CodePollOutcome::Code { code, .. }) => {
            receipts.push(GmailCodeReceipt {
                window: row.window_seq,
                code: code.clone(),
                email: row.root_email.clone(),
                received_at: store::now_ts(),
            });
            let json = serde_json::to_string(&receipts).unwrap_or_else(|_| "[]".to_string());
            let store = store::Store::open(db_path)?;
            store.update_gmail_activation_codes(row_id, &json, row.window_seq, "idle")?;
            warn!("[gmail] 退单前复核发现迟到验证码（row_id={}），按铁律禁止发 setStatus=2", row_id);
            return Ok(RefundOutcome::LateCodeObserved(code));
        }
        Ok(CodePollOutcome::Pending) => {}
        Err(err) if is_already_terminal(&err.to_string()) => {
            let store = store::Store::open(db_path)?;
            let _ = store.update_gmail_activation_status(row_id, "closed", &err.to_string());
            return Ok(RefundOutcome::AlreadyClosed);
        }
        Err(err) => return Err(err),
    }

    match client.set_status(&row.activation_id, 2).await {
        Ok(()) => {
            let store = store::Store::open(db_path)?;
            store.update_gmail_activation_status(row_id, "refunded", reason)?;
            info!("[gmail] 未收码订单 row_id={} ({}) 已安全退单（setStatus=2，原因={reason}）", row_id, row.root_email);
            Ok(RefundOutcome::Refunded)
        }
        Err(err) if is_already_terminal(&err.to_string()) => {
            let store = store::Store::open(db_path)?;
            let _ = store.update_gmail_activation_status(row_id, "closed", &err.to_string());
            Ok(RefundOutcome::AlreadyClosed)
        }
        Err(err) => Err(err),
    }
}

/// 启动/手动对账：将已过期的 active 订单标为 `expired`，对长期挂起的未收码孤儿订单安全退单。
pub async fn reconcile_orphan_activations(
    db_path: &Path,
    user_agent: &str,
    sms_proxy: Option<&str>,
) -> Result<GmailReconcileSummary> {
    let active_rows = {
        let store = store::Store::open(db_path)?;
        store.init()?;
        store.list_active_gmail_activations()?
    };
    let mut summary = GmailReconcileSummary::default();
    let now = store::now_ts();
    for row in active_rows {
        summary.checked += 1;
        if now >= row.expires_at {
            let store = store::Store::open(db_path)?;
            let _ = store.update_gmail_activation_status(row.id, "expired", "ttl_expired");
            summary.expired += 1;
            continue;
        }
        let receipts = parse_receipts(&row.used_codes_json);
        // 仅对超过 180s 仍无任何收码且未关联母号的孤儿订单尝试安全退单（不误伤正在跑的注册）。
        if receipts.is_empty() && row.root_account_id == 0 && now.saturating_sub(row.acquired_at) >= 180 {
            let Ok(cfg) = load_config_for_provider(db_path, Some(&row.provider_config_id), None) else {
                summary.failed += 1;
                continue;
            };
            let Ok(client) = GmailMailClient::build(cfg, user_agent, sms_proxy) else {
                summary.failed += 1;
                continue;
            };
            match safe_refund_if_unused(&client, db_path, row.id, "orphan_reconcile").await {
                Ok(RefundOutcome::Refunded) => summary.refunded += 1,
                Ok(RefundOutcome::LateCodeObserved(_)) => summary.late_code_preserved += 1,
                Ok(_) => {}
                Err(_) => summary.failed += 1,
            }
        }
    }
    Ok(summary)
}

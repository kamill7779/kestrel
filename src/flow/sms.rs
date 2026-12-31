//! 可插拔的接码供应商层（电话号租用 / 收短信 / 完成 / 取消）。
//!
//! 迁移自参考项目 `GPT-Register-Tool/sms_tool/phone/` 的租号生命周期：
//!   `getNumberV2` 租号 → `getStatus` 轮询短信码 → `setStatus(6)` 完成 / `setStatus(8)` 取消。
//! 当前内置 SMS-Activate handler 协议族（SMSBower / HeroSMS / Grizzly / SMS-Activate；
//! 其它兼容厂商可用 `KESTREL_SMS_ENDPOINT` 指向自己的 `handler_api.php`）。新厂商只需实现
//! [`SmsVendor`] 并在 [`vendor_for`] 注册，OAuth/add-phone 编排层无需改动。
//!
//! ⚠️ API Key 只放在请求 URL 的 query 里；[`super::http`] 的日志会对 `api_key` 脱敏。

use super::auth;
use super::http::{self, HttpResponse, RequestSpec};
use anyhow::{bail, Context, Result};
use serde_json::Value as JsonValue;
use std::time::Duration;
use tracing::{debug, info, warn};

pub const DEFAULT_SMS_PROVIDER: &str = "smsbower";
pub const DEFAULT_SMS_SERVICE: &str = "dr";
/// 参考实现示例默认国家（Ghana）；正式使用时用 `SMS_COUNTRY` 按供应商实际库存指定。
pub const DEFAULT_SMS_COUNTRY: &str = "38";
pub const DEFAULT_SMS_TIMEOUT_SECS: u64 = 180;
pub const DEFAULT_SMS_POLL_SECS: u64 = 5;
/// 生产默认最多换号 5 次；设为 `0` 表示不限次数（测试期可用，仍受余额等外部条件约束）。
pub const DEFAULT_SMS_NUMBER_ATTEMPTS: usize = 5;
/// 自动轮换遇到整圈国家都临时 `NO_NUMBERS` 时的休眠秒数。
pub const DEFAULT_SMS_RETRY_DELAY_SECS: u64 = 5;
/// 默认优先电话前缀：+25x（东非）与 +21x（北非）。实测这些号段成功率更高。
pub const DEFAULT_SMS_PREFERRED_PREFIXES: &str = "25,21";
/// 单账号一次 phone-bind 最多发出多少次 `add-phone/send`（含风控/限流失败）。防长跑无界烧号；0=不限。
pub const DEFAULT_PHONE_MAX_SENDS_PER_ACCOUNT: usize = 60;
/// OpenAI 手机验证限流（rate_limit_exceeded/429）基础冷却秒数；等价无 Retry-After 时至少等这么久。
pub const DEFAULT_PHONE_RATE_LIMIT_COOLDOWN_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorSpec {
    pub canonical: &'static str,
    pub protocol: &'static str,
    pub default_endpoint: &'static str,
    pub key_env: &'static str,
}

const VENDOR_SPECS: &[VendorSpec] = &[
    VendorSpec {
        canonical: "smsbower",
        protocol: "sms_activate",
        default_endpoint: "https://smsbower.page/stubs/handler_api.php",
        key_env: "SMSBOWER_API_KEY",
    },
    VendorSpec {
        canonical: "herosms",
        protocol: "sms_activate",
        default_endpoint: "https://hero-sms.com/stubs/handler_api.php",
        key_env: "HEROSMS_API_KEY",
    },
    VendorSpec {
        canonical: "grizzly",
        protocol: "sms_activate",
        default_endpoint: "https://api.grizzlysms.com/stubs/handler_api.php",
        key_env: "GRIZZLY_API_KEY",
    },
    VendorSpec {
        canonical: "smsactivate",
        protocol: "sms_activate",
        default_endpoint: "https://api.sms-activate.org/stubs/handler_api.php",
        key_env: "SMSACTIVATE_API_KEY",
    },
];

/// 按名字/别名找内置供应商规格（大小写、`-`/`_` 不敏感）。
pub fn vendor_spec(name: &str) -> Option<VendorSpec> {
    let normalized: String = name
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == '-' || c == '_' || c == ' ' { '_' } else { c })
        .collect();
    VENDOR_SPECS.iter().copied().find(|spec| match spec.canonical {
        "smsbower" => matches!(normalized.as_str(), "smsbower" | "sms_bower" | "smsbower_page"),
        "herosms" => matches!(normalized.as_str(), "herosms" | "hero_sms" | "hero"),
        "grizzly" => matches!(normalized.as_str(), "grizzly" | "grizzlysms" | "grizzly_sms"),
        "smsactivate" => matches!(normalized.as_str(), "smsactivate" | "sms_activate"),
        _ => false,
    })
}

/// 接码配置。`api_key` 不在 `Debug` 输出中显示。
#[derive(Clone)]
pub struct SmsConfig {
    pub provider: String,
    pub protocol: String,
    pub key_env: String,
    pub api_key: String,
    pub endpoint: String,
    pub service: String,
    pub country: String,
    pub min_price: String,
    pub max_price: String,
    pub timeout_secs: u64,
    pub poll_interval_secs: u64,
    /// 实际租到号码的次数上限（NO_NUMBERS 没租到号不计入）；`0` = 不限次数。
    pub max_number_attempts: usize,
    /// 自动国家池全部临时无号时，等待多久重新扫一轮（秒；可为 0）。
    pub retry_delay_secs: u64,
    /// 自动选号优先的国际电话前缀（去 `+`，如 `25` 匹配 +250..+259、`21` 匹配 +210..+219）。
    /// 设 `none` 可关闭优先；非优先国家仍作为后续回退候选，不会被丢弃。
    pub preferred_prefixes: Vec<String>,
    /// 接码供应商 API 的代理（默认直连；不自动复用 OpenAI 上游代理）。
    pub proxy: Option<String>,
    /// 单账号一次绑定最多 send 次数；0=不限。与「实际租号次数」独立：租号预算管成本，本预算管账号风控暴露。
    pub max_sends_per_account: usize,
    /// 同一进程内共享的发码冷却基础秒数（观察到 rate_limit 时所有 worker 暂停新发码）。
    pub rate_limit_cooldown_secs: u64,
}

impl std::fmt::Debug for SmsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmsConfig")
            .field("provider", &self.provider)
            .field("endpoint", &self.endpoint)
            .field("service", &self.service)
            .field("country", &self.country)
            .field("min_price", &self.min_price)
            .field("max_price", &self.max_price)
            .field("timeout_secs", &self.timeout_secs)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("max_number_attempts", &self.max_number_attempts)
            .field("retry_delay_secs", &self.retry_delay_secs)
            .field("preferred_prefixes", &self.preferred_prefixes)
            .field("proxy", &self.proxy.as_deref().map(auth_mask_proxy))
            .field("api_key", &if self.api_key.is_empty() { "<empty>" } else { "<redacted>" })
            .finish()
    }
}

fn auth_mask_proxy(raw: &str) -> String {
    match raw.rsplit_once('@') {
        Some((_, host)) => format!("***@{host}"),
        None => raw.to_string(),
    }
}

impl SmsConfig {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// 从可注入 lookup 解析；允许 API Key 暂时为空（`--probe` 不需要），真实租号前由
    /// [`Self::require_api_key`] 检查并点名应设置的环境变量。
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
        let raw_provider = get_compat("SMS_PROVIDER")
            .or_else(|| get("SMS_PROVIDER"))
            .unwrap_or_else(|| DEFAULT_SMS_PROVIDER.to_string());
        let spec = vendor_spec(&raw_provider).with_context(|| {
            format!(
                "暂不支持的接码供应商 {raw_provider:?}（当前内置：SMSBower / HeroSMS / Grizzly / SMS-Activate；新厂商请在 src/flow/sms.rs 增加适配）"
            )
        })?;
        let api_key = get_compat("SMS_API_KEY")
            .or_else(|| get("SMS_API_KEY"))
            .or_else(|| get(spec.key_env))
            .unwrap_or_default();
        let endpoint = get_compat("SMS_ENDPOINT")
            .or_else(|| get("SMS_ENDPOINT"))
            .unwrap_or_else(|| spec.default_endpoint.to_string());
        if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
            bail!("SMS_ENDPOINT 必须是 http(s) URL: {endpoint:?}");
        }
        let timeout_secs = parse_positive(
            &get,
            &["KESTREL_SMS_TIMEOUT", "SENTINEL_SMS_TIMEOUT", "SMS_TIMEOUT"],
            DEFAULT_SMS_TIMEOUT_SECS,
        )?;
        let poll_interval_secs = parse_positive(
            &get,
            &["KESTREL_SMS_POLL_INTERVAL", "SENTINEL_SMS_POLL_INTERVAL", "SMS_POLL_INTERVAL"],
            DEFAULT_SMS_POLL_SECS,
        )?;
        let attempts_raw = parse_nonnegative(
            &get,
            &["KESTREL_SMS_NUMBER_ATTEMPTS", "SENTINEL_SMS_NUMBER_ATTEMPTS", "SMS_NUMBER_ATTEMPTS"],
            DEFAULT_SMS_NUMBER_ATTEMPTS as u64,
        )?;
        let max_number_attempts = attempts_raw as usize;
        let retry_delay_secs = parse_nonnegative(
            &get,
            &["KESTREL_SMS_RETRY_DELAY", "SENTINEL_SMS_RETRY_DELAY", "SMS_RETRY_DELAY"],
            DEFAULT_SMS_RETRY_DELAY_SECS,
        )?;
        let max_sends_per_account = parse_nonnegative(
            &get,
            &["KESTREL_PHONE_MAX_SENDS", "SENTINEL_PHONE_MAX_SENDS", "PHONE_MAX_SENDS"],
            DEFAULT_PHONE_MAX_SENDS_PER_ACCOUNT as u64,
        )? as usize;
        let rate_limit_cooldown_secs = parse_nonnegative(
            &get,
            &["KESTREL_PHONE_RATE_LIMIT_COOLDOWN", "SENTINEL_PHONE_RATE_LIMIT_COOLDOWN", "PHONE_RATE_LIMIT_COOLDOWN"],
            DEFAULT_PHONE_RATE_LIMIT_COOLDOWN_SECS,
        )?;
        let preferred_raw = get_compat("SMS_PREFERRED_PREFIXES")
            .or_else(|| get("SMS_PREFERRED_PREFIXES"))
            .unwrap_or_else(|| DEFAULT_SMS_PREFERRED_PREFIXES.to_string());
        let preferred_prefixes: Vec<String> = if preferred_raw.eq_ignore_ascii_case("none") {
            Vec::new()
        } else {
            preferred_raw
                .split([',', ';', '|', ' ', '\t'])
                .map(|p| p.trim().trim_start_matches('+'))
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect()
        };
        Ok(Self {
            provider: spec.canonical.to_string(),
            protocol: spec.protocol.to_string(),
            key_env: spec.key_env.to_string(),
            api_key,
            endpoint,
            service: get_compat("SMS_SERVICE")
                .or_else(|| get("SMS_SERVICE"))
                .unwrap_or_else(|| DEFAULT_SMS_SERVICE.to_string()),
            country: get_compat("SMS_COUNTRY")
                .or_else(|| get("SMS_COUNTRY"))
                .unwrap_or_else(|| DEFAULT_SMS_COUNTRY.to_string()),
            min_price: get_compat("SMS_MIN_PRICE")
                .or_else(|| get("SMS_MIN_PRICE"))
                .unwrap_or_default(),
            max_price: get_compat("SMS_MAX_PRICE")
                .or_else(|| get("SMS_MAX_PRICE"))
                .unwrap_or_default(),
            timeout_secs,
            poll_interval_secs,
            max_number_attempts,
            retry_delay_secs,
            preferred_prefixes,
            proxy: get_compat("SMS_PROXY").or_else(|| get("SMS_PROXY")),
            max_sends_per_account,
            rate_limit_cooldown_secs,
        })
    }

    /// `SMS_COUNTRY=auto`（大小写不敏感）时用供应商实时报价自动构建轮换池。
    pub fn country_is_auto(&self) -> bool {
        self.country.trim().eq_ignore_ascii_case("auto")
    }

    /// 显式国家列表：`SMS_COUNTRY=43,78,56`（也接受空格/分号）；`auto` 返回空。
    pub fn explicit_country_list(&self) -> Vec<String> {
        self.country
            .split([',', ';', '|', ' ', '\t'])
            .map(str::trim)
            .filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("auto"))
            .map(str::to_string)
            .collect()
    }

    /// 复制配置并把当前供应商请求指向某个具体国家。
    pub fn with_country(&self, country: &str) -> Self {
        let mut next = self.clone();
        next.country = country.to_string();
        next
    }

    /// `attempt` 为已经成功租到的第几个号码（1-based）。上限 0 表示不限次数。
    pub fn attempt_allowed(&self, attempt: usize) -> bool {
        attempt >= 1 && (self.max_number_attempts == 0 || attempt <= self.max_number_attempts)
    }

    /// 国际电话前缀（可带可不带 `+`）是否命中任一优先前缀。
    pub fn prefix_is_preferred(&self, dial_prefix: &str) -> bool {
        let digits = dial_prefix.trim().trim_start_matches('+');
        !digits.is_empty()
            && self
                .preferred_prefixes
                .iter()
                .any(|preferred| digits.starts_with(preferred.as_str()))
    }

    pub fn attempts_label(&self, attempt: usize) -> String {
        if self.max_number_attempts == 0 {
            format!("#{attempt}/不限")
        } else {
            format!("{attempt}/{}", self.max_number_attempts)
        }
    }

    pub fn require_api_key(&self) -> Result<()> {
        if self.api_key.trim().is_empty() {
            bail!(
                "缺少接码 API Key：请设置 SENTINEL_SMS_API_KEY 或 SMS_API_KEY；也可用供应商专用变量 {}",
                self.key_env
            );
        }
        Ok(())
    }
}

fn parse_positive(
    get: &dyn Fn(&str) -> Option<String>,
    keys: &[&str],
    default: u64,
) -> Result<u64> {
    for key in keys {
        if let Some(raw) = get(key) {
            let n = raw
                .parse::<u64>()
                .with_context(|| format!("{key} 解析失败（需要正整数）: {raw:?}"))?;
            if n == 0 {
                bail!("{key} 必须 >= 1");
            }
            return Ok(n);
        }
    }
    Ok(default)
}

fn parse_nonnegative(
    get: &dyn Fn(&str) -> Option<String>,
    keys: &[&str],
    default: u64,
) -> Result<u64> {
    for key in keys {
        if let Some(raw) = get(key) {
            return raw
                .parse::<u64>()
                .with_context(|| format!("{key} 解析失败（需要非负整数；0 表示不限次数）: {raw:?}"));
        }
    }
    Ok(default)
}

/// 供应商实时报价里的一条「国家 × 服务」可租报价。
#[derive(Debug, Clone, PartialEq)]
pub struct SmsOffer {
    pub country: String,
    pub cost: f64,
    pub count: u64,
}

/// SMS-Activate handler 协议 `getCountries/getPrices` 返回的国家数字 ID → 国际电话前缀。
///
/// 这里列出 +25x（东非：+250..+258）与 +21x（北非：+212、+213、+216、+218）
/// 对应国家。其它国家返回 `None`，只作为非优先回退候选；id 177 实际号段与标签不一致，已从优先映射剔除。
pub fn dial_prefix_for_country(country: &str) -> Option<&'static str> {
    match country.trim() {
        "140" => Some("+250"), // Rwanda
        "71" => Some("+251"),  // Ethiopia
        "149" => Some("+252"), // Somalia
        "168" => Some("+253"), // Djibouti
        "8" => Some("+254"),   // Kenya
        "9" => Some("+255"),   // Tanzania
        "75" => Some("+256"),  // Uganda
        "119" => Some("+257"), // Burundi
        "80" => Some("+258"),  // Mozambique
        "37" => Some("+212"),  // Morocco
        "58" => Some("+213"),  // Algeria
        "89" => Some("+216"),  // Tunisia
        "102" => Some("+218"), // Libya (实测租到 +21… 号码)
        _ => None,
    }
}

/// 一次租号结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmsActivation {
    pub provider: String,
    pub activation_id: String,
    /// E.164（保留前导 `+`）。
    pub phone_number: String,
    /// 供应商在租号响应里返回的实付价（部分纯文本 `ACCESS_NUMBER` 响应可能为空串）。
    pub price: String,
    /// 下单前 `getPrices` 报价（微美元），用于无实付价时的成本估算与对账。
    pub quoted_price_micros: u64,
    pub service: String,
    pub country: String,
}

const ACTIVATION_SUB_PROVIDER_CAP: usize = 1024;
static ACTIVATION_SUB_PROVIDERS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::VecDeque<(String, String)>>,
> = std::sync::OnceLock::new();

fn activation_sub_providers(
) -> &'static std::sync::Mutex<std::collections::VecDeque<(String, String)>> {
    ACTIVATION_SUB_PROVIDERS.get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
}

/// 记录某次租号 `activation_id` 对应的子卡商 ID（有界 FIFO，容量 1024）。
pub fn remember_activation_sub_provider(activation_id: &str, sub_provider_id: &str) {
    let id = activation_id.trim();
    let sub = sub_provider_id.trim();
    if id.is_empty() || sub.is_empty() {
        return;
    }
    let mut map = activation_sub_providers()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.retain(|(k, _)| k != id);
    map.push_back((id.to_string(), sub.to_string()));
    while map.len() > ACTIVATION_SUB_PROVIDER_CAP {
        map.pop_front();
    }
}

/// 查询某次租号 `activation_id` 最近记录的子卡商 ID。
pub fn lookup_activation_sub_provider(activation_id: &str) -> Option<String> {
    let id = activation_id.trim();
    if id.is_empty() {
        return None;
    }
    let map = activation_sub_providers()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.iter().rev().find(|(k, _)| k == id).map(|(_, v)| v.clone())
}

impl SmsActivation {
    /// 实付价优先，缺失时回退到 `getPrices` 报价（微美元）。
    pub fn effective_cost_micros(&self) -> u64 {
        let actual = parse_cost_micros(&self.price);
        if actual > 0 { actual } else { self.quoted_price_micros }
    }

    /// 供 `OfferTracker` 记账使用的价格文本（优先实付价，其次报价）。
    pub fn effective_cost_text(&self) -> String {
        if parse_cost_micros(&self.price) > 0 {
            self.price.clone()
        } else if self.quoted_price_micros > 0 {
            format!("{:.6}", self.quoted_price_micros as f64 / 1_000_000.0)
        } else {
            String::new()
        }
    }

    pub fn cost_status_for(&self, action: &str) -> &'static str {
        if action == "complete" && parse_cost_micros(&self.price) > 0 {
            "settled"
        } else if self.quoted_price_micros > 0 || parse_cost_micros(&self.price) > 0 {
            "pending"
        } else {
            "unknown"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmsPoll {
    Waiting,
    Code(String),
    Cancelled,
}

impl SmsOffer {
    /// 该报价国家对应的国际电话前缀（已知映射时）；用于按成功率高的话段优先轮换。
    pub fn dial_prefix(&self) -> Option<&'static str> {
        dial_prefix_for_country(&self.country)
    }
}

/// 接码供应商协议适配接口。所有方法只做「构造请求 / 解析响应」，实际 HTTP 与等待由
/// 本模块异步函数统一完成，方便离线单测与新增厂商。
/// 内置 SMS 供应商自描述注册表：前端通过 `GET /api/providers/registry` 动态渲染。
pub fn sms_vendor_registry() -> &'static [super::registry::SmsVendorDescriptor] {
    use super::registry::{SmsVendorCapabilities, SmsVendorDescriptor, SMS_HANDLER_FIELDS};
    const REGISTRY: &[SmsVendorDescriptor] = &[
        SmsVendorDescriptor {
            id: "smsbower",
            display_name: "SMSBower",
            protocol: "sms_activate",
            default_endpoint: "https://smsbower.page/stubs/handler_api.php",
            env_key: "SMSBOWER_API_KEY",
            capabilities: SmsVendorCapabilities {
                auto_prices: true,
                balance: true,
                operator_filter: false,
                resend_sms: false,
                batch_poll: false,
                min_cancel_wait_secs: 120,
            },
            config_fields: SMS_HANDLER_FIELDS,
        },
        SmsVendorDescriptor {
            id: "herosms",
            display_name: "HeroSMS",
            protocol: "sms_activate",
            default_endpoint: "https://hero-sms.com/stubs/handler_api.php",
            env_key: "HEROSMS_API_KEY",
            capabilities: SmsVendorCapabilities {
                auto_prices: true,
                balance: true,
                operator_filter: false,
                resend_sms: false,
                batch_poll: false,
                min_cancel_wait_secs: 120,
            },
            config_fields: SMS_HANDLER_FIELDS,
        },
        SmsVendorDescriptor {
            id: "grizzly",
            display_name: "GrizzlySMS",
            protocol: "sms_activate",
            default_endpoint: "https://api.grizzlysms.com/stubs/handler_api.php",
            env_key: "GRIZZLY_API_KEY",
            capabilities: SmsVendorCapabilities {
                auto_prices: true,
                balance: true,
                operator_filter: false,
                resend_sms: false,
                batch_poll: false,
                min_cancel_wait_secs: 120,
            },
            config_fields: SMS_HANDLER_FIELDS,
        },
        SmsVendorDescriptor {
            id: "smsactivate",
            display_name: "SMS-Activate",
            protocol: "sms_activate",
            default_endpoint: "https://api.sms-activate.org/stubs/handler_api.php",
            env_key: "SMSACTIVATE_API_KEY",
            capabilities: SmsVendorCapabilities {
                auto_prices: true,
                balance: true,
                operator_filter: false,
                resend_sms: false,
                batch_poll: false,
                min_cancel_wait_secs: 120,
            },
            config_fields: SMS_HANDLER_FIELDS,
        },
    ];
    REGISTRY
}

pub fn descriptor_for_vendor(id: &str) -> Option<&'static super::registry::SmsVendorDescriptor> {
    let canonical = vendor_spec(id).map(|s| s.canonical).unwrap_or(id);
    sms_vendor_registry().iter().find(|d| d.id == canonical)
}

pub trait SmsVendor: Send + Sync {
    fn name(&self) -> &str;
    /// 返回自描述能力与动态配置字段元数据（新增供应商只需注册 Descriptor 即可被控制台识别）。
    fn descriptor(&self) -> Option<&'static super::registry::SmsVendorDescriptor> {
        descriptor_for_vendor(self.name())
    }
    /// 可选：查询账户余额（用于控制台「测连通/查余额」）。
    fn balance_spec(&self, _cfg: &SmsConfig) -> Option<RequestSpec> {
        None
    }
    /// 解析余额响应，返回数值余额。
    fn parse_balance(&self, _body: &str) -> Result<f64> {
        bail!("供应商 {} 尚未实现余额查询", self.name())
    }
    /// 可选：返回查询「某服务的全部国家报价」的只读请求；支持时才能 `SMS_COUNTRY=auto`。
    fn prices_spec(&self, _cfg: &SmsConfig) -> Option<RequestSpec> {
        None
    }
    /// 解析 [`Self::prices_spec`] 响应；不支持报价的协议返回空/报错由调用方处理。
    fn parse_offers(&self, _cfg: &SmsConfig, _body: &str) -> Result<Vec<SmsOffer>> {
        bail!("供应商 {} 尚未实现自动报价解析，请显式设置 SMS_COUNTRY 或扩展 SmsVendor", self.name())
    }
    fn acquire_spec(&self, cfg: &SmsConfig) -> RequestSpec;
    fn parse_acquire(&self, cfg: &SmsConfig, body: &str) -> Result<SmsActivation>;
    fn poll_spec(&self, cfg: &SmsConfig, activation: &SmsActivation) -> RequestSpec;
    fn parse_poll(&self, body: &str) -> Result<SmsPoll>;
    fn complete_spec(&self, cfg: &SmsConfig, activation: &SmsActivation) -> RequestSpec;
    fn complete_ok(&self, body: &str) -> bool;
    fn cancel_spec(&self, cfg: &SmsConfig, activation: &SmsActivation) -> RequestSpec;
    fn cancel_ok(&self, body: &str) -> bool;
}

/// 当前内置的 SMS-Activate handler 协议客户端（SMSBower / HeroSMS / Grizzly 等共用）。
pub struct SmsActivateVendor {
    name: &'static str,
}

impl SmsActivateVendor {
    pub fn new(name: &'static str) -> Self {
        Self { name }
    }
}

/// 为配置选出协议适配器；新厂商（非 handler 协议）在这里增加分支。
pub fn vendor_for(cfg: &SmsConfig) -> Result<Box<dyn SmsVendor>> {
    match cfg.protocol.as_str() {
        "sms_activate" => {
            let canonical = vendor_spec(&cfg.provider)
                .map(|s| s.canonical)
                .unwrap_or("smsactivate");
            Ok(Box::new(SmsActivateVendor::new(canonical)))
        }
        other => bail!("SMS 协议适配器 {other:?} 尚未实现"),
    }
}

fn build_query_url(endpoint: &str, params: &[(&str, String)]) -> String {
    let mut out = endpoint.trim().to_string();
    out.push(if out.contains('?') { '&' } else { '?' });
    for (index, (key, value)) in params.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        out.push_str(&auth::urlencode(key));
        out.push('=');
        out.push_str(&auth::urlencode(value));
    }
    out
}

fn get_spec(label: &'static str, cfg: &SmsConfig, params: &[(&str, String)]) -> RequestSpec {
    let mut all: Vec<(&str, String)> = Vec::with_capacity(params.len() + 1);
    all.push(("api_key", cfg.api_key.clone()));
    all.extend(params.iter().map(|(k, v)| (*k, v.clone())));
    RequestSpec::get(label, build_query_url(&cfg.endpoint, &all))
}

/// 归一化到 E.164（保留前导 `+`，去掉空格/连字符；`00…` 转 `+…`）。
pub fn normalize_phone_e164(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Some(rest) = raw.strip_prefix('+') {
        let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
        return if digits.is_empty() { String::new() } else { format!("+{digits}") };
    }
    if let Some(rest) = raw.strip_prefix("00") {
        let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
        return if digits.is_empty() { String::new() } else { format!("+{digits}") };
    }
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() { String::new() } else { format!("+{digits}") }
}

fn price_text(v: Option<&JsonValue>) -> String {
    match v {
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn short(body: &str, limit: usize) -> String {
    let text: String = body.trim().chars().take(limit).collect();
    if body.trim().chars().count() > limit { format!("{text}…") } else { text }
}

impl SmsVendor for SmsActivateVendor {
    fn name(&self) -> &str {
        self.name
    }

    fn balance_spec(&self, cfg: &SmsConfig) -> Option<RequestSpec> {
        Some(get_spec("sms.balance", cfg, &[("action", "getBalance".to_string())]))
    }

    fn parse_balance(&self, body: &str) -> Result<f64> {
        let text = body.trim();
        let raw = text
            .strip_prefix("ACCESS_BALANCE:")
            .with_context(|| format!("getBalance 返回异常: {}", short(text, 160)))?;
        raw.trim()
            .parse::<f64>()
            .with_context(|| format!("解析余额数值失败: {raw:?}"))
    }

    fn prices_spec(&self, cfg: &SmsConfig) -> Option<RequestSpec> {
        // SMS-Activate handler 协议族均支持 action=getPrices&service=...
        Some(get_spec(
            "sms.prices",
            cfg,
            &[("action", "getPrices".to_string()), ("service", cfg.service.clone())],
        ))
    }

    fn parse_offers(&self, cfg: &SmsConfig, body: &str) -> Result<Vec<SmsOffer>> {
        let value: JsonValue = serde_json::from_str(body.trim())
            .with_context(|| format!("getPrices 响应不是合法 JSON: {}", short(body, 180)))?;
        let root = value
            .as_object()
            .with_context(|| format!("getPrices 响应不是 JSON 对象: {}", short(body, 180)))?;
        let parse_num_f64 = |v: Option<&JsonValue>| match v {
            Some(JsonValue::Number(n)) => n.as_f64(),
            Some(JsonValue::String(s)) => s.trim().parse::<f64>().ok(),
            _ => None,
        };
        let parse_num_u64 = |v: Option<&JsonValue>| match v {
            Some(JsonValue::Number(n)) => n.as_u64(),
            Some(JsonValue::String(s)) => s.trim().parse::<u64>().ok(),
            _ => None,
        };
        let mut offers = Vec::new();
        for (country, services) in root {
            let Some(service) = services.get(&cfg.service) else {
                continue;
            };
            let cost = parse_num_f64(service.get("cost"));
            let count = parse_num_u64(service.get("count"));
            if let (Some(cost), Some(count)) = (cost, count) {
                if cost.is_finite() && cost >= 0.0 {
                    offers.push(SmsOffer { country: country.clone(), cost, count });
                }
                continue;
            }
            // 兼容 V3 风格嵌套卡商字典：{"providers": {...}} 或直接 {sub_id: {cost|price, count}}。
            let nested = service
                .get("providers")
                .and_then(|v| v.as_object())
                .or_else(|| service.as_object());
            if let Some(map) = nested {
                let mut total_count = 0u64;
                let mut min_cost: Option<f64> = None;
                for item in map.values() {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let sub_count = parse_num_u64(obj.get("count")).unwrap_or(0);
                    let sub_cost = parse_num_f64(obj.get("cost").or_else(|| obj.get("price")));
                    if sub_count > 0 {
                        if let Some(c) = sub_cost.filter(|c| c.is_finite() && *c >= 0.0) {
                            total_count = total_count.saturating_add(sub_count);
                            min_cost = Some(min_cost.map_or(c, |prev| prev.min(c)));
                        }
                    }
                }
                if let (Some(best_cost), true) = (min_cost, total_count > 0) {
                    offers.push(SmsOffer {
                        country: country.clone(),
                        cost: best_cost,
                        count: total_count,
                    });
                }
            }
        }
        if offers.is_empty() {
            bail!("getPrices 未返回服务 {} 的任何可用报价: {}", cfg.service, short(body, 180));
        }
        Ok(offers)
    }

    fn acquire_spec(&self, cfg: &SmsConfig) -> RequestSpec {
        // SMSBower/HeroSMS/Grizzly/SMS-Activate 统一使用 getNumberV2（JSON），
        // parse_acquire 同时兼容老式纯文本 ACCESS_NUMBER:id:phone 响应。
        let mut params: Vec<(&str, String)> = vec![
            ("action", "getNumberV2".to_string()),
            ("service", cfg.service.clone()),
            ("country", cfg.country.clone()),
        ];
        if !cfg.max_price.is_empty() {
            params.push(("maxPrice", cfg.max_price.clone()));
        }
        if !cfg.min_price.is_empty() {
            params.push(("minPrice", cfg.min_price.clone()));
        }
        get_spec("sms.acquire", cfg, &params)
    }

    fn parse_acquire(&self, cfg: &SmsConfig, body: &str) -> Result<SmsActivation> {
        let text = body.trim();
        let (activation_id, phone, price) = if text.starts_with('{') {
            let v: JsonValue = serde_json::from_str(text).context("getNumberV2 响应不是合法 JSON")?;
            if let Some(err) = v.get("error").or_else(|| v.get("message")) {
                if !v.get("activationId").and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty()) {
                    bail!("getNumberV2 失败: {}", short(&err.to_string(), 200));
                }
            }
            let id = v
                .get("activationId")
                .or_else(|| v.get("activation_id"))
                .or_else(|| v.get("id"))
                .and_then(|x| x.as_str().or_else(|| x.as_i64().map(|_| x.as_str().unwrap_or(""))))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            // 有些兼容厂商把 id 返回为数字：单独处理。
            let id = id.or_else(|| {
                v.get("activationId")
                    .or_else(|| v.get("activation_id"))
                    .or_else(|| v.get("id"))
                    .and_then(|x| x.as_i64())
                    .map(|n| n.to_string())
            });
            let phone_raw = v
                .get("phoneNumber")
                .or_else(|| v.get("phone"))
                .or_else(|| v.get("number"))
                .map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string()))
                .unwrap_or_default();
            let price = price_text(v.get("activationCost").or_else(|| v.get("price")));
            let Some(id) = id else {
                bail!("getNumberV2 响应缺 activationId: {}", short(text, 200));
            };
            let phone = normalize_phone_e164(&phone_raw);
            if id.is_empty() || phone.is_empty() {
                bail!("getNumberV2 响应缺 activationId/phoneNumber: {}", short(text, 200));
            }
            let sub_pid = v
                .get("provider_id")
                .or_else(|| v.get("providerId"))
                .and_then(|x| {
                    x.as_str()
                        .map(|s| s.trim().to_string())
                        .or_else(|| x.as_i64().map(|n| n.to_string()))
                        .or_else(|| x.as_u64().map(|n| n.to_string()))
                })
                .filter(|s| !s.is_empty());
            if let Some(sub) = sub_pid.as_deref() {
                remember_activation_sub_provider(&id, sub);
            }
            (id, phone, price)
        } else if let Some(rest) = text.strip_prefix("ACCESS_NUMBER:") {
            let parts: Vec<&str> = rest.splitn(3, ':').collect();
            if parts.len() < 2 || parts[0].trim().is_empty() || normalize_phone_e164(parts[1]).is_empty() {
                bail!("ACCESS_NUMBER 响应结构不符: {}", short(text, 200));
            }
            (parts[0].trim().to_string(), normalize_phone_e164(parts[1]), String::new())
        } else {
            bail!("SMS 租号失败: {}", short(text, 240));
        };
        if phone.trim().is_empty() {
            bail!("SMS 租号响应号码为空");
        }
        Ok(SmsActivation {
            provider: self.name.to_string(),
            activation_id,
            phone_number: phone,
            price,
            quoted_price_micros: 0,
            service: cfg.service.clone(),
            country: cfg.country.clone(),
        })
    }

    fn poll_spec(&self, cfg: &SmsConfig, activation: &SmsActivation) -> RequestSpec {
        get_spec(
            "sms.status",
            cfg,
            &[
                ("action", "getStatus".to_string()),
                ("id", activation.activation_id.clone()),
            ],
        )
    }

    fn parse_poll(&self, body: &str) -> Result<SmsPoll> {
        let text = body.trim();
        if let Some(code) = text.strip_prefix("STATUS_OK:") {
            let code = code.trim().trim_matches(['\'', '"']).to_string();
            if code.is_empty() {
                bail!("getStatus STATUS_OK 但验证码为空");
            }
            return Ok(SmsPoll::Code(code));
        }
        if text == "STATUS_WAIT_CODE" || text.starts_with("STATUS_WAIT_RETRY") {
            return Ok(SmsPoll::Waiting);
        }
        if text == "STATUS_CANCEL" {
            return Ok(SmsPoll::Cancelled);
        }
        bail!("getStatus 返回异常: {}", short(text, 200));
    }

    fn complete_spec(&self, cfg: &SmsConfig, activation: &SmsActivation) -> RequestSpec {
        get_spec(
            "sms.complete",
            cfg,
            &[
                ("action", "setStatus".to_string()),
                ("id", activation.activation_id.clone()),
                ("status", "6".to_string()),
            ],
        )
    }

    fn complete_ok(&self, body: &str) -> bool {
        let text = body.trim();
        text == "ACCESS_ACTIVATION" || text.starts_with("ACCESS_ACTIVATION")
    }

    fn cancel_spec(&self, cfg: &SmsConfig, activation: &SmsActivation) -> RequestSpec {
        get_spec(
            "sms.cancel",
            cfg,
            &[
                ("action", "setStatus".to_string()),
                ("id", activation.activation_id.clone()),
                ("status", "8".to_string()),
            ],
        )
    }

    fn cancel_ok(&self, body: &str) -> bool {
        body.trim() == "ACCESS_CANCEL"
    }
}

pub async fn fetch_balance(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
) -> Result<f64> {
    cfg.require_api_key()?;
    let spec = vendor
        .balance_spec(cfg)
        .with_context(|| format!("供应商 {} 不支持余额查询", vendor.name()))?;
    let resp = http.execute(&spec).await.context("SMS getBalance 请求失败")?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        bail!("SMS getBalance HTTP {}: {}", resp.status, short(body, 180));
    }
    vendor.parse_balance(body)
}

/// 自动选号第一步：实时查询供应商报价，筛选 `count > 0` 且满足价格上下限的国家，
/// 按「单价低优先 → 同价库存大优先 → 国家码」稳定排序。实际有没有号仍以随后
/// `getNumber` 为准（报价表可能滞后），轮换器会跳过 `NO_NUMBERS` 的国家。
pub async fn discover_countries(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
) -> Result<Vec<SmsOffer>> {
    let spec = vendor
        .prices_spec(cfg)
        .with_context(|| format!("供应商 {} 不支持自动国家报价；请显式设置 SMS_COUNTRY", vendor.name()))?;
    let resp = http.execute(&spec).await.context("SMS getPrices 请求失败")?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        bail!("SMS getPrices HTTP {}: {}", resp.status, short(body, 200));
    }
    let offers = vendor.parse_offers(cfg, body)?;
    let ranked = rank_offers(offers, cfg);
    if ranked.is_empty() {
        bail!(
            "getPrices 没有满足条件的国家（service={}，min_price={:?}，max_price={:?}）",
            cfg.service,
            cfg.min_price,
            cfg.max_price
        );
    }
    Ok(ranked)
}

/// 自动选国的纯策略：
/// 1. 库存 > 0、价格落在 [min,max] 内；
/// 2. 命中 `preferred_prefixes` 的高成功率号段（默认 +25x / +21x）排在最前；
/// 3. 同组内按单价升序、同价库存大优先、再按国家码稳定排序；
/// 4. 非优先国家保留在优先池之后作为回退，整池轮换直到成功或用完租号预算。
///
/// 抽成纯函数便于离线测试筛选、优先级与顺序。
pub fn rank_offers(offers: Vec<SmsOffer>, cfg: &SmsConfig) -> Vec<SmsOffer> {
    let min = cfg.min_price.trim().parse::<f64>().ok();
    let max = cfg.max_price.trim().parse::<f64>().ok();
    let mut ranked: Vec<SmsOffer> = offers
        .into_iter()
        .filter(|offer| {
            offer.count > 0
                && offer.cost.is_finite()
                && min.map_or(true, |m| offer.cost >= m - 1e-9)
                && max.map_or(true, |m| offer.cost <= m + 1e-9)
        })
        .collect();
    ranked.sort_by(|a, b| {
        let a_preferred = a.dial_prefix().map_or(false, |p| cfg.prefix_is_preferred(p));
        let b_preferred = b.dial_prefix().map_or(false, |p| cfg.prefix_is_preferred(p));
        b_preferred
            .cmp(&a_preferred) // true 在前
            .then_with(|| a.cost.total_cmp(&b.cost))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.country.cmp(&b.country))
    });
    ranked
}

/// 租一个号码（供应商明确返回错误时）——不自动重试，重试策略由编排层决定。
pub async fn acquire_number(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
) -> Result<SmsActivation> {
    cfg.require_api_key()?;
    let spec = vendor.acquire_spec(cfg);
    let resp: HttpResponse = http.execute(&spec).await.context("SMS 租号请求失败")?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        bail!("SMS 租号 HTTP {}: {}", resp.status, short(body, 240));
    }
    vendor
        .parse_acquire(cfg, body)
        .with_context(|| format!("解析 {} 租号响应失败", vendor.name()))
}

fn poll_error_is_fatal(body: &str) -> bool {
    let lower = body.trim().to_ascii_lowercase();
    lower.contains("bad_key")
        || lower.contains("bad_action")
        || lower.contains("no_activation")
        || lower.contains("bad_status")
}

/// 轮询短信验证码直到超时；返回 `Ok(None)` 表示等码超时（编排层会自动取消并换号）。
///
/// 查询途中的传输错误、HTTP 429/5xx 或临时异常响应不会中断整个绑定流程：按轮询间隔持续
/// 自动重试直到超时；只有供应商明确返回 `BAD_KEY`/`NO_ACTIVATION` 等致命业务错误或
/// `STATUS_CANCEL` 才提前返回 `Err`。
pub async fn poll_code(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
) -> Result<Option<String>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg.timeout_secs);
    let mut attempt = 0u32;
    let mut consecutive_errors = 0u32;
    loop {
        attempt += 1;
        let spec = vendor.poll_spec(cfg, activation);
        let poll_result: Result<SmsPoll> = match http.execute(&spec).await {
            Ok(resp) => {
                let body = http::body_string(&resp);
                if !resp.is_success() {
                    if poll_error_is_fatal(body) {
                        bail!("SMS getStatus HTTP {}: {}", resp.status, short(body, 200));
                    }
                    Err(anyhow::anyhow!("SMS getStatus HTTP {}: {}", resp.status, short(body, 160)))
                } else {
                    match vendor.parse_poll(body) {
                        Ok(state) => Ok(state),
                        Err(err) => {
                            if poll_error_is_fatal(body) {
                                Err(err)
                            } else {
                                Err(anyhow::anyhow!("解析 getStatus 临时异常响应失败: {err:#}"))
                            }
                        }
                    }
                }
            }
            Err(err) => Err(anyhow::anyhow!("SMS getStatus 请求失败: {err:#}")),
        };
        let state = match poll_result {
            Ok(state) => {
                consecutive_errors = 0;
                state
            }
            Err(err) => {
                if poll_error_is_fatal(&format!("{err:#}")) {
                    return Err(err);
                }
                consecutive_errors += 1;
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    warn!(
                        "[sms] 查询短信超时 {}s（其间连续 {} 次临时查询错误，最近：{}）；交给换号重试",
                        cfg.timeout_secs,
                        consecutive_errors,
                        short(&format!("{err:#}"), 180)
                    );
                    return Ok(None);
                }
                warn!(
                    "[sms] getStatus 临时失败（连续第 {} 次，继续自动重试，下限 {}s）：{}",
                    consecutive_errors,
                    cfg.poll_interval_secs,
                    short(&format!("{err:#}"), 200)
                );
                let wait = Duration::from_secs(cfg.poll_interval_secs).min(deadline - now);
                tokio::time::sleep(wait).await;
                continue;
            }
        };
        match state {
            SmsPoll::Code(code) => {
                info!("[sms] 收到短信验证码（{}，第 {attempt} 次轮询）", mask_phone(&activation.phone_number));
                return Ok(Some(code));
            }
            SmsPoll::Cancelled => bail!("SMS 租号被供应商取消（activation_id={}）", activation.activation_id),
            SmsPoll::Waiting => {}
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            debug!("[sms] 等待短信超时 {}s（activation_id={}）", cfg.timeout_secs, activation.activation_id);
            return Ok(None);
        }
        let remaining = deadline - now;
        let wait = Duration::from_secs(cfg.poll_interval_secs).min(remaining);
        tokio::time::sleep(wait).await;
    }
}

/// 收到码并校验/使用后，通知供应商完成订单（`setStatus(6)`）；失败则尝试取消。
pub async fn complete_rental(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
) -> bool {
    let spec = vendor.complete_spec(cfg, activation);
    match http.execute(&spec).await {
        Ok(resp) => {
            let body = http::body_string(&resp);
            if resp.is_success() && vendor.complete_ok(body) {
                info!("[sms] 订单已完成（complete ok, id={}）", activation.activation_id);
                return true;
            }
            warn!(
                "[sms] 订单完成未被确认（HTTP {}，响应 {}），尝试取消释放",
                resp.status,
                short(body, 120)
            );
        }
        Err(err) => warn!("[sms] 完成订单请求失败: {err:#}；尝试取消释放"),
    }
    let _ = cancel_rental(http, cfg, vendor, activation).await;
    false
}

/// 解析 `EARLY_CANCEL_DENIED` / `CANNOT_BEFORE_2_MIN` 等提前取消拒绝响应，返回建议等待秒数。
pub fn parse_early_cancel_secs(body: &str) -> Option<u64> {
    let upper = body.trim().to_ascii_uppercase();
    if upper.contains("CANNOT_BEFORE_2_MIN") {
        return Some(120);
    }
    if !upper.contains("EARLY_CANCEL_DENIED") {
        return None;
    }
    let secs = upper
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(60);
    Some(secs.clamp(5, 300))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelResult {
    Confirmed(String),
    CodeArrived(String),
    EarlyCancelDeferred { wait_secs: u64, detail: String },
    Unconfirmed(String),
}

async fn check_status_once(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
) -> Result<SmsPoll> {
    let spec = vendor.poll_spec(cfg, activation);
    let resp = http.execute(&spec).await.context("cancel 复核 getStatus 传输失败")?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        bail!("getStatus HTTP {}: {}", resp.status, short(body, 180));
    }
    vendor.parse_poll(body)
}

/// 取消前先查 `getStatus`（救回晚到码 / 识别已取消）；遭遇 `EARLY_CANCEL_DENIED` 返回建议等待秒数；
/// 遭遇 `BAD_STATUS` 等拒绝时再查一次 `getStatus` 区分晚到码与已取消。
pub async fn cancel_rental_checked(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
) -> CancelResult {
    match check_status_once(http, cfg, vendor, activation).await {
        Ok(SmsPoll::Code(code)) => {
            info!("[sms] 取消前复核发现已到码（id={}），跳过取消以救回/如实结算", activation.activation_id);
            return CancelResult::CodeArrived(code);
        }
        Ok(SmsPoll::Cancelled) => {
            info!("[sms] 取消前复核显示已取消（id={}）", activation.activation_id);
            return CancelResult::Confirmed("getStatus=STATUS_CANCEL（已取消）".to_string());
        }
        Ok(SmsPoll::Waiting) => {}
        Err(err) => debug!("[sms] 取消前 getStatus 复核失败（继续尝试取消）: {err:#}"),
    }

    let spec = vendor.cancel_spec(cfg, activation);
    let detail = match http.execute(&spec).await {
        Ok(resp) => {
            let body = http::body_string(&resp);
            if resp.is_success() && vendor.cancel_ok(body) {
                info!("[sms] 已取消释放号码（id={}）", activation.activation_id);
                return CancelResult::Confirmed(format!("cancel(setStatus8) confirmed: {}", short(body, 120)));
            }
            if let Some(wait_secs) = parse_early_cancel_secs(body) {
                let msg = format!("cancel(setStatus8) HTTP {}: {}", resp.status, short(body, 120));
                warn!("[sms] 提前取消被拒绝（id={}，建议 {}s 后重试）：{}", activation.activation_id, wait_secs, short(body, 120));
                return CancelResult::EarlyCancelDeferred { wait_secs, detail: msg };
            }
            let msg = format!("cancel(setStatus8) HTTP {}: {}", resp.status, short(body, 120));
            warn!("[sms] 取消未被确认（id={}，{msg}），二次复核 getStatus", activation.activation_id);
            msg
        }
        Err(err) => {
            let msg = format!("cancel(setStatus8) 传输失败: {err:#}");
            warn!("[sms] {msg}");
            return CancelResult::Unconfirmed(msg);
        }
    };

    match check_status_once(http, cfg, vendor, activation).await {
        Ok(SmsPoll::Code(code)) => {
            info!("[sms] 取消被拒后复核发现晚到码（id={}）", activation.activation_id);
            CancelResult::CodeArrived(code)
        }
        Ok(SmsPoll::Cancelled) => {
            info!("[sms] 取消被拒后复核已取消（id={}）", activation.activation_id);
            CancelResult::Confirmed(format!("{detail}; getStatus=STATUS_CANCEL → 已取消"))
        }
        Ok(SmsPoll::Waiting) => CancelResult::Unconfirmed(format!("{detail}; getStatus=等待中，仍应取消")),
        Err(err) => CancelResult::Unconfirmed(format!("{detail}; 状态复核失败: {err:#}")),
    }
}

/// 明确失败/超时后释放号码（`setStatus(8)`），避免供应商继续计费。
pub async fn cancel_rental(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    activation: &SmsActivation,
) -> bool {
    matches!(cancel_rental_checked(http, cfg, vendor, activation).await, CancelResult::Confirmed(_))
}

/// 日志/终端展示用：保留国家码首位与末 4 位，例如 `+233****1234`。
pub fn mask_phone(phone: &str) -> String {
    let digits: Vec<char> = phone.chars().filter(|c| c.is_ascii_digit()).collect();
    let prefix = if phone.trim_start().starts_with('+') { "+" } else { "" };
    if digits.len() <= 5 {
        return format!("{prefix}{}****", digits.iter().collect::<String>());
    }
    let head: String = digits.iter().take(2).collect();
    let tail: String = digits.iter().skip(digits.len() - 4).collect();
    format!("{prefix}{head}****{tail}")
}

// ─────────────────────── 在线选号评分 + 动态早止损 ───────────────────────

/// 早取消止损的安全下限（秒）：样本充足时也不低于此窗口，避免误杀正常投递的短信。
pub const MIN_EARLY_CANCEL_SECS: u64 = 60;
/// 至少积累多少次真实到码样本后才启用动态早止损。
pub const EARLY_CANCEL_MIN_SAMPLES: u64 = 5;
/// 连续多少次成功发码却超时后，将该 `(provider, country)` 暂冷。
pub const OFFER_TIMEOUT_COOLDOWN_THRESHOLD: u32 = 5;
/// 连续超时触发的临时冷却秒数（10 分钟）。
pub const OFFER_TIMEOUT_COOLDOWN_SECS: u64 = 600;
/// 连续多少次收码后 OpenAI 校验判号不可用（如 `phone_suspended`）触发冷却。
pub const OFFER_VALIDATE_REJECT_COOLDOWN_THRESHOLD: u32 = 3;
/// 按收码后失败率触发冷却所需的最小到码样本数。
pub const OFFER_VALIDATE_REJECT_MIN_SAMPLES: u64 = 3;
/// 收码后失败率达到该阈值（50%）且满足最小样本数时自动冷却。
pub const OFFER_VALIDATE_REJECT_RATE_THRESHOLD: f64 = 0.5;
/// 高校验失败率/连续被拒触发的临时冷却秒数（30 分钟）。
pub const OFFER_VALIDATE_REJECT_COOLDOWN_SECS: u64 = 1800;
const EWMA_ALPHA: f64 = 0.3;

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_cost_micros(raw: &str) -> u64 {
    raw.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| (v * 1_000_000.0).round() as u64)
        .unwrap_or(0)
}

/// 单个 `(provider, country)` 的运行期统计，可与 SQLite `sms_offer_stats` 双向同步。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OfferStats {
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

impl OfferStats {
    pub fn from_row(row: &super::store::SmsOfferStatRow) -> Self {
        Self {
            attempts: row.attempts,
            sent_ok: row.sent_ok,
            codes_received: row.codes_received,
            timeouts: row.timeouts,
            number_rejected: row.number_rejected,
            validate_rejected: row.validate_rejected,
            consecutive_validate_rejected: row.consecutive_validate_rejected,
            ewma_wait_secs: row.ewma_wait_secs,
            total_spend_micros: row.total_spend_micros,
            consecutive_timeouts: row.consecutive_timeouts,
            cooldown_until_secs: row.cooldown_until_secs,
        }
    }

    pub fn to_row(&self, provider: &str, country: &str) -> super::store::SmsOfferStatRow {
        super::store::SmsOfferStatRow {
            provider: provider.to_string(),
            country: country.to_string(),
            attempts: self.attempts,
            sent_ok: self.sent_ok,
            codes_received: self.codes_received,
            timeouts: self.timeouts,
            number_rejected: self.number_rejected,
            validate_rejected: self.validate_rejected,
            consecutive_validate_rejected: self.consecutive_validate_rejected,
            ewma_wait_secs: self.ewma_wait_secs,
            total_spend_micros: self.total_spend_micros,
            consecutive_timeouts: self.consecutive_timeouts,
            cooldown_until_secs: self.cooldown_until_secs,
        }
    }

    pub fn is_cooling(&self, now_secs: u64) -> bool {
        self.cooldown_until_secs > now_secs
    }

    pub fn validate_reject_cooldown_triggered(&self) -> bool {
        self.consecutive_validate_rejected >= OFFER_VALIDATE_REJECT_COOLDOWN_THRESHOLD
            || (self.codes_received >= OFFER_VALIDATE_REJECT_MIN_SAMPLES
                && (self.validate_rejected as f64 / self.codes_received as f64)
                    >= OFFER_VALIDATE_REJECT_RATE_THRESHOLD)
    }

    /// 拉普拉斯平滑到码率：未测试国家默认先验 1/4 = 0.25，样本越多越贴近真实命中率。
    pub fn smoothed_arrival_rate(&self) -> f64 {
        (self.codes_received as f64 + 1.0) / (self.sent_ok as f64 + 4.0)
    }

    /// 扣除收码后被 OpenAI 拒绝（如 `phone_suspended`）的“可用到码率”，选号排序以它为准。
    pub fn smoothed_usable_rate(&self) -> f64 {
        let usable = self.codes_received.saturating_sub(self.validate_rejected);
        (usable as f64 + 1.0) / (self.sent_ok as f64 + 4.0)
    }

    /// 动态早取消止损窗口：仅当 `codes_received >= EARLY_CANCEL_MIN_SAMPLES` 且已有 EWMA
    /// 到码耗时时，将等待上限收敛到 `max(MIN_EARLY_CANCEL_SECS, ceil(ewma * 2.5))`（不超配置上限）。
    pub fn effective_poll_timeout_secs(&self, configured_timeout_secs: u64) -> u64 {
        if self.codes_received < EARLY_CANCEL_MIN_SAMPLES {
            return configured_timeout_secs;
        }
        let Some(ewma) = self.ewma_wait_secs.filter(|v| v.is_finite() && *v > 0.0) else {
            return configured_timeout_secs;
        };
        let cap = (ewma * 2.5).ceil() as u64;
        let floor = MIN_EARLY_CANCEL_SECS.min(configured_timeout_secs);
        cap.clamp(floor, configured_timeout_secs)
    }
}

/// 返回前端展示的接码候选评分投影。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OfferStatView {
    pub provider: String,
    pub country: String,
    pub attempts: u64,
    pub sent_ok: u64,
    pub codes_received: u64,
    pub timeouts: u64,
    pub number_rejected: u64,
    pub validate_rejected: u64,
    pub consecutive_validate_rejected: u32,
    pub smoothed_arrival_rate: f64,
    pub smoothed_usable_rate: f64,
    pub ewma_wait_secs: Option<f64>,
    pub effective_timeout_secs: u64,
    pub total_spend_micros: u64,
    pub consecutive_timeouts: u32,
    pub cooldown_remaining_secs: u64,
}

impl OfferTracker {
    pub fn list_all(&self, configured_timeout_secs: u64, now_secs: u64) -> Vec<OfferStatView> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<OfferStatView> = map
            .iter()
            .map(|((provider, country), st)| OfferStatView {
                provider: provider.clone(),
                country: country.clone(),
                attempts: st.attempts,
                sent_ok: st.sent_ok,
                codes_received: st.codes_received,
                timeouts: st.timeouts,
                number_rejected: st.number_rejected,
                validate_rejected: st.validate_rejected,
                consecutive_validate_rejected: st.consecutive_validate_rejected,
                smoothed_arrival_rate: st.smoothed_arrival_rate(),
                smoothed_usable_rate: st.smoothed_usable_rate(),
                ewma_wait_secs: st.ewma_wait_secs,
                effective_timeout_secs: st.effective_poll_timeout_secs(configured_timeout_secs),
                total_spend_micros: st.total_spend_micros,
                consecutive_timeouts: st.consecutive_timeouts,
                cooldown_remaining_secs: st.cooldown_until_secs.saturating_sub(now_secs),
            })
            .collect();
        out.sort_by(|a, b| {
            a.provider
                .cmp(&b.provider)
                .then_with(|| b.smoothed_usable_rate.total_cmp(&a.smoothed_usable_rate))
                .then_with(|| a.country.cmp(&b.country))
        });
        out
    }

    pub fn clear_cooldown(&self, provider: Option<&str>, country: Option<&str>) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let p_filter = provider.map(str::trim).filter(|s| !s.is_empty());
        let c_filter = country.map(str::trim).filter(|s| !s.is_empty());
        let mut cleared = 0usize;
        for ((p, c), st) in map.iter_mut() {
            let match_p = p_filter.map_or(true, |f| p == f);
            let match_c = c_filter.map_or(true, |f| c == f);
            if match_p && match_c {
                st.cooldown_until_secs = 0;
                st.consecutive_timeouts = 0;
                st.consecutive_validate_rejected = 0;
                cleared += 1;
            }
        }
        cleared
    }
}

/// 子卡商连续失败多少次后进入 24 小时冷却。
pub const SUB_PROVIDER_COOLDOWN_THRESHOLD: u32 = 5;
/// 子卡商自动冷却时长（24 小时）。
pub const SUB_PROVIDER_COOLDOWN_SECS: u64 = 24 * 3600;

/// 并发安全的接码候选评分器（内存态 + 可选 SQLite 持久化）。
#[derive(Clone, Default)]
pub struct OfferTracker {
    inner: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<(String, String), OfferStats>>>,
    sub_provider_cooldowns: std::sync::Arc<
        std::sync::Mutex<std::collections::HashMap<(String, String, String), (u32, u64)>>,
    >,
}

impl OfferTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_from_store(store: &super::store::Store) -> Result<Self> {
        let tracker = Self::new();
        let rows = store.load_sms_offer_stats()?;
        if !rows.is_empty() {
            let mut map = tracker.inner.lock().unwrap_or_else(|e| e.into_inner());
            for row in rows {
                map.insert(
                    (row.provider.clone(), row.country.clone()),
                    OfferStats::from_row(&row),
                );
            }
        }
        Ok(tracker)
    }

    pub fn snapshot(&self, provider: &str, country: &str) -> OfferStats {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&(provider.to_string(), country.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn effective_timeout_secs(&self, provider: &str, country: &str, configured: u64) -> u64 {
        self.snapshot(provider, country)
            .effective_poll_timeout_secs(configured)
    }

    pub fn record_send_rejected(&self, provider: &str, country: &str) -> OfferStats {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry((provider.to_string(), country.to_string()))
            .or_default();
        entry.attempts += 1;
        entry.number_rejected += 1;
        entry.clone()
    }

    pub fn record_timeout(
        &self,
        provider: &str,
        country: &str,
        cost_text: &str,
        now_secs: u64,
    ) -> OfferStats {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry((provider.to_string(), country.to_string()))
            .or_default();
        entry.attempts += 1;
        entry.sent_ok += 1;
        entry.timeouts += 1;
        entry.consecutive_timeouts = entry.consecutive_timeouts.saturating_add(1);
        entry.total_spend_micros = entry
            .total_spend_micros
            .saturating_add(parse_cost_micros(cost_text));
        if entry.consecutive_timeouts >= OFFER_TIMEOUT_COOLDOWN_THRESHOLD {
            entry.cooldown_until_secs = now_secs.saturating_add(OFFER_TIMEOUT_COOLDOWN_SECS);
        }
        entry.clone()
    }

    pub fn record_code_received(
        &self,
        provider: &str,
        country: &str,
        waited_secs: f64,
        cost_text: &str,
    ) -> OfferStats {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry((provider.to_string(), country.to_string()))
            .or_default();
        entry.attempts += 1;
        entry.sent_ok += 1;
        entry.codes_received += 1;
        entry.consecutive_timeouts = 0;
        // 若该国家正因收码后校验失败（如 phone_suspended）处于冷却期，仅到码不解除冷却。
        if !entry.validate_reject_cooldown_triggered() {
            entry.cooldown_until_secs = 0;
        }
        entry.total_spend_micros = entry
            .total_spend_micros
            .saturating_add(parse_cost_micros(cost_text));
        if waited_secs.is_finite() && waited_secs > 0.0 {
            entry.ewma_wait_secs = Some(match entry.ewma_wait_secs {
                Some(prev) => prev * (1.0 - EWMA_ALPHA) + waited_secs * EWMA_ALPHA,
                None => waited_secs,
            });
        }
        entry.clone()
    }

    pub fn record_validate_ok(&self, provider: &str, country: &str) -> OfferStats {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry((provider.to_string(), country.to_string()))
            .or_default();
        entry.consecutive_validate_rejected = 0;
        if !entry.validate_reject_cooldown_triggered()
            && entry.consecutive_timeouts < OFFER_TIMEOUT_COOLDOWN_THRESHOLD
        {
            entry.cooldown_until_secs = 0;
        }
        entry.clone()
    }

    pub fn record_validate_rejected(
        &self,
        provider: &str,
        country: &str,
        now_secs: u64,
    ) -> OfferStats {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry((provider.to_string(), country.to_string()))
            .or_default();
        entry.validate_rejected += 1;
        entry.consecutive_validate_rejected = entry.consecutive_validate_rejected.saturating_add(1);
        if entry.validate_reject_cooldown_triggered() {
            let until = now_secs.saturating_add(OFFER_VALIDATE_REJECT_COOLDOWN_SECS);
            entry.cooldown_until_secs = entry.cooldown_until_secs.max(until);
        }
        entry.clone()
    }

    pub fn rank_offers(&self, offers: Vec<SmsOffer>, cfg: &SmsConfig, now_secs: u64) -> Vec<SmsOffer> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        rank_offers_with_stats(offers, cfg, &map, now_secs)
    }

    /// 记录子卡商单次结果：成功清零；连续失败 `>= 5` 次且未在冷却期时进入 24h 冷却并返回 `true`。
    pub fn record_sub_provider_outcome(
        &self,
        provider: &str,
        country: &str,
        sub_provider_id: &str,
        ok: bool,
        now_secs: u64,
    ) -> bool {
        let p = provider.trim();
        let c = country.trim();
        let s = sub_provider_id.trim();
        if p.is_empty() || c.is_empty() || s.is_empty() {
            return false;
        }
        let key = (p.to_string(), c.to_string(), s.to_string());
        let mut map = self
            .sub_provider_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if ok {
            map.remove(&key);
            return false;
        }
        let entry = map.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= SUB_PROVIDER_COOLDOWN_THRESHOLD && entry.1 <= now_secs {
            entry.1 = now_secs.saturating_add(SUB_PROVIDER_COOLDOWN_SECS);
            return true;
        }
        false
    }

    /// 判断指定 `(provider, country, sub_provider_id)` 当前是否处于冷却期。
    pub fn is_sub_provider_cooled(
        &self,
        provider: &str,
        country: &str,
        sub_provider_id: &str,
        now_secs: u64,
    ) -> bool {
        let key = (
            provider.trim().to_string(),
            country.trim().to_string(),
            sub_provider_id.trim().to_string(),
        );
        let map = self
            .sub_provider_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(&key).is_some_and(|&(_, until)| until > now_secs)
    }

    /// 返回指定 `(provider, country)` 下所有当前处于冷却期的子卡商 ID（已排序）。
    pub fn cooled_sub_providers(&self, provider: &str, country: &str, now_secs: u64) -> Vec<String> {
        let p = provider.trim();
        let c = country.trim();
        let map = self
            .sub_provider_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = map
            .iter()
            .filter_map(|((mp, mc, ms), &(_, until))| {
                (mp == p && mc == c && until > now_secs).then(|| ms.clone())
            })
            .collect();
        out.sort();
        out
    }

    /// 针对 V3 嵌套卡商 JSON 剔除已冷却子卡商并重新聚合各国库存与最低单价；
    /// 传统平铺 `{cost, count}` 结构或非对象/非法 JSON 原样保留。
    pub fn filter_offers_by_sub_provider(
        &self,
        vendor: &str,
        body: &str,
        service: &str,
        base_offers: Vec<SmsOffer>,
        now_secs: u64,
    ) -> Vec<SmsOffer> {
        let Ok(value) = serde_json::from_str::<JsonValue>(body.trim()) else {
            return base_offers;
        };
        let Some(root) = value.as_object() else {
            return base_offers;
        };
        let parse_num_f64 = |v: Option<&JsonValue>| match v {
            Some(JsonValue::Number(n)) => n.as_f64(),
            Some(JsonValue::String(s)) => s.trim().parse::<f64>().ok(),
            _ => None,
        };
        let parse_num_u64 = |v: Option<&JsonValue>| match v {
            Some(JsonValue::Number(n)) => n.as_u64(),
            Some(JsonValue::String(s)) => s.trim().parse::<u64>().ok(),
            _ => None,
        };
        let mut out = Vec::with_capacity(base_offers.len());
        for offer in base_offers {
            let Some(svc_node) = root.get(&offer.country).and_then(|s| s.get(service)) else {
                out.push(offer);
                continue;
            };
            if parse_num_f64(svc_node.get("cost")).is_some()
                && parse_num_u64(svc_node.get("count")).is_some()
            {
                out.push(offer);
                continue;
            }
            let nested = svc_node
                .get("providers")
                .and_then(|v| v.as_object())
                .or_else(|| svc_node.as_object());
            let Some(map) = nested else {
                out.push(offer);
                continue;
            };
            let mut total_count = 0u64;
            let mut min_cost: Option<f64> = None;
            for (sub_id, item) in map {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                if self.is_sub_provider_cooled(vendor, &offer.country, sub_id, now_secs) {
                    continue;
                }
                let sub_count = parse_num_u64(obj.get("count")).unwrap_or(0);
                let sub_cost = parse_num_f64(obj.get("cost").or_else(|| obj.get("price")));
                if sub_count > 0 {
                    if let Some(c) = sub_cost.filter(|c| c.is_finite() && *c >= 0.0) {
                        total_count = total_count.saturating_add(sub_count);
                        min_cost = Some(min_cost.map_or(c, |prev| prev.min(c)));
                    }
                }
            }
            if let (Some(best_cost), true) = (min_cost, total_count > 0) {
                out.push(SmsOffer {
                    country: offer.country,
                    cost: best_cost,
                    count: total_count,
                });
            }
        }
        out
    }
}

/// 数据驱动的候选排序（纯函数，便于离线单测）：
/// * 冷却中的国家降级到列表末尾（全员冷却时仍保留回退能力）；
/// * 活跃候选按 `平滑到码率 × 延迟系数 × 优先前缀加成 / 价格系数` 降序排列。
pub fn rank_offers_with_stats(
    offers: Vec<SmsOffer>,
    cfg: &SmsConfig,
    stats: &std::collections::HashMap<(String, String), OfferStats>,
    now_secs: u64,
) -> Vec<SmsOffer> {
    let min = cfg.min_price.trim().parse::<f64>().ok();
    let max = cfg.max_price.trim().parse::<f64>().ok();
    let mut ranked: Vec<SmsOffer> = offers
        .into_iter()
        .filter(|offer| {
            offer.count > 0
                && offer.cost.is_finite()
                && min.map_or(true, |m| offer.cost >= m - 1e-9)
                && max.map_or(true, |m| offer.cost <= m + 1e-9)
        })
        .collect();

    let score_of = |offer: &SmsOffer| -> (bool, f64) {
        let key = (cfg.provider.clone(), offer.country.clone());
        let st = stats.get(&key);
        let cooling = st.map_or(false, |s| s.is_cooling(now_secs));
        let rate = st.map_or(0.25, OfferStats::smoothed_usable_rate);
        let latency_factor = match st.and_then(|s| s.ewma_wait_secs) {
            Some(secs) if secs.is_finite() && secs > 0.0 => 1.0 / (1.0 + secs / 120.0),
            _ => 0.85,
        };
        let prefix_boost = if offer.dial_prefix().map_or(false, |p| cfg.prefix_is_preferred(p)) {
            1.15
        } else {
            1.0
        };
        let send_factor = match st {
            // 连续多次发码全部被 OpenAI 拒号（0 通过）：压低评分避免挤占 Top-N
            Some(s) if s.attempts >= 8 && s.sent_ok == 0 => {
                4.0 / (s.number_rejected as f64 + 4.0)
            }
            // 样本充足后温和纳入发码通过率（下限 0.5），区分高拒号与健康国家
            Some(s) if s.attempts >= 12 => {
                let pass = (s.sent_ok as f64 + 2.0) / (s.attempts as f64 + 2.0);
                0.5 + 0.5 * pass
            }
            _ => 1.0,
        };
        let cost_factor = 1.0 + offer.cost.max(0.0) * 5.0;
        let score = (rate * latency_factor * prefix_boost * send_factor) / cost_factor;
        (cooling, score)
    };

    ranked.sort_by(|a, b| {
        let (a_cool, a_score) = score_of(a);
        let (b_cool, b_score) = score_of(b);
        a_cool
            .cmp(&b_cool)
            .then_with(|| b_score.total_cmp(&a_score))
            .then_with(|| a.cost.total_cmp(&b.cost))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.country.cmp(&b.country))
    });
    ranked
}

pub async fn discover_countries_with_stats(
    http: &http::Client,
    cfg: &SmsConfig,
    vendor: &dyn SmsVendor,
    tracker: &OfferTracker,
) -> Result<Vec<SmsOffer>> {
    let spec = vendor
        .prices_spec(cfg)
        .with_context(|| format!("供应商 {} 不支持自动国家报价；请显式设置 SMS_COUNTRY", vendor.name()))?;
    let resp = http.execute(&spec).await.context("SMS getPrices 请求失败")?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        bail!("SMS getPrices HTTP {}: {}", resp.status, short(body, 200));
    }
    let offers = vendor.parse_offers(cfg, body)?;
    let now_secs = unix_now_secs();
    let offers =
        tracker.filter_offers_by_sub_provider(vendor.name(), body, &cfg.service, offers, now_secs);
    let ranked = tracker.rank_offers(offers, cfg, now_secs);
    if ranked.is_empty() {
        bail!(
            "getPrices 没有满足条件的国家（service={}，min_price={:?}，max_price={:?}）",
            cfg.service,
            cfg.min_price,
            cfg.max_price
        );
    }
    Ok(ranked)
}

// ─────────────────────── 集中式多路复用 SMS Poller ───────────────────────

/// 非线性轮询间隔曲线：前 10s 稳妥等待运营商投递，10–60s 高峰期密查，超过 60s 适度退避。
pub fn adaptive_poll_interval_secs(elapsed_secs: u64, base_interval_secs: u64) -> u64 {
    let base = base_interval_secs.max(1);
    if elapsed_secs < 10 {
        base.max(3)
    } else if elapsed_secs <= 60 {
        base
    } else {
        (base.saturating_mul(2)).min(15).max(base)
    }
}

struct PollJob {
    provider_key: String,
    http: std::sync::Arc<http::Client>,
    spec: RequestSpec,
    vendor: std::sync::Arc<dyn SmsVendor>,
    started_at: tokio::time::Instant,
    deadline: tokio::time::Instant,
    next_poll_at: tokio::time::Instant,
    base_interval_secs: u64,
    attempt: u32,
    consecutive_errors: u32,
    reply: tokio::sync::oneshot::Sender<Result<Option<String>>>,
}

struct ScheduledPoll {
    due: tokio::time::Instant,
    seq: u64,
    job: PollJob,
}

impl PartialEq for ScheduledPoll {
    fn eq(&self, other: &Self) -> bool {
        self.due == other.due && self.seq == other.seq
    }
}

impl Eq for ScheduledPoll {}

impl PartialOrd for ScheduledPoll {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledPoll {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.due.cmp(&other.due).then_with(|| self.seq.cmp(&other.seq))
    }
}

struct PollOutcome {
    job: PollJob,
    result: Result<SmsPoll>,
}

/// 集中式多路复用 SMS 轮询器：
/// * 单一最小堆调度所有在途等码订单（替代 N 个独立 sleep 轮询循环）；
/// * 按 provider 控制最小请求间隔（避免高并发打爆供应商 QPS / 429）；
/// * HTTP 轮询并发通过 `Semaphore` 上限隔离，慢响应绝不卡住定时器；
/// * 收到码立即经 `oneshot` 零延迟唤醒等待方；等待方 drop 后自动丢弃不再发请求。
#[derive(Clone)]
pub struct SmsPoller {
    tx: tokio::sync::mpsc::UnboundedSender<PollJob>,
    provider_limits: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, Duration>>>,
    provider_sems: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Semaphore>>>>,
    queue_depths: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, usize>>>,
}

impl SmsPoller {
    pub fn new(min_provider_spacing: Duration, max_in_flight: usize) -> Self {
        let (tx, mut new_rx) = tokio::sync::mpsc::unbounded_channel::<PollJob>();
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel::<PollOutcome>();
        let default_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(max_in_flight.max(1)));
        let provider_limits: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, Duration>>> =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
        let provider_sems: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Semaphore>>>> =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
        let queue_depths: std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, usize>>> =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));

        let limits_loop = std::sync::Arc::clone(&provider_limits);
        let sems_loop = std::sync::Arc::clone(&provider_sems);
        let depths_loop = std::sync::Arc::clone(&queue_depths);
        let dec_depth = |depths: &std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, usize>>>, key: &str| {
            let mut map = depths.write().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = map.get_mut(key) {
                if *count <= 1 {
                    map.remove(key);
                } else {
                    *count -= 1;
                }
            }
        };

        tokio::spawn(async move {
            let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<ScheduledPoll>> =
                std::collections::BinaryHeap::new();
            let mut next_provider_at: std::collections::HashMap<String, tokio::time::Instant> =
                std::collections::HashMap::new();
            let mut seq = 0u64;
            let mut in_flight = 0usize;
            let mut input_closed = false;

            loop {
                while let Some(top) = heap.peek() {
                    if top.0.job.reply.is_closed() {
                        if let Some(std::cmp::Reverse(dropped)) = heap.pop() {
                            dec_depth(&depths_loop, &dropped.job.provider_key);
                        }
                    } else {
                        break;
                    }
                }
                let next_due = heap.peek().map(|item| item.0.due);
                if heap.is_empty() && in_flight == 0 && input_closed {
                    break;
                }
                tokio::select! {
                    maybe_job = new_rx.recv(), if !input_closed => {
                        match maybe_job {
                            Some(job) => {
                                {
                                    let mut map = depths_loop.write().unwrap_or_else(|e| e.into_inner());
                                    *map.entry(job.provider_key.clone()).or_insert(0) += 1;
                                }
                                seq = seq.wrapping_add(1);
                                let due = job.next_poll_at;
                                heap.push(std::cmp::Reverse(ScheduledPoll { due, seq, job }));
                            }
                            None => input_closed = true,
                        }
                    }
                    maybe_done = done_rx.recv() => {
                        let Some(outcome) = maybe_done else { continue };
                        in_flight = in_flight.saturating_sub(1);
                        let mut job = outcome.job;
                        if job.reply.is_closed() {
                            dec_depth(&depths_loop, &job.provider_key);
                            continue;
                        }
                        match outcome.result {
                            Ok(SmsPoll::Code(code)) => {
                                dec_depth(&depths_loop, &job.provider_key);
                                let _ = job.reply.send(Ok(Some(code)));
                            }
                            Ok(SmsPoll::Cancelled) => {
                                dec_depth(&depths_loop, &job.provider_key);
                                let _ = job.reply.send(Err(anyhow::anyhow!("SMS 租号被供应商取消")));
                            }
                            Ok(SmsPoll::Waiting) => {
                                job.consecutive_errors = 0;
                                let now = tokio::time::Instant::now();
                                if now >= job.deadline {
                                    dec_depth(&depths_loop, &job.provider_key);
                                    let _ = job.reply.send(Ok(None));
                                } else {
                                    let elapsed = now.saturating_duration_since(job.started_at).as_secs();
                                    let wait = Duration::from_secs(adaptive_poll_interval_secs(elapsed, job.base_interval_secs));
                                    job.next_poll_at = (now + wait).min(job.deadline);
                                    seq = seq.wrapping_add(1);
                                    let due = job.next_poll_at;
                                    heap.push(std::cmp::Reverse(ScheduledPoll { due, seq, job }));
                                }
                            }
                            Err(err) => {
                                if poll_error_is_fatal(&format!("{err:#}")) {
                                    dec_depth(&depths_loop, &job.provider_key);
                                    let _ = job.reply.send(Err(err));
                                } else {
                                    job.consecutive_errors += 1;
                                    let now = tokio::time::Instant::now();
                                    if now >= job.deadline {
                                        dec_depth(&depths_loop, &job.provider_key);
                                        let _ = job.reply.send(Ok(None));
                                    } else {
                                        let wait = Duration::from_secs(job.base_interval_secs.max(1));
                                        job.next_poll_at = (now + wait).min(job.deadline);
                                        seq = seq.wrapping_add(1);
                                        let due = job.next_poll_at;
                                        heap.push(std::cmp::Reverse(ScheduledPoll { due, seq, job }));
                                    }
                                }
                            }
                        }
                    }
                    _ = async {
                        if let Some(due) = next_due {
                            tokio::time::sleep_until(due).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if next_due.is_some() => {
                        let Some(std::cmp::Reverse(mut item)) = heap.pop() else { continue };
                        if item.job.reply.is_closed() {
                            dec_depth(&depths_loop, &item.job.provider_key);
                            continue;
                        }
                        let now = tokio::time::Instant::now();
                        if now >= item.job.deadline {
                            dec_depth(&depths_loop, &item.job.provider_key);
                            let _ = item.job.reply.send(Ok(None));
                            continue;
                        }
                        let spacing = limits_loop
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&item.job.provider_key)
                            .copied()
                            .unwrap_or(min_provider_spacing);
                        if !spacing.is_zero() {
                            if let Some(&allowed_at) = next_provider_at.get(&item.job.provider_key) {
                                if now < allowed_at {
                                    seq = seq.wrapping_add(1);
                                    item.due = allowed_at;
                                    item.seq = seq;
                                    heap.push(std::cmp::Reverse(item));
                                    continue;
                                }
                            }
                            next_provider_at.insert(item.job.provider_key.clone(), now + spacing);
                        }
                        let sem = sems_loop
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&item.job.provider_key)
                            .cloned()
                            .unwrap_or_else(|| std::sync::Arc::clone(&default_sem));
                        let mut job = item.job;
                        job.attempt += 1;
                        in_flight += 1;
                        let done_tx = done_tx.clone();
                        let depths_drop = std::sync::Arc::clone(&depths_loop);
                        tokio::spawn(async move {
                            let Ok(_permit) = sem.acquire_owned().await else {
                                dec_depth(&depths_drop, &job.provider_key);
                                return;
                            };
                            if job.reply.is_closed() {
                                let _ = done_tx.send(PollOutcome { job, result: Ok(SmsPoll::Waiting) });
                                return;
                            }
                            let result: Result<SmsPoll> = match job.http.execute(&job.spec).await {
                                Ok(resp) => {
                                    let body = http::body_string(&resp);
                                    if !resp.is_success() {
                                        if poll_error_is_fatal(body) {
                                            Err(anyhow::anyhow!("SMS getStatus HTTP {}: {}", resp.status, short(body, 200)))
                                        } else {
                                            Err(anyhow::anyhow!("SMS getStatus HTTP {}: {}", resp.status, short(body, 160)))
                                        }
                                    } else {
                                        match job.vendor.parse_poll(body) {
                                            Ok(state) => Ok(state),
                                            Err(err) => {
                                                if poll_error_is_fatal(body) {
                                                    Err(err)
                                                } else {
                                                    Err(anyhow::anyhow!("解析 getStatus 临时异常响应失败: {err:#}"))
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(err) => Err(anyhow::anyhow!("SMS getStatus 请求失败: {err:#}")),
                            };
                            let _ = done_tx.send(PollOutcome { job, result });
                        });
                    }
                }
            }
        });
        Self {
            tx,
            provider_limits,
            provider_sems,
            queue_depths,
        }
    }

    /// 按供应商维度独立设置轮询最小间隔与最大并发（支持多供应商不同 QPS 上限）。
    pub fn set_provider_limits(&self, provider_key: &str, min_spacing: Duration, max_in_flight: usize) {
        self.provider_limits
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(provider_key.to_string(), min_spacing);
        self.provider_sems
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                provider_key.to_string(),
                std::sync::Arc::new(tokio::sync::Semaphore::new(max_in_flight.max(1))),
            );
    }

    /// 返回各供应商当前在途等码深度（供总览页与 SSE Metrics 推送）。
    pub fn queue_depths(&self) -> std::collections::HashMap<String, usize> {
        self.queue_depths
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub async fn poll_code(
        &self,
        http: std::sync::Arc<http::Client>,
        cfg: &SmsConfig,
        vendor: std::sync::Arc<dyn SmsVendor>,
        activation: &SmsActivation,
        timeout_secs: u64,
    ) -> Result<Option<String>> {
        let now = tokio::time::Instant::now();
        let deadline = now + Duration::from_secs(timeout_secs.max(1));
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let job = PollJob {
            provider_key: format!("{}|{}", cfg.provider, cfg.endpoint),
            http,
            spec: vendor.poll_spec(cfg, activation),
            vendor,
            started_at: now,
            deadline,
            next_poll_at: now,
            base_interval_secs: cfg.poll_interval_secs.max(1),
            attempt: 0,
            consecutive_errors: 0,
            reply: reply_tx,
        };
        self.tx
            .send(job)
            .map_err(|_| anyhow::anyhow!("SmsPoller 已关闭"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("SmsPoller 未返回结果"))?
    }
}

/// 兼容便捷包装：给定 `OfferTracker` 时应用动态早止损，通过 `SmsPoller` 等待验证码。
pub async fn poll_code_via_poller(
    poller: &SmsPoller,
    http: std::sync::Arc<http::Client>,
    cfg: &SmsConfig,
    vendor: std::sync::Arc<dyn SmsVendor>,
    activation: &SmsActivation,
    timeout_secs: u64,
) -> Result<Option<String>> {
    poller.poll_code(http, cfg, vendor, activation, timeout_secs).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_provider_cooldown_and_activation_lookup() {
        let tracker = OfferTracker::new();
        let t0 = 1_700_000_000u64;
        for i in 0..4 {
            assert!(
                !tracker.record_sub_provider_outcome("smsbower", "38", "sub-a", false, t0 + i),
                "前 4 次失败不应进入冷却"
            );
            assert!(!tracker.is_sub_provider_cooled("smsbower", "38", "sub-a", t0 + i));
        }
        assert!(tracker.record_sub_provider_outcome("smsbower", "38", "sub-a", false, t0 + 10));
        assert!(tracker.is_sub_provider_cooled("smsbower", "38", "sub-a", t0 + 11));
        assert_eq!(
            tracker.cooled_sub_providers("smsbower", "38", t0 + 11),
            vec!["sub-a".to_string()]
        );
        // 冷却期内再次失败不重复触发
        assert!(!tracker.record_sub_provider_outcome("smsbower", "38", "sub-a", false, t0 + 20));
        // 超过 24h 后不再冷却
        assert!(!tracker.is_sub_provider_cooled(
            "smsbower",
            "38",
            "sub-a",
            t0 + 10 + SUB_PROVIDER_COOLDOWN_SECS
        ));
        // 成功后彻底清零
        assert!(!tracker.record_sub_provider_outcome("smsbower", "38", "sub-a", true, t0 + 30));
        assert!(!tracker.is_sub_provider_cooled("smsbower", "38", "sub-a", t0 + 31));
        assert!(tracker.cooled_sub_providers("smsbower", "38", t0 + 31).is_empty());

        // 验证 remember/lookup 与 parse_acquire 自动提取 provider_id / providerId
        let cfg = SmsConfig::from_lookup(|k| match k {
            "SMS_PROVIDER" => Some("smsbower".into()),
            "SMS_API_KEY" => Some("k".into()),
            "SMS_SERVICE" => Some("dr".into()),
            "SMS_COUNTRY" => Some("38".into()),
            _ => None,
        })
        .unwrap();
        let vendor = SmsActivateVendor::new("smsbower");
        let act1 = vendor
            .parse_acquire(
                &cfg,
                r#"{"activationId":"act-sub-test-1","phoneNumber":"233501234567","activationCost":"0.12","provider_id":42}"#,
            )
            .unwrap();
        assert_eq!(lookup_activation_sub_provider(&act1.activation_id).as_deref(), Some("42"));
        let act2 = vendor
            .parse_acquire(
                &cfg,
                r#"{"activationId":"act-sub-test-2","phoneNumber":"233501234568","activationCost":"0.11","providerId":"prov-9"}"#,
            )
            .unwrap();
        assert_eq!(
            lookup_activation_sub_provider(&act2.activation_id).as_deref(),
            Some("prov-9")
        );
        remember_activation_sub_provider("act-sub-test-2", "prov-10");
        assert_eq!(lookup_activation_sub_provider("act-sub-test-2").as_deref(), Some("prov-10"));
    }

    #[test]
    fn parse_offers_supports_flat_and_v3_nested_provider_maps() {
        let cfg = SmsConfig::from_lookup(|k| match k {
            "SMS_PROVIDER" => Some("smsbower".into()),
            "SMS_API_KEY" => Some("k".into()),
            "SMS_SERVICE" => Some("dr".into()),
            _ => None,
        })
        .unwrap();
        let vendor = SmsActivateVendor::new("smsbower");
        let body = r#"{
            "38": { "dr": { "cost": 0.15, "count": 7 } },
            "71": { "dr": { "providers": {
                "12": { "cost": 0.08, "count": 10 },
                "13": { "price": "0.06", "count": 5 },
                "14": { "cost": 0.01, "count": 0 }
            }}},
            "8": { "dr": {
                "p1": { "cost": 0.20, "count": 3 },
                "p2": { "cost": 0.14, "count": 4 }
            }}
        }"#;
        let mut offers = vendor.parse_offers(&cfg, body).unwrap();
        offers.sort_by(|a, b| a.country.cmp(&b.country));
        assert_eq!(
            offers,
            vec![
                SmsOffer { country: "38".into(), cost: 0.15, count: 7 },
                SmsOffer { country: "71".into(), cost: 0.06, count: 15 },
                SmsOffer { country: "8".into(), cost: 0.14, count: 7 },
            ]
        );
    }

    #[test]
    fn filter_offers_by_sub_provider_reaggregates_and_drops_cooled_countries() {
        let cfg = SmsConfig::from_lookup(|k| match k {
            "SMS_PROVIDER" => Some("smsbower".into()),
            "SMS_API_KEY" => Some("k".into()),
            "SMS_SERVICE" => Some("dr".into()),
            _ => None,
        })
        .unwrap();
        let vendor = SmsActivateVendor::new("smsbower");
        let body = r#"{
            "38": { "dr": { "cost": 0.15, "count": 7 } },
            "71": { "dr": { "providers": {
                "12": { "cost": 0.08, "count": 10 },
                "13": { "price": "0.06", "count": 5 }
            }}},
            "8": { "dr": {
                "p1": { "cost": 0.20, "count": 3 }
            }}
        }"#;
        let tracker = OfferTracker::new();
        let t0 = 1_700_000_000u64;
        for _ in 0..SUB_PROVIDER_COOLDOWN_THRESHOLD {
            tracker.record_sub_provider_outcome("smsbower", "71", "13", false, t0);
            tracker.record_sub_provider_outcome("smsbower", "8", "p1", false, t0);
        }
        let base = vendor.parse_offers(&cfg, body).unwrap();
        let mut filtered =
            tracker.filter_offers_by_sub_provider("smsbower", body, "dr", base, t0 + 10);
        filtered.sort_by(|a, b| a.country.cmp(&b.country));
        assert_eq!(
            filtered,
            vec![
                SmsOffer { country: "38".into(), cost: 0.15, count: 7 },
                SmsOffer { country: "71".into(), cost: 0.08, count: 10 },
            ]
        );
    }
}

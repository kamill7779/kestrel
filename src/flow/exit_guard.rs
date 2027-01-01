//! 出口 IP 质量门禁、防撞 IP 去重、国家路由占位符与 403/429 冷却器。
//!
//! 对齐 Go 侧 `proxy_preflight.go` / `proxy_lease.go` / `bandit.go` 的核心抗风控能力，
//! 保持纯内存有界状态、零数据库迁移：
//! * 出口探针：从 `cloudflare.com/cdn-cgi/trace` 一次取回 `ip` 与两位国家码 `loc`，
//!   再按需（默认开启，`SENTINEL_PROXY_ASN_CHECK=0` 可关）best-effort 查 `ifconfig.co/json`
//!   缓存 ASN/Org（20 分钟 TTL，同 IP 不重复查）；
//! * 机房/Hosting ASN 过滤：命中数据中心/云主机/VPS 组织关键词直接判低质出口并换 `{sid}`；
//! * 防撞 IP 去重：动态 `{sid}` 或多代理池场景下，30 分钟内已用于注册的出口 IP 不允许并发/连号撞车；
//!   单静态代理（无 `{sid}` 且池长 ≤ 1）自动跳过，绝不自锁；
//! * 403/429 冷却：出口遇到 CF 挑战/403/无 `__cf_bm`/`registration_disallowed` 冷却 10 分钟；
//!   单个 `(TLS档:OS)` 组合在 15 分钟内连续 ≥ 3 次 403/429 无成功时冷却 15 分钟（全冷却时自动兜底放开）。

use super::http;
use super::{DEFAULT_USER_AGENT, GEO_PROBE_TIMEOUT_SECS, GEO_TRACE_URL};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// 关闭出口 ASN/机房过滤的环境变量（`0` / `false` / `off` / `no` → 关闭，兼容 `SENTINEL_PROXY_ASN_CHECK`）。
pub const ASN_CHECK_ENV: &str = "KESTREL_PROXY_ASN_CHECK";
/// 次级 ASN/Org 探针（与 Go `proxygeo` 使用同一免费 JSON 源）。
pub const ASN_PROBE_URL: &str = "https://ifconfig.co/json";
pub const ASN_PROBE_TIMEOUT_SECS: u64 = 6;
pub const PREFLIGHT_ENV: &str = "KESTREL_EXIT_PREFLIGHT";
pub const ROUTE_MODE_STATIC: &str = "static_direct";
pub const ROUTE_MODE_DYNAMIC_SID: &str = "dynamic_sid";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitPolicyMode {
    Off,
    Observe,
    Enforce,
}

/// 默认 enforce；`observe` 只记录不拒绝，`off` 完全保持旧行为。
pub fn policy_mode() -> ExitPolicyMode {
    match crate::env_compat::var("EXIT_PREFLIGHT")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "0" | "off" | "false" | "no" => ExitPolicyMode::Off,
        "observe" | "shadow" => ExitPolicyMode::Observe,
        _ => ExitPolicyMode::Enforce,
    }
}

const ORG_CACHE_TTL: Duration = Duration::from_secs(20 * 60);
const CLAIM_IP_TTL: Duration = Duration::from_secs(30 * 60);
const COOLDOWN_IP_TTL: Duration = Duration::from_secs(10 * 60);
const TIER_WINDOW: Duration = Duration::from_secs(15 * 60);
const TIER_COOLDOWN_TTL: Duration = Duration::from_secs(15 * 60);
const TIER_COOLDOWN_THRESHOLD: u32 = 3;
const PROXY_HOST_COOLDOWN_TTL: Duration = Duration::from_secs(300);
const MAX_CACHE_ENTRIES: usize = 4096;

/// 出口探测结果：物理出口 IP、两位国家码、可选 ASN 组织名。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitInfo {
    pub ip: String,
    pub country: String,
    pub org: String,
}

/// ASN/机房过滤是否开启（默认开启）。
pub fn asn_check_enabled() -> bool {
    asn_check_enabled_from_lookup(&|k| std::env::var(k).ok())
}

pub fn asn_check_enabled_from_lookup<F>(lookup: &F) -> bool
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    match crate::env_compat::lookup(lookup, "PROXY_ASN_CHECK") {
        Some(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        None => true,
    }
}

/// 从 `cloudflare.com/cdn-cgi/trace` 文本提取 `(ip, country)`。
pub fn parse_trace_exit(body: &str) -> (Option<String>, Option<String>) {
    let mut ip: Option<String> = None;
    let mut country: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ip=") {
            if let Ok(addr) = rest.trim().parse::<IpAddr>() {
                ip = Some(addr.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("loc=") {
            let code = rest.trim().to_ascii_uppercase();
            if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphanumeric()) {
                country = Some(code);
            }
        }
    }
    (ip, country)
}

/// 解析 `ifconfig.co/json`（`asn_org`）或 `ipinfo.io/json`（`org`）中的组织名。
pub fn parse_asn_org_json(body: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    for key in ["asn_org", "org", "isp"] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// 标记典型数据中心/机房/云主机/VPS 组织（与 Go `proxy_preflight.go::isLowQualityProxyOrg` 一致）。
pub fn is_low_quality_proxy_org(org: &str) -> bool {
    let lower = org.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const MARKERS: &[&str] = &[
        "hosting",
        "datacenter",
        "data center",
        "data-center",
        "colocation",
        "colo ",
        "cloud",
        "vps",
        "dedicated",
        "server farm",
        "amazon",
        "aws",
        "google cloud",
        "microsoft",
        "azure",
        "digitalocean",
        "linode",
        "akamai",
        "ovh",
        "hetzner",
        "vultr",
        "contabo",
        "m247",
        "choopa",
        "psychz",
        "quadranet",
        "leaseweb",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

/// 默认动态代理随机国家池（T1 欧洲+加拿大高产 10 国，全部命中 `fingerprint::COUNTRY_PROFILES`）。
pub const DEFAULT_PROXY_COUNTRIES: &[&str] = &[
    "FR", "BE", "DK", "NO", "DE", "IT", "CA", "AT", "CH", "ES",
];

/// 解析逗号/空白分隔的两位国家码列表，去重并规范为大写（忽略非法条目）。
pub fn parse_proxy_country_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split(|c: char| matches!(c, ',' | ';' | '|' | '\n' | '\r' | '\t' | ' ')) {
        let up = token.trim().to_ascii_uppercase();
        if up.len() == 2 && up.chars().all(|c| c.is_ascii_alphabetic()) && !out.contains(&up) {
            out.push(up);
        }
    }
    out
}

/// 从国家池中随机抽取一个两位国家码；若池为空回退 [`DEFAULT_PROXY_COUNTRIES`]。
/// 重试轮次传入 `exclude` 且池长 > 1 时避开刚失败的同一国家。
pub fn pick_random_proxy_country(pool: &[String], exclude: Option<&str>) -> Option<String> {
    use rand::Rng as _;
    let owned_default: Vec<String>;
    let list: &[String] = if pool.is_empty() {
        owned_default = DEFAULT_PROXY_COUNTRIES.iter().map(|s| (*s).to_string()).collect();
        &owned_default
    } else {
        pool
    };
    if list.is_empty() {
        return None;
    }
    let excl = exclude.map(|s| s.trim().to_ascii_uppercase());
    let filtered: Vec<&String> = match excl.as_deref() {
        Some(ex) if list.len() > 1 => list.iter().filter(|c| c.as_str() != ex).collect(),
        _ => list.iter().collect(),
    };
    let choices = if filtered.is_empty() {
        list.iter().collect::<Vec<_>>()
    } else {
        filtered
    };
    let idx = rand::thread_rng().gen_range(0..choices.len());
    Some(choices[idx].clone())
}

/// 检查单个代理字符串/模板是否包含国家占位符。
pub fn proxy_has_country_placeholder(raw: &str) -> bool {
    ["{country}", "{COUNTRY}", "{region}", "{REGION}", "{country_lower}", "{region_lower}"]
        .iter()
        .any(|p| raw.contains(p))
}

/// 把代理模板中的国家占位符替换为账号绑定的两位国家码（无有效两位国家码时原样返回）。
///
/// 支持：`{country}` / `{region}` / `{COUNTRY}` / `{REGION}`（大写，如 `US`）与
/// `{country_lower}` / `{region_lower}`（小写，如 `us`）。
pub fn render_country_placeholders(template: &str, country: Option<&str>) -> String {
    let Some(raw) = country.map(str::trim) else {
        return template.to_string();
    };
    if raw.len() != 2 || !raw.chars().all(|c| c.is_ascii_alphabetic()) {
        return template.to_string();
    }
    let upper = raw.to_ascii_uppercase();
    let lower = raw.to_ascii_lowercase();
    template
        .replace("{country}", &upper)
        .replace("{region}", &upper)
        .replace("{COUNTRY}", &upper)
        .replace("{REGION}", &upper)
        .replace("{country_lower}", &lower)
        .replace("{region_lower}", &lower)
}

fn contains_sid(raw: &str) -> bool {
    raw.contains(super::SID_PLACEHOLDER)
}

/// 必须在 `proxy_for_account` 展开前调用：识别模板、内联 `cfg.proxy` 以及代理池条目
/// 中的真实 `{sid}`。展开后的具体短命 URL 不再含占位符，不能用于路由分类。
pub fn configured_dynamic_sid(cfg: &super::RegisterConfig) -> bool {
    cfg.exit_dynamic_sid
        || cfg.proxy.as_deref().is_some_and(contains_sid)
        || cfg.proxy_sid_template.as_deref().is_some_and(contains_sid)
        || cfg
            .proxy_pool
            .as_ref()
            .is_some_and(|p| p.entries().iter().any(|e| contains_sid(e)))
}

/// 只有真正可能换出口的动态 `{sid}` 或多于一个条目的代理池才做同批撞 IP 声明；
/// 单一静态代理重复使用同一物理 IP 是预期行为，声明了反而会自锁。
pub fn should_claim_registration_exit(cfg: &super::RegisterConfig) -> bool {
    configured_dynamic_sid(cfg)
        || cfg
            .proxy_pool
            .as_ref()
            .map(|p| p.entries().len() > 1)
            .unwrap_or(false)
}

/// 当前配置是否真的能把绑定国家注入 provider（`{country}` / `{region}` 及大写形式）。
pub fn has_country_placeholder(cfg: &super::RegisterConfig) -> bool {
    cfg.exit_country_placeholder
        || cfg.proxy.as_deref().is_some_and(proxy_has_country_placeholder)
        || cfg.proxy_sid_template.as_deref().is_some_and(proxy_has_country_placeholder)
        || cfg
            .proxy_pool
            .as_ref()
            .is_some_and(|p| p.entries().iter().any(|e| proxy_has_country_placeholder(e)))
}

/// 动态路由的实测跨国何时必须报错：只有配置里没有 `{country}` 约束、无法解释为
/// provider 地理占位注入时。带占位的偏差只记录/告警，留给 3 轮同国 sid 自愈。
pub fn dynamic_country_drift_is_fatal(cfg: &super::RegisterConfig, dynamic_route: bool) -> bool {
    dynamic_route && !has_country_placeholder(cfg)
}

/// 动态路由实测跨国时在返回前即刻换新 `{sid}` 重探的最大轮数。
const DYNAMIC_COUNTRY_REPROBE_ROUNDS: usize = 3;

fn is_full_proxy_url(raw: &str) -> bool {
    raw.contains("://") || raw.contains('@')
}

/// 剥离代理 URL 中的旧 `userinfo@`，保留 `scheme://` 与 `host:port` 供裸 userinfo 模板重填。
fn strip_userinfo(raw: &str) -> String {
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (format!("{s}://"), r),
        None => (String::new(), raw),
    };
    match rest.rsplit_once('@') {
        Some((_, hostport)) => format!("{scheme}{hostport}"),
        None => raw.to_string(),
    }
}

/// Schema v14 升级到 v15 时旧 `account_routes` 行默认填 `static_direct`；若当前为动态
/// `{sid}` 配置且旧行存的明显是展开后的短命 `sid-` URL，则自动按动态路由自愈。
fn is_legacy_v14_dynamic_route(
    route: &super::store::AccountRoute,
    configured_dynamic: bool,
) -> bool {
    route.proxy_mode != ROUTE_MODE_DYNAMIC_SID
        && configured_dynamic
        && route.proxy_url.contains("sid-")
}

/// 用**当前配置**的原始模板 + 绑定国家 + 当前 seed/index 派生一个动态 `{sid}` 出口。
/// 调用方每轮换 seed 即得到新的短命 sid，不需要也不应该从 DB 取回旧 URL。
fn derive_dynamic_proxy(
    cfg: &super::RegisterConfig,
    country: &str,
    index: usize,
) -> Option<String> {
    let mut current = cfg.clone();
    restore_dynamic_source(&mut current, country, index);
    current.proxy_for_account(index)
}

/// 绑定动态路由后把局部 cfg 恢复为可逐轮派生的原始模板形态（保留 seed/template）。
/// 注意 `proxy_sid_template` 允许两种合法形态：完整 URL 与仅 userinfo；纯 userinfo
/// 绝不能覆盖 `cfg.proxy`，否则会丢失代理 `host:port`。
fn restore_dynamic_source(cfg: &mut super::RegisterConfig, country: &str, _index: usize) {
    if !country.is_empty() {
        cfg.fp_country = Some(country.to_string());
    }
    if cfg
        .proxy_pool
        .as_ref()
        .is_some_and(http::ProxyPool::has_sid_placeholder)
    {
        cfg.proxy = None;
        return;
    }
    if cfg.proxy.as_deref().is_some_and(contains_sid) {
        return;
    }
    if let Some(tpl) = cfg.proxy_sid_template.clone().filter(|t| contains_sid(t)) {
        if is_full_proxy_url(&tpl) {
            cfg.proxy = Some(tpl);
        } else if let Some(raw) = cfg.proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cfg.proxy = Some(strip_userinfo(raw));
        }
        return;
    }
}

fn exit_store(cfg: &super::RegisterConfig) -> Option<super::store::Store> {
    let store = super::store::Store::open(&cfg.db_path).ok()?;
    store.init().ok()?;
    Some(store)
}

fn normalized_country(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// 注册候选的持久门禁：同一 sticky 代理实测 IP/国家/可选组织名 → 机房/国家/撞IP判定。
/// 成功后把实际国家与证据放入 cfg，指纹将按真实出口国家生成并随账号落库绑定。
pub async fn preflight_registration_candidate(
    cfg: &mut super::RegisterConfig,
    round: usize,
) -> anyhow::Result<()> {
    let mode = policy_mode();
    if mode == ExitPolicyMode::Off {
        return Ok(());
    }
    let Some(proxy) = cfg.proxy.clone().filter(|p| !p.trim().is_empty()) else {
        return Ok(());
    };
    let check_asn = asn_check_enabled();
    let Some(info) = probe_exit_info_with_fp(Some(&proxy), check_asn, cfg.fingerprint.as_ref()).await else {
        if mode == ExitPolicyMode::Enforce {
            anyhow::bail!("proxy_preflight_transport: trace/ASN 无法取得出口画像");
        }
        warn!("[exit] observe：出口画像探测失败，不拒绝候选");
        return Ok(());
    };
    if info.ip.is_empty() || normalized_country(Some(&info.country)).is_none() {
        if mode == ExitPolicyMode::Enforce {
            anyhow::bail!("proxy_preflight_metadata_missing: ip={:?} country={:?}", info.ip, info.country);
        }
        return Ok(());
    }
    if mode == ExitPolicyMode::Enforce && is_ip_cooled(&info.ip) {
        anyhow::bail!("proxy_exit_cooled_down: exit_ip={} (memory_guard)", info.ip);
    }
    let wanted = normalized_country(cfg.fp_country.as_deref()).or_else(|| {
        (!cfg.proxy_random_country_active())
            .then(|| normalized_country(crate::fingerprint::country_from_env().as_deref()))
            .flatten()
    });
    if let Some(expected) = wanted.as_deref() {
        if info.country != expected {
            if mode == ExitPolicyMode::Enforce {
                anyhow::bail!("proxy_country_mismatch: exit={} expected={expected}", info.country);
            }
            cfg.exit_preflight = Some(info);
            return Ok(());
        }
    }
    if check_asn && !info.org.trim().is_empty() && is_low_quality_proxy_org(&info.org) {
        if mode == ExitPolicyMode::Enforce {
            let now = super::store::now_ts();
            if let Some(store) = exit_store(cfg) {
                let _ = store.cooldown_exit_ip(&info.ip, "datacenter_or_hosting", now, COOLDOWN_IP_TTL.as_secs() as i64);
            }
            cooldown_ip(&info.ip, "datacenter_or_hosting");
            anyhow::bail!("proxy_quality_rejected: datacenter_or_hosting org={}", info.org);
        }
    }
    if should_claim_registration_exit(cfg) && mode == ExitPolicyMode::Enforce {
        if let Some(store) = exit_store(cfg) {
            let now = super::store::now_ts();
            let owner = format!("register:{}:r{round}", cfg.proxy_sid_seed);
            match store.try_claim_exit_ip(&info.ip, &owner, 0, now, CLAIM_IP_TTL.as_secs() as i64)? {
                super::store::ExitClaim::Claimed => {}
                super::store::ExitClaim::AlreadyUsed => {
                    anyhow::bail!("proxy_exit_already_used: exit_ip={}", info.ip);
                }
                super::store::ExitClaim::Cooled => {
                    anyhow::bail!("proxy_exit_cooled_down: exit_ip={}", info.ip);
                }
            }
        } else if let Err(reason) = try_claim_registration_ip(&info.ip) {
            anyhow::bail!("{reason}: exit_ip={}", info.ip);
        }
    }
    let country = info.country.clone();
    cfg.exit_preflight = Some(info);
    // 无显式目标时实际出口国家就是本轮画像国家；显式匹配时也等价于 expected。
    cfg.fp_country = Some(country);
    Ok(())
}

/// 账号落地后把实际注册路由写入 `account_routes`。仅在门禁观测到证据时执行；
/// observe 模式下也留痕，便于后续切 enforce 或审计。
pub fn bind_registration_route(cfg: &super::RegisterConfig, account_id: i64) -> anyhow::Result<()> {
    let Some(info) = cfg.exit_preflight.as_ref() else {
        return Ok(());
    };
    let Some(store) = exit_store(cfg) else {
        return Ok(());
    };
    let now = super::store::now_ts();
    let dynamic = cfg.exit_dynamic_sid
        || cfg.exit_preflight.as_ref().is_some_and(|_| {
            cfg.proxy_sid_template.as_deref().is_some_and(contains_sid)
                || cfg.proxy.as_deref().is_some_and(contains_sid)
                || cfg
                    .proxy_pool
                    .as_ref()
                    .is_some_and(|p| p.entries().iter().any(|e| contains_sid(e)))
        });
    let route = super::store::AccountRoute {
        account_id,
        country: info.country.clone(),
        exit_ip: info.ip.clone(),
        org: info.org.clone(),
        proxy_mode: if dynamic { ROUTE_MODE_DYNAMIC_SID } else { ROUTE_MODE_STATIC }.to_string(),
        // 动态 sticky 的 sid 是短命出口引用（URL 里还带明文密码），只持久化国家与审计 IP；
        // 后链路用当前配置的模板重新派生。静态直连才保存完整固定 URL。
        proxy_url: if dynamic { String::new() } else { cfg.proxy.clone().unwrap_or_default() },
        proxy_source: "registration_preflight".to_string(),
        bound_at: now,
        last_ok_at: now,
        last_country: info.country.clone(),
        last_checked_at: now,
    };
    store.save_account_route(&route)?;
    if !info.ip.is_empty() {
        let _ = store.try_claim_exit_ip(
            &info.ip,
            &format!("registered:{account_id}"),
            account_id,
            now,
            CLAIM_IP_TTL.as_secs() as i64,
        );
    }
    info!(
        "[exit] 账号 id={account_id} 绑定注册出口 mode={} country={} ip={} org={}",
        if dynamic { ROUTE_MODE_DYNAMIC_SID } else { ROUTE_MODE_STATIC },
        info.country,
        info.ip,
        info.org
    );
    Ok(())
}

/// 后链路统一解析：
/// * `static_direct`：只用持久化的固定代理 URL，并实测校验国家；
/// * `dynamic_sid`：不读 DB 里的旧 sid/密码，用**当前配置**的 `{country}` + 当前
///   seed 的 `{sid}` 派生；有 `{country}` 占位时信任其 geo 约束（实测偏差只告警，
///   不阻断三轮轮换），无 `{country}` 占位且实测跨国时才明确报错；
/// * 无绑定老号：实测匹配才 first-writer-wins 补绑；动态配置补绑同样不固化 URL。
pub async fn resolve_account_proxy(
    cfg: &super::RegisterConfig,
    account_id: i64,
    expected_country: &str,
) -> anyhow::Result<Option<String>> {
    resolve_account_proxy_inner(cfg, account_id, expected_country)
        .await
        .map(|(proxy, _)| proxy)
}

/// 内部解析：返回 `(可用具体代理, 若因动态跨国重探切换了 seed 则返回命中的新 seed)`。
async fn resolve_account_proxy_inner(
    cfg: &super::RegisterConfig,
    account_id: i64,
    expected_country: &str,
) -> anyhow::Result<(Option<String>, Option<String>)> {
    let index = account_id.max(0) as usize;
    let mode = policy_mode();
    let expected = normalized_country(Some(expected_country)).unwrap_or_default();
    let store = exit_store(cfg);
    let bound = store
        .as_ref()
        .and_then(|s| s.get_account_route(account_id).ok().flatten());
    let configured_dynamic = cfg.exit_dynamic_sid || configured_dynamic_sid(cfg);
    let candidate = if configured_dynamic {
        let country = normalized_country(Some(expected_country))
            .or_else(|| normalized_country(cfg.fp_country.as_deref()))
            .unwrap_or_default();
        derive_dynamic_proxy(cfg, &country, index).or_else(|| cfg.proxy_for_account(index))
    } else {
        cfg.proxy_for_account(index)
    };
    if let Some(route) = bound.as_ref() {
        let legacy_v14 = is_legacy_v14_dynamic_route(route, configured_dynamic);
        let dynamic_route = route.proxy_mode == ROUTE_MODE_DYNAMIC_SID || legacy_v14;
        if legacy_v14 {
            if let Some(s) = store.as_ref() {
                let mut healed = route.clone();
                healed.proxy_mode = ROUTE_MODE_DYNAMIC_SID.to_string();
                healed.proxy_url.clear();
                let _ = s.save_account_route(&healed);
                info!("[exit] 账号 id={account_id} v14 动态 sid 路由已自动迁移为 dynamic_sid 并清除旧 URL");
            }
        }
        let route_country = normalized_country(Some(&route.country))
            .or_else(|| normalized_country(Some(expected_country)))
            .unwrap_or_default();
        let proxy = if dynamic_route {
            derive_dynamic_proxy(cfg, &route_country, index)
                .or(candidate)
                .unwrap_or_default()
        } else if !route.proxy_url.trim().is_empty() {
            route.proxy_url.clone()
        } else if configured_dynamic {
            candidate.clone().unwrap_or_default()
        } else {
            cfg.proxy_for_account(index).unwrap_or_default()
        };
        if mode == ExitPolicyMode::Off {
            return Ok(((!proxy.is_empty()).then_some(proxy), None));
        }
        if proxy.is_empty() {
            anyhow::bail!("account_route_proxy_missing: account_id={account_id}");
        }
        if !expected.is_empty() && !route.country.is_empty() && route.country != expected {
            if mode == ExitPolicyMode::Enforce {
                anyhow::bail!("account_route_country_mismatch: bound={} expected={expected}", route.country);
            }
        }
        let target = if !route_country.is_empty() { route_country.as_str() } else { expected.as_str() };
        let reprobe_rounds = if dynamic_route {
            DYNAMIC_COUNTRY_REPROBE_ROUNDS
        } else {
            1
        };
        let mut last_proxy = proxy;
        let mut last_seed: Option<String> = None;
        let mut last_observed = String::new();
        for attempt in 0..reprobe_rounds {
            let (cur_proxy, cur_seed) = if attempt == 0 {
                (last_proxy.clone(), None)
            } else {
                let mut retry_cfg = cfg.clone();
                let next_seed = format!("{}:gp{attempt}", cfg.proxy_sid_seed);
                retry_cfg.proxy_sid_seed = next_seed.clone();
                match derive_dynamic_proxy(&retry_cfg, target, index) {
                    Some(p) if !p.is_empty() => (p, Some(next_seed)),
                    _ => break,
                }
            };
            last_proxy = cur_proxy.clone();
            last_seed = cur_seed;
            let Some(info) = probe_exit_info(Some(&cur_proxy), false).await else {
                if attempt + 1 < reprobe_rounds {
                    warn!("[exit] 动态路由 id={account_id} 第 {}/{reprobe_rounds} 次出口探测失败，换新 sid 重探", attempt + 1);
                    continue;
                }
                if dynamic_route {
                    return Ok((Some(last_proxy), last_seed));
                }
                if mode == ExitPolicyMode::Enforce {
                    anyhow::bail!("account_exit_probe_failed: account_id={account_id}");
                }
                return Ok((Some(last_proxy), None));
            };
            let observed = normalized_country(Some(&info.country)).unwrap_or_default();
            let ok = !observed.is_empty() && (target.is_empty() || observed == target);
            let now = super::store::now_ts();
            if let Some(s) = store.as_ref() {
                let _ = s.touch_account_route(account_id, &observed, now, ok);
            }
            if ok {
                return Ok((Some(last_proxy), last_seed));
            }
            last_observed = observed;
            if !has_country_placeholder(cfg) {
                break;
            }
            if attempt + 1 < reprobe_rounds {
                warn!(
                    "[exit] 动态路由 id={account_id} 第 {}/{reprobe_rounds} 次实测 country={last_observed} != {target}，立即换新 sid 重探",
                    attempt + 1
                );
            }
        }
        if mode == ExitPolicyMode::Enforce {
            if !dynamic_country_drift_is_fatal(cfg, dynamic_route) {
                warn!(
                    "[exit] 动态路由 id={account_id} 连续 {reprobe_rounds} 轮实测 country={last_observed} 与绑定 {target} 偏差；保留 {{country}} 约束继续"
                );
            } else {
                anyhow::bail!("account_exit_country_drift: account_id={account_id} exit={last_observed} expected={target}");
            }
        }
        return Ok((Some(last_proxy), last_seed));
    }
    let Some(proxy) = candidate else {
        return Ok((None, None));
    };
    if mode == ExitPolicyMode::Off {
        return Ok((Some(proxy), None));
    }
    // 老号首次懒补绑：动态代理探测断连或含 `{country}` 占位跨国时换新 sid 重探。
    let reprobe_rounds = if configured_dynamic {
        DYNAMIC_COUNTRY_REPROBE_ROUNDS
    } else {
        1
    };
    let mut last_proxy = proxy;
    let mut last_seed: Option<String> = None;
    let mut last_observed = String::new();
    for attempt in 0..reprobe_rounds {
        let (cur_proxy, cur_seed) = if attempt == 0 {
            (last_proxy.clone(), None)
        } else {
            let mut retry_cfg = cfg.clone();
            let next_seed = format!("{}:gp{attempt}", cfg.proxy_sid_seed);
            retry_cfg.proxy_sid_seed = next_seed.clone();
            match derive_dynamic_proxy(&retry_cfg, &expected, index) {
                Some(p) if !p.is_empty() => (p, Some(next_seed)),
                _ => break,
            }
        };
        last_proxy = cur_proxy.clone();
        last_seed = cur_seed;
        let Some(info) = probe_exit_info(Some(&cur_proxy), false).await else {
            if attempt + 1 < reprobe_rounds {
                warn!("[exit] 动态老号 id={account_id} 第 {}/{reprobe_rounds} 次出口探测失败，换新 sid 重探", attempt + 1);
                continue;
            }
            if configured_dynamic {
                return Ok((Some(last_proxy), last_seed));
            }
            if mode == ExitPolicyMode::Enforce {
                anyhow::bail!("account_exit_probe_failed_unbound: account_id={account_id}");
            }
            return Ok((Some(last_proxy), None));
        };
        let observed = normalized_country(Some(&info.country)).unwrap_or_default();
        let ok = !observed.is_empty() && (expected.is_empty() || observed == expected);
        if ok {
            if let Some(s) = store.as_ref() {
                let now = super::store::now_ts();
                let route = super::store::AccountRoute {
                    account_id,
                    country: if expected.is_empty() { observed.clone() } else { expected.clone() },
                    exit_ip: info.ip.clone(),
                    org: info.org.clone(),
                    proxy_mode: if configured_dynamic { ROUTE_MODE_DYNAMIC_SID } else { ROUTE_MODE_STATIC }.to_string(),
                    proxy_url: if configured_dynamic { String::new() } else { cur_proxy.clone() },
                    proxy_source: "legacy_backfill".to_string(),
                    bound_at: now,
                    last_ok_at: now,
                    last_country: observed.clone(),
                    last_checked_at: now,
                };
                let _ = s.save_account_route_if_absent(&route);
                info!("[exit] 老号 id={account_id} 实测 country={observed} 与指纹一致，已补绑路由");
            }
            return Ok((Some(last_proxy), last_seed));
        }
        last_observed = observed;
        if !has_country_placeholder(cfg) {
            break;
        }
        if attempt + 1 < reprobe_rounds {
            warn!(
                "[exit] 动态老号 id={account_id} 第 {}/{reprobe_rounds} 次实测 country={last_observed} != {expected}，立即换新 sid 重探",
                attempt + 1
            );
        }
    }
    if mode == ExitPolicyMode::Enforce {
        if !dynamic_country_drift_is_fatal(cfg, configured_dynamic) {
            warn!(
                "[exit] 动态老号 id={account_id} 连续 {reprobe_rounds} 轮实测 country={last_observed} 与预期 {expected} 偏差；保留当前 {{country}} 模板，不固化路由"
            );
            return Ok((Some(last_proxy), last_seed));
        }
        anyhow::bail!("account_exit_country_drift_unbound: account_id={account_id} exit={last_observed} expected={expected}");
    }
    Ok((Some(last_proxy), last_seed))
}

/// 注册/后链路风险失败后的统一冷却入口（内存即时 + SQLite 持久）。
pub fn cooldown_candidate(cfg: &super::RegisterConfig, reason: &str) {
    if let Some(info) = cfg.exit_preflight.as_ref() {
        if !info.ip.is_empty() {
            cooldown_ip(&info.ip, reason);
            if let Some(store) = exit_store(cfg) {
                let _ = store.cooldown_exit_ip(
                    &info.ip,
                    reason,
                    super::store::now_ts(),
                    COOLDOWN_IP_TTL.as_secs() as i64,
                );
            }
        }
    }
}

/// 后链路公共入口：按持久指纹 country_code 解析/校验账号绑定代理。
/// 静态直连把固定 URL 写回局部 cfg；动态 `{sid}` 只把国家约束与可轮换的原始模板
/// 恢复到局部 cfg，保留 seed/template 供 warmup 各轮派生新 sid（绝不固化旧 sid）。
pub async fn pin_account_proxy(
    cfg: &mut super::RegisterConfig,
    account_id: i64,
) -> anyhow::Result<()> {
    if cfg.dry_run {
        // dry-run/离线单测承诺不发网络；真实后链路 cfg 由 live 配置构建。
        return Ok(());
    }
    let expected = cfg
        .fingerprint
        .as_ref()
        .map(|fp| fp.country_code.clone())
        .unwrap_or_default();
    let index = account_id.max(0) as usize;
    let bound_before = exit_store(cfg)
        .and_then(|s| s.get_account_route(account_id).ok().flatten());
    let configured_dynamic = cfg.exit_dynamic_sid || configured_dynamic_sid(cfg);
    let was_dynamic = bound_before.as_ref().is_some_and(|r| {
        r.proxy_mode == ROUTE_MODE_DYNAMIC_SID
            || is_legacy_v14_dynamic_route(r, configured_dynamic)
    });
    let legacy_dynamic = bound_before.is_none() && configured_dynamic;
    let (resolved, winning_seed) = resolve_account_proxy_inner(cfg, account_id, &expected).await?;
    if let Some(proxy) = resolved {
        if was_dynamic || legacy_dynamic {
            let country = bound_before
                .as_ref()
                .and_then(|r| normalized_country(Some(&r.country)))
                .or_else(|| normalized_country(Some(&expected)))
                .or_else(|| normalized_country(cfg.fp_country.as_deref()))
                .unwrap_or_default();
            if let Some(seed) = winning_seed {
                cfg.proxy_sid_seed = seed;
            }
            restore_dynamic_source(cfg, &country, index);
        } else {
            cfg.proxy = Some(proxy);
            // 静态绑定是具体固定 URL；清掉模板避免后续误以为还能换 sid。
            cfg.proxy_sid_template = None;
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct TierWindowState {
    window_start: Instant,
    consecutive_rejections: u32,
    cooled_until: Option<Instant>,
}

/// 进程级出口 IP 去重 + 冷却 + 指纹档位熔断状态表（有界、无外部依赖）。
#[derive(Debug, Default)]
pub struct ExitGuard {
    org_cache: HashMap<String, (String, Instant)>,
    claimed_ips: HashMap<String, Instant>,
    cooled_ips: HashMap<String, Instant>,
    cooled_proxy_hosts: HashMap<String, Instant>,
    tiers: HashMap<String, TierWindowState>,
}

impl ExitGuard {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_map<V>(map: &mut HashMap<String, V>, now: Instant, expires_of: impl Fn(&V) -> Instant) {
        map.retain(|_, v| expires_of(v) > now);
        if map.len() > MAX_CACHE_ENTRIES {
            let overflow = map.len() - MAX_CACHE_ENTRIES;
            let mut entries: Vec<(String, Instant)> =
                map.iter().map(|(k, v)| (k.clone(), expires_of(v))).collect();
            entries.sort_by_key(|(_, exp)| *exp);
            for (k, _) in entries.into_iter().take(overflow) {
                map.remove(&k);
            }
        }
    }

    pub fn cached_org_at(&mut self, ip: &str, now: Instant) -> Option<String> {
        let ip = ip.trim();
        if ip.is_empty() {
            return None;
        }
        Self::prune_map(&mut self.org_cache, now, |(_, exp)| *exp);
        self.org_cache.get(ip).map(|(org, _)| org.clone())
    }

    pub fn cache_org_at(&mut self, ip: &str, org: &str, now: Instant) {
        let ip = ip.trim();
        if ip.is_empty() {
            return;
        }
        self.org_cache
            .insert(ip.to_string(), (org.trim().to_string(), now + ORG_CACHE_TTL));
        Self::prune_map(&mut self.org_cache, now, |(_, exp)| *exp);
    }

    pub fn is_ip_cooled_at(&mut self, ip: &str, now: Instant) -> bool {
        let ip = ip.trim();
        if ip.is_empty() {
            return false;
        }
        Self::prune_map(&mut self.cooled_ips, now, |exp| *exp);
        self.cooled_ips.get(ip).is_some_and(|&until| until > now)
    }

    pub fn cooldown_ip_at(&mut self, ip: &str, now: Instant) {
        let ip = ip.trim();
        if ip.is_empty() {
            return;
        }
        self.cooled_ips.insert(ip.to_string(), now + COOLDOWN_IP_TTL);
        Self::prune_map(&mut self.cooled_ips, now, |exp| *exp);
    }

    pub fn cooldown_proxy_host_at(&mut self, key: &str, now: Instant) {
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        self.cooled_proxy_hosts
            .insert(key, now + PROXY_HOST_COOLDOWN_TTL);
        Self::prune_map(&mut self.cooled_proxy_hosts, now, |exp| *exp);
    }

    pub fn is_proxy_host_cooled_at(&mut self, key: &str, now: Instant) -> bool {
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        Self::prune_map(&mut self.cooled_proxy_hosts, now, |exp| *exp);
        self.cooled_proxy_hosts
            .get(&key)
            .is_some_and(|&until| until > now)
    }

    /// 注册前原子占用一个物理出口 IP：已在冷却或 30 分钟内已被其它注册使用则拒绝。
    pub fn try_claim_registration_ip_at(
        &mut self,
        ip: &str,
        now: Instant,
    ) -> Result<(), &'static str> {
        let ip = ip.trim();
        if ip.is_empty() {
            return Ok(());
        }
        if self.is_ip_cooled_at(ip, now) {
            return Err("proxy_exit_cooled_down");
        }
        Self::prune_map(&mut self.claimed_ips, now, |exp| *exp);
        if self.claimed_ips.contains_key(ip) {
            return Err("proxy_exit_already_used");
        }
        self.claimed_ips.insert(ip.to_string(), now + CLAIM_IP_TTL);
        Self::prune_map(&mut self.claimed_ips, now, |exp| *exp);
        Ok(())
    }

    pub fn record_tier_success_at(&mut self, tier: &str, now: Instant) {
        let key = tier.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        self.tiers.insert(
            key,
            TierWindowState {
                window_start: now,
                consecutive_rejections: 0,
                cooled_until: None,
            },
        );
    }

    pub fn record_tier_risk_rejection_at(&mut self, tier: &str, now: Instant) -> bool {
        let key = tier.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        let state = self.tiers.entry(key).or_insert(TierWindowState {
            window_start: now,
            consecutive_rejections: 0,
            cooled_until: None,
        });
        if now.duration_since(state.window_start) > TIER_WINDOW {
            state.window_start = now;
            state.consecutive_rejections = 0;
        }
        state.consecutive_rejections = state.consecutive_rejections.saturating_add(1);
        if state.consecutive_rejections >= TIER_COOLDOWN_THRESHOLD {
            state.cooled_until = Some(now + TIER_COOLDOWN_TTL);
            return true;
        }
        false
    }

    pub fn cooled_tiers_at(&mut self, now: Instant) -> Vec<String> {
        self.tiers.retain(|_, s| {
            s.cooled_until.is_some_and(|u| u > now)
                || now.duration_since(s.window_start) <= TIER_WINDOW
        });
        self.tiers
            .iter()
            .filter_map(|(k, s)| s.cooled_until.is_some_and(|u| u > now).then(|| k.clone()))
            .collect()
    }
}

static GLOBAL_EXIT_GUARD: OnceLock<Mutex<ExitGuard>> = OnceLock::new();

fn guard() -> &'static Mutex<ExitGuard> {
    GLOBAL_EXIT_GUARD.get_or_init(|| Mutex::new(ExitGuard::new()))
}

pub fn is_ip_cooled(ip: &str) -> bool {
    guard()
        .lock()
        .map(|mut g| g.is_ip_cooled_at(ip, Instant::now()))
        .unwrap_or(false)
}

pub fn cooldown_ip(ip: &str, reason: &str) {
    let ip = ip.trim();
    if ip.is_empty() {
        return;
    }
    if let Ok(mut g) = guard().lock() {
        g.cooldown_ip_at(ip, Instant::now());
    }
    warn!("[exit] 出口 IP={ip} 进入 10m 冷却（原因: {reason}）");
}

pub fn try_claim_registration_ip(ip: &str) -> Result<(), &'static str> {
    match guard().lock() {
        Ok(mut g) => g.try_claim_registration_ip_at(ip, Instant::now()),
        Err(_) => Ok(()),
    }
}

pub fn record_tier_success(tier: &str) {
    if let Ok(mut g) = guard().lock() {
        g.record_tier_success_at(tier, Instant::now());
    }
}

pub fn record_tier_risk_rejection(tier: &str) {
    if let Ok(mut g) = guard().lock() {
        if g.record_tier_risk_rejection_at(tier, Instant::now()) {
            warn!("[fp] 指纹档位 {tier} 15m 内连续命中风控 403/429，进入 15m 冷却避让");
        }
    }
}

pub fn cooled_tiers() -> Vec<String> {
    guard()
        .lock()
        .map(|mut g| g.cooled_tiers_at(Instant::now()))
        .unwrap_or_default()
}

/// 从错误文本粗判是否为 403/429/CF 风险拒绝（用于驱动出口 IP 与指纹档位冷却）。
pub fn is_risk_rejection_error(err: &anyhow::Error) -> bool {
    let lower = format!("{err:#}").to_ascii_lowercase();
    [
        "http 403",
        "http 429",
        "挑战页",
        "cloudflare",
        "__cf_bm",
        "registration_disallowed",
        "unusual activity",
    ]
    .iter()
    .any(|m| lower.contains(m))
}

/// 提取代理 URL 的规范化 `host:port` 小写键（忽略 scheme 与 userinfo）。
pub fn proxy_host_key(proxy_url: &str) -> Option<String> {
    let trimmed = proxy_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = match trimmed.split_once("://") {
        Some((_, rest)) => rest,
        None => trimmed,
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    }
    .trim()
    .to_ascii_lowercase();
    if hostport.is_empty() {
        return None;
    }
    Some(hostport)
}

pub fn cooldown_proxy_host(proxy_url: &str, reason: &str) {
    let Some(key) = proxy_host_key(proxy_url) else {
        return;
    };
    if let Ok(mut g) = guard().lock() {
        g.cooldown_proxy_host_at(&key, Instant::now());
    }
    warn!(
        "[exit] 代理节点 {key} 进入 {}s 冷却（原因: {reason}）",
        PROXY_HOST_COOLDOWN_TTL.as_secs()
    );
}

pub fn is_proxy_host_cooled(proxy_url: &str) -> bool {
    let Some(key) = proxy_host_key(proxy_url) else {
        return false;
    };
    guard()
        .lock()
        .map(|mut g| g.is_proxy_host_cooled_at(&key, Instant::now()))
        .unwrap_or(false)
}

/// 检测代理鉴权失败、配额耗尽、隧道拒绝或连接被拒等节点级错误。
pub fn is_proxy_auth_or_quota_error(err: &anyhow::Error) -> bool {
    let lower = format!("{err:#}").to_ascii_lowercase();
    [
        "407",
        "proxy authentication",
        "non 200 code: 403",
        "quota",
        "connection refused",
        "tunnel",
    ]
    .iter()
    .any(|m| lower.contains(m))
}

/// 探测代理出口完整画像（物理 IP + 两位国家码 + best-effort ASN 组织名），可选透传设备指纹。
pub async fn probe_exit_info_with_fp(
    proxy: Option<&str>,
    check_asn: bool,
    fp: Option<&crate::fingerprint::DeviceFingerprint>,
) -> Option<ExitInfo> {
    let proxy = proxy.map(str::trim).filter(|p| !p.is_empty())?;
    let ua = fp
        .map(|f| f.user_agent.as_str())
        .unwrap_or(DEFAULT_USER_AGENT);
    let emulation = fp
        .and_then(|f| http::parse_emulation(&f.emulation))
        .or(Some(http::DEFAULT_EMULATION));
    let client = match http::Client::build_with_timeout(
        ua,
        Some(proxy),
        http::RetryPolicy::default(),
        emulation,
        GEO_PROBE_TIMEOUT_SECS,
    ) {
        Ok(c) => c,
        Err(err) => {
            debug!("[exit] 出口探测跳过（client 构造失败）: {err:#}");
            return None;
        }
    };
    let trace_spec = http::RequestSpec::get("fp.geo_probe", GEO_TRACE_URL).with_headers(vec![
        ("accept".to_string(), "text/plain,text/html".to_string()),
        ("cache-control".to_string(), "no-cache".to_string()),
    ]);
    let resp = match client.execute(&trace_spec).await {
        Ok(r) if r.is_success() => r,
        Ok(r) => {
            debug!("[exit] trace 探测失败：HTTP {}", r.status);
            return None;
        }
        Err(err) => {
            debug!("[exit] trace 探测失败: {err:#}");
            return None;
        }
    };
    let (ip_opt, country_opt) = parse_trace_exit(http::body_string(&resp));
    let ip = ip_opt.unwrap_or_default();
    let country = country_opt.unwrap_or_default();
    if ip.is_empty() && country.is_empty() {
        return None;
    }

    let mut org = String::new();
    if check_asn && !ip.is_empty() {
        let cached = guard()
            .lock()
            .ok()
            .and_then(|mut g| g.cached_org_at(&ip, Instant::now()));
        if let Some(hit) = cached {
            org = hit;
        } else if let Ok(asn_client) = http::Client::build_with_timeout(
            ua,
            Some(proxy),
            http::RetryPolicy {
                max_attempts: 1,
                base_delay_ms: 200,
                retry_on_429: false,
            },
            emulation,
            ASN_PROBE_TIMEOUT_SECS,
        ) {
            let asn_spec = http::RequestSpec::get("fp.asn_probe", ASN_PROBE_URL).with_headers(vec![
                ("accept".to_string(), "application/json".to_string()),
                ("cache-control".to_string(), "no-cache".to_string()),
            ]);
            if let Ok(asn_resp) = asn_client.execute(&asn_spec).await {
                if asn_resp.is_success() {
                    if let Some(parsed_org) = parse_asn_org_json(http::body_string(&asn_resp)) {
                        org = parsed_org;
                        if let Ok(mut g) = guard().lock() {
                            g.cache_org_at(&ip, &org, Instant::now());
                        }
                    }
                }
            }
        }
    }

    info!(
        "[exit] 出口探测: ip={} country={} org={}",
        if ip.is_empty() { "-" } else { &ip },
        if country.is_empty() { "-" } else { &country },
        if org.is_empty() { "-" } else { &org },
    );
    Some(ExitInfo { ip, country, org })
}

/// 探测代理出口完整画像（物理 IP + 两位国家码 + best-effort ASN 组织名）。
pub async fn probe_exit_info(proxy: Option<&str>, check_asn: bool) -> Option<ExitInfo> {
    probe_exit_info_with_fp(proxy, check_asn, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_trace_ip_country_and_asn_org_json() {
        let trace = "fl=123\nh=cloudflare.com\nip=198.51.100.42\nts=1797600000\nloc=jp\n";
        let (ip, cc) = parse_trace_exit(trace);
        assert_eq!(ip.as_deref(), Some("198.51.100.42"));
        assert_eq!(cc.as_deref(), Some("JP"));

        assert_eq!(
            parse_asn_org_json(r#"{"ip":"1.2.3.4","asn_org":"Comcast Cable Communications, LLC"}"#).as_deref(),
            Some("Comcast Cable Communications, LLC")
        );
        assert_eq!(
            parse_asn_org_json(r#"{"ip":"1.2.3.4","org":"AS14061 DigitalOcean, LLC"}"#).as_deref(),
            Some("AS14061 DigitalOcean, LLC")
        );
    }

    #[test]
    fn datacenter_asn_filter_rejects_hosting_and_allows_residential_isps() {
        for bad in [
            "AS14061 DigitalOcean, LLC",
            "Amazon.com, Inc. (AWS)",
            "Hetzner Online GmbH",
            "OVH SAS",
            "Vultr Holdings, LLC",
            "M247 Europe SRL",
            "Google Cloud",
            "Example Hosting & Colocation Ltd",
        ] {
            assert!(is_low_quality_proxy_org(bad), "应拒绝机房 ASN: {bad}");
        }
        for good in [
            "Comcast Cable Communications, LLC",
            "AT&T Services, Inc.",
            "Deutsche Telekom AG",
            "NTT Communications Corporation",
            "Charter Communications Inc",
            "",
        ] {
            assert!(!is_low_quality_proxy_org(good), "不应误杀住宅 ISP: {good}");
        }
    }

    #[test]
    fn exit_guard_prevents_ip_collision_and_cools_bad_ips_and_tiers() {
        let mut g = ExitGuard::new();
        let t0 = Instant::now();

        assert_eq!(g.try_claim_registration_ip_at("198.51.100.1", t0), Ok(()));
        assert_eq!(
            g.try_claim_registration_ip_at("198.51.100.1", t0 + Duration::from_secs(60)),
            Err("proxy_exit_already_used")
        );
        assert_eq!(
            g.try_claim_registration_ip_at("198.51.100.1", t0 + CLAIM_IP_TTL + Duration::from_secs(1)),
            Ok(()),
            "过期后允许复用"
        );

        g.cooldown_ip_at("203.0.113.9", t0);
        assert!(g.is_ip_cooled_at("203.0.113.9", t0 + Duration::from_secs(30)));
        assert_eq!(
            g.try_claim_registration_ip_at("203.0.113.9", t0 + Duration::from_secs(30)),
            Err("proxy_exit_cooled_down")
        );

        assert!(!g.record_tier_risk_rejection_at("Chrome149:windows", t0));
        assert!(!g.record_tier_risk_rejection_at("Chrome149:windows", t0 + Duration::from_secs(10)));
        assert!(g.record_tier_risk_rejection_at("Chrome149:windows", t0 + Duration::from_secs(20)));
        assert_eq!(
            g.cooled_tiers_at(t0 + Duration::from_secs(30)),
            vec!["chrome149:windows".to_string()]
        );
        g.record_tier_success_at("Chrome149:windows", t0 + Duration::from_secs(40));
        assert!(g.cooled_tiers_at(t0 + Duration::from_secs(41)).is_empty());
    }

    #[test]
    fn renders_country_and_region_placeholders_case_safely() {
        assert_eq!(
            render_country_placeholders("u-region-{country}-sid-{sid}:p", Some("jp")),
            "u-region-JP-sid-{sid}:p"
        );
        assert_eq!(
            render_country_placeholders("u-cc-{region_lower}-sid-{sid}:p", Some("DE")),
            "u-cc-de-sid-{sid}:p"
        );
        assert_eq!(
            render_country_placeholders("u-region-{country}-sid-{sid}:p", None),
            "u-region-{country}-sid-{sid}:p"
        );
    }

    #[test]
    fn only_dynamic_or_multi_entry_pools_claim_registration_exit() {
        let mut static_cfg = super::super::RegisterConfig::default();
        static_cfg.proxy = Some("http://u:p@static.example.io:3010".into());
        assert!(!should_claim_registration_exit(&static_cfg), "单静态代理必须跳过防撞声明，避免自锁");
        let mut dynamic = static_cfg.clone();
        dynamic.proxy_sid_template = Some("u-region-US-sid-{sid}:p".into());
        assert!(should_claim_registration_exit(&dynamic), "动态 {{sid}} 可能撞同一物理 IP，必须声明");
        // P0/P1：真正决定路由类型的是展开前的配置；内联 {sid} 即使没有单独模板也必须识别。
        let mut inline = super::super::RegisterConfig::default();
        inline.proxy = Some("http://u-region-{country}-sid-{sid}:p@inline.example.io:3010".into());
        assert!(inline.proxy_sid_template.is_none());
        assert!(configured_dynamic_sid(&inline), "内联 {{sid}} 必须在展开前识别为动态");
        assert!(should_claim_registration_exit(&inline));
        inline.proxy = Some("http://u:p@inline-static.example.io:3010".into());
        assert!(!configured_dynamic_sid(&inline));
        assert!(!should_claim_registration_exit(&inline));
    }

    #[test]
    fn dynamic_country_drift_only_fatal_without_country_placeholder() {
        let mut inline = super::super::RegisterConfig::default();
        inline.proxy = Some("http://u-region-{country}-sid-{sid}:p@geo.example.io:3010".into());
        assert!(has_country_placeholder(&inline));
        assert!(!dynamic_country_drift_is_fatal(&inline, true), "带 {{country}} 占位只告警，留给三轮同国 sid 自愈");
        inline.proxy = Some("http://u-region-US-sid-{sid}:p@fixed-geo.example.io:3010".into());
        assert!(!has_country_placeholder(&inline));
        assert!(dynamic_country_drift_is_fatal(&inline, true), "无国家占位且实测跨国必须报错");
        assert!(!dynamic_country_drift_is_fatal(&inline, false), "静态直连沿用原校验策略");
    }

    #[test]
    fn country_placeholders_render_in_proxy_expansion_when_country_known() {
        let mut cfg = super::super::RegisterConfig::default();
        cfg.fp_country = Some("JP".into());
        cfg.proxy = Some("http://u-region-{country}-sid-{sid}:p@jp.example.io:3010".into());
        cfg.proxy_sid_template = Some("u-region-{country}-sid-{sid}:p".into());
        cfg.proxy_sid_seed = "country-render".into();
        assert!(!cfg.proxy_for_account(9).unwrap().contains('{'));
        cfg.fp_country = Some("US".into());
        assert!(cfg.proxy_for_account(9).unwrap().contains("region-US"));
    }

    #[test]
    fn default_proxy_countries_all_have_fingerprint_profiles_and_random_pool_never_leaks_placeholder() {
        for cc in DEFAULT_PROXY_COUNTRIES {
            assert!(
                crate::fingerprint::COUNTRY_PROFILES.iter().any(|p| p.code == *cc),
                "DEFAULT_PROXY_COUNTRIES 中的 {cc} 缺少对应设备指纹画像"
            );
        }
        assert_eq!(
            parse_proxy_country_list("us, gb  DE\njp,us,invalid,12,FR"),
            vec!["US", "GB", "DE", "JP", "FR"]
        );
        let two = vec!["US".to_string(), "JP".to_string()];
        for _ in 0..10 {
            assert_eq!(pick_random_proxy_country(&two, Some("US")).as_deref(), Some("JP"));
        }
        let mut cfg = super::super::RegisterConfig::default();
        cfg.proxy = Some("http://u-region-{country}-sid-{sid}:p@geo.example.io:3010".into());
        cfg.proxy_sid_seed = "rand-test".into();
        cfg.proxy_random_country = true;
        cfg.proxy_countries = vec!["GB".into(), "DE".into(), "JP".into()];
        let expanded = cfg.proxy_for_account(1).unwrap();
        assert!(!expanded.contains('{'), "随机国家池模式下绝不能泄露字面量占位符: {expanded}");
        assert!(
            expanded.contains("region-GB-") || expanded.contains("region-DE-") || expanded.contains("region-JP-"),
            "应从自定义国家池抽选: {expanded}"
        );
        // 既有 US 账号显式绑定 fp_country=US 时，必须严格走 US 不漂移。
        cfg.fp_country = Some("US".into());
        assert!(cfg.proxy_for_account(1).unwrap().contains("region-US-"));
    }

    #[test]
    fn proxy_host_key_and_cooldown_isolate_faulty_proxy_nodes() {
        assert_eq!(
            proxy_host_key("http://user:pass@Proxy.Example.IO:3010").as_deref(),
            Some("proxy.example.io:3010")
        );
        assert_eq!(
            proxy_host_key("socks5h://u:p@ss@198.51.100.7:1080/path").as_deref(),
            Some("198.51.100.7:1080")
        );
        assert_eq!(
            proxy_host_key("GATEWAY.LOCAL:8080").as_deref(),
            Some("gateway.local:8080")
        );
        assert_eq!(proxy_host_key(""), None);
        assert_eq!(proxy_host_key("http://user:pass@"), None);

        let mut g = ExitGuard::new();
        let t0 = Instant::now();
        let key = proxy_host_key("http://u:p@bad-node.example.io:3010").unwrap();
        assert!(!g.is_proxy_host_cooled_at(&key, t0));
        g.cooldown_proxy_host_at(&key, t0);
        assert!(g.is_proxy_host_cooled_at(&key, t0 + Duration::from_secs(60)));
        assert!(!g.is_proxy_host_cooled_at(&key, t0 + PROXY_HOST_COOLDOWN_TTL + Duration::from_secs(1)));

        let url_a = "http://user-sid-1:pass@global-cooldown-unit.invalid:3128";
        let url_b = "http://user-sid-2:pass@GLOBAL-COOLDOWN-UNIT.INVALID:3128";
        assert!(!is_proxy_host_cooled(url_a));
        cooldown_proxy_host(url_a, "test_407");
        assert!(is_proxy_host_cooled(url_b));

        for msg in [
            "HTTP 407 Proxy Authentication Required",
            "tunnel error: non 200 code: 403",
            "account quota exceeded",
            "tcp connection refused",
        ] {
            assert!(is_proxy_auth_or_quota_error(&anyhow::anyhow!(msg)), "应识别代理节点故障: {msg}");
        }
        assert!(!is_proxy_auth_or_quota_error(&anyhow::anyhow!("timeout waiting for body")));
    }
}

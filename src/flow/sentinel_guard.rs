//! 跨层指纹一致性契约守卫、动态 SDK 资产管理与 Sentinel 载荷基线观测（非 VM 基础组件）。
//!
//! 职责划分：
//! 1. [`FingerprintContractGuard`]：校验 `wreq` TLS 档位、HTTP 头（UA / `accept-language`）、
//!    `DeviceFingerprint` 与 Sentinel [`Profile`] 是否严格自洽，避免跨 OS / 跨版本 /
//!    跨时区矛盾静默进入风控模型；同时按浏览器引擎（Chromium / Gecko / WebKit）裁剪窗口键。
//! 2. [`SdkAssetManager`]：缓存实时预热拉取的 `sdk.js` / `frame.html` 版本号、`ETag`、
//!    `Last-Modified` 与真实页面脚本源，向 `SentinelSource::with_page_metadata` 透传观测值。
//! 3. [`SentinelMetricsObserver`]：按 `(flow, engine)` 持续统计 `p` / `t` / `so` 字节长度、
//!    成功率与短载荷基线告警，方便在控制台或日志中第一时间捕捉上游 `sdk.js` 漂移。

use crate::fingerprint::DeviceFingerprint;
use crate::token::{Profile, WIN_KEYS};
use anyhow::{bail, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;

// ─────────────────────────── 1. 浏览器引擎与跨层契约守卫 ───────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserEngineKind {
    Chromium,
    Gecko,
    WebKit,
}

impl BrowserEngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserEngineKind::Chromium => "chromium",
            BrowserEngineKind::Gecko => "gecko",
            BrowserEngineKind::WebKit => "webkit",
        }
    }
}

/// 根据 UA 与 `navigator.platform` 推断浏览器内核，防止跨引擎挂载不合法属性。
pub fn detect_browser_engine(user_agent: &str, platform: &str) -> BrowserEngineKind {
    let ua = user_agent.to_ascii_lowercase();
    let plat = platform.to_ascii_lowercase();
    if plat.contains("iphone")
        || plat.contains("ipad")
        || ua.contains("iphone")
        || ua.contains("ipad")
        || ua.contains("crios/")
        || ua.contains("fxios/")
        || ua.contains("edgios/")
    {
        return BrowserEngineKind::WebKit;
    }
    if ua.contains("firefox/") {
        return BrowserEngineKind::Gecko;
    }
    if ua.contains("safari/") && !ua.contains("chrome/") && !ua.contains("chromium/") {
        return BrowserEngineKind::WebKit;
    }
    BrowserEngineKind::Chromium
}

/// 按浏览器内核裁剪窗口探测键（对标多内核浏览器的真实 `window` 属性集）。
pub fn filter_window_keys_for_engine(engine: BrowserEngineKind, keys: &[&str]) -> Vec<String> {
    keys.iter()
        .filter(|&&key| match key {
            "chrome"
            | "navigatorConnection"
            | "styleMedia"
            | "onsearch"
            | "onappinstalled"
            | "onbeforeinstallprompt" => engine == BrowserEngineKind::Chromium,
            "requestIdleCallback" | "cancelIdleCallback" => engine != BrowserEngineKind::WebKit,
            _ => true,
        })
        .map(|s| (*s).to_string())
        .collect()
}

/// 获取与给定画像内核匹配的默认窗口探测键集合。
pub fn default_window_keys_for_profile(profile: &Profile) -> Vec<String> {
    let engine = detect_browser_engine(&profile.user_agent, &profile.platform);
    filter_window_keys_for_engine(engine, &WIN_KEYS)
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractViolation {
    pub code: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractReport {
    pub ok: bool,
    pub engine: String,
    pub violations: Vec<ContractViolation>,
}

impl ContractReport {
    pub fn summary(&self) -> String {
        if self.violations.is_empty() {
            return format!("ok(engine={})", self.engine);
        }
        let items: Vec<String> = self
            .violations
            .iter()
            .map(|v| format!("[{}] {}", v.code, v.message))
            .collect();
        items.join("; ")
    }
}

fn extract_chrome_major(ua: &str) -> Option<String> {
    for prefix in ["Chrome/", "Chromium/", "Edg/"] {
        if let Some(idx) = ua.find(prefix) {
            let rest = &ua[idx + prefix.len()..];
            let major: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !major.is_empty() {
                return Some(major);
            }
        }
    }
    None
}

fn extract_firefox_major(ua: &str) -> Option<String> {
    if let Some(idx) = ua.find("Firefox/") {
        let rest = &ua[idx + "Firefox/".len()..];
        let major: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !major.is_empty() {
            return Some(major);
        }
    }
    None
}

fn extract_digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn primary_lang(header: &str) -> String {
    header
        .split(',')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// 跨层指纹一致性契约校验器。
pub struct FingerprintContractGuard;

impl FingerprintContractGuard {
    /// 执行 7 维跨层自洽校验（不阻断，只返回结构化报告）。
    pub fn validate(
        profile: &Profile,
        accept_language: &str,
        fp: Option<&DeviceFingerprint>,
    ) -> ContractReport {
        let engine = detect_browser_engine(&profile.user_agent, &profile.platform);
        let mut violations = Vec::new();

        let ua_low = profile.user_agent.to_ascii_lowercase();
        let plat_low = profile.platform.to_ascii_lowercase();

        // 1) OS ↔ navigator.platform 一致性
        if ua_low.contains("windows nt") && !plat_low.starts_with("win") {
            violations.push(ContractViolation {
                code: "os_platform_mismatch".into(),
                severity: "error".into(),
                message: format!(
                    "UA 声称 Windows 但 navigator.platform={:?}",
                    profile.platform
                ),
            });
        } else if (ua_low.contains("macintosh") || ua_low.contains("mac os x"))
            && !plat_low.contains("mac")
        {
            violations.push(ContractViolation {
                code: "os_platform_mismatch".into(),
                severity: "error".into(),
                message: format!(
                    "UA 声称 macOS 但 navigator.platform={:?}",
                    profile.platform
                ),
            });
        } else if (ua_low.contains("x11; linux") || ua_low.contains("linux x86_64"))
            && !plat_low.contains("linux")
        {
            violations.push(ContractViolation {
                code: "os_platform_mismatch".into(),
                severity: "error".into(),
                message: format!(
                    "UA 声称 Linux 但 navigator.platform={:?}",
                    profile.platform
                ),
            });
        }

        // 2) UA Chrome 主版本 ↔ ua_brands 一致性
        let ua_major = extract_chrome_major(&profile.user_agent);
        if let Some(ref major) = ua_major {
            for b in &profile.ua_brands {
                let bl = b.brand.to_ascii_lowercase();
                if (bl.contains("chrome") || bl.contains("chromium") || bl.contains("edge"))
                    && !b.version.is_empty()
                    && b.version != *major
                {
                    violations.push(ContractViolation {
                        code: "ua_brand_version_mismatch".into(),
                        severity: "error".into(),
                        message: format!(
                            "UA 主版本 Chrome/{major} 与 ua_brands({} v={}) 不一致",
                            b.brand, b.version
                        ),
                    });
                }
            }
            if !profile.chrome_full_version.is_empty() {
                let full_major = profile.chrome_full_version.split('.').next().unwrap_or("");
                if !full_major.is_empty() && full_major != major {
                    violations.push(ContractViolation {
                        code: "ua_full_version_mismatch".into(),
                        severity: "error".into(),
                        message: format!(
                            "UA 主版本 Chrome/{major} 与 chrome_full_version={} 不一致",
                            profile.chrome_full_version
                        ),
                    });
                }
            }
        }

        // 3) 若提供了 DeviceFingerprint，核对 TLS emulation 档位 ↔ UA 主版本 ↔ sec-ch-ua-platform
        if let Some(fp) = fp {
            let emu_digits = extract_digits(&fp.emulation);
            if let Some(ref major) = ua_major {
                if !emu_digits.is_empty() && emu_digits != *major {
                    violations.push(ContractViolation {
                        code: "tls_ua_version_mismatch".into(),
                        severity: "error".into(),
                        message: format!(
                            "TLS 档位 {} 与 UA 主版本 Chrome/{major} 不一致",
                            fp.emulation
                        ),
                    });
                }
            }
            let ch_plat = fp
                .sec_ch_ua_platform
                .trim()
                .trim_matches('"')
                .to_ascii_lowercase();
            if ua_low.contains("windows nt") && !ch_plat.is_empty() && !ch_plat.contains("win") {
                violations.push(ContractViolation {
                    code: "client_hints_platform_mismatch".into(),
                    severity: "error".into(),
                    message: format!("UA 为 Windows 但 sec-ch-ua-platform={}", fp.sec_ch_ua_platform),
                });
            } else if ua_low.contains("macintosh")
                && !ch_plat.is_empty()
                && !ch_plat.contains("mac")
            {
                violations.push(ContractViolation {
                    code: "client_hints_platform_mismatch".into(),
                    severity: "error".into(),
                    message: format!("UA 为 macOS 但 sec-ch-ua-platform={}", fp.sec_ch_ua_platform),
                });
            }
        }

        // 3b) Gecko 内核专属一致性校验：版本与 TLS 档位对齐，且不得携带 Chromium 属性。
        if engine == BrowserEngineKind::Gecko {
            if profile.vendor == "Google Inc." || !profile.ua_brands.is_empty() {
                violations.push(ContractViolation {
                    code: "engine_attribute_mismatch".into(),
                    severity: "error".into(),
                    message: format!(
                        "Gecko 画像不应携带 Chromium 属性 (vendor={:?}, ua_brands_len={})",
                        profile.vendor,
                        profile.ua_brands.len()
                    ),
                });
            }
            if let Some(fp) = fp {
                let emu_digits = extract_digits(&fp.emulation);
                if let Some(ff_major) = extract_firefox_major(&profile.user_agent) {
                    if !emu_digits.is_empty() && emu_digits != ff_major {
                        violations.push(ContractViolation {
                            code: "tls_ua_version_mismatch".into(),
                            severity: "error".into(),
                            message: format!(
                                "TLS 档位 {} 与 UA 主版本 Firefox/{ff_major} 不一致",
                                fp.emulation
                            ),
                        });
                    }
                }
            }
        }

        // 4) Accept-Language 主语言 ↔ Profile.language 一致性
        let hdr_lang = primary_lang(accept_language);
        let prof_lang = primary_lang(&profile.language);
        if !hdr_lang.is_empty() && !prof_lang.is_empty() && hdr_lang != prof_lang {
            let hdr_base = hdr_lang.split('-').next().unwrap_or("");
            let prof_base = prof_lang.split('-').next().unwrap_or("");
            if hdr_base != prof_base {
                violations.push(ContractViolation {
                    code: "language_mismatch".into(),
                    severity: "warn".into(),
                    message: format!(
                        "HTTP Accept-Language 主语言({hdr_lang}) 与 Profile.language({prof_lang}) 跨语种不一致"
                    ),
                });
            }
        }

        // 5) 屏幕 / 可用区 / 视口几何自洽
        if profile.screen_width <= 0
            || profile.screen_height <= 0
            || profile.viewport_height <= 0
            || profile.avail_height > profile.screen_height
            || profile.viewport_height > profile.screen_height
        {
            violations.push(ContractViolation {
                code: "viewport_geometry_invalid".into(),
                severity: "error".into(),
                message: format!(
                    "屏幕几何矛盾: screen={}x{} avail_h={} viewport_h={} outer_h={}",
                    profile.screen_width,
                    profile.screen_height,
                    profile.avail_height,
                    profile.viewport_height,
                    profile.outer_height
                ),
            });
        }

        // 6) 时区偏移合法范围（UTC-12..UTC+14 => -720..=840 分钟）
        if !(-720..=840).contains(&profile.timezone_offset) {
            violations.push(ContractViolation {
                code: "timezone_offset_invalid".into(),
                severity: "error".into(),
                message: format!("时区偏移超出合理范围: {}", profile.timezone_offset),
            });
        }

        // 7) 页面脚本源非空校验
        if profile.page_script_source.trim().is_empty() {
            violations.push(ContractViolation {
                code: "page_script_source_empty".into(),
                severity: "warn".into(),
                message: "Profile.page_script_source 为空".into(),
            });
        }

        let has_error = violations.iter().any(|v| v.severity == "error");
        ContractReport {
            ok: !has_error,
            engine: engine.as_str().to_string(),
            violations,
        }
    }

    /// 结合环境变量 `SENTINEL_CONTRACT_STRICT` 执行守卫：
    /// * 缺省开启最高抗风控 strict 模式（存在 `error` 级冲突时 fail-closed 拦截）；
    /// * 显式设置 `KESTREL_CONTRACT_STRICT=0`/`false`（兼容 `SENTINEL_CONTRACT_STRICT`）时降为仅告警不阻断。
    pub fn is_strict_enabled() -> bool {
        match crate::env_compat::var("CONTRACT_STRICT") {
            Ok(v) => !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            ),
            Err(_) => true,
        }
    }

    pub fn enforce(
        profile: &Profile,
        accept_language: &str,
        fp: Option<&DeviceFingerprint>,
        strict_override: Option<bool>,
    ) -> Result<ContractReport> {
        let report = Self::validate(profile, accept_language, fp);
        if !report.violations.is_empty() {
            warn!(
                engine = %report.engine,
                ok = report.ok,
                summary = %report.summary(),
                "[sentinel-guard] 检测到跨层指纹契约告警"
            );
        }
        let strict = strict_override.unwrap_or_else(Self::is_strict_enabled);
        if strict && !report.ok {
            bail!("sentinel_contract_violation: {}", report.summary());
        }
        Ok(report)
    }
}

// ─────────────────────────── 2. 动态 SDK 资产管理器 ───────────────────────────

#[derive(Debug, Clone, Default, Serialize)]
pub struct SdkAssetSnapshot {
    pub sdk_url: String,
    pub sdk_version: String,
    pub etag: String,
    pub last_modified: String,
    pub page_script_source: Option<String>,
    pub build_id: Option<String>,
    pub observed_at_ms: u64,
}

/// 线程安全 SDK 资产元数据缓存（管理动态观测到的 `sdk.js` 版本、ETag 与页面脚本源）。
#[derive(Debug, Clone, Default)]
pub struct SdkAssetManager {
    inner: Arc<Mutex<SdkAssetSnapshot>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 从 `https://sentinel.openai.com/sentinel/<version>/sdk.js` 提取版本号。
pub fn parse_sdk_version_from_url(url: &str) -> Option<String> {
    let marker = "/sentinel/";
    let idx = url.find(marker)?;
    let rest = &url[idx + marker.len()..];
    let ver = rest.split('/').next()?.trim();
    if ver.is_empty() || ver == "sdk.js" {
        return None;
    }
    Some(ver.to_string())
}

impl SdkAssetManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_sdk_response(
        &self,
        sdk_url: &str,
        etag: Option<&str>,
        last_modified: Option<&str>,
    ) {
        if let Ok(mut g) = self.inner.lock() {
            let trimmed = sdk_url.trim();
            if !trimmed.is_empty() {
                if g.sdk_url != trimmed {
                    g.etag.clear();
                    g.last_modified.clear();
                }
                g.sdk_url = trimmed.to_string();
                if let Some(ver) = parse_sdk_version_from_url(trimmed) {
                    g.sdk_version = ver;
                }
            }
            if let Some(e) = etag.map(str::trim).filter(|s| !s.is_empty()) {
                g.etag = e.to_string();
            }
            if let Some(lm) = last_modified.map(str::trim).filter(|s| !s.is_empty()) {
                g.last_modified = lm.to_string();
            }
            g.observed_at_ms = now_ms();
        }
    }

    pub fn update_page_metadata(&self, page_script_source: Option<&str>, build_id: Option<&str>) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(s) = page_script_source.map(str::trim).filter(|s| !s.is_empty()) {
                g.page_script_source = Some(s.to_string());
            }
            if let Some(b) = build_id.map(str::trim).filter(|s| !s.is_empty()) {
                g.build_id = Some(b.to_string());
            }
            g.observed_at_ms = now_ms();
        }
    }

    pub fn snapshot(&self) -> SdkAssetSnapshot {
        self.inner.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

pub fn global_sdk_assets() -> &'static SdkAssetManager {
    static ASSETS: OnceLock<SdkAssetManager> = OnceLock::new();
    ASSETS.get_or_init(SdkAssetManager::new)
}

// ─────────────────────────── 3. 载荷基线观测指标 ───────────────────────────

#[derive(Debug, Clone, Default, Serialize)]
pub struct FlowEngineStats {
    pub flow: String,
    pub engine: String,
    pub total_calls: u64,
    pub error_calls: u64,
    pub p_min: usize,
    pub p_max: usize,
    pub p_sum: u64,
    pub t_min: usize,
    pub t_max: usize,
    pub t_sum: u64,
    pub so_count: u64,
    pub so_min: usize,
    pub so_max: usize,
    pub so_sum: u64,
    pub short_t_alerts: u64,
    pub short_so_alerts: u64,
}

#[derive(Debug, Clone)]
pub struct SentinelMetricsObserver {
    t_warn_min_len: usize,
    so_warn_min_len: usize,
    inner: Arc<Mutex<HashMap<(String, String), FlowEngineStats>>>,
}

impl Default for SentinelMetricsObserver {
    fn default() -> Self {
        let t_min = crate::env_compat::var_trimmed("T_MIN_WARN_LEN")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(512);
        let so_min = crate::env_compat::var_trimmed("SO_MIN_WARN_LEN")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(200);
        Self::with_thresholds(t_min, so_min)
    }
}

impl SentinelMetricsObserver {
    pub fn with_thresholds(t_warn_min_len: usize, so_warn_min_len: usize) -> Self {
        Self {
            t_warn_min_len,
            so_warn_min_len,
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn record_success(
        &self,
        flow: &str,
        engine: &str,
        p_len: usize,
        t_len: usize,
        so_len: Option<usize>,
    ) {
        let key = (flow.to_string(), engine.to_string());
        let mut short_t = false;
        let mut short_so = false;

        if let Ok(mut map) = self.inner.lock() {
            let entry = map.entry(key).or_insert_with(|| FlowEngineStats {
                flow: flow.to_string(),
                engine: engine.to_string(),
                ..Default::default()
            });
            entry.total_calls += 1;
            if entry.p_min == 0 || p_len < entry.p_min {
                entry.p_min = p_len;
            }
            if p_len > entry.p_max {
                entry.p_max = p_len;
            }
            entry.p_sum += p_len as u64;

            if t_len > 0 {
                if entry.t_min == 0 || t_len < entry.t_min {
                    entry.t_min = t_len;
                }
                if t_len > entry.t_max {
                    entry.t_max = t_len;
                }
                entry.t_sum += t_len as u64;
                if self.t_warn_min_len > 0 && t_len < self.t_warn_min_len {
                    entry.short_t_alerts += 1;
                    short_t = true;
                }
            }

            if let Some(sl) = so_len.filter(|&n| n > 0) {
                entry.so_count += 1;
                if entry.so_min == 0 || sl < entry.so_min {
                    entry.so_min = sl;
                }
                if sl > entry.so_max {
                    entry.so_max = sl;
                }
                entry.so_sum += sl as u64;
                if self.so_warn_min_len > 0 && sl < self.so_warn_min_len {
                    entry.short_so_alerts += 1;
                    short_so = true;
                }
            }
        }

        if short_t {
            warn!(
                flow = %flow,
                engine = %engine,
                t_len,
                threshold = self.t_warn_min_len,
                "[sentinel-metrics] t 载荷长度低于告警基线，可能存在上游 dx/sdk 变更"
            );
        }
        if short_so {
            warn!(
                flow = %flow,
                engine = %engine,
                so_len = so_len.unwrap_or(0),
                threshold = self.so_warn_min_len,
                "[sentinel-metrics] so 载荷长度低于告警基线，请检查 collector/snapshot 状态"
            );
        }
    }

    pub fn record_error(&self, flow: &str, engine: &str) {
        let key = (flow.to_string(), engine.to_string());
        if let Ok(mut map) = self.inner.lock() {
            let entry = map.entry(key).or_insert_with(|| FlowEngineStats {
                flow: flow.to_string(),
                engine: engine.to_string(),
                ..Default::default()
            });
            entry.total_calls += 1;
            entry.error_calls += 1;
        }
    }

    pub fn snapshot(&self) -> Vec<FlowEngineStats> {
        let mut list: Vec<FlowEngineStats> = self
            .inner
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| (&a.flow, &a.engine).cmp(&(&b.flow, &b.engine)));
        list
    }
}

pub fn global_metrics() -> &'static SentinelMetricsObserver {
    static OBS: OnceLock<SentinelMetricsObserver> = OnceLock::new();
    OBS.get_or_init(SentinelMetricsObserver::default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::sentinel::profile_from_fp;

    #[test]
    fn valid_generated_fingerprint_passes_contract_guard() {
        let fp = DeviceFingerprint::generate_for_country(Some("guard-ok-1"), Some("GB"));
        let profile = profile_from_fp(&fp);
        let report = FingerprintContractGuard::enforce(&profile, &fp.lang_full, Some(&fp), Some(true))
            .expect("自洽设备指纹应通过严格契约校验");
        assert!(report.ok);
        assert_eq!(report.engine, "chromium");
        assert!(report.violations.is_empty());
    }

    #[test]
    fn mismatched_os_and_tls_trigger_strict_rejection() {
        let mut fp = DeviceFingerprint::generate_for_country(Some("guard-bad-1"), Some("GB"));
        let mut profile = profile_from_fp(&fp);
        profile.user_agent =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36".into();
        profile.platform = "Linux x86_64".into();
        fp.emulation = "Chrome146".into();

        let err = FingerprintContractGuard::enforce(&profile, "fr-FR,fr;q=0.9", Some(&fp), Some(true))
            .expect_err("跨 OS 与跨 TLS 档位矛盾在 strict 模式下必须失败");
        let msg = format!("{err:#}");
        assert!(msg.contains("os_platform_mismatch"), "msg={msg}");
        assert!(msg.contains("tls_ua_version_mismatch"), "msg={msg}");
    }

    #[test]
    fn window_keys_filter_by_engine() {
        let raw = ["chrome", "requestIdleCallback", "navigator", "styleMedia"];
        let c = filter_window_keys_for_engine(BrowserEngineKind::Chromium, &raw);
        assert_eq!(c.len(), 4);
        let g = filter_window_keys_for_engine(BrowserEngineKind::Gecko, &raw);
        assert_eq!(g, vec!["requestIdleCallback", "navigator"]);
        let w = filter_window_keys_for_engine(BrowserEngineKind::WebKit, &raw);
        assert_eq!(w, vec!["navigator"]);
    }

    #[test]
    fn sdk_asset_manager_parses_version_and_tracks_headers() {
        let mgr = SdkAssetManager::new();
        mgr.update_sdk_response(
            "https://sentinel.openai.com/sentinel/20261031bd56/sdk.js",
            Some("\"etag-1\""),
            Some("Tue, 29 Dec 2026 00:00:00 GMT"),
        );
        let snap = mgr.snapshot();
        assert_eq!(snap.sdk_version, "20261031bd56");
        assert_eq!(snap.etag, "\"etag-1\"");
    }

    #[test]
    fn metrics_observer_tracks_short_payload_alerts() {
        let obs = SentinelMetricsObserver::with_thresholds(1000, 500);
        obs.record_success("chatgpt_checkout", "vm", 560, 960, Some(480));
        obs.record_success("chatgpt_checkout", "vm", 600, 2100, Some(750));
        obs.record_error("chatgpt_checkout", "vm");
        let stats = obs.snapshot();
        assert_eq!(stats.len(), 1);
        let st = &stats[0];
        assert_eq!(st.total_calls, 3);
        assert_eq!(st.error_calls, 1);
        assert_eq!(st.t_min, 960);
        assert_eq!(st.t_max, 2100);
        assert_eq!(st.short_t_alerts, 1);
        assert_eq!(st.short_so_alerts, 1);
    }
}

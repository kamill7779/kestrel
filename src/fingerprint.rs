//! 设备指纹生成器：每次注册现场抽一套**随机但自洽**的 Chrome 桌面画像（Windows / macOS）。
//!
//! 真相源是 Python 协议机（真机对齐版）`协议/fingerprint.py` 的
//! [`_gen_chrome`] / [`_format_brand_list`] / [`_apply_hardware`] /
//! [`generate_fingerprint`] / [`_COUNTRY_PROFILES`] / [`_WIN_SCREENS`] /
//! [`_HARDWARE_PROFILES`] / [`validate_fingerprint`]，本文件逐条照抄其取值与权重。
//!
//! 输出同时喂给三处，保证字节级一致（任何一处不同都会让整套指纹"穿帮"）：
//!   * HTTP 头 —— UA / `accept-language` / `sec-ch-ua*`（见 [`crate::flow::auth`]）
//!   * sentinel token profile —— [`crate::token::Profile`]（见 [`crate::flow::sentinel::profile_from_fp`]）
//!   * TLS/HTTP2 emulation —— `wreq_util::Emulation::Chrome152` / `Chrome153` / `Chrome154` / `Chrome157`
//!     （见 [`crate::flow::http`]；历史已落库账号继续兼容 `Chrome145`–`Chrome151`）
//!
//! ## 双平台画像
//!
//! Windows 返回 `Win64` UA / `Win32` navigator / `"Windows"` hint；macOS 返回
//! `Macintosh; Intel Mac OS X 10_15_7` UA / `MacIntel` / `"macOS"`，屏幕、DPR、
//! 内存、窗口几何、平台版本与高熵 arch 均按各自真机池生成，`vendor` 同为 Google Inc.。
//! 同一份画像还会注入 VM 的 `userAgentData.getHighEntropyValues` 与 WebGL，避免 JS 探测穿帮。
//!
//! ## 版本三兄弟必须分开，但必须**同属一个档位**（2026-11-18 修正）
//!
//! | 字段 | 值（示例，Chrome154 档） | 用在哪 |
//! |---|---|---|
//! | `ver` | `154` | `sec-ch-ua` 的 brand 版本（只有 major） |
//! | `ua_ver` | `154.0.0.0` | UA 里的缩减形式 `Chrome/154.0.0.0` |
//! | `full_ver` | `154.0.8037.100` | 高熵 `full-version-list` |
//!
//! 拿一个 `full_ver` 同时拼 UA 和 full-version-list 会造出自然界不存在的
//! `"Google Chrome";v="154.0.8037.100"`（UA）或 `Chrome/154.0.8037.100`。
//!
//! **硬规则：TLS 档位（`impersonate`）必须等于声称的版本。**
//! Python 协议机的规则是「TLS 档位必须等于声称的版本，比版本低更可疑」——
//! 升级 wreq-util 到支持 ML-DSA + Signature Algorithms GREASE + Chromium Trust Anchors 的版本后，
//! 活跃注册池使用 `chrome152/153/154/157` 四档（同时在 [`LEGACY_CHROME_VERSIONS`] 保留
//! `145–151` 供既有账号复用），**每个 TLS 档都配同版本的 UA / client hints / full-version-list**。
//!
//! ## 自洽规则（生成器保证，单测逐条校验）
//!
//! | 维度 | 取值 |
//! |---|---|
//! | 平台 | Windows / macOS 桌面画像（平台、UA、navigator、hints、屏幕几何同源） |
//! | UA 版本 | 与 TLS 档位同档：`Chrome/152.0.0.0` / `153.0.0.0` / `154.0.0.0` / `157.0.0.0` |
//! | TLS 档位 | `Chrome152` / `Chrome153` / `Chrome154` / `Chrome157`（== UA major == `sec-ch-ua` major） |
//! | sec-ch-ua | 每版本独立 GREASE 名称/版本与品牌排列（与 wreq-util 真机表逐项一致） |
//! | 高熵真值 | full-version-list（同档真实构建号）、arch/bitness/平台版本按 OS；Win11=15.0.0，macOS=15.3.0/14.7.0 |
//! | 时区 ↔ 语言 | 同一国家画像：[`COUNTRY_PROFILES`] 的一行，时区按权重抽 |
//! | 语言 | 3~5 个（池不足时按池长），带 `q=0.9/0.8/…` 递减；`locale == lang` |
//! | 屏幕 | Windows [`WIN_SCREENS`] 11 档 / macOS [`MAC_SCREENS`] 5 档 Retina 逻辑分辨率 |
//! | dpr | Windows [`DEVICE_PIXEL_RATIOS`] 5 档 / macOS 固定 Retina 2.0 |
//! | viewport | 最大化 Chrome 可视区：分别扣对应 OS 的系统栏与浏览器顶栏 |
//! | 硬件 | 核数 9 档；Windows memory {2,4,8}，macOS 规范截断值恒 8 |
//! | 组合空间 | Windows 11×5×9×3×4 + macOS 5×1×9×1×4 = [`DEVICE_COMBINATIONS`]（6120） |
//! | 触摸 | `max_touch_points = 0`、`is_mobile = false`、`has_touch = false` |
//! | fingerprint_id | `fp_` + `secrets.token_urlsafe(12)` 形态（12 字节 urlsafe base64，16 字符） |
//!
//! ## 随机源
//!
//! 不引入新依赖：`seed=None` 时取 `rand` 的系统随机 + 时钟纳秒；
//! `seed=Some(s)` 时用 `sha1("sentinel-rs/fp/v1/" || s)` 派生，再跑 SplitMix64，
//! 所以**同 seed 必然得到同一套指纹**（指纹 id 也一样），方便回归测试 / 复现线上画像。
//!
//! ## 环境变量
//!
//! * `SENTINEL_FP_SEED` —— 给定则确定性生成（同一 seed 可复现）。
//! * `SENTINEL_FP_COUNTRY` —— 强制区域（`JP` / `GB` / `DE` …，大小写不敏感），
//!   未命中 [`COUNTRY_PROFILES`] 时回退到 [`DEFAULT_COUNTRY_PROFILE`]
//!   （`UTC` + `en-US,en`，与 Python `_DEFAULT_COUNTRY_PROFILE` 相同）。
//! * `SENTINEL_FP_CHROME` —— 钉死 Chrome 版本档（活跃 `152/153/154/157` 或兼容 `145`–`151`）：
//!   版本表、UA、`sec-ch-ua`、TLS 档一起切，不会出现「UA 说 A、握手是 B」。
//!   与只覆盖 TLS 档的 `TURB_WREQ_EMULATION` 不同；后者仅排查用。
//! * `SENTINEL_USER_AGENT` / `SENTINEL_ACCEPT_LANGUAGE` —— 显式覆盖，**此时不随机**
//!   （本模块的 [`generate_from_env`] 由 [`crate::flow`] 决定是否调用，见那里的说明）。

use base64::Engine as _;
use sha1::{Digest, Sha1};

use crate::token::{parse_brands, Brand, ProfileOptions};

/// 指纹 id 的固定前缀（方便日志里和其它 id 区分）。
pub const FINGERPRINT_ID_PREFIX: &str = "fp_";

/// 现代 Chrome 的 GREASE 名称/版本/排列顺序随 major 轮换（与 wreq-util
/// 的 chrome145..157 profile 逐项一致），不能所有版本都写死同一个 `Not?A_Brand`。
/// 这两个常量仅为 Chrome154 的当前默认；实际生成一律读 [`ChromeVersion`]。
pub const GREASY_BRAND_NAME: &str = "Not A(Brand";
pub const GREASY_BRAND_VERSION: &str = "99";

/// `sec-ch-ua` / `fullVersionList` 的三个品牌槽位；每个 ChromeVersion 自带排列顺序。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChromeBrandSlot {
    Chromium,
    Grease,
    GoogleChrome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChromeBrandProfile {
    pub grease_brand: &'static str,
    pub grease_version: &'static str,
    /// 真机品牌排列（不是固定 Chromium→GREASE→Google Chrome）。
    pub order: [ChromeBrandSlot; 3],
}

use ChromeBrandSlot::{Chromium as BrandChromium, GoogleChrome as BrandGoogle, Grease as BrandGrease};

/// 高熵 client hints 真值（只有 Accept-CH 索取时才下发）。
pub const CHROME_UA_ARCH: &str = "x86";
pub const CHROME_UA_BITNESS: &str = "64";
/// 桌面 Chrome 的 model 是**空串的引号形式**：真机发的是 `sec-ch-ua-model: ""`。
///
/// 即 header 值本身是两个引号字符（不是"不发这个头"），所以这里是 `\"\"`。
pub const CHROME_UA_MODEL: &str = "\"\"";

/// Chrome 版本档位：**一个档位 = 一套自洽的版本三兄弟 + TLS 档**。
///
/// * `ver` —— `sec-ch-ua` 用的 major（`152` / `153` / `154` / `157`）
/// * `ua_ver` —— UA 用的缩减形式（`152.0.0.0` … `157.0.0.0`）
/// * `full_ver` —— 高熵 full-version-list 用的真实构建号（`154.0.8037.100`）
/// * `platform_version` —— `sec-ch-ua-platform-version`（Win11 = `15.0.0`）
/// * `impersonate` —— TLS/HTTP2 档位名（`chrome152/153/154/157`）
/// * `weight` —— 抽样权重（活跃池合计 100）
///
/// 不变量：`ver` == `ua_ver` 的 major == `impersonate` 的版本号 == `full_ver` 的 major。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChromeVersion {
    pub impersonate: &'static str,
    pub ver: &'static str,
    pub ua_ver: &'static str,
    pub full_ver: &'static str,
    pub platform_version: &'static str,
    pub brands: ChromeBrandProfile,
    pub weight: f64,
}

/// 活跃真机版本池：**每个 TLS 档都配同版本的 UA / client hints / full-version-list**。
///
/// 选用上游 `wreq-util` 具备完整现代 TLS 栈的 4 档（`Chrome152` / `153` / `154` / `157`：
/// X25519MLKEM768 + ML-DSA + Signature Algorithms GREASE + Chromium Trust Anchors），
/// 搭配 Windows / macOS 双平台共 8 档 TLS+OS 组合，避免大批量注册挤在单一版本/单一系统。
/// 「TLS 档位必须等于声称的版本」这条硬规则由 [`DeviceFingerprint::version_consistency`]
/// 与单测共同守住。
pub const CHROME_VERSIONS: &[ChromeVersion] = &[
    ChromeVersion {
        impersonate: "chrome152",
        ver: "152",
        ua_ver: "152.0.0.0",
        full_ver: "152.0.7977.85",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not?A_Brand",
            grease_version: "24",
            order: [BrandChromium, BrandGrease, BrandGoogle],
        },
        weight: 25.0,
    },
    ChromeVersion {
        impersonate: "chrome153",
        ver: "153",
        ua_ver: "153.0.0.0",
        full_ver: "153.0.8010.55",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not_A Brand",
            grease_version: "8",
            order: [BrandGoogle, BrandGrease, BrandChromium],
        },
        weight: 25.0,
    },
    ChromeVersion {
        impersonate: "chrome154",
        ver: "154",
        ua_ver: "154.0.0.0",
        full_ver: "154.0.8037.100",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not A(Brand",
            grease_version: "99",
            order: [BrandChromium, BrandGoogle, BrandGrease],
        },
        weight: 25.0,
    },
    ChromeVersion {
        impersonate: "chrome157",
        ver: "157",
        ua_ver: "157.0.0.0",
        full_ver: "157.0.8103.81",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not-A.Brand",
            grease_version: "99",
            order: [BrandGrease, BrandGoogle, BrandChromium],
        },
        weight: 25.0,
    },
];

/// 历史兼容版本表（`145`–`151`）：不参与新账号随机抽样，供已持久化旧指纹的账号
/// 在续跑 / OAuth / 换绑以及显式 `SENTINEL_FP_CHROME` 复现时准确派生 `sec-ch-ua`。
pub const LEGACY_CHROME_VERSIONS: &[ChromeVersion] = &[
    ChromeVersion {
        impersonate: "chrome145",
        ver: "145",
        ua_ver: "145.0.0.0",
        full_ver: "145.0.7632.160",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not:A-Brand",
            grease_version: "99",
            order: [BrandGrease, BrandGoogle, BrandChromium],
        },
        weight: 1.0,
    },
    ChromeVersion {
        impersonate: "chrome146",
        ver: "146",
        ua_ver: "146.0.0.0",
        full_ver: "146.0.7680.178",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not-A.Brand",
            grease_version: "24",
            order: [BrandChromium, BrandGrease, BrandGoogle],
        },
        weight: 1.0,
    },
    ChromeVersion {
        impersonate: "chrome147",
        ver: "147",
        ua_ver: "147.0.0.0",
        full_ver: "147.0.7727.55",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not.A/Brand",
            grease_version: "8",
            order: [BrandGoogle, BrandGrease, BrandChromium],
        },
        weight: 1.0,
    },
    ChromeVersion {
        impersonate: "chrome148",
        ver: "148",
        ua_ver: "148.0.0.0",
        full_ver: "148.0.7752.104",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not/A)Brand",
            grease_version: "99",
            order: [BrandChromium, BrandGoogle, BrandGrease],
        },
        weight: 1.0,
    },
    ChromeVersion {
        impersonate: "chrome149",
        ver: "149",
        ua_ver: "149.0.0.0",
        full_ver: "149.0.7778.180",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not)A;Brand",
            grease_version: "24",
            order: [BrandGoogle, BrandChromium, BrandGrease],
        },
        weight: 1.0,
    },
    ChromeVersion {
        impersonate: "chrome150",
        ver: "150",
        ua_ver: "150.0.0.0",
        full_ver: "150.0.7871.132",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not;A=Brand",
            grease_version: "8",
            order: [BrandGrease, BrandChromium, BrandGoogle],
        },
        weight: 1.0,
    },
    ChromeVersion {
        impersonate: "chrome151",
        ver: "151",
        ua_ver: "151.0.0.0",
        full_ver: "151.0.7922.176",
        platform_version: "15.0.0",
        brands: ChromeBrandProfile {
            grease_brand: "Not=A?Brand",
            grease_version: "99",
            order: [BrandGrease, BrandGoogle, BrandChromium],
        },
        weight: 1.0,
    },
];

/// 支持的最高 Chrome major（= wreq-util 最高档位 `Chrome157`）。
///
/// 声称的版本不可能超过它：超过就必然出现「UA 与握手版本不匹配」的穿帮组合。
pub const MAX_CHROME_MAJOR: &str = "157";

/// 桌面 Firefox 版本档位（对应 `wreq_util::Emulation::Firefox148`..=`Firefox152`）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FirefoxVersion {
    pub emulation: &'static str,
    pub impersonate: &'static str,
    pub ver: &'static str,
    pub weight: f64,
}

pub const FIREFOX_VERSIONS: &[FirefoxVersion] = &[
    FirefoxVersion {
        emulation: "Firefox148",
        impersonate: "firefox148",
        ver: "148",
        weight: 20.0,
    },
    FirefoxVersion {
        emulation: "Firefox149",
        impersonate: "firefox149",
        ver: "149",
        weight: 20.0,
    },
    FirefoxVersion {
        emulation: "Firefox150",
        impersonate: "firefox150",
        ver: "150",
        weight: 20.0,
    },
    FirefoxVersion {
        emulation: "Firefox151",
        impersonate: "firefox151",
        ver: "151",
        weight: 20.0,
    },
    FirefoxVersion {
        emulation: "Firefox152",
        impersonate: "firefox152",
        ver: "152",
        weight: 20.0,
    },
];

/// 浏览器引擎抽样模式（由 `SENTINEL_FP_BROWSER` 控制，缺省 `Chrome`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserMode {
    Chrome,
    Firefox,
    Mixed,
}

impl BrowserMode {
    pub fn from_env() -> Self {
        let Some(raw) = env_trimmed("FP_BROWSER") else {
            return BrowserMode::Chrome;
        };
        match raw.to_ascii_lowercase().as_str() {
            "firefox" | "gecko" => BrowserMode::Firefox,
            "mixed" | "auto" => BrowserMode::Mixed,
            "chrome" | "chromium" => BrowserMode::Chrome,
            _ => {
                tracing::warn!(
                    "[fp] KESTREL_FP_BROWSER={raw:?} 不认识（支持 chrome/firefox/mixed），回退 chrome"
                );
                BrowserMode::Chrome
            }
        }
    }
}

/// Windows 真实分辨率分布（11 档，权重 = 市场份额）。
///
/// `1920x1080` 权重 30（绝对主流），`1366x768` / `1536x864` / `2560x1440`
/// 次之，两档 4K 与 5:4 的老屏幕只占少量长尾。
pub const WIN_SCREENS: &[(i64, i64, f64)] = &[
    (1920, 1080, 30.0),
    (1366, 768, 12.0),
    (1536, 864, 10.0),
    (2560, 1440, 10.0),
    (1600, 900, 8.0),
    (1440, 900, 6.0),
    (1920, 1200, 4.0),
    (1680, 1050, 3.0),
    (3840, 2160, 3.0),
    (1280, 1024, 2.0),
    (2560, 1600, 2.0),
];

/// `navigator.hardwareConcurrency`（9 档，权重偏 8 / 12 / 16）。
///
/// 20 / 24 是长尾（工作站），但都是真实浏览器会报的值。
pub const HARDWARE_CONCURRENCY: &[(i64, f64)] = &[
    (4, 8.0),
    (6, 10.0),
    (8, 22.0),
    (10, 8.0),
    (12, 20.0),
    (14, 6.0),
    (16, 18.0),
    (20, 4.0),
    (24, 4.0),
];

/// `navigator.deviceMemory`（3 档）。spec 封顶 **8**，所以最大只到 8。
pub const DEVICE_MEMORY: &[(i64, f64)] = &[(2, 5.0), (4, 40.0), (8, 55.0)];
/// Apple Silicon / 现代 Intel Mac 最小 8GB，而 deviceMemory 规范封顶就是 8，
/// 所以 macOS 桌面 Chrome 的真值恒为 8；不能复用 Windows 的 2/4GB 长尾。
pub const MAC_DEVICE_MEMORY: i64 = 8;

/// `window.devicePixelRatio`（Windows 缩放比例，5 档，**独立**抽取）。
pub const DEVICE_PIXEL_RATIOS: &[(f64, f64)] = &[
    (1.0, 30.0),
    (1.25, 25.0),
    (1.5, 25.0),
    (1.75, 10.0),
    (2.0, 10.0),
];

/// macOS Retina 常见桌面分辨率（逻辑 CSS px，对应 MacBook Air/Pro 13–16 寸）。
pub const MAC_SCREENS: &[(i64, i64, f64)] = &[
    (1440, 900, 28.0),
    (1470, 956, 24.0),
    (1512, 982, 22.0),
    (1728, 1117, 14.0),
    (1280, 832, 12.0),
];

/// macOS 顶部菜单栏 + 底部 Dock 留白后的可用高度扣减（CSS px）。
pub const MAC_SYSTEM_BAR_HEIGHTS: &[(i64, f64)] = &[(25, 35.0), (32, 35.0), (37, 30.0)];

/// macOS Chrome 顶栏高度（标签栏 + 地址栏，CSS px）。
pub const MAC_CHROME_TOP_BAR_HEIGHTS: &[(i64, f64)] = &[(80, 45.0), (88, 55.0)];

/// macOS `Sec-CH-UA-Platform-Version` 常见真值（macOS 15 Sequoia / 14 Sonoma）。
pub const MAC_PLATFORM_VERSIONS: &[(&str, f64)] = &[("15.3.0", 65.0), ("14.7.0", 35.0)];

/// macOS CPU 架构分布（Apple Silicon 占主流，保留 Intel 长尾）。
pub const MAC_UA_ARCHS: &[(&str, f64)] = &[("arm", 70.0), ("x86", 30.0)];

/// 桌面操作系统分布：Windows 72% / macOS 28%（可用 `SENTINEL_FP_OS=windows|macos` 钉死）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopOs {
    Windows,
    MacOs,
}

impl DesktopOs {
    pub fn key(self) -> &'static str {
        match self {
            DesktopOs::Windows => "windows",
            DesktopOs::MacOs => "macos",
        }
    }
}

pub const DESKTOP_OS_WEIGHTS: &[(DesktopOs, f64)] = &[
    (DesktopOs::Windows, 72.0),
    (DesktopOs::MacOs, 28.0),
];

/// Windows 底部任务栏在 CSS 像素下的常见高度（Win10/Win11 100% 缩放）。
/// `screen.availHeight` 与最大化窗口的 `outerHeight` 都只扣这一项。
pub const WINDOWS_TASKBAR_HEIGHTS: &[(i64, f64)] = &[(40, 45.0), (48, 55.0)];

/// Chrome 最大化后的顶部浏览器 UI（标签栏 + 地址栏/工具栏，含常见书签栏档位）。
/// `window.innerHeight = outerHeight - 此高度`，不再等于 `screen.height`。
pub const WINDOWS_CHROME_TOP_BAR_HEIGHTS: &[(i64, f64)] = &[(80, 20.0), (88, 45.0), (96, 35.0)];

/// 设备组合空间：Windows（11屏×5dpr×9核×3内存×4版本）+
/// macOS（5屏×固定Retina2×9核×固定8GB×4版本）= 5940 + 180 = 6120。
pub const DEVICE_COMBINATIONS: usize = 11 * 5 * 9 * 3 * 4 + 5 * 9 * 4;

/// `navigator.platform` —— Windows 为 `Win32`，macOS 为 `MacIntel`。
pub const NAVIGATOR_PLATFORM: &str = "Win32";
pub const NAVIGATOR_PLATFORM_MAC: &str = "MacIntel";
/// `navigator.vendor` —— Chrome 恒为 `Google Inc.`。
pub const NAVIGATOR_VENDOR: &str = "Google Inc.";
/// `sec-ch-ua-platform` 头（带引号）。
pub const SEC_CH_UA_PLATFORM: &str = "\"Windows\"";
pub const SEC_CH_UA_PLATFORM_MAC: &str = "\"macOS\"";
/// `sec-ch-ua-mobile` 头（桌面端）。
pub const SEC_CH_UA_MOBILE: &str = "?0";

/// 国家/地区画像：加权时区 + 语言池（照抄 Python `_COUNTRY_PROFILES`）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CountryProfile {
    pub code: &'static str,
    /// `(IANA 时区名, 权重)`
    pub timezones: &'static [(&'static str, f64)],
    /// 语言池：第一个是主语言，其余为副语言候选
    pub languages: &'static [&'static str],
}

/// 未知国家的兜底画像（Python `_DEFAULT_COUNTRY_PROFILE`：`UTC` + `en-US,en`）。
pub const DEFAULT_COUNTRY_PROFILE: CountryProfile = CountryProfile {
    code: "",
    timezones: &[("UTC", 1.0)],
    languages: &["en-US", "en"],
};

/// 全量国家画像（顺序与 Python 一致，便于逐行对照）。
pub const COUNTRY_PROFILES: &[CountryProfile] = &[
    // ── 亚洲 ──
    CountryProfile {
        code: "JP",
        timezones: &[("Asia/Tokyo", 1.0)],
        languages: &["ja-JP", "ja", "en-US", "en", "zh-CN"],
    },
    CountryProfile {
        code: "CN",
        timezones: &[("Asia/Shanghai", 1.0)],
        languages: &["zh-CN", "zh", "en-US", "en"],
    },
    CountryProfile {
        code: "HK",
        timezones: &[("Asia/Hong_Kong", 1.0)],
        languages: &["zh-HK", "zh-CN", "zh", "en-US", "en"],
    },
    CountryProfile {
        code: "TW",
        timezones: &[("Asia/Taipei", 1.0)],
        languages: &["zh-TW", "zh", "en-US", "en", "ja"],
    },
    CountryProfile {
        code: "KR",
        timezones: &[("Asia/Seoul", 1.0)],
        languages: &["ko-KR", "ko", "en-US", "en", "ja"],
    },
    CountryProfile {
        code: "SG",
        timezones: &[("Asia/Singapore", 1.0)],
        languages: &["zh-CN", "zh", "en-US", "en", "ms-MY", "ms"],
    },
    CountryProfile {
        code: "MY",
        timezones: &[("Asia/Kuala_Lumpur", 1.0)],
        languages: &["ms-MY", "ms", "zh-CN", "zh", "en-US", "en"],
    },
    CountryProfile {
        code: "TH",
        timezones: &[("Asia/Bangkok", 1.0)],
        languages: &["th-TH", "th", "en-US", "en"],
    },
    CountryProfile {
        code: "VN",
        timezones: &[("Asia/Ho_Chi_Minh", 1.0)],
        // 主语言固定 vi-VN，副语言「6 选 2~4」，组合 9 → 510（防批量碰撞）
        languages: &["vi-VN", "vi", "en-US", "en", "en-GB", "ja-JP", "ko-KR"],
    },
    CountryProfile {
        code: "IN",
        timezones: &[("Asia/Kolkata", 1.0)],
        languages: &["en-IN", "en-US", "en", "hi-IN", "hi"],
    },
    CountryProfile {
        code: "ID",
        timezones: &[("Asia/Jakarta", 1.0)],
        languages: &["id-ID", "id", "en-US", "en"],
    },
    CountryProfile {
        code: "PH",
        timezones: &[("Asia/Manila", 1.0)],
        languages: &["en-US", "en", "tl-PH", "tl"],
    },
    CountryProfile {
        code: "PK",
        timezones: &[("Asia/Karachi", 1.0)],
        languages: &["en-US", "en", "ur-PK", "ur"],
    },
    CountryProfile {
        code: "BD",
        timezones: &[("Asia/Dhaka", 1.0)],
        languages: &["bn-BD", "bn", "en-US", "en"],
    },
    CountryProfile {
        code: "IL",
        timezones: &[("Asia/Jerusalem", 1.0)],
        languages: &["he-IL", "he", "en-US", "en", "ar"],
    },
    CountryProfile {
        code: "TR",
        timezones: &[("Europe/Istanbul", 1.0)],
        languages: &["tr-TR", "tr", "en-US", "en"],
    },
    CountryProfile {
        code: "SA",
        timezones: &[("Asia/Riyadh", 1.0)],
        languages: &["ar-SA", "ar", "en-US", "en"],
    },
    CountryProfile {
        code: "AE",
        timezones: &[("Asia/Dubai", 1.0)],
        languages: &["ar-AE", "ar", "en-US", "en"],
    },
    // ── 北美 ──
    CountryProfile {
        code: "US",
        timezones: &[
            ("America/New_York", 0.4),    // 东部（数据中心多）
            ("America/Los_Angeles", 0.3), // 西部
            ("America/Chicago", 0.2),     // 中部
            ("America/Denver", 0.1),      // 山地
        ],
        languages: &["en-US", "en", "es-US", "es", "zh-CN"],
    },
    CountryProfile {
        code: "CA",
        timezones: &[
            ("America/Toronto", 0.6),   // 东部（安大略）
            ("America/Vancouver", 0.3), // 西部（BC）
            ("America/Edmonton", 0.1),  // 山地（阿尔伯塔）
        ],
        languages: &["en-CA", "en-US", "en", "fr-CA", "fr"],
    },
    CountryProfile {
        code: "MX",
        timezones: &[("America/Mexico_City", 1.0)],
        languages: &["es-MX", "es", "en-US", "en"],
    },
    // ── 南美 ──
    CountryProfile {
        code: "BR",
        timezones: &[
            ("America/Sao_Paulo", 0.7),
            ("America/Manaus", 0.2),
            ("America/Fortaleza", 0.1),
        ],
        languages: &["pt-BR", "pt", "en-US", "en", "es"],
    },
    CountryProfile {
        code: "AR",
        timezones: &[("America/Argentina/Buenos_Aires", 1.0)],
        languages: &["es-AR", "es", "en-US", "en"],
    },
    CountryProfile {
        code: "CL",
        timezones: &[("America/Santiago", 1.0)],
        languages: &["es-CL", "es", "en-US", "en"],
    },
    CountryProfile {
        code: "CO",
        timezones: &[("America/Bogota", 1.0)],
        languages: &["es-CO", "es", "en-US", "en"],
    },
    // ── 欧洲 ──
    CountryProfile {
        code: "GB",
        timezones: &[("Europe/London", 1.0)],
        languages: &["en-GB", "en-US", "en", "fr", "de"],
    },
    CountryProfile {
        code: "DE",
        timezones: &[("Europe/Berlin", 1.0)],
        languages: &["de-DE", "de", "en-US", "en", "fr"],
    },
    CountryProfile {
        code: "FR",
        timezones: &[("Europe/Paris", 1.0)],
        languages: &["fr-FR", "fr", "en-US", "en", "de"],
    },
    CountryProfile {
        code: "IT",
        timezones: &[("Europe/Rome", 1.0)],
        languages: &["it-IT", "it", "en-US", "en", "fr"],
    },
    CountryProfile {
        code: "ES",
        timezones: &[("Europe/Madrid", 1.0)],
        languages: &["es-ES", "es", "en-US", "en", "fr"],
    },
    CountryProfile {
        code: "NL",
        timezones: &[("Europe/Amsterdam", 1.0)],
        languages: &["nl-NL", "nl", "en-US", "en", "de"],
    },
    CountryProfile {
        code: "BE",
        timezones: &[("Europe/Brussels", 1.0)],
        languages: &["nl-BE", "fr-BE", "nl", "fr", "en-US", "en"],
    },
    CountryProfile {
        code: "CH",
        timezones: &[("Europe/Zurich", 1.0)],
        languages: &["de-CH", "fr-CH", "de", "fr", "it", "en-US", "en"],
    },
    CountryProfile {
        code: "SE",
        timezones: &[("Europe/Stockholm", 1.0)],
        languages: &["sv-SE", "sv", "en-US", "en"],
    },
    CountryProfile {
        code: "NO",
        timezones: &[("Europe/Oslo", 1.0)],
        languages: &["nb-NO", "nb", "en-US", "en"],
    },
    CountryProfile {
        code: "DK",
        timezones: &[("Europe/Copenhagen", 1.0)],
        languages: &["da-DK", "da", "en-US", "en"],
    },
    CountryProfile {
        code: "FI",
        timezones: &[("Europe/Helsinki", 1.0)],
        languages: &["fi-FI", "fi", "sv", "en-US", "en"],
    },
    CountryProfile {
        code: "PL",
        timezones: &[("Europe/Warsaw", 1.0)],
        languages: &["pl-PL", "pl", "en-US", "en"],
    },
    CountryProfile {
        code: "RU",
        timezones: &[
            ("Europe/Moscow", 0.7),       // 莫斯科（MSK，主要数据中心）
            ("Asia/Yekaterinburg", 0.15), // 叶卡捷琳堡（+5）
            ("Asia/Novosibirsk", 0.15),   // 新西伯利亚（+7）
        ],
        languages: &["ru-RU", "ru", "en-US", "en"],
    },
    CountryProfile {
        code: "UA",
        timezones: &[("Europe/Kiev", 1.0)],
        languages: &["uk-UA", "uk", "ru", "en-US", "en"],
    },
    CountryProfile {
        code: "CZ",
        timezones: &[("Europe/Prague", 1.0)],
        languages: &["cs-CZ", "cs", "en-US", "en", "de"],
    },
    CountryProfile {
        code: "AT",
        timezones: &[("Europe/Vienna", 1.0)],
        languages: &["de-AT", "de", "en-US", "en"],
    },
    CountryProfile {
        code: "GR",
        timezones: &[("Europe/Athens", 1.0)],
        languages: &["el-GR", "el", "en-US", "en"],
    },
    CountryProfile {
        code: "PT",
        timezones: &[("Europe/Lisbon", 1.0)],
        languages: &["pt-PT", "pt", "en-US", "en", "es"],
    },
    // ── 大洋洲 ──
    CountryProfile {
        code: "AU",
        timezones: &[
            ("Australia/Sydney", 0.5),    // 悉尼（NSW，数据中心多）
            ("Australia/Melbourne", 0.3), // 墨尔本（VIC）
            ("Australia/Brisbane", 0.2),  // 布里斯班（QLD）
        ],
        languages: &["en-AU", "en-US", "en", "zh-CN", "zh"],
    },
    CountryProfile {
        code: "NZ",
        timezones: &[("Pacific/Auckland", 1.0)],
        languages: &["en-NZ", "en-US", "en"],
    },
    // ── 非洲 ──
    CountryProfile {
        code: "ZA",
        timezones: &[("Africa/Johannesburg", 1.0)],
        languages: &["en-ZA", "en-US", "en", "af"],
    },
    CountryProfile {
        code: "EG",
        timezones: &[("Africa/Cairo", 1.0)],
        languages: &["ar-EG", "ar", "en-US", "en"],
    },
    CountryProfile {
        code: "NG",
        timezones: &[("Africa/Lagos", 1.0)],
        languages: &["en-NG", "en-US", "en"],
    },
    CountryProfile {
        code: "KE",
        timezones: &[("Africa/Nairobi", 1.0)],
        languages: &["sw-KE", "sw", "en-US", "en"],
    },
];

/// 一位桌面 Chrome（Windows）用户的完整设备画像。
///
/// 所有字段都是**同一台机器**上能同时成立的值；`PartialEq` 用于"同 seed 可复现"的断言。
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DeviceFingerprint {
    // ── 身份 ──
    /// `fp_` + 12 字节 urlsafe base64（16 字符），对齐 Python `secrets.token_urlsafe(12)`
    pub fingerprint_id: String,
    /// 恒为 `chrome`（真机只有 Chrome on Windows 这一条路径）
    pub browser_type: String,
    /// 恒为 `chrome`
    pub browser_family: String,
    /// `JP` / `GB` / `""`（未指定时为空，走 [`DEFAULT_COUNTRY_PROFILE`]）
    pub country_code: String,

    // ── 版本 / TLS ──
    /// UA 里声称的版本：与 TLS 档同档，`140.0.0.0` / `145.0.0.0` / `146.0.0.0` / `149.0.0.0`
    pub browser_version: String,
    /// `sec-ch-ua` 用的 major：与 TLS 档同档（`140` / `145` / `146` / `149`）
    pub chrome_major: String,
    /// 高熵 full-version-list 用的真实构建号：`149.0.7778.180` 等（同档）
    pub chrome_full_version: String,
    /// wreq emulation 档位名：`Chrome146` / `Chrome149`（major 必须 == `chrome_major`）
    pub emulation: String,
    /// TLS 画像名（Python `impersonate`）：`chrome146` / `chrome149`
    pub impersonate: String,

    // ── HTTP 头 ──
    pub user_agent: String,
    /// `accept-language` 头（等价 `lang_full`）
    pub accept_language: String,
    /// 例如 Chrome149：`"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"`
    pub sec_ch_ua: String,
    /// `?0`（桌面端恒为 0）
    pub sec_ch_ua_mobile: String,
    /// `"Windows"`（带引号）
    pub sec_ch_ua_platform: String,

    // ── 高熵 client hints 真值（默认不下发，站点 Accept-CH 索取时才有值）──
    /// 例如 Chrome149：`"Google Chrome";v="149.0.7778.180", "Chromium";v="149.0.7778.180", "Not)A;Brand";v="24.0.0.0"`
    pub ua_full_version_list: String,
    pub ua_arch: String,
    pub ua_bitness: String,
    /// `""`（两个引号字符，桌面 Chrome 的真值）
    pub ua_model: String,
    pub ua_platform_version: String,

    // ── 语言 ──
    /// 主语言（`ja-JP`）：`locale` 与 `lang_full` 的第一段都是它
    pub lang: String,
    /// `navigator.locale` / `navigator.language`（== [`Self::lang`]）
    pub locale: String,
    /// 完整 `accept-language`：`ja-JP,zh-CN;q=0.9,en;q=0.8`
    pub lang_full: String,

    // ── navigator / 硬件 ──
    /// `navigator.platform`：Windows 为 `Win32`，macOS 为 `MacIntel`
    pub platform: String,
    /// `navigator.vendor`：恒为 `Google Inc.`
    pub vendor: String,
    /// `navigator.hardwareConcurrency`
    pub hardware_concurrency: i64,
    /// `navigator.deviceMemory`（spec 封顶 8）
    pub device_memory: i64,
    /// `navigator.maxTouchPoints`（桌面 Chrome 恒为 0）
    pub max_touch_points: i64,
    /// `navigator.userAgentData.mobile`（桌面恒为 false）
    pub is_mobile: bool,
    /// `max_touch_points > 0`
    pub has_touch: bool,
    /// `window.devicePixelRatio`
    pub device_pixel_ratio: f64,

    // ── 屏幕 ──
    pub screen_width: i64,
    pub screen_height: i64,
    /// `window.innerWidth`（最大化窗口贴左右屏边，与屏幕宽度相同）
    pub viewport_w: i64,
    /// `window.innerHeight`：`outer_height - 浏览器顶栏高度`，严格小于屏幕高度。
    pub viewport_h: i64,
    /// `screen.availHeight`：扣掉 Windows 任务栏后的可用屏幕高度。
    pub avail_height: i64,
    /// `window.outerHeight`：最大化 Chrome 窗口高度（等于 `avail_height`）。
    pub outer_height: i64,

    // ── 时区 ──
    /// IANA 时区名（如 `Asia/Tokyo`）
    pub timezone: String,
}

/// 派生 seed 的域分隔前缀（避免同 seed 在别处被复用成同一串随机数）。
const SEED_DOMAIN: &[u8] = b"sentinel-rs/fp/v1/";

impl DeviceFingerprint {
    /// 生成一套指纹。`seed=None` 用系统随机；`Some(seed)` 同 seed 可复现。
    pub fn generate(seed: Option<&str>) -> Self {
        Self::generate_for_country(seed, None)
    }

    /// 生成一套指纹，并可用 `country`（如 `JP`）把区域画像钉死。
    ///
    /// 未命中国家表时回退到 [`DEFAULT_COUNTRY_PROFILE`]（`UTC` + `en-US,en`），
    /// 只打一条 warn，不 panic —— 注册链不能因为一个笔误的环境变量就整体失败。
    pub fn generate_for_country(seed: Option<&str>, country: Option<&str>) -> Self {
        Self::generate_for_country_avoiding(seed, country, &[])
    }

    /// 生成一套指纹，优先避开 `excluded_tiers` 中正在 403/429 冷却的 `(TLS档:OS)` 组合
    /// （如 `Chrome149:windows`、`Chrome147:macos`）；若所有档位都在冷却，自动退回全量池，
    /// 绝不死锁。
    pub fn generate_for_country_avoiding(
        seed: Option<&str>,
        country: Option<&str>,
        excluded_tiers: &[String],
    ) -> Self {
        Self::generate_for_country_with_browser(
            seed,
            country,
            excluded_tiers,
            BrowserMode::from_env(),
        )
    }

    /// 生成一套桌面 Firefox (148–152) 指纹。
    pub fn generate_firefox_for_country(seed: Option<&str>, country: Option<&str>) -> Self {
        Self::generate_for_country_with_browser(seed, country, &[], BrowserMode::Firefox)
    }

    /// 指定浏览器模式生成指纹。`BrowserMode::Chrome` 不额外消耗 RNG，保持与历史 Chrome seed 逐位一致。
    pub fn generate_for_country_with_browser(
        seed: Option<&str>,
        country: Option<&str>,
        excluded_tiers: &[String],
        mode: BrowserMode,
    ) -> Self {
        let mut rng = match seed {
            Some(seed) => FpRng::from_seed(seed),
            None => FpRng::from_system(),
        };
        let use_firefox = match mode {
            BrowserMode::Chrome => false,
            BrowserMode::Firefox => true,
            BrowserMode::Mixed => rng.below(100) < 20,
        };
        if use_firefox {
            return Self::generate_firefox_inner(&mut rng, country, excluded_tiers);
        }
        Self::generate_chrome_inner(&mut rng, country, excluded_tiers)
    }

    fn generate_firefox_inner(
        rng: &mut FpRng,
        country: Option<&str>,
        excluded_tiers: &[String],
    ) -> Self {
        let forced_os = forced_desktop_os();
        let mut candidates: Vec<(FirefoxVersion, DesktopOs, f64)> = Vec::new();
        for &fv in FIREFOX_VERSIONS {
            for &(os, os_w) in DESKTOP_OS_WEIGHTS {
                if let Some(fo) = forced_os {
                    if os != fo {
                        continue;
                    }
                }
                let tier = format!("{}:{}", fv.emulation, os.key());
                if excluded_tiers.iter().any(|e| e.eq_ignore_ascii_case(&tier)) {
                    continue;
                }
                candidates.push((fv, os, fv.weight * os_w));
            }
        }
        if candidates.is_empty() {
            for &fv in FIREFOX_VERSIONS {
                for &(os, os_w) in DESKTOP_OS_WEIGHTS {
                    if let Some(fo) = forced_os {
                        if os != fo {
                            continue;
                        }
                    }
                    candidates.push((fv, os, fv.weight * os_w));
                }
            }
        }
        let &(fv, os, _) = rng.pick_weighted_by(&candidates, |c| c.2);

        let (
            user_agent,
            navigator_platform,
            screen_width,
            screen_height,
            device_pixel_ratio,
            sys_bar_height,
            top_bars_height,
        ) = match os {
            DesktopOs::Windows => {
                let ua = format!(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{}.0) Gecko/20100101 Firefox/{}.0",
                    fv.ver, fv.ver
                );
                let &(sw, sh, _) = rng.pick_weighted_by(WIN_SCREENS, |s| s.2);
                let dpr = rng.pick_weighted_by(DEVICE_PIXEL_RATIOS, |p| p.1).0;
                let bar = rng.pick_weighted_by(WINDOWS_TASKBAR_HEIGHTS, |h| h.1).0;
                let top = rng
                    .pick_weighted_by(WINDOWS_CHROME_TOP_BAR_HEIGHTS, |h| h.1)
                    .0;
                (ua, NAVIGATOR_PLATFORM, sw, sh, dpr, bar, top)
            }
            DesktopOs::MacOs => {
                let ua = format!(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:{}.0) Gecko/20100101 Firefox/{}.0",
                    fv.ver, fv.ver
                );
                let &(sw, sh, _) = rng.pick_weighted_by(MAC_SCREENS, |s| s.2);
                let bar = rng.pick_weighted_by(MAC_SYSTEM_BAR_HEIGHTS, |h| h.1).0;
                let top = rng.pick_weighted_by(MAC_CHROME_TOP_BAR_HEIGHTS, |h| h.1).0;
                (ua, NAVIGATOR_PLATFORM_MAC, sw, sh, 2.0, bar, top)
            }
        };

        let hardware_concurrency = rng.pick_weighted_by(HARDWARE_CONCURRENCY, |p| p.1).0;
        let profile = country_profile(country);
        let timezone = rng.pick_weighted_by(profile.timezones, |t| t.1).0;
        let (lang, lang_full) = pick_languages(rng, profile.languages);
        let fingerprint_id = format!(
            "{FINGERPRINT_ID_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rng.bytes(12))
        );
        let avail_height = (screen_height - sys_bar_height).max(1);
        let outer_height = avail_height;
        let viewport_height = (outer_height - top_bars_height).max(1);

        let fp = Self {
            fingerprint_id,
            browser_type: "firefox".to_string(),
            browser_family: "firefox".to_string(),
            country_code: profile.code.to_string(),

            browser_version: format!("{}.0", fv.ver),
            chrome_major: fv.ver.to_string(),
            chrome_full_version: String::new(),
            emulation: fv.emulation.to_string(),
            impersonate: fv.impersonate.to_string(),

            user_agent,
            accept_language: lang_full.clone(),
            sec_ch_ua: String::new(),
            sec_ch_ua_mobile: String::new(),
            sec_ch_ua_platform: String::new(),

            ua_full_version_list: String::new(),
            ua_arch: String::new(),
            ua_bitness: String::new(),
            ua_model: String::new(),
            ua_platform_version: String::new(),

            lang: lang.clone(),
            locale: lang,
            lang_full,

            platform: navigator_platform.to_string(),
            vendor: String::new(),
            hardware_concurrency,
            device_memory: 0,
            max_touch_points: 0,
            is_mobile: false,
            has_touch: false,
            device_pixel_ratio,

            screen_width,
            screen_height,
            viewport_w: screen_width,
            viewport_h: viewport_height,
            avail_height,
            outer_height,

            timezone: timezone.to_string(),
        };
        debug_assert!(
            fp.version_consistency().is_ok(),
            "生成的 Firefox 指纹版本不自洽: {}",
            fp.summary()
        );
        fp
    }

    fn generate_chrome_inner(
        rng: &mut FpRng,
        country: Option<&str>,
        excluded_tiers: &[String],
    ) -> Self {

        // 1) (Chrome 版本档, 桌面 OS) 联合抽样：支持环境变量钉死（含兼容旧档）与冷却档位避让。
        let forced_ver = forced_chrome_version();
        let forced_os = forced_desktop_os();
        let version_pool: &[ChromeVersion] = match forced_ver {
            Some(fv) => std::slice::from_ref(fv),
            None => CHROME_VERSIONS,
        };
        let mut candidates: Vec<(ChromeVersion, DesktopOs, f64)> = Vec::new();
        for &cv in version_pool {
            for &(os, os_w) in DESKTOP_OS_WEIGHTS {
                if let Some(fo) = forced_os {
                    if os != fo {
                        continue;
                    }
                }
                let tier = format!(
                    "Chrome{}:{}",
                    cv.impersonate.trim_start_matches("chrome"),
                    os.key()
                );
                if excluded_tiers.iter().any(|e| e.eq_ignore_ascii_case(&tier)) {
                    continue;
                }
                candidates.push((cv, os, cv.weight * os_w));
            }
        }
        if candidates.is_empty() {
            // 全部在冷却或过滤为空时退回全量可用池（仍尊重显式环境变量覆盖）。
            for &cv in version_pool {
                for &(os, os_w) in DESKTOP_OS_WEIGHTS {
                    if let Some(fo) = forced_os {
                        if os != fo {
                            continue;
                        }
                    }
                    candidates.push((cv, os, cv.weight * os_w));
                }
            }
        }
        let &(chrome, os, _) = rng.pick_weighted_by(&candidates, |c| c.2);
        let sec_ch_ua = format_brand_list(&chrome, false);
        let ua_full_version_list = format_brand_list(&chrome, true);

        // 2) 平台 + 屏幕 + DPR + 窗口几何（Windows 与 macOS 各自保持真机自洽）
        let (
            user_agent,
            sec_ch_ua_platform,
            navigator_platform,
            ua_arch,
            ua_platform_version,
            screen_width,
            screen_height,
            device_pixel_ratio,
            sys_bar_height,
            top_bars_height,
        ) = match os {
            DesktopOs::Windows => {
                let ua = format!(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
                     AppleWebKit/537.36 (KHTML, like Gecko) \
                     Chrome/{} Safari/537.36",
                    chrome.ua_ver
                );
                let &(sw, sh, _) = rng.pick_weighted_by(WIN_SCREENS, |s| s.2);
                let dpr = rng.pick_weighted_by(DEVICE_PIXEL_RATIOS, |p| p.1).0;
                let bar = rng.pick_weighted_by(WINDOWS_TASKBAR_HEIGHTS, |h| h.1).0;
                let top = rng
                    .pick_weighted_by(WINDOWS_CHROME_TOP_BAR_HEIGHTS, |h| h.1)
                    .0;
                (
                    ua,
                    SEC_CH_UA_PLATFORM,
                    NAVIGATOR_PLATFORM,
                    CHROME_UA_ARCH,
                    chrome.platform_version,
                    sw,
                    sh,
                    dpr,
                    bar,
                    top,
                )
            }
            DesktopOs::MacOs => {
                let ua = format!(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
                     AppleWebKit/537.36 (KHTML, like Gecko) \
                     Chrome/{} Safari/537.36",
                    chrome.ua_ver
                );
                let &(sw, sh, _) = rng.pick_weighted_by(MAC_SCREENS, |s| s.2);
                let arch = rng.pick_weighted_by(MAC_UA_ARCHS, |a| a.1).0;
                let pv = rng.pick_weighted_by(MAC_PLATFORM_VERSIONS, |v| v.1).0;
                let bar = rng.pick_weighted_by(MAC_SYSTEM_BAR_HEIGHTS, |h| h.1).0;
                let top = rng.pick_weighted_by(MAC_CHROME_TOP_BAR_HEIGHTS, |h| h.1).0;
                (
                    ua,
                    SEC_CH_UA_PLATFORM_MAC,
                    NAVIGATOR_PLATFORM_MAC,
                    arch,
                    pv,
                    sw,
                    sh,
                    2.0,
                    bar,
                    top,
                )
            }
        };

        // 3) 硬件（spec 封顶 8；核心数长尾到 24）
        let hardware_concurrency = rng.pick_weighted_by(HARDWARE_CONCURRENCY, |p| p.1).0;
        let device_memory = match os {
            DesktopOs::Windows => rng.pick_weighted_by(DEVICE_MEMORY, |p| p.1).0,
            DesktopOs::MacOs => MAC_DEVICE_MEMORY,
        };
        let max_touch_points = 0i64;

        // 4) 国家画像 → 加权时区 + 语言池（3~5 个，q 递减）
        let profile = country_profile(country);
        let timezone = rng.pick_weighted_by(profile.timezones, |t| t.1).0;
        let (lang, lang_full) = pick_languages(rng, profile.languages);

        // 5) 指纹 id
        let fingerprint_id = format!(
            "{FINGERPRINT_ID_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rng.bytes(12))
        );
        // 6) 窗口几何：最大化 Chrome 可视区严格小于整屏。
        let avail_height = (screen_height - sys_bar_height).max(1);
        let outer_height = avail_height;
        let viewport_height = (outer_height - top_bars_height).max(1);

        let fp = Self {
            fingerprint_id,
            browser_type: "chrome".to_string(),
            browser_family: "chrome".to_string(),
            country_code: profile.code.to_string(),

            browser_version: chrome.ua_ver.to_string(),
            chrome_major: chrome.ver.to_string(),
            chrome_full_version: chrome.full_ver.to_string(),
            emulation: format!("Chrome{}", chrome.impersonate.trim_start_matches("chrome")),
            impersonate: chrome.impersonate.to_string(),

            user_agent,
            accept_language: lang_full.clone(),
            sec_ch_ua,
            sec_ch_ua_mobile: SEC_CH_UA_MOBILE.to_string(),
            sec_ch_ua_platform: sec_ch_ua_platform.to_string(),

            ua_full_version_list,
            ua_arch: ua_arch.to_string(),
            ua_bitness: CHROME_UA_BITNESS.to_string(),
            ua_model: CHROME_UA_MODEL.to_string(),
            ua_platform_version: ua_platform_version.to_string(),

            lang: lang.clone(),
            locale: lang,
            lang_full,

            platform: navigator_platform.to_string(),
            vendor: NAVIGATOR_VENDOR.to_string(),
            hardware_concurrency,
            device_memory,
            max_touch_points,
            is_mobile: false,
            has_touch: max_touch_points > 0,
            device_pixel_ratio,

            screen_width,
            screen_height,
            viewport_w: screen_width,
            viewport_h: viewport_height,
            avail_height,
            outer_height,

            timezone: timezone.to_string(),
        };
        // 硬规则自检：UA major == sec-ch-ua major == TLS 档版本 + 平台三元组一致。
        debug_assert!(
            fp.version_consistency().is_ok(),
            "生成的指纹版本不自洽: {}",
            fp.summary()
        );
        fp
    }

    /// 保留当前设备的硬件、系统、屏幕与 Chrome 版本画像，仅将区域字段（国家/时区/语言）
    /// 切换到指定两位国家码，避免锁定代理国家后与设备指纹地理矛盾。
    pub fn with_country(&self, country: &str) -> Self {
        let normalized = country.trim().to_ascii_uppercase();
        let seed = format!("{}:country:{normalized}", self.fingerprint_id);
        let mut rng = FpRng::from_seed(&seed);
        let profile = country_profile((!normalized.is_empty()).then_some(normalized.as_str()));
        let timezone = rng.pick_weighted_by(profile.timezones, |t| t.1).0;
        let (lang, lang_full) = pick_languages(&mut rng, profile.languages);

        let mut next = self.clone();
        next.country_code = profile.code.to_string();
        next.timezone = timezone.to_string();
        next.lang = lang.clone();
        next.locale = lang;
        next.accept_language = lang_full.clone();
        next.lang_full = lang_full;
        next
    }

    /// 本指纹的 `(TLS档:OS)` 冷却键，例如 `Chrome149:windows`、`Chrome147:macos`。
    pub fn tier_key(&self) -> String {
        let os = if self.platform == NAVIGATOR_PLATFORM_MAC
            || self.sec_ch_ua_platform.contains("macOS")
        {
            "macos"
        } else {
            "windows"
        };
        format!("{}:{os}", self.emulation)
    }

    /// UA 里声称的主版本（Chrome `Chrome/149.0.0.0` → `149`，Firefox `Firefox/152.0` → `152`）。
    pub fn ua_major(&self) -> Option<&str> {
        let marker = if self.browser_family == "firefox" || self.user_agent.contains("Firefox/") {
            "Firefox/"
        } else {
            "Chrome/"
        };
        let rest = self.user_agent.split(marker).nth(1)?;
        let ver = rest.split(['.', ' ', ';']).next()?;
        (!ver.is_empty()).then_some(ver)
    }

    /// `sec-ch-ua` 里 Google Chrome brand 的 major（`v="149"` → `149`）。
    pub fn sec_ch_ua_major(&self) -> Option<&str> {
        const KEY: &str = "\"Google Chrome\";v=\"";
        let rest = self.sec_ch_ua.split(KEY).nth(1)?;
        let ver = rest.split('"').next()?;
        let major = ver.split('.').next()?;
        (!major.is_empty()).then_some(major)
    }

    /// TLS 档位的 major（`Chrome149` → `149`，`Firefox152` → `152`）。
    pub fn tls_major(&self) -> Option<&str> {
        let major = if self.browser_family == "firefox" {
            self.emulation.strip_prefix("Firefox")?
        } else {
            self.emulation.strip_prefix("Chrome")?
        };
        (!major.is_empty()).then_some(major)
    }

    /// 版本自洽校验：
    /// * Chrome：**UA major == `sec-ch-ua` major == TLS 档位版本**。
    /// * Firefox：**UA major == TLS 档位版本**，且 `sec_ch_ua`、`vendor` 为空。
    pub fn version_consistency(&self) -> std::result::Result<(), String> {
        if self.browser_family == "firefox" {
            let ua = self
                .ua_major()
                .ok_or_else(|| format!("UA 里没有 Firefox/<major>: {}", self.user_agent))?;
            let tls = self
                .tls_major()
                .ok_or_else(|| format!("emulation 不是 Firefox<major> 形态: {}", self.emulation))?;
            if !self.sec_ch_ua.is_empty() {
                return Err(format!("Firefox 不应携带 sec-ch-ua: {}", self.sec_ch_ua));
            }
            if !self.vendor.is_empty() {
                return Err(format!("Firefox vendor 必须为空串: {:?}", self.vendor));
            }
            if ua == tls {
                return Ok(());
            }
            return Err(format!(
                "Firefox 版本不自洽: UA={ua} / TLS={tls}（必须相等）"
            ));
        }
        let ua = self
            .ua_major()
            .ok_or_else(|| format!("UA 里没有 Chrome/<major>: {}", self.user_agent))?;
        let ch = self
            .sec_ch_ua_major()
            .ok_or_else(|| format!("sec-ch-ua 里没有 Google Chrome 版本: {}", self.sec_ch_ua))?;
        let tls = self
            .tls_major()
            .ok_or_else(|| format!("emulation 不是 Chrome<major> 形态: {}", self.emulation))?;
        if ua == ch && ch == tls {
            Ok(())
        } else {
            Err(format!(
                "版本不自洽: UA={ua} / sec-ch-ua={ch} / TLS={tls}（必须三者相等）"
            ))
        }
    }

    /// 主语言（`accept-language` 的第一项，去掉 `;q=` 之后）：`ja-JP`。
    pub fn primary_language(&self) -> String {
        self.lang.clone()
    }

    /// `languages` 列表（`accept-language` 按 `;q=` 拆开）：`["ja-JP", "zh-CN", "en"]`。
    pub fn lang_list(&self) -> Vec<String> {
        split_accept_language(&self.lang_full)
    }

    /// `ua_brands`：从 `sec_ch_ua` 解析出的 `(brand, version)` 列表。
    pub fn ua_brands(&self) -> Vec<Brand> {
        parse_brands(&self.sec_ch_ua)
    }

    /// `token::ProfileOptions`（UA / 屏幕 / 语言 / 平台 / vendor / 硬件 / dpr / 时区
    /// + client hints 高熵真值与触摸/移动标记）。
    ///
    /// 这几项就是 sentinel token 里 `profile` 块的全部来源 —— 和 HTTP 头同一份数据，
    /// 不会出现"头说 Windows、token 说 MacIntel"。
    pub fn profile_options(&self) -> ProfileOptions {
        ProfileOptions {
            user_agent: Some(self.user_agent.clone()),
            screen: Some(self.screen()),
            lang: Some(self.lang.clone()),
            languages: Some(self.lang_full.clone()),
            platform: Some(self.platform.clone()),
            vendor: Some(self.vendor.clone()),
            hardware_concurrency: Some(self.hardware_concurrency),
            device_memory: Some(self.device_memory),
            device_pixel_ratio: Some(self.device_pixel_ratio),
            timezone: Some(self.timezone.clone()),
            viewport_height: Some(self.viewport_h),
            avail_height: Some(self.avail_height),
            outer_height: Some(self.outer_height),
            page_script_source: None,
            page_build_id: None,
            ua_brands: Some(self.ua_brands()),
            ua_platform_version: Some(self.ua_platform_version.clone()),
            ua_arch: Some(self.ua_arch.clone()),
            ua_bitness: Some(self.ua_bitness.clone()),
            chrome_full_version: Some(self.chrome_full_version.clone()),
            ua_full_version_list: Some(self.ua_full_version_list.clone()),
            max_touch_points: Some(self.max_touch_points),
            is_mobile: Some(self.is_mobile),
        }
    }

    /// `"1920x1080"`（token profile / `launcher` 的 `screen` 格式）。
    pub fn screen(&self) -> String {
        format!("{}x{}", self.screen_width, self.screen_height)
    }

    /// `"1920x1080"` 形式的 viewport（与 `screen` 完全相同）。
    pub fn viewport(&self) -> String {
        format!("{}x{}", self.viewport_w, self.viewport_h)
    }

    /// 一行摘要（人工核对用）：
    /// `149.0.0.0(tls=Chrome149) / Win32 / Asia/Tokyo / 1920x1080/1.0 / ja-JP / 8c/8g / fp=...`
    ///
    /// 字段顺序：版本档（UA + TLS） / 平台 / 时区 / 屏幕/dpr / 语言 / 核数/内存 / fp id。
    /// 版本与 TLS 档**恒同档**（`149.0.0.0(tls=Chrome149)`），不会出现 152 配 149。
    pub fn summary(&self) -> String {
        format!(
            "{}(tls={}) / {} / {} / {}/{} / {} / {}c/{}g / fp={}",
            self.browser_version,
            self.emulation,
            self.platform,
            self.timezone,
            self.screen(),
            dpr_text(self.device_pixel_ratio),
            self.lang,
            self.hardware_concurrency,
            self.device_memory,
            self.fingerprint_id
        )
    }
}

/// `KESTREL_FP_OS`（兼容 `SENTINEL_FP_OS`）强制指定的桌面平台（`windows` / `macos`）。
fn forced_desktop_os() -> Option<DesktopOs> {
    let raw = env_trimmed("FP_OS")?;
    match raw.to_ascii_lowercase().as_str() {
        "win" | "windows" | "win32" => Some(DesktopOs::Windows),
        "mac" | "macos" | "osx" | "darwin" | "macintel" => Some(DesktopOs::MacOs),
        _ => {
            tracing::warn!("[fp] KESTREL_FP_OS={raw:?} 不认识（支持 windows/macos），回退随机");
            None
        }
    }
}

/// `KESTREL_FP_CHROME`（兼容 `SENTINEL_FP_CHROME`）强制指定的版本档（活跃 `152/153/154/157` 或兼容 `145`–`151` / `Chrome154` 均可）。
///
/// 未设置或认不出时返回 `None`（回退到加权随机），认不出只 warn 不报错 ——
/// 注册链不该被一个笔误的环境变量整体拖垮。
fn forced_chrome_version() -> Option<&'static ChromeVersion> {
    let raw = env_trimmed("FP_CHROME")?;
    let want: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    if want.is_empty() {
        tracing::warn!("[fp] KESTREL_FP_CHROME={raw:?} 里没有版本号，回退随机档位");
        return None;
    }
    match CHROME_VERSIONS
        .iter()
        .chain(LEGACY_CHROME_VERSIONS.iter())
        .find(|c| c.ver == want)
    {
        Some(found) => Some(found),
        None => {
            tracing::warn!(
                "[fp] KESTREL_FP_CHROME={raw:?} 不在支持列表（{}），回退随机档位",
                CHROME_VERSIONS
                    .iter()
                    .chain(LEGACY_CHROME_VERSIONS.iter())
                    .map(|c| c.ver)
                    .collect::<Vec<_>>()
                    .join("/")
            );
            None
        }
    }
}

/// 从环境变量生成一套指纹（`KESTREL_FP_SEED` / `KESTREL_FP_COUNTRY`，兼容 `SENTINEL_*`）。
///
/// 是否调用由上层决定：显式 `KESTREL_USER_AGENT` / `KESTREL_ACCEPT_LANGUAGE`
/// 覆盖时上层不会调用它（见 [`crate::flow::RegisterConfig::resolve_fingerprint`]）。
pub fn generate_from_env() -> DeviceFingerprint {
    DeviceFingerprint::generate_for_country(
        seed_from_env().as_deref(),
        country_from_env().as_deref(),
    )
}

/// `KESTREL_FP_SEED`（兼容 `SENTINEL_FP_SEED`，空 → `None`，即系统随机）。
pub fn seed_from_env() -> Option<String> {
    env_trimmed("FP_SEED")
}

/// `KESTREL_FP_COUNTRY`（兼容 `SENTINEL_FP_COUNTRY`，空 → `None`）。调用方通常先试出口国家探测，再回落到它。
pub fn country_from_env() -> Option<String> {
    env_trimmed("FP_COUNTRY").map(|c| c.to_ascii_uppercase())
}

fn env_trimmed(suffix: &str) -> Option<String> {
    let clean = suffix
        .strip_prefix("KESTREL_")
        .or_else(|| suffix.strip_prefix("SENTINEL_"))
        .unwrap_or(suffix);
    crate::env_compat::var_trimmed(clean)
}

/// 国家画像：命中 [`COUNTRY_PROFILES`] 就用它，否则 [`DEFAULT_COUNTRY_PROFILE`]。
pub fn country_profile(country: Option<&str>) -> CountryProfile {
    let Some(want) = country
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| !c.is_empty())
    else {
        return DEFAULT_COUNTRY_PROFILE;
    };
    match COUNTRY_PROFILES.iter().find(|p| p.code == want) {
        Some(profile) => *profile,
        None => {
            tracing::warn!(
                "[fp] SENTINEL_FP_COUNTRY={want:?} 不在国家画像表（可用：{}），\
                 回退到 {} + {}",
                COUNTRY_PROFILES
                    .iter()
                    .map(|p| p.code)
                    .collect::<Vec<_>>()
                    .join("/"),
                DEFAULT_COUNTRY_PROFILE.timezones[0].0,
                DEFAULT_COUNTRY_PROFILE.languages.join(",")
            );
            DEFAULT_COUNTRY_PROFILE
        }
    }
}

/// 按该 Chrome 版本的真实品牌排列拼列表：
/// * `full=false`：低熵 `sec-ch-ua`，GREASE 用整数版本（8/24/99）。
/// * `full=true`：高熵 fullVersionList，GREASE 补 `.0.0.0`，Chromium/Google Chrome
///   共用一个真实完整构建号。
pub fn format_brand_list(chrome: &ChromeVersion, full: bool) -> String {
    chrome
        .brands
        .order
        .iter()
        .map(|slot| match slot {
            ChromeBrandSlot::Chromium => format!(
                "\"Chromium\";v=\"{}\"",
                if full { chrome.full_ver } else { chrome.ver }
            ),
            ChromeBrandSlot::GoogleChrome => format!(
                "\"Google Chrome\";v=\"{}\"",
                if full { chrome.full_ver } else { chrome.ver }
            ),
            ChromeBrandSlot::Grease => format!(
                "\"{}\";v=\"{}\"",
                chrome.brands.grease_brand,
                if full {
                    format!("{}.0.0.0", chrome.brands.grease_version)
                } else {
                    chrome.brands.grease_version.to_string()
                }
            ),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// 给只有 UA major、没有 DeviceFingerprint 的显式 UA / 兜底路径使用。
/// 活跃 Chrome 152/153/154/157 与历史兼容 Chrome 145–151 均与真机表严格一致；
/// 未知 major 返回 None，由调用方决定兼容策略。
pub fn brand_list_for_major(major: &str, full: bool) -> Option<String> {
    CHROME_VERSIONS
        .iter()
        .chain(LEGACY_CHROME_VERSIONS.iter())
        .find(|c| c.ver == major.trim())
        .map(|c| format_brand_list(c, full))
}

/// 语言池 → `(主语言, accept-language)`。
///
/// 照抄 Python `generate_fingerprint` 的多语言逻辑：
///   * 取 3~5 个（池不足 3 个按池长），**第一个固定是池里的主语言**
///   * 其余打乱后取 `num - 1` 个
///   * `q` 值按位置递减：`q=0.9` / `0.8` / `0.7` / `0.6`（主语言不带 q）
fn pick_languages(rng: &mut FpRng, pool: &'static [&'static str]) -> (String, String) {
    let pool_len = pool.len().max(1);
    let lo = 3usize.min(pool_len);
    let hi = 5usize.min(pool_len);
    let num_langs = rng.randint(lo, hi);

    let primary = pool[0].to_string();
    let mut others: Vec<&'static str> = pool[1..].to_vec();
    rng.shuffle(&mut others);
    let take = num_langs.saturating_sub(1).min(others.len());

    let mut selected: Vec<String> = Vec::with_capacity(num_langs);
    selected.push(primary.clone());
    selected.extend(others.into_iter().take(take).map(str::to_string));

    let mut parts: Vec<String> = Vec::with_capacity(selected.len());
    for (i, lang) in selected.iter().enumerate() {
        if i == 0 {
            parts.push(lang.clone());
        } else {
            // Python: round(1.0 - i * 0.1, 1) → 0.9 / 0.8 / 0.7 / 0.6
            let q = ((1.0 - i as f64 * 0.1) * 10.0).round() / 10.0;
            parts.push(format!("{lang};q={q:.1}"));
        }
    }
    (primary, parts.join(","))
}

/// `accept-language` → 语言列表（去掉 `;q=`，保留顺序）。
pub fn split_accept_language(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|item| item.split(';').next().unwrap_or("").trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// `2.0` → `"2.0"`、`1.25` → `"1.25"`（Rust 的 `Display` 会把 2.0 打成 `2`）。
fn dpr_text(dpr: f64) -> String {
    let text = format!("{dpr}");
    if text.contains('.') {
        text
    } else {
        format!("{text}.0")
    }
}

// ─────────────────────────── 随机源 ───────────────────────────

/// SplitMix64：一个状态字就能跑，完全确定性，足够抽几十个离散值。
struct FpRng {
    state: u64,
}

impl FpRng {
    /// 系统随机：`rand` 的 thread_rng + 时钟纳秒（避免同纳秒冷启动撞车）。
    fn from_system() -> Self {
        use rand::Rng as _;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mixed = rand::thread_rng().gen::<u64>() ^ nanos.rotate_left(17);
        Self { state: mixed }
    }

    /// seed 派生：sha1 取前 8 字节 little-endian。用已有的 `sha1` crate，不引新依赖。
    fn from_seed(seed: &str) -> Self {
        let mut hasher = Sha1::new();
        hasher.update(SEED_DOMAIN);
        hasher.update(seed.as_bytes());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        Self {
            state: u64::from_le_bytes(bytes),
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// 均匀取 `[0, len)`。
    fn below(&mut self, len: usize) -> usize {
        debug_assert!(len > 0, "候选集不能为空");
        (self.next_u64() % len as u64) as usize
    }

    /// 按权重取一项（对齐 Python `random.choices(items, weights)`）。
    ///
    /// `weight` 把元素映射成权重；权重必须为正。
    fn pick_weighted_by<'a, T>(&mut self, items: &'a [T], weight: impl Fn(&T) -> f64) -> &'a T {
        debug_assert!(!items.is_empty(), "候选集不能为空");
        let total: f64 = items.iter().map(&weight).sum();
        debug_assert!(total > 0.0, "权重之和必须为正");
        // 取 64 位随机数的高 53 位，[0, 1)
        let unit = (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64;
        let mut cursor = unit * total;
        for item in items {
            cursor -= weight(item);
            if cursor < 0.0 {
                return item;
            }
        }
        &items[items.len() - 1]
    }

    /// `[lo, hi]` 闭区间整数（对齐 Python `random.randint`）。
    fn randint(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        lo + self.below(hi - lo + 1)
    }

    /// Fisher–Yates 洗牌（对齐 Python `random.shuffle` 的语义：就地打乱）。
    fn shuffle<T>(&mut self, items: &mut [T]) {
        if items.len() < 2 {
            return;
        }
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }

    /// `n` 个随机字节（用于 `fp_` + `token_urlsafe(12)` 形态的 id）。
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let word = self.next_u64();
            for shift in 0..8 {
                if out.len() == n {
                    break;
                }
                out.push(((word >> (shift * 8)) & 0xFF) as u8);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::DeviceFingerprint;

    #[test]
    fn with_country_updates_geo_fields_and_preserves_device_identity() {
        let orig = DeviceFingerprint::generate_for_country(Some("lock-country-test"), Some("US"));
        let jp = orig.with_country("jp");
        assert_eq!(jp.country_code, "JP");
        assert_eq!(jp.timezone, "Asia/Tokyo");
        assert!(jp.lang.starts_with("ja"), "got lang={}", jp.lang);
        assert_eq!(jp.locale, jp.lang);
        assert_eq!(jp.accept_language, jp.lang_full);
        assert_eq!(jp.fingerprint_id, orig.fingerprint_id);
        assert_eq!(jp.user_agent, orig.user_agent);
        assert_eq!(jp.emulation, orig.emulation);
        assert_eq!(jp.platform, orig.platform);
        assert_eq!(jp.screen_width, orig.screen_width);
        assert_eq!(jp.hardware_concurrency, orig.hardware_concurrency);
        assert_eq!(jp.device_memory, orig.device_memory);
        assert!(jp.version_consistency().is_ok());

        let jp_again = orig.with_country("JP");
        assert_eq!(jp_again.timezone, jp.timezone);
        assert_eq!(jp_again.lang_full, jp.lang_full);
    }
}

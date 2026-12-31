//! 嵌入式标准 JavaScript 沙箱运行时引擎（可选 Cargo feature：`js-runtime`）。
//!
//! 架构目标：
//! * 基于 `rquickjs`（QuickJS）在单进程内提供严格隔离的 ECMAScript 运行环境，
//!   用于运行需要标准 JS 语义（如动态 `Function` 构造、原生 `Reflect`、标准异常文本）
//!   的本地脚本或外部指定的 SDK 资产；
//! * **强隔离护栏**：
//!   1. 每次签发创建全新的 `Runtime` 与 `Context`，调用结束立即销毁，零跨会话共享状态；
//!   2. 强制设置内存上限（默认 32 MiB）与最大调用栈深度（默认 512 KiB）；
//!   3. 通过 `Runtime::set_interrupt_handler` 注入单调时钟超时护栏（默认 10s），
//!      可硬中断死循环或高耗时脚本；
//!   4. 纯离线内存沙箱，不向 JS 暴露文件系统、子进程或网络 I/O 能力。

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context as AnyhowContext, Result};
use rquickjs::{CatchResultExt, Context, Runtime};
use serde_json::json;
use tracing::{debug, warn};

use crate::flow::sentinel::{MintEngine, SoMint, VmMintEngine};
use crate::flow::sentinel_guard::{default_window_keys_for_profile, detect_browser_engine};
use crate::flow::sentinel_recorder::RecordedInteractionEvent;
use crate::token::Profile;

/// 默认单次 JS 运行时内存上限：32 MiB。
pub const DEFAULT_JS_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
/// 默认单次 JS 运行时最大调用栈深度：512 KiB。
pub const DEFAULT_JS_MAX_STACK_BYTES: usize = 512 * 1024;
/// 默认单次 JS 运行时硬中断超时：10 秒。
pub const DEFAULT_JS_TIMEOUT_MS: u64 = 10_000;

/// 嵌入式 QuickJS 沙箱引擎配置。
#[derive(Debug, Clone)]
pub struct JsRuntimeConfig {
    /// 单次执行最大堆内存（字节）。
    pub memory_limit_bytes: usize,
    /// 单次执行最大栈深（字节）。
    pub max_stack_bytes: usize,
    /// 单次执行超时上限（毫秒），超过后由 interrupt handler 强制中止。
    pub timeout_ms: u64,
    /// 可选：本地 JS 执行脚本路径（通过 `SENTINEL_SDK_JS_PATH` 配置）。
    pub sdk_js_path: Option<PathBuf>,
    /// 当 JS 路径不可用或执行失败时，是否安全降级回内置 [`VmMintEngine`]。
    pub fallback_to_vm: bool,
}

impl Default for JsRuntimeConfig {
    fn default() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_JS_MEMORY_LIMIT_BYTES,
            max_stack_bytes: DEFAULT_JS_MAX_STACK_BYTES,
            timeout_ms: DEFAULT_JS_TIMEOUT_MS,
            sdk_js_path: None,
            fallback_to_vm: true,
        }
    }
}

impl JsRuntimeConfig {
    /// 从进程环境变量加载配置（优先 `KESTREL_*`，兼容 `SENTINEL_*`）：
    /// * `KESTREL_JS_MEMORY_MB`：内存上限（MiB，范围 4..=256，默认 32）；
    /// * `KESTREL_JS_TIMEOUT_MS`：执行超时（毫秒，范围 200..=60000，默认 10000）；
    /// * `KESTREL_SDK_JS_PATH`：可选本地 JS 脚本路径；
    /// * `KESTREL_JS_FALLBACK_VM`：`0`/`false` 时关闭降级（默认开启）。
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Some(raw) = crate::env_compat::var_trimmed("JS_MEMORY_MB") {
            if let Ok(mb) = raw.parse::<usize>() {
                cfg.memory_limit_bytes = mb.clamp(4, 256) * 1024 * 1024;
            }
        }
        if let Some(raw) = crate::env_compat::var_trimmed("JS_TIMEOUT_MS") {
            if let Ok(ms) = raw.parse::<u64>() {
                cfg.timeout_ms = ms.clamp(200, 60_000);
            }
        }
        if let Some(raw) = crate::env_compat::var_trimmed("SDK_JS_PATH") {
            cfg.sdk_js_path = Some(PathBuf::from(raw));
        }
        if let Some(raw) = crate::env_compat::var_trimmed("JS_FALLBACK_VM") {
            cfg.fallback_to_vm = !matches!(
                raw.to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            );
        }
        cfg
    }
}

/// 生成单次隔离沙箱所需的最小浏览器环境初始化脚本（严格按内核裁剪窗口键，禁网禁盘）。
fn build_sandbox_bootstrap_js(profile: &Profile) -> String {
    let engine = detect_browser_engine(&profile.user_agent, &profile.platform);
    let win_keys = default_window_keys_for_profile(profile);
    let env_json = json!({
        "engine": engine.as_str(),
        "userAgent": profile.user_agent,
        "language": profile.language,
        "languages": profile.languages,
        "platform": profile.platform,
        "vendor": profile.vendor,
        "hardwareConcurrency": profile.hardware_concurrency,
        "deviceMemory": profile.device_memory,
        "maxTouchPoints": profile.max_touch_points,
        "screenWidth": profile.screen_width,
        "screenHeight": profile.screen_height,
        "availHeight": profile.avail_height,
        "viewportHeight": profile.viewport_height,
        "outerHeight": profile.outer_height,
        "devicePixelRatio": profile.device_pixel_ratio,
        "timeOrigin": profile.page_time_origin_ms,
        "scriptSource": profile.page_script_source,
        "buildId": profile.page_build_id,
        "windowKeys": win_keys,
    })
    .to_string();

    format!(
        r#"(function(cfg) {{
  const g = globalThis;
  g.window = g;
  g.self = g;
  g.top = g;
  g.parent = g;

  const store = function() {{
    const m = Object.create(null);
    return {{
      getItem: function(k) {{ return Object.prototype.hasOwnProperty.call(m, k) ? m[k] : null; }},
      setItem: function(k, v) {{ m[String(k)] = String(v); }},
      removeItem: function(k) {{ delete m[String(k)]; }},
      clear: function() {{ for (const k of Object.keys(m)) delete m[k]; }},
      get length() {{ return Object.keys(m).length; }}
    }};
  }};
  g.localStorage = store();
  g.sessionStorage = store();

  const b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  g.btoa = function(input) {{
    const str = String(input);
    let out = "";
    for (let i = 0; i < str.length; i += 3) {{
      const a = str.charCodeAt(i);
      const b = i + 1 < str.length ? str.charCodeAt(i + 1) : NaN;
      const c = i + 2 < str.length ? str.charCodeAt(i + 2) : NaN;
      const e1 = a >> 2;
      const e2 = ((a & 3) << 4) | (isNaN(b) ? 0 : (b >> 4));
      const e3 = isNaN(b) ? 64 : (((b & 15) << 2) | (isNaN(c) ? 0 : (c >> 6)));
      const e4 = isNaN(c) ? 64 : (c & 63);
      out += b64chars.charAt(e1) + b64chars.charAt(e2)
        + (e3 === 64 ? "=" : b64chars.charAt(e3))
        + (e4 === 64 ? "=" : b64chars.charAt(e4));
    }}
    return out;
  }};
  g.atob = function(input) {{
    const str = String(input).replace(/=+$/, "");
    let out = "";
    for (let i = 0; i < str.length; i += 4) {{
      const e1 = b64chars.indexOf(str.charAt(i));
      const e2 = b64chars.indexOf(str.charAt(i + 1));
      const e3 = b64chars.indexOf(str.charAt(i + 2));
      const e4 = b64chars.indexOf(str.charAt(i + 3));
      const n = (e1 << 18) | (e2 << 12) | ((e3 < 0 ? 0 : e3) << 6) | (e4 < 0 ? 0 : e4);
      out += String.fromCharCode((n >> 16) & 255);
      if (e3 >= 0) out += String.fromCharCode((n >> 8) & 255);
      if (e4 >= 0) out += String.fromCharCode(n & 255);
    }}
    return out;
  }};

  g.navigator = {{
    userAgent: cfg.userAgent,
    language: cfg.language,
    languages: Object.freeze(cfg.languages.slice()),
    platform: cfg.platform,
    vendor: cfg.vendor,
    hardwareConcurrency: cfg.hardwareConcurrency,
    deviceMemory: cfg.deviceMemory,
    maxTouchPoints: cfg.maxTouchPoints,
    webdriver: false,
    cookieEnabled: true,
    onLine: true
  }};
  g.screen = {{
    width: cfg.screenWidth,
    height: cfg.screenHeight,
    availWidth: cfg.screenWidth,
    availHeight: cfg.availHeight,
    colorDepth: 24,
    pixelDepth: 24
  }};
  g.innerWidth = cfg.screenWidth;
  g.innerHeight = cfg.viewportHeight;
  g.outerWidth = cfg.screenWidth;
  g.outerHeight = cfg.outerHeight;
  g.devicePixelRatio = cfg.devicePixelRatio;
  g.scrollX = 0;
  g.scrollY = 0;
  g.pageYOffset = 0;

  const startMs = Date.now();
  g.performance = {{
    timeOrigin: cfg.timeOrigin || startMs,
    now: function() {{ return Math.max(0.1, Date.now() - startMs + 15.5); }}
  }};
  g.crypto = {{
    getRandomValues: function(arr) {{
      for (let i = 0; i < arr.length; i++) {{
        arr[i] = Math.floor(Math.random() * 256);
      }}
      return arr;
    }}
  }};
  g.location = {{
    href: "https://auth.openai.com/",
    origin: "https://auth.openai.com",
    protocol: "https:",
    host: "auth.openai.com",
    hostname: "auth.openai.com",
    pathname: "/"
  }};
  g.document = {{
    URL: g.location.href,
    documentURI: g.location.href,
    referrer: "https://chatgpt.com/",
    readyState: "complete",
    visibilityState: "visible",
    hidden: false,
    scripts: [{{ src: cfg.scriptSource }}],
    createElement: function(tag) {{
      return {{ tagName: String(tag).toUpperCase(), style: {{}}, setAttribute: function() {{}} }};
    }}
  }};

  const listeners = Object.create(null);
  g.addEventListener = function(type, cb) {{
    if (!listeners[type]) listeners[type] = [];
    listeners[type].push(cb);
  }};
  g.removeEventListener = function(type, cb) {{
    if (!listeners[type]) return;
    listeners[type] = listeners[type].filter(function(fn) {{ return fn !== cb; }});
  }};
  g.dispatchEvent = function(ev) {{
    const list = listeners[ev && ev.type];
    if (!list) return true;
    for (let i = 0; i < list.length; i++) {{
      try {{ list[i](ev); }} catch (_) {{}}
    }}
    return true;
  }};

  if (cfg.engine === "chromium") {{
    g.chrome = {{ runtime: {{}} }};
  }}
  g.__sentinelSandboxMeta = Object.freeze({{
    engine: cfg.engine,
    windowKeys: Object.freeze(cfg.windowKeys.slice()),
    buildId: cfg.buildId
  }});
  // 显式封堵所有潜在越权网络或宿主对象入口
  g.fetch = undefined;
  g.XMLHttpRequest = undefined;
  g.WebSocket = undefined;
}})({env_json});"#
    )
}

/// 嵌入式 QuickJS 引擎（实现 [`MintEngine`]，支持独立沙箱执行与可选安全降级回 [`VmMintEngine`]）。
#[derive(Debug, Clone)]
pub struct JsRuntimeMintEngine {
    config: JsRuntimeConfig,
    fallback: VmMintEngine,
}

impl Default for JsRuntimeMintEngine {
    fn default() -> Self {
        Self::new(JsRuntimeConfig::from_env())
    }
}

impl JsRuntimeMintEngine {
    pub fn new(config: JsRuntimeConfig) -> Self {
        Self {
            config,
            fallback: VmMintEngine,
        }
    }

    pub fn config(&self) -> &JsRuntimeConfig {
        &self.config
    }

    /// 在单次全新的隔离 QuickJS 运行时中初始化沙箱环境并执行给定 JS 表达式，返回字符串结果。
    ///
    /// 强制生效内存上限、栈深上限与单调时钟超时硬中断；结束后整个 Runtime 立即释放。
    pub fn eval_isolated_string(&self, profile: &Profile, script: &str) -> Result<String> {
        let rt = Runtime::new().map_err(|e| anyhow!("创建 QuickJS Runtime 失败: {e}"))?;
        rt.set_memory_limit(self.config.memory_limit_bytes);
        rt.set_max_stack_size(self.config.max_stack_bytes);

        let deadline = Instant::now() + Duration::from_millis(self.config.timeout_ms.max(50));
        rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

        let ctx = Context::full(&rt).map_err(|e| anyhow!("创建 QuickJS Context 失败: {e}"))?;
        let bootstrap = build_sandbox_bootstrap_js(profile);

        let outcome = ctx.with(|ctx| -> Result<String> {
            ctx.eval::<(), _>(bootstrap.as_bytes())
                .catch(&ctx)
                .map_err(|e| anyhow!("初始化 QuickJS 沙箱失败: {e}"))?;

            let value: String = ctx
                .eval(script.as_bytes())
                .catch(&ctx)
                .map_err(|e| anyhow!("QuickJS 执行失败: {e}"))?;
            Ok(value)
        });

        // 显式清空中断闭包并销毁运行时，防止任何跨调用残留。
        rt.set_interrupt_handler(None);
        outcome
    }

    /// 若配置了外部标准 JS 执行脚本（`SENTINEL_SDK_JS_PATH`），在隔离沙箱中加载并调用其导出钩子：
    /// `globalThis.__sentinelEvalTurnstile(dx, p)`。
    fn try_run_external_turnstile(
        &self,
        dx: &str,
        p: &str,
        profile: &Profile,
    ) -> Result<Option<String>> {
        let Some(path) = self.config.sdk_js_path.as_ref() else {
            return Ok(None);
        };
        let sdk_source = std::fs::read_to_string(path)
            .with_context(|| format!("读取 SENTINEL_SDK_JS_PATH 失败: {}", path.display()))?;
        let invoke = format!(
            "{sdk_source}\n;(function() {{\n  if (typeof globalThis.__sentinelEvalTurnstile !== 'function') {{\n    throw new Error('missing __sentinelEvalTurnstile hook');\n  }}\n  const out = globalThis.__sentinelEvalTurnstile({}, {});\n  return out == null ? '' : String(out);\n}})();",
            serde_json::to_string(dx)?,
            serde_json::to_string(p)?
        );
        let result = self.eval_isolated_string(profile, &invoke)?;
        if result.trim().is_empty() {
            bail!("外部 JS 脚本返回了空的 turnstile 结果");
        }
        Ok(Some(result))
    }

    /// 若配置了外部标准 JS 执行脚本，尝试调用其导出钩子：
    /// `globalThis.__sentinelEvalSo(collectorDx, snapshotDx, p, eventsJson)`。
    fn try_run_external_so(
        &self,
        collector_dx: &str,
        snapshot_dx: Option<&str>,
        p: &str,
        profile: &Profile,
        events: &[RecordedInteractionEvent],
    ) -> Result<Option<String>> {
        let Some(path) = self.config.sdk_js_path.as_ref() else {
            return Ok(None);
        };
        let sdk_source = std::fs::read_to_string(path)
            .with_context(|| format!("读取 SENTINEL_SDK_JS_PATH 失败: {}", path.display()))?;
        let events_json = serde_json::to_string(
            &events
                .iter()
                .map(|ev| json!({ "epoch_ms": ev.epoch_ms, "kind": format!("{:?}", ev.kind) }))
                .collect::<Vec<_>>(),
        )?;
        let invoke = format!(
            "{sdk_source}\n;(function() {{\n  if (typeof globalThis.__sentinelEvalSo !== 'function') {{\n    return '';\n  }}\n  const out = globalThis.__sentinelEvalSo({}, {}, {}, {});\n  return out == null ? '' : String(out);\n}})();",
            serde_json::to_string(collector_dx)?,
            serde_json::to_string(snapshot_dx.unwrap_or(""))?,
            serde_json::to_string(p)?,
            serde_json::to_string(&events_json)?,
        );
        let result = self.eval_isolated_string(profile, &invoke)?;
        if result.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(result))
    }
}

impl MintEngine for JsRuntimeMintEngine {
    fn engine_name(&self) -> &'static str {
        let has_js = self
            .config
            .sdk_js_path
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty() && p.is_file());
        if has_js || !self.config.fallback_to_vm {
            "js-quickjs"
        } else {
            self.fallback.engine_name()
        }
    }

    fn mint_t(&self, dx: &str, p: &str, profile: &Profile) -> Result<String> {
        match self.try_run_external_turnstile(dx, p, profile) {
            Ok(Some(t)) => {
                debug!(len = t.len(), "[sentinel-js] QuickJS 外部脚本签发 turnstile 成功");
                Ok(t)
            }
            Ok(None) => {
                if self.config.fallback_to_vm {
                    self.fallback.mint_t(dx, p, profile)
                } else {
                    bail!("JsRuntimeMintEngine 未配置 SENTINEL_SDK_JS_PATH 且已关闭 VM 降级")
                }
            }
            Err(err) if self.config.fallback_to_vm => {
                warn!(
                    error = %err,
                    "[sentinel-js] QuickJS 签发 turnstile 失败，安全降级回内置 VmMintEngine"
                );
                self.fallback.mint_t(dx, p, profile)
            }
            Err(err) => Err(err),
        }
    }

    fn mint_so(
        &self,
        collector_dx: &str,
        snapshot_dx: Option<&str>,
        p: &str,
        profile: &Profile,
    ) -> SoMint {
        self.mint_so_with_events(collector_dx, snapshot_dx, p, profile, &[])
    }

    fn mint_so_with_events(
        &self,
        collector_dx: &str,
        snapshot_dx: Option<&str>,
        p: &str,
        profile: &Profile,
        events: &[RecordedInteractionEvent],
    ) -> SoMint {
        if collector_dx.trim().is_empty() {
            return SoMint::Skipped;
        }
        match self.try_run_external_so(collector_dx, snapshot_dx, p, profile, events) {
            Ok(Some(blob)) => SoMint::Ready(blob),
            Ok(None) => {
                if self.config.fallback_to_vm {
                    self.fallback
                        .mint_so_with_events(collector_dx, snapshot_dx, p, profile, events)
                } else {
                    SoMint::NotReady("QuickJS 外部脚本未提供 SO 钩子且已禁用 VM 降级".into())
                }
            }
            Err(err) if self.config.fallback_to_vm => {
                warn!(
                    error = %err,
                    "[sentinel-js] QuickJS 签发 SO 失败，安全降级回内置 VmMintEngine"
                );
                self.fallback
                    .mint_so_with_events(collector_dx, snapshot_dx, p, profile, events)
            }
            Err(err) => SoMint::NotReady(format!("QuickJS SO 失败: {err}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{ProfileOptions, Rng};

    fn test_profile() -> Profile {
        let mut rng = Rng::constant(0.5);
        Profile::new(&ProfileOptions::default(), 1_700_000_000_000.0, &mut rng)
    }

    #[test]
    fn isolated_sandbox_executes_dynamic_js_without_cross_call_leaks() {
        let engine = JsRuntimeMintEngine::new(JsRuntimeConfig::default());
        let profile = test_profile();

        let out1 = engine
            .eval_isolated_string(
                &profile,
                r#"(function() {
                    globalThis.__leaked = 'secret';
                    const fn = new Function('a', 'b', 'return a + b;');
                    return [
                        fn(20, 22),
                        typeof window.fetch,
                        btoa('ok'),
                        navigator.webdriver,
                        __sentinelSandboxMeta.engine
                    ].join('|');
                })()"#,
            )
            .expect("标准 ECMAScript 动态执行应成功");
        assert_eq!(out1, "42|undefined|b2s=|false|chromium");

        // 第二次调用必须是全新隔离 Runtime，不能读到上一次写入的全局变量。
        let out2 = engine
            .eval_isolated_string(&profile, "String(typeof globalThis.__leaked)")
            .expect("第二次沙箱调用应成功");
        assert_eq!(out2, "undefined");
    }

    #[test]
    fn interrupt_handler_stops_infinite_loop_within_budget() {
        let engine = JsRuntimeMintEngine::new(JsRuntimeConfig {
            timeout_ms: 150,
            ..JsRuntimeConfig::default()
        });
        let profile = test_profile();
        let started = Instant::now();
        let err = engine
            .eval_isolated_string(&profile, "while (true) {} 'never'")
            .expect_err("死循环必须被超时硬中断");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "中断耗时过长: {:?}",
            started.elapsed()
        );
        let msg = format!("{err:#}");
        assert!(
            msg.to_ascii_lowercase().contains("interrupt") || msg.contains("QuickJS"),
            "unexpected err: {msg}"
        );
    }

    #[test]
    fn memory_limit_blocks_allocation_bomb() {
        let engine = JsRuntimeMintEngine::new(JsRuntimeConfig {
            memory_limit_bytes: 4 * 1024 * 1024,
            timeout_ms: 3_000,
            ..JsRuntimeConfig::default()
        });
        let profile = test_profile();
        let err = engine
            .eval_isolated_string(
                &profile,
                "let a = 'x'.repeat(1024); for (let i = 0; i < 30; i++) { a = a + a; } String(a.length)",
            )
            .expect_err("内存炸弹必须被 4 MiB 上限拦截");
        let msg = format!("{err:#}");
        assert!(msg.contains("QuickJS"), "unexpected err: {msg}");
    }

    #[test]
    fn external_js_hook_executes_and_returns_turnstile_output() {
        let dir = std::env::temp_dir();
        let script_path = dir.join(format!(
            "sentinel_rs_js_hook_{}.js",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(
            &script_path,
            r#"
            globalThis.__sentinelEvalTurnstile = function(dx, p) {
                return 'js-t:' + dx.length + ':' + p.length + ':' + navigator.platform;
            };
            globalThis.__sentinelEvalSo = function(col, snap, p, evs) {
                return 'js-so:' + col.length + ':' + JSON.parse(evs).length;
            };
            "#,
        )
        .unwrap();

        let engine = JsRuntimeMintEngine::new(JsRuntimeConfig {
            sdk_js_path: Some(script_path.clone()),
            fallback_to_vm: false,
            ..JsRuntimeConfig::default()
        });
        let profile = test_profile();
        let t = engine.mint_t("abcd", "p12345", &profile).unwrap();
        assert!(t.starts_with("js-t:4:6:"), "t={t}");

        let so = engine.mint_so_with_events("col123", Some("snap"), "p12345", &profile, &[]);
        assert_eq!(so, SoMint::Ready("js-so:6:0".to_string()));

        let _ = std::fs::remove_file(script_path);
    }
}

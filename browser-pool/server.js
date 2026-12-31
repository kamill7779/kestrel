'use strict';

const http = require('http');
const { URL } = require('url');
const puppeteer = require('puppeteer-core');

const HOST = process.env.HOST || '0.0.0.0';
const PORT = parseInt(process.env.PORT || '18910', 10);
const CHROME_PATH = process.env.CHROME_PATH || '/usr/bin/chromium';
const HEADLESS = String(process.env.HEADLESS || 'false').toLowerCase() === 'true';
const MAX_CONCURRENCY = Math.max(1, parseInt(process.env.MAX_CONCURRENCY || '32', 10));
const BROWSER_INSTANCES = Math.max(
  1,
  Math.min(8, parseInt(process.env.BROWSER_INSTANCES || String(Math.min(4, Math.ceil(MAX_CONCURRENCY / 8))), 10))
);
const MAX_QUEUE = Math.max(1, parseInt(process.env.MAX_QUEUE || String(MAX_CONCURRENCY), 10));
const TOKEN_TIMEOUT_MS = Math.max(5000, parseInt(process.env.TOKEN_TIMEOUT_MS || '25000', 10));
function envCompat(suffix, fallback = '') {
  const primary = (process.env[`KESTREL_${suffix}`] || '').trim();
  if (primary) return primary;
  const legacy = (process.env[`SENTINEL_${suffix}`] || '').trim();
  return legacy || fallback;
}

const API_KEY = envCompat('BROWSER_API_KEY', '');
const SENTINEL_FRAME_BASE = envCompat(
  'FRAME_URL',
  'https://sentinel.openai.com/backend-api/sentinel/frame.html'
);
const SENTINEL_SDK_URL = envCompat(
  'SDK_URL',
  'https://sentinel.openai.com/sentinel/20261031bd56/sdk.js'
);

const HIGH_PRIORITY_FLOWS = new Set([
  'oauth_create_account',
  'chatgpt_checkout',
  'checkout_session_approval',
]);

// Multi-browser pool: spreads 32 concurrent contexts across N Chromium processes to avoid single-process IPC contention
const pool = Array.from({ length: BROWSER_INSTANCES }, (_, idx) => ({
  id: idx,
  browser: null,
  launching: null,
  active: 0,
}));

let activeContexts = 0;
let totalMinted = 0;
let totalErrors = 0;
let totalRejectedBusy = 0;
let totalDroppedAborted = 0;
const waitQueue = [];

function log(level, msg, meta) {
  const ts = new Date().toISOString();
  const suffix = meta ? ' ' + JSON.stringify(meta) : '';
  console.log(`${ts} [${level}] [kestrel-browser-pool] ${msg}${suffix}`);
}

function isHighPriority(flow) {
  return HIGH_PRIORITY_FLOWS.has(String(flow || '').trim().toLowerCase());
}

function removeFromQueue(entry) {
  const idx = waitQueue.indexOf(entry);
  if (idx >= 0) {
    waitQueue.splice(idx, 1);
    return true;
  }
  return false;
}

function acquireSlot(flow, req) {
  if (activeContexts < MAX_CONCURRENCY) {
    activeContexts += 1;
    return Promise.resolve({ acquired: true });
  }
  if (waitQueue.length >= MAX_QUEUE) {
    // Allow high-priority flow to preempt a low-priority waiter if queue is saturated
    if (isHighPriority(flow)) {
      const victimIdx = waitQueue.findIndex((item) => !item.highPriority);
      if (victimIdx >= 0) {
        const [victim] = waitQueue.splice(victimIdx, 1);
        victim.cleanup();
        totalRejectedBusy += 1;
        victim.resolve({ acquired: false, reason: 'preempted_by_high_priority' });
      } else {
        totalRejectedBusy += 1;
        return Promise.resolve({ acquired: false, reason: 'pool_busy' });
      }
    } else {
      totalRejectedBusy += 1;
      return Promise.resolve({ acquired: false, reason: 'pool_busy' });
    }
  }

  return new Promise((resolve) => {
    const highPriority = isHighPriority(flow);
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      if (removeFromQueue(entry)) {
        totalDroppedAborted += 1;
      }
      resolve({ acquired: false, reason: 'client_aborted' });
    };
    const entry = {
      highPriority,
      resolve: (val) => {
        if (settled) return;
        settled = true;
        entry.cleanup();
        resolve(val);
      },
      cleanup: () => {
        req.off('aborted', onAbort);
        req.off('close', onAbort);
      },
    };
    req.on('aborted', onAbort);
    req.on('close', onAbort);

    if (highPriority) {
      // Insert right after existing high-priority items so FIFO is preserved within priority tier
      const insertAt = waitQueue.findIndex((item) => !item.highPriority);
      if (insertAt < 0) {
        waitQueue.push(entry);
      } else {
        waitQueue.splice(insertAt, 0, entry);
      }
    } else {
      waitQueue.push(entry);
    }
  });
}

function releaseSlot() {
  activeContexts = Math.max(0, activeContexts - 1);
  while (waitQueue.length > 0 && activeContexts < MAX_CONCURRENCY) {
    const next = waitQueue.shift();
    if (next) {
      activeContexts += 1;
      next.resolve({ acquired: true });
      break;
    }
  }
}

function parseProxy(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const normalized = trimmed.includes('://') ? trimmed : `http://${trimmed}`;
    const u = new URL(normalized);
    if (!u.hostname || !u.port) return null;
    const rawProto = u.protocol.replace(':', '').toLowerCase();
    const isSocks = rawProto === 'socks5' || rawProto === 'socks5h' || rawProto === 'socks4';
    const chromiumProto = rawProto === 'socks5h' ? 'socks5' : rawProto;
    return {
      protocol: rawProto,
      isSocks,
      server: `${chromiumProto}://${u.hostname}:${u.port}`,
      username: u.username ? decodeURIComponent(u.username) : '',
      password: u.password ? decodeURIComponent(u.password) : '',
      maskedHost: `${rawProto}://${u.hostname}:${u.port}`,
    };
  } catch {
    return null;
  }
}

function parseBrandListHeader(raw) {
  if (!raw || typeof raw !== 'string') return [];
  const out = [];
  const re = /"([^"]+)"\s*;\s*v="([^"]+)"/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    out.push({ brand: m[1], version: m[2] });
  }
  return out;
}

function buildUserAgentMetadata(profile, ua) {
  if (!ua) return null;
  if (ua.includes('Firefox/') || (ua.includes('Safari/') && !ua.includes('Chrome/') && !ua.includes('Chromium/'))) {
    return null;
  }
  const isMac =
    (typeof profile.platform === 'string' && profile.platform.toLowerCase().includes('mac')) ||
    ua.includes('Macintosh') ||
    ua.includes('Mac OS X');
  const majorMatch = /Chrome\/(\d+)/.exec(ua);
  const major = majorMatch ? majorMatch[1] : '154';
  const fullVersion =
    typeof profile.chrome_full_version === 'string' && profile.chrome_full_version.trim()
      ? profile.chrome_full_version.trim()
      : `${major}.0.0.0`;

  const brands =
    Array.isArray(profile.ua_brands) && profile.ua_brands.length > 0
      ? profile.ua_brands
          .filter((b) => b && typeof b.brand === 'string' && typeof b.version === 'string')
          .map((b) => ({ brand: b.brand, version: b.version }))
      : [
          { brand: 'Chromium', version: major },
          { brand: 'Not?A_Brand', version: '24' },
          { brand: 'Google Chrome', version: major },
        ];

  const parsedFull = parseBrandListHeader(profile.ua_full_version_list);
  const fullVersionList =
    parsedFull.length > 0
      ? parsedFull
      : brands.map((b) => ({
          brand: b.brand,
          version: b.brand === 'Chromium' || b.brand === 'Google Chrome' ? fullVersion : `${b.version}.0.0.0`,
        }));

  return {
    brands,
    fullVersionList,
    fullVersion,
    platform: isMac ? 'macOS' : 'Windows',
    platformVersion:
      typeof profile.ua_platform_version === 'string' && profile.ua_platform_version.trim()
        ? profile.ua_platform_version.trim()
        : isMac
          ? '15.3.0'
          : '15.0.0',
    architecture:
      typeof profile.ua_arch === 'string' && profile.ua_arch.trim()
        ? profile.ua_arch.trim()
        : isMac
          ? 'arm'
          : 'x86',
    model: '',
    mobile: Boolean(profile.is_mobile),
    bitness:
      typeof profile.ua_bitness === 'string' && profile.ua_bitness.trim()
        ? profile.ua_bitness.trim()
        : '64',
    wow64: false,
  };
}

function randInt(min, max) {
  return min + Math.floor(Math.random() * (max - min + 1));
}

async function ensureSlotBrowser(slot) {
  if (slot.browser && slot.browser.connected) {
    return slot.browser;
  }
  if (slot.launching) {
    return slot.launching;
  }
  slot.launching = (async () => {
    const args = [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-blink-features=AutomationControlled',
      '--disable-infobars',
      '--window-size=1366,768',
      '--lang=en-US',
      '--no-first-run',
      '--no-default-browser-check',
      '--use-gl=angle',
      '--use-angle=swiftshader-webgl',
      '--enable-webgl',
      '--ignore-gpu-blocklist',
    ];
    log('INFO', 'Launching Chromium worker instance', {
      slot: slot.id,
      chromePath: CHROME_PATH,
      headless: HEADLESS,
      display: process.env.DISPLAY || '',
    });
    const browser = await puppeteer.launch({
      executablePath: CHROME_PATH,
      headless: HEADLESS ? 'new' : false,
      defaultViewport: null,
      ignoreHTTPSErrors: false,
      args,
    });
    browser.on('disconnected', () => {
      log('WARN', 'Chromium worker disconnected, will relaunch on demand', { slot: slot.id });
      if (slot.browser === browser) {
        slot.browser = null;
      }
    });
    slot.browser = browser;
    return browser;
  })();

  try {
    return await slot.launching;
  } finally {
    slot.launching = null;
  }
}

function pickLeastLoadedBrowserSlot() {
  let chosen = pool[0];
  for (let i = 1; i < pool.length; i++) {
    const cand = pool[i];
    const candReady = Boolean(cand.browser && cand.browser.connected);
    const chosenReady = Boolean(chosen.browser && chosen.browser.connected);
    if (candReady && !chosenReady) {
      chosen = cand;
    } else if (candReady === chosenReady && cand.active < chosen.active) {
      chosen = cand;
    }
  }
  return chosen;
}

async function mintTokenInBrowser(reqBody, isAborted) {
  const started = Date.now();
  const flow = String(reqBody.flow || '').trim();
  const deviceId = String(reqBody.device_id || '').trim();
  const acceptLanguage = String(reqBody.accept_language || 'en-US,en;q=0.9').trim();
  const profile = reqBody.profile && typeof reqBody.profile === 'object' ? reqBody.profile : {};
  const proxyInfo = parseProxy(reqBody.proxy);

  if (!flow) {
    throw new Error('missing flow');
  }
  if (isAborted()) {
    throw new Error('client_aborted');
  }

  const slot = pickLeastLoadedBrowserSlot();
  slot.active += 1;
  let context = null;
  let page = null;
  try {
    const browser = await ensureSlotBrowser(slot);
    if (isAborted()) {
      throw new Error('client_aborted');
    }

    const contextOptions = {};
    if (reqBody.proxy && String(reqBody.proxy).trim() && !proxyInfo) {
      throw new Error('invalid_proxy_url: failed to parse upstream proxy');
    }
    if (proxyInfo) {
      if (proxyInfo.protocol === 'http' || proxyInfo.protocol === 'https') {
        contextOptions.proxyServer = proxyInfo.server;
      } else if (proxyInfo.isSocks) {
        if (proxyInfo.username || proxyInfo.password) {
          throw new Error(
            'unsupported_authenticated_socks_proxy: Chromium does not support SOCKS5 auth natively; refusing direct fallback'
          );
        }
        contextOptions.proxyServer = proxyInfo.server;
      } else {
        throw new Error(`unsupported_proxy_scheme: ${proxyInfo.protocol}`);
      }
    }

    context = await browser.createBrowserContext(contextOptions);
    page = await context.newPage();
    page.setDefaultNavigationTimeout(TOKEN_TIMEOUT_MS);
    page.setDefaultTimeout(TOKEN_TIMEOUT_MS);

    if (proxyInfo && !proxyInfo.isSocks && (proxyInfo.username || proxyInfo.password)) {
      await page.authenticate({
        username: proxyInfo.username,
        password: proxyInfo.password,
      });
    }

    const ua =
      typeof profile.user_agent === 'string' && profile.user_agent.trim()
        ? profile.user_agent.trim()
        : null;
    const screenWidth = Number(profile.screen_width) > 300 ? Math.min(3840, Number(profile.screen_width)) : 1920;
    const screenHeight = Number(profile.screen_height) > 300 ? Math.min(2400, Number(profile.screen_height)) : 1080;
    const availHeight =
      Number(profile.avail_height) > 300
        ? Math.min(screenHeight, Number(profile.avail_height))
        : Math.max(300, screenHeight - 40);
    const width = Math.min(1920, screenWidth);
    const height =
      Number(profile.viewport_height) > 300 ? Math.min(1200, Number(profile.viewport_height)) : Math.max(300, availHeight - 88);
    const dpr = Number(profile.device_pixel_ratio) > 0 ? Number(profile.device_pixel_ratio) : 1;

    await page.setViewport({
      width,
      height,
      deviceScaleFactor: dpr,
    });

    const cdp = await page.createCDPSession();
    const navPlatform = typeof profile.platform === 'string' && profile.platform ? profile.platform : 'Win32';
    if (ua) {
      const userAgentMetadata = buildUserAgentMetadata(profile, ua);
      const overrideParams = {
        userAgent: ua,
        acceptLanguage,
        platform: navPlatform,
      };
      if (userAgentMetadata) {
        overrideParams.userAgentMetadata = userAgentMetadata;
      }
      await cdp.send('Emulation.setUserAgentOverride', overrideParams);
    }
    if (typeof profile.timezone_name === 'string' && profile.timezone_name.trim()) {
      try {
        await cdp.send('Emulation.setTimezoneOverride', {
          timezoneId: profile.timezone_name.trim(),
        });
      } catch {
        // Ignore unsupported timezone names
      }
    }

    const isFirefox = Boolean(ua && ua.includes('Firefox/'));
    const hwConcurrency = Number(profile.hardware_concurrency) > 0 ? Number(profile.hardware_concurrency) : 8;
    const devMemory = Number(profile.device_memory) > 0 ? Number(profile.device_memory) : 8;
    const touchPoints = Number(profile.max_touch_points) >= 0 ? Number(profile.max_touch_points) : 0;
    const isMacPlatform = navPlatform.toLowerCase().includes('mac') || (ua && ua.includes('Macintosh'));
    const uaArch = typeof profile.ua_arch === 'string' ? profile.ua_arch.toLowerCase() : '';
    const glVendor = isFirefox
      ? isMacPlatform
        ? uaArch === 'x86'
          ? 'Intel Inc.'
          : 'Apple'
        : 'Google Inc. (Intel)'
      : isMacPlatform
        ? uaArch === 'x86'
          ? 'Google Inc. (Intel Inc.)'
          : 'Google Inc. (Apple)'
        : 'Google Inc. (Intel)';
    const glRenderer = isFirefox
      ? isMacPlatform
        ? uaArch === 'x86'
          ? 'Intel(R) Iris(TM) Plus Graphics'
          : 'Apple M1'
        : 'ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
      : isMacPlatform
        ? uaArch === 'x86'
          ? 'ANGLE (Intel Inc., ANGLE Metal Renderer: Intel(R) Iris(TM) Plus Graphics, Unspecified Version)'
          : 'ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)'
        : 'ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)';

    await page.evaluateOnNewDocument(
      (cfg) => {
        const def = (obj, prop, value) => {
          try {
            Object.defineProperty(obj, prop, { get: () => value, configurable: true });
          } catch {
            // Ignore non-configurable properties
          }
        };
        def(Navigator.prototype, 'hardwareConcurrency', cfg.hwConcurrency);
        if (cfg.isFirefox) {
          def(Navigator.prototype, 'vendor', '');
          def(Navigator.prototype, 'userAgentData', undefined);
          def(Navigator.prototype, 'deviceMemory', undefined);
          def(Navigator.prototype, 'oscpu', cfg.isMacPlatform ? 'Intel Mac OS X 10.15' : 'Windows NT 10.0; Win64; x64');
          try {
            delete window.chrome;
          } catch {
            // Ignore
          }
        } else {
          def(Navigator.prototype, 'deviceMemory', cfg.devMemory);
        }
        def(Navigator.prototype, 'maxTouchPoints', cfg.touchPoints);
        if (Array.isArray(cfg.languages) && cfg.languages.length > 0) {
          def(Navigator.prototype, 'language', cfg.languages[0]);
          def(Navigator.prototype, 'languages', Object.freeze([...cfg.languages]));
        }
        if (typeof Screen !== 'undefined') {
          def(Screen.prototype, 'width', cfg.screenWidth);
          def(Screen.prototype, 'height', cfg.screenHeight);
          def(Screen.prototype, 'availWidth', cfg.screenWidth);
          def(Screen.prototype, 'availHeight', cfg.availHeight);
        }
        const patchWebGL = (Proto) => {
          if (!Proto || typeof Proto.prototype.getParameter !== 'function') return;
          const orig = Proto.prototype.getParameter;
          Proto.prototype.getParameter = function (param) {
            if (param === 37445) return cfg.glVendor;
            if (param === 37446) return cfg.glRenderer;
            return orig.apply(this, arguments);
          };
        };
        if (typeof WebGLRenderingContext !== 'undefined') patchWebGL(WebGLRenderingContext);
        if (typeof WebGL2RenderingContext !== 'undefined') patchWebGL(WebGL2RenderingContext);
      },
      {
        isFirefox,
        isMacPlatform,
        hwConcurrency,
        devMemory,
        touchPoints,
        languages: Array.isArray(profile.languages) ? profile.languages : [],
        screenWidth,
        screenHeight,
        availHeight,
        glVendor,
        glRenderer,
      }
    );

    await page.setExtraHTTPHeaders({
      'Accept-Language': acceptLanguage,
    });

    if (deviceId) {
      await context.setCookie(
        {
          name: 'oai-did',
          value: deviceId,
          domain: '.openai.com',
          path: '/',
          secure: true,
        },
        {
          name: 'oai-did',
          value: deviceId,
          domain: 'sentinel.openai.com',
          path: '/',
          secure: true,
        }
      );
    }

    await page.goto(SENTINEL_FRAME_BASE, {
      waitUntil: 'domcontentloaded',
      timeout: TOKEN_TIMEOUT_MS,
    });

    if (isAborted()) {
      throw new Error('client_aborted');
    }

    const hasSdk = await page.evaluate(async (fallbackSdkUrl) => {
      const check = () =>
        Boolean(
          window.SentinelSDK &&
            (typeof window.SentinelSDK.token === 'function' ||
              typeof window.SentinelSDK.getToken === 'function')
        );
      if (check()) return true;

      for (let i = 0; i < 20; i++) {
        await new Promise((r) => setTimeout(r, 150));
        if (check()) return true;
      }

      await new Promise((resolve) => {
        const s = document.createElement('script');
        s.src = fallbackSdkUrl;
        s.async = true;
        s.onload = () => resolve(true);
        s.onerror = () => resolve(false);
        document.head.appendChild(s);
      });

      for (let i = 0; i < 20; i++) {
        if (check()) return true;
        await new Promise((r) => setTimeout(r, 150));
      }
      return check();
    }, SENTINEL_SDK_URL);

    if (!hasSdk) {
      throw new Error('SentinelSDK did not initialize inside browser frame');
    }

    // Step 1: Pre-initialize official SentinelSDK for this flow so SO collector attaches listeners before user events
    await page.evaluate(async (targetFlow) => {
      const sdk = window.SentinelSDK;
      if (sdk && typeof sdk.init === 'function') {
        try {
          await sdk.init(targetFlow);
        } catch {
          // Non-fatal
        }
      }
    }, flow);

    // Step 2: Perform genuine Chromium trusted pointer/wheel/key interactions with natural jitter
    const p1x = randInt(210, 310);
    const p1y = randInt(155, 235);
    const p2x = randInt(380, Math.max(410, Math.min(width - 60, 560)));
    const p2y = randInt(265, Math.max(300, Math.min(height - 50, 420)));
    await page.mouse.move(p1x, p1y, { steps: randInt(4, 7) });
    await new Promise((r) => setTimeout(r, randInt(45, 95)));
    await page.mouse.move(p2x, p2y, { steps: randInt(5, 9) });
    await new Promise((r) => setTimeout(r, randInt(50, 110)));
    await page.mouse.click(p2x, p2y);
    await new Promise((r) => setTimeout(r, randInt(40, 85)));
    await page.mouse.wheel({ deltaY: randInt(72, 148) });
    await new Promise((r) => setTimeout(r, randInt(48, 96)));
    await page.keyboard.press('Tab');

    if (isAborted()) {
      throw new Error('client_aborted');
    }

    // Step 3: Mint official main token and optional Session Observer (SO) token in real V8
    const sdkResult = await page.evaluate(
      async ({ targetFlow }) => {
        const sdk = window.SentinelSDK;
        let res = null;
        if (typeof sdk.token === 'function') {
          res = await sdk.token(targetFlow);
        } else if (typeof sdk.getToken === 'function') {
          res = await sdk.getToken(targetFlow);
        } else {
          throw new Error('SentinelSDK has no token() method');
        }

        let mainToken = null;
        let soToken = null;
        if (typeof res === 'string') {
          mainToken = res;
        } else if (res && typeof res === 'object') {
          mainToken = res.token || res.sentinelToken || JSON.stringify(res);
          soToken = res.soToken || res.so_token || null;
        }

        if (!soToken && typeof sdk.sessionObserverToken === 'function') {
          try {
            const soRes = await sdk.sessionObserverToken(targetFlow);
            if (typeof soRes === 'string' && soRes.trim().length > 0) {
              soToken = soRes.trim();
            } else if (soRes && typeof soRes === 'object') {
              soToken = soRes.soToken || soRes.so_token || soRes.token || JSON.stringify(soRes);
            }
          } catch {
            // Some flows do not require SO token; safely ignore
          }
        }

        if (!mainToken) {
          throw new Error('SentinelSDK returned empty result');
        }
        return { token: mainToken, so_token: soToken };
      },
      { targetFlow: flow }
    );

    if (!sdkResult || !sdkResult.token || String(sdkResult.token).trim().length < 20) {
      throw new Error('browser produced invalid or empty sentinel token');
    }

    const alignDeviceId = (rawStr) => {
      if (!rawStr) return null;
      const text = String(rawStr);
      if (!deviceId) return text;
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && !parsed.id) {
          parsed.id = deviceId;
          return JSON.stringify(parsed);
        }
      } catch {
        // Keep raw string if non-JSON
      }
      return text;
    };

    const finalToken = alignDeviceId(sdkResult.token);
    const finalSoToken = alignDeviceId(sdkResult.so_token);

    const elapsedMs = Date.now() - started;
    totalMinted += 1;
    log('INFO', 'Minted sentinel token in headful browser', {
      slot: slot.id,
      flow,
      tokenLen: finalToken.length,
      soLen: finalSoToken ? finalSoToken.length : 0,
      proxy: proxyInfo ? proxyInfo.maskedHost : 'direct',
      elapsedMs,
    });
    return {
      token: finalToken,
      so_token: finalSoToken,
      engine: HEADLESS ? 'browser-headless' : 'browser-headful-xvfb',
      elapsed_ms: elapsedMs,
    };
  } finally {
    slot.active = Math.max(0, slot.active - 1);
    if (page) {
      await page.close().catch(() => {});
    }
    if (context) {
      await context.close().catch(() => {});
    }
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 256 * 1024) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch (err) {
        reject(new Error(`invalid json body: ${err.message}`));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload) {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const pathname = (req.url || '/').split('?')[0];

  if (req.method === 'GET' && pathname === '/health') {
    const readyCount = pool.filter((s) => s.browser && s.browser.connected).length;
    return sendJson(res, 200, {
      ok: true,
      mode: HEADLESS ? 'headless' : 'headful-xvfb',
      browser_ready: readyCount > 0,
      browsers_ready: readyCount,
      browser_instances: BROWSER_INSTANCES,
      active_contexts: activeContexts,
      max_concurrency: MAX_CONCURRENCY,
      queued: waitQueue.length,
      max_queue: MAX_QUEUE,
      total_minted: totalMinted,
      total_errors: totalErrors,
      total_rejected_busy: totalRejectedBusy,
      total_dropped_aborted: totalDroppedAborted,
    });
  }

  if (req.method === 'POST' && (pathname === '/token' || pathname === '/sentinel/token')) {
    if (API_KEY) {
      const auth = String(req.headers.authorization || '').trim();
      if (auth !== `Bearer ${API_KEY}`) {
        return sendJson(res, 401, { error: 'unauthorized' });
      }
    }

    let reqBody;
    try {
      reqBody = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }

    let clientAborted = false;
    const markAborted = () => {
      clientAborted = true;
    };
    req.on('aborted', markAborted);
    res.on('close', () => {
      if (!res.writableEnded) clientAborted = true;
    });

    const slotRes = await acquireSlot(reqBody.flow, req);
    if (!slotRes.acquired) {
      if (slotRes.reason === 'client_aborted') {
        return;
      }
      return sendJson(res, 503, { error: slotRes.reason || 'pool_busy' });
    }

    try {
      const result = await Promise.race([
        mintTokenInBrowser(reqBody, () => clientAborted),
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error(`browser token timeout after ${TOKEN_TIMEOUT_MS}ms`)),
            TOKEN_TIMEOUT_MS + 1000
          )
        ),
      ]);
      return sendJson(res, 200, result);
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      if (msg === 'client_aborted') {
        totalDroppedAborted += 1;
        return;
      }
      totalErrors += 1;
      log('WARN', 'Failed to mint token in browser', {
        flow: reqBody && reqBody.flow,
        error: msg,
      });
      return sendJson(res, 502, { error: msg });
    } finally {
      releaseSlot();
    }
  }

  return sendJson(res, 404, { error: 'not_found' });
});

async function start() {
  // Warm up all Chromium worker instances in parallel so initial burst hits ready browsers immediately
  await Promise.allSettled(
    pool.map((slot) =>
      ensureSlotBrowser(slot).catch((err) => {
        log('WARN', 'Initial Chromium worker warmup failed (will retry on demand)', {
          slot: slot.id,
          error: err && err.message ? err.message : String(err),
        });
      })
    )
  );
  server.listen(PORT, HOST, () => {
    log('INFO', `Listening on http://${HOST}:${PORT}`, {
      mode: HEADLESS ? 'headless' : 'headful-xvfb',
      browserInstances: BROWSER_INSTANCES,
      maxConcurrency: MAX_CONCURRENCY,
      maxQueue: MAX_QUEUE,
      timeoutMs: TOKEN_TIMEOUT_MS,
      authEnabled: Boolean(API_KEY),
    });
  });
}

process.on('SIGTERM', async () => {
  log('INFO', 'Received SIGTERM, shutting down gracefully');
  server.close();
  await Promise.allSettled(
    pool.map((slot) => (slot.browser ? slot.browser.close().catch(() => {}) : Promise.resolve()))
  );
  process.exit(0);
});

start();

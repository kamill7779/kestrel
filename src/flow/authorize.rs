//! authorize 会话建立：warmup → signin → `auth_oauth_init`。
//!
//! 对齐 Python `协议/auth_flow.py` 的三步（顺序不能换）：
//!
//! ```text
//! warmup()          GET  https://chatgpt.com/api/auth/csrf        → 种 oai-did + csrfToken
//! get_auth_url()    POST https://chatgpt.com/api/auth/signin/openai → authorize URL（带 login_hint）
//! auth_oauth_init() GET  <authorize URL>（跟随 302，整套浏览器头） → 落地 URL + 会话 state
//! ```
//!
//! ### 为什么必须有这一步
//! Python 原话（`auth_flow.py:2352-2397`）：
//! > 这一步**建立的就是后面要用的那个 state**，头不像真浏览器就拿不到有效状态，
//! > 下一步必 409 invalid_state。
//!
//! 只 POST `authorize/continue` 是 **Python 已废弃的旧路径**（当前 0 次调用）：
//! 邮箱靠 signin 的 `login_hint` 透传进 authorize URL，authorize 这一跳直接把邮箱
//! 送达，落 `/email-verification`；`user/register` 等后续请求消费的正是这一跳建立的
//! 会话。裸头（只发 Accept/Referer/UA）实测 409 = 3/6，补齐 client hints +
//! 整组 `Sec-Fetch-*` 后 409 = 0。
//!
//! ### 与 Python 的一处差异
//! Python 用 `session.get(..., allow_redirects=True)` 让 requests 自己跟随；
//! 本 crate 的 [`super::http::Client`] 故意 `redirect(none)`（注册链要看 302 的
//! Location），所以这里**手动逐跳跟随**并把落地 URL 记下来 —— 等价且更可控。

use super::auth::{self, AuthRequestBuilder};
use super::http;
use anyhow::{bail, Context, Result};
use std::time::Duration;
use tracing::{debug, info, warn};

/// warmup 最多试几次（Python 侧单次成功率约 24%，多试是唯一手段）。
pub const WARMUP_ATTEMPTS: u32 = 4;
/// authorize 链最多跟几跳（正常 2~3 跳：authorize → email-verification）。
pub const MAX_AUTHORIZE_HOPS: usize = 8;

/// warmup 的产出：`csrfToken` + 服务端下发的 `oai-did`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Warmup {
    pub csrf_token: String,
    /// **必须**是 cookie 里这个值，不能凭空 uuid4（Python `_resolve_device_id`）。
    pub device_id: String,
    pub attempts: u32,
    /// 本次浏览器预热真实请求到的页面脚本源（Cloudflare JSD）。请求失败时 None，
    /// 调用方不得把它伪装成“已加载”；成功时写进 Sentinel Profile.page_script_source。
    pub page_script_source: Option<String>,
    /// ChatGPT 首页 SSR `data-build`（实时构建号，填 p token config[6]）。
    pub build_id: Option<String>,
    /// SSR `data-seq`（可选）。
    pub build_number: Option<String>,
    /// SSR 页面里的 sessionId（可选，供诊断/后续页面请求头使用）。
    pub session_id: Option<String>,
    /// Cloudflare JSD 完成时 cookie jar 是否实际持有 `__cf_bm`。
    pub has_cf_bm: bool,
}

/// ChatGPT 首页 SSR 中与设备会话相关的只读元数据（轻量字符串提取，不执行 JS）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageMetadata {
    pub build_id: Option<String>,
    pub build_number: Option<String>,
    pub session_id: Option<String>,
}

fn html_attr(body: &str, name: &str) -> Option<String> {
    let mut from = 0usize;
    while let Some(rel) = body[from..].find(name) {
        let pos = from + rel;
        let before_ok = pos == 0
            || body.as_bytes()[pos - 1].is_ascii_whitespace();
        let mut i = pos + name.len();
        let bytes = body.as_bytes();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if before_ok && i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i] as char;
                let start = i + 1;
                if let Some(end_rel) = body[start..].find(quote) {
                    let value = body[start..start + end_rel].trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        from = pos + name.len();
    }
    None
}

fn json_string_value(body: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let mut from = 0usize;
    while let Some(rel) = body[from..].find(&needle) {
        let mut i = from + rel + needle.len();
        let bytes = body.as_bytes();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                let start = i + 1;
                let mut esc = false;
                let mut end = None;
                for (off, ch) in body[start..].char_indices() {
                    if esc {
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        end = Some(start + off);
                        break;
                    }
                }
                if let Some(end) = end {
                    let raw = &body[start..end];
                    let value = serde_json::from_str::<String>(&format!("\"{raw}\""))
                        .unwrap_or_else(|_| raw.to_string());
                    let value = value.trim();
                    if !value.is_empty() {
                        return Some(value.to_string());
                    }
                }
            }
        }
        from += rel + needle.len();
    }
    None
}

/// 从 ChatGPT 首页 HTML 提取实时构建元数据。优先读 `<html data-build/data-seq>`，
/// 兼容 JSON 形态的 `"buildId"`；找不到就是 None，不编造值。
pub fn parse_page_metadata(body: &str) -> PageMetadata {
    // Next.js 的 SSR payload 常把 JSON 再包进 JS 字符串（\"sessionId\"）；简单反转义
    // 仅用于只读字段搜索，不执行脚本。只有直接搜索失败时才做这份拷贝。
    let normalized;
    let secondary: &str = if body.contains("\\\"") {
        normalized = body.replace("\\\"", "\"");
        &normalized
    } else {
        body
    };
    PageMetadata {
        build_id: html_attr(body, "data-build")
            .or_else(|| json_string_value(body, "buildId"))
            .or_else(|| json_string_value(secondary, "buildId")),
        build_number: html_attr(body, "data-seq")
            .or_else(|| json_string_value(body, "buildNumber"))
            .or_else(|| json_string_value(secondary, "buildNumber")),
        session_id: json_string_value(body, "sessionId")
            .or_else(|| json_string_value(secondary, "sessionId")),
    }
}

/// 是否能从响应头/正文确定是 Cloudflare 挑战页（即使 HTTP 200 也不能继续用该出口）。
pub(crate) fn is_cloudflare_challenge(cf_mitigated: Option<&str>, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    cf_mitigated
        .map(|v| v.trim().eq_ignore_ascii_case("challenge"))
        .unwrap_or(false)
        || lower.contains("just a moment")
        || lower.contains("cf-chl")
        || lower.contains("verify you are human")
}

/// 边缘预热：首页 SSR 提供实时 buildID，随后真实加载首页引用的 Cloudflare JSD
/// 脚本，并验证 cookie jar 实际拿到 `__cf_bm`。对齐 Go：任何一个硬信号失败都立即
/// 返回 Err，不再用同一个脏出口空耗 csrf 重试；外层注册/换绑/恢复收到 Err 后换
/// `{sid}` 出口。成功返回的 script/buildID 都是本次真实观测值。
async fn warmup_edge_metadata(
    http: &http::Client,
    builder: &AuthRequestBuilder,
) -> Result<(Option<String>, PageMetadata, bool)> {
    let root = format!("{}/", auth::CHATGPT_BASE.trim_end_matches('/'));
    let home_headers = http::navigation_wire_headers(
        builder.initial_document_navigation_headers(),
        builder.user_agent(),
        builder.accept_language(),
    );
    let home = http::RequestSpec::get("chatgpt.home_warmup", root.clone()).with_headers(home_headers);
    let resp = http
        .execute(&home)
        .await
        .context("首页 SSR 预热请求失败")?;
    if !(200..300).contains(&resp.status) {
        bail!("首页 SSR 预热 HTTP {}", resp.status);
    }
    let body = http::body_string(&resp);
    if is_cloudflare_challenge(resp.header("cf-mitigated"), &body) {
        bail!("首页 SSR 返回 Cloudflare 挑战页（换出口重试）");
    }
    let meta = parse_page_metadata(&body);
    if meta.build_id.as_deref().map(str::trim).unwrap_or("").is_empty() {
        bail!("首页 SSR 未解析到实时 buildID（不伪造 config[6]，换出口重试）");
    }
    if meta.session_id.as_deref().map(str::trim).unwrap_or("").is_empty() {
        warn!("[warmup] 首页 SSR 未解析到 sessionId（可选诊断字段；buildID 已取得）");
    }
    info!(
        "[warmup] 首页 SSR ok: buildID={} build={} session={}",
        meta.build_id.as_deref().unwrap_or(""),
        meta.build_number.as_deref().unwrap_or(""),
        if meta.session_id.is_some() { "present" } else { "missing" }
    );

    // 与 Go browserScriptHeaders 对齐：script/no-cors/same-origin；语言/encoding/
    // client hints 全部显式给（wreq 已关闭隐式默认头）。最多跟 3 跳，只关心最终成功
    // 与 cookie jar；不解析/执行脚本正文。
    let script_url = crate::token::CHATGPT_PAGE_SCRIPT_SOURCE.to_string();
    let mut current = script_url.clone();
    let mut script_headers = vec![
        ("accept".to_string(), "*/*".to_string()),
        ("referer".to_string(), root.clone()),
        ("sec-fetch-dest".to_string(), "script".to_string()),
        ("sec-fetch-mode".to_string(), "no-cors".to_string()),
        ("sec-fetch-site".to_string(), "same-origin".to_string()),
    ];
    script_headers = http::xhr_wire_headers(
        script_headers,
        builder.user_agent(),
        builder.accept_language(),
    );
    for hop in 0..3 {
        let spec = http::RequestSpec::get("chatgpt.jsd_warmup", current.clone())
            .with_headers(script_headers.clone());
        let resp = http
            .execute(&spec)
            .await
            .with_context(|| format!("Cloudflare JSD 请求失败（第 {} 跳）", hop + 1))?;
        if (300..400).contains(&resp.status) {
            let location = resp.header("location").map(str::trim).unwrap_or("");
            if location.is_empty() {
                bail!("Cloudflare JSD HTTP {} 缺少 Location", resp.status);
            }
            if hop >= 2 {
                bail!("Cloudflare JSD 重定向超过 3 跳");
            }
            current = auth::absolute_url(location, &current);
            continue;
        }
        if (200..300).contains(&resp.status) {
            let cookies = http.cookie_header_for(&root);
            let has_cf_bm = !auth::cookie_value(&cookies, "__cf_bm")
                .unwrap_or_default()
                .trim()
                .is_empty();
            if !has_cf_bm {
                bail!("Cloudflare JSD HTTP {} 已返回但 cookie jar 无 __cf_bm（换出口重试）", resp.status);
            }
            info!("[warmup] Cloudflare JSD 实际加载成功（__cf_bm=present）");
            return Ok((Some(script_url), meta, true));
        }
        bail!("Cloudflare JSD HTTP {}（第 {} 跳）", resp.status, hop + 1);
    }
    unreachable!("JSD 循环最多三跳，每跳均 return 或 continue")
}

/// 首页 SSR + Cloudflare JSD 的成功观测结果（不含 csrf）。注册主 warmup 与
/// Codex OAuth 轻预热共用，避免两条链路各自解析/各自伪造 page metadata。
#[derive(Debug, Clone)]
pub struct EdgeWarmup {
    pub page_script_source: String,
    pub build_id: String,
    pub build_number: Option<String>,
    pub session_id: Option<String>,
    /// 预热后 cookie jar 中最终的 `oai-did`；调用方已种入稳定 did 时通常与之一致。
    pub device_id: String,
    pub has_cf_bm: bool,
}

/// 只执行真实的首页文档 + JSD 脚本轻预热（oauthLight 的浏览器边缘部分）。
/// 任何硬信号失败都快速返回 Err；调用方（Codex）负责把元数据写进 Sentinel Source。
pub async fn warmup_edge(
    http: &http::Client,
    builder: &AuthRequestBuilder,
) -> Result<EdgeWarmup> {
    let (script, meta, has_cf_bm) = warmup_edge_metadata(http, builder).await?;
    let cookies = http.cookie_header_for(auth::CHATGPT_BASE);
    let device_id = auth::cookie_value(&cookies, "oai-did")
        .unwrap_or_default()
        .trim()
        .to_string();
    Ok(EdgeWarmup {
        page_script_source: script.context("JSD 成功但缺少已观测脚本源")?,
        build_id: meta.build_id.context("SSR 成功但缺少实时 buildID")?,
        build_number: meta.build_number,
        session_id: meta.session_id,
        device_id,
        has_cf_bm,
    })
}

/// `GET https://chatgpt.com/api/auth/csrf`：种 `oai-did`，同时拿到 `csrfToken`。
///
/// 判据只看 cookie jar 里有没有 `oai-did`（Python warmup docstring：
/// 「判据改成直接查 cookie jar，这是唯一可信的信号」，403 也可能 return True）。
pub async fn warmup(http: &http::Client, builder: &AuthRequestBuilder) -> Result<Warmup> {
    info!("[1/10] warmup：首页 SSR + Cloudflare JSD + GET chatgpt.com/api/auth/csrf...");
    let edge = warmup_edge(http, builder).await?;
    let page_script_source = Some(edge.page_script_source);
    let page_meta = PageMetadata {
        build_id: Some(edge.build_id),
        build_number: edge.build_number,
        session_id: edge.session_id,
    };
    let has_cf_bm = edge.has_cf_bm;
    let mut last_error = String::from("尚未发送请求");

    for attempt in 1..=WARMUP_ATTEMPTS {
        let spec = builder.warmup_spec();
        match http.execute(&spec).await {
            Ok(resp) => {
                let status = resp.status;
                if !(200..300).contains(&status) {
                    last_error = format!(
                        "HTTP {status}: {}",
                        resp.body.chars().take(160).collect::<String>()
                    );
                    warn!("[warmup] 第 {attempt}/{WARMUP_ATTEMPTS} 次失败: {last_error}");
                } else {
                    match auth::parse_csrf_token(&resp.body) {
                        Ok(csrf_token) => {
                            let device_id = auth::cookie_value(
                                &http.cookie_header_for(auth::CHATGPT_BASE),
                                "oai-did",
                            )
                            .unwrap_or_default();
                            if device_id.is_empty() {
                                last_error =
                                    format!("csrf 200 但 cookie jar 里没有 oai-did（第 {attempt} 次）");
                                warn!("[warmup] {last_error}");
                            } else {
                                info!(
                                    "[warmup] ok（第 {attempt} 次）oai-did={}… csrf={}B",
                                    &device_id[..device_id.len().min(8)],
                                    csrf_token.len()
                                );
                                return Ok(Warmup {
                                    csrf_token,
                                    device_id,
                                    attempts: attempt,
                                    page_script_source,
                                    build_id: page_meta.build_id,
                                    build_number: page_meta.build_number,
                                    session_id: page_meta.session_id,
                                    has_cf_bm,
                                });
                            }
                        }
                        Err(err) => {
                            last_error = format!("{err:#}");
                            warn!("[warmup] 第 {attempt}/{WARMUP_ATTEMPTS} 次失败: {last_error}");
                        }
                    }
                }
            }
            Err(err) => {
                last_error = format!("{err:#}");
                warn!("[warmup] 第 {attempt}/{WARMUP_ATTEMPTS} 次请求失败: {last_error}");
            }
        }
        if attempt < WARMUP_ATTEMPTS {
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
    }

    bail!(
        "warmup 失败：{WARMUP_ATTEMPTS} 次都没拿到 chatgpt.com 的 oai-did cookie（最后错误: {last_error}）。\
         没有 oai-did 的会话在 signin 阶段拿不到 authorize URL，继续注册必然 409 invalid_state；\
         多为代理出口 IP 不通或被 CF 拦，请检查代理后重试"
    )
}

/// `POST /api/auth/signin/openai` → authorize URL（已补齐上下文参数）。
pub async fn fetch_authorize_url(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    email: &str,
    csrf_token: &str,
    device_id: &str,
) -> Result<String> {
    info!("[2/10] 获取 authorize URL（signin/openai，login_hint 走 query）...");
    let spec = builder.signin_openai_spec(
        email,
        csrf_token,
        device_id,
        builder.auth_session_logging_id(),
    );
    let resp = http.execute(&spec).await.context("signin/openai 请求失败")?;
    if !resp.is_success() {
        bail!(
            "signin/openai 返回 HTTP {}: {}",
            resp.status,
            resp.body.chars().take(400).collect::<String>()
        );
    }
    let raw = auth::parse_signin_url(&resp.body)?;
    let url = auth::ensure_authorize_context(
        &raw,
        email,
        device_id,
        builder.auth_session_logging_id(),
    );
    debug!("[signin] authorize URL: {}", redact(&url));
    info!(
        "[signin] authorize URL 就绪：{}B，login_hint={} ccaps={}",
        url.len(),
        url.contains("login_hint"),
        url.contains("ccaps")
    );
    Ok(url)
}

/// 已有账号原生 Web 登录：signin 用 `screen_hint=login&prompt=login`，返回带上下文的 authorize URL。
pub async fn fetch_existing_authorize_url(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    email: &str,
    csrf_token: &str,
    device_id: &str,
) -> Result<String> {
    let spec = builder.signin_openai_existing_spec(
        email, csrf_token, device_id, builder.auth_session_logging_id(),
    );
    let resp = http.execute(&spec).await.context("已有账号 signin/openai 请求失败")?;
    if !resp.is_success() {
        bail!("已有账号 signin/openai 返回 HTTP {}: {}", resp.status, resp.body.chars().take(400).collect::<String>());
    }
    let raw = auth::parse_signin_url(&resp.body)?;
    Ok(auth::ensure_authorize_context(
        &raw, email, device_id, builder.auth_session_logging_id(),
    ))
}

/// `auth_oauth_init` 的结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorizeInit {
    /// 跟随 302 之后的最终落地 URL（signup 的**唯一**判据）。
    pub landing_url: String,
    /// 本次会话的 `oai-did`（cookie 优先，HTML 兜底）。
    pub device_id: String,
    /// 最后一跳的 HTTP 状态码。
    pub final_status: u16,
    /// 每跳的 `状态码 路径`，用于报告里贴状态码序列。
    pub hops: Vec<String>,
}

/// GET authorize URL，跟随重定向链，记录落地 URL + `oai-did`。
///
/// 头来自 [`AuthRequestBuilder::authorize_init_spec`]（整页导航 + cross-site +
/// 全套 client hints），这正是 Python `_navigation_headers` 那套。
pub async fn auth_oauth_init(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    authorize_url: &str,
    cookie_device_id: &str,
) -> Result<AuthorizeInit> {
    info!("[3/10] OAuth 初始化：GET authorize（浏览器头 + 跟随重定向）...");
    let mut current = authorize_url.trim().to_string();
    let mut hops: Vec<String> = Vec::new();
    let mut final_status = 0u16;
    let mut final_body = String::new();

    for hop in 1..=MAX_AUTHORIZE_HOPS {
        let spec = builder.authorize_init_spec(&current);
        let resp = http
            .execute(&spec)
            .await
            .with_context(|| format!("第 {hop} 跳请求失败: {}", redact(&current)))?;
        final_status = resp.status;
        hops.push(format!("{} {}", resp.status, url_path(&current)));
        debug!(
            "[authorize] hop {hop}: {} {} -> {}B",
            resp.status,
            url_path(&current),
            resp.body.len()
        );

        if (300..400).contains(&resp.status) {
            let location = resp.header("location").map(str::trim).unwrap_or("");
            if location.is_empty() {
                warn!("[authorize] 第 {hop} 跳 {} 但没有 Location，停止跟随", resp.status);
                final_body = resp.body.clone();
                break;
            }
            let next = auth::absolute_url(location, &current);
            debug!("[authorize] 第 {hop} 跳 {} Location → {}", resp.status, redact(&next));
            current = next;
            continue;
        }

        if resp.status >= 400 {
            warn!(
                "[authorize] 落地非 2xx：{}（{}）body={}",
                resp.status,
                url_path(&current),
                resp.body.chars().take(300).collect::<String>()
            );
        }
        final_body = resp.body.clone();
        break;
    }

    let landing_url = current;
    if landing_url.is_empty() {
        bail!("authorize 落地 URL 为空（跟随 {} 跳后仍无 URL）", hops.len());
    }

    // oai-did：cookie 优先（warmup 种的和 auth 域下发的都看），HTML 最后兜底。
    let device_id = {
        let from_chatgpt = auth::cookie_value(
            &http.cookie_header_for(auth::CHATGPT_BASE),
            "oai-did",
        );
        let from_auth = auth::cookie_value(&http.cookie_header_for(auth::AUTH_BASE), "oai-did");
        from_chatgpt
            .or(from_auth)
            .filter(|value| !value.trim().is_empty())
            .or_else(|| auth::device_id_from_html(&final_body))
            .unwrap_or_else(|| cookie_device_id.trim().to_string())
    };
    if device_id.trim().is_empty() {
        bail!("authorize 之后仍拿不到 oai-did（cookie 与 HTML 都没有），无法继续");
    }

    // 这一次是整页文档导航 → 铸新的 document-navigation-id（给随后的 JSON POST 用）。
    builder.new_document_navigation();

    info!(
        "[authorize] 落地: {}（{} 跳: {}）",
        redact(&landing_url),
        hops.len(),
        hops.join(" → ")
    );

    Ok(AuthorizeInit {
        landing_url,
        device_id,
        final_status,
        hops,
    })
}

/// URL 里的路径部分（日志用；不打印 query，避免把 code/state 带进日志）。
fn url_path(url: &str) -> String {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    match without_scheme.split_once('/') {
        Some((_host, path)) => format!("/{}", path.split(['?', '#']).next().unwrap_or("")),
        None => without_scheme.to_string(),
    }
}

/// 日志里只保留 host+path（query 里有 state / login_hint，属于敏感信息）。
fn redact(url: &str) -> String {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let host = without_scheme
        .split(['/', '?'])
        .next()
        .unwrap_or(without_scheme);
    format!("https://{}{}", host, url_path(url))
}

#[cfg(test)]
mod page_metadata_tests {
    use super::*;

    #[test]
    fn extracts_real_ssr_data_attributes_and_never_invents_missing_values() {
        let html = r#"<!doctype html><html data-build="prod-abc123" data-seq="987654"><body>
            <script>self.__next_f.push([1,"{\"sessionId\":\"sess-xyz\"}"])</script></body></html>"#;
        let meta = parse_page_metadata(html);
        assert_eq!(meta.build_id.as_deref(), Some("prod-abc123"));
        assert_eq!(meta.build_number.as_deref(), Some("987654"));
        assert_eq!(meta.session_id.as_deref(), Some("sess-xyz"));

        let jsonish = r#"<html><script>window.__CFG__={"buildId":"next-build-77","buildNumber":"42"}</script></html>"#;
        let meta = parse_page_metadata(jsonish);
        assert_eq!(meta.build_id.as_deref(), Some("next-build-77"));
        assert_eq!(meta.build_number.as_deref(), Some("42"));

        let missing = parse_page_metadata("<html><body>Just a moment</body></html>");
        assert_eq!(missing, PageMetadata::default());
        assert_eq!(missing.build_id, None, "没有 buildID 不得伪造 config[6]");
    }

    #[test]
    fn jsd_source_matches_actual_script_requested_during_warmup() {
        assert_eq!(
            crate::token::CHATGPT_PAGE_SCRIPT_SOURCE,
            "https://chatgpt.com/cdn-cgi/challenge-platform/scripts/jsd/api.js?onload=jsdOnload"
        );
        assert_eq!(
            crate::token::default_page_script_source(),
            crate::token::sentinel_sdk_url(),
            "未真实加载 JSD 时 config[5] 兜底必须是 SDK URL，而不是伪报 Cloudflare JSD"
        );
    }

    #[test]
    fn cloudflare_challenge_signals_include_header_and_200_html_markers() {
        assert!(is_cloudflare_challenge(Some("challenge"), "<html>ok</html>"));
        assert!(is_cloudflare_challenge(Some(" CHALLENGE "), ""));
        assert!(is_cloudflare_challenge(None, "<html><title>Just a moment...</title></html>"));
        assert!(is_cloudflare_challenge(None, "<html><body>Verify you are human</body></html>"));
        assert!(!is_cloudflare_challenge(Some("managed"), "<html data-build=\"prod-1\">normal</html>"));
    }
}

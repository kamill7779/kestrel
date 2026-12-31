//! 注册/2FA 中间态恢复器（v0.3）。
//!
//! 恢复原则（持久身份信息 + 全新会话按落点驱动）：
//! * 持久复用：`email`、`password`（绝不重随）、`mailbox_kind/ref`、设备画像（`oai-did`）、
//!   绑定路由国家与已 enroll 的 `totp_secret`；
//! * 瞬态会话：`auth.openai.com` 注册 Cookie 仅在 `pending_otp` 距落库 <= 10 分钟时试续一次，
//!   超期或遇 `409 invalid_state` 立即丢弃旧交易 Cookie，开全新会话从 `warmup → signin → authorize`
//!   按服务端真实落点分流（`create-account` 原密码补建号 / `log-in/password` 原密码登录 /
//!   `email-verification` 统一取码验证 / `about-you` 补 `create_account` / `verify-your-identity` 终态止损）；
//! * 取码全量统一走 [`super::mailbox::poll_otp_with_db_and_baseline`]（支持 URL / Cloudflare Temp /
//!   Graph / SMSBower Gmail 及共享收件箱互斥锁与发码前基线）。

use super::auth::{self, AuthRequestBuilder};
use super::cloudflare_temp;
use super::email;
use super::http;
use super::mailbox::{self, MailboxSource};
use super::otp;
use super::store::{self, Account, Store};
use super::{
    complete_oauth, follow_get_redirects, post_create_account, submit_otp_with_source,
    RegisterConfig, RegisterIdentity, SentinelTokenSource,
};
use super::{exit_guard, sentinel, twofa};
use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;
use std::time::Duration;
use tracing::{debug, info, warn};

/// `pending_otp` 旧注册交易 Cookie 试续窗口（秒）：超过此时长直接开全新会话，避免必吃 `409 invalid_state`。
pub const PENDING_OTP_OLD_SESSION_TTL_SECS: i64 = 10 * 60;

/// 明确不可自动恢复的远端阻断错误前缀（落库 `recover_blocked` 并清退避，不再无限空转）。
pub const ERR_RECOVER_BLOCKED: &str = "RECOVER_BLOCKED";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoverySummary {
    pub attempted: usize,
    pub registered: usize,
    pub failed: usize,
}

/// 需要恢复的持久状态。`mfa_needs_recovery` 与 `recover_blocked` 为人工核实/受阻终态，不自动反复写。
pub fn needs_recovery(account: &Account) -> bool {
    if account.password.trim().is_empty() || account.email.trim().is_empty() {
        return false;
    }
    match account.status.as_str() {
        "pending_otp" | "registered_no_token" | "registered_no_2fa" | "2fa_pending" => true,
        // 历史已完成密码注册但未做 2FA 的号也允许升级；已有 secret 的不在此列。
        "registered" => account.totp_secret.trim().is_empty(),
        _ => false,
    }
}

/// 仅当 `pending_otp` 带非空 Cookie 且距最近写入未超过短窗（10 分钟）时，才值得试一次旧会话 `send_otp`。
pub(crate) fn should_try_saved_cookie_send_otp(account: &Account, now: i64) -> bool {
    if account.status != "pending_otp" || account.cookies.trim().is_empty() {
        return false;
    }
    let anchor = account.updated_at.max(account.created_at);
    anchor > 0 && now.saturating_sub(anchor) <= PENDING_OTP_OLD_SESSION_TTL_SECS
}

/// 判断是否为旧会话过期导致的 `409 invalid_state`（应立即放弃旧 Cookie 转全新会话）。
pub(crate) fn is_invalid_state_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("invalid_state")
        || lower.contains("sign-in session is no longer valid")
        || (lower.contains("http 409") && lower.contains("start over"))
}

/// 判断是否为远端明确拒绝/不可自动恢复的终态错误（不含 403/409/429/5xx/超时/EOF 等瞬态错误）。
pub(crate) fn is_terminal_recovery_block(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    msg.contains(ERR_RECOVER_BLOCKED)
        || msg.contains(mailbox::ERR_NO_MAILBOX)
        || msg.contains(mailbox::ERR_GRAPH_AUTH_FAILED)
        || msg.contains(mailbox::ERR_IMAP_AUTH_FAILED)
        || msg.contains(super::smsbower_gmail::ERR_GMAIL_EXPIRED)
        || msg.contains(super::smsbower_gmail::ERR_GMAIL_CLOSED)
        || msg.contains(super::smsbower_gmail::ERR_GMAIL_CODE_EXHAUSTED)
        || lower.contains("verify-your-identity")
        || lower.contains("account_deactivated")
        || lower.contains("account_deleted")
        || lower.contains("registration_disallowed")
        || lower.contains("invalid_username_or_password")
}

pub fn list_recoverable(db_path: &Path) -> Result<Vec<(i64, Account)>> {
    let store = Store::open(db_path)?;
    store.init()?;
    Ok(store
        .list_accounts_with_ids_ascending()?
        .into_iter()
        .filter(|(_, a)| needs_recovery(a))
        .collect())
}

async fn refresh_session_at(http: &http::Client, builder: &AuthRequestBuilder) -> Option<String> {
    let spec = builder.chat_session();
    match http.execute(&spec).await {
        Ok(resp) if resp.is_success() => auth::parse_chat_session(http::body_string(&resp))
            .ok()
            .map(|s| s.access_token)
            .filter(|s| !s.trim().is_empty()),
        _ => None,
    }
}

fn page_type_of(value: Option<&serde_json::Value>) -> String {
    value.and_then(|v| v.pointer("/page/type").or_else(|| v.pointer("/page/payload/type")))
        .and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// 为“已有账号补 2FA”做一次真正的原生 Web 近期重认证：
/// 全新 HTTP client（无旧 Cookie）→ warmup → `signin(login)` → `authorize/continue(login)`
/// → 原密码 `password/verify` → 原邮箱登录 OTP → `complete_oauth` 消费 ChatGPT callback，
/// 得到**新签发的 ChatGPT Web AT + NextAuth session cookies**。
///
/// 之所以不用 Codex PKCE：Codex 登录交易在密码/邮箱OTP后停在 add-phone，尚未换 web session token；
/// 那个新会话配旧 AT 调 mfa/enroll 仍会 `recent_auth_required`。原生 web 交易才直接给可用 AT。
/// 全程只认证，不租号、不发短信、不写手机，不产生 SMS 费用；OTP 码/密码/token 不写日志。
/// 某一轮近期重认证的配置副本：必须从保留原始 `{sid}` 模板的 `rc` 出发，给种子
/// 加 `:rwN` 后由 `proxy_for_account` 重新展开，才能得到不同的 sticky 出口。
fn recovery_round_cfg(rc: &RegisterConfig, sid_round: usize) -> RegisterConfig {
    let mut attempt_rc = rc.clone();
    if sid_round > 0 {
        attempt_rc.proxy_sid_seed = format!("{}:rw{sid_round}", rc.proxy_sid_seed);
    }
    attempt_rc
}

fn recovery_round_proxy(rc: &RegisterConfig, sid_round: usize) -> Option<String> {
    let attempt_rc = recovery_round_cfg(rc, sid_round);
    attempt_rc
        .proxy_for_account(attempt_rc.account_index)
        .or_else(|| rc.proxy.clone())
}

/// 解析账号的统一取码来源（优先 `accounts` 元数据，回退 `email_pool`；支持 URL / Cloudflare Temp / Graph / SMSBower Gmail）。
fn resolve_recovery_mailbox(rc: &RegisterConfig, email_addr: &str) -> (MailboxSource, String, String) {
    let Ok(store) = Store::open(&rc.db_path) else {
        return (MailboxSource::None, String::new(), String::new());
    };
    let _ = store.init();
    if let Ok(Some(meta)) = store.get_account_meta(email_addr) {
        let src = MailboxSource::from_account(&meta.mailbox_kind, &meta.mailbox_ref);
        if !src.is_none() {
            return (src, meta.mailbox_kind, meta.mailbox_ref);
        }
    }
    if let Ok(Some(pool)) = store.get_email_pool_by_email(email_addr) {
        let raw_ref = if pool.mailbox_ref.trim().is_empty() {
            pool.code_url
        } else {
            pool.mailbox_ref
        };
        let src = MailboxSource::from_account(&pool.mailbox_kind, &raw_ref);
        if !src.is_none() {
            return (src, pool.mailbox_kind, raw_ref);
        }
    }
    (MailboxSource::None, String::new(), String::new())
}

/// 独立的邮箱轮询 HTTP 客户端（默认直连，绝不消耗 OpenAI 住宅代理）。
fn build_recovery_mail_http(
    rc: &RegisterConfig,
    fallback: &std::sync::Arc<http::Client>,
) -> std::sync::Arc<http::Client> {
    let mail_proxy = rc
        .mailbox_proxy
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| crate::env_compat::var_trimmed("MAILBOX_PROXY"));
    http::Client::build_with_timeout(
        &rc.user_agent,
        mail_proxy.as_deref(),
        http::RetryPolicy { max_attempts: 2, base_delay_ms: 300, retry_on_429: true },
        None,
        http::DEFAULT_TIMEOUT_SECS,
    )
    .map(std::sync::Arc::new)
    .unwrap_or_else(|_| std::sync::Arc::clone(fallback))
}

/// 全新会话按落点恢复（原密码 + 原邮箱 + 持久 `stable_did`，不依赖过期旧交易 Cookie）：
/// 1. 预种 `stable_did` → `warmup`（最多 3 轮换 `{sid}`）→ `signin(login_hint)` → `auth_oauth_init`；
/// 2. 按远端真实落点分流：
///    - `verify-your-identity` → 明确终态阻断（`RECOVER_BLOCKED`）；
///    - `create-account`（未验证老 `pending_otp` 已被远端清理）→ 用原密码重走 `user/register → OTP → create_account`；
///    - `log-in/password` → 用原密码 `password/verify`；
///    - `email-verification` / `email-otp` → 统一走 `mailbox::poll_otp_with_db_and_baseline` 取码并校验（错码最多重试 3 次）；
///    - `about-you` → `post_create_account`；
/// 3. `complete_oauth` 换取全新 ChatGPT Web AT + NextAuth session cookies。
/// 全程不改密码、不换邮箱、不租短信。
async fn recent_auth_login(
    rc: &RegisterConfig,
    account: &Account,
    stable_did: &str,
) -> Result<(std::sync::Arc<http::Client>, std::sync::Arc<dyn SentinelTokenSource>, AuthRequestBuilder, String, String)> {
    // 轮换 {sid} 重试 warmup（最多 3 轮），避免单个出口 IP 撞 CF 403 卡死恢复。
    const WARMUP_SID_ROUNDS: usize = 3;
    let mut last_warmup_err = None;
    let mut established = None;
    for sid_round in 0..WARMUP_SID_ROUNDS {
        let attempt_rc = recovery_round_cfg(rc, sid_round);
        let proxy = recovery_round_proxy(rc, sid_round);
        let http = std::sync::Arc::new(
            http::Client::build_with_emulation(
                &attempt_rc.user_agent,
                proxy.as_deref(),
                http::RetryPolicy { max_attempts: 3, base_delay_ms: 400, retry_on_429: true },
                attempt_rc.emulation_profile(),
            )
            .context("近期重认证：构建新 HTTP client 失败")?
            .with_fingerprint_hints(attempt_rc.fingerprint.as_ref()),
        );
        if !stable_did.trim().is_empty() {
            let _ = http.restore_cookie_header(auth::CHATGPT_BASE, &format!("oai-did={}", stable_did.trim()));
        }
        let probe = attempt_rc.auth_builder(stable_did.trim());
        match super::authorize::warmup(&http, &probe).await {
            Ok(warm) => {
                established = Some((http, warm, proxy));
                break;
            }
            Err(err) => {
                if sid_round + 1 < WARMUP_SID_ROUNDS {
                    warn!(
                        "[recover] warmup 失败，切换新代理 {{sid}} 重试（第 {}/{WARMUP_SID_ROUNDS} 轮）: {err:#}",
                        sid_round + 2
                    );
                }
                last_warmup_err = Some(err);
            }
        }
    }
    let (http, warm, proxy) = match established {
        Some(triple) => triple,
        None => return Err(last_warmup_err.expect("warmup tried at least once")).context("近期重认证：warmup 失败"),
    };
    let source = sentinel::live_tiered_or_local_with_client(
        std::sync::Arc::clone(&http),
        &rc.user_agent,
        &rc.accept_language,
        rc.fingerprint.as_ref(),
        proxy.as_deref(),
        warm.page_script_source.as_deref(),
        warm.build_id.as_deref(),
    );
    info!(
        "[recover] {} 启动全新原生 Web 会话恢复（status={}，保留原密码与设备画像；不租号）",
        account.email, account.status
    );
    let did = if warm.device_id.trim().is_empty() {
        stable_did.trim().to_string()
    } else {
        warm.device_id.clone()
    };
    let builder = rc.auth_builder(&did);

    // 提前解析收件箱并在任何发码步骤前准备共享收件箱互斥锁与基线快照。
    let (mail_source, _, _) = resolve_recovery_mailbox(rc, &account.email);
    let mail_http = build_recovery_mail_http(rc, &http);
    let shared_inbox_guard = mailbox::acquire_shared_inbox_lock(&account.email, &mail_source).await;
    let url_baseline = match &mail_source {
        MailboxSource::Url(url) if shared_inbox_guard.is_some() => {
            let extra = cloudflare_temp::custom_auth_headers_for_url(&rc.db_path, url);
            Some(email::capture_url_otp_baseline_with_headers(&mail_http, url, &extra).await)
        }
        _ => None,
    };

    let auth_url = super::authorize::fetch_existing_authorize_url(
        &http, &builder, &account.email, &warm.csrf_token, &did,
    )
    .await?;
    let init = super::authorize::auth_oauth_init(&http, &builder, &auth_url, &did).await?;
    info!(
        "[recover] {} 原生会话 authorize 落点={} http={}",
        account.email,
        super::codex::safe_url(&init.landing_url),
        init.final_status
    );

    let mut current = init.landing_url.clone();
    let mut stage_url = super::codex::safe_url(&current).to_ascii_lowercase();
    if stage_url.contains("verify-your-identity") {
        bail!("{ERR_RECOVER_BLOCKED}: 远端要求人工身份核验 (landing=verify-your-identity)");
    }

    // 若落点已明确在注册设密码 / about-you / callback / chatgpt.com，不再盲发 screen_hint=login 的 authorize/continue。
    let already_terminal_landing = current.to_ascii_lowercase().contains("chatgpt.com")
        || auth::is_signup_password_page(&current)
        || stage_url.contains("create-account")
        || stage_url.contains("about-you")
        || stage_url.contains("workspace")
        || stage_url.contains("callback");
    if !already_terminal_landing {
        builder.new_document_navigation();
        let st = source.token_async(sentinel::FLOW_AUTHORIZE_CONTINUE, &did).await?;
        let referer = if stage_url.contains("auth.openai.com") {
            current.clone()
        } else {
            format!("{}/log-in", auth::AUTH_BASE)
        };
        let resp = http
            .execute(&builder.existing_login_continue(&account.email, &st, &referer))
            .await
            .context("近期重认证：原生 authorize/continue 传输失败")?;
        let body = http::body_string(&resp);
        if resp.status != 200 {
            bail!(
                "近期重认证：原生 authorize/continue HTTP {}: {}",
                resp.status,
                body.chars().take(300).collect::<String>()
            );
        }
        let value = serde_json::from_str::<serde_json::Value>(&body).ok();
        info!("[recover] {} 原生登录 continue page.type={}", account.email, page_type_of(value.as_ref()));
        let next = super::codex::response_next_url(value.as_ref(), &resp);
        if !next.is_empty() {
            current = next;
        }
        stage_url = super::codex::safe_url(&current).to_ascii_lowercase();
    }
    info!("[recover] {} 原生会话下一步={}", account.email, super::codex::safe_url(&current));
    if stage_url.contains("verify-your-identity") {
        bail!("{ERR_RECOVER_BLOCKED}: 远端要求人工身份核验 (next=verify-your-identity)");
    }

    let identity = RegisterIdentity {
        email: account.email.clone(),
        password: account.password.clone(),
        device_id: did.clone(),
    };

    // 分支 A：远端未保留该未验证注册（落到 create-account / 设密码页）→ 用保存的原密码完整补建号。
    if auth::is_signup_password_page(&current) || stage_url.contains("create-account") {
        if mail_source.is_none() {
            bail!(
                "{}: 远端要求重新完成注册验证，但账号 {} 无可用收码通道",
                mailbox::ERR_NO_MAILBOX,
                account.email
            );
        }
        info!("[recover] {} 远端落点为注册设密码页 → 保留原密码重新提交 user/register + OTP", account.email);
        if !auth::is_signup_password_page(&current) {
            let prime_referer = if current.starts_with(auth::AUTH_BASE) {
                current.clone()
            } else {
                format!("{}/", auth::AUTH_BASE)
            };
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
            if !(200..400).contains(&prime_resp.status) || !auth::is_signup_password_page(&prime_url) {
                bail!(
                    "恢复补建号：未到达密码页 {} (HTTP {})",
                    super::codex::safe_url(&prime_url),
                    prime_resp.status
                );
            }
        }
        let frame = sentinel::frame_spec(&builder);
        match http.execute(&frame).await {
            Ok(resp) => debug!("[recover] sentinel frame status={} ({}B)", resp.status, resp.body.len()),
            Err(err) => warn!("[recover] sentinel frame 加载失败（继续 bundle）: {err:#}"),
        }
        let st = source.password_page_bundle_async(&did).await?;
        let resp = http
            .execute(&builder.register_password(&identity.email, &identity.password, &st))
            .await
            .context("恢复补建号：user/register 传输失败")?;
        let reg_body = http::body_string(&resp);
        if resp.status != 200 {
            bail!(
                "恢复补建号：user/register HTTP {}: {}",
                resp.status,
                reg_body.chars().take(300).collect::<String>()
            );
        }
        let continue_url = auth::parse_register_continue_url(&reg_body);
        if continue_url.is_empty() {
            builder.new_document_navigation();
            let st = source.token_async(sentinel::FLOW_EMAIL_OTP, &did).await?;
            let otp_resp = http.execute(&builder.send_otp(&st)).await?;
            if otp_resp.status != 200 {
                bail!(
                    "恢复补建号：send_otp HTTP {}: {}",
                    otp_resp.status,
                    http::body_string(&otp_resp).chars().take(300).collect::<String>()
                );
            }
        } else {
            let otp_url = auth::absolute_url(&continue_url, auth::AUTH_BASE);
            let (_, otp_resp) = follow_get_redirects(&http, &otp_url, 8, |url| {
                builder.continue_get(url, auth::PAGE_CREATE_ACCOUNT_PASSWORD)
            })
            .await?;
            if !matches!(otp_resp.status, 200 | 202 | 204) {
                bail!(
                    "恢复补建号：发码 GET HTTP {}: {}",
                    otp_resp.status,
                    otp_resp.body.chars().take(300).collect::<String>()
                );
            }
        }
        let code = mailbox::poll_otp_with_db_and_baseline(
            &mail_http,
            &mail_source,
            &rc.db_path,
            &rc.user_agent,
            rc.sms_proxy.as_deref(),
            rc.mailbox_proxy.as_deref(),
            &account.email,
            rc.otp_max_wait_secs,
            rc.otp_poll_interval_secs,
            &[],
            url_baseline.as_ref(),
        )
        .await
        .context("恢复补建号：等待邮箱验证码失败")?;
        submit_otp_with_source(&http, &mail_http, &builder, source.as_ref(), &identity, &mail_source, &code, rc).await?;
        drop(shared_inbox_guard);
        let resp = post_create_account(&http, &builder, source.as_ref(), &identity, rc).await?;
        let created = auth::parse_create_account(&http::body_string(&resp))?;
        if !created.continue_url.trim().is_empty() {
            current = created.continue_url;
        }
        let handoff = complete_oauth(&http, &builder, &current).await;
        if handoff.access_token.trim().is_empty() {
            bail!(
                "恢复补建号：完成注册但未取得新 access_token（landing={}）",
                super::codex::safe_url(&current)
            );
        }
        info!(
            "[recover] {} 全新会话补建号成功：取得全新 Web AT（{} chars）",
            account.email,
            handoff.access_token.len()
        );
        return Ok((http, source, builder, handoff.access_token, did));
    }

    // 分支 B：已有账号登录 / 邮箱 OTP / about-you 续跑。
    let mut wants_otp = stage_url.contains("email-verification") || stage_url.contains("email-otp");
    if stage_url.contains("password") || stage_url.contains("log-in") {
        // 原生已有账号密码验证：对齐真实浏览器 password_verify flow 并录制输入节拍。
        if let Some(rec) = source.recorder() {
            rec.record_focus_and_click(490.0, 355.0);
            rec.record_masked_typing(account.password.len());
            rec.record_focus_and_click(490.0, 435.0);
        }
        let st = source.token_async(super::codex::FLOW_PASSWORD_VERIFY, &did).await?;
        let resp = http
            .execute(&builder.login_password_verify(&account.password, &st))
            .await
            .context("近期重认证：原生 password/verify 传输失败")?;
        let body = http::body_string(&resp);
        if resp.status != 200 {
            bail!(
                "近期重认证：原生 password/verify HTTP {}: {}",
                resp.status,
                body.chars().take(300).collect::<String>()
            );
        }
        let value = serde_json::from_str::<serde_json::Value>(&body).ok();
        let next = super::codex::response_next_url(value.as_ref(), &resp);
        info!(
            "[recover] {} 原生密码验证通过 page.type={} next={}",
            account.email,
            page_type_of(value.as_ref()),
            super::codex::safe_url(&next)
        );
        if !next.is_empty() {
            current = next;
        }
        stage_url = super::codex::safe_url(&current).to_ascii_lowercase();
        if stage_url.contains("verify-your-identity") {
            bail!("{ERR_RECOVER_BLOCKED}: 远端要求人工身份核验 (post-password verify-your-identity)");
        }
        wants_otp = stage_url.contains("email-verification") || stage_url.contains("email-otp");
        // 无 TOTP 的已有号通常密码后要求邮箱 OTP；若直接去 workspace/callback，则下面跳过 OTP。
        if !wants_otp
            && !stage_url.contains("workspace")
            && !stage_url.contains("callback")
            && page_type_of(value.as_ref()).contains("otp")
        {
            wants_otp = true;
            current = auth::PAGE_EMAIL_VERIFICATION.to_string();
        }
    }

    if wants_otp {
        if mail_source.is_none() {
            bail!(
                "{}: 近期重认证要求邮箱 OTP，但找不到 {} 的可用取码渠道",
                mailbox::ERR_NO_MAILBOX,
                account.email
            );
        }
        info!(
            "[recover] {} 原生登录要求邮箱验证码（source={}）→ 统一轮询取新码",
            account.email,
            mail_source.label()
        );
        let mut tried: Vec<String> = Vec::new();
        let mut verified = false;
        for attempt in 1..=3usize {
            let code = mailbox::poll_otp_with_db_and_baseline(
                &mail_http,
                &mail_source,
                &rc.db_path,
                &rc.user_agent,
                rc.sms_proxy.as_deref(),
                rc.mailbox_proxy.as_deref(),
                &account.email,
                rc.otp_max_wait_secs,
                rc.otp_poll_interval_secs,
                &tried,
                if attempt == 1 { url_baseline.as_ref() } else { None },
            )
            .await
            .context("近期重认证：等待原生登录邮箱 OTP 失败")?;
            tried.push(code.clone());
            builder.new_document_navigation();
            let st = source.token_async(sentinel::FLOW_EMAIL_OTP_VALIDATE, &did).await?;
            let resp = http
                .execute(&builder.verify_otp(&code, &st))
                .await
                .context("近期重认证：原生 email-otp/validate 传输失败")?;
            let body = http::body_string(&resp);
            if resp.status == 200 {
                let value = serde_json::from_str::<serde_json::Value>(&body).ok();
                let next = super::codex::response_next_url(value.as_ref(), &resp);
                info!(
                    "[recover] {} 原生邮箱 OTP 通过 page.type={} next={}",
                    account.email,
                    page_type_of(value.as_ref()),
                    super::codex::safe_url(&next)
                );
                if !next.is_empty() {
                    current = next;
                }
                stage_url = super::codex::safe_url(&current).to_ascii_lowercase();
                verified = true;
                break;
            }
            if attempt < 3 && otp::is_wrong_code(&body) {
                warn!(
                    "[recover] {} 原生邮箱 OTP 第 {attempt}/3 次被判错，排除旧码重试",
                    account.email
                );
                continue;
            }
            bail!(
                "近期重认证：原生 email-otp/validate HTTP {}: {}",
                resp.status,
                body.chars().take(300).collect::<String>()
            );
        }
        if !verified {
            bail!("近期重认证：原生邮箱 OTP 连续 3 次被判错");
        }
        if stage_url.contains("verify-your-identity") {
            bail!("{ERR_RECOVER_BLOCKED}: 远端要求人工身份核验 (post-otp verify-your-identity)");
        }
        if auth::query_first(&current, &["code"]).is_empty()
            && !super::codex::has_callback_code(&current)
            && stage_url.contains("email-verification")
        {
            current = auth::PAGE_EMAIL_VERIFICATION.to_string();
        }
    } else if stage_url.is_empty() {
        bail!("近期重认证：原生登录没有后续 continue_url");
    }
    drop(shared_inbox_guard);

    if current.to_ascii_lowercase().contains("about-you") {
        let resp = post_create_account(&http, &builder, source.as_ref(), &identity, rc).await?;
        let created = auth::parse_create_account(&http::body_string(&resp))?;
        if !created.continue_url.trim().is_empty() {
            current = created.continue_url;
        }
    }

    let handoff = complete_oauth(&http, &builder, &current).await;
    if handoff.access_token.trim().is_empty() {
        if current.to_ascii_lowercase().contains("verify-your-identity") {
            bail!("{ERR_RECOVER_BLOCKED}: 远端要求人工身份核验 (landing=verify-your-identity)");
        }
        bail!(
            "近期重认证：原生 Web 登录完成但未取得新 access_token（landing={}）",
            super::codex::safe_url(&current)
        );
    }
    info!(
        "[recover] {} 原生 Web 登录成功：取得全新 Web AT（{} chars）与 NextAuth cookies",
        account.email,
        handoff.access_token.len()
    );
    Ok((http, source, builder, handoff.access_token, did))
}

async fn fetch_mfa_info(
    http: &http::Client,
    builder: &AuthRequestBuilder,
    source: &dyn SentinelTokenSource,
    did: &str,
    access_token: &str,
) -> Result<twofa::MfaInfoResponse> {
    let st = source.token_async(sentinel::FLOW_CREATE_ACCOUNT, did).await?;
    let resp = http
        .execute(&twofa::mfa_info_spec(builder, access_token, &st))
        .await
        .context("恢复：读取 mfa_info 传输失败")?;
    let body = http::body_string(&resp);
    if resp.status != 200 {
        bail!("恢复：读取 mfa_info HTTP {}: {}", resp.status, body.chars().take(300).collect::<String>());
    }
    twofa::parse_mfa_info(&body)
}

fn save_account_short(db_path: &Path, account: &Account) -> Result<()> {
    let store = Store::open(db_path)?;
    store.save_account(account)?;
    Ok(())
}

/// 用有效 Web AT 确保本地具备已激活 TOTP；步骤全部幂等感知远端。
async fn ensure_totp(
    db_path: &Path,
    account: &mut Account,
    http: &http::Client,
    builder: &AuthRequestBuilder,
    source: &dyn SentinelTokenSource,
    did: &str,
) -> Result<()> {
    let access_token = account.access_token.clone();
    let before = fetch_mfa_info(http, builder, source, did, &access_token).await?;
    if twofa::already_enrolled(&before) {
        if account.totp_secret.trim().is_empty() {
            account.status = "mfa_needs_recovery".to_string();
            account.updated_at = store::now_ts();
            save_account_short(db_path, account)?;
            bail!("远端已启用 TOTP，但本地没有 secret（可能结果丢失）；保留原因子待核实，不重复 enroll");
        }
        account.status = "registered".to_string();
        account.updated_at = store::now_ts();
        save_account_short(db_path, account)?;
        info!("[recover] {} 远端 mfa_info 已启用，本地 secret 保留 → 确认 registered", account.email);
        return Ok(());
    }

    // 远端尚未激活。旧草稿没有持久 session_id；重新 enroll 覆盖返回的新密钥，立即落库。
    let st = super::SentinelToken {
        token: String::new(),
        so_token: None,
    };
    let resp = http
        .execute(&twofa::enroll_spec(builder, &access_token, &st))
        .await
        .context("恢复：2FA enroll 传输失败")?;
    let body = http::body_string(&resp);
    if resp.status != 200 {
        bail!("恢复：2FA enroll HTTP {}: {}", resp.status, body.chars().take(300).collect::<String>());
    }
    let enrolled = twofa::parse_enroll(&body)?;
    account.totp_secret = enrolled.secret.clone();
    account.status = "2fa_pending".to_string();
    account.updated_at = store::now_ts();
    save_account_short(db_path, account)?;
    info!("[recover] {} 2FA enroll 成功，新 secret 已落库（2fa_pending）", account.email);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let remaining = twofa::OTP_PERIOD_SECS - now % twofa::OTP_PERIOD_SECS;
    if remaining <= 3 {
        info!("[recover] 临近 TOTP 窗边界，等待 {}s", remaining + 1);
        tokio::time::sleep(Duration::from_secs(remaining + 1)).await;
    }
    let code = twofa::totp_now(&enrolled.secret)?;
    let st = super::SentinelToken {
        token: String::new(),
        so_token: None,
    };
    let resp = http
        .execute(&twofa::activate_spec(builder, &access_token, &code, &enrolled.session_id, &st))
        .await
        .context("恢复：2FA activate 传输失败")?;
    let body = http::body_string(&resp);
    if resp.status != 200 {
        account.status = "registered_no_2fa".to_string();
        account.updated_at = store::now_ts();
        save_account_short(db_path, account)?;
        bail!("恢复：2FA activate HTTP {}: {}", resp.status, body.chars().take(300).collect::<String>());
    }
    account.updated_at = store::now_ts();
    if let Err(err) = twofa::parse_activate(&body) {
        account.status = "registered_no_2fa".to_string();
        save_account_short(db_path, account)?;
        return Err(err).context("恢复：activate 未确认");
    }
    // 与参考一致：不轻信写请求响应，最后必须由 mfa_info 确认已存在活动 TOTP 因子。
    let after = fetch_mfa_info(http, builder, source, did, &access_token).await?;
    if !twofa::already_enrolled(&after) {
        account.status = "registered_no_2fa".to_string();
        save_account_short(db_path, account)?;
        bail!("恢复：activate 返回成功但 mfa_info 尚未看到活动因子；secret 已保存可下轮核对");
    }
    account.status = "registered".to_string();
    account.updated_at = store::now_ts();
    save_account_short(db_path, account)?;
    info!("[recover] {} 2FA activate 成功且 mfa_info 复核已启用 → registered", account.email);
    Ok(())
}

pub(crate) fn code_url_for(cfg: &RegisterConfig, email_addr: &str) -> Option<String> {
    let store = Store::open(&cfg.db_path).ok()?;
    store.init().ok()?;
    store.get_email_pool_url(email_addr).ok().flatten()
}

/// 恢复首轮 client 的实际代理：只为本次构造展开 `{sid}`，绝不回写 `rc.proxy`，
/// 否则后续 `recent_auth_login` 的 `:rwN` 会失去模板；但首轮本身必须已经带鉴权/
/// 代理池出口，不能把原始模板或无值直接传给 Client。
fn recovery_initial_client(rc: &RegisterConfig) -> Result<http::Client> {
    let first_proxy = rc.proxy_for_account(rc.account_index);
    http::Client::build_with_emulation(
        &rc.user_agent,
        first_proxy.as_deref(),
        http::RetryPolicy { max_attempts: 4, base_delay_ms: 500, retry_on_429: true },
        rc.emulation_profile(),
    )
    .map(|c| c.with_fingerprint_hints(rc.fingerprint.as_ref()))
    .context("恢复：构建 HTTP client 失败")
}

async fn recover_one(cfg: &RegisterConfig, id: i64, original: &Account) -> Result<()> {
    let mut rc = cfg.clone();
    rc.account_index = 20_000usize.saturating_add(id.max(1) as usize);
    // 保留 rc.proxy 的原始 `{sid}` 模板/种子：recent_auth_login 每轮 :rwN 要重新展开。
    // 老号首次懒生成若需地理探测，只在临时副本上展开具体出口，绝不污染 rc。
    let mut gen_cfg = rc.clone();
    gen_cfg.proxy = gen_cfg.proxy_for_account(gen_cfg.account_index);
    let prepared = super::prepare_account_fingerprint(gen_cfg, &original.email).await;
    rc.fingerprint = prepared.fingerprint;
    rc.fp_country = prepared.fp_country;
    rc = rc.with_fingerprint();
    exit_guard::pin_account_proxy(&mut rc, id)
        .await
        .context("恢复：账号绑定出口校验失败")?;
    {
        let store = Store::open(&rc.db_path)?;
        store.init()?;
    }
    let mut account = original.clone();

    let mut http = std::sync::Arc::new(recovery_initial_client(&rc)?);
    // 原会话 Cookie 是恢复同一账号归属的关键；全部注入回 jar。
    let mut restored = 0usize;
    for base in [auth::AUTH_BASE, auth::CHATGPT_BASE] {
        restored += http.restore_cookie_header(base, &original.cookies);
    }
    let stable_did = super::stable_account_device_id(&original.cookies, &rc, id);
    let mut did = stable_did.clone();
    let mut builder = rc.auth_builder(&did);
    let first_proxy = rc.proxy_for_account(rc.account_index);
    let mut source = sentinel::live_tiered_or_local_with_client(
        std::sync::Arc::clone(&http),
        &rc.user_agent,
        &rc.accept_language,
        rc.fingerprint.as_ref(),
        first_proxy.as_deref(),
        None,
        None,
    );
    info!(
        "[recover] id={id} {} 原 status={} cookies载入{}个 did={}",
        account.email, account.status, restored, &did[..did.len().min(8)]
    );

    // 先尝试用已存 Cookie 刷新 AT（即使 DB 里的旧 AT 过期也可能救活）；没有才用 DB 旧 AT。
    let fresh = refresh_session_at(&http, &builder).await;
    if let Some(at) = fresh.as_ref() {
        if at != &account.access_token {
            account.access_token = at.clone();
            account.cookies = super::merge_cookie_headers(&[
                http.cookie_header_for(auth::AUTH_BASE),
                http.cookie_header_for(auth::CHATGPT_BASE),
            ]);
            account.updated_at = store::now_ts();
            save_account_short(&rc.db_path, &account)?;
            info!("[recover] {} 由原 Cookie 恢复出新的 Web AT（长度{}）", account.email, at.len());
        }
    }
    let mut access_token = if account.access_token.trim().is_empty() {
        None
    } else {
        Some(account.access_token.clone())
    };

    // pending_otp 且确无 AT：仅在旧交易 Cookie 仍处于 10 分钟短窗内才试续 send_otp；
    // 超期或返回 409 invalid_state 时，不直接失败，立刻回落下方“保留原密码+设备画像的全新会话恢复”。
    if access_token.is_none() && account.status == "pending_otp" {
        if should_try_saved_cookie_send_otp(&account, store::now_ts()) {
            let (mail_source, _, _) = resolve_recovery_mailbox(&rc, &account.email);
            if mail_source.is_none() {
                bail!(
                    "{}: 待恢复账号 {} 找不到可用取码渠道",
                    mailbox::ERR_NO_MAILBOX,
                    account.email
                );
            }
            let mail_http = build_recovery_mail_http(&rc, &http);
            let shared_inbox_guard = mailbox::acquire_shared_inbox_lock(&account.email, &mail_source).await;
            let url_baseline = match &mail_source {
                MailboxSource::Url(url) if shared_inbox_guard.is_some() => {
                    let extra = cloudflare_temp::custom_auth_headers_for_url(&rc.db_path, url);
                    Some(email::capture_url_otp_baseline_with_headers(&mail_http, url, &extra).await)
                }
                _ => None,
            };
            builder.new_document_navigation();
            let st = source.token_async(sentinel::FLOW_EMAIL_OTP, &did).await?;
            let resp = http
                .execute(&builder.send_otp(&st))
                .await
                .context("恢复：原会话重发 OTP 传输失败")?;
            let body = http::body_string(&resp);
            if resp.status == 200 {
                let code = mailbox::poll_otp_with_db_and_baseline(
                    &mail_http,
                    &mail_source,
                    &rc.db_path,
                    &rc.user_agent,
                    rc.sms_proxy.as_deref(),
                    rc.mailbox_proxy.as_deref(),
                    &account.email,
                    rc.otp_max_wait_secs,
                    rc.otp_poll_interval_secs,
                    &[],
                    url_baseline.as_ref(),
                )
                .await
                .context("恢复：等待原邮箱 OTP 失败")?;
                let identity = RegisterIdentity {
                    email: account.email.clone(),
                    password: account.password.clone(),
                    device_id: did.clone(),
                };
                submit_otp_with_source(&http, &mail_http, &builder, source.as_ref(), &identity, &mail_source, &code, &rc).await?;
                drop(shared_inbox_guard);
                info!("[recover] {} 原会话 OTP 验证成功", account.email);
                let resp = post_create_account(&http, &builder, source.as_ref(), &identity, &rc).await?;
                let created = auth::parse_create_account(&http::body_string(&resp))?;
                let handoff = complete_oauth(&http, &builder, &created.continue_url).await;
                account.cookies = super::merge_cookie_headers(&[
                    http.cookie_header_for(auth::AUTH_BASE),
                    http.cookie_header_for(auth::CHATGPT_BASE),
                ]);
                account.updated_at = store::now_ts();
                if handoff.access_token.trim().is_empty() {
                    account.status = "registered_no_token".to_string();
                    save_account_short(&rc.db_path, &account)?;
                    warn!("[recover] {} 原会话 OTP/create_account 后未取得 AT，转入全新原生会话重登", account.email);
                } else {
                    account.access_token = handoff.access_token.clone();
                    account.status = "2fa_pending".to_string();
                    save_account_short(&rc.db_path, &account)?;
                    access_token = Some(handoff.access_token);
                    info!("[recover] {} OTP 恢复链路取得 Web AT（长度{}）", account.email, account.access_token.len());
                }
            } else {
                drop(shared_inbox_guard);
                let err_text = format!("HTTP {}: {}", resp.status, body.chars().take(300).collect::<String>());
                if is_invalid_state_error(&err_text) {
                    warn!("[recover] {} 原注册会话已失效（409 invalid_state），丢弃旧 Cookie 转全新会话从头恢复", account.email);
                } else {
                    bail!("恢复：pending_otp 重发邮箱 OTP {err_text}");
                }
            }
        } else {
            info!(
                "[recover] {} pending_otp 距落库已超过 {}s 短窗，跳过过期旧 Cookie，直接用全新会话按落点恢复",
                account.email, PENDING_OTP_OLD_SESSION_TTL_SECS
            );
        }
    }

    // 原 Cookie 无法换出 AT（过期 pending_otp / registered_no_token / 旧会话失效）时，
    // 丢弃旧交易 Cookie，用持久身份信息（原密码 + 原邮箱 + stable_did + 绑定路由）开启全新会话从头恢复。
    if access_token.is_none() {
        let (fresh_http, fresh_source, fresh_builder, fresh_at, fresh_did) =
            recent_auth_login(&rc, &account, &stable_did)
                .await
                .context("恢复：原 Cookie 无可用 Web AT 且全新会话恢复失败")?;
        http = fresh_http;
        source = fresh_source;
        builder = fresh_builder;
        did = fresh_did;
        account.access_token = fresh_at.clone();
        account.cookies = super::merge_cookie_headers(&[
            http.cookie_header_for(auth::AUTH_BASE),
            http.cookie_header_for(auth::CHATGPT_BASE),
        ]);
        if account.status == "registered_no_token" || account.status == "pending_otp" {
            account.status = "2fa_pending".to_string();
        }
        account.updated_at = store::now_ts();
        save_account_short(&rc.db_path, &account)?;
        let (_, mb_kind, mb_ref) = resolve_recovery_mailbox(&rc, &account.email);
        if !mb_kind.is_empty() && !mb_ref.is_empty() {
            if let Ok(s) = Store::open(&rc.db_path) {
                let _ = s.set_account_mailbox(id, &mb_kind, &mb_ref);
            }
        }
        access_token = Some(fresh_at);
    }

    let Some(at) = access_token else {
        bail!("恢复：无可用的 Web AT（原 Cookie session 与 DB AT 均为空）；保留原状态等待下一次");
    };
    account.access_token = at;

    let first = ensure_totp(&rc.db_path, &mut account, &http, &builder, source.as_ref(), &did).await;
    if first.is_ok() {
        if let Ok(s) = Store::open(&rc.db_path) {
            let _ = s.mark_email_pool_registered(&account.email, id, "", store::now_ts());
        }
        return Ok(());
    }
    let mut first_err = format!("{:#}", first.unwrap_err());
    warn!("[recover] {} 第一轮 2FA 恢复未完成：{first_err}", account.email);

    // 关键：已有账号用旧 Web AT 通常能 GET mfa_info，但 POST mfa/enroll 要求近期密码认证，
    // 会返回 HTTP401 detail.code=recent_auth_required。仅刷新 /session 不够，必须全新认证会话。
    if first_err.contains("recent_auth_required") || first_err.contains("HTTP 401") {
        match recent_auth_login(&rc, &account, &stable_did).await {
            Ok((fresh_http, fresh_source, fresh_builder, fresh_at, fresh_did)) => {
                http = fresh_http;
                source = fresh_source;
                builder = fresh_builder;
                did = fresh_did;
                let at_replaced = fresh_at != account.access_token;
                account.access_token = fresh_at;
                account.cookies = super::merge_cookie_headers(&[
                    http.cookie_header_for(auth::AUTH_BASE),
                    http.cookie_header_for(auth::CHATGPT_BASE),
                ]);
                account.updated_at = store::now_ts();
                save_account_short(&rc.db_path, &account)?;
                info!("[recover] {} 已建立新的近期认证会话并保存 Cookie（AT {}），重试 2FA enroll/activate", account.email, if at_replaced { "已刷新" } else { "沿用原 Web AT，等待新会话换发" });
                ensure_totp(&rc.db_path, &mut account, &http, &builder, source.as_ref(), &did).await?;
                if let Ok(s) = Store::open(&rc.db_path) {
                    let _ = s.mark_email_pool_registered(&account.email, id, "", store::now_ts());
                }
                return Ok(());
            }
            Err(err) => {
                warn!("[recover] {} 近期重认证失败：{err:#}", account.email);
                first_err = format!("{first_err}; 近期重认证失败: {err:#}");
            }
        }
    }

    // 其它临时失败：再用刚更新的 Cookie 刷新一次 AT 重试；仍失败则保留持久状态。
    if let Some(new_at) = refresh_session_at(&http, &builder).await {
        if new_at != account.access_token {
            account.access_token = new_at;
            account.cookies = super::merge_cookie_headers(&[
                http.cookie_header_for(auth::AUTH_BASE),
                http.cookie_header_for(auth::CHATGPT_BASE),
            ]);
            account.updated_at = store::now_ts();
            save_account_short(&rc.db_path, &account)?;
            info!("[recover] {} 刷新 AT 后重试 2FA 恢复", account.email);
            ensure_totp(&rc.db_path, &mut account, &http, &builder, source.as_ref(), &did).await?;
            if let Ok(s) = Store::open(&rc.db_path) {
                let _ = s.mark_email_pool_registered(&account.email, id, "", store::now_ts());
            }
            return Ok(());
        }
    }
    Err(anyhow!(first_err))
}

/// 恢复所有可恢复中间态账号。逐个执行以控制风险；成功自动刷新账号产物。
pub async fn recover_incomplete_accounts(cfg: &RegisterConfig) -> Result<RecoverySummary> {
    // 自动路径：一次最多2个，且尊重失败退避；其余由后续 auto-run 轮次自然消化。
    recover_incomplete_accounts_filtered(cfg, &[], Some(2), false).await
}

/// 显式 CLI 路径：强制重试指定/前N个，不受自动退避限制。
pub async fn recover_incomplete_accounts_force(
    cfg: &RegisterConfig,
    only_ids: &[i64],
    limit: Option<usize>,
) -> Result<RecoverySummary> {
    recover_incomplete_accounts_filtered(cfg, only_ids, limit, true).await
}

/// 可按 account id 白名单、最多条数、是否忽略退避选择候选。
/// 失败写入 `account_recovery_state`：自动重试间隔 5m→15m→1h→4h 封顶，成功清除。
pub async fn recover_incomplete_accounts_filtered(
    cfg: &RegisterConfig,
    only_ids: &[i64],
    limit: Option<usize>,
    force: bool,
) -> Result<RecoverySummary> {
    let mut candidates = list_recoverable(&cfg.db_path)?;
    if !only_ids.is_empty() {
        candidates.retain(|(id, _)| only_ids.contains(id));
    }
    if !force {
        let ledger = Store::open(&cfg.db_path)?;
        ledger.init()?;
        let now = store::now_ts();
        let mut due = Vec::new();
        for (id, account) in candidates {
            if ledger.recovery_is_due(&account.email, now)? {
                due.push((id, account));
            }
        }
        candidates = due;
    }
    if let Some(n) = limit {
        candidates.truncate(n);
    }
    let mut summary = RecoverySummary { attempted: candidates.len(), ..Default::default() };
    if candidates.is_empty() {
        return Ok(summary);
    }
    info!("[recover] 扫描到 {} 个可恢复账号（pending_otp/no_token/no_2fa/2fa_pending/无TOTP历史号）", candidates.len());
    for (id, account) in candidates {
        match recover_one(cfg, id, &account).await {
            Ok(()) => {
                summary.registered += 1;
                if let Ok(ledger) = Store::open(&cfg.db_path) { let _ = ledger.clear_recovery_state(&account.email); }
                info!("[recover] 成功：id={id} {} → registered（TOTP 已激活并复核）", account.email);
            }
            Err(err) => {
                summary.failed += 1;
                let detail = format!("{err:#}");
                if let Ok(ledger) = Store::open(&cfg.db_path) {
                    let current = ledger.list_accounts_with_ids_ascending().ok()
                        .and_then(|all| all.into_iter().find(|(n, _)| *n == id).map(|(_, a)| a));
                    if current.as_ref().is_some_and(|a| a.status == "mfa_needs_recovery") {
                        let _ = ledger.clear_recovery_state(&account.email);
                    } else if is_terminal_recovery_block(&detail) {
                        if let Some(mut acc_row) = current {
                            acc_row.status = "recover_blocked".to_string();
                            acc_row.updated_at = store::now_ts();
                            let _ = ledger.save_account(&acc_row);
                        }
                        let _ = ledger.clear_recovery_state(&account.email);
                        warn!("[recover] id={id} {} 命中远端终态阻断，标为 recover_blocked 停止自动重试", account.email);
                    } else {
                        let prior_attempts = ledger.recovery_attempts(&account.email).unwrap_or(0);
                        let ladder = [300i64, 900, 3600, 14400];
                        let delay = ladder[(prior_attempts.max(0) as usize).min(ladder.len() - 1)];
                        let next = store::now_ts().saturating_add(delay);
                        let _ = ledger.record_recovery_failure(&account.email, &detail, next);
                        warn!("[recover] 下一次自动重试将在约 {}s 后（显式 recover-pending 可立即重试）", delay);
                    }
                }
                warn!("[recover] id={id} {} 本轮未完成（保留进度，下次可重试）：{detail}", account.email);
            }
        }
    }
    if summary.registered > 0 {
        if let Err(err) = super::export::export_default(&cfg.db_path) {
            warn!("[recover] 产物刷新失败（DB 已更新）：{err:#}");
        }
    }
    Ok(summary)
}

/// 受控并发后台恢复入口（带 `JobRun` / `TaskReporter` 进度上报、单账号最大尝试上限与优雅停机）。
#[allow(clippy::too_many_arguments)]
pub async fn recover_incomplete_accounts_concurrent(
    cfg: &RegisterConfig,
    only_ids: &[i64],
    limit: Option<usize>,
    concurrency: usize,
    max_attempts_cap: Option<i64>,
    mut drain_rx: tokio::sync::watch::Receiver<bool>,
    hub: Option<super::runtime::RuntimeHub>,
    run_id: String,
) -> Result<RecoverySummary> {
    let mut candidates = list_recoverable(&cfg.db_path)?;
    if !only_ids.is_empty() {
        candidates.retain(|(id, _)| only_ids.contains(id));
    }
    let mut skipped_max_attempts = 0usize;
    if let Some(cap) = max_attempts_cap {
        let ledger = Store::open(&cfg.db_path)?;
        let mut filtered = Vec::with_capacity(candidates.len());
        for (id, acc) in candidates {
            if ledger.recovery_attempts(&acc.email).unwrap_or(0) >= cap {
                skipped_max_attempts += 1;
            } else {
                filtered.push((id, acc));
            }
        }
        candidates = filtered;
    }
    if let Some(n) = limit {
        candidates.truncate(n);
    }

    let queued = candidates.len();
    let conc = concurrency.clamp(1, 500);
    let started_at = store::now_ts();
    let mut run_row = store::JobRunRow {
        id: run_id.clone(),
        kind: "recover".to_string(),
        mode: "live".to_string(),
        status: "running".to_string(),
        params_json: serde_json::json!({
            "queued": queued,
            "concurrency": conc,
            "max_attempts_cap": max_attempts_cap,
            "skipped_max_attempts": skipped_max_attempts,
        })
        .to_string(),
        summary_json: serde_json::json!({
            "attempted": 0,
            "registered": 0,
            "failed": 0,
            "queued": queued,
            "skipped_max_attempts": skipped_max_attempts,
        })
        .to_string(),
        error: String::new(),
        started_at,
        finished_at: 0,
    };
    if let Some(h) = &hub {
        h.start_run(run_row.clone());
    }

    let mut summary = RecoverySummary { attempted: 0, registered: 0, failed: 0 };
    if candidates.is_empty() {
        run_row.status = "completed".to_string();
        run_row.finished_at = store::now_ts();
        if let Some(h) = &hub {
            h.update_run(run_row, true);
        }
        return Ok(summary);
    }

    info!("[recover] 并发恢复启动 run_id={run_id} queued={queued} concurrency={conc} cap={max_attempts_cap:?} skipped_cap={skipped_max_attempts}");
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(conc));
    let mut set = tokio::task::JoinSet::new();
    let mut drained = false;

    for (id, account) in candidates {
        if *drain_rx.borrow() {
            drained = true;
            break;
        }
        let permit = tokio::select! {
            p = std::sync::Arc::clone(&sem).acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            changed = drain_rx.changed() => {
                if changed.is_err() || *drain_rx.borrow() {
                    drained = true;
                    break;
                }
                continue;
            }
        };
        if *drain_rx.borrow() {
            drained = true;
            drop(permit);
            break;
        }
        let mut cfg_c = cfg.clone();
        cfg_c.proxy_sid_seed = format!("{run_id}:rec{id}");
        let hub_c = hub.clone();
        let rid = run_id.clone();
        set.spawn(async move {
            let _permit = permit;
            let rep = hub_c.as_ref().map(|h| {
                super::runtime::TaskReporter::start(h, &rid, "recover", &account.email, "recover_account")
            });
            let res = recover_one(&cfg_c, id, &account).await;
            match &res {
                Ok(()) => {
                    if let Ok(ledger) = Store::open(&cfg_c.db_path) {
                        let _ = ledger.clear_recovery_state(&account.email);
                    }
                    if let Some(r) = rep {
                        r.finish_ok();
                    }
                    info!("[recover] 成功：id={id} {} → registered", account.email);
                }
                Err(err) => {
                    let detail = format!("{err:#}");
                    if let Ok(ledger) = Store::open(&cfg_c.db_path) {
                        let current_status = ledger
                            .get_account_with_id(id)
                            .ok()
                            .flatten()
                            .map(|(_, a)| a.status);
                        if current_status.as_deref() == Some("mfa_needs_recovery") {
                            let _ = ledger.clear_recovery_state(&account.email);
                        } else if is_terminal_recovery_block(&detail) {
                            if let Ok(Some((_, mut acc_row))) = ledger.get_account_with_id(id) {
                                acc_row.status = "recover_blocked".to_string();
                                acc_row.updated_at = store::now_ts();
                                let _ = ledger.save_account(&acc_row);
                            }
                            let _ = ledger.clear_recovery_state(&account.email);
                            warn!("[recover] id={id} {} 命中远端终态阻断，标为 recover_blocked 停止自动重试", account.email);
                        } else {
                            let prior = ledger.recovery_attempts(&account.email).unwrap_or(0);
                            let ladder = [300i64, 900, 3600, 14400];
                            let delay = ladder[(prior.max(0) as usize).min(ladder.len() - 1)];
                            let _ = ledger.record_recovery_failure(
                                &account.email,
                                &detail,
                                store::now_ts().saturating_add(delay),
                            );
                        }
                    }
                    if let Some(r) = rep {
                        r.finish_err("recover_failed", &detail);
                    }
                    warn!("[recover] id={id} {} 未完成：{detail}", account.email);
                }
            }
            res.is_ok()
        });
        while let Some(joined) = set.try_join_next() {
            summary.attempted += 1;
            if matches!(joined, Ok(true)) {
                summary.registered += 1;
            } else {
                summary.failed += 1;
            }
            run_row.summary_json = serde_json::json!({
                "attempted": summary.attempted,
                "registered": summary.registered,
                "failed": summary.failed,
                "queued": queued,
                "skipped_max_attempts": skipped_max_attempts,
            })
            .to_string();
            if let Some(h) = &hub {
                h.update_run(run_row.clone(), false);
            }
        }
    }

    while let Some(joined) = set.join_next().await {
        summary.attempted += 1;
        if matches!(joined, Ok(true)) {
            summary.registered += 1;
        } else {
            summary.failed += 1;
        }
        run_row.summary_json = serde_json::json!({
            "attempted": summary.attempted,
            "registered": summary.registered,
            "failed": summary.failed,
            "queued": queued,
            "skipped_max_attempts": skipped_max_attempts,
        })
        .to_string();
        if let Some(h) = &hub {
            h.update_run(run_row.clone(), false);
        }
    }

    if summary.registered > 0 {
        if let Err(err) = super::export::export_default(&cfg.db_path) {
            warn!("[recover] 产物刷新失败（DB 已更新）：{err:#}");
        }
    }
    run_row.status = if drained { "stopped".to_string() } else { "completed".to_string() };
    run_row.finished_at = store::now_ts();
    if let Some(h) = &hub {
        h.update_run(run_row, true);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_selects_only_incomplete_with_password() {
        let base = |status: &str, totp: &str| Account {
            email: "u@example.invalid".into(), password: "pw".into(), status: status.into(),
            totp_secret: totp.into(), access_token: "at".into(), ..Default::default()
        };
        assert!(needs_recovery(&base("pending_otp", "")));
        assert!(needs_recovery(&base("registered_no_token", "")));
        assert!(needs_recovery(&base("registered_no_2fa", "")));
        assert!(needs_recovery(&base("2fa_pending", "SECRET")));
        assert!(needs_recovery(&base("registered", "")), "历史无 TOTP 可升级");
        assert!(!needs_recovery(&base("registered", "SECRET")), "完整号不碰");
        assert!(!needs_recovery(&base("oauth_complete", "")), "终态不碰");
        assert!(!needs_recovery(&base("mfa_needs_recovery", "")), "无本地secret待人工不反复写");
        assert!(!needs_recovery(&base("recover_blocked", "")), "远端终态阻断不自动重试");
        let mut no_pw = base("pending_otp", ""); no_pw.password.clear();
        assert!(!needs_recovery(&no_pw));

        let mut fresh_pending = base("pending_otp", "");
        fresh_pending.cookies = "oai-did=abc".into();
        fresh_pending.created_at = 1_000;
        fresh_pending.updated_at = 1_000;
        assert!(should_try_saved_cookie_send_otp(&fresh_pending, 1_300));
        assert!(!should_try_saved_cookie_send_otp(&fresh_pending, 1_000 + PENDING_OTP_OLD_SESSION_TTL_SECS + 1));
        fresh_pending.cookies.clear();
        assert!(!should_try_saved_cookie_send_otp(&fresh_pending, 1_010));

        assert!(is_invalid_state_error("HTTP 409: {\"code\":\"invalid_state\"}"));
        assert!(is_invalid_state_error("Your sign-in session is no longer valid"));
        assert!(!is_invalid_state_error("HTTP 502 Bad Gateway"));

        assert!(is_terminal_recovery_block("RECOVER_BLOCKED: verify-your-identity"));
        assert!(is_terminal_recovery_block("landing=https://auth.openai.com/verify-your-identity"));
        assert!(is_terminal_recovery_block("code=invalid_username_or_password"));
        assert!(is_terminal_recovery_block("GMAIL_RESOURCE_CLOSED: Gmail 订单已关闭（status=expired）"));
        assert!(is_terminal_recovery_block("GMAIL_RESOURCE_EXPIRED: Gmail 订单 25 分钟有效期已耗尽"));
        assert!(is_terminal_recovery_block("GMAIL_CODE_EXHAUSTED: 窗口已耗尽"));
        assert!(is_terminal_recovery_block("EMAIL_OTP_NO_MAILBOX: 未配置取码凭据"));
        assert!(is_terminal_recovery_block("EMAIL_OTP_GRAPH_AUTH_FAILED: invalid_grant"));
        assert!(is_terminal_recovery_block("EMAIL_OTP_IMAP_AUTH_FAILED: auth rejected"));
        assert!(!is_terminal_recovery_block("GMAIL_PROVIDER_BALANCE: insufficient balance"));
        assert!(!is_terminal_recovery_block("GMAIL_INVENTORY_EMPTY: no stock"));
        assert!(!is_terminal_recovery_block("HTTP 409 invalid_state"));
        assert!(!is_terminal_recovery_block("sentinel/req unexpected EOF"));
    }

    #[test]
    fn cookie_restore_and_get_roundtrip() {
        let client = http::Client::build_with_timeout(
            "Mozilla/5.0", None, http::RetryPolicy::default(), None, 5,
        ).unwrap();
        let n = client.restore_cookie_header(auth::CHATGPT_BASE, "oai-did=abc-123; __Secure-next-auth.session-token=xyz=; empty");
        assert_eq!(n, 2);
        let got = client.cookie_header_for(auth::CHATGPT_BASE);
        assert!(got.contains("oai-did=abc-123") && got.contains("__Secure-next-auth.session-token=xyz="), "{got}");
    }

    #[test]
    fn recent_auth_rounds_expand_raw_template_to_distinct_sticky_exits() {
        let mut pairs = std::collections::HashMap::new();
        pairs.insert("SENTINEL_PROXY".to_string(), "us.example.io:3010".to_string());
        pairs.insert(
            "SENTINEL_PROXY_SID_TEMPLATE".to_string(),
            "u-region-US-sid-{sid}-t-30:p".to_string(),
        );
        pairs.insert("SENTINEL_PROXY_SID_SEED".to_string(), "recover-base".to_string());
        pairs.insert("SENTINEL_LIVE_REGISTER".to_string(), "1".to_string());
        let mut rc = RegisterConfig::from_lookup(|k| pairs.get(k).cloned()).unwrap();
        rc.account_index = 20_001;
        // 修复后的 recover_one 保留原始模板；三轮必须得到三个不同 sid。
        let urls: Vec<String> = (0..3).map(|r| recovery_round_proxy(&rc, r).unwrap()).collect();
        let mut sids = Vec::new();
        for url in &urls {
            let sid = url.split("sid-").nth(1).unwrap().split('-').next().unwrap().to_string();
            assert_eq!(sid.len(), 8);
            assert!(!sids.contains(&sid), "recovery round 必须换 sticky sid: {urls:?}");
            sids.push(sid);
        }
        // 反例：旧 recover_one 先把 rc.proxy 展开，之后修改种子也无法改变出口。
        let mut expanded = rc.clone();
        expanded.proxy = expanded.proxy_for_account(expanded.account_index);
        let same: Vec<String> = (0..3).map(|r| recovery_round_proxy(&expanded, r).unwrap()).collect();
        assert!(same.iter().all(|u| u == &same[0]), "已展开代理无 {{sid}} 可换: {same:?}");
    }

    #[test]
    fn recovery_initial_client_uses_expanded_proxy_for_all_configuration_shapes() {
        let map = |pairs: &[(&str, &str)]| -> RegisterConfig {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let mut rc = RegisterConfig::from_lookup(|k| map.get(k).cloned()).unwrap();
            rc.account_index = 20_042;
            rc
        };

        // 1) host:port + SID_TEMPLATE：首轮也必须把模板 userinfo 注入代理，否则 407。
        let host_template = map(&[
            ("SENTINEL_PROXY", "us.example.io:3010"),
            ("SENTINEL_PROXY_SID_TEMPLATE", "u-region-US-sid-{sid}-t-30:p"),
            ("SENTINEL_PROXY_SID_SEED", "recover-first"),
        ]);
        // 2) inline `{sid}` userinfo：首轮 client 不得看到字面量 `{sid}`。
        let inline = map(&[
            ("SENTINEL_PROXY", "http://alice-sid-{sid}:s3cret@us.example.io:3010"),
            ("SENTINEL_PROXY_SID_SEED", "recover-inline"),
        ]);
        // 3) 仅 PROXY_FILE：rc.proxy=None，但首轮仍必须从 proxy_pool 取并展开出口。
        let file = std::env::temp_dir().join(format!(
            "sentinel-recovery-proxy-{}-{}.txt",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(&file, "pool.example.io:3011:plain:placeholder\n").unwrap();
        let file_str = file.to_string_lossy().to_string();
        let pool_only = map(&[
            ("SENTINEL_PROXY_FILE", file_str.as_str()),
            ("SENTINEL_PROXY_SID_TEMPLATE", "u-region-US-sid-{sid}-t-30:p"),
            ("SENTINEL_PROXY_SID_SEED", "recover-pool"),
        ]);
        let _ = std::fs::remove_file(&file);

        for (label, rc) in [
            ("host+template", host_template),
            ("inline", inline),
            ("proxy_file", pool_only),
        ] {
            let expected = recovery_round_proxy(&rc, 0).unwrap();
            assert!(!expected.contains("{sid}"), "{label}: 首轮出口必须已展开: {expected}");
            let client = recovery_initial_client(&rc).unwrap();
            assert_eq!(
                client.proxy.as_deref(),
                Some(expected.as_str()),
                "{label}: 首轮 HTTP client 必须实际使用展开后的鉴权代理"
            );
            if label != "inline" {
                assert!(expected.contains('@'), "{label}: 必须带模板用户名密码: {expected}");
            }
            if label == "inline" {
                assert!(client.proxy.as_deref().unwrap().contains("alice-sid-"));
            }
            // raw 模板仍保留，供 recent_auth_login 的 :rw1/:rw2 重新展开。
            let raw = rc.proxy.clone();
            let next = recovery_round_proxy(&rc, 1).unwrap();
            assert_ne!(next, expected, "{label}: 下一轮必须还能换 sticky sid");
            assert_eq!(rc.proxy, raw, "{label}: 构首轮 client 不得回写 raw proxy");
        }
    }
}

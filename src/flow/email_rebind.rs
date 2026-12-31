//! 纯协议邮箱换绑（对齐 `MervLis/chatgpt-rebind-standalone`）。
//!
//! 执行顺序：
//! 1. 本地资格校验（完整账号 + 密码/2FA 齐全 + 非封停 + 非损坏 2FA 状态）；
//! 2. 旧邮箱纯协议 Web 登录（复用 [`super::rebind::fresh_web_login`]）；
//! 3. `GET /backend-api/accounts/change_email/eligibility`（**不带** `chatgpt-account-id`），
//!    `eligible != true` 立即终止且**绝不消耗邮箱池**；
//! 4. 仅在通过 eligibility 后从 `email_pool` 指定分组原子领取可用邮箱，
//!    调用 `POST /backend-api/accounts/change_email/begin`（遇 401/403/recent/reauth 自动重认证重试一次；
//!    若仍失败则归还已领邮箱回 `available`）；
//! 5. 复用 [`super::mailbox::poll_otp`] 轮询新邮箱 6 位验证码（支持 URL / `mail.oai.do` / Graph）；
//! 6. `POST /backend-api/accounts/change_email/verify`：200 后单事务原子迁移 `accounts` / `phone_bindings` /
//!    `phone_order_actions` / `email_pool`；若网络超时未决，自动以新邮箱重登探针判定远端真实状态；
//! 7. 新邮箱 + 原密码 + 原 TOTP 重登核验 `session.email == new_email`，更新新 Web AT/Cookies，
//!    并按需实测原 Codex OAuth 状态（可选自动补跑 OAuth）与按需导出 `login_bundle`。

use super::auth;
use super::cloudflare_temp;
use super::codex;
use super::http::{self, RequestSpec};
use super::mailbox::{self, MailboxSource};
use super::rebind::{self, WebLoginSession};
use super::runtime::TaskReporter;
use super::store::{self, Account, AccountMeta, Store};
use super::{twofa, RegisterConfig};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

pub const CHAT_ORIGIN: &str = "https://chatgpt.com";
pub const ELIGIBILITY_PATH: &str = "/backend-api/accounts/change_email/eligibility";
pub const BEGIN_PATH: &str = "/backend-api/accounts/change_email/begin";
pub const VERIFY_PATH: &str = "/backend-api/accounts/change_email/verify";

pub const DEFAULT_CLIENT_VERSION: &str = "prod-46437587156517d920436051cb9ab60a95f0503a";
pub const DEFAULT_CLIENT_BUILD: &str = "9723596";
pub const DEFAULT_MAIL_WAIT_SECS: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailRebindOptions {
    /// 固定从 `email_pool` 指定分组取号；为空字符串表示任意可用分组。
    #[serde(default)]
    pub pool_group: String,
    /// 新邮箱来源：`""` / `"db_pool"`（默认从 `email_pool` 领取）或 `"cloudflare_temp"`（动态建箱并持久化写入 `email_pool`）。
    #[serde(default)]
    pub email_source: String,
    /// 指定供应商配置 ID（`email_source="cloudflare_temp"` 时可选，留空取首个启用配置）。
    #[serde(default)]
    pub provider_id: String,
    /// 跳过已换绑成功的账号（默认 true）。
    #[serde(default = "default_true")]
    pub only_unrebound: bool,
    /// 换绑后是否用新邮箱 + 原密码 + 原 2FA 重登核验并刷新 Web AT/Cookie（默认 true）。
    #[serde(default = "default_true")]
    pub relogin_verify: bool,
    /// 换绑后是否实测并刷新原 Codex OAuth 状态（默认 true）。
    #[serde(default = "default_true")]
    pub verify_oauth: bool,
    /// 若实测原 OAuth 失效/缺失，是否自动排队补跑 OAuth（复用已绑手机，不新租短信）。
    #[serde(default)]
    pub auto_reauth_oauth: bool,
    /// 等待新邮箱验证码超时秒数（默认 120s）。
    #[serde(default = "default_mail_wait")]
    pub mail_timeout_secs: u64,
    /// 可选：仅 CLI 显式指定 `--export-bundle DIR` 时导出 `login_bundle`（含分片 session cookie）。
    #[serde(default)]
    pub export_bundle_dir: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_mail_wait() -> u64 {
    DEFAULT_MAIL_WAIT_SECS
}

impl Default for EmailRebindOptions {
    fn default() -> Self {
        Self {
            pool_group: String::new(),
            email_source: String::new(),
            provider_id: String::new(),
            only_unrebound: true,
            relogin_verify: true,
            verify_oauth: true,
            auto_reauth_oauth: false,
            mail_timeout_secs: DEFAULT_MAIL_WAIT_SECS,
            export_bundle_dir: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityInfo {
    pub eligible: bool,
    pub eligibility_type: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EmailRebindOutcome {
    pub account_id: i64,
    pub old_email: String,
    pub new_email: String,
    pub ok: bool,
    /// `""` / `"already_rebound"` / `"not_eligible"` / `"ineligible_account"`
    pub skipped: String,
    pub rebound: bool,
    pub relogin_ok: bool,
    pub session_email: String,
    pub eligibility_type: String,
    /// `""` / `"valid"` / `"invalid"` / `"missing"` / `"unknown"`
    pub oauth_state: String,
    pub oauth_refreshed: bool,
    pub oauth_detail: String,
    /// `"none"` / `"rebind_oauth"` / `"recheck_oauth"`
    pub next_action: String,
    pub bundle_path: String,
    pub error_code: String,
    pub error: String,
}

/// 本地资格前置判定：只允许完整、未删除、未封停、具备密码与可用 2FA 的账号进入换绑。
/// 返回 `Ok(None)` 可正常进入全流程，`Ok(Some("already_rebound"))` 跳过，
/// `Ok(Some("relogin_pending"))` 仅补跑重登验收，`Err((code, msg))` 拒绝并说明原因。
pub fn check_local_eligibility(
    account: &Account,
    meta: &AccountMeta,
    only_unrebound: bool,
) -> Result<Option<&'static str>, (&'static str, String)> {
    if meta.deleted_at > 0 {
        return Err(("account_deleted", "账号已在回收站，跳过邮箱换绑".into()));
    }
    if meta.email_rebind_status == "relogin_pending" && meta.email_rebound_at > 0 {
        return Ok(Some("relogin_pending"));
    }
    if only_unrebound && meta.email_rebound_at > 0 && meta.email_rebind_status == "rebound" {
        return Ok(Some("already_rebound"));
    }
    if !matches!(account.status.as_str(), "registered" | "imported") {
        return Err((
            "account_incomplete",
            format!("账号当前状态为 {}（仅 registered / imported 完整账号支持换绑邮箱）", account.status),
        ));
    }
    if account.password.trim().is_empty() || account.totp_secret.trim().is_empty() {
        return Err(("missing_credentials", "账号缺少密码或 2FA 密钥，无法完成换绑与重登验证".into()));
    }
    if matches!(meta.totp_rebind_status.as_str(), "mfa_cleared" | "pending_activation") {
        return Err((
            "totp_state_unsafe",
            format!("账号 2FA 处于异常中间态（{}），请先恢复 2FA 再换绑邮箱", meta.totp_rebind_status),
        ));
    }
    if meta.health_status == "failed" {
        return Err(("account_deactivated", "账号测活已封停/失效，跳过邮箱换绑".into()));
    }
    Ok(None)
}

/// 纯函数：解析 `GET /backend-api/accounts/change_email/eligibility`。
pub fn parse_eligibility_response(status: u16, body: &str) -> Result<EligibilityInfo, (String, String)> {
    let snippet: String = body.trim().chars().take(300).collect();
    if status != 200 {
        return Err(("not_eligible".into(), format!("eligibility HTTP {status}: {snippet}")));
    }
    let val: JsonValue = serde_json::from_str(body.trim())
        .map_err(|e| ("not_eligible".into(), format!("eligibility 非 JSON: {e}; body={snippet}")))?;
    let eligible = val.get("eligible").and_then(JsonValue::as_bool) == Some(true);
    let etype = val
        .get("eligibility_type")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if !eligible {
        return Err((
            "not_eligible".into(),
            format!("账号不支持换绑邮箱（eligible=false, type={}）", if etype.is_empty() { "-" } else { &etype }),
        ));
    }
    Ok(EligibilityInfo { eligible: true, eligibility_type: etype })
}

/// 纯函数：判定 `POST /backend-api/accounts/change_email/begin` 非 200 响应。
pub fn classify_begin_error(status: u16, body: &str) -> (String, String) {
    let snippet: String = body.trim().chars().take(360).collect();
    let lower = snippet.to_ascii_lowercase();
    if status == 401 || status == 403 || lower.contains("recent") || lower.contains("reauth") {
        (
            "reauth_required".into(),
            format!("begin 需要近期重认证: HTTP {status} {snippet}"),
        )
    } else {
        ("begin_failed".into(), format!("begin HTTP {status}: {snippet}"))
    }
}

/// 分片 session cookie（对齐参考 `session_export.py:split_session_cookie_chunks`）。
pub fn split_session_cookie_chunks(token: &str, chunk_size: usize) -> Vec<String> {
    let token = token.trim();
    if token.is_empty() {
        return Vec::new();
    }
    if token.len() <= chunk_size {
        return vec![token.to_string()];
    }
    token
        .as_bytes()
        .chunks(chunk_size)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect()
}

/// 显式环境变量优先；否则用本次浏览器预热从真实 SSR 提取的 buildID；两者都没有才
/// 退回历史默认值，避免把静态旧版本冒充当前页面版本。
pub(crate) fn client_version_for_metadata(build_id: Option<&str>) -> String {
    crate::env_compat::var_trimmed("OAI_CLIENT_VERSION")
        .or_else(|| build_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
        .unwrap_or_else(|| DEFAULT_CLIENT_VERSION.to_string())
}

/// `oai-client-build-number` 在当前 SSR 中可选：有真实 data-seq 才发，环境变量可覆盖；
/// 不再默认发送可能已经过期的固定构建号。
pub(crate) fn client_build_for_metadata(build_number: Option<&str>) -> Option<String> {
    crate::env_compat::var_trimmed("OAI_CLIENT_BUILD")
        .or_else(|| build_number.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
}

fn change_email_headers(
    sess: &WebLoginSession,
    session_id: &str,
    path: &str,
    with_json: bool,
) -> Vec<(String, String)> {
    let mut h = vec![
        ("authorization".to_string(), format!("Bearer {}", sess.handoff.access_token)),
        ("accept".to_string(), "*/*".to_string()),
        ("referer".to_string(), format!("{CHAT_ORIGIN}/")),
        ("oai-device-id".to_string(), sess.device_id.clone()),
        ("oai-session-id".to_string(), session_id.to_string()),
        ("oai-client-version".to_string(), sess.client_version.clone()),
        ("oai-language".to_string(), sess.builder.primary_language().to_string()),
        ("x-openai-target-path".to_string(), path.to_string()),
        ("x-openai-target-route".to_string(), path.to_string()),
    ];
    if let Some(build) = sess.client_build.as_ref() {
        h.push(("oai-client-build-number".to_string(), build.clone()));
    }
    if with_json {
        h.push(("content-type".to_string(), "application/json".to_string()));
        h.push(("origin".to_string(), CHAT_ORIGIN.to_string()));
    }
    // 严格对齐参考实现：eligibility 不带 chatgpt-account-id；begin/verify 携带。
    if !sess.account_id.trim().is_empty() && path != ELIGIBILITY_PATH {
        h.push(("chatgpt-account-id".to_string(), sess.account_id.trim().to_string()));
    }
    // `fresh_web_login` 固定的是账号持久档案；Accept-Language 用完整多语言列表，
    // `oai-language` 用同一主语言标签，并显式带 CORS/XHR 与同 UA client hints。
    // wreq 默认头已关闭，不再有偷偷补进来的 en-US 或 macOS platform。
    sess.builder.xhr_wire_headers(h)
}

async fn call_eligibility(sess: &WebLoginSession, session_id: &str) -> Result<EligibilityInfo, (String, String)> {
    let spec = RequestSpec::get("email_rebind.eligibility", format!("{CHAT_ORIGIN}{ELIGIBILITY_PATH}"))
        .with_headers(change_email_headers(sess, session_id, ELIGIBILITY_PATH, false));
    let resp = sess
        .http
        .execute(&spec)
        .await
        .map_err(|e| ("eligibility_transport_failed".into(), format!("eligibility 传输失败: {e:#}")))?;
    parse_eligibility_response(resp.status, http::body_string(&resp))
}

async fn call_begin(sess: &WebLoginSession, session_id: &str, new_email: &str) -> Result<(), (String, String)> {
    let spec = RequestSpec::post_json(
        "email_rebind.begin",
        format!("{CHAT_ORIGIN}{BEGIN_PATH}"),
        Some(change_email_headers(sess, session_id, BEGIN_PATH, true)),
        Some(json!({ "email": new_email.trim() })),
    );
    let resp = sess
        .http
        .execute(&spec)
        .await
        .map_err(|e| ("begin_transport_failed".into(), format!("begin 传输失败: {e:#}")))?;
    if resp.status == 200 {
        return Ok(());
    }
    Err(classify_begin_error(resp.status, http::body_string(&resp)))
}

enum VerifyCallOutcome {
    Ok,
    TransportUncertain(String),
    Rejected(String),
}

async fn call_verify(sess: &WebLoginSession, session_id: &str, new_email: &str, code: &str) -> VerifyCallOutcome {
    let spec = RequestSpec::post_json(
        "email_rebind.verify",
        format!("{CHAT_ORIGIN}{VERIFY_PATH}"),
        Some(change_email_headers(sess, session_id, VERIFY_PATH, true)),
        Some(json!({ "email": new_email.trim(), "code": code.trim() })),
    );
    match sess.http.execute(&spec).await {
        Ok(resp) if resp.status == 200 => VerifyCallOutcome::Ok,
        Ok(resp) => {
            let snippet: String = http::body_string(&resp).trim().chars().take(360).collect();
            VerifyCallOutcome::Rejected(format!("verify HTTP {}: {snippet}", resp.status))
        }
        Err(err) => VerifyCallOutcome::TransportUncertain(format!("verify 传输异常（远端结果待确认）: {err:#}")),
    }
}

/// 当 `begin` 返回 `recent/reauth/401/403` 时，按参考实现执行同会话 `password/verify + mfa/verify`
/// 刷新认证时间并重拉 `/api/auth/session`；若同会话重认证不可用，则重建一次全新 Web 登录兜底。
async fn reauth_before_begin(
    sess: &mut WebLoginSession,
    rc: &RegisterConfig,
    account: &Account,
    meta: &AccountMeta,
) -> Result<()> {
    let in_place = async {
        let st = sess
            .source
            .token_async(codex::FLOW_PASSWORD_VERIFY, &sess.device_id)
            .await?;
        let pwd_resp = sess
            .http
            .execute(&sess.builder.login_password_verify(&account.password, &st))
            .await
            .context("reauth password/verify 传输失败")?;
        if pwd_resp.status != 200 {
            bail!("reauth password/verify HTTP {}", pwd_resp.status);
        }
        let body = http::body_string(&pwd_resp);
        let val = serde_json::from_str::<JsonValue>(body).ok();
        let next = codex::response_next_url(val.as_ref(), &pwd_resp);
        let cookie_hdr = sess.http.cookie_header_for(auth::AUTH_BASE);
        let factor_id = codex::extract_totp_factor_id(val.as_ref(), &next, &cookie_hdr)
            .or_else(|| (!sess.factor_id.is_empty()).then(|| sess.factor_id.clone()))
            .context("reauth 后缺少 TOTP factor_id")?;
        let _ = sess
            .http
            .execute(&codex::mfa_issue_spec(&sess.builder, &factor_id, auth::PAGE_MFA_CHALLENGE))
            .await;
        let (code, _) = twofa::fresh_totp_code(&account.totp_secret).await?;
        let st_mfa = sess.source.token_async(codex::FLOW_MFA_VERIFY, &sess.device_id).await?;
        let mfa_resp = sess
            .http
            .execute(&codex::mfa_verify_spec(
                &sess.builder,
                &factor_id,
                &code,
                &st_mfa,
                auth::PAGE_MFA_CHALLENGE,
            ))
            .await
            .context("reauth mfa/verify 传输失败")?;
        if mfa_resp.status != 200 {
            bail!("reauth mfa/verify HTTP {}", mfa_resp.status);
        }
        let sess_resp = sess.http.execute(&sess.builder.chat_session()).await?;
        if let Ok(parsed) = auth::parse_chat_session(&sess_resp.body) {
            if !parsed.access_token.is_empty() {
                sess.handoff.access_token = parsed.access_token;
            }
            if !parsed.session_token.is_empty() {
                sess.handoff.session_token = parsed.session_token;
            }
        }
        sess.cookie_header = sess.http.cookie_header_for(auth::CHATGPT_BASE);
        sess.factor_id = factor_id;
        Ok::<(), anyhow::Error>(())
    }
    .await;

    if in_place.is_ok() {
        return Ok(());
    }
    warn!("[email_rebind] 原会话 password_reauth 未通过，重建新 Web 会话重试: {:?}", in_place.err());
    let mut fresh_rc = rc.clone();
    fresh_rc.proxy_sid_seed = format!("{}:reauth", rc.proxy_sid_seed);
    *sess = rebind::fresh_web_login(&fresh_rc, account, meta).await?;
    Ok(())
}

/// 按需导出 `login_bundle`（仅 CLI 显式指定 `--export-bundle DIR` 时调用）。
pub(crate) fn write_login_bundle(sess: &WebLoginSession, new_email: &str, out_dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("创建 bundle 目录失败: {}", out_dir.display()))?;
    let email = if !sess.handoff.session_email.is_empty() {
        sess.handoff.session_email.as_str()
    } else {
        new_email
    };
    let token = sess.handoff.session_token.trim();
    let chunks = split_session_cookie_chunks(token, 3500);
    let chunk_names: Option<Vec<String>> = if chunks.len() > 1 {
        Some((0..chunks.len()).map(|i| format!("__Secure-next-auth.session-token.{i}")).collect())
    } else {
        None
    };
    let cookie_header = if let Some(names) = &chunk_names {
        names
            .iter()
            .zip(chunks.iter())
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    } else if !token.is_empty() {
        format!("__Secure-next-auth.session-token={token}")
    } else {
        sess.cookie_header.clone()
    };
    let auth_session: JsonValue = serde_json::from_str(&sess.handoff.session_json).unwrap_or(JsonValue::Null);
    let bundle = json!({
        "exported_at": store::now_ts(),
        "email": email,
        "user_id": sess.handoff.user_id,
        "session_cookie_name": "__Secure-next-auth.session-token",
        "session_token": token,
        "session_token_chunks": if chunks.len() > 1 { json!((0..chunks.len()).collect::<Vec<_>>()) } else { JsonValue::Null },
        "access_token": sess.handoff.access_token,
        "expires": sess.handoff.session_expires,
        "auth_session_ok": !auth_session.is_null(),
        "rebind_email": new_email,
        "login_method": "password+2fa",
        "device_id": sess.device_id,
        "account_id": sess.account_id,
        "cookie": {
            "name": "__Secure-next-auth.session-token",
            "value": token,
            "domain": ".chatgpt.com",
            "path": "/",
            "secure": true,
            "httpOnly": true,
            "sameSite": "Lax",
            "chunked": chunk_names.is_some(),
            "chunk_names": chunk_names,
        },
        "auth_session": auth_session,
        "inject_hint": {
            "cookie_header": cookie_header,
            "domain": ".chatgpt.com",
            "url": "https://chatgpt.com/",
        }
    });
    let safe_name: String = email
        .replace('@', "_at_")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .take(80)
        .collect();
    let path = out_dir.join(format!("login_bundle_{safe_name}.json"));
    std::fs::write(&path, serde_json::to_string_pretty(&bundle)? + "\n")
        .with_context(|| format!("写入 login_bundle 失败: {}", path.display()))?;
    Ok(path)
}

fn build_mail_http(cfg: &RegisterConfig) -> Result<Arc<http::Client>> {
    let mail_proxy = cfg
        .mailbox_proxy
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| crate::env_compat::var_trimmed("MAILBOX_PROXY"));
    let c = http::Client::build_with_timeout(
        &cfg.user_agent,
        mail_proxy.as_deref(),
        http::RetryPolicy { max_attempts: 2, base_delay_ms: 300, retry_on_429: true },
        None,
        http::DEFAULT_TIMEOUT_SECS,
    )
    .context("构建新邮箱收信 HTTP 客户端失败")?;
    Ok(Arc::new(c))
}

fn stage(rep: Option<&TaskReporter>, name: &str, status: &str) {
    if let Some(r) = rep {
        r.stage(name, status);
    }
}

/// 单账号执行纯协议邮箱换绑（固定从 `email_pool` 按分组领取可用邮箱，不浪费新邮箱）。
pub async fn rebind_email_one_account(
    base_cfg: &RegisterConfig,
    account_id: i64,
    opts: &EmailRebindOptions,
    run_id: &str,
    reporter: Option<&TaskReporter>,
) -> EmailRebindOutcome {
    let (account, meta) = {
        let Ok(store) = Store::open(&base_cfg.db_path) else {
            return EmailRebindOutcome {
                account_id,
                error_code: "db_open_failed".into(),
                error: "打开数据库失败".into(),
                ..Default::default()
            };
        };
        let _ = store.init();
        let Ok(Some((_id, acc))) = store.get_account_with_id(account_id) else {
            return EmailRebindOutcome {
                account_id,
                error_code: "account_not_found".into(),
                error: "账号不存在".into(),
                ..Default::default()
            };
        };
        let meta = store.get_account_meta(&acc.email).ok().flatten().unwrap_or_default();
        (acc, meta)
    };

    let mut out = EmailRebindOutcome {
        account_id,
        old_email: account.email.clone(),
        next_action: "none".to_string(),
        ..Default::default()
    };

    // 0) 本地资格门槛校验（不触碰网络与邮箱池）
    let mut resume_relogin_only = false;
    match check_local_eligibility(&account, &meta, opts.only_unrebound) {
        Ok(Some("already_rebound")) => {
            out.ok = true;
            out.skipped = "already_rebound".into();
            out.new_email = account.email.clone();
            return out;
        }
        Ok(Some("relogin_pending")) => {
            resume_relogin_only = true;
            out.old_email = if meta.prev_email.is_empty() { account.email.clone() } else { meta.prev_email.clone() };
            out.new_email = account.email.clone();
            out.rebound = true;
        }
        Ok(_) => {}
        Err((code, msg)) => {
            out.error_code = code.into();
            out.error = msg;
            out.skipped = "ineligible_account".into();
            return out;
        }
    }

    let mut rc = base_cfg.clone();
    rc.account_index = account_id.max(0) as usize;
    rc.proxy_sid_seed = format!("{run_id}:em:{account_id}");

    let mut target_email = account.email.clone();
    let mut target_meta = meta.clone();

    if !resume_relogin_only {
        // 1) 旧邮箱纯协议登录
        stage(reporter, "rebind_email_login", "running");
        let mut sess = match rebind::fresh_web_login(&rc, &account, &meta).await {
            Ok(s) => s,
            Err(err) => {
                out.error_code = "login_failed".into();
                out.error = format!("{err:#}").chars().take(240).collect();
                if let Ok(s) = Store::open(&base_cfg.db_path) {
                    let _ = s.set_email_rebind_status(account_id, "failed", false);
                }
                return out;
            }
        };

        // 2) 上游 eligibility 检查（先检资格，再扣邮箱池）
        stage(reporter, "rebind_email_eligibility", "running");
        let mut session_id = uuid::Uuid::new_v4().to_string();
        match call_eligibility(&sess, &session_id).await {
            Ok(elig) => {
                out.eligibility_type = elig.eligibility_type;
                info!(
                    "[email_rebind] id={account_id} eligibility ok (type={})",
                    if out.eligibility_type.is_empty() { "-" } else { &out.eligibility_type }
                );
            }
            Err((code, msg)) => {
                out.error_code = code.clone();
                out.error = msg;
                if code == "not_eligible" {
                    out.skipped = "not_eligible".into();
                    if let Ok(s) = Store::open(&base_cfg.db_path) {
                        let _ = s.set_email_rebind_status(account_id, "not_eligible", false);
                    }
                } else if let Ok(s) = Store::open(&base_cfg.db_path) {
                    let _ = s.set_email_rebind_status(account_id, "failed", false);
                }
                return out;
            }
        }

        // 3) 通过 eligibility 后，按来源获取新邮箱（动态 Cloudflare Temp 建箱持久化，或从 email_pool 原子领取）
        let claimed = if opts
            .email_source
            .trim()
            .eq_ignore_ascii_case(cloudflare_temp::PROVIDER_ID)
        {
            let cf_cfg = match cloudflare_temp::load_config_for_provider(
                &base_cfg.db_path,
                (!opts.provider_id.trim().is_empty()).then_some(opts.provider_id.trim()),
            ) {
                Ok(c) => c,
                Err(err) => {
                    out.error_code = "provider_config_invalid".into();
                    out.error = format!("Cloudflare Temp 通道不可用: {err:#}");
                    return out;
                }
            };
            let cf_http = match cloudflare_temp::build_http(
                &cf_cfg,
                &base_cfg.user_agent,
                base_cfg.sms_proxy.as_deref(),
                base_cfg.mailbox_proxy.as_deref(),
            ) {
                Ok(c) => c,
                Err(err) => {
                    out.error_code = "mail_http_failed".into();
                    out.error = format!("{err:#}");
                    return out;
                }
            };
            let group_opt = (!opts.pool_group.trim().is_empty()).then_some(opts.pool_group.trim());
            match cloudflare_temp::acquire_and_persist_pool_row(
                &cf_http,
                &cf_cfg,
                &base_cfg.db_path,
                group_opt,
            )
            .await
            {
                Ok(row) => row,
                Err(err) => {
                    out.error_code = "mailbox_create_failed".into();
                    out.error = format!("创建 Cloudflare Temp 新邮箱失败: {err:#}");
                    return out;
                }
            }
        } else {
            let Ok(store) = Store::open(&base_cfg.db_path) else {
                out.error_code = "db_open_failed".into();
                out.error = "打开数据库领取新邮箱失败".into();
                return out;
            };
            let _ = store.init();
            let group_opt = (!opts.pool_group.trim().is_empty()).then_some(opts.pool_group.trim());
            match store.claim_next_email_pool_in_group(group_opt, store::now_ts()) {
                Ok(Some(row)) => row,
                Ok(None) => {
                    out.error_code = "pool_exhausted".into();
                    out.error = if let Some(g) = group_opt {
                        format!("邮箱池分组「{g}」已无可用邮箱（需状态为 available 且具备 URL/Graph/IMAP 取码凭证）")
                    } else {
                        "邮箱池已无可用邮箱（请先在邮箱池导入可用 URL/Graph/IMAP 邮箱）".into()
                    };
                    return out;
                }
                Err(err) => {
                    out.error_code = "db_open_failed".into();
                    out.error = format!("领取邮箱池失败: {err:#}");
                    return out;
                }
            }
        };

        let new_email = claimed.email.trim().to_string();
        let new_mail_kind = claimed.mailbox_kind.trim().to_string();
        let new_mail_ref = claimed.mailbox_ref.trim().to_string();
        let new_mail_src = MailboxSource::from_account(&new_mail_kind, &new_mail_ref);
        if new_mail_src.is_none() {
            if let Ok(s) = Store::open(&base_cfg.db_path) {
                let _ = s.mark_email_pool_failed(&new_email, "取码凭证格式无效", store::now_ts());
            }
            out.error_code = "mailbox_invalid".into();
            out.error = "领出的新邮箱缺少有效 URL/Graph/IMAP 取码凭证".into();
            return out;
        }
        out.new_email = new_email.clone();

        // 4) POST change_email/begin（若遇 401/403/reauth 自动重认证重试一次）
        stage(reporter, "rebind_email_begin", "running");
        let begin_res = match call_begin(&sess, &session_id, &new_email).await {
            Ok(()) => Ok(()),
            Err((code, _msg)) if code == "reauth_required" => {
                info!("[email_rebind] id={account_id} begin 要求近期重认证，执行 password+MFA 重试");
                match reauth_before_begin(&mut sess, &rc, &account, &meta).await {
                    Ok(()) => {
                        session_id = uuid::Uuid::new_v4().to_string();
                        call_begin(&sess, &session_id, &new_email).await
                    }
                    Err(e) => Err(("reauth_failed".into(), format!("begin 前重认证失败: {e:#}"))),
                }
            }
            Err(e) => Err(e),
        };
        if let Err((code, msg)) = begin_res {
            // begin 未成功时释放刚租出的邮箱回 available，做到零浪费
            if let Ok(s) = Store::open(&base_cfg.db_path) {
                let _ = s.release_email_pool_lease(&new_email, store::now_ts());
                let _ = s.set_email_rebind_status(account_id, "failed", false);
            }
            out.error_code = code;
            out.error = msg.chars().take(240).collect();
            return out;
        }

        // begin 成功后立刻记录待换绑新邮箱，防止后续异常失联
        if let Ok(s) = Store::open(&base_cfg.db_path) {
            let _ = s.save_pending_new_email(account_id, &new_email);
        }

        // 5) 轮询新邮箱 6 位验证码
        stage(reporter, "rebind_email_wait_otp", "waiting_io");
        let mail_http = match build_mail_http(base_cfg) {
            Ok(c) => c,
            Err(err) => {
                if let Ok(s) = Store::open(&base_cfg.db_path) {
                    let _ = s.release_email_pool_lease(&new_email, store::now_ts());
                    let _ = s.set_email_rebind_status(account_id, "failed", true);
                }
                out.error_code = "mail_http_failed".into();
                out.error = format!("{err:#}");
                return out;
            }
        };
        let wait_secs = opts.mail_timeout_secs.clamp(20, 300);
        let code = match mailbox::poll_otp_with_db(
            &mail_http,
            &new_mail_src,
            &base_cfg.db_path,
            &base_cfg.user_agent,
            base_cfg.sms_proxy.as_deref(),
            base_cfg.mailbox_proxy.as_deref(),
            &new_email,
            wait_secs,
            3,
            &[],
        )
        .await
        {
            Ok(c) => c,
            Err(err) => {
                // 收件超时说明该新邮箱可能收信异常，标 failed 防批量死循环反复抽中同一坏邮箱
                if let Ok(s) = Store::open(&base_cfg.db_path) {
                    let _ = s.mark_email_pool_failed(&new_email, "换绑收码超时", store::now_ts());
                    let _ = s.set_email_rebind_status(account_id, "failed", true);
                }
                out.error_code = "mail_timeout".into();
                out.error = format!("等待新邮箱验证码失败: {err:#}").chars().take(240).collect();
                return out;
            }
        };

        // 6) 提交 verify 完成远端换绑
        stage(reporter, "rebind_email_verify", "running");
        match call_verify(&sess, &session_id, &new_email, &code).await {
            VerifyCallOutcome::Ok => {
                let now = store::now_ts();
                let next_status = if opts.relogin_verify { "relogin_pending" } else { "rebound" };
                if let Ok(s) = Store::open(&base_cfg.db_path) {
                    if let Err(err) = s.commit_rebound_email(
                        account_id,
                        &account.email,
                        &new_email,
                        &new_mail_kind,
                        &new_mail_ref,
                        "",
                        "",
                        next_status,
                        now,
                    ) {
                        out.error_code = "db_commit_failed".into();
                        out.error = format!("远端已换绑但本地事务提交失败: {err:#}");
                        return out;
                    }
                }
                out.rebound = true;
                target_email = new_email.clone();
                target_meta.mailbox_kind = new_mail_kind;
                target_meta.mailbox_ref = new_mail_ref;
                info!("[email_rebind] id={account_id} verify 成功，已原子切换数据库邮箱");
            }
            VerifyCallOutcome::Rejected(msg) => {
                if let Ok(s) = Store::open(&base_cfg.db_path) {
                    let _ = s.set_email_rebind_status(account_id, "failed", true);
                    let _ = s.release_email_pool_lease(&new_email, store::now_ts());
                }
                out.error_code = "verify_failed".into();
                out.error = msg.chars().take(240).collect();
                return out;
            }
            VerifyCallOutcome::TransportUncertain(msg) => {
                // 传输异常导致结果未决：尝试用新邮箱直接登录探针确认远端到底切没切
                warn!("[email_rebind] id={account_id} {msg}，改用新邮箱登录探针确认远端状态");
                let mut probe_acc = account.clone();
                probe_acc.email = new_email.clone();
                let mut probe_meta = meta.clone();
                probe_meta.mailbox_kind = new_mail_kind.clone();
                probe_meta.mailbox_ref = new_mail_ref.clone();
                let mut probe_rc = rc.clone();
                probe_rc.proxy_sid_seed = format!("{run_id}:em:{account_id}:probe");
                match rebind::fresh_web_login(&probe_rc, &probe_acc, &probe_meta).await {
                    Ok(probe_sess)
                        if probe_sess.handoff.session_email.is_empty()
                            || probe_sess.handoff.session_email.eq_ignore_ascii_case(&new_email) =>
                    {
                        let now = store::now_ts();
                        if let Ok(s) = Store::open(&base_cfg.db_path) {
                            let _ = s.commit_rebound_email(
                                account_id,
                                &account.email,
                                &new_email,
                                &new_mail_kind,
                                &new_mail_ref,
                                &probe_sess.handoff.access_token,
                                &probe_sess.cookie_header,
                                "rebound",
                                now,
                            );
                        }
                        out.rebound = true;
                        out.relogin_ok = true;
                        out.session_email = probe_sess.handoff.session_email.clone();
                        target_email = new_email.clone();
                        if let Some(dir) = opts.export_bundle_dir.as_deref() {
                            if let Ok(p) = write_login_bundle(&probe_sess, &new_email, dir) {
                                out.bundle_path = p.display().to_string();
                            }
                        }
                        // 已完成重登验收，直接进入后续 OAuth 核验
                        out.ok = true;
                        if opts.verify_oauth {
                            run_post_rebind_oauth_check(base_cfg, account_id, &target_email, run_id, &mut out).await;
                        }
                        return out;
                    }
                    _ => {
                        // 无法确认：保留 pending_new_email 供人工核查，不覆盖旧邮箱
                        out.error_code = "verify_uncertain".into();
                        out.error = format!("{msg}（已保留 pending_new_email，请核实后重试）").chars().take(240).collect();
                        return out;
                    }
                }
            }
        }
    }

    // 7) 新邮箱 + 原密码 + 原 TOTP 重登核验并写回新 Web AT / Cookies
    if opts.relogin_verify || resume_relogin_only {
        stage(reporter, "rebind_email_relogin", "running");
        let mut new_acc = account.clone();
        new_acc.email = target_email.clone();
        let mut relogin_rc = rc.clone();
        relogin_rc.proxy_sid_seed = format!("{run_id}:em:{account_id}:relogin");
        match rebind::fresh_web_login(&relogin_rc, &new_acc, &target_meta).await {
            Ok(sess2) => {
                let sess_email = sess2.handoff.session_email.clone();
                if !sess_email.is_empty() && !sess_email.eq_ignore_ascii_case(&target_email) {
                    out.error_code = "relogin_failed".into();
                    out.error = format!("重登后 session email 不匹配（期望与新邮箱一致）");
                    return out;
                }
                if let Ok(s) = Store::open(&base_cfg.db_path) {
                    let _ = s.finish_email_rebind_relogin(
                        account_id,
                        &sess2.handoff.access_token,
                        &sess2.cookie_header,
                        store::now_ts(),
                    );
                }
                out.relogin_ok = true;
                out.session_email = if sess_email.is_empty() { target_email.clone() } else { sess_email };
                if let Some(dir) = opts.export_bundle_dir.as_deref() {
                    if let Ok(p) = write_login_bundle(&sess2, &target_email, dir) {
                        out.bundle_path = p.display().to_string();
                    }
                }
            }
            Err(err) => {
                // 注意：DB 已经原子切到新邮箱并标 relogin_pending，后续重试可直接续跑重登，不消耗新邮箱！
                out.error_code = "relogin_failed".into();
                out.error = format!("换绑已提交但新邮箱重登失败（可重试续跑重登）: {err:#}")
                    .chars()
                    .take(240)
                    .collect();
                return out;
            }
        }
    }

    out.ok = true;

    // 8) 可选：实测并刷新原 Codex OAuth 状态（确定换绑邮箱后原 OAuth 是否仍有效）
    if opts.verify_oauth {
        run_post_rebind_oauth_check(base_cfg, account_id, &target_email, run_id, &mut out).await;
    }

    info!(
        "[email_rebind] id={account_id} 完成 rebound={} relogin={} oauth={} next={}",
        out.rebound, out.relogin_ok, out.oauth_state, out.next_action
    );
    out
}

async fn run_post_rebind_oauth_check(
    base_cfg: &RegisterConfig,
    account_id: i64,
    new_email: &str,
    run_id: &str,
    out: &mut EmailRebindOutcome,
) {
    let binding = Store::open(&base_cfg.db_path)
        .ok()
        .and_then(|s| {
            let _ = s.init();
            s.get_phone_binding(new_email).ok().flatten()
        });
    let (st, refreshed, detail, next_act) = rebind::verify_or_refresh_oauth(
        base_cfg,
        account_id,
        new_email,
        binding,
        false,
        run_id,
    )
    .await;
    let now = store::now_ts();
    if let Ok(s) = Store::open(&base_cfg.db_path) {
        let _ = s.init();
        let _ = s.update_oauth_check_status(account_id, &st, now);
        if st == "invalid" {
            let _ = s.mark_phone_binding_oauth_expired(new_email, now);
        }
    }
    out.oauth_state = st;
    out.oauth_refreshed = refreshed;
    out.oauth_detail = detail;
    out.next_action = next_act;
}

#[cfg(test)]
mod client_metadata_tests {
    use super::*;

    #[test]
    fn oai_client_metadata_prefers_real_ssr_values_and_omits_stale_default_build() {
        let env_version = crate::env_compat::var_trimmed("OAI_CLIENT_VERSION");
        let want_version = env_version
            .clone()
            .unwrap_or_else(|| "prod-72231cc5cd0d997c2973833bfa216be29f2e1bab".to_string());
        assert_eq!(client_version_for_metadata(Some("prod-72231cc5cd0d997c2973833bfa216be29f2e1bab")), want_version);
        if env_version.is_none() {
            assert_eq!(client_version_for_metadata(None), DEFAULT_CLIENT_VERSION);
        }

        let env_build = crate::env_compat::var_trimmed("OAI_CLIENT_BUILD");
        if let Some(build) = env_build {
            assert_eq!(client_build_for_metadata(None), Some(build));
        } else {
            assert_eq!(client_build_for_metadata(Some("9723596")), Some("9723596".to_string()));
            assert_eq!(client_build_for_metadata(None), None, "当前 SSR 无 data-seq 时不发旧固定值");
        }
    }
}

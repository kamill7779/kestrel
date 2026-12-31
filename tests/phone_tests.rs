//! 手机绑定 / Codex OAuth / 接码供应商 / 手机成品导出的离线单测（全部不联网）。

use base64::Engine as _;
use kestrel::flow::auth::{self, AuthRequestBuilder};
use kestrel::flow::codex::{self, AccountCreds, CodexStage, OAuthTokens, Pkce};
use kestrel::flow::http::{self, Method};
use kestrel::flow::sms::{self, SmsActivateVendor, SmsConfig, SmsPoll, SmsVendor};
use kestrel::flow::store::{self, Account, PhoneAccount, PhoneBinding, Store};
use kestrel::flow::{twofa, SentinelToken};
use serde_json::Value as JsonValue;
use std::collections::HashMap;
use std::path::PathBuf;

fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |key: &str| map.get(key).cloned()
}

const TEST_KEY: &str = "test-secret-key-123";

// ─────────────────────────── PKCE / OAuth 请求 ───────────────────────────

#[test]
fn pkce_matches_rfc7636_vector_and_auth_url_shape() {
    let pkce = codex::pkce_from_parts("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "state-abc");
    assert_eq!(pkce.challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    assert_eq!(pkce.redirect_uri, "http://localhost:1455/auth/callback");
    assert_eq!(pkce.state, "state-abc");
    assert!(pkce.auth_url.starts_with("https://auth.openai.com/oauth/authorize?"));
    assert!(pkce.auth_url.contains("client_id=app_EMoamEEZ73f0CkXaXp7hrann"));
    assert!(pkce.auth_url.contains("response_type=code"));
    assert!(pkce.auth_url.contains("redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback"));
    assert!(pkce.auth_url.contains("scope=openid+profile+email+offline_access"));
    assert_eq!(auth::query_first(&pkce.auth_url, &["scope"]), "openid profile email offline_access");
    assert!(pkce.auth_url.contains("state=state-abc"));
    assert!(pkce.auth_url.contains("code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    assert!(pkce.auth_url.contains("code_challenge_method=S256"));
    assert!(pkce.auth_url.contains("id_token_add_organizations=true"));
    assert!(pkce.auth_url.contains("codex_cli_simplified_flow=true"));
    assert!(!pkce.auth_url.contains("code_verifier"), "verifier 只能出现在换 token 的表单里");

    let a = Pkce::generate();
    let b = Pkce::generate();
    assert_ne!(a.verifier, b.verifier);
    assert_ne!(a.state, b.state);
    assert_eq!(a.verifier.len(), 86, "64 random bytes base64url 无 padding");
    assert_eq!(a.state.len(), 22, "16 random bytes base64url 无 padding");
    assert_eq!(a.challenge.len(), 43, "SHA-256 base64url 无 padding");
}

#[test]
fn codex_auth_request_shapes_match_reference_protocol() {
    let builder = AuthRequestBuilder::new("UA/1.0", "en-US", "did-1");
    let st = SentinelToken { token: "sentinel-tok".into(), so_token: Some("so-tok".into()) };

    let cont = codex::authorize_continue_spec(&builder, "user@example.invalid", &st, "https://auth.openai.com/log-in");
    assert_eq!(cont.method, Method::Post);
    assert_eq!(cont.url, auth::EP_AUTHORIZE_CONTINUE);
    let body = cont.body.as_ref().unwrap();
    assert_eq!(body["username"]["value"], "user@example.invalid");
    assert_eq!(body["username"]["kind"], "email");
    assert!(body.get("screen_hint").is_none(), "Codex OAuth 的 continue 只提交邮箱");
    assert_eq!(cont.header("openai-sentinel-token"), Some("sentinel-tok"));
    assert_eq!(cont.header("openai-sentinel-so-token"), Some("so-tok"));
    assert_eq!(cont.header("content-type"), Some("application/json"));
    assert_eq!(cont.header("origin"), Some("https://auth.openai.com"));

    let pwd = codex::password_verify_spec(&builder, "P@ssw0rd", &st, auth::PAGE_LOG_IN_PASSWORD);
    assert_eq!(pwd.url, auth::EP_PASSWORD_VERIFY);
    assert_eq!(pwd.body.as_ref().unwrap(), &serde_json::json!({"password":"P@ssw0rd"}));
    assert_eq!(pwd.header("openai-sentinel-token"), Some("sentinel-tok"));

    let issue = codex::mfa_issue_spec(&builder, "factor-1", auth::PAGE_MFA_CHALLENGE);
    assert_eq!(issue.url, codex::EP_MFA_ISSUE_CHALLENGE);
    let ib = issue.body.as_ref().unwrap();
    assert_eq!(ib["type"], "totp");
    assert_eq!(ib["id"], "factor-1");
    assert_eq!(ib["force_fresh_challenge"], false);
    assert_eq!(issue.header("openai-sentinel-token"), None, "issue_challenge 不附 sentinel");

    let mfa = codex::mfa_verify_spec(&builder, "factor-1", "123456", &st, auth::PAGE_MFA_CHALLENGE);
    assert_eq!(mfa.url, auth::EP_MFA_VERIFY);
    let mb = mfa.body.as_ref().unwrap();
    assert_eq!(mb["type"], "totp");
    assert_eq!(mb["id"], "factor-1");
    assert_eq!(mb["code"], "123456");
    assert_eq!(mfa.header("openai-sentinel-token"), Some("sentinel-tok"));

    let send = codex::add_phone_send_spec(&builder, "+233501234567", &st, codex::PAGE_ADD_PHONE);
    assert_eq!(send.url, codex::EP_ADD_PHONE_SEND);
    assert_eq!(send.body.as_ref().unwrap(), &serde_json::json!({"phone_number":"+233501234567"}));
    assert_eq!(send.header("referer"), Some(codex::PAGE_ADD_PHONE));
    assert_eq!(send.header("openai-sentinel-token"), Some("sentinel-tok"));
    assert_eq!(send.header("openai-sentinel-so-token"), Some("so-tok"));

    let validate = codex::phone_otp_validate_spec(&builder, "654321", &st, codex::PAGE_PHONE_VERIFICATION);
    assert_eq!(validate.url, codex::EP_PHONE_OTP_VALIDATE);
    assert_eq!(validate.body.as_ref().unwrap(), &serde_json::json!({"code":"654321"}));
    assert_eq!(validate.header("referer"), Some(codex::PAGE_PHONE_VERIFICATION));

    let ws = codex::workspace_select_spec(&builder, "ws-1", &st, "https://auth.openai.com/workspace");
    assert_eq!(ws.url, auth::EP_WORKSPACE_SELECT);
    assert_eq!(ws.body.as_ref().unwrap(), &serde_json::json!({"workspace_id":"ws-1"}));

    // 未提供 so 时不应出现空 header
    let only_tok = SentinelToken { token: "t".into(), so_token: None };
    let send2 = codex::add_phone_send_spec(&builder, "+1", &only_tok, codex::PAGE_ADD_PHONE);
    assert_eq!(send2.header("openai-sentinel-so-token"), None);
}

#[test]
fn pkce_token_exchange_is_form_post_with_verifier() {
    let pkce = codex::pkce_from_parts("verifier+/=test", "state-1");
    let spec = codex::oauth_token_exchange_spec(&pkce, "code-a/b+c");
    assert_eq!(spec.method, Method::Post);
    assert_eq!(spec.url, codex::EP_OAUTH_TOKEN);
    assert_eq!(spec.header("content-type"), Some("application/x-www-form-urlencoded"));
    assert_eq!(spec.header("accept"), Some("application/json"));
    let form = spec.raw().unwrap();
    let pairs: HashMap<&str, &str> = form.split('&').filter_map(|p| p.split_once('=')).collect();
    assert_eq!(pairs["grant_type"], "authorization_code");
    assert_eq!(pairs["client_id"], codex::CODEX_CLIENT_ID);
    assert_eq!(pairs["redirect_uri"], "http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback");
    assert_eq!(pairs["code"], "code-a%2Fb%2Bc");
    assert_eq!(pairs["code_verifier"], "verifier%2B%2F%3Dtest");
    assert!(!form.contains("client_secret"));
}

#[test]
fn oauth_token_response_parsing_and_expiry() {
    let body = r#"{"access_token":"oa-at","refresh_token":"oa-rt","id_token":"oa-id","token_type":"Bearer","scope":"openid profile","expires_in":3600}"#;
    let tokens = codex::parse_oauth_tokens(200, body).unwrap();
    assert_eq!(tokens.access_token, "oa-at");
    assert_eq!(tokens.refresh_token, "oa-rt");
    assert_eq!(tokens.id_token, "oa-id");
    assert_eq!(tokens.token_type, "Bearer");
    assert_eq!(tokens.expires_in, 3600);
    assert_eq!(tokens.expires_at(1_000), 4_600);
    assert_eq!(OAuthTokens::default().expires_at(1_000), 0);

    assert!(codex::parse_oauth_tokens(200, r#"{"access_token":"only-at"}"#).is_err());
    assert!(codex::parse_oauth_tokens(200, r#"{"refresh_token":"only-rt"}"#).is_err());
    assert!(codex::parse_oauth_tokens(401, r#"{"error":"invalid_grant"}"#).is_err());
    assert!(codex::parse_oauth_tokens(200, "not json").is_err());
    // expires_in 为字符串也兼容
    let alt = codex::parse_oauth_tokens(200, r#"{"access_token":"a","refresh_token":"r","expires_in":"900"}"#).unwrap();
    assert_eq!(alt.expires_in, 900);
}

#[test]
fn callback_state_and_next_url_extraction() {
    let cb = "http://localhost:1455/auth/callback?code=abc%2F123&state=state-abc";
    assert!(codex::has_callback_code(cb));
    assert_eq!(auth::query_first(cb, &["code"]), "abc/123");
    assert_eq!(auth::query_first(cb, &["state"]), "state-abc");
    assert!(!codex::has_callback_code("http://localhost:1455/auth/callback?code=abc"));
    assert!(!codex::has_callback_code("https://auth.openai.com/add-phone"));
    assert_eq!(
        codex::safe_url("https://auth.openai.com/add-phone?code=secret-state"),
        "https://auth.openai.com/add-phone"
    );

    let empty = http::HttpResponse::default();
    let v = serde_json::json!({"continue_url":"/add-phone"});
    assert_eq!(codex::response_next_url(Some(&v), &empty), "https://auth.openai.com/add-phone");
    let v = serde_json::json!({"page":{"type":"external_url","payload":{"url":"/log-in/password?x=1"}}});
    assert_eq!(codex::response_next_url(Some(&v), &empty), "https://auth.openai.com/log-in/password?x=1");
    let v = serde_json::json!({"page":{"type":"mfa_challenge","payload":{}}});
    let loc = http::HttpResponse { status: 200, headers: vec![("Location".into(), "/mfa-challenge/f-1".into())], body: String::new() };
    assert_eq!(codex::response_next_url(Some(&v), &loc), "https://auth.openai.com/mfa-challenge/f-1");
    assert_eq!(codex::response_next_url(None, &empty), "");
}

#[test]
fn totp_factor_id_found_in_array_cookie_or_challenge_url() {
    assert_eq!(codex::factor_id_from_challenge_url("https://auth.openai.com/mfa-challenge/factor-9?x=1").as_deref(), Some("factor-9"));
    assert_eq!(codex::factor_id_from_challenge_url("https://auth.openai.com/log-in/password"), None);

    let live_shape = serde_json::json!({
        "page": {"type": "mfa_challenge", "payload": {}},
        "oai-client-auth-session": {"mfa_factors": [{"factor_type": "totp", "id": "f-array"}]}
    });
    assert_eq!(codex::extract_totp_factor_id(Some(&live_shape), "", "").as_deref(), Some("f-array"));

    // 从 JWT-like cookie 的第一段 base64url JSON 读取
    let payload = serde_json::json!({"mfa_challenge_factors":[{"type":"totp","id":"f-cookie"}]});
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let cookie = format!("oai-did=xyz; oai-client-auth-session={enc}.fake-signature");
    assert_eq!(codex::extract_totp_factor_id(None, "", &cookie).as_deref(), Some("f-cookie"));
    // URL 里的 challenge id 也足够（响应体没有因子数组时）
    assert_eq!(
        codex::extract_totp_factor_id(Some(&serde_json::json!({"page":{"type":"mfa_challenge"}})), "/mfa-challenge/f-url", "").as_deref(),
        Some("f-url")
    );
    // 非 TOTP / 空数组不算
    let other = serde_json::json!({"factors":[{"type":"passkey","id":"k-1"}]});
    assert_eq!(codex::extract_totp_factor_id(Some(&other), "", ""), None);
    let empty = serde_json::json!({"factors":{"totp":[]}});
    assert_eq!(codex::extract_totp_factor_id(Some(&empty), "", ""), None);
}

#[test]
fn totp_code_is_current_rfc6238_and_changes_with_time() {
    // 复用 twofa 已知向量，确认手机流程用的就是同一套 TOTP（不是短信码生成器）
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(twofa::totp_at(secret, 59, 6, 30).unwrap(), "287082");
    let now = twofa::totp_now(secret).unwrap();
    assert_eq!(now.len(), 6);
    assert!(now.chars().all(|c| c.is_ascii_digit()));
    assert!(twofa::verify_totp(secret, &now).unwrap());
}

#[test]
fn phone_failure_classification_is_conservative() {
    for body in [
        r#"{"error":{"code":"fraud_guard","message":"blocked"}}"#,
        r#"{"error":{"code":"unsupported_phone_number"}}"#,
        r#"{"error":{"code":"invalid_phone_number"}}"#,
        r#"{"error":{"code":"phone_number_already_in_use"}}"#,
        r#"{"error":{"code":"phone_number_in_use","message":"Phone number already in use."}}"#,
        r#"{"error":{"code":"phone_recently_used"}}"#,
        r#"{"error":{"code":"phone_suspended","message":"This phone number is already linked to a suspended account."}}"#,
        r#"{"error":{"code":"verify_geo_block","message":"We've detected suspicious behavior from phone numbers similar to yours."}}"#,
        r#"{"error":{"code":"some_new_phone_policy"}}"#,
    ] {
        assert!(codex::failure_is_number_related(400, body), "{body}");
    }
    assert!(!codex::failure_is_number_related(401, r#"{"error":{"code":"invalid_sentinel"}}"#));
    assert!(!codex::failure_is_number_related(429, r#"{"error":{"code":"rate_limit_exceeded"}}"#));
    assert!(!codex::failure_is_number_related(400, r#"{"error":{"code":"rate_limit_exceeded","message":"You've made too many phone verification requests."}}"#), "业务体HTTP400里嵌套限流码也必须优先归因限流，不能当号码被拒");
    assert!(!codex::failure_is_number_related(0, "proxy timeout"));
    assert!(!codex::failure_is_number_related(400, r#"{"error":{"code":"invalid_sentinel"}}"#));
    assert!(!codex::failure_is_number_related(401, r#"{"error":{"code":"unauthorized"}}"#));
}

#[test]
fn apply_oauth_tokens_marks_binding_complete() {
    let mut binding = PhoneBinding::new("user@example.invalid");
    binding.phone_number = "+233501234567".into();
    binding.status = "validated".into();
    assert!(!binding.is_complete());
    let tokens = OAuthTokens {
        access_token: "oa-at".into(),
        refresh_token: "oa-rt".into(),
        id_token: "oa-id".into(),
        token_type: "Bearer".into(),
        scope: "openid profile email offline_access".into(),
        expires_in: 3600,
    };
    codex::apply_oauth_tokens(&mut binding, &tokens, 1_000);
    assert_eq!(binding.status, "oauth_complete");
    assert_eq!(binding.oauth_access_token, "oa-at");
    assert_eq!(binding.oauth_refresh_token, "oa-rt");
    assert_eq!(binding.oauth_id_token, "oa-id");
    assert_eq!(binding.oauth_expires_at, 4_600);
    assert_eq!(binding.oauth_updated_at, 1_000);
    assert!(binding.is_complete());

    let mut no_phone = PhoneBinding::new("x@example.invalid");
    codex::apply_oauth_tokens(&mut no_phone, &tokens, 1_000);
    assert!(!no_phone.is_complete(), "没有手机号不能算手机成品");
}

#[test]
fn account_creds_shape_and_stage_labels() {
    let creds = AccountCreds { email: "a@b".into(), password: "pw".into(), totp_secret: "S".into() };
    assert_eq!(creds.email, "a@b");
    assert_eq!(CodexStage::AddPhone.label(), "add_phone_required");
    assert_eq!(CodexStage::Completed.label(), "oauth_tokens_obtained");
    assert_eq!(CodexStage::EmailOtpRequired.label(), "email_otp_required");
    assert_eq!(CodexStage::Other("https://x/y".into()).label(), "other:https://x/y");
}

// ─────────────────────────── 接码供应商协议 ───────────────────────────

fn sms_cfg(pairs: &[(&str, &str)]) -> SmsConfig {
    SmsConfig::from_lookup(lookup_from(pairs)).unwrap()
}

#[test]
fn sms_config_defaults_and_provider_specific_keys() {
    let cfg = sms_cfg(&[]);
    assert_eq!(cfg.provider, "smsbower");
    assert_eq!(cfg.protocol, "sms_activate");
    assert_eq!(cfg.key_env, "SMSBOWER_API_KEY");
    assert_eq!(cfg.endpoint, "https://smsbower.page/stubs/handler_api.php");
    assert_eq!(cfg.service, "dr");
    assert_eq!(cfg.country, "38");
    assert_eq!(cfg.timeout_secs, 180);
    assert_eq!(cfg.poll_interval_secs, 5);
    assert_eq!(cfg.max_number_attempts, 5, "生产默认最多租号 5 次");
    assert_eq!(cfg.retry_delay_secs, 5);
    assert_eq!(cfg.max_sends_per_account, 60, "默认每账号本轮最多60次 add-phone/send，独立于租号预算");
    assert_eq!(cfg.rate_limit_cooldown_secs, 60, "默认限流冷却60s，有更长 Retry-After 则服从");
    assert_eq!(cfg.preferred_prefixes, vec!["25".to_string(), "21".to_string()], "默认优先 +25x / +21x");
    assert!(cfg.prefix_is_preferred("+250") && cfg.prefix_is_preferred("216") && cfg.prefix_is_preferred("+211"));
    assert!(!cfg.prefix_is_preferred("+234") && !cfg.prefix_is_preferred("+1") && !cfg.prefix_is_preferred("+20"));
    assert!(!cfg.country_is_auto());
    assert_eq!(cfg.explicit_country_list(), vec!["38".to_string()]);
    assert!(cfg.max_price.is_empty() && cfg.min_price.is_empty());
    assert!(cfg.api_key.is_empty());
    assert!(cfg.require_api_key().is_err());
    let err = format!("{:#}", cfg.require_api_key().unwrap_err());
    assert!(err.contains("SMSBOWER_API_KEY") && err.contains("SENTINEL_SMS_API_KEY"), "{err}");

    let cfg = sms_cfg(&[("SENTINEL_SMS_PROVIDER", "hero-sms"), ("HEROSMS_API_KEY", "hero-key")]);
    assert_eq!(cfg.provider, "herosms");
    assert_eq!(cfg.endpoint, "https://hero-sms.com/stubs/handler_api.php");
    assert_eq!(cfg.api_key, "hero-key");
    assert_eq!(cfg.key_env, "HEROSMS_API_KEY");

    let cfg = sms_cfg(&[("SENTINEL_SMS_PROVIDER", "GrizzlySMS"), ("SMS_API_KEY", "shared-key")]);
    assert_eq!(cfg.provider, "grizzly");
    assert_eq!(cfg.endpoint, "https://api.grizzlysms.com/stubs/handler_api.php");
    assert_eq!(cfg.api_key, "shared-key");

    let cfg = sms_cfg(&[
        ("SMS_PROVIDER", "smsbower"),
        ("SENTINEL_SMS_API_KEY", "explicit-key"),
        ("SMSBOWER_API_KEY", "vendor-key"),
    ]);
    assert_eq!(cfg.api_key, "explicit-key", "显式统一变量优先于供应商专用变量");
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("explicit-key"), "Debug 不得泄露 API Key: {dbg}");
    assert!(dbg.contains("<redacted>"));
}

#[test]
fn sms_config_overrides_timeouts_and_validation() {
    let cfg = sms_cfg(&[
        ("SENTINEL_SMS_PROVIDER", "smsactivate"),
        ("SENTINEL_SMS_API_KEY", TEST_KEY),
        ("SENTINEL_SMS_ENDPOINT", "https://vendor.example/custom/handler_api.php"),
        ("SENTINEL_SMS_SERVICE", "dr"),
        ("SENTINEL_SMS_COUNTRY", "151"),
        ("SENTINEL_SMS_MIN_PRICE", "0.02"),
        ("SENTINEL_SMS_MAX_PRICE", "0.10"),
        ("SENTINEL_SMS_TIMEOUT", "240"),
        ("SENTINEL_SMS_POLL_INTERVAL", "7"),
        ("SENTINEL_SMS_NUMBER_ATTEMPTS", "5"),
        ("SENTINEL_SMS_RETRY_DELAY", "9"),
        ("SENTINEL_PHONE_MAX_SENDS", "17"),
        ("SENTINEL_PHONE_RATE_LIMIT_COOLDOWN", "45"),
        ("SMS_PROXY", "http://127.0.0.1:7890"),
    ]);
    assert_eq!(cfg.provider, "smsactivate");
    assert_eq!(cfg.endpoint, "https://vendor.example/custom/handler_api.php");
    assert_eq!(cfg.country, "151");
    assert_eq!(cfg.min_price, "0.02");
    assert_eq!(cfg.max_price, "0.10");
    assert_eq!(cfg.timeout_secs, 240);
    assert_eq!(cfg.poll_interval_secs, 7);
    assert_eq!(cfg.max_number_attempts, 5);
    assert_eq!(cfg.retry_delay_secs, 9);
    assert_eq!(cfg.max_sends_per_account, 17);
    assert_eq!(cfg.rate_limit_cooldown_secs, 45);
    assert!(cfg.attempt_allowed(1) && cfg.attempt_allowed(5));
    assert!(!cfg.attempt_allowed(6));
    assert_eq!(cfg.attempts_label(5), "5/5");
    assert_eq!(cfg.proxy.as_deref(), Some("http://127.0.0.1:7890"));
    assert!(cfg.require_api_key().is_ok());

    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_SMS_PROVIDER", "unknown-vendor")])).is_err());
    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_SMS_TIMEOUT", "0")])).is_err());
    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_SMS_POLL_INTERVAL", "abc")])).is_err());
    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_SMS_ENDPOINT", "ftp://x")])).is_err());
    let large = sms_cfg(&[("SENTINEL_SMS_NUMBER_ATTEMPTS", "99")]);
    assert_eq!(large.max_number_attempts, 99, "不再硬截断为 10");
    // 测试期：0 = 不限次数；纯策略允许任意大 attempt
    let unlimited = sms_cfg(&[("SENTINEL_SMS_NUMBER_ATTEMPTS", "0")]);
    assert_eq!(unlimited.max_number_attempts, 0);
    assert!(unlimited.attempt_allowed(1));
    assert!(unlimited.attempt_allowed(1_000_000));
    assert_eq!(unlimited.attempts_label(37), "#37/不限");
    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_SMS_NUMBER_ATTEMPTS", "-1")])).is_err());
    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_SMS_RETRY_DELAY", "-1")])).is_err());
    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_PHONE_MAX_SENDS", "-1")])).is_err());
    assert!(SmsConfig::from_lookup(lookup_from(&[("SENTINEL_PHONE_RATE_LIMIT_COOLDOWN", "x")])).is_err());
    let unlimited_sends = sms_cfg(&[("SENTINEL_PHONE_MAX_SENDS", "0"), ("SENTINEL_PHONE_RATE_LIMIT_COOLDOWN", "0")]);
    assert_eq!(unlimited_sends.max_sends_per_account, 0, "0=不限 send 次数");
    assert_eq!(unlimited_sends.rate_limit_cooldown_secs, 0, "允许显式0；退避函数仍至少1s避免忙等");
}

#[test]
fn sms_country_auto_and_explicit_rotation_pool_parse() {
    let auto = sms_cfg(&[
        ("SENTINEL_SMS_PROVIDER", "smsbower"),
        ("SMSBOWER_API_KEY", TEST_KEY),
        ("SENTINEL_SMS_COUNTRY", "AUTO"),
        ("SENTINEL_SMS_SERVICE", "dr"),
        ("SENTINEL_SMS_MAX_PRICE", "0.06"),
    ]);
    assert!(auto.country_is_auto());
    assert!(auto.explicit_country_list().is_empty());
    let selected = auto.with_country("43");
    assert_eq!(selected.country, "43");
    assert_eq!(selected.api_key, TEST_KEY);
    assert_eq!(selected.max_price, "0.06");
    assert_eq!(auto.country, "AUTO", "with_country 不得修改原配置");

    let explicit = sms_cfg(&[("SENTINEL_SMS_COUNTRY", "43, 78;56|32")]);
    assert!(!explicit.country_is_auto());
    assert_eq!(explicit.explicit_country_list(), vec!["43", "78", "56", "32"]);

    let custom = sms_cfg(&[("SENTINEL_SMS_PREFERRED_PREFIXES", "+25, 21;250")]);
    assert_eq!(custom.preferred_prefixes, vec!["25", "21", "250"]);
    let disabled = sms_cfg(&[("SMS_PREFERRED_PREFIXES", "none")]);
    assert!(disabled.preferred_prefixes.is_empty());
    assert!(!disabled.prefix_is_preferred("+250"));
}

#[test]
fn auto_rank_puts_east_and_north_africa_prefixes_first_then_fallback() {
    let cfg = sms_cfg(&[
        ("SENTINEL_SMS_PROVIDER", "smsbower"),
        ("SMSBOWER_API_KEY", TEST_KEY),
        ("SENTINEL_SMS_SERVICE", "dr"),
        ("SENTINEL_SMS_COUNTRY", "auto"),
        ("SENTINEL_SMS_MAX_PRICE", "0.60"),
        ("SENTINEL_SMS_PREFERRED_PREFIXES", "25,21"),
    ]);
    let vendor = sms::vendor_for(&cfg).unwrap();
    let body = r#"{
        "203":{"dr":{"count":2008,"cost":0.013}},
        "89":{"dr":{"count":640365,"cost":0.05}},
        "177":{"dr":{"count":14012,"cost":0.05}},
        "140":{"dr":{"count":12344,"cost":0.05}},
        "37":{"dr":{"count":2078734,"cost":0.1763}},
        "8":{"dr":{"count":3359,"cost":0.1763}},
        "75":{"dr":{"count":6770,"cost":0.5653}},
        "43":{"dr":{"count":92952,"cost":0.05}},
        "16":{"dr":{"count":217711,"cost":0.0459}},
        "17":{"dr":{"count":24181,"cost":0.87}}
    }"#;
    let offers = vendor.parse_offers(&cfg, body).unwrap();
    // 号段映射来自 handler 协议 getCountries ID
    let prefix = |id: &str| sms::dial_prefix_for_country(id);
    assert_eq!(prefix("89"), Some("+216")); // Tunisia
    assert_eq!(prefix("177"), None); // id 177 实测号段与标签不一致，不作为 +21x 优先
    assert_eq!(prefix("140"), Some("+250")); // Rwanda
    assert_eq!(prefix("37"), Some("+212")); // Morocco
    assert_eq!(prefix("8"), Some("+254")); // Kenya
    assert_eq!(prefix("75"), Some("+256")); // Uganda
    assert_eq!(prefix("43"), None); // Germany +49 非优先

    let ranked = sms::rank_offers(offers, &cfg);
    let order: Vec<&str> = ranked.iter().map(|o| o.country.as_str()).collect();
    // 全部 +25x/+21x 优先于更便宜的 Kosovo(+383)/UK(+44)/Germany(+49)，即使 Uganda 单价更高；
    // 优先池内部仍按单价、库存排序。
    // 非优先回退：203($0.013) → 16($0.0459) → 43($0.05,库存92952) → 177($0.05,库存14012)。
    assert_eq!(order, vec!["89", "140", "37", "8", "75", "203", "16", "43", "177"]);
    // Madagascar +261 报价 0.87 超过上限 0.60 被过滤
    assert!(!order.contains(&"17"));
    // 不修改原配置即可按不同前缀策略生成不同轮换顺序
    let disabled = sms_cfg(&[
        ("SENTINEL_SMS_PROVIDER", "smsbower"),
        ("SMSBOWER_API_KEY", TEST_KEY),
        ("SENTINEL_SMS_SERVICE", "dr"),
        ("SENTINEL_SMS_MAX_PRICE", "0.60"),
        ("SENTINEL_SMS_PREFERRED_PREFIXES", "none"),
    ]);
    let fallback_order: Vec<String> = sms::rank_offers(vendor.parse_offers(&disabled, body).unwrap(), &disabled)
        .into_iter().map(|o| o.country).collect();
    assert_eq!(fallback_order[0], "203", "关闭优先后回到纯低价排序");
    assert!(fallback_order.contains(&"89".to_string()));
}

#[test]
fn sms_offers_parse_and_auto_rank_filters_price_inventory() {
    let cfg = sms_cfg(&[
        ("SENTINEL_SMS_PROVIDER", "smsbower"),
        ("SMSBOWER_API_KEY", TEST_KEY),
        ("SENTINEL_SMS_SERVICE", "dr"),
        ("SENTINEL_SMS_COUNTRY", "auto"),
        ("SENTINEL_SMS_MAX_PRICE", "0.06"),
    ]);
    let vendor = sms::vendor_for(&cfg).unwrap();
    let spec = vendor.prices_spec(&cfg).expect("handler vendor supports getPrices");
    assert_eq!(spec.label, "sms.prices");
    assert_eq!(auth::query_first(&spec.url, &["action"]), "getPrices");
    assert_eq!(auth::query_first(&spec.url, &["service"]), "dr");
    assert_eq!(auth::query_first(&spec.url, &["api_key"]).as_str(), TEST_KEY);
    assert_eq!(spec.url.split('?').next(), Some("https://smsbower.page/stubs/handler_api.php"));

    let body = r#"{
        "43":{"dr":{"count":92952,"cost":0.05,"retry":0}},
        "16":{"dr":{"count":217711,"cost":0.0459}},
        "187":{"dr":{"count":34385,"cost":0.1}},
        "151":{"dr":{"count":534024,"cost":0.05}},
        "78":{"dr":{"count":116386,"cost":"0.05"}},
        "1":{"dr":{"count":0,"cost":0.01}},
        "38":{"dr":{"count":2482,"cost":0.06}},
        "203":{"dr":{"count":2008,"cost":0.013}},
        "62":{"other":{"count":999,"cost":0.001}}
    }"#;
    let offers = vendor.parse_offers(&cfg, body).unwrap();
    assert_eq!(offers.len(), 8, "只提取当前 service=dr 的报价");
    assert!(vendor.parse_offers(&cfg, "BAD_KEY").is_err());
    assert!(vendor.parse_offers(&cfg, r#"{"43":{"other":{"count":1,"cost":1}}}"#).is_err());

    let ranked = sms::rank_offers(offers, &cfg);
    let order: Vec<&str> = ranked.iter().map(|o| o.country.as_str()).collect();
    // 0.013 最低；0.0459（字符串成本同样解析）其次；0.05 档按库存降序（151 > 78 > 43），
    // 再到 0.06；0.1 超上限、count=0 与国家 62 无 dr 报价均被排除。
    assert_eq!(order, vec!["203", "16", "151", "78", "43", "38"]);

    // 设下限/上限时边界含等号
    let capped = sms_cfg(&[
        ("SENTINEL_SMS_PROVIDER", "smsbower"),
        ("SMSBOWER_API_KEY", TEST_KEY),
        ("SENTINEL_SMS_SERVICE", "dr"),
        ("SENTINEL_SMS_MIN_PRICE", "0.05"),
        ("SENTINEL_SMS_MAX_PRICE", "0.05"),
    ]);
    let ranked2 = sms::rank_offers(vendor.parse_offers(&capped, body).unwrap(), &capped);
    let names2: Vec<&str> = ranked2.iter().map(|o| o.country.as_str()).collect();
    assert_eq!(names2, vec!["151", "78", "43"]);
}

#[test]
fn sms_activate_acquire_request_and_response_variants() {
    let cfg = sms_cfg(&[
        ("SENTINEL_SMS_PROVIDER", "smsbower"),
        ("SENTINEL_SMS_API_KEY", TEST_KEY),
        ("SENTINEL_SMS_MAX_PRICE", "0.10"),
        ("SENTINEL_SMS_MIN_PRICE", "0.01"),
    ]);
    let vendor = SmsActivateVendor::new("smsbower");
    assert_eq!(vendor.name(), "smsbower");
    let spec = vendor.acquire_spec(&cfg);
    assert_eq!(spec.method, Method::Get);
    assert_eq!(spec.label, "sms.acquire");
    assert!(spec.url.starts_with("https://smsbower.page/stubs/handler_api.php?"));
    assert_eq!(auth::query_first(&spec.url, &["api_key"]).as_str(), TEST_KEY);
    assert_eq!(auth::query_first(&spec.url, &["action"]), "getNumberV2");
    assert_eq!(auth::query_first(&spec.url, &["service"]), "dr");
    assert_eq!(auth::query_first(&spec.url, &["country"]), "38");
    assert_eq!(auth::query_first(&spec.url, &["maxPrice"]), "0.10");
    assert_eq!(auth::query_first(&spec.url, &["minPrice"]), "0.01");

    let body = r#"{"activationId":"1234567890","phoneNumber":"233501234567","activationCost":"0.054","currency":"USD"}"#;
    let a = vendor.parse_acquire(&cfg, body).unwrap();
    assert_eq!(a.provider, "smsbower");
    assert_eq!(a.activation_id, "1234567890");
    assert_eq!(a.phone_number, "+233501234567");
    assert_eq!(a.price, "0.054");
    assert_eq!(a.service, "dr");
    assert_eq!(a.country, "38");

    // 数字 activationId、带 + 的号码、数字价格
    let a2 = vendor.parse_acquire(&cfg, r#"{"activationId":98765,"phoneNumber":"+15105550123","activationCost":0.045}"#).unwrap();
    assert_eq!(a2.activation_id, "98765");
    assert_eq!(a2.phone_number, "+15105550123");
    assert_eq!(a2.price, "0.045");

    // 老式纯文本 ACCESS_NUMBER
    let a3 = vendor.parse_acquire(&cfg, "ACCESS_NUMBER:42:233501234567").unwrap();
    assert_eq!(a3.activation_id, "42");
    assert_eq!(a3.phone_number, "+233501234567");

    let err = format!("{:#}", vendor.parse_acquire(&cfg, r#"{"error":"NO_NUMBERS"}"#).unwrap_err());
    assert!(err.contains("NO_NUMBERS"), "{err}");
    assert!(vendor.parse_acquire(&cfg, "NO_NUMBERS").is_err());
    assert!(vendor.parse_acquire(&cfg, "ACCESS_NUMBER:42:").is_err());
    assert!(vendor.parse_acquire(&cfg, "not json or access").is_err());
}

#[test]
fn sms_activate_status_complete_cancel_protocol() {
    let cfg = sms_cfg(&[("SENTINEL_SMS_PROVIDER", "herosms"), ("HEROSMS_API_KEY", TEST_KEY)]);
    let vendor = SmsActivateVendor::new("herosms");
    let activation = sms::SmsActivation {
        provider: "herosms".into(),
        activation_id: "abc-123".into(),
        phone_number: "+233501234567".into(),
        price: "0.05".into(),
        quoted_price_micros: 0,
        service: "dr".into(),
        country: "38".into(),
    };
    let status = vendor.poll_spec(&cfg, &activation);
    assert_eq!(status.label, "sms.status");
    assert_eq!(auth::query_first(&status.url, &["action"]), "getStatus");
    assert_eq!(auth::query_first(&status.url, &["id"]), "abc-123");
    assert_eq!(auth::query_first(&status.url, &["api_key"]).as_str(), TEST_KEY);
    assert!(status.url.starts_with("https://hero-sms.com/stubs/handler_api.php?"));

    assert_eq!(vendor.parse_poll("STATUS_WAIT_CODE").unwrap(), SmsPoll::Waiting);
    assert_eq!(vendor.parse_poll("STATUS_WAIT_RETRY:123").unwrap(), SmsPoll::Waiting);
    assert_eq!(vendor.parse_poll("STATUS_OK:654321").unwrap(), SmsPoll::Code("654321".into()));
    assert_eq!(vendor.parse_poll("STATUS_OK:'654321'\n").unwrap(), SmsPoll::Code("654321".into()));
    // 兼容冒号后带空格且激活码带单引号的纯文本变体
    assert_eq!(vendor.parse_poll("STATUS_OK: '654321'").unwrap(), SmsPoll::Code("654321".into()));
    assert_eq!(vendor.parse_poll("STATUS_CANCEL").unwrap(), SmsPoll::Cancelled);
    assert!(vendor.parse_poll("BAD_STATUS").is_err());
    assert!(vendor.parse_poll("STATUS_OK:").is_err());

    let complete = vendor.complete_spec(&cfg, &activation);
    assert_eq!(auth::query_first(&complete.url, &["action"]), "setStatus");
    assert_eq!(auth::query_first(&complete.url, &["id"]), "abc-123");
    assert_eq!(auth::query_first(&complete.url, &["status"]), "6");
    assert!(vendor.complete_ok("ACCESS_ACTIVATION"));
    assert!(!vendor.complete_ok("EARLY_CANCEL_DENIED"));
    let cancel = vendor.cancel_spec(&cfg, &activation);
    assert_eq!(auth::query_first(&cancel.url, &["action"]), "setStatus");
    assert_eq!(auth::query_first(&cancel.url, &["status"]), "8");
    assert_eq!(auth::query_first(&cancel.url, &["id"]), "abc-123");
    assert!(vendor.cancel_ok("ACCESS_CANCEL"));
    assert!(!vendor.cancel_ok("ACCESS_CANCEL_DENIED"));

    let boxed = sms::vendor_for(&cfg).unwrap();
    assert_eq!(boxed.name(), "herosms");
    assert_eq!(sms::vendor_spec("hero_sms").unwrap().canonical, "herosms");
    assert_eq!(sms::vendor_spec("grizzly").unwrap().canonical, "grizzly");
    assert_eq!(sms::vendor_spec("smsbower").unwrap().key_env, "SMSBOWER_API_KEY");
    assert!(sms::vendor_spec("not-a-vendor").is_none());
}

#[test]
fn removed_laomao_vendor_is_rejected_and_builtin_handlers_remain_available() {
    assert!(sms::vendor_spec("laomao").is_none());
    assert!(sms::vendor_spec("老猫接码").is_none());
    assert!(SmsConfig::from_lookup(lookup_from(&[
        ("KESTREL_SMS_PROVIDER", "laomao"),
        ("KESTREL_SMS_API_KEY", TEST_KEY),
    ]))
    .is_err());

    let ids: Vec<&str> = sms::sms_vendor_registry().iter().map(|v| v.id).collect();
    assert_eq!(ids, vec!["smsbower", "herosms", "grizzly", "smsactivate"]);

    let sb = sms_cfg(&[
        ("KESTREL_SMS_PROVIDER", "smsbower"),
        ("SMSBOWER_API_KEY", TEST_KEY),
        ("KESTREL_SMS_SERVICE", "dr"),
        ("KESTREL_SMS_COUNTRY", "187"),
        ("KESTREL_SMS_MAX_PRICE", "0.11"),
    ]);
    let vendor = sms::vendor_for(&sb).unwrap();
    assert_eq!(vendor.name(), "smsbower");
    let spec = vendor.acquire_spec(&sb);
    assert_eq!(spec.method, Method::Get);
    assert_eq!(auth::query_first(&spec.url, &["action"]), "getNumberV2");
    assert_eq!(auth::query_first(&spec.url, &["maxPrice"]), "0.11");
    assert!(!spec.url.contains("minPrice"), "未配置 minPrice 时不应下发 minPrice");

    // 仍兼容老式纯文本 ACCESS_NUMBER:$activationId:$phoneNumber 响应
    let a = vendor.parse_acquire(&sb, "ACCESS_NUMBER:66123456:18765550123\n").unwrap();
    assert_eq!(a.provider, "smsbower");
    assert_eq!(a.activation_id, "66123456");
    assert_eq!(a.phone_number, "+18765550123");
    assert!(vendor.parse_acquire(&sb, "BAD_SERVICE").is_err());
    assert!(vendor.parse_poll("NO_ACTIVATION").is_err());
}

#[test]
fn sms_helpers_mask_phone_and_api_keys_in_urls() {
    let masked = sms::mask_phone("+233501234567");
    assert_eq!(masked, "+23****4567");
    assert!(!masked.contains("501234"));
    assert_eq!(sms::mask_phone("12345"), "12345****");

    let url = "https://smsbower.page/stubs/handler_api.php?api_key=SUPER_SECRET_KEY&action=getStatus&id=123&access_token=SECRET_TOKEN_VALUE";
    let shown = http::mask_url_query_secrets(url);
    assert!(!shown.contains("SUPER_SECRET_KEY"), "{shown}");
    assert!(!shown.contains("SECRET_TOKEN_VALUE"), "{shown}");
    assert!(shown.contains("api_key=***"));
    assert!(shown.contains("action=getStatus"));
    assert!(shown.contains("id=123"));
    assert!(shown.contains("access_token=***"));
    assert_eq!(http::mask_url_query_secrets("https://example.test/path"), "https://example.test/path");
}

// ─────────────────────────── SQLite 手机/OAuth ───────────────────────────

fn complete_account(email: &str, tag: &str) -> Account {
    let now = store::now_ts();
    Account {
        email: email.into(),
        password: format!("pw-{tag}"),
        access_token: format!("chatgpt-at-{tag}"),
        totp_secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        cookies: String::new(),
        status: "registered".into(),
        created_at: now,
        updated_at: now,
    }
}

fn complete_binding(email: &str, phone: &str) -> PhoneBinding {
    let mut b = PhoneBinding::new(email);
    b.phone_number = phone.into();
    b.provider = "smsbower".into();
    b.activation_id = "act-1".into();
    b.status = "oauth_complete".into();
    b.oauth_access_token = "oauth-at".into();
    b.oauth_refresh_token = "oauth-rt".into();
    b.oauth_id_token = "oauth-id".into();
    b.oauth_token_type = "Bearer".into();
    b.oauth_scope = "openid profile email offline_access".into();
    b.oauth_expires_at = 4_600;
    b.oauth_updated_at = 1_000;
    b
}

#[test]
fn phone_bindings_roundtrip_and_only_complete_rows_exported() {
    let store = Store::open_in_memory().unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), store::SCHEMA_VERSION);
    assert_eq!(store.schema_version().unwrap(), 20);
    assert_eq!(store.list_complete_phone_accounts().unwrap().len(), 0);

    let account = complete_account("first@example.invalid", "1");
    let id1 = store.save_account(&account).unwrap();
    let mut binding = complete_binding(&account.email, "+233501234567");
    let created = binding.created_at;
    store.save_phone_binding(&binding).unwrap();
    let loaded = store.get_phone_binding(&account.email).unwrap().unwrap();
    assert_eq!(loaded.phone_number, "+233501234567");
    assert_eq!(loaded.oauth_access_token, "oauth-at");
    assert_eq!(loaded.oauth_refresh_token, "oauth-rt");
    assert_eq!(loaded.oauth_id_token, "oauth-id");
    assert_eq!(loaded.status, "oauth_complete");
    assert_eq!(loaded.created_at, created);

    // upsert：进度变化不新增行，created_at 保留
    binding.status = "validated".into();
    binding.oauth_access_token.clear();
    binding.oauth_refresh_token.clear();
    store.save_phone_binding(&binding).unwrap();
    let loaded = store.get_phone_binding("FIRST@example.invalid").unwrap().unwrap();
    assert_eq!(loaded.status, "validated");
    assert_eq!(loaded.created_at, created, "created_at 不应被 upsert 重置");
    assert!(store.list_complete_phone_accounts().unwrap().is_empty(), "仅 validated 无 OAuth tokens 不算成品");

    // 恢复完整；再来第二个完整账号验证升序与字段 join
    let mut binding = complete_binding(&account.email, "+233501234567");
    binding.created_at = created;
    binding.status = "oauth_complete".into();
    store.save_phone_binding(&binding).unwrap();

    let second = complete_account("second@example.invalid", "2");
    let id2 = store.save_account(&second).unwrap();
    let b2 = complete_binding(&second.email, "+15105550123");
    store.save_phone_binding(&b2).unwrap();

    // 不完整绑定：没手机号 / 没 RT / 状态未完成 / 对应 accounts 记录不完整 → 都不导出
    let third = complete_account("third@example.invalid", "3");
    store.save_account(&third).unwrap();
    let mut b3 = complete_binding(&third.email, "+10000000001");
    b3.oauth_refresh_token.clear();
    store.save_phone_binding(&b3).unwrap();

    let no_account_binding = complete_binding("ghost@example.invalid", "+10000000002");
    store.save_phone_binding(&no_account_binding).unwrap();

    let rows = store.list_complete_phone_accounts().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].account_id, id1);
    assert_eq!(rows[0].email, "first@example.invalid");
    assert_eq!(rows[0].password, "pw-1");
    assert_eq!(rows[0].totp_secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(rows[0].chatgpt_access_token, "chatgpt-at-1");
    assert_eq!(rows[0].phone_number, "+233501234567");
    assert_eq!(rows[0].oauth_access_token, "oauth-at");
    assert_eq!(rows[0].oauth_refresh_token, "oauth-rt");
    assert_eq!(rows[0].oauth_token_type, "Bearer");
    assert_eq!(rows[0].oauth_expires_at, 4_600);
    assert_eq!(rows[1].account_id, id2);
    assert_eq!(rows[1].phone_number, "+15105550123");
    assert_eq!(store.get_account_by_id(id1).unwrap().unwrap().email, "first@example.invalid");
    assert!(store.get_account_by_id(99_999).unwrap().is_none());
}

// ─────────────────────────── 手机成品导出 ───────────────────────────

fn complete_phone_account(id: i64, email: &str, tag: &str) -> PhoneAccount {
    PhoneAccount {
        account_id: id,
        email: email.into(),
        password: format!("pw-{tag}"),
        totp_secret: format!("totp-{tag}"),
        chatgpt_access_token: format!("chatgpt-at-{tag}"),
        phone_number: format!("+23350000{tag}"),
        oauth_access_token: format!("oauth-at-{tag}"),
        oauth_refresh_token: format!("oauth-rt-{tag}"),
        oauth_id_token: format!("oauth-id-{tag}"),
        oauth_token_type: "Bearer".into(),
        oauth_scope: "openid profile email offline_access".into(),
        oauth_expires_at: 4_600,
        oauth_updated_at: 1_000,
    }
}

#[test]
fn phone_artifact_text_and_json_have_explicit_eight_columns() {
    let a = complete_phone_account(1, "a@example.invalid", "1");
    let mut missing_rt = complete_phone_account(2, "b@example.invalid", "2");
    missing_rt.oauth_refresh_token.clear();
    let mut missing_chat_at = complete_phone_account(3, "c@example.invalid", "3");
    missing_chat_at.chatgpt_access_token.clear();
    let b = complete_phone_account(4, "d@example.invalid", "4");
    let rows = vec![a, missing_rt, missing_chat_at, b];

    let text = kestrel::flow::export::render_phone_lines(&rows).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let cols: Vec<&str> = lines[0].split("----").collect();
    assert_eq!(cols.len(), 8);
    assert_eq!(cols, vec!["a@example.invalid","pw-1","totp-1","+233500001","oauth-at-1","oauth-rt-1","oauth-id-1","chatgpt-at-1"]);
    assert_eq!(lines[1], "d@example.invalid----pw-4----totp-4----+233500004----oauth-at-4----oauth-rt-4----oauth-id-4----chatgpt-at-4");
    assert_eq!(kestrel::flow::export::PHONE_COLUMNS.len(), 8);
    assert!(text.ends_with('\n'));

    let json = kestrel::flow::export::render_phone_json(&rows).unwrap();
    let arr: JsonValue = serde_json::from_str(&json).unwrap();
    let arr = arr.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["email"], "a@example.invalid");
    assert_eq!(arr[0]["password"], "pw-1");
    assert_eq!(arr[0]["totp_secret"], "totp-1");
    assert_eq!(arr[0]["phone_number"], "+233500001");
    assert_eq!(arr[0]["oauth_access_token"], "oauth-at-1");
    assert_eq!(arr[0]["oauth_refresh_token"], "oauth-rt-1");
    assert_eq!(arr[0]["oauth_id_token"], "oauth-id-1");
    assert_eq!(arr[0]["chatgpt_access_token"], "chatgpt-at-1");
    assert_eq!(arr[0]["oauth_token_type"], "Bearer");
    assert_eq!(arr[0]["oauth_expires_at"], 4_600);
    assert_eq!(arr[1]["phone_number"], "+233500004");
    assert!(json.ends_with('\n'));

    let mut ambiguous = complete_phone_account(5, "e@example.invalid", "5");
    ambiguous.password = "pw----ambiguous".into();
    assert!(kestrel::flow::export::render_phone_lines(&[ambiguous.clone()]).is_err());
    assert!(kestrel::flow::export::render_phone_json(&[ambiguous]).is_ok(), "JSON 不受 ---- 分隔符影响");
    assert_eq!(kestrel::flow::export::render_phone_lines(&[]).unwrap(), "");
    assert_eq!(kestrel::flow::export::render_phone_json(&[]).unwrap().trim(), "[]");

    // v0.2：TSV 带表头、Tab列分隔，尾连字符和 ---- 不再产生歧义；控制字符仍转义。
    let mut trailing = complete_phone_account(6, "trailing@example.invalid", "6");
    trailing.password = "crepe-antonym-0w-".into();
    let mut tricky = complete_phone_account(7, "tricky@example.invalid", "7");
    tricky.password = "a\\b\tc\nd-".into();
    let tsv = kestrel::flow::export::render_phone_tsv(&[trailing.clone(), tricky]);
    let tsv_lines: Vec<&str> = tsv.lines().collect();
    assert_eq!(tsv_lines.len(), 3, "表头 + 2个完整手机成品");
    assert_eq!(tsv_lines[0], kestrel::flow::export::PHONE_COLUMNS.join("\t"));
    let row: Vec<&str> = tsv_lines[1].split('\t').collect();
    assert_eq!(row.len(), 8, "绝不能把密码尾部的 - 或内部 ---- 当分隔符");
    assert_eq!(row[1], "crepe-antonym-0w-");
    assert_eq!(row[2], "totp-6");
    assert_eq!(row[3], "+233500006");
    let escaped: Vec<&str> = tsv_lines[2].split('\t').collect();
    assert_eq!(escaped.len(), 8, "字段内真实Tab/换行已经反斜杠转义，不增加列");
    assert_eq!(escaped[1], "a\\\\b\\tc\\nd-", "反斜杠、Tab、LF分别转义为\\\\、\\t、\\n");
    assert_eq!(kestrel::flow::export::render_phone_tsv(&[]), "email\tpassword\ttotp_secret\tphone_number\toauth_access_token\toauth_refresh_token\toauth_id_token\tchatgpt_access_token\n");
}

#[test]
fn export_writes_phone_artifacts_0600_without_changing_legacy_format() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-rs-phone-export-test-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("accounts.db");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    let a = complete_account("phone@example.invalid", "1");
    store.save_account(&a).unwrap();
    store.save_phone_binding(&complete_binding(&a.email, "+233501234567")).unwrap();
    // 只有旧 2FA、没有手机号的账号
    let legacy = complete_account("legacy@example.invalid", "old");
    store.save_account(&legacy).unwrap();
    drop(store);

    let summary = kestrel::flow::export::export_default(&db).unwrap();
    assert_eq!(summary.exported, 2, "旧 accounts.txt 仍包含所有 2FA 成品");
    assert_eq!(summary.phone_exported, 1, "手机成品只包含已绑手机+OAuth 的行");
    assert_eq!(summary.phone_lines_path, dir.join("accounts_phone.txt"));
    assert_eq!(summary.phone_json_path, dir.join("accounts_phone.json"));
    assert_eq!(summary.tsv_path, dir.join("accounts.tsv"));
    assert_eq!(summary.phone_tsv_path, dir.join("accounts_phone.tsv"));

    let legacy_text = std::fs::read_to_string(dir.join("accounts.txt")).unwrap();
    assert!(legacy_text.contains("phone@example.invalid----pw-1----GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ----chatgpt-at-1\n"));
    assert!(legacy_text.contains("legacy@example.invalid----pw-old----GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ----chatgpt-at-old\n"));
    assert_eq!(legacy_text.lines().count(), 2);
    assert!(legacy_text.lines().all(|l| l.split("----").count() == 4), "旧格式保持 4 列不变");
    assert!(!legacy_text.contains("+233501234567"));
    assert!(!legacy_text.contains("oauth-at"));

    let phone_text = std::fs::read_to_string(dir.join("accounts_phone.txt")).unwrap();
    assert_eq!(phone_text.lines().count(), 1);
    assert_eq!(
        phone_text,
        "phone@example.invalid----pw-1----GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ----+233501234567----oauth-at----oauth-rt----oauth-id----chatgpt-at-1\n"
    );
    assert!(!phone_text.contains("legacy@example.invalid"));
    let phone_json: JsonValue = serde_json::from_str(&std::fs::read_to_string(dir.join("accounts_phone.json")).unwrap()).unwrap();
    assert_eq!(phone_json.as_array().unwrap().len(), 1);
    assert_eq!(phone_json[0]["phone_number"], "+233501234567");
    assert_eq!(phone_json[0]["oauth_access_token"], "oauth-at");
    assert_eq!(phone_json[0]["chatgpt_access_token"], "chatgpt-at-1");

    let phone_tsv = std::fs::read_to_string(dir.join("accounts_phone.tsv")).unwrap();
    assert_eq!(phone_tsv.lines().count(), 2, "表头 + 1个手机成品");
    assert_eq!(phone_tsv.lines().nth(1).unwrap().split('\t').count(), 8);
    let legacy_tsv = std::fs::read_to_string(dir.join("accounts.tsv")).unwrap();
    assert_eq!(legacy_tsv.lines().next(), Some("email\tpassword\ttotp_secret\taccess_token"));
    assert_eq!(legacy_tsv.lines().count(), 3, "表头 + 两个完整2FA号");
    assert_eq!(legacy_tsv.lines().nth(1).unwrap().split('\t').count(), 4);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["accounts.txt", "accounts.csv", "accounts.tsv", "accounts_phone.txt", "accounts_phone.json", "accounts_phone.tsv"] {
            let mode = std::fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} 应为 0600");
        }
    }
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.ends_with(".tmp"), "残留临时文件: {name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phone_artifact_default_paths_are_siblings() {
    assert_eq!(
        kestrel::flow::export::default_phone_lines_path(&PathBuf::from("data/accounts.db")),
        PathBuf::from("data/accounts_phone.txt")
    );
    assert_eq!(
        kestrel::flow::export::default_phone_json_path(&PathBuf::from("data/accounts.db")),
        PathBuf::from("data/accounts_phone.json")
    );
    assert_eq!(
        kestrel::flow::export::default_phone_json_path(&PathBuf::from("accounts.db")),
        PathBuf::from("accounts_phone.json")
    );
}

#[test]
fn auto_run_pending_accounts_include_2fa_ready_without_complete_phone_only() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-rs-pending-test-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("accounts.db");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    let a1 = complete_account("new-ready@example.invalid", "new");
    let id1 = store.save_account(&a1).unwrap();
    let a2 = complete_account("already-phone@example.invalid", "done");
    let id2 = store.save_account(&a2).unwrap();
    store.save_phone_binding(&complete_binding(&a2.email, "+25370000002")).unwrap();
    let a3 = complete_account("validated-no-tokens@example.invalid", "partial");
    let id3 = store.save_account(&a3).unwrap();
    let mut b3 = complete_binding(&a3.email, "+25370000003");
    b3.status = "validated".into();
    b3.oauth_access_token.clear();
    b3.oauth_refresh_token.clear();
    store.save_phone_binding(&b3).unwrap();
    let mut old_no_totp = complete_account("old-no-totp@example.invalid", "old");
    old_no_totp.totp_secret.clear();
    store.save_account(&old_no_totp).unwrap();
    let mut no_2fa = complete_account("registered-no-2fa@example.invalid", "fail");
    no_2fa.status = "registered_no_2fa".into();
    store.save_account(&no_2fa).unwrap();
    let mut no_token = complete_account("registered-no-token@example.invalid", "fail2");
    no_token.status = "registered_no_token".into();
    store.save_account(&no_token).unwrap();
    drop(store);

    let pending = kestrel::flow::batch::list_pending_accounts(&db).unwrap();
    let ids: Vec<i64> = pending.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, vec![id1, id3], "只选已注册且2FA完整但手机/OAuth未完成的账号，按id升序");
    assert_eq!(pending[0].1.email, "new-ready@example.invalid");
    assert_eq!(pending[1].1.email, "validated-no-tokens@example.invalid");
    assert!(!ids.contains(&id2), "已 oauth_complete 的账号不重复租号");
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn phone_rate_limit_is_not_number_and_backoff_respects_retry_after() {
    use kestrel::flow::codex::{classify_phone_failure, parse_retry_after_secs, rate_limit_backoff_secs, PhoneFailureClass};
    let body = r#"{"error":{"code":"rate_limit_exceeded","message":"You've made too many phone verification requests. Please try again later."}}"#;
    // 真实服务曾在 HTTP400 业务体里返回此码；也覆盖标准429与其它同义文案。
    assert_eq!(classify_phone_failure(400, body), PhoneFailureClass::RateLimited);
    assert_eq!(classify_phone_failure(429, ""), PhoneFailureClass::RateLimited);
    assert_eq!(classify_phone_failure(400, "Too many phone requests"), PhoneFailureClass::RateLimited);
    assert_eq!(classify_phone_failure(400, r#"{"error":{"code":"fraud_guard"}}"#), PhoneFailureClass::Number);
    assert_eq!(classify_phone_failure(400, r#"{"error":{"code":"phone_number_in_use"}}"#), PhoneFailureClass::Number);
    assert_eq!(classify_phone_failure(401, r#"{"error":{"code":"invalid_sentinel"}}"#), PhoneFailureClass::Other);
    assert_eq!(classify_phone_failure(0, "proxy timeout"), PhoneFailureClass::Other);
    let headers = vec![("Retry-After".to_string(), "37".to_string())];
    assert_eq!(parse_retry_after_secs(&headers), Some(37));
    assert_eq!(parse_retry_after_secs(&[("retry-after".into(), "Wed, 21 Oct 2015 07:28:00 GMT".into())]), None);
    assert_eq!(rate_limit_backoff_secs(60, 1, None), 60);
    assert_eq!(rate_limit_backoff_secs(60, 2, None), 120);
    assert_eq!(rate_limit_backoff_secs(60, 3, Some(700)), 700, "服务器要求更长时服从");
    assert_eq!(rate_limit_backoff_secs(60, 99, None), 900, "指数封顶900s");
    assert_eq!(rate_limit_backoff_secs(0, 1, None), 1, "显式0也至少1s不忙等");
}

#[test]
fn durable_order_actions_survive_retries_and_require_review_after_bounded_failures() {
    let dir = std::env::temp_dir().join(format!("sentinel-orders-test-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("orders.db");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    let future = store::now_ts() + 10_000;

    // 先有 cancel 意图，失败保留 pending；收到码后允许把未完成意图升级为 complete。
    store.enqueue_phone_order_action("a@example.invalid", "smsbower", "act-1", "cancel").unwrap();
    let a = store.get_phone_order_action("act-1").unwrap().unwrap();
    assert_eq!(a.status, "pending"); assert_eq!(a.desired_action, "cancel"); assert_eq!(a.attempts, 0);
    store.record_phone_order_action_result("act-1", false, "network down", future).unwrap();
    let a = store.get_phone_order_action("act-1").unwrap().unwrap();
    assert_eq!(a.attempts, 1); assert_eq!(a.status, "pending"); assert_eq!(a.last_error, "network down");
    assert!(store.list_due_phone_order_actions(store::now_ts()).unwrap().is_empty(), "未到退避时间不重复打远端");
    assert_eq!(store.list_due_phone_order_actions(future).unwrap().len(), 1);
    store.enqueue_phone_order_action("a@example.invalid", "smsbower", "act-1", "complete").unwrap();
    assert_eq!(store.get_phone_order_action("act-1").unwrap().unwrap().desired_action, "complete");
    store.record_phone_order_action_result("act-1", true, "ACCESS_ACTIVATION", 0).unwrap();
    let a = store.get_phone_order_action("act-1").unwrap().unwrap();
    assert_eq!(a.status, "done"); assert_eq!(a.attempts, 2); assert!(a.done_at > 0);
    // done 是终态，后续迟到分支不得把它重开或改动作。
    store.enqueue_phone_order_action("a@example.invalid", "smsbower", "act-1", "cancel").unwrap();
    let a = store.get_phone_order_action("act-1").unwrap().unwrap();
    assert_eq!((a.status.as_str(), a.desired_action.as_str(), a.attempts), ("done", "complete", 2));

    // 连续8次未确认：转 needs_review，不再无限自动重放。
    store.enqueue_phone_order_action("b@example.invalid", "smsbower", "act-2", "complete").unwrap();
    for i in 1..=8 {
        store.record_phone_order_action_result("act-2", false, &format!("uncertain-{i}"), future).unwrap();
    }
    let b = store.get_phone_order_action("act-2").unwrap().unwrap();
    assert_eq!(b.attempts, 8); assert!(b.needs_review()); assert_eq!(b.last_error, "uncertain-8");
    assert!(store.list_due_phone_order_actions(future + 1).unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scoped_rate_limit_isolates_single_account_and_trips_global_on_storm() {
    use kestrel::flow::codex::PhoneSendGates;
    let mut gates = PhoneSendGates::default();
    let now = 1_000u64;

    // 单个账号 + 单个出口 IP 限流：只冷却自己，不拖停其他健康账号与其他出口。
    let d1 = gates.record_rate_limit("a@example.invalid", Some("198.51.100.1"), 60, now);
    assert!(!d1.global_engaged);
    assert_eq!(gates.remaining_secs("a@example.invalid", Some("198.51.100.1"), now + 5, 0), (55, "account"));
    assert_eq!(gates.remaining_secs("b@example.invalid", Some("198.51.100.1"), now + 5, 0), (55, "egress"));
    assert_eq!(gates.remaining_secs("b@example.invalid", Some("198.51.100.2"), now + 5, 0), (0, ""));

    // 第 2 个不同账号仍不触发全局熔断。
    let d2 = gates.record_rate_limit("b@example.invalid", Some("198.51.100.2"), 60, now + 10);
    assert!(!d2.global_engaged);
    assert_eq!(gates.remaining_secs("c@example.invalid", Some("198.51.100.3"), now + 12, 0), (0, ""));

    // 30s 窗口内第 3 个不同账号命中：触发全局熔断，保护全链路。
    let d3 = gates.record_rate_limit("c@example.invalid", Some("198.51.100.3"), 60, now + 20);
    assert!(d3.global_engaged);
    assert_eq!(gates.remaining_secs("d@example.invalid", Some("198.51.100.4"), now + 25, 0), (55, "global"));
}

#[test]
fn offer_tracker_scores_arrival_rate_cools_timeouts_and_persists_via_db_writer() {
    use kestrel::flow::sms::{
        adaptive_poll_interval_secs, OfferTracker, SmsConfig, SmsOffer,
        MIN_EARLY_CANCEL_SECS, OFFER_TIMEOUT_COOLDOWN_THRESHOLD,
    };

    let dir = std::env::temp_dir().join(format!(
        "sentinel-offer-stats-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("stats.db");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let writer = store::DbWriter::open(&db).unwrap();
    let tracker = OfferTracker::new();
    let now = 5_000u64;

    // 国家 1：5 次全部快速到码（均约 20s）→ 排名靠前，且触发动态早止损收敛到 MIN_EARLY_CANCEL_SECS=60s。
    let mut last_fast = None;
    for _ in 0..5 {
        last_fast = Some(tracker.record_code_received("smsbower", "1", 20.0, "0.05"));
    }
    let fast_row = last_fast.unwrap().to_row("smsbower", "1");
    assert_eq!(
        tracker.effective_timeout_secs("smsbower", "1", 180),
        MIN_EARLY_CANCEL_SECS
    );
    // 样本不足的国家仍保留完整 180s 超时。
    assert_eq!(tracker.effective_timeout_secs("smsbower", "2", 180), 180);

    // 国家 2：连续 5 次超时 → 自动进入冷却降级。
    let mut last_bad = None;
    for _ in 0..OFFER_TIMEOUT_COOLDOWN_THRESHOLD {
        last_bad = Some(tracker.record_timeout("smsbower", "2", "0.02", now));
    }
    let bad_row = last_bad.unwrap().to_row("smsbower", "2");
    assert!(tracker.snapshot("smsbower", "2").is_cooling(now + 10));

    let cfg = SmsConfig::from_lookup(|k| match k {
        "SMS_PROVIDER" => Some("smsbower".into()),
        "SMS_MAX_PRICE" => Some("0.10".into()),
        _ => None,
    })
    .unwrap();
    let ranked = tracker.rank_offers(
        vec![
            SmsOffer { country: "2".into(), cost: 0.02, count: 500 },
            SmsOffer { country: "3".into(), cost: 0.04, count: 100 },
            SmsOffer { country: "1".into(), cost: 0.05, count: 50 },
        ],
        &cfg,
        now + 10,
    );
    let ids: Vec<&str> = ranked.iter().map(|o| o.country.as_str()).collect();
    assert_eq!(ids, vec!["1", "3", "2"], "高到码率国家排最前，冷却国家兜底垫底");

    // 经 DbWriter 持久化后重新加载，统计不丢失。
    rt.block_on(async {
        writer.call(move |s| s.upsert_sms_offer_stat(&fast_row)).await.unwrap();
        writer.call(move |s| s.upsert_sms_offer_stat(&bad_row)).await.unwrap();
    });
    drop(writer);

    let store = Store::open(&db).unwrap();
    let reloaded = OfferTracker::load_from_store(&store).unwrap();
    assert_eq!(reloaded.snapshot("smsbower", "1").codes_received, 5);
    assert_eq!(reloaded.snapshot("smsbower", "2").timeouts, OFFER_TIMEOUT_COOLDOWN_THRESHOLD as u64);
    assert_eq!(adaptive_poll_interval_secs(2, 2), 3);
    assert_eq!(adaptive_poll_interval_secs(20, 2), 2);
    assert_eq!(adaptive_poll_interval_secs(90, 2), 4);
    assert_eq!(adaptive_poll_interval_secs(90, 10), 15);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn order_action_live_grace_window_prevents_immediate_reconcile_race() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-orders-grace-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("orders.db");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    let now = store::now_ts();
    store
        .enqueue_phone_order_action_with_delay("a@example.invalid", "smsbower", "act-live", "cancel", 30)
        .unwrap();
    assert!(store.list_due_phone_order_actions(now).unwrap().is_empty(), "宽限期内后台对账不得抢跑");
    assert_eq!(store.list_due_phone_order_actions(now + 31).unwrap().len(), 1, "宽限期后后台对账接管");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_rejected_tracks_usable_rate_and_triggers_cooldown() {
    use kestrel::flow::sms::{
        OfferTracker, SmsOffer, OFFER_VALIDATE_REJECT_COOLDOWN_SECS,
    };

    let tracker = OfferTracker::new();
    let now = 10_000u64;

    // 模拟线上 country=151：到码 10 次，其中 6 次 phone_suspended（60% >= 50%）
    for _ in 0..10 {
        tracker.record_code_received("smsbower", "151", 28.0, "0.03");
    }
    let mut bad = None;
    for _ in 0..6 {
        bad = Some(tracker.record_validate_rejected("smsbower", "151", now));
    }
    let bad = bad.unwrap();
    assert_eq!(bad.validate_rejected, 6);
    assert_eq!(bad.total_spend_micros, 300_000, "支持报价回退记账，不再全为 0");
    assert!(bad.is_cooling(now + 10), "高收码后失败率必须自动进入冷却");
    assert_eq!(bad.cooldown_until_secs, now + OFFER_VALIDATE_REJECT_COOLDOWN_SECS);
    assert!(
        bad.smoothed_usable_rate() < bad.smoothed_arrival_rate(),
        "可用到码率必须低于原始到码率"
    );

    // 仅再次到码不应清除校验失败率引发的冷却
    let after_code_only = tracker.record_code_received("smsbower", "151", 25.0, "0.03");
    assert!(after_code_only.is_cooling(now + 10));

    // 正常国家 102：10 次到码 0 拒
    for _ in 0..10 {
        tracker.record_code_received("smsbower", "102", 22.0, "0.04");
        tracker.record_validate_ok("smsbower", "102");
    }

    let cfg = SmsConfig::from_lookup(|k| match k {
        "SMS_PROVIDER" => Some("smsbower".into()),
        "SMS_MAX_PRICE" => Some("0.10".into()),
        _ => None,
    })
    .unwrap();
    let ranked = tracker.rank_offers(
        vec![
            SmsOffer { country: "151".into(), cost: 0.03, count: 500 },
            SmsOffer { country: "99".into(), cost: 0.03, count: 100 },
            SmsOffer { country: "102".into(), cost: 0.04, count: 50 },
        ],
        &cfg,
        now + 10,
    );
    let ids: Vec<&str> = ranked.iter().map(|o| o.country.as_str()).collect();
    assert_eq!(ids, vec!["102", "99", "151"], "高 phone_suspended 冷却国家应垫底");

    // 验证清除冷却同时重置 consecutive_validate_rejected
    let cleared = tracker.clear_cooldown(Some("smsbower"), Some("151"));
    assert_eq!(cleared, 1);
    let after_clear = tracker.snapshot("smsbower", "151");
    assert!(!after_clear.is_cooling(now + 10));
    assert_eq!(after_clear.consecutive_validate_rejected, 0);
}

#[test]
fn rank_offers_demotes_zero_send_pass_dead_countries_below_fresh_candidates() {
    use kestrel::flow::sms::{OfferTracker, SmsOffer};

    let tracker = OfferTracker::new();
    // 模拟线上废国 80（连续 20 次发码被拒，0 次发出）
    for _ in 0..20 {
        tracker.record_send_rejected("smsbower", "80");
    }
    // 有效国家 102（虽有部分拒号，但发出后到码率高）
    for _ in 0..5 {
        tracker.record_send_rejected("smsbower", "102");
        tracker.record_code_received("smsbower", "102", 18.0, "0.04");
    }
    let cfg = SmsConfig::from_lookup(|k| match k {
        "SMS_PROVIDER" => Some("smsbower".into()),
        "SMS_MAX_PRICE" => Some("0.06".into()),
        _ => None,
    })
    .unwrap();
    let ranked = tracker.rank_offers(
        vec![
            SmsOffer { country: "80".into(), cost: 0.02, count: 5000 },
            SmsOffer { country: "99".into(), cost: 0.04, count: 100 },
            SmsOffer { country: "102".into(), cost: 0.04, count: 50 },
        ],
        &cfg,
        10_000,
    );
    let ids: Vec<&str> = ranked.iter().map(|o| o.country.as_str()).collect();
    assert_eq!(ids, vec!["102", "99", "80"], "0 通过废国即使更便宜也必须排在未测国家和有效国家之后");
}

#[test]
fn store_v6_migrates_legacy_tables_and_tracks_cost_reason_and_early_cancel() {
    use rusqlite::Connection;
    let dir = std::env::temp_dir().join(format!(
        "sentinel-v6-migrate-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("legacy.db");

    // 创建旧版（v3/v4）精简表结构并写入历史数据
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE sms_offer_stats (
                provider TEXT NOT NULL, country TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, sent_ok INTEGER NOT NULL DEFAULT 0,
                codes_received INTEGER NOT NULL DEFAULT 0, timeouts INTEGER NOT NULL DEFAULT 0,
                number_rejected INTEGER NOT NULL DEFAULT 0, ewma_wait_secs REAL,
                total_spend_micros INTEGER NOT NULL DEFAULT 0, consecutive_timeouts INTEGER NOT NULL DEFAULT 0,
                cooldown_until_secs INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, country)
            );
            INSERT INTO sms_offer_stats(provider, country, sent_ok, codes_received) VALUES('smsbower', '151', 25, 10);
            CREATE TABLE phone_order_actions (
                activation_id TEXT PRIMARY KEY, email TEXT NOT NULL DEFAULT '',
                provider TEXT NOT NULL DEFAULT '', desired_action TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT '', next_attempt_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0,
                done_at INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO phone_order_actions(activation_id, email, provider, desired_action, status)
                VALUES('old-1', 'u@example.invalid', 'smsbower', 'complete', 'done');",
        )
        .unwrap();
    }

    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), store::SCHEMA_VERSION);

    let stats = store.load_sms_offer_stats().unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].codes_received, 10);
    assert_eq!(stats[0].validate_rejected, 0);

    let old = store.get_phone_order_action("old-1").unwrap().unwrap();
    assert_eq!(old.status, "done");
    assert_eq!(old.reason, "");

    let now = store::now_ts();
    store
        .enqueue_phone_order_action_ext(
            "u2@example.invalid",
            "smsbower",
            "new-1",
            "cancel",
            0,
            "sms_timeout",
            35_000,
            "pending",
        )
        .unwrap();
    store
        .defer_phone_order_early_cancel("new-1", "EARLY_CANCEL_DENIED:45", now + 45)
        .unwrap();
    let row = store.get_phone_order_action("new-1").unwrap().unwrap();
    assert_eq!(row.reason, "sms_timeout");
    assert_eq!(row.quoted_price_micros, 35_000);
    assert_eq!(row.cost_status, "pending");
    assert_eq!(row.early_cancel_deferrals, 1);
    assert_eq!(row.attempts, 0, "早取消延期不得消耗常规失败重试次数");
    assert_eq!(row.next_attempt_at, now + 45);
    assert!(store.list_due_phone_order_actions(now + 10).unwrap().is_empty());
    assert_eq!(store.list_due_phone_order_actions(now + 46).unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn early_cancel_parser_and_activation_cost_helpers() {
    assert_eq!(sms::parse_early_cancel_secs("EARLY_CANCEL_DENIED"), Some(60));
    assert_eq!(sms::parse_early_cancel_secs("EARLY_CANCEL_DENIED:45"), Some(45));
    assert_eq!(sms::parse_early_cancel_secs("CANNOT_BEFORE_2_MIN"), Some(120));
    assert_eq!(sms::parse_early_cancel_secs("BAD_STATUS"), None);

    let act = sms::SmsActivation {
        provider: "smsbower".into(),
        activation_id: "1".into(),
        phone_number: "+10000000001".into(),
        price: String::new(),
        quoted_price_micros: 25_000,
        service: "dr".into(),
        country: "102".into(),
    };
    assert_eq!(act.effective_cost_micros(), 25_000);
    assert_eq!(act.effective_cost_text(), "0.025000");
    assert_eq!(act.cost_status_for("complete"), "pending");
    assert_eq!(act.cost_status_for("cancel"), "pending");

    let settled = sms::SmsActivation { price: "0.031".into(), ..act };
    assert_eq!(settled.effective_cost_micros(), 31_000);
    assert_eq!(settled.cost_status_for("complete"), "settled");
}

#[test]
fn cancel_rental_checked_rescues_code_and_handles_early_cancel_and_bad_status() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let responses = Arc::new(Mutex::new(Vec::<(&'static str, &'static str)>::new()));
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let r_clone = Arc::clone(&responses);
    let s_clone = Arc::clone(&seen);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // macOS 上非阻塞 listener 的 accepted stream 可能继承非阻塞标志；
                    // 此处必须阻塞读完整请求行，否则负载高时 read 会 WouldBlock 成空串，
                    // 测试 stub 仍回包但捕获到的 request line 为空（间歇误报）。
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("").to_string();
                    s_clone.lock().unwrap().push(line);
                    let (status, body) = r_clone.lock().unwrap().remove(0);
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = SmsConfig::from_lookup(|k| match k {
        "SMS_PROVIDER" => Some("smsbower".into()),
        "SMS_API_KEY" => Some(TEST_KEY.into()),
        _ => None,
    })
    .unwrap();
    let mut cfg = cfg;
    cfg.endpoint = format!("http://{addr}/stubs/handler_api.php");
    let vendor = SmsActivateVendor::new("smsbower");
    let client = http::Client::build_with_timeout(
        "test-ua",
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 10, retry_on_429: false },
        None,
        5,
    )
    .unwrap();
    let act = sms::SmsActivation {
        provider: "smsbower".into(),
        activation_id: "9001".into(),
        phone_number: "+10000000001".into(),
        ..Default::default()
    };

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // 1) 取消前 getStatus 已到码 → 直接返回 CodeArrived，不发 setStatus(8)
    *responses.lock().unwrap() = vec![("200 OK", "STATUS_OK:123456")];
    seen.lock().unwrap().clear();
    let res = rt.block_on(sms::cancel_rental_checked(&client, &cfg, &vendor, &act));
    assert_eq!(res, sms::CancelResult::CodeArrived("123456".into()));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(seen.lock().unwrap()[0].contains("action=getStatus"));

    // 2) getStatus=WAIT → setStatus(8) 返回 EARLY_CANCEL_DENIED:42 → Deferred(42s)
    *responses.lock().unwrap() = vec![
        ("200 OK", "STATUS_WAIT_CODE"),
        ("200 OK", "EARLY_CANCEL_DENIED:42"),
    ];
    seen.lock().unwrap().clear();
    let res = rt.block_on(sms::cancel_rental_checked(&client, &cfg, &vendor, &act));
    assert!(matches!(res, sms::CancelResult::EarlyCancelDeferred { wait_secs: 42, .. }));

    // 3) getStatus=WAIT → setStatus(8) 返回 BAD_STATUS → 二次 getStatus 返回晚到码
    *responses.lock().unwrap() = vec![
        ("200 OK", "STATUS_WAIT_CODE"),
        ("200 OK", "BAD_STATUS"),
        ("200 OK", "STATUS_OK:654321"),
    ];
    let res = rt.block_on(sms::cancel_rental_checked(&client, &cfg, &vendor, &act));
    assert_eq!(res, sms::CancelResult::CodeArrived("654321".into()));

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server.join();
}

//! 注册流程骨架的离线单测：OTP 提取 / TOTP 已知向量 / SQLite / 配置解析 / 请求构造。
//!
//! 全部不联网：HTTP 层只测纯逻辑（重试策略、代理规范化、请求描述），
//! 编排层只测 dry-run 计划构造。

use kestrel::flow::auth::{self, AuthRequestBuilder, Intent, Landing};
use kestrel::flow::email::{self, EmailApiConfig};
use kestrel::flow::http::{self, Method, RequestSpec, RetryPolicy};
use kestrel::flow::otp;
use kestrel::flow::store::{self, Account, Store};
use kestrel::flow::twofa;
use kestrel::flow::{self, RegisterConfig, RegisterIdentity, SentinelToken, SentinelTokenSource};
use std::collections::{HashMap, HashSet};

fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |key: &str| map.get(key).cloned()
}

// ─────────────────────────── OTP 提取 ───────────────────────────

#[test]
fn otp_extracts_six_digits_with_boundaries() {
    assert_eq!(
        otp::extract_otp("Your code is 778324, expires in 10 minutes"),
        Some("778324".to_string())
    );
    // 前后紧邻数字不算 6 位码（对齐 Python 的 (?<!\d)(\d{6})(?!\d)）
    assert_eq!(otp::extract_otp("order 1234567 shipped"), None);
    assert_eq!(otp::extract_otp("id 12345"), None);
    assert_eq!(otp::extract_otp("no digits here"), None);
    assert_eq!(otp::extract_all("a 111111 b 222222 c"), vec!["111111", "222222"]);
}

const SAMPLE_INBOX_HTML: &str = r#"
<html><body>
  <article>
    <div class="meta">时间：2026-10-27 02:33:10</div>
    <div class="code">778324</div>
  </article>
  <article>
    <div class="meta">时间：2026-10-27 02:30:00</div>
    <div class="code">111111</div>
  </article>
</body></html>
"#;

#[test]
fn otp_extracts_from_inbox_cards() {
    let cards = otp::parse_cards(SAMPLE_INBOX_HTML);
    assert_eq!(cards.len(), 2, "应解析出 2 张卡片: {cards:?}");
    assert_eq!(cards[0].otp(), Some("778324".to_string()));
    assert_eq!(cards[1].otp(), Some("111111".to_string()));
    assert!(cards[0].meta[0].contains("2026-10-27"));
}

#[test]
fn otp_card_timestamp_parsing() {
    // 2026-10-27 02:33:10 UTC
    assert_eq!(
        otp::parse_meta_timestamp("时间：2026-10-27 02:33:10"),
        Some(1_793_068_390)
    );
    assert_eq!(otp::parse_meta_timestamp("Time: 2026/10/27 02:33"), Some(1_793_068_380));
    assert_eq!(otp::parse_meta_timestamp("no timestamp"), None);
}

#[test]
fn otp_selects_newest_fresh_card() {
    // after_ts 早于最新卡片 → 取最新那张
    let code = otp::select_fresh_otp(SAMPLE_INBOX_HTML, Some(1_793_068_000), &HashSet::new());
    assert_eq!(code, Some("778324".to_string()));

    // after_ts 晚于全部卡片 → 都不新鲜
    let code = otp::select_fresh_otp(SAMPLE_INBOX_HTML, Some(1_793_069_999), &HashSet::new());
    assert_eq!(code, None);
}

#[test]
fn otp_undated_cards_must_differ_from_baseline() {
    let html = r#"
    <article><div class="code">222222</div></article>
    <article><div class="code">333333</div></article>
    "#;
    let baseline: HashSet<String> = ["222222".to_string()].into_iter().collect();
    assert_eq!(
        otp::select_fresh_otp(html, Some(1_793_068_000), &baseline),
        Some("333333".to_string())
    );
}

// ─────────────────────────── TOTP（RFC 6238 向量）───────────────────────────

const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"

#[test]
fn totp_rfc6238_sha1_vectors() {
    // RFC 6238 附录 B（SHA1，8 位）
    let cases: &[(u64, &str)] = &[
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_111_111_111, "14050471"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
        (20_000_000_000, "65353130"),
    ];
    for (t, expected) in cases {
        assert_eq!(
            twofa::totp_at(RFC_SECRET_B32, *t, 8, 30).unwrap(),
            *expected,
            "T={t} 的 TOTP 不符"
        );
    }
}

#[test]
fn hotp_six_digits_and_secret_normalization() {
    // 6 位 = 8 位向量的后 6 位
    assert_eq!(twofa::hotp(RFC_SECRET_B32, 1, 6).unwrap(), "287082");
    // base32 容忍小写/空格/无 padding
    assert_eq!(
        twofa::hotp("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 1, 6).unwrap(),
        "287082"
    );
    assert_eq!(
        twofa::decode_secret(RFC_SECRET_B32).unwrap(),
        b"12345678901234567890".to_vec()
    );
    assert!(twofa::hotp("not-base32!!", 1, 6).is_err());
}

#[test]
fn totp_verify_allows_one_step_window() {
    let code_at_1111111109 = twofa::totp_at(RFC_SECRET_B32, 1_111_111_109, 6, 30).unwrap();
    // 30 秒后（下一个窗口）仍然接受
    assert!(twofa::verify_totp_at(RFC_SECRET_B32, &code_at_1111111109, 1_111_111_111).unwrap());
    // 明显过期（3 个窗口之后）不接受
    assert!(!twofa::verify_totp_at(RFC_SECRET_B32, &code_at_1111111109, 1_111_111_191).unwrap());
    // 错误码不接受
    assert!(!twofa::verify_totp_at(RFC_SECRET_B32, "000000", 1_111_111_109).unwrap());
}

// ─────────────────────────── SQLite ───────────────────────────

#[test]
fn store_creates_schema_and_roundtrips_account() {
    let store = Store::open_in_memory().unwrap();
    store.init().unwrap();
    // 幂等
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), store::SCHEMA_VERSION);
    assert_eq!(store.count().unwrap(), 0);

    let mut account = Account::new("user@example.invalid", "P@ssw0rd-123456");
    account.access_token = "at-123".to_string();
    account.totp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string();
    account.cookies = "oai-did=abc; __Secure-next-auth.session-token=def".to_string();
    account.status = "registered".to_string();
    let id = store.save_account(&account).unwrap();
    assert!(id > 0);

    let loaded = store.get_account("user@example.invalid").unwrap().unwrap();
    assert_eq!(loaded.email, account.email);
    assert_eq!(loaded.password, account.password);
    assert_eq!(loaded.access_token, "at-123");
    assert_eq!(loaded.totp_secret, account.totp_secret);
    assert!(loaded.cookies.contains("oai-did=abc"));
    assert_eq!(loaded.status, "registered");
    assert_eq!(store.count().unwrap(), 1);
}

#[test]
fn store_upsert_keeps_single_row() {
    let store = Store::open_in_memory().unwrap();
    store.init().unwrap();

    let mut account = Account::new("dup@example.invalid", "first-password");
    let id1 = store.save_account(&account).unwrap();

    account.password = "second-password".to_string();
    account.status = "registered".to_string();
    let id2 = store.save_account(&account).unwrap();

    assert_eq!(id1, id2, "upsert 不应新增行");
    assert_eq!(store.count().unwrap(), 1);
    let loaded = store.get_account("dup@example.invalid").unwrap().unwrap();
    assert_eq!(loaded.password, "second-password");
    assert_eq!(loaded.status, "registered");
    assert_eq!(store.list_accounts(10).unwrap().len(), 1);
}

// ─────────────────────────── 配置解析 ───────────────────────────

#[test]
fn config_defaults_are_dry_run() {
    let cfg = RegisterConfig::from_lookup(lookup_from(&[])).unwrap();
    assert_eq!(cfg.count, 1);
    assert!(cfg.dry_run, "默认必须 dry-run");
    assert!(cfg.email_api.is_none());
    assert!(cfg.proxy.is_none());
    assert!(!cfg.enable_2fa);
    assert_eq!(cfg.db_path.to_string_lossy(), "data/kestrel.db");
    assert_eq!(cfg.otp_max_wait_secs, 180);
    assert_eq!(cfg.otp_poll_interval_secs, 3);
    cfg.require_live_prerequisites().unwrap(); // dry-run 不要求邮箱 API
}

#[test]
fn config_parses_values_and_clamps_interval() {
    let cfg = RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_COUNT", " 3 "),
        ("SENTINEL_ENABLE_2FA", "true"),
        ("OTP_MAX_WAIT", "60"),
        ("OTP_POLL_INTERVAL", "0"),
        ("SENTINEL_PROXY", "127.0.0.1:7890"),
        ("REG_MAIL_API_BASE_URL", "https://mail.example.invalid/"),
        ("REG_MAIL_API_TOKEN", "token-abc"),
        ("SENTINEL_LIVE_REGISTER", "1"),
    ]))
    .unwrap();

    assert_eq!(cfg.count, 3);
    assert!(cfg.enable_2fa);
    assert_eq!(cfg.otp_max_wait_secs, 60);
    assert_eq!(cfg.otp_poll_interval_secs, 1, "轮询间隔 0 会被夹到 1");
    assert_eq!(cfg.proxy.as_deref(), Some("127.0.0.1:7890"));
    assert!(!cfg.dry_run);
    let api = cfg.email_api.as_ref().expect("邮箱 API 应已解析");
    assert_eq!(api.base_url, "https://mail.example.invalid");
    assert_eq!(api.token, "token-abc");
    cfg.require_live_prerequisites().unwrap();
}

#[test]
fn config_rejects_bad_values_with_clear_errors() {
    let err = RegisterConfig::from_lookup(lookup_from(&[("SENTINEL_COUNT", "abc")])).unwrap_err();
    assert!(format!("{err:#}").contains("KESTREL_COUNT"), "错误信息应点名变量: {err:#}");

    let cfg = RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_COUNT", "2"),
        ("KESTREL_COUNT", "5"),
    ]))
    .unwrap();
    assert_eq!(cfg.count, 5, "KESTREL_* 必须优先于历史 SENTINEL_*");

    let err = RegisterConfig::from_lookup(lookup_from(&[("SENTINEL_COUNT", "0")])).unwrap_err();
    assert!(format!("{err:#}").contains("必须 >= 1"));

    let err = RegisterConfig::from_lookup(lookup_from(&[("REG_MAIL_API_BASE_URL", "http://x.invalid")]))
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("https://") && msg.contains("REG_MAIL_ALLOW_INSECURE"), "{msg}");

    let err = RegisterConfig::from_lookup(lookup_from(&[("SENTINEL_PROXY", "::bad::proxy::")]))
        .unwrap_err();
    assert!(format!("{err:#}").contains("代理"), "{err:#}");
}

#[test]
fn config_live_mode_requires_email_api() {
    let cfg = RegisterConfig::from_lookup(lookup_from(&[("SENTINEL_LIVE_REGISTER", "1")])).unwrap();
    let err = cfg.require_live_prerequisites().unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("REG_MAIL_API_BASE_URL"), "{msg}");
}

#[test]
fn config_rejects_token_without_base_url() {
    let err = RegisterConfig::from_lookup(lookup_from(&[("REG_MAIL_API_TOKEN", "t")])).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("REG_MAIL_API_TOKEN") && msg.contains("REG_MAIL_API_BASE_URL"), "{msg}");
}

// ─────────────────────────── 邮箱 API 客户端 ───────────────────────────

#[test]
fn email_config_from_env_values() {
    assert!(EmailApiConfig::from_lookup(&lookup_from(&[])).unwrap().is_none());

    let cfg = EmailApiConfig::from_lookup(&lookup_from(&[
        ("REG_MAIL_API_BASE_URL", "https://mail.example.invalid///"),
        ("REG_MAIL_API_TOKEN", " tok "),
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(cfg.base_url, "https://mail.example.invalid");
    assert_eq!(cfg.token, "tok");
    assert!(!cfg.allow_insecure);
    assert_eq!(
        cfg.endpoint("mailboxes"),
        "https://mail.example.invalid/mailboxes"
    );

    // token 可选：只给 base_url 也能用，请求不带 Authorization
    let anon = EmailApiConfig::from_lookup(&lookup_from(&[(
        "REG_MAIL_API_BASE_URL",
        "https://m.example.invalid/",
    )]))
    .unwrap()
    .unwrap();
    assert_eq!(anon.token, "");
    let client = email::MailApiClient::new_offline(anon);
    let spec = client.create_mailbox_spec(None, None);
    assert_eq!(spec.method, Method::Post);
    assert_eq!(spec.url, "https://m.example.invalid/mailboxes");
    assert!(spec.header("authorization").is_none(), "token 为空不该发鉴权头");
}

#[test]
fn email_allows_insecure_only_with_opt_in() {
    // http:// + 未开逃生门 → 拒绝，并点名叫用户设 REG_MAIL_ALLOW_INSECURE
    let err = EmailApiConfig::from_lookup(&lookup_from(&[(
        "REG_MAIL_API_BASE_URL",
        "http://127.0.0.1:8899/api/v1",
    )]))
    .unwrap_err();
    assert!(format!("{err:#}").contains("REG_MAIL_ALLOW_INSECURE"), "{err:#}");

    // http:// + 逃生门 + 回环 → 放行
    let cfg = EmailApiConfig::from_lookup(&lookup_from(&[
        ("REG_MAIL_API_BASE_URL", "http://127.0.0.1:8899/api/v1"),
        ("REG_MAIL_ALLOW_INSECURE", "1"),
    ]))
    .unwrap()
    .unwrap();
    assert!(cfg.allow_insecure);
    assert_eq!(
        cfg.endpoint("mailboxes"),
        "http://127.0.0.1:8899/api/v1/mailboxes"
    );

    // http:// + 逃生门 + **非回环**（自建 http://IP:PORT）→ 也放行
    let remote = EmailApiConfig::from_lookup(&lookup_from(&[
        ("REG_MAIL_API_BASE_URL", "http://198.51.100.7:28012/api/plus/v4"),
        ("REG_MAIL_ALLOW_INSECURE", "1"),
    ]))
    .unwrap()
    .unwrap();
    assert!(remote.allow_insecure);
    assert_eq!(
        remote.endpoint("getcode"),
        "http://198.51.100.7:28012/api/plus/v4/getcode"
    );

    // 非回环 http:// 未开逃生门 → 仍然拒绝（默认安全，点名开关）
    let err = EmailApiConfig::from_lookup(&lookup_from(&[(
        "REG_MAIL_API_BASE_URL",
        "http://198.51.100.7:28012/api/plus/v4",
    )]))
    .unwrap_err();
    assert!(format!("{err:#}").contains("REG_MAIL_ALLOW_INSECURE"), "{err:#}");

    // 逃生门开关的解析（大小写 / 多种真值）
    for raw in ["1", "true", "YES", "on"] {
        assert!(
            email::allow_insecure_from_lookup(&lookup_from(&[(
                "REG_MAIL_ALLOW_INSECURE",
                raw
            )])),
            "{raw} 应视为开启"
        );
    }
    for raw in ["0", "false", "off", "no", ""] {
        assert!(
            !email::allow_insecure_from_lookup(&lookup_from(&[(
                "REG_MAIL_ALLOW_INSECURE",
                raw
            )])),
            "{raw} 应视为关闭"
        );
    }

    assert!(email::is_loopback_url("http://127.0.0.1:8899/x"));
    assert!(email::is_loopback_url("http://localhost:8899/x"));
    assert!(email::is_loopback_url("http://[::1]:8899/x"));
    assert!(!email::is_loopback_url("http://mail.example.invalid/x"));
    assert_eq!(
        email::url_host("http://203.0.113.7:8080/api/x?id=a@b").as_deref(),
        Some("203.0.113.7")
    );
}

#[test]
fn email_parses_mailbox_and_error_responses() {
    let mailbox = email::parse_mailbox_response(
        201,
        r#"{"email":"a@example.invalid","code_url":"https://mail.example.invalid/c/abc","expires_at":"2026-10-27T03:00:00Z"}"#,
        false,
    )
    .unwrap();
    assert_eq!(mailbox.email, "a@example.invalid");
    assert!(mailbox.code_url.starts_with("https://"));
    assert_eq!(mailbox.expires_at.as_deref(), Some("2026-10-27T03:00:00Z"));

    let err = email::parse_mailbox_response(401, r#"{"error":"unauthorized"}"#, false).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("HTTP 401") && msg.contains("unauthorized"), "{msg}");

    // 非 https 的取码页地址默认拒绝
    let err = email::parse_mailbox_response(
        201,
        r#"{"email":"a@example.invalid","code_url":"http://insecure/c/abc"}"#,
        false,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("https"), "{err:#}");

    // 逃生门下的回环 http 取码页可以解析（本地 mock）
    let local = email::parse_mailbox_response(
        201,
        r#"{"email":"a@example.invalid","code_url":"http://127.0.0.1:8899/inbox/abc"}"#,
        true,
    )
    .unwrap();
    assert_eq!(local.code_url, "http://127.0.0.1:8899/inbox/abc");

    assert!(email::parse_health_response(200, r#"{"ok":true}"#).is_ok());
    assert!(email::parse_health_response(200, r#"{"ok":false}"#).is_err());
}

// ─────────────────────────── 请求构造 / 响应解析 ───────────────────────────

#[test]
fn auth_builder_produces_expected_requests() {
    let builder = AuthRequestBuilder::new("UA/1.0", "en-US,en;q=0.9", "device-1234");
    let st = SentinelToken {
        token: "sentinel-token".to_string(),
        so_token: Some("so-token".to_string()),
    };

    let spec = builder.authorize_continue("a@example.invalid", "sentinel-token", "signup");
    assert_eq!(spec.method, Method::Post);
    assert_eq!(spec.url, auth::EP_AUTHORIZE_CONTINUE);
    assert_eq!(spec.header(auth::HDR_SENTINEL), Some("sentinel-token"));
    let body = spec.body.as_ref().unwrap();
    assert_eq!(body["username"]["value"], "a@example.invalid");
    assert_eq!(body["username"]["kind"], "email");
    assert_eq!(body["screen_hint"], "signup");
    assert_eq!(spec.header(auth::HDR_DEVICE_ID), Some("device-1234"));
    assert!(spec.header(auth::HDR_INVOCATION_ID).is_some());
    assert_eq!(spec.header(auth::HDR_NAVIGATION_ID), Some(builder.navigation_id().as_str()));

    let spec = builder.register_password("a@example.invalid", "P@ss-1234", &st);
    assert_eq!(spec.url, auth::EP_USER_REGISTER);
    assert_eq!(spec.header(auth::HDR_SENTINEL_SO), Some("so-token"));
    let body = spec.body.unwrap();
    assert_eq!(body["username"], "a@example.invalid");
    assert_eq!(body["password"], "P@ss-1234");

    let spec = builder.send_otp(&st);
    assert_eq!(spec.method, Method::Get);
    assert_eq!(spec.url, auth::EP_OTP_SEND);
    assert!(spec.body.is_none());

    let spec = builder.verify_otp("778324", &st);
    assert_eq!(spec.url, auth::EP_OTP_VALIDATE);
    assert_eq!(spec.body.unwrap()["code"], "778324");

    let spec = builder.create_account_with("James Smith", "1990-05-17", &st);
    assert_eq!(spec.url, auth::EP_CREATE_ACCOUNT);
    let body = spec.body.unwrap();
    assert_eq!(body["name"], "James Smith");
    assert_eq!(body["birthdate"], "1990-05-17");

    // 每次调用都铸新的 invocation id，但同文档内 navigation id 不变
    let a = builder.verify_otp("111111", &st);
    let b = builder.create_account(&st);
    assert_ne!(
        a.header(auth::HDR_INVOCATION_ID),
        b.header(auth::HDR_INVOCATION_ID)
    );
    assert_eq!(
        a.header(auth::HDR_NAVIGATION_ID),
        b.header(auth::HDR_NAVIGATION_ID)
    );
    // 整页导航后换成新值
    let old = builder.navigation_id();
    let new = builder.new_document_navigation();
    assert_ne!(old, new);
    assert_eq!(builder.navigation_id(), new);
}

#[test]
fn auth_parses_responses_and_errors() {
    let parsed = auth::parse_authorize_continue(
        r#"{"page":{"type":"email_otp_verification"},"continue_url":"https://auth.openai.com/email-verification"}"#,
    )
    .unwrap();
    assert_eq!(parsed.page.as_ref().unwrap().kind, "email_otp_verification");
    assert!(parsed.continue_url.contains("/email-verification"));

    let empty = auth::parse_authorize_continue("").unwrap();
    assert!(empty.page.is_none() && empty.continue_url.is_empty());

    assert!(auth::parse_create_account("not json").is_err());
    let created = auth::parse_create_account(r#"{"continue_url":"https://chatgpt.com/"}"#).unwrap();
    assert_eq!(created.continue_url, "https://chatgpt.com/");

    let msg = auth::describe_api_error(
        409,
        r#"{"error":{"message":"invalid_state","code":"invalid_state"}}"#,
    );
    assert!(msg.contains("409") && msg.contains("invalid_state"), "{msg}");
}

#[test]
fn auth_classifies_landing_urls() {
    assert_eq!(
        auth::classify_landing("https://auth.openai.com/create-account/password", Intent::Signup),
        Landing::New
    );
    assert_eq!(
        auth::classify_landing("https://auth.openai.com/email-verification", Intent::Signup),
        Landing::New
    );
    assert_eq!(
        auth::classify_landing("https://auth.openai.com/email-verification", Intent::Login),
        Landing::Existing
    );
    assert_eq!(
        auth::classify_landing("https://auth.openai.com/log-in/password", Intent::Signup),
        Landing::Existing
    );
    assert_eq!(auth::classify_landing("", Intent::Signup), Landing::Unknown);
    assert_eq!(
        auth::classify_landing("https://auth.openai.com/whatever", Intent::Signup),
        Landing::Unknown
    );
}

#[test]
fn auth_random_identity_looks_sane() {
    let password = auth::random_password(16);
    assert_eq!(password.chars().count(), 16);
    assert!(password.chars().any(|c| c.is_ascii_lowercase()));
    assert!(password.chars().any(|c| c.is_ascii_uppercase()));
    assert!(password.chars().any(|c| c.is_ascii_digit()));
    assert!(password.chars().any(|c| !c.is_ascii_alphanumeric()));

    let name = auth::random_name();
    assert_eq!(name.split(' ').count(), 2, "姓名应为两段: {name}");

    let birthdate = auth::random_birthdate();
    let year: u32 = birthdate[..4].parse().unwrap();
    assert!((1985..=2000).contains(&year), "生日年份越界: {birthdate}");
}

#[test]
fn http_retry_policy_and_proxy_normalization() {
    let policy = RetryPolicy::default();
    assert_eq!(policy.max_attempts, 3);
    assert!(policy.should_retry(1, None), "传输错误应重试");
    assert!(policy.should_retry(1, Some(500)));
    assert!(policy.should_retry(1, Some(429)));
    assert!(!policy.should_retry(1, Some(404)));
    assert!(!policy.should_retry(3, Some(500)), "达到上限后不再重试");
    assert_eq!(policy.delay_ms(1), 400);
    assert_eq!(policy.delay_ms(2), 800);
    assert_eq!(policy.delay_ms(3), 1600);

    let no_429 = RetryPolicy {
        retry_on_429: false,
        ..RetryPolicy::default()
    };
    assert!(!no_429.should_retry(1, Some(429)));

    assert_eq!(
        http::normalize_proxy_url("127.0.0.1:7890").unwrap(),
        "http://127.0.0.1:7890"
    );
    assert_eq!(
        http::normalize_proxy_url("socks5://user:pass@10.0.0.1:1080").unwrap(),
        "socks5://user:pass@10.0.0.1:1080"
    );
    assert!(http::normalize_proxy_url("   ").is_err());
}

#[test]
fn http_request_spec_headers_and_redaction() {
    let mut spec = RequestSpec::get("demo", "https://example.invalid/x")
        .with_headers(vec![("accept".to_string(), "application/json".to_string())]);
    spec.set_header("Accept", "text/plain");
    assert_eq!(spec.header("accept"), Some("text/plain"));
    assert_eq!(spec.headers.len(), 1, "同名 header 应覆盖而不是追加");

    let mut spec = RequestSpec::post_json(
        "demo.post",
        "https://example.invalid/y",
        Some(vec![("openai-sentinel-token".to_string(), "0123456789abcdef".to_string())]),
        Some(serde_json::json!({"code": "123456"})),
    );
    let described = spec.describe_with_headers();
    assert!(described.contains("POST https://example.invalid/y"));
    assert!(!described.contains("0123456789abcdef"), "敏感头应脱敏: {described}");
    assert!(described.contains("123456"));

    spec.set_header("x-extra", "v");
    assert_eq!(spec.header("X-Extra"), Some("v"));
}

// ─────────────────────────── 2FA 请求构造 ───────────────────────────

#[test]
fn twofa_builds_enroll_and_activate_requests() {
    let builder = AuthRequestBuilder::new("UA/1.0", "en-US", "device-xyz");
    let st = SentinelToken::default();

    let info = twofa::mfa_info_spec(&builder, "at-1", &st);
    assert_eq!(info.method, Method::Get);
    assert_eq!(info.url, "https://chatgpt.com/backend-api/accounts/mfa_info");
    assert_eq!(info.header("authorization"), Some("Bearer at-1"));
    assert_eq!(info.header("referer"), Some(twofa::MFA_SECURITY_REFERER));
    assert_eq!(info.header("origin"), None, "同源 GET mfa_info 不得发 Origin");
    assert_eq!(info.header("content-type"), None, "无 body GET mfa_info 不得发 Content-Type");

    let info_ext = twofa::mfa_info_ext_spec(&builder, "at-1", "acct-1");
    assert_eq!(info_ext.header("referer"), Some(twofa::MFA_SECURITY_REFERER));
    assert_eq!(info_ext.header("origin"), None, "同源 GET mfa_info_ext 不得发 Origin");
    assert_eq!(info_ext.header("content-type"), None, "无 body GET mfa_info_ext 不得发 Content-Type");

    let enroll = twofa::enroll_spec(&builder, "at-1", &st);
    assert_eq!(enroll.url, "https://chatgpt.com/backend-api/accounts/mfa/enroll");
    assert_eq!(enroll.header("referer"), Some(twofa::MFA_SECURITY_REFERER));
    assert_eq!(enroll.header("origin"), Some("https://chatgpt.com"));
    assert_eq!(enroll.header("content-type"), Some("application/json"));
    assert_eq!(enroll.body.unwrap()["factor_type"], "totp");

    let activate = twofa::activate_spec(&builder, "at-1", "123456", "sess-9", &st);
    assert_eq!(
        activate.url,
        "https://chatgpt.com/backend-api/accounts/mfa/user/activate_enrollment"
    );
    assert_eq!(activate.header("referer"), Some(twofa::MFA_SECURITY_REFERER));
    assert_eq!(activate.header("origin"), Some("https://chatgpt.com"));
    assert_eq!(activate.header("content-type"), Some("application/json"));
    let body = activate.body.unwrap();
    assert_eq!(body["code"], "123456");
    assert_eq!(body["session_id"], "sess-9");
    assert_eq!(body["factor_type"], "totp");
}

#[test]
fn twofa_activate_settings_matches_reference_shape_and_distinct_fields() {
    let builder = AuthRequestBuilder::new("UA/1.0", "en-US", "device-xyz");
    let spec = twofa::activate_settings_spec(&builder, "at-1", "acct-uuid", "654321", "enroll-session");
    assert_eq!(spec.url, "https://chatgpt.com/backend-api/accounts/mfa/user/activate_enrollment");
    // Reference client uses generic backend target headers and browser same-origin fetch headers.
    assert_eq!(spec.header("x-openai-target-path"), Some("/backend-api/"));
    assert_eq!(spec.header("x-openai-target-route"), Some("/backend-api/"));
    assert_eq!(spec.header("sec-fetch-site"), Some("same-origin"));
    assert_eq!(spec.header("oai-language"), Some("en-US"));
    assert_eq!(spec.header("ChatGPT-Account-ID"), Some("acct-uuid"));
    let body = spec.body.unwrap();
    assert_eq!(body["code"], "654321");
    assert_eq!(body["factor_type"], "totp");
    assert_eq!(body["session_id"], "enroll-session");
    assert_eq!(body["source"], "settings");
}

#[test]
fn twofa_parses_enroll_and_mfa_info() {
    let parsed = twofa::parse_enroll(
        r#"{"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","session_id":"s-1","factor":{"id":"f-1"}}"#,
    )
    .unwrap();
    assert_eq!(parsed.session_id, "s-1");
    assert_eq!(parsed.factor_id(), "f-1");

    assert!(twofa::parse_enroll(r#"{"secret":"","session_id":"s"}"#).is_err());
    assert!(twofa::parse_enroll("nope").is_err());

    let info = twofa::parse_mfa_info(r#"{"mfa_enabled":true,"factors":{"totp":{"id":"f-1"}}}"#)
        .unwrap();
    assert!(twofa::already_enrolled(&info));
    let info = twofa::parse_mfa_info(r#"{"mfa_enabled":false}"#).unwrap();
    assert!(!twofa::already_enrolled(&info));
}

#[test]
fn twofa_mfa_info_accepts_live_array_shape() {
    // 线上 `GET mfa_info` 的真实形状：factors.totp 是数组（旧模型按对象解析会失败）。
    let live = r#"{
        "mfa_enabled": true,
        "mfa_enabled_v2": true,
        "native_default_factor_id": "f-1",
        "other_providers_without_mfa": [],
        "show_push_auth": false,
        "show_sms": true,
        "show_passkey": true,
        "factors": {
            "totp": [{"id":"f-1","factor_type":"totp","is_recovery":false,"metadata":null}],
            "push_auth": null,
            "passkeys": [],
            "sms": []
        }
    }"#;
    let info = twofa::parse_mfa_info(live).unwrap();
    assert!(info.mfa_enabled);
    assert_eq!(info.factors.as_ref().unwrap().totp.as_ref().unwrap().len(), 1);
    assert!(twofa::already_enrolled(&info));

    // mfa_enabled 但没有任何 totp 因子 → 不算已绑定
    let empty = twofa::parse_mfa_info(r#"{"mfa_enabled":true,"factors":{"totp":[]}}"#).unwrap();
    assert!(!twofa::already_enrolled(&empty));
    let null = twofa::parse_mfa_info(r#"{"mfa_enabled":true,"factors":{"totp":null}}"#).unwrap();
    assert!(!twofa::already_enrolled(&null));
    let absent = twofa::parse_mfa_info(r#"{"mfa_enabled":true,"factors":{}}"#).unwrap();
    assert!(!twofa::already_enrolled(&absent));
    // mfa_enabled=false 即使残留因子也不算
    let off = twofa::parse_mfa_info(r#"{"mfa_enabled":false,"factors":{"totp":[{"id":"f-1"}]}}"#)
        .unwrap();
    assert!(!twofa::already_enrolled(&off));
    assert!(twofa::parse_mfa_info("not json").is_err());
}

#[test]
fn twofa_activate_requires_explicit_success_true() {
    let ok = twofa::parse_activate(r#"{"success":true}"#).unwrap();
    assert!(ok.success);
    assert!(twofa::parse_activate(r#"{"success":false}"#).is_err());
    assert!(twofa::parse_activate(r#"{}"#).is_err());
    assert!(twofa::parse_activate("").is_err());
    assert!(twofa::parse_activate("not json").is_err());
}

// ─────────────────────────── 编排（dry-run，不联网）───────────────────────────

#[test]
fn dry_run_plan_is_offline_and_complete() {
    let cfg = RegisterConfig::default();
    assert!(cfg.dry_run);
    let identity = RegisterIdentity::placeholder();
    let plan = flow::build_plan(&cfg, &identity);
    let labels: Vec<&str> = plan.iter().map(|spec| spec.label).collect();

    assert_eq!(labels[0], "email.health");
    for expected in [
        "auth.authorize_continue",
        "auth.navigation",
        "auth.user_register",
        "auth.email_otp_send",
        "auth.email_otp_validate",
        "auth.create_account",
    ] {
        assert!(labels.contains(&expected), "计划缺 {expected}: {labels:?}");
    }
    assert!(!labels.contains(&"2fa.enroll"), "未开 2FA 时不该有 enroll");

    let cfg_2fa = RegisterConfig {
        enable_2fa: true,
        ..RegisterConfig::default()
    };
    let plan_2fa = flow::build_plan(&cfg_2fa, &identity);
    let labels_2fa: Vec<&str> = plan_2fa.iter().map(|spec| spec.label).collect();
    assert!(labels_2fa.contains(&"2fa.mfa_info"));
    assert!(labels_2fa.contains(&"2fa.enroll"));
    assert!(labels_2fa.contains(&"2fa.activate"));

    // 计划里不应出现真实 token：sentinel 头在日志里被脱敏
    let described = plan
        .iter()
        .map(|spec| spec.describe_with_headers())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(described.contains("dryrun+"));
    assert!(described.contains("<redacted>"), "sentinel 头应被脱敏: {described}");
    assert!(
        !described.contains("由 mint 生成>"),
        "占位 token 不应原样出现在日志里: {described}"
    );
}

#[test]
fn register_once_in_dry_run_does_not_touch_network() {
    let cfg = RegisterConfig::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let outcome = runtime.block_on(flow::register_once(&cfg)).unwrap();
    assert!(outcome.dry_run);
    assert!(!outcome.plan.is_empty());
    assert!(outcome.email.starts_with("dryrun+"));
    assert!(outcome.email.ends_with("@example.invalid"));
    assert_eq!(outcome.access_token, None);
    assert_eq!(outcome.account_id, None);
}

#[test]
fn missing_sentinel_source_reports_todo() {
    let err = flow::MissingSentinelSource
        .token("authorize_continue", "device-1")
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("TODO(mint)"), "{msg}");
    assert!(msg.contains("authorize_continue"), "{msg}");
}

// ─────────────────────── 静态邮箱池 / 代理清单 ───────────────────────

/// 建一个独立的临时目录（每个测试一套，避免互相踩）。
fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-rs-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn email_file_auto_imports_into_db_and_migrates_legacy_used() {
    let dir = temp_dir("email-file-migrate");
    let pool_path = dir.join("mails.txt");
    let used_path = dir.join("mails.txt.used");
    let db_path = dir.join("accounts.db");
    std::fs::write(
        &pool_path,
        "\u{feff}# header\n\
         u1@example.invalid----https://mail.example.invalid/c?link=1\n\
         u2@example.invalid----https://mail.example.invalid/c?link=2\n\
         bad-line-no-sep\n",
    )
    .unwrap();
    std::fs::write(&used_path, "u1@example.invalid\n").unwrap();

    let (created, updated, skipped, used_marked) =
        kestrel::flow::import_email_file_into_db(&pool_path, &db_path, false).unwrap();
    assert_eq!((created, updated, skipped, used_marked), (2, 0, 0, 1));

    // 幂等重跑不重复新增
    let (created2, _, skipped2, used2) =
        kestrel::flow::import_email_file_into_db(&pool_path, &db_path, false).unwrap();
    assert_eq!((created2, skipped2, used2), (0, 2, 0));

    let store = Store::open(&db_path).unwrap();
    let st = store.email_pool_stats().unwrap();
    assert_eq!((st.total, st.available, st.registered), (2, 1, 1));
    assert_eq!(
        store.get_email_pool_url("u2@example.invalid").unwrap().as_deref(),
        Some("https://mail.example.invalid/c?link=2")
    );
    let claimed = store.claim_next_email_pool(1000).unwrap().unwrap();
    assert_eq!(claimed.email, "u2@example.invalid");
    assert!(store.claim_next_email_pool(1001).unwrap().is_none());
}

#[test]
fn db_email_pool_concurrent_claim_never_duplicates() {
    let dir = temp_dir("email-db-concurrent");
    let db_path = dir.join("accounts.db");
    let pool_path = dir.join("mails.txt");
    let mut text = String::new();
    for i in 0..8 {
        text.push_str(&format!(
            "u{i}@example.invalid----https://mail.example.invalid/c?link={i}\n"
        ));
    }
    std::fs::write(&pool_path, text).unwrap();
    kestrel::flow::import_email_file_into_db(&pool_path, &db_path, false).unwrap();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = db_path.clone();
        handles.push(std::thread::spawn(move || {
            loop {
                let s = Store::open(&p).unwrap();
                match s.claim_next_email_pool(2000) {
                    Ok(Some(row)) => return row.email,
                    Ok(None) => panic!("expected an available email"),
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
        }));
    }
    let mut got: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    got.sort();
    got.dedup();
    assert_eq!(got.len(), 8, "8 个线程必须领取到 8 个不同邮箱: {got:?}");
}

#[test]
fn proxy_pool_parses_host_port_user_pass_and_rotates() {
    // 代理清单风格：host:port:user:pass
    let url = http::ProxyPool::parse_line("proxy.example.com:8080:user-abc:pass-word")
        .unwrap()
        .expect("应解析出一行");
    assert_eq!(url, "http://user-abc:pass-word@proxy.example.com:8080");

    // 无鉴权 / 带 scheme / 注释 / 非法端口
    assert_eq!(
        http::ProxyPool::parse_line("10.0.0.1:8080").unwrap().unwrap(),
        "http://10.0.0.1:8080"
    );
    assert_eq!(
        http::ProxyPool::parse_line("socks5h://127.0.0.1:10808")
            .unwrap()
            .unwrap(),
        "socks5h://127.0.0.1:10808"
    );
    assert!(http::ProxyPool::parse_line("").unwrap().is_none());
    assert!(http::ProxyPool::parse_line("# x").unwrap().is_none());
    assert!(http::ProxyPool::parse_line("host:notaport").is_err());
    assert!(http::ProxyPool::parse_line("hostonly").is_err());

    // userinfo 里的特殊字符要 percent-encode，否则 URL 会解析歪
    let encoded = http::ProxyPool::parse_line("h:1:u@x:p@ss").unwrap().unwrap();
    assert_eq!(encoded, "http://u%40x:p%40ss@h:1");

    // 文件 + 轮换：第 N 个账号用第 N % len 条
    let dir = temp_dir("proxy-pool");
    let path = dir.join("proxies.txt");
    std::fs::write(
        &path,
        "h1:1111:u1:p1\n\
         h2:2222:u2:p2\n\
         h3:3333:u3:p3\n",
    )
    .unwrap();
    let pool = http::ProxyPool::load(&path).unwrap();
    assert_eq!(pool.len(), 3);
    assert_eq!(pool.pick(0).unwrap(), "http://u1:p1@h1:1111");
    assert_eq!(pool.pick(1).unwrap(), "http://u2:p2@h2:2222");
    assert_eq!(pool.pick(2).unwrap(), "http://u3:p3@h3:3333");
    assert_eq!(pool.pick(3).unwrap(), "http://u1:p1@h1:1111", "取模轮换");
    assert_eq!(pool.pick(4).unwrap(), "http://u2:p2@h2:2222");
}

/// 一号一 IP：`{sid}` 必须逐账号换成互不相同的 8 位十六进制，且同一账号可复现。
#[test]
fn proxy_sid_template_derives_distinct_reproducible_sids() {
    let cfg = RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_PROXY", "us.example.io:3010"),
        ("SENTINEL_PROXY_SID_TEMPLATE", "ys6i-region-US-sid-{sid}-t-30:pass"),
        ("SENTINEL_PROXY_SID_SEED", "test-seed"),
        ("SENTINEL_LIVE_REGISTER", "1"),
    ]))
    .unwrap();

    let sid_of = |index: usize| -> String {
        let url = cfg.proxy_for_account(index).unwrap();
        url.split("sid-").nth(1).unwrap().split('-').next().unwrap().to_string()
    };
    let sids: Vec<String> = (0..8).map(sid_of).collect();
    for sid in &sids {
        assert_eq!(sid.len(), 8, "sid 必须定长 8 位十六进制: {sid}");
        assert!(sid.chars().all(|c| c.is_ascii_hexdigit()), "sid 只能是十六进制: {sid}");
    }
    let mut unique = sids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 8, "8 个账号必须 8 个不同 sid: {sids:?}");
    // 同一账号重试仍落同一 sid（→ 同一出口 IP）
    assert_eq!(sid_of(3), sids[3]);
    // host:port 原样保留，凭据只出现在 userinfo
    assert!(cfg.proxy_for_account(0).unwrap().contains("@us.example.io:3010"));

    // 模板直接写在 SENTINEL_PROXY 里也认
    let inline = RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_PROXY", "u-sid-{sid}-t-10:p@h:1"),
        ("SENTINEL_PROXY_SID_SEED", "test-seed"),
        ("SENTINEL_LIVE_REGISTER", "1"),
    ]))
    .unwrap();
    assert!(inline.proxy_sid_template.is_some());
    assert_ne!(inline.proxy_for_account(0), inline.proxy_for_account(1));
    let sid_from = |url: &str| -> String {
        url.split("sid-").nth(1).unwrap().split('-').next().unwrap().to_string()
    };
    assert_eq!(
        sid_from(&inline.proxy_for_account(0).unwrap()),
        sids[0],
        "同种子同下标 ⇒ 同 sid（不同 host/模板无影响）"
    );

    // 种子隔离不同次启动：分开跑 `-n 1`（下标都是 0）也必须拿到不同 sid；
    // 同种子则可跨进程复现（SENTINEL_PROXY_SID_SEED）。
    let seeded = |seed: &str| {
        RegisterConfig::from_lookup(lookup_from(&[
            ("SENTINEL_PROXY", "us.example.io:3010"),
            ("SENTINEL_PROXY_SID_TEMPLATE", "u-region-US-sid-{sid}-t-30:pass"),
            ("SENTINEL_PROXY_SID_SEED", seed),
            ("SENTINEL_LIVE_REGISTER", "1"),
        ]))
        .unwrap()
    };
    let run_a = seeded("run-A");
    let run_a_again = seeded("run-A");
    let run_b = seeded("run-B");
    assert_eq!(run_a.proxy_for_account(0), run_a_again.proxy_for_account(0));
    assert_ne!(run_a.proxy_for_account(0), run_b.proxy_for_account(0));
    // 不显式设种子时每次启动自动随机生成非空种子
    let auto = RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_PROXY", "us.example.io:3010"),
        ("SENTINEL_PROXY_SID_TEMPLATE", "u-region-US-sid-{sid}-t-30:pass"),
    ]))
    .unwrap();
    assert!(!auto.proxy_sid_seed.is_empty());

    // 不带占位符 = 老行为，整批一个出口
    let plain = RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_PROXY", "http://u:p@h:1"),
        ("SENTINEL_LIVE_REGISTER", "1"),
    ]))
    .unwrap();
    assert!(plain.proxy_sid_template.is_none());
    assert_eq!(plain.proxy_for_account(0), plain.proxy_for_account(5));

    // 模板缺 {sid} 直接报错，别静默退化成共用出口
    assert!(RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_PROXY", "http://h:1"),
        ("SENTINEL_PROXY_SID_TEMPLATE", "u:p"),
    ]))
    .is_err());
}

#[test]
fn mask_proxy_hides_credentials_but_shows_sid() {
    assert_eq!(
        flow::mask_proxy("http://ys6i-pass:sid-1a2b3c4d-t-30@proxy.example.com:3010"),
        "http://***:sid-1a2b3c4d@proxy.example.com:3010"
    );
    assert_eq!(
        flow::mask_proxy("http://user:pass@h:1"),
        "http://***:***@h:1"
    );
    assert_eq!(flow::mask_proxy("h:1"), "h:1");
}

#[test]
fn register_config_prefers_static_mail_pool_and_proxy_rotation() {
    let dir = temp_dir("config-pool");
    let mail = dir.join("mails.txt");
    std::fs::write(
        &mail,
        "s1@example.invalid----https://mail.example.invalid/c?link=1\n",
    )
    .unwrap();
    let proxies = dir.join("proxies.txt");
    std::fs::write(&proxies, "h1:1111:u1:p1\nh2:2222:u2:p2\n").unwrap();

    let cfg = RegisterConfig::from_lookup(lookup_from(&[
        ("REG_MAIL_EMAIL_FILE", mail.to_str().unwrap()),
        ("SENTINEL_PROXY_FILE", proxies.to_str().unwrap()),
        ("SENTINEL_LIVE_REGISTER", "1"),
    ]))
    .unwrap();

    // REG_MAIL_EMAIL_FILE 作为一次性导入源，不再要求 REG_MAIL_API_BASE_URL
    assert!(cfg.email_file.is_some());
    assert!(cfg.email_api.is_none());
    assert!(cfg.mailbox_source().contains("待导入邮箱文件"));
    cfg.require_live_prerequisites().unwrap();

    // 代理按账号轮换；`--proxy` 仍然优先
    assert_eq!(
        cfg.proxy_for_account(0).as_deref(),
        Some("http://u1:p1@h1:1111")
    );
    assert_eq!(
        cfg.proxy_for_account(1).as_deref(),
        Some("http://u2:p2@h2:2222")
    );
    assert_eq!(
        cfg.proxy_for_account(2).as_deref(),
        Some("http://u1:p1@h1:1111")
    );
    let mut with_proxy = cfg.clone();
    with_proxy.proxy = Some("socks5h://127.0.0.1:10808".to_string());
    assert_eq!(
        with_proxy.proxy_for_account(1).as_deref(),
        Some("socks5h://127.0.0.1:10808"),
        "单代理必须优先于清单"
    );

    // REG_MAIL_EMAIL_FILE 与 API 同时设置时，仍保留待导入文件优先级
    let both = RegisterConfig::from_lookup(lookup_from(&[
        ("REG_MAIL_EMAIL_FILE", mail.to_str().unwrap()),
        ("REG_MAIL_API_BASE_URL", "https://mail.example.invalid"),
        ("SENTINEL_LIVE_REGISTER", "1"),
    ]))
    .unwrap();
    assert!(both.email_file.is_some());
    assert!(both.mailbox_source().contains("待导入邮箱文件"));
}

#[test]
fn otp_reads_json_code_pages() {
    use std::collections::HashSet;

    let body = r#"{"code":"746194","cursor":149362,"kind":"code+link","link":"https://chatgpt.com","mail_time":"2026-11-17 15:25:50","ok":true,"received_at":1794929150,"recipient":"a@example.invalid","sender":"chatgpt <x@example.invalid>","status":"received","subject":"Your temporary ChatGPT verification code"}"#;

    let empty = HashSet::new();
    // 新鲜（received_at 不早于请求开始 - 5s）
    assert_eq!(
        otp::select_code_from_json(body, Some(1_794_929_100), &empty).as_deref(),
        Some("746194")
    );
    // 太旧（早于请求开始 5s 以上）→ 不是本次的码
    assert_eq!(
        otp::select_code_from_json(body, Some(1_794_930_000), &empty),
        None
    );
    // baseline 里已有 → 不算新
    let baseline: HashSet<String> = ["746194".to_string()].into_iter().collect();
    assert_eq!(otp::select_code_from_json(body, None, &baseline), None);

    // 嵌套 / 数字形态 / 毫秒时间戳也能读
    let nested = r#"{"ok":true,"data":{"otp":746195,"received_at":1794929150000}}"#;
    assert_eq!(
        otp::select_code_from_json(nested, Some(1_794_929_100), &empty).as_deref(),
        Some("746195")
    );

    // HTML 页面不会被误当成 JSON
    assert_eq!(
        otp::select_code_from_json("<html>123456</html>", None, &empty),
        None
    );
    // 非法 JSON 不 panic
    assert_eq!(otp::select_code_from_json("{\"code\":", None, &empty), None);
}

#[test]
fn otp_treats_pending_json_as_no_code() {
    use std::collections::HashSet;

    let empty = HashSet::new();
    // 实测形态：还没有验证码
    let pending = r#"{"code":"no_code","message":"暂未收到验证码","retryable":true,"success":false}"#;
    assert_eq!(
        otp::select_code_from_json(pending, None, &empty),
        None,
        "no_code 不能被当成验证码"
    );
    assert_eq!(
        otp::select_code_from_json(pending, Some(1_794_929_100), &empty),
        None
    );
    let reason = otp::json_pending_reason(pending).expect("应识别为待机响应");
    assert!(reason.contains("success=false"), "{reason}");

    // success=false 时即使带了 6 位数字也不取（避免把上一轮的码当新码）
    assert_eq!(
        otp::select_code_from_json(r#"{"success":false,"code":"123456"}"#, None, &empty),
        None
    );
    // 空 / null / 无 code 字段
    for body in [
        r#"{"code":null}"#,
        r#"{"code":""}"#,
        r#"{"message":"暂未收到验证码","retryable":true}"#,
        r#"{"ok":false,"retryable":true}"#,
    ] {
        assert_eq!(otp::select_code_from_json(body, None, &empty), None, "{body}");
        assert!(otp::json_pending_reason(body).is_some(), "{body}");
    }

    // 正常 6 位码 → 直接返回（且不算待机）
    let body = r#"{"code":"123456","message":"已收到","success":true}"#;
    assert_eq!(
        otp::select_code_from_json(body, None, &empty).as_deref(),
        Some("123456")
    );
    assert!(otp::json_pending_reason(body).is_none());

    // 嵌套：data.code / result.code / 数字形态
    assert_eq!(
        otp::select_code_from_json(
            r#"{"success":true,"data":{"code":"654321"}}"#,
            None,
            &empty
        )
        .as_deref(),
        Some("654321")
    );
    assert_eq!(
        otp::select_code_from_json(r#"{"result":{"code":"112233"}}"#, None, &empty).as_deref(),
        Some("112233")
    );
    assert_eq!(
        otp::select_code_from_json(r#"{"data":{"code":998877}}"#, None, &empty).as_deref(),
        Some("998877")
    );
    // 嵌套里的 no_code 也不算码
    assert_eq!(
        otp::select_code_from_json(r#"{"data":{"code":"no_code"},"success":true}"#, None, &empty),
        None
    );
    // 非 JSON 不误判
    assert!(otp::json_pending_reason("<html>暂未收到验证码</html>").is_none());
    assert!(!otp::looks_like_json("<html></html>"));
    assert!(otp::looks_like_json(r#" {"code":"1"} "#));
}

// ─────────────────── 出口国家探测（Python _probe_country_before_fingerprint）───────────────────
#[test]
fn trace_country_is_parsed_from_loc_line() {
    let trace = "fl=1f2abc\nh=cloudflare.com\nip=203.0.113.9\nts=1794929150.123\nvisit_scheme=https\nuag=curl\ncolo=SIN\nsliver=none\nhttp=http/2\nloc=IN\ntls=TLSv1.3\nsni=plaintext\nwarp=off\ngateway=off\nrbi=off\nkex=X25519\n";
    assert_eq!(flow::parse_trace_country(trace).as_deref(), Some("IN"));

    // 大小写归一 + 行内前后空白
    assert_eq!(flow::parse_trace_country("loc=jp\n").as_deref(), Some("JP"));
    assert_eq!(
        flow::parse_trace_country("  loc=de  \n").as_deref(),
        Some("DE")
    );

    // 取第一行 loc=（Python 也是遇到就 return）
    assert_eq!(
        flow::parse_trace_country("loc=US\nloc=JP\n").as_deref(),
        Some("US")
    );

    // 非法 / 缺失
    assert_eq!(flow::parse_trace_country(""), None);
    assert_eq!(flow::parse_trace_country("no loc line here"), None);
    assert_eq!(flow::parse_trace_country("loc=\n"), None);
    assert_eq!(flow::parse_trace_country("loc=INDIA\n"), None);
    assert_eq!(flow::parse_trace_country("ip=1.2.3.4\n"), None);
    // Tor 的 loc=T1：Python 会原样返回，这里返回后由 country_profile 按未知国家兜底
    assert_eq!(flow::parse_trace_country("loc=T1\n").as_deref(), Some("T1"));
}

#[test]
fn geo_probe_switch_reads_env_like_python() {
    // 默认开启
    assert!(flow::geo_probe_enabled_from_lookup(&lookup_from(&[])));
    // 各种关闭写法
    for raw in ["0", "false", "FALSE", "off", "no"] {
        assert!(
            !flow::geo_probe_enabled_from_lookup(&lookup_from(&[("SENTINEL_FP_GEO_PROBE", raw)])),
            "{raw} 应关闭探测"
        );
    }
    // 其它值仍然开启
    for raw in ["1", "true", "yes", "on", "anything"] {
        assert!(
            flow::geo_probe_enabled_from_lookup(&lookup_from(&[("SENTINEL_FP_GEO_PROBE", raw)])),
            "{raw} 应保持开启"
        );
    }
}

#[test]
fn geo_probe_disabled_sends_no_request() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let started = std::time::Instant::now();
    // 指向一个必然连不上的地址：只要发了请求，耗时会明显上升
    let got = runtime.block_on(flow::probe_exit_country_if(
        false,
        Some("socks5h://127.0.0.1:1"),
    ));
    assert_eq!(got, None);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "关闭开关后不应发起任何网络请求（耗时 {:?}）",
        started.elapsed()
    );
}

#[test]
fn geo_probe_failure_falls_back_to_default_profile() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // 关闭端口 → 探测失败返回 None，不 panic
    let country = runtime.block_on(flow::probe_exit_country_if(
        true,
        Some("http://127.0.0.1:1"),
    ));
    assert_eq!(country, None, "探测失败必须优雅返回 None");

    // 退回默认画像（UTC + en-US），与 Python `_DEFAULT_COUNTRY_PROFILE` 一致
    let fp = kestrel::fingerprint::DeviceFingerprint::generate_for_country(
        Some("geo-fallback"),
        country.as_deref(),
    );
    assert_eq!(fp.timezone, "UTC");
    assert_eq!(fp.lang, "en-US");
    assert!(matches!(fp.platform.as_str(), "Win32" | "MacIntel"), "desktop Chrome platform: {}", fp.platform);
    assert!(
        fp.user_agent
            .contains(&format!("Chrome/{}", fp.browser_version)),
        "UA 必须与 browser_version 同档: {}",
        fp.user_agent
    );
    assert!(fp.version_consistency().is_ok(), "{:?}", fp.version_consistency());
}

#[test]
fn fingerprint_follows_probed_country() {
    // 探测到 IN → 指纹落在印度画像（Asia/Kolkata / en-IN）
    let country = flow::parse_trace_country("loc=IN\n").expect("loc=IN");
    let fp = kestrel::fingerprint::DeviceFingerprint::generate_for_country(
        Some("geo-seed"),
        Some(&country),
    );
    assert_eq!(fp.country_code, "IN");
    assert_eq!(fp.timezone, "Asia/Kolkata");
    assert_eq!(fp.lang, "en-IN");
    assert_eq!(fp.locale, "en-IN");
    assert!(fp.lang_full.starts_with("en-IN"));
    assert!(
        fp.user_agent
            .contains(&format!("Chrome/{}", fp.browser_version)),
        "UA 必须与 browser_version 同档: {}",
        fp.user_agent
    );
    assert!(matches!(fp.platform.as_str(), "Win32" | "MacIntel"), "desktop Chrome platform: {}", fp.platform);

    // 配置层面：fp_country 优先于环境里的空值
    let mut cfg = RegisterConfig::default();
    cfg.fp_country = Some("IN".to_string());
    let resolved = cfg.resolve_fingerprint().expect("应生成指纹");
    assert_eq!(resolved.timezone, "Asia/Kolkata");

    // 显式国家优先于探测：SENTINEL_FP_COUNTRY 在 from_lookup 阶段就定死
    let cfg = RegisterConfig::from_lookup(lookup_from(&[
        ("SENTINEL_FP_COUNTRY", "jp"),
        ("SENTINEL_FP_GEO_PROBE", "0"),
    ]))
    .unwrap();
    assert_eq!(cfg.fp_country.as_deref(), Some("JP"));
    let fp = cfg.resolve_fingerprint().expect("应生成指纹");
    assert_eq!(fp.timezone, "Asia/Tokyo");
    assert_eq!(fp.lang, "ja-JP");
}

// ─────────────────── 资源路径：运行期解析（不再编译期固化）───────────────────

#[test]
fn repo_asset_resolution_works_without_compile_time_path() {
    use kestrel::paths;

    // 显式指定仓库根目录时必须能找到（这也是打包/搬家后的逃生门）
    let root = paths::repo_root_candidates()
        .into_iter()
        .find(|p| p.join("tests/fixtures/sample_challenge.json").is_file())
        .expect("测试环境里应能从某个候选根目录找到 tests/fixtures/sample_challenge.json");
    std::env::set_var(paths::REPO_ROOT_ENV, &root);
    let found = paths::find_repo_file("tests/fixtures/sample_challenge.json")
        .expect("应找到 challenge");
    assert!(found.is_file(), "{}", found.display());
    let expected = paths::find_repo_file("tests/token_expected.json").expect("应找到 expected");
    assert!(expected.is_file(), "{}", expected.display());
    std::env::remove_var(paths::REPO_ROOT_ENV);

    // 找不到时错误里要列出尝试过的路径（而不是 panic）
    let err = paths::find_repo_file("definitely-not-here-xyz.json").unwrap_err();
    assert!(err.contains("definitely-not-here-xyz.json"), "{err}");
    assert!(err.contains("尝试过"), "{err}");
    assert!(err.contains(paths::REPO_ROOT_ENV), "{err}");
}

#[test]
fn otp_wrong_code_is_retryable_not_fatal() {
    // 实测业务错误：码错 / 码过期，服务端仍停在 email-verification 页
    let wrong = r#"{"error":{"message":"Incorrect email code.","code":"wrong_email_otp_code"}}"#;
    assert!(otp::is_wrong_code(wrong), "{wrong}");
    assert_eq!(
        otp::wrong_code_reason(wrong).as_deref(),
        Some("wrong_email_otp_code")
    );

    // 只有人话、没有 error.code 也要认
    for body in [
        r#"{"error":{"message":"Wrong code, please try again"}}"#,
        r#"{"message":"The code you entered is incorrect code."}"#,
        r#"{"detail":"Verification code expired"}"#,
    ] {
        assert!(otp::is_wrong_code(body), "{body}");
    }

    // 非判错：200 正常体、其它业务错误、非 JSON
    for body in [
        r#"{"ok":true}"#,
        r#"{"error":{"code":"registration_disallowed","message":"not allowed"}}"#,
        "not json at all",
        "",
    ] {
        assert!(!otp::is_wrong_code(body), "{body}");
    }
}

#[test]
fn verify_otp_at_switches_endpoint_and_field_name() {
    let b = AuthRequestBuilder::new("ua", "en-US", "dev-1");
    let st = SentinelToken {
        token: "t".into(),
        so_token: Some("s".into()),
    };

    // 主端点用 {"code":...}
    let spec = b.verify_otp("123456", &st);
    assert_eq!(spec.url, auth::EP_OTP_VALIDATE);
    let body = spec.body.expect("带 body");
    assert_eq!(body["code"], "123456");

    // 备选端点：URL 可换，也能换成 {"otp":...}
    let alt = auth::EP_OTP_VALIDATE_FALLBACKS[0];
    let spec = b.verify_otp_at(alt, "654321", &st, true);
    assert_eq!(spec.url, alt);
    let body = spec.body.expect("带 body");
    assert_eq!(body["otp"], "654321");
    assert!(body.get("code").is_none());
}

#[test]
fn create_account_backoff_defaults_off_and_parses_lists() {
    // 默认（未设置）⇒ 空阶梯 ⇒ create_account 单次 POST
    let cfg = RegisterConfig::from_lookup(lookup_from(&[])).expect("默认配置");
    assert!(cfg.create_account_backoff_secs.is_empty());

    // 逗号 / 空格 / 分号混排
    let cfg = RegisterConfig::from_lookup(lookup_from(&[("REG_CREATE_ACCOUNT_BACKOFF", "8,20,45")]))
        .expect("解析阶梯");
    assert_eq!(cfg.create_account_backoff_secs, vec![8, 20, 45]);
    let cfg = RegisterConfig::from_lookup(lookup_from(&[("REG_CREATE_ACCOUNT_BACKOFF", " 8 20 ;45 ") ]))
        .expect("空格分隔");
    assert_eq!(cfg.create_account_backoff_secs, vec![8, 20, 45]);
    let cfg = RegisterConfig::from_lookup(lookup_from(&[("REG_CREATE_ACCOUNT_BACKOFF", "10")]))
        .expect("单值");
    assert_eq!(cfg.create_account_backoff_secs, vec![10]);

    // 坏值要报出变量名
    let err = RegisterConfig::from_lookup(lookup_from(&[("REG_CREATE_ACCOUNT_BACKOFF", "8,x") ]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("REG_CREATE_ACCOUNT_BACKOFF"), "{err}");
    let err = RegisterConfig::from_lookup(lookup_from(&[("REG_CREATE_ACCOUNT_BACKOFF", "1,2,3,4,5,6") ]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("最多 5 段"), "{err}");
}

// ─────────────── 密码泳道协议（turb signin 形状 / prime / continue_url）───────────────

#[test]
fn turb_signin_shape_is_default_and_password_lane_contract() {
    let b = AuthRequestBuilder::new("UA/1.0", "en-US,en;q=0.9", "dev-1");

    // signin：screen_hint=signup、无 prompt=login（旧形状会进 passwordless_login 臂 → 400）
    let spec = b.signin_openai_spec("a@example.invalid", "csrf-1", "dev-1", "log-1");
    assert!(spec.url.contains("screen_hint=signup"), "{}", spec.url);
    assert!(!spec.url.contains("prompt="), "{}", spec.url);
    assert!(!spec.url.contains("screen_hint=login_or_signup"), "{}", spec.url);
    assert!(spec.url.contains("login_hint=a%40example.invalid"), "{}", spec.url);
    assert!(spec.url.contains("ext-oai-did=dev-1"));
    assert!(spec.url.contains("auth_session_logging_id=log-1"));

    // authorize 上下文补齐：ccaps 两段式 + 回 ChatGPT 首页；已有 screen_hint 不覆盖
    let url = auth::ensure_authorize_context(
        "https://auth.openai.com/oauth/authorize?client_id=x&screen_hint=signup&login_hint=a%40example.invalid",
        "a@example.invalid",
        "dev-1",
        "log-1",
    );
    assert!(url.contains("ccaps=login_methods+chatgpt_login_finalizer_v1"), "{url}");
    assert!(url.contains("auth_return_target_category=chatgpt_home"), "{url}");
    assert!(url.contains("ext-oai-did=dev-1"), "{url}");
    assert_eq!(url.matches("screen_hint=").count(), 1, "已有 screen_hint 不重复追加: {url}");
    assert!(url.contains("screen_hint=signup"), "{url}");
    assert!(!url.contains("screen_hint=login_or_signup"), "{url}");

    // prime GET：Referer 是当前所在页（不是写死的 /create-account），带同源导航头与 nav id
    let prime = b.create_account_password_page_from(
        "https://auth.openai.com/email-verification?auth_page=abc123",
    );
    assert_eq!(prime.method, Method::Get);
    assert_eq!(prime.url, auth::PAGE_CREATE_ACCOUNT_PASSWORD);
    assert_eq!(
        prime.header("referer"),
        Some("https://auth.openai.com/email-verification?auth_page=abc123")
    );
    assert_eq!(prime.header("sec-fetch-site"), Some("same-origin"));
    assert_eq!(prime.header("sec-fetch-user"), Some("?1"));
    assert_eq!(prime.header(auth::HDR_NAVIGATION_ID), Some(b.navigation_id().as_str()));

    // GET 与随后的 POST 共享同一个 document-navigation-id（中间不得再铸新值）
    let st = SentinelToken { token: "t".into(), so_token: None };
    let post = b.register_password("a@example.invalid", "P@ss-1234", &st);
    assert_eq!(
        post.header(auth::HDR_NAVIGATION_ID),
        prime.header(auth::HDR_NAVIGATION_ID)
    );

    // continue_url GET：base 头 + Accept html + Referer=密码页 + 同源导航，不带 sentinel
    let cont = b.continue_get(
        "https://auth.openai.com/api/accounts/email-otp/send",
        auth::PAGE_CREATE_ACCOUNT_PASSWORD,
    );
    assert_eq!(cont.method, Method::Get);
    assert_eq!(cont.header("accept"), Some("text/html,application/xhtml+xml"));
    assert_eq!(cont.header("referer"), Some(auth::PAGE_CREATE_ACCOUNT_PASSWORD));
    assert_eq!(cont.header("sec-fetch-site"), Some("same-origin"));
    assert_eq!(cont.header("sec-fetch-user"), Some("?1"));
    assert_eq!(cont.header("sec-fetch-dest"), Some("document"));
    assert_eq!(cont.header("sec-fetch-mode"), Some("navigate"), "不得残留 XHR cors");
    assert_eq!(cont.header("upgrade-insecure-requests"), Some("1"));
    assert_eq!(cont.header("priority"), Some("u=0, i"), "文档导航不得用 XHR u=1");
    assert_eq!(cont.header("oai-device-id"), None);
    assert!(cont.header(auth::HDR_SENTINEL).is_none());

    // 冷启动首页：document/navigate/none + user，但无 Referer、无任何 RUM/追踪头。
    let cold = b.initial_document_navigation_headers();
    fn has(headers: &[(String, String)], name: &str) -> bool {
        headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
    fn value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    assert_eq!(value(&cold, "sec-fetch-dest"), Some("document"));
    assert_eq!(value(&cold, "sec-fetch-mode"), Some("navigate"));
    assert_eq!(value(&cold, "sec-fetch-site"), Some("none"));
    assert_eq!(value(&cold, "sec-fetch-user"), Some("?1"));
    assert_eq!(value(&cold, "priority"), Some("u=0, i"));
    assert!(!has(&cold, "referer"));
    assert!(!has(&cold, "traceparent") && !has(&cold, "tracestate"));
    assert!(!cold.iter().any(|(k, _)| k.starts_with("x-datadog-")));

    // csrf 在真实首页加载后由 NextAuth 发起：同源 CORS XHR、无 device/origin/RUM。
    let csrf = b.warmup_spec();
    assert_eq!(csrf.header("accept"), Some("*/*"));
    assert_eq!(csrf.header("referer"), Some("https://chatgpt.com/"));
    assert_eq!(csrf.header("sec-fetch-dest"), Some("empty"));
    assert_eq!(csrf.header("sec-fetch-mode"), Some("cors"));
    assert_eq!(csrf.header("sec-fetch-site"), Some("same-origin"));
    assert_eq!(csrf.header("priority"), Some("u=1, i"));
    assert_eq!(csrf.header("sec-fetch-user"), None);
    assert_eq!(csrf.header("upgrade-insecure-requests"), None);
    assert_eq!(csrf.header("origin"), None);
    assert_eq!(csrf.header("oai-device-id"), None);
    assert_eq!(csrf.header("traceparent"), None);
    assert!(!csrf.headers.iter().any(|(k, _)| k.starts_with("x-datadog-")));
}

#[test]
fn password_landing_and_register_continue_url_parsing() {
    assert!(auth::is_signup_password_page(
        "https://auth.openai.com/create-account/password?x=1"
    ));
    assert!(auth::is_signup_password_page(
        "https://auth.openai.com/create-account/password/"
    ));
    assert!(!auth::is_signup_password_page(
        "https://auth.openai.com/email-verification"
    ));
    assert!(!auth::is_signup_password_page(
        "https://auth.openai.com/create-account"
    ));
    assert!(!auth::is_signup_password_page(
        "https://evil.example/create-account/password"
    ));

    assert_eq!(
        auth::parse_register_continue_url(
            r#"{"continue_url":" https://auth.openai.com/api/accounts/email-otp/send ","page":{"type":"email_otp_send"}}"#
        ),
        "https://auth.openai.com/api/accounts/email-otp/send"
    );
    assert_eq!(auth::parse_register_continue_url("{}"), "");
    assert_eq!(auth::parse_register_continue_url("not json"), "");
}

// ─────────────────────────── 凭据产物导出 ───────────────────────────

fn complete_account(email: &str, id_tag: &str) -> Account {
    Account {
        email: email.to_string(),
        password: format!("pw-{id_tag}"),
        access_token: format!("at-{id_tag}"),
        totp_secret: format!("secret-{id_tag}"),
        cookies: String::new(),
        status: "registered".to_string(),
        created_at: 1,
        updated_at: 1,
    }
}

#[test]
fn export_renders_only_four_element_complete_accounts_in_order() {
    let first = complete_account("first@example.invalid", "1");
    let mut second = complete_account("second@example.invalid", "2");
    second.totp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string();

    // 各种不完整状态都不应进入产物
    let mut no_totp = complete_account("no-totp@example.invalid", "x");
    no_totp.totp_secret.clear();
    let mut no_at = complete_account("no-at@example.invalid", "x");
    no_at.access_token.clear();
    let mut no_password = complete_account("no-pw@example.invalid", "x");
    no_password.password.clear();
    let mut pending = complete_account("pending@example.invalid", "x");
    pending.status = "pending_otp".to_string();
    let mut failed_2fa = complete_account("failed-2fa@example.invalid", "x");
    failed_2fa.status = "registered_no_2fa".to_string();
    let mut pending_2fa = complete_account("pending-2fa@example.invalid", "x");
    pending_2fa.status = "2fa_pending".to_string();
    let mut no_token = complete_account("no-token@example.invalid", "x");
    no_token.status = "registered_no_token".to_string();

    let accounts = vec![
        first,
        no_totp,
        no_at,
        no_password,
        pending,
        failed_2fa,
        pending_2fa,
        no_token,
        second,
    ];

    let text = flow::export::render_lines(&accounts).unwrap();
    assert_eq!(
        text,
        "first@example.invalid----pw-1----secret-1----at-1\n\
         second@example.invalid----pw-2----GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ----at-2\n"
    );
    // 行格式无表头，恰好 4 列；顺序＝邮箱、密码、2FA 密钥、AT
    for line in text.lines() {
        let cols: Vec<&str> = line.split("----").collect();
        assert_eq!(cols.len(), 4, "每行必须是四列: {line}");
    }

    let csv = flow::export::render_csv(&accounts);
    assert_eq!(
        csv,
        "email,password,totp_secret,access_token\n\
         first@example.invalid,pw-1,secret-1,at-1\n\
         second@example.invalid,pw-2,GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,at-2\n"
    );
}

#[test]
fn export_csv_quotes_special_fields_and_lines_rejects_ambiguity() {
    let mut account = complete_account("a@example.invalid", "1");
    account.password = "p,a\"ss\nline".to_string();

    let csv = flow::export::render_csv(&[account.clone()]);
    assert_eq!(
        csv,
        "email,password,totp_secret,access_token\n\
         a@example.invalid,\"p,a\"\"ss\nline\",secret-1,at-1\n"
    );
    // 行格式遇到换行会报错，不会悄悄写出错位的一行
    assert!(flow::export::render_lines(&[account]).is_err());

    let mut ambiguous = complete_account("b@example.invalid", "2");
    ambiguous.password = "pw----with-delimiter".to_string();
    assert!(flow::export::render_lines(&[ambiguous.clone()]).is_err());
    // CSV 不受分隔符影响
    assert!(flow::export::render_csv(&[ambiguous]).contains("pw----with-delimiter"));
}

#[test]
fn export_default_paths_live_beside_database() {
    use std::path::{Path, PathBuf};
    assert_eq!(
        flow::export::default_lines_path(Path::new("data/accounts.db")),
        PathBuf::from("data/accounts.txt")
    );
    assert_eq!(
        flow::export::default_csv_path(Path::new("data/accounts.db")),
        PathBuf::from("data/accounts.csv")
    );
    assert_eq!(
        flow::export::default_lines_path(Path::new("accounts.db")),
        PathBuf::from("accounts.txt")
    );
    assert_eq!(
        flow::export::default_csv_path(Path::new("/tmp/x/custom.sqlite")),
        PathBuf::from("/tmp/x/accounts.csv")
    );
}

#[test]
fn export_writes_private_files_atomically_and_skips_incomplete_rows() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-rs-export-test-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("accounts.db");
    let lines_path = flow::export::default_lines_path(&db);
    let csv_path = flow::export::default_csv_path(&db);

    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    let first = complete_account("first@example.invalid", "1");
    store.save_account(&first).unwrap();
    // 中间插入未完成账号：订单/id 仍按注册先后，且不进入产物
    let mut pending = Account::new("pending@example.invalid", "pw-pending");
    pending.status = "pending_otp".to_string();
    store.save_account(&pending).unwrap();
    let second = complete_account("second@example.invalid", "2");
    store.save_account(&second).unwrap();
    // upsert 不改变顺序
    let mut first_updated = first.clone();
    first_updated.cookies = "oai-did=xyz".to_string();
    store.save_account(&first_updated).unwrap();

    let ascending = store.list_accounts_ascending().unwrap();
    let emails: Vec<&str> = ascending.iter().map(|a| a.email.as_str()).collect();
    assert_eq!(
        emails,
        vec!["first@example.invalid", "pending@example.invalid", "second@example.invalid"]
    );

    // 预置旧文件，验证会被原子替换为 0600 新内容
    std::fs::write(&lines_path, "stale\n").unwrap();
    let summary = flow::export::export_accounts(&db, &lines_path, &csv_path).unwrap();
    assert_eq!(summary.total, 3);
    assert_eq!(summary.exported, 2);
    assert_eq!(summary.lines_path, lines_path);
    assert_eq!(summary.csv_path, csv_path);

    let text = std::fs::read_to_string(&lines_path).unwrap();
    assert_eq!(text, flow::export::render_lines(&ascending).unwrap());
    assert!(text.contains("first@example.invalid----pw-1----secret-1----at-1\n"));
    assert!(!text.contains("pending@example.invalid"));
    let csv = std::fs::read_to_string(&csv_path).unwrap();
    assert_eq!(csv, flow::export::render_csv(&ascending));
    assert_eq!(csv.lines().count(), 3); // 表头 + 2 个完整账号

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&lines_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&csv_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // 没有残留临时文件
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.ends_with(".tmp"), "残留临时文件: {name}");
    }

    // 再次导出可幂等覆盖
    std::fs::write(&lines_path, "tampered\n").unwrap();
    let summary2 = flow::export::export_default(&db).unwrap();
    assert_eq!(summary2.exported, 2);
    assert_eq!(std::fs::read_to_string(&lines_path).unwrap(), text);

    // 不存在的数据库明确报错，且不会创建空库或空产物
    let missing = dir.join("missing.db");
    let out = dir.join("missing.txt");
    let err = flow::export::export_accounts(&missing, &out, &dir.join("missing.csv")).unwrap_err();
    assert!(format!("{err:#}").contains("数据库不存在"));
    assert!(!missing.exists());
    assert!(!out.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_existing_login_uses_login_hint_and_carries_sentinel_so() {
    // v0.2 真实补2FA恢复依赖原生 login 交易；与注册 signup 形状严格分开，防回归。
    let b = AuthRequestBuilder::new("UA/1.0", "en-US,en;q=0.9", "dev-login");
    let signin = b.signin_openai_existing_spec("a+b@example.invalid", "csrf-2", "dev-login", "log-2");
    assert!(signin.url.contains("prompt=login"), "{}", signin.url);
    assert!(signin.url.contains("screen_hint=login"), "{}", signin.url);
    assert!(!signin.url.contains("screen_hint=signup"), "{}", signin.url);
    assert!(signin.url.contains("login_hint=a%2Bb%40example.invalid"), "{}", signin.url);
    assert_eq!(signin.header("origin"), Some("https://chatgpt.com"));
    assert_eq!(signin.header("referer"), Some("https://chatgpt.com/"));

    let st = SentinelToken { token: "t-login".into(), so_token: Some("so-login".into()) };
    let cont = b.existing_login_continue("a+b@example.invalid", &st, auth::PAGE_EMAIL_VERIFICATION);
    assert_eq!(cont.url, auth::EP_AUTHORIZE_CONTINUE);
    assert_eq!(cont.header(auth::HDR_SENTINEL), Some("t-login"));
    assert_eq!(cont.header(auth::HDR_SENTINEL_SO), Some("so-login"));
    assert_eq!(cont.header("referer"), Some(auth::PAGE_EMAIL_VERIFICATION));
    let body = cont.body.expect("existing login continue JSON body");
    assert_eq!(body["screen_hint"], "login");
    assert_eq!(body["username"]["kind"], "email");
    assert_eq!(body["username"]["value"], "a+b@example.invalid");
}

#[test]
fn export_debouncer_flushes_first_then_batches_and_flushes_on_end() {
    let dir = temp_dir("export-debouncer");
    let db = dir.join("accounts.db");
    let store = flow::store::Store::open(&db).unwrap();
    store.init().unwrap();
    store
        .save_account(&flow::store::Account {
            email: "a@example.invalid".into(),
            password: "pw-a".into(),
            totp_secret: "SECRET".into(),
            access_token: "AT-1".into(),
            status: "registered".into(),
            created_at: 1,
            updated_at: 1,
            ..Default::default()
        })
        .unwrap();

    let mut debouncer =
        flow::export::ExportDebouncer::new(&db, std::time::Duration::from_secs(60));
    assert!(!debouncer.is_dirty());
    assert!(debouncer.maybe_flush().is_none());
    assert!(debouncer.flush_if_dirty().is_none());

    // 首次脏写立即导出，保证小批任务实时可见。
    debouncer.mark_dirty();
    let first = debouncer.maybe_flush().unwrap().unwrap();
    assert_eq!(first.exported, 1);
    assert!(!debouncer.is_dirty());

    // 窗口期内再次写入被合并，不重复重写 6 个产物文件。
    store
        .save_account(&flow::store::Account {
            email: "b@example.invalid".into(),
            password: "pw-b".into(),
            totp_secret: "SECRET2".into(),
            access_token: "AT-2".into(),
            status: "registered".into(),
            created_at: 2,
            updated_at: 2,
            ..Default::default()
        })
        .unwrap();
    debouncer.mark_dirty();
    assert!(debouncer.maybe_flush().is_none());
    assert!(debouncer.is_dirty());

    // 阶段结束强制 flush，确保产物与库完全一致；再次调用为空操作。
    let flushed = debouncer.flush_if_dirty().unwrap().unwrap();
    assert_eq!(flushed.exported, 2);
    assert!(!debouncer.is_dirty());
    assert!(debouncer.flush_if_dirty().is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn weighted_proxy_pool_smooth_rr_placeholders_env_and_cooldown() {
    // 1) 多格式带权重与占位符解析，占位符绝不被 percent-encode 破坏
    let (u1, w1, l1) = http::ProxyPool::parse_weighted_line(
        "geo1.example.com:3010:user-region-{country}-sid-{sid}:p@ss|5|主力住宅",
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        u1,
        "http://user-region-{country}-sid-{sid}:p%40ss@geo1.example.com:3010"
    );
    assert_eq!(w1, 5);
    assert_eq!(l1, "主力住宅");

    let (u2, w2, l2) = http::ProxyPool::parse_weighted_line(
        "socks5h://u2-region-{region}-sid-{sid}:pass2@geo2.example.com:1080 w=3 备用通道",
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        u2,
        "socks5h://u2-region-{region}-sid-{sid}:pass2@geo2.example.com:1080"
    );
    assert_eq!(w2, 3);
    assert_eq!(l2, "备用通道");

    // 2) Nginx 平滑加权轮询（5:3:2）—— 10 次恰好命中 5/3/2 且不会连续扎堆同一节点
    let pool = http::ProxyPool::from_weighted_entries(
        vec![
            http::WeightedProxyEntry {
                id: "a".into(),
                label: "A".into(),
                url: "http://ua-region-{country}-sid-{sid}:pa@a.example.invalid:3010".into(),
                weight: 5,
                enabled: true,
            },
            http::WeightedProxyEntry {
                id: "b".into(),
                label: "B".into(),
                url: "http://ub-region-{country}-sid-{sid}:pb@b.example.invalid:3010".into(),
                weight: 3,
                enabled: true,
            },
            http::WeightedProxyEntry {
                id: "c".into(),
                label: "C".into(),
                url: "http://uc-region-{country}-sid-{sid}:pc@c.example.invalid:3010".into(),
                weight: 2,
                enabled: true,
            },
            http::WeightedProxyEntry {
                id: "disabled".into(),
                label: "Off".into(),
                url: "http://off:pass@off.example.invalid:3010".into(),
                weight: 100,
                enabled: false,
            },
        ],
        "<test>",
    )
    .unwrap();
    assert_eq!(pool.len(), 3);
    assert_eq!(pool.total_weight(), 10);

    // 克隆模拟多并发 worker 共享同一游标
    let worker_a = pool.clone();
    let worker_b = pool.clone();
    let mut seq = Vec::new();
    for i in 0..10 {
        let p = if i % 2 == 0 { &worker_a } else { &worker_b };
        seq.push(p.next_weighted().unwrap().id.clone());
    }
    assert_eq!(seq.iter().filter(|x| x.as_str() == "a").count(), 5);
    assert_eq!(seq.iter().filter(|x| x.as_str() == "b").count(), 3);
    assert_eq!(seq.iter().filter(|x| x.as_str() == "c").count(), 2);
    assert!(!seq.iter().any(|x| x == "disabled"), "禁用节点不得参与轮询");
    // 平滑性校验：绝不会出现连续 3 次全是 "a"
    for win in seq.windows(3) {
        assert!(
            !(win[0] == "a" && win[1] == "a" && win[2] == "a"),
            "SWRR 应打散流量而非连续扎堆: {seq:?}"
        );
    }

    // 3) 环境变量 KESTREL_PROXY_POOL + 并发多条模板各自展开 {country}/{sid} 且不串凭据
    let mut cfg = RegisterConfig::from_lookup(lookup_from(&[
        (
            "KESTREL_PROXY_POOL",
            "http://u1-region-{country}-sid-{sid}:p1@p1.example.invalid:3010|2|主;\
             http://u2-region-{country}-sid-{sid}:p2@p2.example.invalid:3010|1|备",
        ),
        ("KESTREL_PROXY_COUNTRIES", "DE"),
        ("KESTREL_LIVE_REGISTER", "1"),
    ]))
    .unwrap();
    assert!(cfg.proxy.is_none(), "显式 KESTREL_PROXY_POOL 应启用池模式");
    assert!(cfg.proxy_pool.is_some());
    assert!(cfg.proxy_random_country_active(), "池中含 {{country}} 应自动启用国家路由");
    cfg.fp_country = Some("DE".into());

    let mut seen_hosts = Vec::new();
    for slot in 0..6 {
        let clone = cfg.clone();
        let expanded = clone.proxy_for_account(slot).unwrap();
        assert!(!expanded.contains('{'), "展开后不得残留占位符: {expanded}");
        assert!(expanded.contains("region-DE-sid-"), "应正确注入 DE 国家码: {expanded}");
        if expanded.contains("@p1.example.invalid") {
            assert!(expanded.contains("u1-region-DE-sid-"), "节点 1 凭据不得被覆盖");
            seen_hosts.push("p1");
        } else {
            assert!(expanded.contains("u2-region-DE-sid-"), "节点 2 凭据不得被覆盖");
            seen_hosts.push("p2");
        }
    }
    assert_eq!(seen_hosts.iter().filter(|h| **h == "p1").count(), 4);
    assert_eq!(seen_hosts.iter().filter(|h| **h == "p2").count(), 2);

    // 4) 主机冷却自动跳过，全冷却时兜底不死锁
    let only_b = pool.next_weighted_filtered(|item| item.id != "a" && item.id != "c").unwrap();
    assert_eq!(only_b.id, "b");
    let fallback_all = pool.next_weighted_filtered(|_| false);
    assert!(fallback_all.is_some(), "全部被过滤时必须优雅兜底而非返回 None");
}

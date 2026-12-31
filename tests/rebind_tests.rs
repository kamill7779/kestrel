//! 2FA 换绑状态机、180s 凭证窗口、因子解析与 OAuth 真实刷新解析的离线单测。

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kestrel::flow::batch;
use kestrel::flow::rebind::{parse_oauth_refresh_response, OAuthRefreshParsed};
use kestrel::flow::store::{Account, PhoneBinding, Store};
use kestrel::flow::twofa;
use serde_json::json;

fn fake_jwt(payload: serde_json::Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    format!("{h}.{p}.sig")
}

#[test]
fn oauth_refresh_response_parser_distinguishes_valid_invalid_and_unknown() {
    let ok = parse_oauth_refresh_response(
        200,
        r#"{"access_token":"at_new","refresh_token":"rt_new","id_token":"idt_new","token_type":"Bearer","scope":"openid","expires_in":3600}"#,
    );
    assert_eq!(
        ok,
        OAuthRefreshParsed::Valid {
            access_token: "at_new".into(),
            refresh_token: "rt_new".into(),
            id_token: "idt_new".into(),
            token_type: "Bearer".into(),
            scope: "openid".into(),
            expires_in: 3600,
        }
    );

    assert_eq!(
        parse_oauth_refresh_response(400, r#"{"error":"invalid_grant","error_description":"revoked"}"#),
        OAuthRefreshParsed::Invalid("invalid_grant".into())
    );
    assert_eq!(
        parse_oauth_refresh_response(401, r#"{"error":{"code":"refresh_token_reused"}}"#),
        OAuthRefreshParsed::Invalid("refresh_token_reused".into())
    );
    assert!(matches!(
        parse_oauth_refresh_response(403, "<!DOCTYPE html><title>Just a moment...</title>cloudflare"),
        OAuthRefreshParsed::Unknown(code) if code == "oauth_refresh_cf_challenge"
    ));
    assert!(matches!(
        parse_oauth_refresh_response(429, r#"{"error":"rate_limit_exceeded"}"#),
        OAuthRefreshParsed::Unknown(code) if code == "oauth_refresh_http_429"
    ));
    assert!(matches!(
        parse_oauth_refresh_response(502, "bad gateway"),
        OAuthRefreshParsed::Unknown(code) if code == "oauth_refresh_http_502"
    ));
}

#[test]
fn twofa_pwd_auth_age_and_factor_ids_helpers() {
    let now = 1_800_000_000i64;
    let tok_ms = fake_jwt(json!({ "pwd_auth_time": (now - 42) * 1000 }));
    assert_eq!(twofa::pwd_auth_age_secs(&tok_ms, now), Some(42));

    let tok_s = fake_jwt(json!({ "pwd_auth_time": now - 170 }));
    assert_eq!(twofa::pwd_auth_age_secs(&tok_s, now), Some(170));

    let tok_iat = fake_jwt(json!({ "iat": now - 15 }));
    assert_eq!(twofa::pwd_auth_age_secs(&tok_iat, now), Some(15));

    let info_many = twofa::parse_mfa_info(r#"{"mfa_enabled":true,"factors":{"totp":[{"id":"f1"},{"id":"f2"}]}}"#).unwrap();
    assert_eq!(twofa::totp_factor_ids(&info_many), vec!["f1", "f2"]);

    let info_one = twofa::parse_mfa_info(r#"{"mfa_enabled":true,"factors":{"totp":{"id":"f-single"}}}"#).unwrap();
    assert_eq!(twofa::totp_factor_ids(&info_one), vec!["f-single"]);
}

#[test]
fn store_v10_rebind_persists_pending_backup_and_requeues_expired_oauth() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-v10-rebind-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("accounts.db");

    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), 20);

    let mut acc = Account::new("r1@example.com", "pw1");
    acc.totp_secret = "OLDSECRETBASE32AA".into();
    acc.status = "imported".into();
    let id = store.save_account(&acc).unwrap();

    let mut b = PhoneBinding::new("r1@example.com");
    b.phone_number = "+15551112222".into();
    b.status = "oauth_complete".into();
    b.oauth_access_token = "old-at".into();
    b.oauth_refresh_token = "old-rt".into();
    store.save_phone_binding(&b).unwrap();

    // enroll 后立即落盘 pending_totp_secret，未确认前原密钥不被覆盖
    store.save_pending_totp_secret(id, "NEWSECRETBASE32BB").unwrap();
    let mid = store.get_account("r1@example.com").unwrap().unwrap();
    let mid_meta = store.get_account_meta("r1@example.com").unwrap().unwrap();
    assert_eq!(mid.totp_secret, "OLDSECRETBASE32AA");
    assert_eq!(mid_meta.pending_totp_secret, "NEWSECRETBASE32BB");
    assert_eq!(mid_meta.totp_rebind_status, "pending_activation");

    // 激活确认后原子切换并备份旧密钥
    store.commit_rebound_totp(id, &mid.totp_secret, "NEWSECRETBASE32BB", 1_800_000_123).unwrap();
    let after = store.get_account("r1@example.com").unwrap().unwrap();
    let after_meta = store.get_account_meta("r1@example.com").unwrap().unwrap();
    assert_eq!(after.totp_secret, "NEWSECRETBASE32BB");
    assert_eq!(after_meta.prev_totp_secret, "OLDSECRETBASE32AA");
    assert_eq!(after_meta.pending_totp_secret, "");
    assert_eq!(after_meta.totp_rebind_status, "rebound");
    assert_eq!(after_meta.totp_rebound_at, 1_800_000_123);

    // 实测原 OAuth 失效 -> 保留手机号，标 oauth_expired，自动重新进入 phone_bind 待办队列
    store.update_oauth_check_status(id, "invalid", 1_800_000_130).unwrap();
    store.mark_phone_binding_oauth_expired("r1@example.com", 1_800_000_130).unwrap();
    let b_after = store.get_phone_binding("r1@example.com").unwrap().unwrap();
    assert_eq!(b_after.status, "oauth_expired");
    assert_eq!(b_after.phone_number, "+15551112222");

    let pending = batch::list_pending_accounts_filtered(&db, Some(&[id]), None).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, id);
    assert_eq!(pending[0].1.totp_secret, "NEWSECRETBASE32BB");

    let _ = std::fs::remove_dir_all(&dir);
}

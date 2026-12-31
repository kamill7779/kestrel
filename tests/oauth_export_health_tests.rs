//! `sub2api` / `CPA` OAuth 导出、纯 Rust ZIP 打包与 AT 测活的离线单测。

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kestrel::flow::health;
use kestrel::flow::http;
use kestrel::flow::oauth_export;
use kestrel::flow::store::PhoneBinding;
use serde_json::json;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn fake_jwt(payload: serde_json::Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    format!("{h}.{p}.sig")
}

#[test]
fn oauth_export_builds_sub2api_cpa_and_valid_zip() {
    let exp = 1_900_000_000i64;
    let at = fake_jwt(json!({
        "exp": exp,
        "sub": "user-123",
        "https://api.openai.com/auth": {
            "chatgpt_account_id": "acct-uuid-1",
            "chatgpt_user_id": "usr-uuid-1",
            "chatgpt_plan_type": "chatgptplusplan"
        }
    }));
    let idt = fake_jwt(json!({ "email": "alice@example.com" }));

    let mut b = PhoneBinding::new("alice@example.com");
    b.oauth_access_token = at.clone();
    b.oauth_id_token = idt;
    assert!(!oauth_export::has_oauth_pair(&b), "缺 refresh_token 不允许导出");

    b.oauth_refresh_token = "rt_secret_123".into();
    b.oauth_updated_at = 1_766_122_200; // 2025-12-19T05:30:00Z
    assert!(oauth_export::has_oauth_pair(&b));

    let claims = oauth_export::extract_claims(&b.oauth_access_token, &b.oauth_id_token, 0);
    assert_eq!(claims.chatgpt_account_id, "acct-uuid-1");
    assert_eq!(claims.chatgpt_user_id, "usr-uuid-1");
    assert_eq!(claims.plan_type, "plus");
    assert_eq!(claims.exp_unix, exp);
    assert_eq!(oauth_export::format_rfc3339_utc(0), "1970-01-01T00:00:00Z");

    let s2a = oauth_export::build_sub2api_entry("alice@example.com", &b, &claims);
    assert_eq!(s2a["platform"], "openai");
    assert_eq!(s2a["type"], "oauth");
    assert_eq!(s2a["credentials"]["chatgpt_account_id"], "acct-uuid-1");
    assert_eq!(s2a["credentials"]["expires_at"], exp);

    let cpa = oauth_export::build_cpa_entry("alice@example.com", &b, &claims, "", 1_766_122_200);
    assert_eq!(cpa["type"], "codex");
    assert_eq!(cpa["account_id"], "acct-uuid-1");
    assert_eq!(cpa["plan_type"], "plus");
    assert!(cpa["expired"].as_str().unwrap().ends_with('Z'));
    assert!(cpa["last_refresh"].as_str().unwrap().ends_with('Z'));

    let mut used = HashSet::new();
    let f1 = oauth_export::safe_file_name("codex", "Alice@Example.com", &mut used);
    let f2 = oauth_export::safe_file_name("codex", "alice@example.com", &mut used);
    assert_eq!(f1, "codex-alice@example.com.json");
    assert_eq!(f2, "codex-alice@example.com-2.json");

    let zip = oauth_export::build_zip(&[
        (f1.clone(), serde_json::to_vec(&cpa).unwrap()),
        ("sub2api-a.json".into(), serde_json::to_vec(&s2a).unwrap()),
    ]);
    assert!(zip.starts_with(b"PK\x03\x04"));
    assert!(zip.windows(4).any(|w| w == b"PK\x05\x06"));
}

#[test]
fn health_probe_handles_expiry_ok_trial_cloudflare_deactivated_and_401() {
    let client = http::Client::build_with_timeout(
        "test-ua",
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 10, retry_on_429: false },
        None,
        5,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let now = 1_800_000_000i64;

    // 1) 本地已过期 token 直接返回 token_expired（不发请求）
    let expired_tok = fake_jwt(json!({ "exp": now - 10 }));
    let r = rt.block_on(health::probe_access_token(
        &client,
        "http://127.0.0.1:1",
        &expired_tok,
        "web_at",
        "ua",
        "en-US",
        -480,
        now,
    ));
    assert_eq!(r.health_status, "unchecked");
    assert_eq!(r.health_error, "token_expired");
    assert_eq!(r.http_status, 0);

    // 2) 本地 mock HTTP 覆盖 200(free+trial) / 403(CF) / 403(deactivated) / 401
    let responses = Arc::new(Mutex::new(Vec::<(&'static str, &'static str, &'static str)>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let r_srv = Arc::clone(&responses);
    let stop_srv = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let (status, ct, body) = r_srv.lock().unwrap().remove(0);
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    let valid_tok = fake_jwt(json!({
        "exp": now + 3600,
        "https://api.openai.com/auth": { "chatgpt_account_id": "ws-1" }
    }));
    let origin = format!("http://{addr}");

    *responses.lock().unwrap() = vec![
        (
            "200 OK",
            "application/json",
            r#"{"accounts":{"ws-1":{"account":{"plan_type":"free"},"entitlement":{"subscription_plan":"chatgptfreeplan"},"eligible_promo_campaigns":{"team-1-month-free":{"id":"team-1-month-free"}}}}}"#,
        ),
        ("403 Forbidden", "text/html", "<html>Just a moment... cloudflare</html>"),
        ("403 Forbidden", "application/json", r#"{"error":{"code":"account_deactivated"}}"#),
        ("401 Unauthorized", "application/json", r#"{"detail":"invalid token"}"#),
    ];

    let r_ok = rt.block_on(health::probe_access_token(&client, &origin, &valid_tok, "web_at", "ua", "en-US", -480, now));
    assert_eq!(r_ok.health_status, "alive");
    assert_eq!(r_ok.plan_type, "free");
    assert_eq!(r_ok.trial_eligibility, "eligible");

    let r_cf = rt.block_on(health::probe_access_token(&client, &origin, &valid_tok, "web_at", "ua", "en-US", -480, now));
    assert_eq!(r_cf.health_status, "unchecked", "CF 挑战绝不能判死号");
    assert_eq!(r_cf.health_error, "health_network_challenge");

    let r_dead = rt.block_on(health::probe_access_token(&client, &origin, &valid_tok, "web_at", "ua", "en-US", -480, now));
    assert_eq!(r_dead.health_status, "failed");
    assert_eq!(r_dead.health_error, "account_deactivated");

    let r_401 = rt.block_on(health::probe_access_token(&client, &origin, &valid_tok, "web_at", "ua", "en-US", -480, now));
    assert_eq!(r_401.health_status, "unchecked");
    assert_eq!(r_401.health_error, "token_invalid");

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn classify_transport_error_redacts_and_categorizes() {
    assert_eq!(
        health::classify_transport_error(&anyhow::anyhow!("operation timed out")),
        "health_transport_timeout"
    );
    assert_eq!(
        health::classify_transport_error(&anyhow::anyhow!("TLS handshake failed")),
        "health_transport_tls"
    );
    assert_eq!(
        health::classify_transport_error(&anyhow::anyhow!("proxy tunnel returned 502")),
        "health_transport_proxy"
    );
    assert_eq!(
        health::classify_transport_error(&anyhow::anyhow!("connection closed before message completed")),
        "health_transport_connect"
    );
    assert_eq!(
        health::classify_transport_error(&anyhow::anyhow!("mystery failure")),
        "health_transport_failed"
    );
}

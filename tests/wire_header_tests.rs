//! 第二轮抗风控回归：用本地 TCP 回环抓真实发线 HTTP 头，而不是只检查内存结构体。
//! 证明关闭 wreq-util 默认头后无 macOS/navigation 残留，且显式 XHR/导航/Token 头自洽。

use kestrel::fingerprint::DeviceFingerprint;
use kestrel::flow::auth::AuthRequestBuilder;
use kestrel::flow::{codex, http, sentinel, twofa};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

fn listener() -> (SocketAddr, std::thread::JoinHandle<String>) {
    listener_with_body("ok")
}

fn listener_with_body(body: &'static str) -> (SocketAddr, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        String::from_utf8_lossy(&buf).into_owned()
    });
    (addr, handle)
}

#[test]
fn production_http_transport_fetch_async_sends_explicit_client_hints_on_the_wire() {
    let fp = DeviceFingerprint::generate_for_country(Some("wire-async-sentinel"), Some("US"));
    let emulation = format!("Chrome{}", fp.chrome_major);
    let profile = http::parse_emulation(&emulation).unwrap();
    let client = std::sync::Arc::new(
        http::Client::build_with_emulation(
            &fp.user_agent,
            None,
            http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
            Some(profile),
        )
        .unwrap(),
    );
    let body = r#"{"token":"c-wire","turnstile":{"dx":"x"},"so":{"required":false},"proofofwork":{"required":false}}"#;
    let (addr, server) = listener_with_body(body);
    // 直接调用生产热路径 HttpTransport::fetch_async，而不是手工再包一个 wire helper。
    let transport = sentinel::HttpTransport::new(client, fp.lang_full.clone())
        .with_req_url(format!("http://{addr}/backend-api/sentinel/req"));
    let req = sentinel::ChallengeRequest::new("p-wire", "did-wire", sentinel::FLOW_AUTHORIZE_CONTINUE);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let challenge = rt.block_on(sentinel::ChallengeTransport::fetch_async(&transport, &req)).unwrap();
    assert_eq!(challenge.c_value(), "c-wire");
    let raw = server.join().unwrap();
    let head = raw.split("\r\n\r\n").next().unwrap_or("");
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    assert_eq!(get(&headers, "user-agent"), Some(fp.user_agent.as_str()));
    assert_eq!(get(&headers, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()), "fetch_async 必须带与 UA/指纹一致的 sec-ch-ua");
    assert_eq!(get(&headers, "sec-ch-ua-mobile"), Some(fp.sec_ch_ua_mobile.as_str()));
    assert_eq!(get(&headers, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
    assert_eq!(get(&headers, "priority"), Some("u=1, i"));
    assert_eq!(get(&headers, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&headers, "accept-encoding"), Some("gzip, deflate, br, zstd"));
    assert_eq!(get(&headers, "sec-fetch-dest"), Some("empty"));
    assert_eq!(get(&headers, "sec-fetch-mode"), Some("cors"));
    assert_eq!(get(&headers, "sec-fetch-site"), Some("same-origin"));
    assert_eq!(get(&headers, "sec-fetch-user"), None);
    assert_eq!(get(&headers, "upgrade-insecure-requests"), None);

    // 同步 fetch 走同一 prepared_spec：再抓一次确认两条路径没有漂移。
    let client2 = std::sync::Arc::new(
        http::Client::build_with_emulation(
            &fp.user_agent,
            None,
            http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
            Some(http::parse_emulation(&emulation).unwrap()),
        )
        .unwrap(),
    );
    let (addr2, server2) = listener_with_body(body);
    let transport2 = sentinel::HttpTransport::new(client2, fp.lang_full.clone())
        .with_req_url(format!("http://{addr2}/backend-api/sentinel/req"));
    let challenge2 = sentinel::ChallengeTransport::fetch(&transport2, &req).unwrap();
    assert_eq!(challenge2.c_value(), "c-wire");
    let raw2 = server2.join().unwrap();
    let head2 = raw2.split("\r\n\r\n").next().unwrap_or("");
    let headers2: Vec<(String, String)> = head2
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    for name in ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "priority", "accept-language", "accept-encoding"] {
        assert_eq!(get(&headers2, name), get(&headers, name), "sync fetch {name} 必须与 fetch_async 相同");
    }
}

fn send_and_capture(user_agent: &str, emulation: &str, spec: http::RequestSpec) -> Vec<(String, String)> {
    let (addr, server) = listener();
    let url = format!("http://{addr}/capture");
    let mut spec = spec;
    spec.url = url;
    let profile = http::parse_emulation(emulation).expect("known emulation");
    let client = http::Client::build_with_emulation(
        user_agent,
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
        Some(profile),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async { client.execute(&spec).await.expect("local request") });
    let raw = server.join().unwrap();
    let head = raw.split("\r\n\r\n").next().unwrap_or("");
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect()
}

fn get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn chrome_ua(major: &str) -> String {
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
    )
}

#[test]
fn plain_wreq_client_no_longer_injects_wreq_util_profile_headers() {
    for (emulation, major) in [
        ("Chrome146", "146"),
        ("Chrome149", "149"),
        ("Chrome152", "152"),
        ("Chrome153", "153"),
        ("Chrome154", "154"),
        ("Chrome157", "157"),
    ] {
        let ua = chrome_ua(major);
        let headers = send_and_capture(&ua, emulation, http::RequestSpec::get("wire.raw", "http://placeholder"));
        assert_eq!(get(&headers, "user-agent"), Some(ua.as_str()), "{emulation}");
        // wreq-util 旧默认头：macOS 平台、自说自话的 hints、en-US 语言、navigate/document、
        // sec-fetch-user、upgrade-insecure-requests、priority。现在一个都不应隐式出现。
        for leaked in [
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-fetch-user",
            "upgrade-insecure-requests",
            "accept-language",
            "priority",
        ] {
            assert_eq!(get(&headers, leaked), None, "{emulation} still auto-injected {leaked}: {headers:?}");
        }
        assert_ne!(get(&headers, "sec-ch-ua-platform"), Some("\"macOS\""));
    }
}

#[test]
fn explicit_xhr_wire_headers_match_windows_fingerprint_without_navigation_headers() {
    let fp = DeviceFingerprint::generate_for_country(Some("wire-xhr-profile"), Some("US"));
    let emulation = format!("Chrome{}", fp.chrome_major);
    let headers = http::xhr_wire_headers(
        vec![
            ("accept".into(), "application/json".into()),
            ("origin".into(), "https://chatgpt.com".into()),
            ("referer".into(), "https://chatgpt.com/".into()),
        ],
        &fp.user_agent,
        &fp.lang_full,
    );
    let headers = send_and_capture(
        &fp.user_agent,
        &emulation,
        http::RequestSpec::get("wire.xhr", "http://placeholder").with_headers(headers),
    );
    assert_eq!(get(&headers, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&headers, "accept-encoding"), Some("gzip, deflate, br, zstd"));
    assert_eq!(get(&headers, "accept"), Some("application/json"));
    assert_eq!(get(&headers, "origin"), Some("https://chatgpt.com"));
    assert_eq!(get(&headers, "sec-fetch-site"), Some("same-origin"));
    assert_eq!(get(&headers, "sec-fetch-mode"), Some("cors"));
    assert_eq!(get(&headers, "sec-fetch-dest"), Some("empty"));
    assert_eq!(get(&headers, "sec-fetch-user"), None);
    assert_eq!(get(&headers, "upgrade-insecure-requests"), None);
    assert_eq!(get(&headers, "priority"), Some("u=1, i"));
    assert_eq!(get(&headers, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    assert_eq!(get(&headers, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
    assert_eq!(get(&headers, "sec-ch-ua-mobile"), Some(fp.sec_ch_ua_mobile.as_str()));
    assert_eq!(get(&headers, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
}

#[test]
fn auth_xhr_and_302_navigation_keep_only_context_correct_sec_fetch_metadata() {
    let fp = DeviceFingerprint::generate_for_country(Some("wire-auth-profile"), Some("US"));
    let emulation = format!("Chrome{}", fp.chrome_major);
    let builder = AuthRequestBuilder::new(&fp.user_agent, &fp.lang_full, "did-wire").with_fingerprint(&fp);

    // CORS JSON：无 user、无 upgrade，Windows hints、同源。
    let xhr = send_and_capture(
        &fp.user_agent,
        &emulation,
        http::RequestSpec::get("wire.auth_xhr", "http://placeholder").with_headers(builder.auth_json_headers("https://auth.openai.com/")),
    );
    assert_eq!(get(&xhr, "sec-fetch-site"), Some("same-origin"));
    assert_eq!(get(&xhr, "sec-fetch-mode"), Some("cors"));
    assert_eq!(get(&xhr, "sec-fetch-dest"), Some("empty"));
    assert_eq!(get(&xhr, "sec-fetch-user"), None);
    assert_eq!(get(&xhr, "upgrade-insecure-requests"), None);
    assert_eq!(get(&xhr, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&xhr, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
    assert_eq!(get(&xhr, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    // auth XHR 的 W3C traceparent 低 64 位与 span ID 必须与 x-datadog-* 数值一致。
    let dd_trace: u64 = get(&xhr, "x-datadog-trace-id").unwrap().parse().unwrap();
    let dd_parent: u64 = get(&xhr, "x-datadog-parent-id").unwrap().parse().unwrap();
    assert!(dd_trace > 0 && dd_parent > 0);
    assert_eq!(
        get(&xhr, "traceparent"),
        Some(format!("00-0000000000000000{dd_trace:016x}-{dd_parent:016x}-01").as_str()),
        "traceparent 必须与 x-datadog-trace-id/parent-id 同源"
    );
    assert_eq!(get(&xhr, "tracestate"), Some("dd=s:1;o=rum"));

    // OAuth authorize 302：整页导航 cross-site，但不带 sec-fetch-user 与 RUM 头。
    let nav = send_and_capture(
        &fp.user_agent,
        &emulation,
        builder.authorize_init_spec("http://placeholder/authorize"),
    );
    assert_eq!(get(&nav, "sec-fetch-site"), Some("cross-site"));
    assert_eq!(get(&nav, "sec-fetch-mode"), Some("navigate"));
    assert_eq!(get(&nav, "sec-fetch-dest"), Some("document"));
    assert_eq!(get(&nav, "sec-fetch-user"), None);
    assert_eq!(get(&nav, "upgrade-insecure-requests"), Some("1"));
    assert_eq!(get(&nav, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&nav, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
    assert_eq!(get(&nav, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    assert_eq!(nav.iter().filter(|(k, _)| k == "sec-fetch-user").count(), 0);
    assert_eq!(get(&nav, "traceparent"), None, "顶层文档导航不得带 RUM 头");
    assert_eq!(get(&nav, "tracestate"), None);
    assert!(!nav.iter().any(|(k, _)| k.starts_with("x-datadog-")));

    // 密码页整页导航同样不得带 Datadog RUM 头。
    let pwd_nav = send_and_capture(
        &fp.user_agent,
        &emulation,
        builder.create_account_password_page(),
    );
    assert_eq!(get(&pwd_nav, "sec-fetch-dest"), Some("document"));
    assert_eq!(get(&pwd_nav, "sec-fetch-mode"), Some("navigate"));
    assert_eq!(get(&pwd_nav, "traceparent"), None);
    assert_eq!(get(&pwd_nav, "tracestate"), None);
    assert!(!pwd_nav.iter().any(|(k, _)| k.starts_with("x-datadog-")));
}

#[test]
fn sentinel_twofa_and_oauth_token_headers_are_explicit_and_account_aligned() {
    let fp = DeviceFingerprint::generate_for_country(Some("wire-sentinel-profile"), Some("DE"));
    let builder = AuthRequestBuilder::new(&fp.user_agent, &fp.lang_full, "did-wire").with_fingerprint(&fp);

    // Sentinel /req：语言/CORS 已由 request_headers 给出，传输层再贴同 UA 的 hints。
    let sentinel_headers = http::xhr_wire_headers(sentinel::request_headers(&fp.lang_full), &fp.user_agent, &fp.lang_full);
    assert_eq!(get(&sentinel_headers, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&sentinel_headers, "sec-fetch-dest"), Some("empty"));
    assert_eq!(get(&sentinel_headers, "sec-fetch-mode"), Some("cors"));
    assert_eq!(get(&sentinel_headers, "sec-fetch-site"), Some("same-origin"));
    assert_eq!(get(&sentinel_headers, "sec-fetch-user"), None);
    assert_eq!(get(&sentinel_headers, "upgrade-insecure-requests"), None);
    assert_eq!(get(&sentinel_headers, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    assert_eq!(get(&sentinel_headers, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));

    // 2FA 激活：oai-language 是主语言，Accept-Language 是完整多语言列表。
    let twofa_spec = twofa::activate_settings_spec(&builder, "at", "acct", "123456", "sid");
    assert_eq!(get(&twofa_spec.headers, "oai-language"), Some(fp.lang.as_str()));
    assert_eq!(get(&twofa_spec.headers, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&twofa_spec.headers, "sec-fetch-dest"), Some("empty"));
    assert_eq!(get(&twofa_spec.headers, "sec-fetch-user"), None);
    assert_eq!(get(&twofa_spec.headers, "upgrade-insecure-requests"), None);
    assert_eq!(get(&twofa_spec.headers, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    assert_eq!(get(&twofa_spec.headers, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
    // 普通 auth JSON 也显式带语言/hints；保留其它 2FA spec 的兼容性。
    assert_eq!(get(&builder.auth_json_headers("https://auth.openai.com/"), "sec-fetch-dest"), Some("empty"));

    // OAuth token exchange：旧版裸头只有 content-type/accept，关闭默认后必须显式补齐。
    let pkce = codex::Pkce::generate();
    let token_spec = codex::oauth_token_exchange_spec_for(&builder, &pkce, "code");
    assert_eq!(get(&token_spec.headers, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&token_spec.headers, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    assert_eq!(get(&token_spec.headers, "accept-encoding"), Some("gzip, deflate, br, zstd"));
    assert_eq!(get(&token_spec.headers, "sec-fetch-dest"), Some("empty"));
    assert_eq!(get(&token_spec.headers, "sec-fetch-mode"), Some("cors"));
    assert_eq!(get(&token_spec.headers, "sec-fetch-user"), None);
    assert_eq!(get(&token_spec.headers, "upgrade-insecure-requests"), None);
}

#[test]
fn cold_homepage_navigation_has_no_referer_or_rum_and_warmup_csrf_is_nextauth_xhr() {
    let fp = DeviceFingerprint::generate_for_country(Some("wire-cold-home"), Some("US"));
    let emulation = format!("Chrome{}", fp.chrome_major);
    let builder = AuthRequestBuilder::new(&fp.user_agent, &fp.lang_full, "did-wire").with_fingerprint(&fp);

    // 浏览器地址栏冷启动首页：document/navigate/none，无 Referer、无 RUM 头。
    let home_headers = http::navigation_wire_headers(
        builder.initial_document_navigation_headers(),
        builder.user_agent(),
        builder.accept_language(),
    );
    let home = send_and_capture(
        &fp.user_agent,
        &emulation,
        http::RequestSpec::get("wire.home", "http://placeholder/").with_headers(home_headers),
    );
    assert_eq!(get(&home, "sec-fetch-dest"), Some("document"));
    assert_eq!(get(&home, "sec-fetch-mode"), Some("navigate"));
    assert_eq!(get(&home, "sec-fetch-site"), Some("none"));
    assert_eq!(get(&home, "sec-fetch-user"), Some("?1"));
    assert_eq!(get(&home, "upgrade-insecure-requests"), Some("1"));
    assert_eq!(get(&home, "priority"), Some("u=0, i"));
    assert_eq!(get(&home, "referer"), None, "冷启动首页不可能自带 Referer");
    assert_eq!(get(&home, "traceparent"), None);
    assert_eq!(get(&home, "tracestate"), None);
    assert!(!home.iter().any(|(k, _)| k.starts_with("x-datadog-")), "首屏 HTML 尚未加载 RUM: {home:?}");
    assert_eq!(get(&home, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&home, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    assert_eq!(get(&home, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));

    // 首页已加载后 NextAuth csrf 是同源 CORS XHR，不再伪装成 site:none 导航。
    let csrf = send_and_capture(&fp.user_agent, &emulation, builder.warmup_spec());
    assert_eq!(get(&csrf, "accept"), Some("*/*"));
    assert_eq!(get(&csrf, "referer"), Some("https://chatgpt.com/"));
    assert_eq!(get(&csrf, "sec-fetch-dest"), Some("empty"));
    assert_eq!(get(&csrf, "sec-fetch-mode"), Some("cors"));
    assert_eq!(get(&csrf, "sec-fetch-site"), Some("same-origin"));
    assert_eq!(get(&csrf, "priority"), Some("u=1, i"));
    assert_eq!(get(&csrf, "sec-fetch-user"), None);
    assert_eq!(get(&csrf, "upgrade-insecure-requests"), None);
    assert_eq!(get(&csrf, "origin"), None, "同源 GET 不带 Origin");
    assert_eq!(get(&csrf, "content-type"), None);
    assert_eq!(get(&csrf, "oai-device-id"), None);
    assert_eq!(get(&csrf, "traceparent"), None);
    assert!(!csrf.iter().any(|(k, _)| k.starts_with("x-datadog-")));
    assert_eq!(get(&csrf, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&csrf, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
}

#[test]
fn continue_url_get_is_a_document_navigation_not_cors_empty_with_user() {
    let fp = DeviceFingerprint::generate_for_country(Some("wire-continue-nav"), Some("US"));
    let emulation = format!("Chrome{}", fp.chrome_major);
    let builder = AuthRequestBuilder::new(&fp.user_agent, &fp.lang_full, "did-wire").with_fingerprint(&fp);
    let referer = "https://auth.openai.com/create-account/password";
    let spec = builder.continue_get("https://auth.openai.com/api/accounts/email-otp/send", referer);
    assert_eq!(spec.method, http::Method::Get);
    let headers = send_and_capture(&fp.user_agent, &emulation, spec);
    assert_eq!(get(&headers, "accept"), Some("text/html,application/xhtml+xml"));
    assert_eq!(get(&headers, "referer"), Some(referer));
    assert_eq!(get(&headers, "sec-fetch-dest"), Some("document"));
    assert_eq!(get(&headers, "sec-fetch-mode"), Some("navigate"));
    assert_eq!(get(&headers, "sec-fetch-site"), Some("same-origin"));
    assert_eq!(get(&headers, "sec-fetch-user"), Some("?1"));
    assert_eq!(get(&headers, "upgrade-insecure-requests"), Some("1"));
    assert_eq!(get(&headers, "priority"), Some("u=0, i"));
    assert_eq!(get(&headers, "accept-language"), Some(fp.lang_full.as_str()));
    assert_eq!(get(&headers, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
    assert_eq!(get(&headers, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
    assert_eq!(get(&headers, "oai-device-id"), None, "顶层文档导航不携带 XHR 设备头");
    assert_eq!(get(&headers, "traceparent"), None, "顶层文档导航不得带 RUM 头");
    assert_eq!(get(&headers, "tracestate"), None);
    assert!(!headers.iter().any(|(k, _)| k.starts_with("x-datadog-")));
}

fn serve_response_sequence(
    responses: Vec<(&'static str, &'static str)>,
) -> (SocketAddr, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut captured = Vec::new();
        for (extra_headers, body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            captured.push(String::from_utf8_lossy(&buf).into_owned());
        }
        captured
    });
    (addr, handle)
}

fn raw_headers(raw: &str) -> Vec<(String, String)> {
    raw.split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect()
}

fn high_entropy_names(headers: &[(String, String)]) -> Vec<&str> {
    headers
        .iter()
        .filter_map(|(k, _)| match k.as_str() {
            "sec-ch-ua-full-version-list" => Some("full-version-list"),
            "sec-ch-ua-platform-version" => Some("platform-version"),
            "sec-ch-viewport-width" => Some("viewport-width"),
            "sec-ch-ua-arch" => Some("arch"),
            "sec-ch-ua-bitness" => Some("bitness"),
            "sec-ch-ua-model" => Some("model"),
            "sec-ch-ua-wow64" => Some("wow64"),
            _ => None,
        })
        .collect()
}

fn assert_accept_ch_negotiation_for_fp(fp: &DeviceFingerprint) {
    let is_mac = fp.platform == "MacIntel";
    // 响应0索取集合A；1缺失保留；2显式空清除；3缺失保留空；4索取集合B；5缺失保留；6为普通无低熵请求。
    let (addr, server) = serve_response_sequence(vec![
        ("Accept-CH: sec-ch-ua-full-version-list, Sec-CH-Viewport-Width\r\n", "{}"),
        ("", "{}"),
        ("Accept-CH: \r\n", "{}"),
        ("", "{}"),
        ("Accept-CH: Sec-CH-UA-Platform-Version, sec-ch-ua-arch, sec-ch-ua-bitness, sec-ch-ua-model, sec-ch-ua-wow64\r\n", "{}"),
        ("", "{}"),
        ("", "{}"),
    ]);
    let origin = format!("http://{addr}");
    let client = http::Client::build_with_emulation(
        &fp.user_agent,
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
        Some(http::parse_emulation(&format!("Chrome{}", fp.chrome_major)).unwrap()),
    )
    .unwrap()
    .with_fingerprint_hints(Some(fp));
    let browser_spec = || {
        http::RequestSpec::get("wire.accept_ch", format!("{origin}/backend-api/demo"))
            .with_headers(http::xhr_wire_headers(vec![("accept".into(), "application/json".into())], &fp.user_agent, &fp.lang_full))
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        for _ in 0..6 {
            let resp = client.execute(&browser_spec()).await.unwrap();
            assert_eq!(resp.status, 200);
        }
        // 同一 client/origin 且已协商过集合B，但该请求本身不带低熵 sec-ch-ua → 不下发高熵。
        let plain = http::RequestSpec::get("wire.accept_ch_plain", format!("{origin}/plain"))
            .with_headers(vec![("accept".into(), "application/json".into())]);
        client.execute(&plain).await.unwrap();
    });
    let captured = server.join().unwrap();
    let req: Vec<Vec<(String, String)>> = captured.iter().map(|r| raw_headers(r)).collect();
    assert!(high_entropy_names(&req[0]).is_empty(), "首次响应尚未索取不能预发: {:?}", high_entropy_names(&req[0]));
    assert_eq!(high_entropy_names(&req[1]), vec!["full-version-list", "viewport-width"]);
    assert_eq!(get(&req[1], "sec-ch-ua-full-version-list"), Some(fp.ua_full_version_list.as_str()));
    assert_eq!(get(&req[1], "sec-ch-viewport-width"), Some(fp.viewport_w.to_string().as_str()));
    assert_eq!(get(&req[1], "sec-ch-ua-platform-version"), None, "未索取项不发");
    assert_eq!(high_entropy_names(&req[2]), vec!["full-version-list", "viewport-width"], "响应缺 Accept-CH 保留策略");
    assert!(high_entropy_names(&req[3]).is_empty(), "显式空 Accept-CH 必须在下一请求生效");
    assert!(high_entropy_names(&req[4]).is_empty(), "响应缺头保持已清除状态，集合B自该响应才重新索取");
    let mut second = high_entropy_names(&req[5]);
    second.sort_unstable();
    let mut want_second = if is_mac { vec!["arch", "bitness", "model", "platform-version"] } else { vec!["arch", "bitness", "model", "platform-version", "wow64"] };
    want_second.sort_unstable();
    assert_eq!(second, want_second);
    assert_eq!(get(&req[5], "sec-ch-ua-platform-version"), Some(format!("\"{}\"", fp.ua_platform_version).as_str()));
    assert_eq!(get(&req[5], "sec-ch-ua-arch"), Some(format!("\"{}\"", fp.ua_arch).as_str()));
    assert_eq!(get(&req[5], "sec-ch-ua-bitness"), Some("\"64\""));
    assert_eq!(get(&req[5], "sec-ch-ua-model"), Some("\"\""));
    if is_mac {
        assert_eq!(get(&req[5], "sec-ch-ua-wow64"), None, "macOS 不发 WoW64");
    } else {
        assert_eq!(get(&req[5], "sec-ch-ua-wow64"), Some("?0"));
    }
    assert_eq!(get(&req[5], "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()), "低熵头保持");
    assert!(high_entropy_names(&req[6]).is_empty(), "无低熵 sec-ch-ua 的非浏览器请求不得污染高熵头");

    // 同 client 不同 origin（同 host 不同端口）：集合B不能跨源泄漏。
    let (addr2, server2) = serve_response_sequence(vec![("", "{}")]);
    let other = format!("http://{addr2}/backend-api/demo");
    let spec2 = http::RequestSpec::get("wire.accept_ch_other_origin", other)
        .with_headers(http::xhr_wire_headers(vec![("accept".into(), "application/json".into())], &fp.user_agent, &fp.lang_full));
    rt.block_on(async { client.execute(&spec2).await.unwrap() });
    let other_req = raw_headers(&server2.join().unwrap()[0]);
    assert!(high_entropy_names(&other_req).is_empty(), "新 origin 未收到 Accept-CH，不能带高熵头");
    assert_eq!(get(&other_req, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
}

#[test]
fn accept_ch_negotiation_is_per_secure_origin_and_respects_clear_and_low_entropy_gate() {
    let win = (0..64)
        .map(|i| DeviceFingerprint::generate_for_country(Some(&format!("accept-ch-win-{i}")), Some("US")))
        .find(|fp| fp.platform == "Win32")
        .expect("deterministic Windows fingerprint");
    let mac = (0..128)
        .map(|i| DeviceFingerprint::generate_for_country(Some(&format!("accept-ch-mac-{i}")), Some("US")))
        .find(|fp| fp.platform == "MacIntel")
        .expect("deterministic macOS fingerprint");
    assert_accept_ch_negotiation_for_fp(&win);
    assert_accept_ch_negotiation_for_fp(&mac);
}

#[test]
fn accept_ch_without_bound_fingerprint_never_sends_high_entropy_values() {
    let fp = DeviceFingerprint::generate_for_country(Some("accept-ch-unbound"), Some("US"));
    let (addr, server) = serve_response_sequence(vec![
        ("Accept-CH: sec-ch-ua-full-version-list\r\n", "{}"),
        ("", "{}"),
    ]);
    let origin = format!("http://{addr}/demo");
    let client = http::Client::build_with_emulation(
        &fp.user_agent,
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
        Some(http::parse_emulation(&format!("Chrome{}", fp.chrome_major)).unwrap()),
    )
    .unwrap();
    let spec = || http::RequestSpec::get("wire.accept_ch_unbound", origin.clone()).with_headers(
        http::xhr_wire_headers(vec![("accept".into(), "application/json".into())], &fp.user_agent, &fp.lang_full),
    );
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async { for _ in 0..2 { client.execute(&spec()).await.unwrap(); } });
    let captured = server.join().unwrap();
    for raw in captured {
        assert!(high_entropy_names(&raw_headers(&raw)).is_empty());
    }
}

#[test]
fn modern_chrome_emulations_enable_chromium_trust_anchors_mldsa_and_grease_sigalgs() {
    use wreq::IntoEmulation;
    use wreq_util::{Emulation, Platform};

    for name in ["Chrome152", "Chrome153", "Chrome154", "Chrome157"] {
        let profile = http::parse_emulation(name)
            .unwrap_or_else(|| panic!("wreq-util 必须提供 {name}"));
        let built = Emulation::builder()
            .profile(profile)
            .platform(Platform::Windows)
            .headers(false)
            .build()
            .into_emulation();
        assert!(
            built.headers.is_empty(),
            "{name} 关闭 headers(false) 后不应携带默认头: {:?}",
            built.headers
        );
        let tls = built
            .tls_options
            .as_ref()
            .unwrap_or_else(|| panic!("{name} 必须有 tls_options"));
        let tls_dbg = format!("{tls:?}");
        assert!(
            tls_dbg.contains("X25519MLKEM768"),
            "{name} 必须带 X25519MLKEM768 抗量子密钥交换: {tls_dbg}"
        );
        assert!(
            tls_dbg.contains("mldsa"),
            "{name} 必须带 ML-DSA 签名算法: {tls_dbg}"
        );
        assert!(
            tls_dbg.contains("grease_sigalgs_enabled: Some(true)"),
            "{name} 必须启用 Signature Algorithms GREASE: {tls_dbg}"
        );
        assert!(
            tls_dbg.contains("trust_anchors: Some("),
            "{name} 必须启用 Chromium Trust Anchors（emulation-chromium-pki）: {tls_dbg}"
        );
    }
}

#[test]
fn wreq_client_transparently_decompresses_zstd_response_body() {
    // 合法的 RFC 8878 zstd 帧，解压结果为 ASCII "ok"（11 字节，无需额外 dev-dependency）。
    const ZSTD_OK: &[u8] = b"\x28\xb5\x2f\xfd\x20\x02\x11\x00\x00ok";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            ZSTD_OK.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(ZSTD_OK);
        let _ = stream.flush();
    });

    let client = http::Client::build_with_emulation(
        kestrel::flow::DEFAULT_USER_AGENT,
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
        Some(http::DEFAULT_EMULATION),
    )
    .unwrap();
    let spec = http::RequestSpec::get("wire.zstd", format!("http://{addr}/zstd"))
        .with_headers(vec![("accept-encoding".into(), "gzip, deflate, br, zstd".into())]);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let resp = rt.block_on(client.execute(&spec)).unwrap();
    server.join().unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, "ok", "启用 wreq zstd feature 后必须自动解压 zstd 响应体");
}

#[test]
fn wire_headers_follow_chrome_navigation_and_xhr_order_with_complete_accept() {
    let pos = |headers: &[(String, String)], name: &str| {
        headers
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("missing header {name} in {headers:?}"))
    };
    let assert_ordered = |headers: &[(String, String)], seq: &[&str], label: &str| {
        for pair in seq.windows(2) {
            assert!(
                pos(headers, pair[0]) < pos(headers, pair[1]),
                "{label}: expected `{}` before `{}`, actual order={:?}",
                pair[0],
                pair[1],
                headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>()
            );
        }
    };

    // 1) Chrome 154 文档导航：顺序严格按 Chrome 规范，且 Accept 带 signed-exchange、不带 image/jxl。
    let ua154 = chrome_ua("154");
    let b154 = AuthRequestBuilder::new(&ua154, "en-US,en;q=0.9", "did-ord-154");
    let nav154 = send_and_capture(
        &ua154,
        "Chrome154",
        http::RequestSpec::get("wire.order_nav154", "http://placeholder/")
            .with_headers(b154.initial_document_navigation_headers()),
    );
    assert_ordered(
        &nav154,
        &[
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests",
            "user-agent",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-user",
            "sec-fetch-dest",
            "accept-encoding",
            "accept-language",
            "priority",
        ],
        "Chrome154 navigation",
    );
    let acc154 = get(&nav154, "accept").unwrap();
    assert!(acc154.contains("application/signed-exchange;v=b3;q=0.7"), "{acc154}");
    assert!(!acc154.contains("image/jxl"), "Chrome 154 不应发 image/jxl: {acc154}");

    // 2) Chrome 157 文档导航：Accept 必须同步带 image/jxl 与 signed-exchange。
    let ua157 = chrome_ua("157");
    let b157 = AuthRequestBuilder::new(&ua157, "en-US,en;q=0.9", "did-ord-157");
    let nav157 = send_and_capture(
        &ua157,
        "Chrome157",
        http::RequestSpec::get("wire.order_nav157", "http://placeholder/")
            .with_headers(b157.initial_document_navigation_headers()),
    );
    let acc157 = get(&nav157, "accept").unwrap();
    assert!(acc157.contains("image/jxl,image/avif"), "Chrome 157 必须带 image/jxl: {acc157}");
    assert!(acc157.contains("application/signed-exchange;v=b3;q=0.7"), "{acc157}");

    // 3) CORS XHR：sec-ch-ua* / user-agent / content-type / accept 在前，origin / sec-fetch-* /
    //    referer / accept-encoding / accept-language / priority 在后。
    let xhr = send_and_capture(
        &ua154,
        "Chrome154",
        http::RequestSpec::get("wire.order_xhr", "http://placeholder/api")
            .with_headers(b154.auth_json_headers("https://auth.openai.com/")),
    );
    assert_ordered(
        &xhr,
        &[
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "user-agent",
            "content-type",
            "accept",
            "oai-device-id",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "priority",
        ],
        "Chrome154 XHR",
    );
}

#[test]
fn firefox_152_wire_request_omits_client_hints_and_uses_gecko_header_order() {
    let ff_fp = (0..100)
        .map(|i| DeviceFingerprint::generate_firefox_for_country(Some(&format!("wire-ff152-{i}")), Some("US")))
        .find(|fp| fp.emulation == "Firefox152")
        .expect("deterministic Firefox152 fingerprint");

    let (addr, server) = serve_response_sequence(vec![
        ("Accept-CH: sec-ch-ua-full-version-list, sec-ch-ua-platform-version, sec-ch-viewport-width\r\n", "{}"),
        ("", "{}"),
    ]);
    let client = http::Client::build_with_emulation(
        &ff_fp.user_agent,
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
        Some(wreq_util::Emulation::Firefox152),
    )
    .unwrap()
    .with_fingerprint_hints(Some(&ff_fp));

    let make_spec = || {
        http::RequestSpec::get("wire.ff152", format!("http://{addr}/"))
            .with_headers(http::navigation_wire_headers(
                vec![
                    ("accept".into(), "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into()),
                    ("upgrade-insecure-requests".into(), "1".into()),
                    ("sec-fetch-dest".into(), "document".into()),
                    ("sec-fetch-mode".into(), "navigate".into()),
                    ("sec-fetch-site".into(), "none".into()),
                    ("sec-fetch-user".into(), "?1".into()),
                ],
                &ff_fp.user_agent,
                &ff_fp.lang_full,
            ))
    };

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let r1 = client.execute(&make_spec()).await.unwrap();
        assert_eq!(r1.status, 200);
        let r2 = client.execute(&make_spec()).await.unwrap();
        assert_eq!(r2.status, 200);
    });
    let captured = server.join().unwrap();
    for (idx, raw) in captured.iter().enumerate() {
        let headers = raw_headers(raw);
        assert!(
            !headers.iter().any(|(k, _)| k.starts_with("sec-ch-ua") || k == "sec-ch-viewport-width"),
            "req[{idx}] Firefox 不得携带任何 sec-ch-ua* / client hint 头: {headers:?}"
        );
        assert_eq!(get(&headers, "user-agent"), Some(ff_fp.user_agent.as_str()));
        let pos = |name: &str| {
            headers
                .iter()
                .position(|(k, _)| k.eq_ignore_ascii_case(name))
                .unwrap_or_else(|| panic!("req[{idx}] missing {name} in {headers:?}"))
        };
        let seq = [
            "user-agent",
            "accept",
            "accept-language",
            "accept-encoding",
            "upgrade-insecure-requests",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
            "sec-fetch-user",
            "priority",
        ];
        for pair in seq.windows(2) {
            assert!(
                pos(pair[0]) < pos(pair[1]),
                "req[{idx}] Gecko 顺序错误: expected `{}` before `{}`, got {:?}",
                pair[0],
                pair[1],
                headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>()
            );
        }
    }
}

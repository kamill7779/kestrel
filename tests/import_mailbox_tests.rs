//! 导入解析、统一邮箱取码（None / Url / Graph / IMAP）、v7 账号台账与共享 OAuth 队列的离线单测。

use kestrel::flow::batch;
use kestrel::flow::email;
use kestrel::flow::http;
use kestrel::flow::imap;
use kestrel::flow::import;
use kestrel::flow::mailbox::{self, MailboxSource};
use kestrel::flow::store::{Account, PhoneBinding, Store};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const TEST_TOTP: &str = "JBSWY3DPEHPK3PXP";
const TEST_UUID: &str = "12345678-1234-1234-1234-1234567890ab";
const TEST_RT: &str = "M.C500_TEST_REFRESH_TOKEN_LONG_ENOUGH_0123456789";

#[test]
fn import_parser_handles_3_4_5_6_parts_delimiters_dedup_and_errors() {
    let mut existing = HashSet::new();
    existing.insert("u2@example.com".to_string());

    let text = format!(
        "\u{feff}# 注释行\n\
         u1@example.com----pass1----{TEST_TOTP}\n\
         u2@example.com----pass2----jbsw y3dp-ehpk 3pxp----https://mail.example/code?t=secret\n\
         u3@example.com----pass3----{TEST_TOTP}----{{\"clientId\":\"{TEST_UUID}\",\"refreshToken\":\"{TEST_RT}\"}}\n\
         u4@example.com----pass4----{TEST_TOTP}----{TEST_UUID}----{TEST_RT}\n\
         u5@example.com\tpass5\t{TEST_TOTP}\t{TEST_RT}\t{TEST_UUID}\n\
         u6@example.com|pass6|{TEST_TOTP}|ms@outlook.com|mspass|{TEST_UUID}|{TEST_RT}\n\
         u1@example.com----pass1-new----{TEST_TOTP}\n\
         bad@example.com----pass----NOT_BASE32!!!\n\
         only-two----fields\n\
         u7@example.com----pass7----{TEST_TOTP}----http://insecure.example/code\n"
    );

    let parsed = import::parse_import_text(&text, false, &existing).unwrap();
    assert_eq!(parsed.requested, 10);
    assert_eq!(parsed.valid, 6, "u1 去重后剩 1 条，共 6 条合法");
    assert_eq!(parsed.skipped_dup, 1);
    assert_eq!(parsed.error_count, 3, "坏 TOTP、少段数、未授权 http:// 共 3 条错误");
    assert_eq!(parsed.mailbox_counts.none, 1);
    assert_eq!(parsed.mailbox_counts.url, 1);
    assert_eq!(parsed.mailbox_counts.graph, 4);

    let u1 = parsed.items.iter().find(|i| i.email == "u1@example.com").unwrap();
    assert_eq!(u1.password, "pass1-new", "批内重复保留最后一条");

    let u2 = parsed.items.iter().find(|i| i.email == "u2@example.com").unwrap();
    assert_eq!(u2.totp_secret, TEST_TOTP);
    assert_eq!(u2.mailbox_kind, "url");
    assert!(import::redact_mailbox_preview("url", &u2.mailbox_ref).contains("?***"));

    let u5 = parsed.items.iter().find(|i| i.email == "u5@example.com").unwrap();
    assert_eq!(u5.mailbox_kind, "graph", "反序 UUID 与 RT 也应自动识别");
    assert!(u5.mailbox_ref.contains(TEST_UUID));

    let u6 = parsed.items.iter().find(|i| i.email == "u6@example.com").unwrap();
    assert_eq!(u6.mailbox_kind, "graph", "7 段微软导出应自动抽取 UUID + RT + mailbox_email");
    assert!(u6.mailbox_ref.contains("ms@outlook.com"));

    // 允许明文 http 时 u7 应通过
    let parsed_insecure = import::parse_import_text(
        &format!("u7@example.com----pass7----{TEST_TOTP}----http://insecure.example/code"),
        true,
        &existing,
    )
    .unwrap();
    assert_eq!(parsed_insecure.valid, 1);
    assert_eq!(parsed_insecure.items[0].mailbox_kind, "url");

    // 兼容 `--` 双短横分隔，以及密码开头/末尾带 `-` 与分隔符粘连成 `---` 的无损解析
    let dash_text = format!(
        "d1@example.com--passEnd---{TEST_TOTP}--https://mail.example/code?k=1\n\
         d2@example.com---passStart--{TEST_TOTP}--https://mail.example/code?k=2\n\
         d3@example.com--plainPass--{TEST_TOTP}\n"
    );
    let parsed_dash = import::parse_import_text(&dash_text, false, &existing).unwrap();
    assert_eq!(parsed_dash.valid, 3);
    assert_eq!(parsed_dash.items[0].password, "passEnd-");
    assert_eq!(parsed_dash.items[0].totp_secret, TEST_TOTP);
    assert_eq!(parsed_dash.items[1].password, "-passStart");
    assert_eq!(parsed_dash.items[1].totp_secret, TEST_TOTP);
    assert_eq!(parsed_dash.items[2].mailbox_kind, "none");
}

#[test]
fn mailbox_none_fails_immediately_and_graph_polls_junk_and_caches_token() {
    let client = http::Client::build_with_timeout(
        "test-ua",
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 10, retry_on_429: false },
        None,
        5,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // 1) 无邮箱立即返回 EMAIL_OTP_NO_MAILBOX，且判定为终态错误
    let err = rt.block_on(mailbox::poll_otp(&client, &MailboxSource::None, 5, 1, &[])).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains(mailbox::ERR_NO_MAILBOX));
    assert!(mailbox::is_terminal_mailbox_error(&msg));

    // 2) 本地 mock MS OAuth + Graph inbox/junkemail
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_srv = Arc::clone(&seen);
    let stop_srv = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("").to_string();
                    seen_srv.lock().unwrap().push(line.clone());
                    let body = if line.contains("/token") {
                        r#"{"access_token":"tok-abc","expires_in":3600}"#.to_string()
                    } else if line.contains("/inbox/") {
                        // 返回旧码 + 过早时间戳，应跳过
                        r#"{"value":[{"subject":"Old code","bodyPreview":"111111","receivedDateTime":"2020-01-01T00:00:00Z"}]}"#.to_string()
                    } else if line.contains("/junkemail/") {
                        // 返回 junkemail 里的新码
                        r#"{"value":[{"subject":"Your code","bodyPreview":"Verification code is 654321","receivedDateTime":"2099-01-01T00:00:00Z"}]}"#.to_string()
                    } else {
                        "{}".to_string()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    let token_url = format!("http://{addr}/oauth2/v2.0/token");
    let graph_base = format!("http://{addr}/v1.0");
    let code = rt
        .block_on(mailbox::poll_graph_otp_at(
            &client,
            &token_url,
            &graph_base,
            TEST_UUID,
            TEST_RT,
            5,
            1,
            &[],
            1_700_000_000,
        ))
        .unwrap();
    assert_eq!(code, "654321");

    // 再次调用应命中 token 缓存，不再打 /token
    let code2 = rt
        .block_on(mailbox::poll_graph_otp_at(
            &client,
            &token_url,
            &graph_base,
            TEST_UUID,
            TEST_RT,
            5,
            1,
            &["111111".into()],
            1_700_000_000,
        ))
        .unwrap();
    assert_eq!(code2, "654321");
    let token_hits = seen.lock().unwrap().iter().filter(|l| l.contains("/token")).count();
    assert_eq!(token_hits, 1, "Graph access_token 应命中内存缓存");

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn store_v7_import_soft_delete_restore_and_unified_pending_queue() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-v7-accounts-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("accounts.db");

    let mut store = Store::open(&db).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), 20);

    // 已有 registered 账号
    let mut reg = Account::new("reg@example.com", "old-pass");
    reg.totp_secret = TEST_TOTP.to_string();
    reg.access_token = "web-at-keep".to_string();
    reg.status = "registered".to_string();
    let reg_id = store.save_account(&reg).unwrap();

    // 导入：1 个新建 + 1 个更新已有 registered（保留 Web AT 和 registered 状态）
    let parsed = import::parse_import_text(
        &format!(
            "imp@example.com----imp-pass----{TEST_TOTP}\n\
             reg@example.com----new-pass----{TEST_TOTP}----https://mail.example/code?k=1\n"
        ),
        false,
        &store.list_existing_emails().unwrap(),
    )
    .unwrap();
    let (created, updated) = store.import_accounts(&parsed.items, "batch-a", false).unwrap();
    assert_eq!((created, updated), (1, 1));

    let reg_after = store.get_account("reg@example.com").unwrap().unwrap();
    assert_eq!(reg_after.status, "registered");
    assert_eq!(reg_after.access_token, "web-at-keep", "重新导入不得覆盖既有 Web AT");
    assert_eq!(reg_after.password, "new-pass");
    assert_eq!(store.get_account_meta("reg@example.com").unwrap().unwrap().mailbox_kind, "url");

    let imp_id = store.get_account_with_id(reg_id + 1).unwrap().unwrap().0;

    // 统一待办队列同时纳入 registered 与 imported
    let pending = batch::list_pending_accounts(&db).unwrap();
    assert_eq!(pending.len(), 2);

    // 标记 imp 为 email_otp_missing 后：默认 auto-run 跳过，但显式传 IDs 允许手动重试
    let mut b = PhoneBinding::new("imp@example.com");
    b.status = "email_otp_missing".to_string();
    store.save_phone_binding(&b).unwrap();
    assert_eq!(batch::list_pending_accounts(&db).unwrap().len(), 1);
    assert_eq!(
        batch::list_pending_accounts_filtered(&db, Some(&[imp_id]), None).unwrap().len(),
        1
    );

    // 标记 imp 为完整 oauth_complete 后：默认 auto-run 跳过，但显式传 IDs 允许再次执行 OAuth
    let mut b_done = PhoneBinding::new("imp@example.com");
    b_done.status = "oauth_complete".to_string();
    b_done.phone_number = "+15550001111".to_string();
    b_done.oauth_access_token = "old-oauth-at".to_string();
    b_done.oauth_refresh_token = "old-oauth-rt".to_string();
    assert!(b_done.is_complete());
    store.save_phone_binding(&b_done).unwrap();
    assert_eq!(batch::list_pending_accounts(&db).unwrap().len(), 1, "未指定 ID 的自动扫描仍跳过已完成 OAuth 账号");
    assert_eq!(
        batch::list_pending_accounts_filtered(&db, Some(&[imp_id]), None).unwrap().len(),
        1,
        "显式点名 ID 必须允许对已完成 OAuth 的账号再次发起 OAuth"
    );

    // LivePhoneQueue：在途去重，完成后允许再次追加同一账号
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut q = batch::LivePhoneQueue { tx: Some(tx), ..Default::default() };
    assert!(q.enqueue(imp_id, "imp@example.com".into()));
    assert!(!q.enqueue(imp_id, "IMP@example.com".into()), "同一账号在途不得重复入队");
    assert_eq!(q.pending, 1);
    assert_eq!(rx.try_recv().unwrap(), (imp_id, "imp@example.com".to_string()));
    q.mark_done("imp@example.com");
    assert_eq!(q.pending, 0);
    assert!(q.enqueue(imp_id, "imp@example.com".into()), "完成后应允许再次追加同一账号");

    // 有未决订单时软删阻止
    store.enqueue_phone_order_action("reg@example.com", "smsbower", "act-busy", "cancel").unwrap();
    let (del, blocked) = store.soft_delete_accounts(&[reg_id, imp_id]).unwrap();
    assert_eq!(del, 1);
    assert_eq!(blocked, vec![reg_id]);
    assert_eq!(store.count_deleted_accounts().unwrap(), 1);

    // 正常列表看不到 imp，回收站能看到；硬删未软删账号被阻止
    assert_eq!(
        store.list_accounts_page(None, None, None, None, None, false, None, None, 50, 0).unwrap().total,
        1
    );
    assert_eq!(
        store.list_accounts_page(None, None, None, None, None, true, None, None, 50, 0).unwrap().total,
        1
    );
    let (_, hard_blocked) = store.hard_delete_accounts(&[reg_id]).unwrap();
    assert_eq!(hard_blocked, vec![reg_id]);

    // 恢复 imp 后状态仍为 imported
    assert_eq!(store.restore_accounts(&[imp_id]).unwrap(), 1);
    assert_eq!(store.get_account("imp@example.com").unwrap().unwrap().status, "imported");

    // 软删 + 硬删 imp
    assert_eq!(store.soft_delete_accounts(&[imp_id]).unwrap().0, 1);
    assert_eq!(store.hard_delete_accounts(&[imp_id]).unwrap().0, 1);
    assert!(store.get_account("imp@example.com").unwrap().is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn email_pool_multi_format_import_and_lifecycle_auto_sync() {
    use kestrel::flow::store::PhoneBinding;
    use std::collections::{HashMap, HashSet};

    let cid = "12345678-1234-1234-1234-123456789abc";
    let rt = "M.R3_BAY.long_refresh_token_sample_abcdefghijklmnopqrstuvwxyz";

    // 1) 多格式文本导入（BOM + 注释 + : / ---- / -- / | / \t / , / JSONL + 反序 Graph + GMX IMAP）
    let text = format!(
        "\u{feff}# 注释行\n\
         u1@example.com----https://mail.example/code?t=secret1\n\
         u2@example.com----mailpass----https://mail.example/api?id=2\n\
         g1@outlook.com----{cid}----{rt}\n\
         g2@outlook.com----pwd123----{rt}----{cid}\n\
         g3@outlook.com|{{\"client_id\":\"{cid}\",\"refresh_token\":\"{rt}\"}}\n\
         {{\"email\":\"j1@example.com\",\"code_url\":\"https://mail.example/json?k=9\"}}\n\
         gmx1@gmx.ch:AuthCode123\n\
         imap@qq.com----pwd----imap.qq.com\n\
         bare@example.com\n\
         plain@example.com----http://insecure.local/code\n\
         pop@qq.com----pwd----pop3.qq.com\n"
    );
    let parsed = import::parse_email_pool_import(&text, &HashSet::new(), &HashMap::new(), false, true).unwrap();
    assert_eq!(parsed.valid, 8);
    assert_eq!(parsed.error_count, 3);
    assert_eq!(parsed.mailbox_counts.url, 3);
    assert_eq!(parsed.mailbox_counts.graph, 3);
    assert_eq!(parsed.mailbox_counts.imap, 2);
    assert!(parsed.rows.iter().any(|r| r.email == "pop@qq.com" && r.error.contains("POP3")));
    assert!(parsed.rows.iter().any(|r| r.email == "plain@example.com" && r.error.contains("http://")));
    assert!(!parsed.rows[0].mailbox_preview.contains("secret1"), "URL query 秘钥必须脱敏");
    let gmx_row = parsed.rows.iter().find(|r| r.email == "gmx1@gmx.ch").unwrap();
    assert_eq!(gmx_row.mailbox_kind, "imap");
    assert!(gmx_row.mailbox_preview.contains("imap.gmx.net:993"));
    assert!(!gmx_row.mailbox_preview.contains("AuthCode123"), "IMAP 授权码不得出现在预览中");

    // 2) JSON 数组导入
    let json_arr = format!(
        r#"[{{"email":"arr1@example.com","code_url":"https://mail.example/a?x=1"}},{{"email":"arr2@outlook.com","client_id":"{cid}","refresh_token":"{rt}"}},{{"email":"arr3@gmx.ch","password":"GmxPass99"}}]"#
    );
    let parsed_arr = import::parse_email_pool_import(&json_arr, &HashSet::new(), &HashMap::new(), false, true).unwrap();
    assert_eq!(parsed_arr.valid, 3);
    assert_eq!(parsed_arr.mailbox_counts.url, 1);
    assert_eq!(parsed_arr.mailbox_counts.graph, 1);
    assert_eq!(parsed_arr.mailbox_counts.imap, 1);

    // 3) DB 生命周期：原子领取 -> 注册自动标 registered -> OAuth 完成自动标 oauth_done -> 失败释放
    let store = Store::open_in_memory().unwrap();
    store.init().unwrap();
    let (created, updated, skipped) = store
        .upsert_email_pool_import(&parsed.items, "batch-pool", "import", true, true)
        .unwrap();
    assert_eq!((created, updated, skipped), (8, 0, 0));
    assert_eq!(store.email_pool_stats().unwrap().imap_count, 2);

    let c1 = store.claim_next_email_pool(1000).unwrap().unwrap();
    let c2 = store.claim_next_email_pool(1001).unwrap().unwrap();
    assert_ne!(c1.email, c2.email, "原子领取不得重复发出同一个邮箱");
    assert_eq!(store.email_pool_stats().unwrap().leased, 2);

    // 注册落库 c1 -> email_pool 自动标 registered + account_id
    let mut acc = Account::new(&c1.email, "pw");
    acc.status = "registered".to_string();
    acc.updated_at = 1010;
    let acc_id = store.save_account(&acc).unwrap();
    let row1 = store
        .list_email_pool_page(None, None, None, None, Some(&c1.email), 10, 0)
        .unwrap()
        .items
        .pop()
        .unwrap();
    assert_eq!(row1.status, "registered");
    assert_eq!(row1.account_id, acc_id);
    assert!(!row1.oauth_done);

    // 保存 oauth_complete -> email_pool 自动标 oauth_done = true
    let mut binding = PhoneBinding::new(c1.email.clone());
    binding.status = "oauth_complete".to_string();
    binding.phone_number = "+15551234567".to_string();
    binding.oauth_access_token = "at".to_string();
    binding.oauth_refresh_token = "rt".to_string();
    binding.updated_at = 1020;
    store.save_phone_binding(&binding).unwrap();
    let row1_oauth = store
        .list_email_pool_page(None, None, Some("1"), None, Some(&c1.email), 10, 0)
        .unwrap()
        .items
        .pop()
        .unwrap();
    assert!(row1_oauth.oauth_done);

    // c2 失败 -> 批量释放回 available
    store.mark_email_pool_failed(&c2.email, "otp timeout", 1030).unwrap();
    assert_eq!(store.email_pool_stats().unwrap().failed, 1);
    assert_eq!(store.batch_update_email_pool_status(&[c2.id], "available", "").unwrap(), 1);
    assert_eq!(store.email_pool_stats().unwrap().available, 7);
}

#[test]
fn poll_otp_url_advances_cursor_after_stale_or_avoided_json_code() {
    let client = http::Client::build_with_timeout(
        "test-ua",
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 10, retry_on_429: false },
        None,
        5,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let stale_ts = now_ts - 600;

    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_srv = Arc::clone(&seen_paths);
    let stop_srv = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut req_idx = 0usize;
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    seen_srv.lock().unwrap().push(path.clone());
                    req_idx += 1;

                    // 1) 无 cursor：返回 10 分钟前的旧码（带 cursor=100）
                    // 2) 带 cursor=100：模拟长轮询返回 waiting
                    // 3) 再次带 cursor=100：返回新码 222222（但若在 avoid 中会被跳过并推进到 cursor=200）
                    // 4) 带 cursor=200：返回最新码 654321
                    let body = match req_idx {
                        1 => format!(
                            r#"{{"ok":true,"status":"received","code":"111111","received_at":{stale_ts},"cursor":100}}"#
                        ),
                        2 => r#"{"ok":true,"status":"waiting","code":null,"cursor":100}"#.to_string(),
                        3 => format!(
                            r#"{{"ok":true,"status":"received","code":"222222","received_at":{now_ts},"cursor":200}}"#
                        ),
                        _ => format!(
                            r#"{{"ok":true,"status":"received","code":"654321","received_at":{now_ts},"cursor":300}}"#
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let url = format!("http://{addr}/api/free/v4/getcode?id=sample.user@icloud.com");
    let code = rt
        .block_on(email::poll_otp_url_avoiding(
            &client,
            &url,
            10,
            1,
            &["222222".to_string()],
        ))
        .unwrap();
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    assert_eq!(code, "654321");
    let paths = seen_paths.lock().unwrap().clone();
    assert_eq!(
        paths,
        vec![
            "/api/free/v4/getcode?id=sample.user@icloud.com",
            "/api/free/v4/getcode?id=sample.user@icloud.com&cursor=100",
            "/api/free/v4/getcode?id=sample.user@icloud.com&cursor=100",
            "/api/free/v4/getcode?id=sample.user@icloud.com&cursor=200",
        ]
    );
}

#[test]
fn poll_otp_url_reads_cloudflare_temp_spa_jwt_link_via_api_mails_and_mime_raw() {
    let client = http::Client::build_with_timeout(
        "test-ua",
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 10, retry_on_429: false },
        None,
        5,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJhZGRyZXNzIjoidTE4QHBpcGlvbWFpbC5jb20ifQ.sig_test_123";
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let fresh_iso = format_utc_datetime(now_ts);
    let stale_iso = format_utc_datetime(now_ts - 600);

    let seen_reqs = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_srv = Arc::clone(&seen_reqs);
    let stop_srv = Arc::clone(&stop);
    let expected_auth = format!("authorization: bearer {jwt}").to_ascii_lowercase();

    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut req_idx = 0usize;
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let has_auth = req
                        .lines()
                        .any(|l| l.trim().to_ascii_lowercase() == expected_auth);
                    seen_srv.lock().unwrap().push((path, has_auth));
                    req_idx += 1;

                    let raw_old = concat!(
                        "Message-ID: <111222@tm1.openai.com>\r\n",
                        "Subject: Old code\r\n",
                        "Content-Type: text/html; charset=utf-8\r\n\r\n",
                        "<html><body>Old 999888</body></html>"
                    );
                    let raw_new = concat!(
                        "Received: from mx (682375)\r\n",
                        "Message-ID: <20261221155127.719129bf959b12f0@tm1.openai.com>\r\n",
                        "Subject: Your temporary ChatGPT login code\r\n",
                        "Content-Type: text/html; charset=utf-8\r\n",
                        "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
                        "<html><style>p{color:#123456}</style><body><p>Code: 847=\r\n291</p></body></html>"
                    );
                    let body = if req_idx == 1 {
                        serde_json::json!({
                            "results": [{"id": 1, "raw": raw_old, "created_at": stale_iso}],
                            "count": 1
                        })
                        .to_string()
                    } else {
                        serde_json::json!({
                            "results": [
                                {"id": 2, "raw": raw_new, "created_at": fresh_iso},
                                {"id": 1, "raw": raw_old, "created_at": stale_iso}
                            ],
                            "count": 2
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let spa_url = format!("http://{addr}/?jwt={jwt}");
    let code = rt.block_on(email::poll_otp_url(&client, &spa_url, 10, 1)).unwrap();
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    assert_eq!(code, "847291");
    let reqs = seen_reqs.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert!(reqs
        .iter()
        .all(|(p, auth)| p == "/api/mails?limit=20&offset=0" && *auth));
}

fn format_utc_datetime(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let h = rem / 3_600;
    let m = (rem % 3_600) / 60;
    let s = rem % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if mo <= 2 { 1 } else { 0 };
    format!("{yr:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}")
}

#[test]
fn gmx_ch_colon_format_parses_in_email_pool_and_account_import_and_db_claim() {
    use std::collections::{HashMap, HashSet};

    // 1) 邮箱池导入：兼容 账号:授权码（含密码内冒号与特殊分隔符）、----、gmx.com 与 JSON
    let pool_text = "\
        alice@gmx.ch:AppCode001\n\
        BOB@GMX.CH:Pass:With:Colon\n\
        carol@gmx.ch:Pass,With;Pipe|Dash--1\n\
        dave@gmx.ch----DashAuth99\n\
        erin@gmx.com:IntlCode22\n\
        {\"email\":\"frank@gmx.ch\",\"auth_code\":\"JsonCode88\"}\n\
        unknown@example.com:NotSupportedDomain\n";

    let parsed = import::parse_email_pool_import(
        pool_text,
        &HashSet::new(),
        &HashMap::new(),
        false,
        true,
    )
    .unwrap();
    assert_eq!(parsed.valid, 6);
    assert_eq!(parsed.error_count, 1);
    assert_eq!(parsed.mailbox_counts.imap, 6);

    let check_imap = |email: &str, exp_host: &str, exp_pass: &str| {
        let item = parsed.items.iter().find(|i| i.email == email).unwrap();
        assert_eq!(item.mailbox_kind, "imap");
        let src = MailboxSource::from_account(&item.mailbox_kind, &item.mailbox_ref);
        assert_eq!(
            src,
            MailboxSource::Imap {
                host: exp_host.to_string(),
                port: 993,
                username: email.to_string(),
                password: exp_pass.to_string(),
            }
        );
    };
    check_imap("alice@gmx.ch", "imap.gmx.net", "AppCode001");
    check_imap("bob@gmx.ch", "imap.gmx.net", "Pass:With:Colon");
    check_imap("carol@gmx.ch", "imap.gmx.net", "Pass,With;Pipe|Dash--1");
    check_imap("dave@gmx.ch", "imap.gmx.net", "DashAuth99");
    check_imap("erin@gmx.com", "imap.gmx.com", "IntlCode22");
    check_imap("frank@gmx.ch", "imap.gmx.net", "JsonCode88");

    // 2) 账号导入：支持 4 段 `账号:授权码`、GMX 账号第 4 段直写授权码、5 段 `email----授权码`
    let acc_text = format!(
        "u1@gmx.ch----oaiPass1----{TEST_TOTP}----u1@gmx.ch:GmxAuth1\n\
         oai2@example.com----oaiPass2----{TEST_TOTP}----u2@gmx.ch:GmxAuth2\n\
         u3@gmx.ch----oaiPass3----{TEST_TOTP}----GmxAuth3\n\
         u4@gmx.ch----oaiPass4----{TEST_TOTP}----u4@gmx.ch----GmxAuth4\n"
    );
    let acc_parsed = import::parse_import_text(&acc_text, false, &HashSet::new()).unwrap();
    assert_eq!(acc_parsed.valid, 4);
    assert_eq!(acc_parsed.error_count, 0);
    assert_eq!(acc_parsed.mailbox_counts.imap, 4);
    let u2 = acc_parsed.items.iter().find(|i| i.email == "oai2@example.com").unwrap();
    assert_eq!(
        MailboxSource::from_account(&u2.mailbox_kind, &u2.mailbox_ref),
        MailboxSource::Imap {
            host: "imap.gmx.net".into(),
            port: 993,
            username: "u2@gmx.ch".into(),
            password: "GmxAuth2".into(),
        }
    );

    // 3) DB 原子领取 + resolve_account_mailbox 回退 email_pool
    let dir = std::env::temp_dir().join(format!(
        "sentinel-gmx-imap-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("accounts.db");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    let (created, _, _) = store
        .upsert_email_pool_import(&parsed.items, "gmx-ch", "import", true, true)
        .unwrap();
    assert_eq!(created, 6);
    assert_eq!(store.email_pool_available_count_in_group(Some("gmx-ch")).unwrap(), 6);

    let claimed = store.claim_next_email_pool_in_group(Some("gmx-ch"), 2000).unwrap().unwrap();
    assert_eq!(claimed.email, "alice@gmx.ch");
    assert_eq!(claimed.mailbox_kind, "imap");
    let src = MailboxSource::from_account(&claimed.mailbox_kind, &claimed.mailbox_ref);
    assert!(src.is_usable_now(&db));

    // 当 accounts.mailbox_kind 为空时，resolve_account_mailbox 应能回退到 email_pool 的 IMAP 凭证
    let empty_meta = kestrel::flow::store::AccountMeta::default();
    let resolved = mailbox::resolve_account_mailbox(&db, &empty_meta, "alice@gmx.ch");
    assert_eq!(resolved, src);

    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn imap_mock_server_polls_spamverdacht_junk_and_classifies_auth_failure() {
    use std::io::{BufRead, BufReader};

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_srv = Arc::clone(&stop);

    let raw_old = concat!(
        "From: OpenAI <noreply@tm.openai.com>\r\n",
        "Subject: Old code 111111\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Your old code is 111111\r\n"
    );
    let raw_junk_fresh = concat!(
        "From: OpenAI <noreply@tm.openai.com>\r\n",
        "Message-ID: <999888@tm.openai.com>\r\n",
        "Subject: Your ChatGPT verification code\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
        "<html><style>body{color:#222222}</style><body><p>Code: 739=\r\n482</p></body></html>\r\n"
    );

    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let _ = writer.write_all(b"* OK [CAPABILITY IMAP4rev1 SPECIAL-USE] Mock GMX IMAP ready\r\n");
                    let mut selected = String::new();
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let cmd_line = line.trim().to_string();
                        line.clear();
                        let mut parts = cmd_line.splitn(2, ' ');
                        let tag = parts.next().unwrap_or("A0");
                        let rest = parts.next().unwrap_or("");
                        let upper = rest.to_ascii_uppercase();
                        if upper.starts_with("LOGIN ") {
                            if rest.contains("goodpass") {
                                let _ = writer.write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes());
                            } else {
                                let _ = writer.write_all(format!("{tag} NO authentication failed\r\n").as_bytes());
                            }
                        } else if upper.starts_with("LIST ") {
                            let _ = writer.write_all(
                                concat!(
                                    "* LIST (\\HasNoChildren) \"/\" INBOX\r\n",
                                    "* LIST (\\Junk \\NoInferiors) \"/\" Spamverdacht\r\n",
                                )
                                .as_bytes(),
                            );
                            let _ = writer.write_all(format!("{tag} OK LIST completed\r\n").as_bytes());
                        } else if upper.starts_with("EXAMINE ") {
                            selected = rest[8..].trim().trim_matches('"').to_string();
                            let _ = writer.write_all(b"* 1 EXISTS\r\n");
                            let _ = writer.write_all(format!("{tag} OK [READ-ONLY] EXAMINE completed\r\n").as_bytes());
                        } else if upper.starts_with("FETCH ") {
                            if selected.eq_ignore_ascii_case("INBOX") {
                                let _ = writer.write_all(
                                    b"* 1 FETCH (UID 10 INTERNALDATE \"01-Jan-2020 00:00:00 +0000\" RFC822.SIZE 120)\r\n",
                                );
                            } else {
                                let _ = writer.write_all(
                                    b"* 1 FETCH (UID 20 INTERNALDATE \"27-Dec-2099 12:00:00 +0100\" RFC822.SIZE 260)\r\n",
                                );
                            }
                            let _ = writer.write_all(format!("{tag} OK FETCH completed\r\n").as_bytes());
                        } else if upper.starts_with("UID FETCH 10") {
                            let _ = writer.write_all(
                                format!("* 1 FETCH (UID 10 BODY[] {{{}}}\r\n{raw_old})\r\n{tag} OK UID FETCH completed\r\n", raw_old.len())
                                    .as_bytes(),
                            );
                        } else if upper.starts_with("UID FETCH 20") {
                            let _ = writer.write_all(
                                format!("* 1 FETCH (UID 20 BODY[] {{{}}}\r\n{raw_junk_fresh})\r\n{tag} OK UID FETCH completed\r\n", raw_junk_fresh.len())
                                    .as_bytes(),
                            );
                        } else if upper.starts_with("LOGOUT") {
                            let _ = writer.write_all(format!("* BYE bye\r\n{tag} OK LOGOUT completed\r\n").as_bytes());
                            break;
                        } else {
                            let _ = writer.write_all(format!("{tag} BAD unknown\r\n").as_bytes());
                        }
                        let _ = writer.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 1) 正常登录：跳过 INBOX 过旧邮件，自动发现并从 GMX Spamverdacht 读取新验证码
    let addr_str = addr.to_string();
    let code = rt
        .block_on(imap::poll_imap_otp_plain_at(
            &addr_str,
            "alice@gmx.ch",
            "goodpass",
            5,
            1,
            &[],
            1_700_000_000,
        ))
        .unwrap();
    assert_eq!(code, "739482");

    // 2) 拉取近期邮件摘要（供 /v1/email/{token} 对外短链使用）
    let msgs = rt
        .block_on(imap::fetch_recent_messages_plain_at(
            &addr_str,
            "alice@gmx.ch",
            "goodpass",
            5,
        ))
        .unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].folder, "Spamverdacht");
    assert_eq!(msgs[0].code.as_deref(), Some("739482"));

    // 3) 错误密码立即返回终态 EMAIL_OTP_IMAP_AUTH_FAILED（不暴露密码）
    let err = rt
        .block_on(imap::poll_imap_otp_plain_at(
            &addr_str,
            "alice@gmx.ch",
            "wrongsecret999",
            5,
            1,
            &[],
            1_700_000_000,
        ))
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains(mailbox::ERR_IMAP_AUTH_FAILED));
    assert!(mailbox::is_terminal_mailbox_error(&msg));
    assert!(!msg.contains("wrongsecret999"), "报错文本不得泄露授权码");

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

/// 端到端真机 GMX.CH IMAPS 验收测试（默认 `#[ignore]`，仅在显式提供环境变量时执行，
/// 凭据全部由运行时环境变量注入，绝不落盘进源码）：
/// - `SENTINEL_TEST_GMX_LINE`: 形如 `user@gmx.ch:authcode`
/// - `SENTINEL_TEST_EXPECTED_CODE`: 预期收到的 6 位验证码
/// - `SENTINEL_TEST_AFTER_TS`（可选）: 起始 Unix 秒（默认 now - 60）
#[test]
#[ignore]
fn live_gmx_imap_end_to_end_from_env() {
    use std::collections::{HashMap, HashSet};

    let line = std::env::var("SENTINEL_TEST_GMX_LINE").expect("missing SENTINEL_TEST_GMX_LINE");
    let expected =
        std::env::var("SENTINEL_TEST_EXPECTED_CODE").expect("missing SENTINEL_TEST_EXPECTED_CODE");
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let after_ts = std::env::var("SENTINEL_TEST_AFTER_TS")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(now_ts - 60);

    // 1) 解析 账号:授权码
    let parsed = import::parse_email_pool_import(&line, &HashSet::new(), &HashMap::new(), false, true)
        .expect("GMX line parse failed");
    assert_eq!(parsed.valid, 1, "应成功解析 1 条 GMX 账号");
    assert_eq!(parsed.mailbox_counts.imap, 1);
    let item = &parsed.items[0];
    assert_eq!(item.mailbox_kind, "imap");

    // 2) 落库并原子领取
    let dir = std::env::temp_dir().join(format!(
        "sentinel-live-gmx-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("accounts.db");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    store
        .upsert_email_pool_import(&parsed.items, "live-gmx", "import", true, true)
        .unwrap();
    let claimed = store
        .claim_next_email_pool_in_group(Some("live-gmx"), now_ts)
        .unwrap()
        .expect("应能原子领取刚导入的 GMX 邮箱");
    let src = MailboxSource::from_account(&claimed.mailbox_kind, &claimed.mailbox_ref);
    assert!(src.is_usable_now(&db));

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let http_client = http::Client::build_with_timeout(
        "sentinel-live-gmx-test",
        None,
        http::RetryPolicy { max_attempts: 1, base_delay_ms: 100, retry_on_429: false },
        None,
        15,
    )
    .unwrap();

    // 3) 通过真实 BoringSSL IMAPS 轮询收码
    let MailboxSource::Imap {
        ref host,
        port,
        ref username,
        ref password,
    } = src
    else {
        panic!("expected MailboxSource::Imap");
    };
    let creds = imap::ImapCredentials {
        host: host.clone(),
        port,
        username: username.clone(),
        password: password.clone(),
    };
    let code = rt
        .block_on(imap::poll_imap_otp(&creds, None, 90, 3, &[], after_ts))
        .expect("live IMAPS poll_imap_otp failed");
    assert_eq!(code, expected, "IMAPS 轮询到的验证码与发信测试码不一致");

    // 4) 同时验证统一入口 poll_otp_with_db 与摘要拉取 fetch_recent_messages
    let code_via_mailbox = rt
        .block_on(mailbox::poll_otp_with_db(
            &http_client,
            &src,
            &db,
            "sentinel-live-gmx-test",
            None,
            None,
            &claimed.email,
            30,
            2,
            &[],
        ))
        .expect("mailbox::poll_otp_with_db failed");
    assert_eq!(code_via_mailbox, expected);

    let msgs = rt
        .block_on(imap::fetch_recent_messages(&creds, None, 5))
        .expect("live fetch_recent_messages failed");
    assert!(
        msgs.iter().any(|m| m.code.as_deref() == Some(expected.as_str())),
        "最近邮件摘要中应包含刚收到的测试验证码"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

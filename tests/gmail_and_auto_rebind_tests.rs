//! 离线回归测试：
//! 1. SMSBower Gmail 协议解析、1 拖 3 +alias 串行裂变、未消费窗口复用、上一窗口旧码缓存隔离、
//!    setStatus=5 丢响应对账、已收码永不退单与迟到码拦截铁律；
//! 2. Codex OAuth 遇邮箱二验时的自动换绑邮箱兜底决策与 MailboxSource 可用性判定。

use kestrel::flow::codex::{
    decide_email_otp_fallback, is_transient_sms_error, EmailOtpFallbackDecision,
};
use kestrel::flow::email_rebind::check_local_eligibility;
use kestrel::flow::mailbox::{MailboxSource, ERR_NO_MAILBOX};
use kestrel::flow::smsbower_gmail::{
    acquire_and_persist_root, advance_window_if_needed, can_replay_pending_advance, create_alias,
    extract_code_and_arrival, generate_unique_alias, is_activation_usable, normalize_base_url,
    normalize_service, parse_activation_response, parse_balance_response, parse_price_rests,
    parse_receipts, poll_code_for_activation, safe_refund_if_unused, AdvanceOutcome,
    GmailMailClient, RefundOutcome, SmsBowerGmailConfig, ERR_GMAIL_CLOSED,
    ERR_GMAIL_CODE_EXHAUSTED, ERR_GMAIL_EXPIRED, ERR_GMAIL_INVENTORY_EMPTY, ERR_GMAIL_NO_BALANCE,
    PROVIDER_ID,
};
use kestrel::flow::store::{self, Account, AccountMeta, ProviderConfigRow, Store};
use serde_json::json;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn temp_db(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "sentinel_gmail_rebind_{}_{}.db",
        label,
        uuid::Uuid::new_v4().simple()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

// ─────────────────────────── Mock SMSBower HTTP 服务 ───────────────────────────

#[derive(Default)]
struct MockSmsBowerState {
    calls: Vec<(String, String)>,
    get_activation_replies: VecDeque<String>,
    get_code_replies: VecDeque<String>,
    get_status_replies: VecDeque<String>,
    set_status_replies: VecDeque<String>,
    get_price_replies: VecDeque<String>,
    mail_get_balance_404: bool,
}

async fn start_mock_smsbower(state: Arc<Mutex<MockSmsBowerState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("/");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let action = path.rsplit('/').next().unwrap_or("").to_string();

                let (status_line, body) = {
                    let mut g = st.lock().unwrap();
                    g.calls.push((action.clone(), query.to_string()));
                    match action.as_str() {
                        "getActivation" => (
                            "200 OK",
                            g.get_activation_replies.pop_front().unwrap_or_else(|| {
                                r#"{"id":"9001","email":"rootuser@gmail.com","cost":0.045}"#.to_string()
                            }),
                        ),
                        "getCode" => (
                            "200 OK",
                            g.get_code_replies
                                .pop_front()
                                .unwrap_or_else(|| "NO_CODE".to_string()),
                        ),
                        "getStatus" => (
                            "200 OK",
                            g.get_status_replies.pop_front().unwrap_or_else(|| {
                                r#"{"status":1,"available_to_get_next_code":false}"#.to_string()
                            }),
                        ),
                        "setStatus" => (
                            "200 OK",
                            g.set_status_replies
                                .pop_front()
                                .unwrap_or_else(|| r#"{"status":1,"ok":true}"#.to_string()),
                        ),
                        "getPriceRests" => (
                            "200 OK",
                            g.get_price_replies.pop_front().unwrap_or_else(|| {
                                r#"{"status":1,"data":{"dr":{"gmail.com":{"price":0.017,"count":15390}}}}"#
                                    .to_string()
                            }),
                        ),
                        "getBalance" if g.mail_get_balance_404 => (
                            "404 Not Found",
                            r#"{"status":0,"message":"The route api/mail/getBalance could not be found.","data":[]}"#
                                .to_string(),
                        ),
                        "getBalance" => ("200 OK", "ACCESS_BALANCE:12.3450".to_string()),
                        "handler_api.php" if query.contains("action=getBalance") => {
                            ("200 OK", "ACCESS_BALANCE:2.28".to_string())
                        }
                        _ => ("200 OK", r#"{"ok":true}"#.to_string()),
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}/api/mail")
}

fn test_gmail_client(base_url: &str, provider_id: &str) -> GmailMailClient {
    let cfg = SmsBowerGmailConfig {
        provider_config_id: provider_id.to_string(),
        base_url: base_url.to_string(),
        api_key: "test-secret-key".to_string(),
        service: "dr".to_string(),
        domain: "gmail.com".to_string(),
        max_price: Some("0.08".to_string()),
        fission_capacity: 2,
        max_code_windows: 3,
        activation_ttl_secs: 1500,
        min_remaining_secs: 120,
        poll_interval_secs: 1,
        request_timeout_secs: 10,
    };
    GmailMailClient::build(cfg, "sentinel-test/1.0", None).unwrap()
}

// ─────────────────────────── 1. 纯协议函数单测 ───────────────────────────

#[test]
fn smsbower_gmail_pure_parsers_match_go_protocol() {
    assert_eq!(normalize_base_url("").unwrap(), "https://smsbower.page/api/mail");
    assert_eq!(
        normalize_base_url("https://smsbower.app/api/mail/getActivation?foo=1").unwrap(),
        "https://smsbower.page/api/mail"
    );
    assert_eq!(
        normalize_base_url("https://smsbower.page/api").unwrap(),
        "https://smsbower.page/api/mail"
    );
    assert_eq!(
        normalize_base_url("http://127.0.0.1:8787/api/mail/setStatus").unwrap(),
        "http://127.0.0.1:8787/api/mail"
    );

    assert_eq!(normalize_service(""), "dr");
    assert_eq!(normalize_service("OpenAI"), "dr");
    assert_eq!(normalize_service("chatgpt"), "dr");
    assert_eq!(normalize_service("go"), "go");

    assert_eq!(
        create_alias("Alice.Smith+old@Gmail.com", "Tag_01!").unwrap(),
        "alice.smith+tag01@gmail.com"
    );

    assert!((parse_balance_response("ACCESS_BALANCE:18.25").unwrap() - 18.25).abs() < 1e-6);
    assert!(
        (parse_balance_response(r#"{"data":{"balance":"4.50"}}"#).unwrap() - 4.50).abs() < 1e-6
    );
    assert!(parse_balance_response("BAD_KEY").is_err());

    assert_eq!(
        parse_price_rests(r#"{"dr":{"gmail.com":{"price":0.042}}}"#, "dr", "gmail.com"),
        Some(0.042)
    );
    assert_eq!(
        parse_price_rests(r#"{"gmail.com":{"dr":"0.039"}}"#, "dr", "gmail.com"),
        Some(0.039)
    );

    let act = parse_activation_response(r#"{"id":"a-100","email":"Demo@gmail.com","price":0.05}"#)
        .unwrap();
    assert_eq!(act.activation_id, "a-100");
    assert_eq!(act.email, "demo@gmail.com");
    assert_eq!(act.cost_usd, Some(0.05));

    let err_empty = parse_activation_response("NO_MAILS").unwrap_err().to_string();
    assert!(err_empty.contains(ERR_GMAIL_INVENTORY_EMPTY));
    let err_bal = parse_activation_response("NO_BALANCE").unwrap_err().to_string();
    assert!(err_bal.contains(ERR_GMAIL_NO_BALANCE));

    assert_eq!(extract_code_and_arrival("NO_CODE"), None);
    assert_eq!(extract_code_and_arrival("STATUS_WAIT_CODE"), None);
    assert_eq!(
        extract_code_and_arrival("STATUS_OK:654321").map(|x| x.0),
        Some("654321".to_string())
    );
    assert_eq!(
        extract_code_and_arrival(r#"{"code":"987654","arrivedAt":1700000000}"#),
        Some(("987654".to_string(), Some(1_700_000_000_000)))
    );

    assert!(can_replay_pending_advance(
        &json!({"status": 6, "available_to_get_next_code": true, "last_code": "111222"}),
        &["111222".to_string()]
    ));
    assert!(!can_replay_pending_advance(
        &json!({"status": 6, "available_to_get_next_code": true, "last_code": "999888"}),
        &["111222".to_string()]
    ));
    assert!(!can_replay_pending_advance(
        &json!({"status": 1, "available_to_get_next_code": false}),
        &["111222".to_string()]
    ));
}

#[test]
fn generate_unique_alias_avoids_existing_accounts() {
    let db = temp_db("alias_unique");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), store::SCHEMA_VERSION);
    assert_eq!(store.schema_version().unwrap(), 20);

    let a1 = generate_unique_alias(&store, "root.box@gmail.com").unwrap();
    let a2 = generate_unique_alias(&store, "root.box@gmail.com").unwrap();
    assert!(a1.starts_with("root.box+"));
    assert!(a1.ends_with("@gmail.com"));
    assert_ne!(a1, a2);
    let _ = std::fs::remove_file(&db);
}

// ─────────────────────────── 2. 1 拖 3 裂变全周期 + 铁律单测 ───────────────────────────

#[tokio::test]
async fn gmail_one_to_three_fission_reuses_unused_window_filters_stale_code_and_never_refunds_used() {
    let db = temp_db("fission_1to3");
    let state = Arc::new(Mutex::new(MockSmsBowerState::default()));
    {
        let mut g = state.lock().unwrap();
        g.get_activation_replies
            .push_back(r#"{"id":"act-777","email":"fissionroot@gmail.com","cost":0.045}"#.to_string());
        // 窗口 1（母号）：先 Pending，再收到 111222
        g.get_code_replies.push_back("NO_CODE".to_string());
        g.get_code_replies.push_back(r#"{"code":"111222"}"#.to_string());
        // 窗口 2（子号 1）：先残留上一窗口的 111222（必须当 Pending 忽略），再收到 333444
        g.get_code_replies.push_back(r#"{"code":"111222"}"#.to_string());
        g.get_code_replies.push_back(r#"{"code":"333444"}"#.to_string());
        // 窗口 3（子号 2）：收到 555666
        g.get_code_replies.push_back(r#"{"code":"555666"}"#.to_string());
    }
    let base_url = start_mock_smsbower(Arc::clone(&state)).await;
    let client = test_gmail_client(&base_url, "gmail-cfg-1");

    // 1) 采购根邮箱并落库
    let root = acquire_and_persist_root(&client, &db).await.unwrap();
    assert_eq!(root.root_email, "fissionroot@gmail.com");
    assert_eq!(root.window_seq, 1);
    assert_eq!(root.max_code_windows, 3);
    assert_eq!(root.cost_micros, 45_000);
    assert!(MailboxSource::SmsBowerGmail { activation_row_id: root.id }.is_usable_now(&db));

    // 2) 母号取码（窗口 1）
    let c1 = poll_code_for_activation(&client, &db, root.id, &root.root_email, 10, &[], 0)
        .await
        .unwrap();
    assert_eq!(c1, "111222");

    // 3) 子号 1 第 1 次尝试前推进窗口（发 1 次 setStatus=5）
    assert_eq!(
        advance_window_if_needed(&client, &db, root.id).await.unwrap(),
        AdvanceOutcome::Advanced(2)
    );

    // 模拟子号 1 第 1 次尝试在收码前就失败（未消耗窗口 2）！
    // 再次调用 advance_window_if_needed 必须直接返回 AlreadyOpen(2)，绝不重复发 setStatus=5！
    assert_eq!(
        advance_window_if_needed(&client, &db, root.id).await.unwrap(),
        AdvanceOutcome::AlreadyOpen(2)
    );
    {
        let g = state.lock().unwrap();
        let set_status_5_count = g
            .calls
            .iter()
            .filter(|(a, q)| a == "setStatus" && q.contains("status=5"))
            .count();
        assert_eq!(set_status_5_count, 1, "未消费窗口复用时不得重复发送 setStatus=5");
    }

    // 4) 子号 1 第 2 次尝试取码：先看到窗口 1 残留旧码 111222 应自动跳过，最终命中 333444
    let c2 = poll_code_for_activation(
        &client,
        &db,
        root.id,
        "fissionroot+child1@gmail.com",
        10,
        &[],
        0,
    )
    .await
    .unwrap();
    assert_eq!(c2, "333444");

    // 5) 子号 2 推进到窗口 3 并取码 555666
    assert_eq!(
        advance_window_if_needed(&client, &db, root.id).await.unwrap(),
        AdvanceOutcome::Advanced(3)
    );
    let c3 = poll_code_for_activation(
        &client,
        &db,
        root.id,
        "fissionroot+child2@gmail.com",
        10,
        &[],
        0,
    )
    .await
    .unwrap();
    assert_eq!(c3, "555666");

    // 6) 3 次窗口全部用完 → 第 4 次推进返回 Exhausted，且 MailboxSource::is_usable_now 变 false
    match advance_window_if_needed(&client, &db, root.id).await.unwrap() {
        AdvanceOutcome::Exhausted(_) => {}
        other => panic!("3/3 耗尽后应返回 Exhausted，实际: {other:?}"),
    }
    assert!(!MailboxSource::SmsBowerGmail { activation_row_id: root.id }.is_usable_now(&db));

    // 7) 铁律验证：已收码订单调用 safe_refund_if_unused 绝不发 setStatus=2/3
    assert_eq!(
        safe_refund_if_unused(&client, &db, root.id, "should_skip").await.unwrap(),
        RefundOutcome::SkippedUsed
    );
    {
        let g = state.lock().unwrap();
        let refund_calls = g
            .calls
            .iter()
            .filter(|(a, q)| a == "setStatus" && (q.contains("status=2") || q.contains("status=3")))
            .count();
        assert_eq!(refund_calls, 0, "已收码订单严禁发送 setStatus=2/3");
        let total_advances = g
            .calls
            .iter()
            .filter(|(a, q)| a == "setStatus" && q.contains("status=5"))
            .count();
        assert_eq!(total_advances, 2, "一拖三全周期应恰好发送 2 次 setStatus=5");
    }

    let store = Store::open(&db).unwrap();
    let final_row = store.get_gmail_activation(root.id).unwrap().unwrap();
    assert_eq!(parse_receipts(&final_row.used_codes_json).len(), 3);
    let _ = std::fs::remove_file(&db);
}

#[tokio::test]
async fn gmail_pending_advance_reconciliation_handles_both_lost_and_applied_remote_states() {
    // 场景 A：远端未收到上次 setStatus=5（status=6 && available_to_get_next_code=true）→ 安全重放 1 次
    {
        let db = temp_db("pending_replay");
        let state = Arc::new(Mutex::new(MockSmsBowerState::default()));
        {
            let mut g = state.lock().unwrap();
            g.get_code_replies.push_back(r#"{"code":"111222"}"#.to_string());
            // 对账期 getStatus + getCode
            g.get_status_replies.push_back(
                r#"{"status":6,"available_to_get_next_code":true,"last_code":"111222"}"#.to_string(),
            );
            g.get_code_replies.push_back(r#"{"code":"111222"}"#.to_string());
        }
        let base_url = start_mock_smsbower(Arc::clone(&state)).await;
        let client = test_gmail_client(&base_url, "gmail-cfg-a");
        let root = acquire_and_persist_root(&client, &db).await.unwrap();
        let _ = poll_code_for_activation(&client, &db, root.id, &root.root_email, 5, &[], 0)
            .await
            .unwrap();
        // 人为置为 pending 模拟上次 setStatus=5 响应丢失
        Store::open(&db)
            .unwrap()
            .set_gmail_activation_advance_state(root.id, "pending", "network_timeout")
            .unwrap();

        assert_eq!(
            advance_window_if_needed(&client, &db, root.id).await.unwrap(),
            AdvanceOutcome::Advanced(2)
        );
        let replays = state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(a, q)| a == "setStatus" && q.contains("status=5"))
            .count();
        assert_eq!(replays, 1);
        let _ = std::fs::remove_file(&db);
    }

    // 场景 B：远端其实已生效（status=1, available=false, getCode=NO_CODE）→ 绝不重复发 setStatus=5
    {
        let db = temp_db("pending_already_applied");
        let state = Arc::new(Mutex::new(MockSmsBowerState::default()));
        {
            let mut g = state.lock().unwrap();
            g.get_code_replies.push_back(r#"{"code":"111222"}"#.to_string());
            g.get_status_replies
                .push_back(r#"{"status":1,"available_to_get_next_code":false}"#.to_string());
            g.get_code_replies.push_back("NO_CODE".to_string());
        }
        let base_url = start_mock_smsbower(Arc::clone(&state)).await;
        let client = test_gmail_client(&base_url, "gmail-cfg-b");
        let root = acquire_and_persist_root(&client, &db).await.unwrap();
        let _ = poll_code_for_activation(&client, &db, root.id, &root.root_email, 5, &[], 0)
            .await
            .unwrap();
        Store::open(&db)
            .unwrap()
            .set_gmail_activation_advance_state(root.id, "pending", "network_timeout")
            .unwrap();

        assert_eq!(
            advance_window_if_needed(&client, &db, root.id).await.unwrap(),
            AdvanceOutcome::Advanced(2)
        );
        let replays = state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(a, q)| a == "setStatus" && q.contains("status=5"))
            .count();
        assert_eq!(replays, 0, "远端已推进成功时不得盲目重发 setStatus=5");
        let _ = std::fs::remove_file(&db);
    }
}

#[tokio::test]
async fn gmail_safe_refund_refunds_truly_unused_and_blocks_on_late_code() {
    // 场景 A：确实未收码 → 发 setStatus=2 退款
    {
        let db = temp_db("refund_clean");
        let state = Arc::new(Mutex::new(MockSmsBowerState::default()));
        state.lock().unwrap().get_code_replies.push_back("NO_CODE".to_string());
        let base_url = start_mock_smsbower(Arc::clone(&state)).await;
        let client = test_gmail_client(&base_url, "gmail-cfg-r1");
        let root = acquire_and_persist_root(&client, &db).await.unwrap();

        assert_eq!(
            safe_refund_if_unused(&client, &db, root.id, "root_failed").await.unwrap(),
            RefundOutcome::Refunded
        );
        let row = Store::open(&db).unwrap().get_gmail_activation(root.id).unwrap().unwrap();
        assert_eq!(row.status, "refunded");
        assert!(!is_activation_usable(&row, store::now_ts()));
        let _ = std::fs::remove_file(&db);
    }

    // 场景 B：退单前复核抓到迟到码 → 立即登记回执并拦截 setStatus=2
    {
        let db = temp_db("refund_late_code");
        let state = Arc::new(Mutex::new(MockSmsBowerState::default()));
        state
            .lock()
            .unwrap()
            .get_code_replies
            .push_back(r#"{"code":"777888"}"#.to_string());
        let base_url = start_mock_smsbower(Arc::clone(&state)).await;
        let client = test_gmail_client(&base_url, "gmail-cfg-r2");
        let root = acquire_and_persist_root(&client, &db).await.unwrap();

        assert_eq!(
            safe_refund_if_unused(&client, &db, root.id, "root_failed").await.unwrap(),
            RefundOutcome::LateCodeObserved("777888".to_string())
        );
        let set_status_2_calls = state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(a, q)| a == "setStatus" && q.contains("status=2"))
            .count();
        assert_eq!(set_status_2_calls, 0, "捕获迟到码时严禁发送 setStatus=2");
        let row = Store::open(&db).unwrap().get_gmail_activation(root.id).unwrap().unwrap();
        assert_eq!(row.status, "active");
        assert_eq!(parse_receipts(&row.used_codes_json).len(), 1);
        let _ = std::fs::remove_file(&db);
    }
}

// ─────────────────────────── 3. 需求二：OAuth 邮箱二验自动换绑策略单测 ───────────────────────────

#[test]
fn oauth_email_otp_fallback_preserves_existing_mailbox_and_triggers_auto_rebind_only_when_missing_or_expired() {
    let db = temp_db("oauth_fallback");
    let store = Store::open(&db).unwrap();
    store.init().unwrap();

    // 存入一个可用邮箱池分组，校验分组余量统计准确
    let now = store::now_ts();
    let parsed = kestrel::flow::import::parse_email_pool_import(
        "pool-a@duck.com----https://mail.example/c/a\npool-b@duck.com----https://mail.example/c/b",
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        false,
        true,
    )
    .unwrap();
    store
        .upsert_email_pool_import(&parsed.items, "group-a", "import", true, false)
        .unwrap();
    assert_eq!(store.email_pool_available_count().unwrap(), 2);
    assert_eq!(store.email_pool_available_count_in_group(Some("group-a")).unwrap(), 2);
    assert_eq!(store.email_pool_available_count_in_group(Some("group-empty")).unwrap(), 0);

    // 验证 MailboxSource::is_usable_now：URL / Graph 恒为 true；None 为 false；过期 Gmail 为 false
    assert!(!MailboxSource::None.is_usable_now(&db));
    assert!(MailboxSource::Url("https://mail.example/c/a".into()).is_usable_now(&db));
    assert!(MailboxSource::Graph {
        client_id: "cid".into(),
        refresh_token: "rt".into()
    }
    .is_usable_now(&db));

    // 插入一条已过期的 Gmail 订单，验证 is_usable_now 为 false（从而能触发自动换绑兜底）
    let expired_id = store
        .insert_gmail_activation(&store::GmailActivationRow {
            id: 0,
            provider_config_id: "g1".into(),
            activation_id: "exp-1".into(),
            root_email: "old@gmail.com".into(),
            root_account_id: 0,
            fission_capacity: 2,
            children_done: 0,
            max_code_windows: 3,
            window_seq: 1,
            used_codes_json: "[]".into(),
            advance_state: "idle".into(),
            last_error: String::new(),
            cost_micros: 40_000,
            status: "active".into(),
            acquired_at: now - 2000,
            expires_at: now - 10,
            updated_at: now - 10,
        })
        .unwrap();
    assert!(!MailboxSource::SmsBowerGmail { activation_row_id: expired_id }.is_usable_now(&db));

    // 构建一个符合换绑资格的完整账号
    let acc = Account {
        email: "old@gmail.com".into(),
        password: "Password123!".into(),
        totp_secret: "JBSWY3DPEHPK3PXP".into(),
        status: "registered".into(),
        ..Default::default()
    };
    let meta = AccountMeta::default();

    // Case 1: 账号已有可用邮箱接码方式（URL / Graph / 未过期 Gmail）→ 原逻辑完全不变
    assert_eq!(
        decide_email_otp_fallback(true, false, true, false, 2, check_local_eligibility(&acc, &meta, true)),
        EmailOtpFallbackDecision::UseExistingMailbox
    );

    // Case 2: 无可用接码方式（None 或已过期/耗尽 Gmail）+ 开启自动换绑 + 邮箱池有余量 + 本地合格 → 触发自动换绑
    assert_eq!(
        decide_email_otp_fallback(false, false, true, false, 2, check_local_eligibility(&acc, &meta, true)),
        EmailOtpFallbackDecision::AutoRebindEmail
    );

    // Case 3: probe_only 探测模式绝不触发换绑
    assert!(matches!(
        decide_email_otp_fallback(false, true, true, false, 2, check_local_eligibility(&acc, &meta, true)),
        EmailOtpFallbackDecision::FailMissing { .. }
    ));

    // Case 4: 关闭开关时不触发换绑
    assert!(matches!(
        decide_email_otp_fallback(false, false, false, false, 2, check_local_eligibility(&acc, &meta, true)),
        EmailOtpFallbackDecision::FailMissing { .. }
    ));

    // Case 5: 本轮已尝试过一次自动换绑 → 严禁死循环
    assert!(matches!(
        decide_email_otp_fallback(false, false, true, true, 2, check_local_eligibility(&acc, &meta, true)),
        EmailOtpFallbackDecision::FailMissing { .. }
    ));

    // Case 6: 邮箱池无可用邮箱 → 直接终态失败，不浪费 Web 登录
    assert!(matches!(
        decide_email_otp_fallback(false, false, true, false, 0, check_local_eligibility(&acc, &meta, true)),
        EmailOtpFallbackDecision::FailMissing { .. }
    ));

    // Case 7: 已封停账号不触发换绑
    let banned_meta = AccountMeta {
        health_status: "failed".into(),
        ..Default::default()
    };
    assert!(matches!(
        decide_email_otp_fallback(false, false, true, false, 2, check_local_eligibility(&acc, &banned_meta, true)),
        EmailOtpFallbackDecision::FailMissing { .. }
    ));

    // Case 8: 已换绑过的账号不重复触发换绑
    let rebound_meta = AccountMeta {
        email_rebound_at: now - 60,
        email_rebind_status: "rebound".into(),
        ..Default::default()
    };
    assert!(matches!(
        decide_email_otp_fallback(false, false, true, false, 2, check_local_eligibility(&acc, &rebound_meta, true)),
        EmailOtpFallbackDecision::FailMissing { .. }
    ));

    // 验证所有邮箱/Gmail 终态错误均不被 is_transient_sms_error 误判为可重试
    for marker in [
        ERR_NO_MAILBOX,
        ERR_GMAIL_EXPIRED,
        ERR_GMAIL_CLOSED,
        ERR_GMAIL_CODE_EXHAUSTED,
        ERR_GMAIL_INVENTORY_EMPTY,
        ERR_GMAIL_NO_BALANCE,
    ] {
        let err = anyhow::anyhow!("{marker}: terminal test error (timeout/connection不应触发重试)");
        assert!(
            !is_transient_sms_error(&err),
            "{marker} 必须被判为非临时终态错误"
        );
    }

    // 验证 provider_configs 可以存储和读取 smsbower_gmail 配置（env 引用不落明文）
    let row = ProviderConfigRow {
        id: "gmail-main".into(),
        kind: "email".into(),
        vendor_id: PROVIDER_ID.into(),
        name: "SMSBower Gmail 主通道".into(),
        enabled: true,
        priority: 100,
        settings_json: json!({
            "base_url": "https://smsbower.app/api/mail",
            "service": "openai",
            "fission_capacity": "2"
        })
        .to_string(),
        secret_ref: "env:SENTINEL_TEST_NONEXISTENT_GMAIL_KEY".into(),
        created_at: now,
        updated_at: now,
    };
    store.upsert_provider_config(&row).unwrap();
    let loaded = store.get_provider_config("gmail-main").unwrap().unwrap();
    assert_eq!(loaded.vendor_id, PROVIDER_ID);
    // 未设置环境变量时应报错“未配置”，不静默发空 key
    assert!(SmsBowerGmailConfig::from_provider_row(&loaded).is_err());

    let _ = std::fs::remove_file(&db);
}

#[tokio::test]
async fn gmail_balance_falls_back_to_stubs_handler_api_on_404_and_parses_real_price_rests() {
    let state = Arc::new(Mutex::new(MockSmsBowerState {
        mail_get_balance_404: true,
        ..Default::default()
    }));
    let base_url = start_mock_smsbower(Arc::clone(&state)).await;
    let client = test_gmail_client(&base_url, "gmail-cfg-bal");

    let bal = client.get_balance().await.unwrap();
    assert!((bal - 2.28).abs() < 1e-6);
    let price = client.get_price().await;
    assert_eq!(price, Some(0.017));

    let calls = state.lock().unwrap().calls.clone();
    assert!(calls.iter().any(|(a, _)| a == "getBalance"));
    assert!(calls
        .iter()
        .any(|(a, q)| a == "handler_api.php" && q.contains("action=getBalance")));
}

#[tokio::test]
async fn gmail_one_to_five_fission_and_upstream_cap_graceful_stop() {
    // 场景 A：完整 1:5 裂变（1 母号 + 4 子号 = 5 窗口，共 4 次 setStatus=5；第 6 次返回 Exhausted）
    {
        let db = temp_db("fission_1to5");
        let state = Arc::new(Mutex::new(MockSmsBowerState::default()));
        {
            let mut g = state.lock().unwrap();
            g.get_activation_replies
                .push_back(r#"{"id":"act-500","email":"five@gmail.com","cost":0.017}"#.to_string());
            for code in ["100001", "200002", "300003", "400004", "500005"] {
                g.get_code_replies.push_back(format!(r#"{{"code":"{code}"}}"#));
            }
        }
        let base_url = start_mock_smsbower(Arc::clone(&state)).await;
        let cfg = SmsBowerGmailConfig {
            provider_config_id: "gmail-1to5".to_string(),
            base_url,
            api_key: "test-key".to_string(),
            service: "dr".to_string(),
            domain: "gmail.com".to_string(),
            max_price: None,
            fission_capacity: 4,
            max_code_windows: 5,
            activation_ttl_secs: 1500,
            min_remaining_secs: 120,
            poll_interval_secs: 1,
            request_timeout_secs: 10,
        };
        let client = GmailMailClient::build(cfg, "sentinel-test/1.0", None).unwrap();
        let root = acquire_and_persist_root(&client, &db).await.unwrap();
        assert_eq!(root.fission_capacity, 4);
        assert_eq!(root.max_code_windows, 5);

        let expected = ["100001", "200002", "300003", "400004", "500005"];
        for (idx, exp) in expected.iter().enumerate() {
            if idx > 0 {
                assert_eq!(
                    advance_window_if_needed(&client, &db, root.id).await.unwrap(),
                    AdvanceOutcome::Advanced((idx + 1) as u8)
                );
            }
            let addr = if idx == 0 {
                root.root_email.clone()
            } else {
                format!("five+c{idx}@gmail.com")
            };
            let code = poll_code_for_activation(&client, &db, root.id, &addr, 10, &[], 0)
                .await
                .unwrap();
            assert_eq!(code, *exp);
        }
        assert!(matches!(
            advance_window_if_needed(&client, &db, root.id).await.unwrap(),
            AdvanceOutcome::Exhausted(_)
        ));
        assert!(!MailboxSource::SmsBowerGmail { activation_row_id: root.id }.is_usable_now(&db));
        let set5_count = state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(a, q)| a == "setStatus" && q.contains("status=5"))
            .count();
        assert_eq!(set5_count, 4, "1:5 全周期应恰好发送 4 次 setStatus=5");
        let _ = std::fs::remove_file(&db);
    }

    // 场景 B：若上游在窗口 3 后返回 Maximum number of codes reached → 优雅停止并返回 Exhausted
    {
        let db = temp_db("fission_upstream_cap");
        let state = Arc::new(Mutex::new(MockSmsBowerState::default()));
        {
            let mut g = state.lock().unwrap();
            g.get_code_replies.push_back(r#"{"code":"111111"}"#.to_string());
            g.set_status_replies.push_back(
                r#"{"status":0,"error":"Maximum number of codes reached"}"#.to_string(),
            );
        }
        let base_url = start_mock_smsbower(Arc::clone(&state)).await;
        let mut cfg = test_gmail_client(&base_url, "gmail-cap").cfg;
        cfg.fission_capacity = 4;
        cfg.max_code_windows = 5;
        let client = GmailMailClient::build(cfg, "sentinel-test/1.0", None).unwrap();
        let root = acquire_and_persist_root(&client, &db).await.unwrap();
        let _ = poll_code_for_activation(&client, &db, root.id, &root.root_email, 5, &[], 0)
            .await
            .unwrap();
        assert!(matches!(
            advance_window_if_needed(&client, &db, root.id).await.unwrap(),
            AdvanceOutcome::Exhausted(_)
        ));
        let row = Store::open(&db).unwrap().get_gmail_activation(root.id).unwrap().unwrap();
        assert_eq!(row.advance_state, "exhausted");
        assert!(!is_activation_usable(&row, store::now_ts()));
        let _ = std::fs::remove_file(&db);
    }
}

#[tokio::test]
async fn start_pacer_fission_cooldown_and_explicit_403_classification() {
    use kestrel::flow::batch::{pick_fission_cooldown_secs, StartPacer};
    use kestrel::flow::{is_explicit_openai_http_403, RegisterConfig};

    // 1) 明确 OpenAI 403 分类：放行真实 OpenAI/CF 403，严拒供应商/密码/邮箱终态错误
    assert!(is_explicit_openai_http_403("create_account 失败: HTTP 403 (forbidden)"));
    assert!(is_explicit_openai_http_403("authorize 命中 Cloudflare 挑战页"));
    assert!(is_explicit_openai_http_403("user/register 失败: status=403"));
    assert!(!is_explicit_openai_http_403("SMSBower Gmail getActivation HTTP 403: bad_key"));
    assert!(!is_explicit_openai_http_403("Graph 读取被拒 HTTP 403"));
    assert!(!is_explicit_openai_http_403("EMAIL_OTP_NO_MAILBOX: HTTP 403"));
    assert!(!is_explicit_openai_http_403("GMAIL_RESOURCE_EXPIRED: HTTP 403"));
    assert!(!is_explicit_openai_http_403("authorize 落地判定为已有账号，HTTP 403"));

    // 2) 随机裂变冷却边界（支持反序与 0）
    assert_eq!(pick_fission_cooldown_secs(0, 0), 0);
    assert_eq!(pick_fission_cooldown_secs(5, 5), 5);
    for _ in 0..20 {
        let v = pick_fission_cooldown_secs(10, 4);
        assert!((4..=10).contains(&v), "冷却应在 [4, 10] 内，实际 {v}");
    }

    // 3) StartPacer：首个立即可跑，后续按 interval 顺延，且收到 drain_rx 立刻打断
    let pacer = StartPacer::new(40, 10);
    let (drain_tx, mut drain_rx) = tokio::sync::watch::channel(false);
    let t0 = tokio::time::Instant::now();
    assert!(pacer.wait(&mut drain_rx).await);
    assert!(t0.elapsed().as_millis() < 35, "首位任务不应空等");
    assert!(pacer.wait(&mut drain_rx).await);
    assert!(t0.elapsed().as_millis() >= 35, "次位任务应按 interval 错峰");

    let slow_pacer = StartPacer::new(5_000, 0);
    let mut rx2 = drain_rx.clone();
    assert!(slow_pacer.wait(&mut rx2).await); // 首位立即通过并把下一槽位推到 +5s
    let tx_clone = drain_tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let _ = tx_clone.send(true);
    });
    let t_cancel = tokio::time::Instant::now();
    assert!(!slow_pacer.wait(&mut rx2).await, "drain 信号必须立刻打断等待");
    assert!(t_cancel.elapsed().as_millis() < 500);

    // 4) RegisterConfig 环境变量解析错峰与裂变冷却参数
    let cfg = RegisterConfig::from_lookup(|k| match k {
        "SENTINEL_START_INTERVAL_MS" => Some("800".into()),
        "SENTINEL_START_JITTER_MS" => Some("1200".into()),
        "SENTINEL_GMAIL_FISSION_COOLDOWN_MIN_SECS" => Some("6".into()),
        "SENTINEL_GMAIL_FISSION_COOLDOWN_MAX_SECS" => Some("15".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg.start_interval_ms, 800);
    assert_eq!(cfg.start_jitter_ms, 1200);
    assert_eq!(cfg.gmail_fission_cooldown_min_secs, 6);
    assert_eq!(cfg.gmail_fission_cooldown_max_secs, 15);
}

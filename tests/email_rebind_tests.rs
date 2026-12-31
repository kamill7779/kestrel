//! 纯协议邮箱换绑（email_rebind）离线单测：
//! - 本地资格判定（完整账号 / 已换绑跳过 / relogin_pending 续跑不扣池 / 不完整或损坏 2FA / 已封停拦截）
//! - eligibility / begin / 分片 cookie 纯函数解析
//! - SQLite v12 邮箱池分组领号、释放退池、批量设分组、分组计数与单事务原子迁移

use kestrel::flow::email_rebind::{
    check_local_eligibility, classify_begin_error, parse_eligibility_response,
    split_session_cookie_chunks,
};
use kestrel::flow::import::ParsedEmailPoolImport;
use kestrel::flow::store::{Account, AccountMeta, PhoneBinding, Store};

fn pool_item(email: &str, mailbox_kind: &str, mailbox_ref: &str) -> ParsedEmailPoolImport {
    ParsedEmailPoolImport {
        line: 1,
        email: email.into(),
        mailbox_kind: mailbox_kind.into(),
        mailbox_ref: mailbox_ref.into(),
        note: String::new(),
    }
}

fn complete_account(email: &str) -> Account {
    let mut a = Account::new(email, "StrongPass123!");
    a.totp_secret = "JBSWY3DPEHPK3PXP".into();
    a.status = "registered".into();
    a.access_token = "old-web-at".into();
    a.cookies = "old-cookie".into();
    a
}

fn default_meta() -> AccountMeta {
    AccountMeta::default()
}

#[test]
fn local_eligibility_rules_guard_account_stage_and_resume_relogin() {
    let acc = complete_account("ok@example.test");
    assert_eq!(check_local_eligibility(&acc, &default_meta(), true), Ok(None));

    // 已换绑完成：only_unrebound=true 跳过；false 允许再次进入
    let mut rebound_meta = default_meta();
    rebound_meta.email_rebound_at = 1_900_000_001;
    rebound_meta.email_rebind_status = "rebound".into();
    assert_eq!(
        check_local_eligibility(&acc, &rebound_meta, true),
        Ok(Some("already_rebound"))
    );
    assert_eq!(check_local_eligibility(&acc, &rebound_meta, false), Ok(None));

    // relogin_pending：无需领新邮箱，直接续跑重登验收
    let mut relogin_meta = default_meta();
    relogin_meta.email_rebound_at = 1_900_000_002;
    relogin_meta.email_rebind_status = "relogin_pending".into();
    assert_eq!(
        check_local_eligibility(&acc, &relogin_meta, true),
        Ok(Some("relogin_pending"))
    );

    // 回收站 / 未注册完成 / 缺 2FA / 2FA 中间态 / 已封停均拒绝
    let mut deleted_meta = default_meta();
    deleted_meta.deleted_at = 12345;
    assert_eq!(
        check_local_eligibility(&acc, &deleted_meta, true).unwrap_err().0,
        "account_deleted"
    );

    let mut pending_acc = acc.clone();
    pending_acc.status = "pending_otp".into();
    assert_eq!(
        check_local_eligibility(&pending_acc, &default_meta(), true)
            .unwrap_err()
            .0,
        "account_incomplete"
    );

    let mut no_totp = acc.clone();
    no_totp.totp_secret.clear();
    assert_eq!(
        check_local_eligibility(&no_totp, &default_meta(), true)
            .unwrap_err()
            .0,
        "missing_credentials"
    );

    let mut cleared_meta = default_meta();
    cleared_meta.totp_rebind_status = "mfa_cleared".into();
    assert_eq!(
        check_local_eligibility(&acc, &cleared_meta, true)
            .unwrap_err()
            .0,
        "totp_state_unsafe"
    );

    let mut dead_meta = default_meta();
    dead_meta.health_status = "failed".into();
    assert_eq!(
        check_local_eligibility(&acc, &dead_meta, true)
            .unwrap_err()
            .0,
        "account_deactivated"
    );
}

#[test]
fn eligibility_begin_and_cookie_chunk_parsers() {
    let ok = parse_eligibility_response(200, r#"{"eligible":true,"eligibility_type":"password"}"#)
        .unwrap();
    assert!(ok.eligible);
    assert_eq!(ok.eligibility_type, "password");

    let not_ok =
        parse_eligibility_response(200, r#"{"eligible":false,"eligibility_type":"social"}"#)
            .unwrap_err();
    assert_eq!(not_ok.0, "not_eligible");

    let err_http = parse_eligibility_response(403, r#"{"detail":"forbidden"}"#).unwrap_err();
    assert_eq!(err_http.0, "not_eligible");

    assert_eq!(
        classify_begin_error(401, r#"{"detail":"recent auth required"}"#).0,
        "reauth_required"
    );
    assert_eq!(
        classify_begin_error(400, r#"{"detail":"please reauth before changing email"}"#).0,
        "reauth_required"
    );
    assert_eq!(
        classify_begin_error(400, r#"{"detail":"email already taken"}"#).0,
        "begin_failed"
    );

    assert!(split_session_cookie_chunks("", 4000).is_empty());
    assert_eq!(split_session_cookie_chunks("abc", 4000), vec!["abc"]);
    let big = "a".repeat(8500);
    let chunks = split_session_cookie_chunks(&big, 4000);
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks.concat(), big);
}

#[test]
fn email_pool_group_claiming_release_and_batch_set_group() {
    let store = Store::open_in_memory().unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), 20);

    // 已有账号占用 occupied@example.test，邮箱池即使有该邮箱也不应被领取或计入可用
    let occupied_acc = complete_account("occupied@example.test");
    store.save_account(&occupied_acc).unwrap();

    let items_a = vec![
        pool_item(
            "occupied@example.test",
            "url",
            "https://mail.example.test/?email=occupied",
        ),
        pool_item(
            "rebind1@example.test",
            "url",
            "https://mail.example.test/?email=rebind1",
        ),
        pool_item(
            "rebind2@example.test",
            "graph",
            "rebind2@example.test----pw----rt----cid",
        ),
    ];
    store
        .upsert_email_pool_import(&items_a, "rebind-pool", "import", true, false)
        .unwrap();

    let items_b = vec![pool_item(
        "other1@example.test",
        "url",
        "https://mail.example.test/?email=other1",
    )];
    store
        .upsert_email_pool_import(&items_b, "reg-pool", "import", true, false)
        .unwrap();

    let counts = store.list_email_pool_group_counts().unwrap();
    assert_eq!(
        counts,
        vec![
            ("rebind-pool".to_string(), 2, 3),
            ("reg-pool".to_string(), 1, 1),
        ]
    );

    // 固定从 rebind-pool 领号：跳过已被 accounts 占用的 occupied，领到 rebind1
    let c1 = store
        .claim_next_email_pool_in_group(Some("rebind-pool"), 1_900_000_010)
        .unwrap()
        .unwrap();
    assert_eq!(c1.email, "rebind1@example.test");
    assert_eq!(c1.status, "leased");

    // 退回可用池后再领，仍能重新领到 rebind1
    store
        .release_email_pool_lease(&c1.email, 1_900_000_011)
        .unwrap();
    let after_release = store.get_email_pool_row(&c1.email).unwrap().unwrap();
    assert_eq!(after_release.status, "available");
    assert_eq!(after_release.leased_at, 0);

    // 批量改分组（set_group）：把 other1 移入 rebind-pool
    let other_row = store.get_email_pool_row("other1@example.test").unwrap().unwrap();
    let updated = store
        .batch_update_email_pool_status(&[other_row.id], "set_group", "rebind-pool")
        .unwrap();
    assert_eq!(updated, 1);
    let counts2 = store.list_email_pool_group_counts().unwrap();
    assert_eq!(counts2, vec![("rebind-pool".to_string(), 3, 4)]);

    // 按 email_pool.id 精确领取与过滤：occupied 不可领，rebind2 可领且只领一次
    let occ_id = store.get_email_pool_row("occupied@example.test").unwrap().unwrap().id;
    let r2_id = store.get_email_pool_row("rebind2@example.test").unwrap().unwrap().id;
    let claimable = store
        .list_claimable_email_pool_ids(&[occ_id, r2_id, r2_id, 999999])
        .unwrap();
    assert_eq!(claimable, vec![r2_id]);
    assert!(store.claim_email_pool_by_id(occ_id, 1_900_000_020).unwrap().is_none());
    let claimed_r2 = store
        .claim_email_pool_by_id(r2_id, 1_900_000_020)
        .unwrap()
        .unwrap();
    assert_eq!(claimed_r2.email, "rebind2@example.test");
    assert_eq!(claimed_r2.status, "leased");
    assert!(store.claim_email_pool_by_id(r2_id, 1_900_000_021).unwrap().is_none());
}

#[test]
fn commit_rebound_email_atomically_migrates_account_phone_orders_and_pool() {
    let store = Store::open_in_memory().unwrap();
    store.init().unwrap();

    // 准备旧账号 + 手机 OAuth 绑定 + 订单流水 + 恢复记录 + 新旧邮箱池记录
    let old_email = "old@example.test";
    let new_email = "new@example.test";
    let acc = complete_account(old_email);
    let acc_id = store.save_account(&acc).unwrap();
    store
        .set_account_mailbox(acc_id, "url", "https://mail.example.test/?email=old")
        .unwrap();

    let mut binding = PhoneBinding::new(old_email);
    binding.phone_number = "+15550001111".into();
    binding.provider = "hero".into();
    binding.activation_id = "act-100".into();
    binding.status = "oauth_complete".into();
    binding.oauth_access_token = "oauth-at-keep".into();
    binding.oauth_refresh_token = "oauth-rt-keep".into();
    store.save_phone_binding(&binding).unwrap();

    store
        .enqueue_phone_order_action(old_email, "hero", "act-100", "complete")
        .unwrap();

    store
        .upsert_email_pool_import(
            &[
                pool_item(old_email, "url", "https://mail.example.test/?email=old"),
                pool_item(
                    new_email,
                    "graph",
                    "new@example.test----pw----rt----cid",
                ),
            ],
            "rebind-pool",
            "import",
            true,
            false,
        )
        .unwrap();
    store
        .mark_email_pool_registered(old_email, acc_id, "orig", 1000)
        .unwrap();

    // 1. 落盘 pending_new_email，验证尚未改主邮箱
    store.save_pending_new_email(acc_id, new_email).unwrap();
    let mid_meta = store.get_account_meta(old_email).unwrap().unwrap();
    assert_eq!(mid_meta.pending_new_email, new_email);
    assert_eq!(mid_meta.email_rebind_status, "pending_verify");

    // 2. 原子提交换绑（relogin_pending 阶段）
    store
        .commit_rebound_email(
            acc_id,
            old_email,
            new_email,
            "graph",
            "new@example.test----pw----rt----cid",
            "",
            "",
            "relogin_pending",
            1_900_000_100,
        )
        .unwrap();

    // 旧邮箱查不到账号与绑定；新邮箱查得到且保留手机与 OAuth tokens
    assert!(store.get_account(old_email).unwrap().is_none());
    let new_acc = store.get_account(new_email).unwrap().unwrap();
    assert_eq!(new_acc.email, new_email);

    let meta = store.get_account_meta(new_email).unwrap().unwrap();
    assert_eq!(meta.mailbox_kind, "graph");
    assert_eq!(meta.mailbox_ref, "new@example.test----pw----rt----cid");
    assert_eq!(meta.prev_email, old_email);
    assert_eq!(meta.pending_new_email, "");
    assert_eq!(meta.email_rebind_status, "relogin_pending");
    assert_eq!(meta.email_rebound_at, 1_900_000_100);

    assert!(store.get_phone_binding(old_email).unwrap().is_none());
    let new_binding = store.get_phone_binding(new_email).unwrap().unwrap();
    assert_eq!(new_binding.phone_number, "+15550001111");
    assert_eq!(new_binding.oauth_access_token, "oauth-at-keep");
    assert_eq!(new_binding.oauth_refresh_token, "oauth-rt-keep");

    // 订单历史也已迁移到新邮箱
    let orders = store
        .list_phone_order_actions_page(None, None, Some(new_email), 10, 0)
        .unwrap();
    assert_eq!(orders.total, 1);
    assert_eq!(orders.items[0].email, new_email);

    // 邮箱池：新邮箱标 registered 且继承 oauth_done；旧邮箱保留 registered 且追加 rebound_to 备注
    let new_pool = store.get_email_pool_row(new_email).unwrap().unwrap();
    assert_eq!(new_pool.status, "registered");
    assert_eq!(new_pool.account_id, acc_id);
    assert!(new_pool.oauth_done);
    assert!(new_pool.note.contains("rebound_from:old@example.test"));

    let old_pool = store.get_email_pool_row(old_email).unwrap().unwrap();
    assert_eq!(old_pool.status, "registered");
    assert!(old_pool.note.contains("rebound_to:new@example.test"));

    // 3. 重登验收收尾：更新新 Web AT/Cookies 并切换为 rebound
    store
        .finish_email_rebind_relogin(acc_id, "new-web-at", "new-cookies", 1_900_000_200)
        .unwrap();
    let final_acc = store.get_account(new_email).unwrap().unwrap();
    assert_eq!(final_acc.access_token, "new-web-at");
    assert_eq!(final_acc.cookies, "new-cookies");
    let final_meta = store.get_account_meta(new_email).unwrap().unwrap();
    assert_eq!(final_meta.email_rebind_status, "rebound");

    // 4. 台账搜索支持按原邮箱检索，且支持 email_rebound 筛选
    let by_prev = store
        .list_accounts_page_ext(
            None,
            None,
            None,
            None,
            None,
            None,
            Some("email_rebound"),
            None,
            None,
            false,
            None,
            Some("old@example"),
            20,
            0,
        )
        .unwrap();
    assert_eq!(by_prev.total, 1);
    assert_eq!(by_prev.items[0].email, new_email);
    assert_eq!(by_prev.items[0].prev_email, old_email);
    assert_eq!(by_prev.items[0].email_rebind_status, "rebound");

    // 5. 碰撞保护：不能把另一账号换绑到已被占用的邮箱
    let other_id = store.save_account(&complete_account("third@example.test")).unwrap();
    let err = store
        .commit_rebound_email(
            other_id,
            "third@example.test",
            new_email,
            "url",
            "https://mail.example.test/?email=new",
            "",
            "",
            "rebound",
            1_900_000_300,
        )
        .unwrap_err();
    assert!(err.to_string().contains("已被账号"));
}

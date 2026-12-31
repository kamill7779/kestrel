use kestrel::flow::{registry, runtime, sms, store};
use std::time::Duration;

#[test]
fn runtime_redact_hides_api_keys_bearer_and_proxy_credentials() {
    let raw = "GET https://smsbower.page/stubs/handler_api.php?api_key=SUPERSECRET&action=getBalance proxy=http://alice:p@ss@1.2.3.4:8080 Authorization: Bearer tok_123456";
    let safe = runtime::redact_sensitive(raw);
    assert!(!safe.contains("SUPERSECRET"), "{safe}");
    assert!(!safe.contains("alice:p@ss"), "{safe}");
    assert!(!safe.contains("tok_123456"), "{safe}");
    assert!(safe.contains("api_key=***"), "{safe}");
    assert!(safe.contains("http://***@1.2.3.4:8080"), "{safe}");
    assert!(safe.contains("Bearer ***"), "{safe}");
}

#[test]
fn registry_and_secret_ref_encryption_roundtrip() {
    let snap = registry::build_registry_snapshot(sms::sms_vendor_registry());
    assert!(snap.sms_vendors.iter().any(|v| v.id == "smsbower" && v.capabilities.auto_prices));
    assert!(!snap.sms_vendors.iter().any(|v| v.id == "laomao"));
    assert!(snap.email_sources.iter().any(|e| e.id == "db_pool"));
    assert!(!snap.email_sources.iter().any(|e| e.id == "static_file"));
    assert!(!snap.stages.is_empty());

    // env: 引用保留不加密
    assert_eq!(registry::protect_secret_input("env:SMSBOWER_API_KEY").unwrap(), "env:SMSBOWER_API_KEY");
    let (_, mode, hint) = registry::describe_secret_ref("env:SMSBOWER_API_KEY");
    assert_eq!(mode, "env");
    assert_eq!(hint, "env:SMSBOWER_API_KEY");

    // AES-256-GCM 加密与解密闭环
    std::env::set_var(registry::MASTER_KEY_ENV, "test-master-key-for-unit-test-only");
    let enc = registry::protect_secret_input("my-secret-value").unwrap();
    assert!(enc.starts_with("enc:v1:"), "{enc}");
    assert!(!enc.contains("my-secret-value"));
    assert_eq!(registry::resolve_secret_ref(&enc).unwrap(), "my-secret-value");
    let (configured, enc_mode, _) = registry::describe_secret_ref(&enc);
    assert!(configured);
    assert_eq!(enc_mode, "encrypted");
}

#[test]
fn store_v5_tables_support_runs_tasks_providers_and_masked_accounts() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-web-store-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("console.db");
    let s = store::Store::open(&db).unwrap();
    s.init().unwrap();

    // provider_configs CRUD
    let prov = store::ProviderConfigRow {
        id: "p1".into(),
        kind: "sms".into(),
        vendor_id: "smsbower".into(),
        name: "SMSBower 低价".into(),
        enabled: true,
        priority: 10,
        settings_json: r#"{"max_price":"0.06","poller_min_spacing_ms":50}"#.into(),
        secret_ref: "env:SMSBOWER_API_KEY".into(),
        created_at: 100,
        updated_at: 100,
    };
    s.upsert_provider_config(&prov).unwrap();
    assert_eq!(s.list_provider_configs(Some("sms")).unwrap().len(), 1);
    assert!(s.get_provider_config("p1").unwrap().is_some());

    // job_runs + task_items
    let run = store::JobRunRow {
        id: "run-1".into(),
        kind: "auto_run".into(),
        mode: "dry_run".into(),
        status: "running".into(),
        params_json: "{}".into(),
        summary_json: "{}".into(),
        error: String::new(),
        started_at: 200,
        finished_at: 0,
    };
    s.upsert_job_run(&run).unwrap();
    let task = store::TaskItemRow {
        id: "task-1".into(),
        run_id: "run-1".into(),
        kind: "phone_bind".into(),
        subject: "alice@example.invalid".into(),
        provider_config_id: "p1".into(),
        vendor_id: "smsbower".into(),
        country: "8".into(),
        stage: "wait_sms".into(),
        status: "waiting_io".into(),
        attempt: 1,
        error_kind: String::new(),
        error_detail: String::new(),
        started_at: 201,
        stage_updated_at: 205,
        updated_at: 205,
        finished_at: 0,
    };
    s.upsert_task_item(&task).unwrap();
    let page = s.list_task_items(Some("run-1"), Some("waiting_io"), None, None, Some("alice"), 20, 0).unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].stage, "wait_sms");

    // accounts 脱敏投影与总览聚合
    s.save_account(&store::Account {
        email: "alice@example.invalid".into(),
        password: "secret-password".into(),
        access_token: "secret-at".into(),
        totp_secret: "JBSWY3DPEHPK3PXP".into(),
        cookies: "c=1".into(),
        status: "registered".into(),
        created_at: 100,
        updated_at: 100,
    })
    .unwrap();
    let acc_page = s.list_accounts_page(Some("registered"), Some("unbound"), None, None, None, false, None, Some("alice"), 20, 0).unwrap();
    assert_eq!(acc_page.total, 1);
    assert!(acc_page.items[0].has_password);
    assert!(acc_page.items[0].has_totp);
    let overview = s.overview_counts().unwrap();
    assert_eq!(overview.total_accounts, 1);
    assert_eq!(overview.registered_2fa, 1);
    assert_eq!(overview.runs_total, 1);

    // 删除 provider_config
    assert!(s.delete_provider_config("p1").unwrap());
    assert!(s.list_provider_configs(Some("sms")).unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn poller_accepts_per_provider_limits_and_reports_empty_depths() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let poller = sms::SmsPoller::new(Duration::from_millis(200), 16);
        poller.set_provider_limits("smsbower|https://smsbower.page/stubs/handler_api.php", Duration::from_millis(30), 64);
        assert!(poller.queue_depths().is_empty());
    });
}

#[test]
fn runtime_hub_tracks_concurrent_runs_and_clears_tasks_per_run() {
    let hub = runtime::RuntimeHub::new(None);
    let run_a = store::JobRunRow {
        id: "run-a".into(),
        kind: "phone_bind".into(),
        mode: "live".into(),
        status: "running".into(),
        params_json: "{}".into(),
        summary_json: "{}".into(),
        error: String::new(),
        started_at: 100,
        finished_at: 0,
    };
    let run_b = store::JobRunRow {
        id: "run-b".into(),
        kind: "qualification".into(),
        mode: "live".into(),
        status: "running".into(),
        params_json: "{}".into(),
        summary_json: "{}".into(),
        error: String::new(),
        started_at: 200,
        finished_at: 0,
    };
    hub.start_run(run_a.clone());
    hub.start_run(run_b.clone());

    let _t_a = runtime::TaskReporter::start(&hub, "run-a", "phone_bind", "a@example.test", "codex_login");
    let _t_b = runtime::TaskReporter::start(&hub, "run-b", "qualification", "b@example.test", "check_promotion");

    let snap = hub.snapshot(0);
    assert_eq!(snap.active_runs.len(), 2);
    assert_eq!(snap.active_tasks.len(), 2);
    assert!(hub.active_account_mutation_subjects().contains("a@example.test"));
    assert!(!hub.active_account_mutation_subjects().contains("b@example.test"));

    // 结束 run-a 不得误清 run-b 及其在途任务
    let mut done_a = run_a;
    done_a.status = "completed".into();
    done_a.finished_at = 250;
    hub.update_run(done_a, true);

    let snap2 = hub.snapshot(0);
    assert_eq!(snap2.active_runs.len(), 1);
    assert_eq!(snap2.active_runs[0].id, "run-b");
    assert_eq!(snap2.active_tasks.len(), 1);
    assert_eq!(snap2.active_tasks[0].run_id, "run-b");
}

#[test]
fn account_list_and_search_expose_route_and_device_profile_without_leaking_proxy_url() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-web-route-list-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("console.db");
    let s = store::Store::open(&db).unwrap();
    s.init().unwrap();

    let id = s
        .save_account(&store::Account {
            email: "jp-user@example.test".into(),
            password: "pw".into(),
            access_token: "at".into(),
            totp_secret: "JBSWY3DPEHPK3PXP".into(),
            cookies: "oai-did=abcdef12-0000-4000-8000-000000000000".into(),
            status: "registered".into(),
            created_at: 100,
            updated_at: 100,
        })
        .unwrap();
    let fp = kestrel::fingerprint::DeviceFingerprint::generate_for_country(Some("list-fp"), Some("JP"));
    s.save_account_device_profile(id, &fp).unwrap();
    s.save_account_route(&store::AccountRoute {
        account_id: id,
        country: "JP".into(),
        exit_ip: "198.51.100.77".into(),
        org: "NTT Communications".into(),
        proxy_mode: "dynamic_sid".into(),
        proxy_url: "http://secretuser:secretpass@jp.example.invalid:9000".into(),
        proxy_source: "registration_preflight".into(),
        bound_at: 101,
        last_ok_at: 102,
        last_country: "JP".into(),
        last_checked_at: 102,
    })
    .unwrap();

    for q in ["198.51.100.77", "ntt", "jp"] {
        let page = s
            .list_accounts_page(None, None, None, None, None, false, None, Some(q), 20, 0)
            .unwrap();
        assert_eq!(page.total, 1, "按 {q} 搜索应命中路由信息");
        let row = &page.items[0];
        assert_eq!(row.route_country, "JP");
        assert_eq!(row.route_exit_ip, "198.51.100.77");
        assert_eq!(row.route_org, "NTT Communications");
        assert_eq!(row.route_proxy_mode, "dynamic_sid");
        assert_eq!(row.route_last_country, "JP");
        assert_eq!(row.fp_id, fp.fingerprint_id);
        assert_eq!(row.fp_country, "JP");
        assert_eq!(row.fp_emulation, fp.emulation);
        assert_eq!(row.fp_timezone, fp.timezone);
        assert_eq!(row.fp_lang, fp.lang);
        let serialized = serde_json::to_string(row).unwrap();
        assert!(!serialized.contains("secretuser") && !serialized.contains("secretpass"));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cleanup_interrupted_runs_and_account_list_jwt_claims() {
    use base64::Engine as _;

    let dir = std::env::temp_dir().join(format!(
        "sentinel-web-cleanup-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("console.db");
    let s = store::Store::open(&db).unwrap();
    s.init().unwrap();

    // 残留 running/draining 任务与未结束子项，以及已完成的历史任务
    s.upsert_job_run(&store::JobRunRow {
        id: "run-stale".into(),
        kind: "phone_bind".into(),
        mode: "live".into(),
        status: "running".into(),
        params_json: "{}".into(),
        summary_json: "{}".into(),
        error: String::new(),
        started_at: 100,
        finished_at: 0,
    })
    .unwrap();
    s.upsert_job_run(&store::JobRunRow {
        id: "run-ok".into(),
        kind: "phone_bind".into(),
        mode: "live".into(),
        status: "completed".into(),
        params_json: "{}".into(),
        summary_json: "{}".into(),
        error: String::new(),
        started_at: 90,
        finished_at: 95,
    })
    .unwrap();
    s.upsert_task_item(&store::TaskItemRow {
        id: "t-stale".into(),
        run_id: "run-stale".into(),
        kind: "phone_bind".into(),
        subject: "u@example.test".into(),
        stage: "wait_sms".into(),
        status: "waiting_io".into(),
        attempt: 1,
        started_at: 101,
        stage_updated_at: 105,
        updated_at: 105,
        finished_at: 0,
        ..Default::default()
    })
    .unwrap();

    let (runs, tasks) = s.cleanup_interrupted_runs(500).unwrap();
    assert_eq!((runs, tasks), (1, 1));
    let listed_runs = s.list_job_runs(10, 0).unwrap().items;
    let stale_run = listed_runs.iter().find(|r| r.id == "run-stale").unwrap();
    assert_eq!(stale_run.status, "stopped");
    assert_eq!(stale_run.finished_at, 500);
    assert_eq!(stale_run.error, "服务重启中断");
    let ok_run = listed_runs.iter().find(|r| r.id == "run-ok").unwrap();
    assert_eq!(ok_run.status, "completed");

    let stale_task = &s
        .list_task_items(Some("run-stale"), None, None, None, None, 10, 0)
        .unwrap()
        .items[0];
    assert_eq!(stale_task.status, "cancelled");
    assert_eq!(stale_task.error_kind, "interrupted");
    assert_eq!(stale_task.finished_at, 500);

    // OAuth AT JWT 的 phone_number_verified 与 plan_type 回退暴露但不泄露原文
    let payload = serde_json::json!({
        "https://api.openai.com/auth": { "chatgpt_plan_type": "plus" },
        "https://api.openai.com/profile": { "phone_number_verified": true }
    });
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let jwt = format!("hdr.{enc}.sig-secret-marker");

    s.save_account(&store::Account {
        email: "verified@example.test".into(),
        password: "pw".into(),
        totp_secret: "JBSWY3DPEHPK3PXP".into(),
        status: "imported".into(),
        created_at: 100,
        updated_at: 100,
        ..Default::default()
    })
    .unwrap();
    let mut b = store::PhoneBinding::new("verified@example.test");
    b.phone_number = "+447700900123".into();
    b.status = "oauth_complete".into();
    b.oauth_access_token = jwt;
    b.oauth_refresh_token = "rt-secret".into();
    s.save_phone_binding(&mut b).unwrap();

    let row = &s
        .list_accounts_page(None, None, None, None, None, false, None, Some("verified@example.test"), 10, 0)
        .unwrap()
        .items[0];
    assert!(row.has_oauth_tokens);
    assert!(row.at_phone_verified);
    assert_eq!(row.plan_type, "plus");
    let json_text = serde_json::to_string(row).unwrap();
    assert!(!json_text.contains("sig-secret-marker"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn qualification_filter_plus_or_team_and_72h_non_eligible_selector() {
    use kestrel::flow::qualification::PromotionResult;

    let dir = std::env::temp_dir().join(format!(
        "sentinel-web-qual-filter-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("console.db");
    let s = store::Store::open(&db).unwrap();
    s.init().unwrap();

    let now = 2_000_000_000i64;
    let old_ts = now - 80 * 3600;
    let fresh_ts = now - 24 * 3600;

    let add = |email: &str, created_at: i64, web_at: &str| {
        s.save_account(&store::Account {
            email: email.into(),
            password: "pw".into(),
            access_token: web_at.into(),
            totp_secret: "JBSWY3DPEHPK3PXP".into(),
            status: "registered".into(),
            created_at,
            updated_at: created_at,
            ..Default::default()
        })
        .unwrap()
    };

    let id_plus = add("plus-trial@example.test", old_ts, "at-1");
    let id_team = add("team-trial@example.test", old_ts, "at-2");
    let id_sub = add("already-plus@example.test", old_ts, "at-3");
    let id_go = add("go-only@example.test", old_ts, "at-4");
    let id_free_old = add("free-old@example.test", old_ts, "at-5");
    let id_free_new = add("free-new@example.test", fresh_ts, "at-6");
    let id_fail_old = add("probe-fail-old@example.test", old_ts, "at-7");
    let id_no_at = add("no-at-old@example.test", old_ts, "");

    let save_promo = |id: i64, state: &str, label: &str, plus: bool, team: bool, go: bool| {
        s.save_promotion_result(
            id,
            &PromotionResult {
                ok: state != "probe_failed",
                promotion_state: state.into(),
                promotion_label: label.into(),
                plus_trial_eligible: plus,
                team_trial_eligible: team,
                go_trial_eligible: go,
                checked_at: now,
                ..Default::default()
            },
        )
        .unwrap();
    };

    save_promo(id_plus, "trial_eligible", "可试用Plus·-100%·×1month", true, false, false);
    save_promo(id_team, "trial_eligible", "可试用Team(5席)", false, true, false);
    save_promo(id_sub, "subscribed", "已订阅·Plus", false, false, false);
    save_promo(id_go, "trial_eligible", "可试用Go·-50%·×1month", false, false, true);
    save_promo(id_free_old, "free", "Free·无优惠", false, false, false);
    save_promo(id_free_new, "free", "Free·无优惠", false, false, false);
    save_promo(id_fail_old, "probe_failed", "检测失败", false, false, false);

    // 1) qualification="plus_or_team" 严格仅返回 plus-1-month-free（plus_trial_eligible=1，排除 Team / Go / 已订阅）
    let page = s
        .list_accounts_page_ext(
            None, None, None, None, None, None, None, None,
            Some("plus_or_team"),
            false,
            Some("id_asc"),
            None,
            50,
            0,
        )
        .unwrap();
    let qual_ids: Vec<i64> = page.items.iter().map(|r| r.id).collect();
    assert_eq!(qual_ids, vec![id_plus]);

    // 2) list_non_eligible_72h_account_ids 选出满 72h 且非 plus-1-month-free 资格、未订阅且有 AT 的号
    let stale_ids = s.list_non_eligible_72h_account_ids(now, Some(100)).unwrap();
    assert_eq!(
        stale_ids,
        vec![id_team, id_go, id_free_old, id_fail_old],
        "满 72h 的非 plus-1-month-free（含 Team / Go / Free / 检测失败）应纳入复测；未满 72h / 已合格 / 已订阅 / 无 AT 应排除"
    );
    assert!(!stale_ids.contains(&id_free_new));
    assert!(!stale_ids.contains(&id_sub));
    assert!(!stale_ids.contains(&id_no_at));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn task_country_override_handles_single_multi_invalid_and_static_proxy() {
    use kestrel::flow::RegisterConfig;
    use kestrel::web::apply_task_country_override;

    // 1) 动态含 {country} 代理 + 仅美国单国：启用国家库抽取且全链路（含重试/裂变 exclude=US）仍稳锁 US
    let mut dyn_cfg = RegisterConfig {
        proxy: Some("http://u-region-{country}-sid-{sid}:p@proxy.example.com:3010".into()),
        fp_country: Some("DE".into()),
        proxy_random_country: false,
        ..Default::default()
    };
    let applied = apply_task_country_override(
        &mut dyn_cfg,
        Some(&[" us ".into(), "US".into()]),
        None,
    )
    .unwrap();
    assert_eq!(applied, Some(vec!["US".to_string()]));
    assert!(dyn_cfg.proxy_random_country_active());
    assert_eq!(dyn_cfg.fp_country, None);
    assert_eq!(dyn_cfg.proxy_countries, vec!["US".to_string()]);
    assert_eq!(dyn_cfg.pick_random_country(Some("US")).as_deref(), Some("US"));

    // 2) 多国随机库去重规范化，且重试可避开指定国
    let applied_multi = apply_task_country_override(
        &mut dyn_cfg,
        Some(&["gb".into(), "jp".into(), "de".into(), "GB".into()]),
        None,
    )
    .unwrap();
    assert_eq!(
        applied_multi,
        Some(vec!["GB".to_string(), "JP".to_string(), "DE".to_string()])
    );
    for _ in 0..20 {
        let picked = dyn_cfg.pick_random_country(Some("GB")).unwrap();
        assert!(picked == "JP" || picked == "DE", "unexpected country {picked}");
    }

    // 3) 全是非法国家码时返回明确错误
    let err = apply_task_country_override(
        &mut dyn_cfg,
        Some(&["123".into(), "USA".into()]),
        None,
    )
    .unwrap_err();
    assert!(err.contains("国家码"), "{err}");

    // 4) 静态代理（无 {country} 占位符）下仅选单国时对齐 fp_country 且不启用伪随机
    let mut static_cfg = RegisterConfig {
        proxy: Some("http://u:p@proxy.example.com:3010".into()),
        ..Default::default()
    };
    let applied_static = apply_task_country_override(
        &mut static_cfg,
        Some(&["jp".into()]),
        None,
    )
    .unwrap();
    assert_eq!(applied_static, Some(vec!["JP".to_string()]));
    assert!(!static_cfg.proxy_random_country);
    assert_eq!(static_cfg.fp_country.as_deref(), Some("JP"));
}

#[test]
fn version_semver_repo_validation_and_github_update_check() {
    use kestrel::version::{
        fetch_version_status_with_base, is_newer_version, is_valid_repo_slug,
        parse_github_release, parse_github_tags_latest, parse_semver, UpdateConfig,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    // 1) SemVer 2.0 解析与优先级
    assert!(is_newer_version("1.0.0", "v1.0.1"));
    assert!(is_newer_version("1.2.0", "1.10.0"));
    assert!(is_newer_version("1.0.0-rc.1", "1.0.0"));
    assert!(is_newer_version("1.0.0-rc.1", "1.0.0-rc.2"));
    assert!(!is_newer_version("1.0.0", "1.0.0"));
    assert!(!is_newer_version("1.0.0", "v1.0.0-rc.9"));
    assert!(!is_newer_version("1.2.0", "1.1.9"));
    assert!(parse_semver("not-a-version").is_none());

    // 2) owner/repo 合法性校验（防路径注入）
    assert!(is_valid_repo_slug("acme/kestrel"));
    assert!(is_valid_repo_slug("my-org/kestrel_core.rs"));
    assert!(!is_valid_repo_slug("only-one-segment"));
    assert!(!is_valid_repo_slug("a/b/c"));
    assert!(!is_valid_repo_slug("../evil/repo"));
    assert!(!is_valid_repo_slug("owner/repo?foo=bar"));

    // 3) GitHub Release & Tags JSON 解析
    let rel = parse_github_release(
        r#"{"tag_name":"v1.2.0","name":"Kestrel v1.2.0","html_url":"https://github.com/acme/kestrel/releases/tag/v1.2.0","published_at":"2027-02-01T00:00:00Z","body":"- 新增国家库选择器\n- 性能优化"}"#,
        "acme/kestrel",
    )
    .unwrap();
    assert_eq!(rel.version, "1.2.0");
    assert!(rel.notes.contains("国家库选择器"));

    let tag_rel = parse_github_tags_latest(
        r#"[{"name":"v1.0.0"},{"name":"v1.3.0-rc.1"},{"name":"v1.2.5"},{"name":"release-20270101"}]"#,
        "acme/kestrel",
    )
    .unwrap()
    .unwrap();
    assert_eq!(tag_rel.version, "1.2.5", "tags 降级应优先挑选最高稳定版");

    // 4) 本地 stub HTTP 验证 200 更新可用、404->tags 降级、以及 disabled/unconfigured
    let responses = Arc::new(Mutex::new(Vec::<(&'static str, String)>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let r_clone = Arc::clone(&responses);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let (status, body) = r_clone.lock().unwrap().remove(0);
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let base = format!("http://{addr}");

    // 4a) 发现新版本
    *responses.lock().unwrap() = vec![(
        "200 OK",
        r#"{"tag_name":"v1.1.0","name":"v1.1.0","html_url":"https://github.com/acme/kestrel/releases/tag/v1.1.0","published_at":"2027-01-15T00:00:00Z","body":"Release notes"}"#.into(),
    )];
    let cfg = UpdateConfig {
        enabled: true,
        repo: Some("acme/kestrel".into()),
        github_token: None,
    };
    let s1 = rt.block_on(fetch_version_status_with_base(&cfg, "1.0.0", &base));
    assert_eq!(s1.status, "update_available");
    assert!(s1.has_update);
    assert_eq!(s1.latest_version.as_deref(), Some("1.1.0"));

    // 4b) releases/latest 404 → 自动回退 /tags 并判定已是最新
    *responses.lock().unwrap() = vec![
        ("404 Not Found", r#"{"message":"Not Found"}"#.into()),
        ("200 OK", r#"[{"name":"v1.0.0"}]"#.into()),
    ];
    let s2 = rt.block_on(fetch_version_status_with_base(&cfg, "1.0.0", &base));
    assert_eq!(s2.status, "up_to_date");
    assert!(!s2.has_update);
    assert_eq!(s2.latest_version.as_deref(), Some("1.0.0"));

    // 4c) 未配置仓库 / 已禁用
    let s3 = rt.block_on(fetch_version_status_with_base(
        &UpdateConfig { enabled: true, repo: None, github_token: None },
        "1.0.0",
        &base,
    ));
    assert_eq!(s3.status, "unconfigured");
    let s4 = rt.block_on(fetch_version_status_with_base(
        &UpdateConfig { enabled: false, repo: Some("acme/kestrel".into()), github_token: None },
        "1.0.0",
        &base,
    ));
    assert_eq!(s4.status, "disabled");

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server.join();
}

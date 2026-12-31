//! v14 持久出口租约、账号路由绑定、独立热测活证据的离线回归（不联网）。

use kestrel::fingerprint::DeviceFingerprint;
use kestrel::flow::exit_guard::{self, ExitInfo};
use kestrel::flow::store::{Account, AccountRoute, ExitClaim, Store};
use kestrel::flow::RegisterConfig;
use std::path::PathBuf;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn temp_db(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sentinel-exit-route-{tag}-{}-{}.db",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ))
}
fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn exit_leases_are_atomic_persistent_and_cooldown_blocks_reuse_until_expiry() {
    let path = temp_db("leases");
    let t0 = 2_000_000_000i64;
    {
        let store = Store::open(&path).unwrap();
        store.init().unwrap();
        assert_eq!(store.schema_version().unwrap(), 20);
        assert_eq!(store.try_claim_exit_ip("198.51.100.7", "reg-a", 0, t0, 60).unwrap(), ExitClaim::Claimed);
        assert_eq!(store.try_claim_exit_ip("198.51.100.7", "reg-b", 0, t0 + 1, 60).unwrap(), ExitClaim::AlreadyUsed);
        let lease = store.get_exit_lease("198.51.100.7").unwrap().unwrap();
        assert_eq!(lease.owner, "reg-a");
        assert_eq!(lease.expires_at, t0 + 60);
        // 冷却优先于到期占用：即使 claimed TTL 已过，cooldown 未过仍拒绝。
        store.cooldown_exit_ip("198.51.100.7", "http_429", t0 + 70, 30).unwrap();
        assert_eq!(store.try_claim_exit_ip("198.51.100.7", "reg-c", 0, t0 + 71, 60).unwrap(), ExitClaim::Cooled);
        let lease = store.get_exit_lease("198.51.100.7").unwrap().unwrap();
        assert_eq!(lease.cooldown_reason, "http_429");
        assert_eq!(lease.cooldown_until, t0 + 100);
    }
    // 重开 DB 后状态仍在，冷却/租约过期后允许新 owner 原子占用。
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    assert_eq!(store.try_claim_exit_ip("198.51.100.7", "reg-d", 0, t0 + 100, 60).unwrap(), ExitClaim::Claimed);
    let lease = store.get_exit_lease("198.51.100.7").unwrap().unwrap();
    assert_eq!(lease.owner, "reg-d");
    assert_eq!(lease.cooldown_until, 0, "新占用清掉过期冷却");
    assert_eq!(store.try_claim_exit_ip("203.0.113.8", "", 0, t0, 30).unwrap(), ExitClaim::Claimed);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn account_route_binds_actual_proxy_and_requires_country_match() {
    let path = temp_db("route");
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let mut acc = Account::new("route@example.test", "pw");
    acc.status = "registered".into();
    let id = store.save_account(&acc).unwrap();
    let route = AccountRoute {
        account_id: id,
        country: "US".into(),
        exit_ip: "198.51.100.44".into(),
        org: "Comcast Cable".into(),
        proxy_mode: exit_guard::ROUTE_MODE_STATIC.into(),
        proxy_url: "http://bound-u:p@us.example.io:3010".into(),
        proxy_source: "registration_preflight".into(),
        bound_at: 100,
        last_ok_at: 100,
        last_country: "US".into(),
        last_checked_at: 100,
    };
    store.save_account_route(&route).unwrap();
    assert_eq!(store.get_account_route(id).unwrap(), Some(route.clone()));
    let mut other = route.clone();
    other.country = "JP".into();
    other.proxy_url = "http://other:pass@jp.example.io:3010".into();
    assert!(!store.save_account_route_if_absent(&other).unwrap(), "老号补绑不得覆盖已有绑定");
    assert_eq!(store.get_account_route(id).unwrap().unwrap().country, "US");
    store.touch_account_route(id, "us", 200, true).unwrap();
    let touched = store.get_account_route(id).unwrap().unwrap();
    assert_eq!(touched.last_country, "US");
    assert_eq!(touched.last_checked_at, 200);
    assert_eq!(touched.last_ok_at, 200);
    store.touch_account_route(id, "JP", 300, false).unwrap();
    let drift = store.get_account_route(id).unwrap().unwrap();
    assert_eq!(drift.last_country, "JP");
    assert_eq!(drift.last_checked_at, 300);
    assert_eq!(drift.last_ok_at, 200, "失败不清掉上次成功时间");
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn registration_preflight_evidence_binds_route_and_claims_ip_persistently() {
    let path = temp_db("bind");
    let mut cfg = RegisterConfig { db_path: path.clone(), dry_run: true, ..Default::default() };
    cfg.proxy = Some("http://u-region-US-sid-abcd:p@us.example.io:3010".into());
    cfg.exit_preflight = Some(ExitInfo { ip: "198.51.100.55".into(), country: "US".into(), org: "Residential ISP".into() });
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let id = store.save_account(&Account::new("bind@example.test", "pw")).unwrap();
    exit_guard::bind_registration_route(&cfg, id).unwrap();
    let route = store.get_account_route(id).unwrap().unwrap();
    assert_eq!(route.country, "US");
    assert_eq!(route.exit_ip, "198.51.100.55");
    assert_eq!(route.proxy_url, cfg.proxy.clone().unwrap());
    assert_eq!(route.proxy_source, "registration_preflight");
    assert_eq!(store.get_exit_lease("198.51.100.55").unwrap().unwrap().owner, format!("registered:{id}"));
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn pin_uses_bound_route_without_network_and_bound_country_conflict_is_explicit() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = temp_db("pin");
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let id = store.save_account(&Account::new("pin@example.test", "pw")).unwrap();
    let fp = DeviceFingerprint::generate_for_country(Some("pin-route"), Some("US"));
    store.save_account_device_profile(id, &fp).unwrap();
    store.save_account_route(&AccountRoute {
        account_id: id,
        country: "US".into(),
        exit_ip: "198.51.100.66".into(),
        org: "ISP".into(),
        proxy_mode: exit_guard::ROUTE_MODE_STATIC.into(),
        proxy_url: "http://bound-us:p@bound.example.io:3010".into(),
        proxy_source: "registration_preflight".into(),
        bound_at: 100,
        last_ok_at: 100,
        last_country: "US".into(),
        last_checked_at: 100,
    }).unwrap();
    drop(store);
    let old = std::env::var(exit_guard::PREFLIGHT_ENV).ok();
    std::env::set_var(exit_guard::PREFLIGHT_ENV, "off");
    let mut cfg = RegisterConfig {
        db_path: path.clone(), dry_run: false,
        proxy: Some("http://raw-tpl:pass@other.example.io:3010".into()),
        proxy_sid_seed: "changed-seed".into(),
        fingerprint: Some(fp.clone()), fp_country: Some("US".into()),
        ..Default::default()
    };
    let raw_before = cfg.proxy.clone();
    rt().block_on(exit_guard::pin_account_proxy(&mut cfg, id)).unwrap();
    assert_eq!(cfg.proxy.as_deref(), Some("http://bound-us:p@bound.example.io:3010"), "后链路必须用持久绑定而不是按新 seed 重抽");
    assert_eq!(cfg.proxy, Some("http://bound-us:p@bound.example.io:3010".into()));
    let _ = raw_before;
    std::env::set_var(exit_guard::PREFLIGHT_ENV, "enforce");
    let err = rt().block_on(exit_guard::resolve_account_proxy(&cfg, id, "JP")).unwrap_err();
    assert!(format!("{err:#}").contains("account_route_country_mismatch"), "{err:#}");
    match old { Some(v) => std::env::set_var(exit_guard::PREFLIGHT_ENV, v), None => std::env::remove_var(exit_guard::PREFLIGHT_ENV) }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn dynamic_registration_binding_persists_only_country_and_audit_ip_not_sid_or_password() {
    let path = temp_db("dynamic-bind");
    let mut cfg = RegisterConfig { db_path: path.clone(), dry_run: true, ..Default::default() };
    cfg.exit_dynamic_sid = true;
    cfg.proxy = Some("http://u-region-JP-sid-9f8e7d6c:super-secret-pass@jp.example.io:3010".into());
    cfg.exit_preflight = Some(ExitInfo { ip: "198.51.100.77".into(), country: "JP".into(), org: "Japanese ISP".into() });
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let id = store.save_account(&Account::new("dynamic-bind@example.test", "pw")).unwrap();
    exit_guard::bind_registration_route(&cfg, id).unwrap();
    let route = store.get_account_route(id).unwrap().unwrap();
    assert_eq!(route.proxy_mode, exit_guard::ROUTE_MODE_DYNAMIC_SID);
    assert_eq!(route.country, "JP");
    assert_eq!(route.exit_ip, "198.51.100.77");
    assert_eq!(route.proxy_url, "", "动态路由绝不能固化短命 sid URL");
    let serialized = format!("{:?}", route);
    assert!(!serialized.contains("9f8e7d6c") && !serialized.contains("super-secret-pass") && !serialized.contains("jp.example.io"));
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn dynamic_route_pin_rehydrates_current_country_and_round_seeds_yield_new_sids_without_db_secret() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = temp_db("dynamic-pin");
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let acc_id = store.save_account(&Account::new("dynamic-pin@example.test", "pw")).unwrap();
    let fp = DeviceFingerprint::generate_for_country(Some("dynamic-pin-fp"), Some("JP"));
    assert_eq!(fp.country_code, "JP");
    store.save_account_device_profile(acc_id, &fp).unwrap();
    store.save_account_route(&AccountRoute {
        account_id: acc_id,
        country: "JP".into(),
        exit_ip: "198.51.100.88".into(),
        org: "Japanese ISP".into(),
        proxy_mode: exit_guard::ROUTE_MODE_DYNAMIC_SID.into(),
        proxy_url: String::new(),
        proxy_source: "registration_preflight".into(),
        bound_at: 100, last_ok_at: 100, last_country: "JP".into(), last_checked_at: 100,
    }).unwrap();
    let old = std::env::var(exit_guard::PREFLIGHT_ENV).ok();
    std::env::set_var(exit_guard::PREFLIGHT_ENV, "off");
    let raw = "http://u-region-{country}-sid-{sid}:super-secret@jp.example.io:3010";
    let mut cfg = RegisterConfig {
        db_path: path.clone(), dry_run: false,
        proxy: Some(raw.into()), proxy_sid_seed: "round-base".into(),
        fingerprint: Some(fp.clone()), fp_country: Some("US".into()), // 故意给错旧国家；动态路由必须用绑定的 JP
        ..Default::default()
    };
    assert!(exit_guard::configured_dynamic_sid(&cfg), "内联 {{sid}} 展开前即识别");
    rt().block_on(exit_guard::pin_account_proxy(&mut cfg, acc_id)).unwrap();
    assert_eq!(cfg.proxy.as_deref(), Some(raw), "动态 pin 保留原始模板而不是写回具体 sid");
    assert_eq!(cfg.fp_country.as_deref(), Some("JP"), "路由绑定国家覆盖旧配置并注入 {{country}}");
    let p0 = cfg.proxy_for_account(acc_id as usize).unwrap();
    assert!(p0.contains("region-JP") && !p0.contains('{') && p0.contains("super-secret@jp.example.io:3010"), "{p0}");
    let mut r1 = cfg.clone();
    r1.proxy_sid_seed = format!("{}:w1", cfg.proxy_sid_seed);
    let p1 = r1.proxy_for_account(acc_id as usize).unwrap();
    let mut r2 = cfg.clone();
    r2.proxy_sid_seed = format!("{}:w2", cfg.proxy_sid_seed);
    let p2 = r2.proxy_for_account(acc_id as usize).unwrap();
    assert!(p1.contains("region-JP") && p2.contains("region-JP"), "三轮都保持同国");
    assert_ne!(p0, p1);
    assert_ne!(p1, p2);
    assert_ne!(p0, p2);
    let route = store.get_account_route(acc_id).unwrap().unwrap();
    assert_eq!(route.proxy_url, "");
    assert!(!format!("{:?}", route).contains("super-secret"));
    // 后链路调用方即便已把 cfg.proxy 展开成首轮具体 URL，只要原始模板仍在，pin 也恢复模板。
    let mut preexpanded = cfg.clone();
    preexpanded.proxy = Some(p0.clone());
    preexpanded.proxy_sid_template = Some(raw.into());
    preexpanded.proxy_sid_seed = "next-run-seed".into();
    rt().block_on(exit_guard::pin_account_proxy(&mut preexpanded, acc_id)).unwrap();
    assert_eq!(preexpanded.proxy.as_deref(), Some(raw), "已展开调用方也恢复为可轮换模板");
    assert_ne!(preexpanded.proxy_for_account(acc_id as usize).unwrap(), p0, "新 seed 产生新 sid，不再复用旧 URL");
    match old { Some(v) => std::env::set_var(exit_guard::PREFLIGHT_ENV, v), None => std::env::remove_var(exit_guard::PREFLIGHT_ENV) }
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn v14_account_routes_gain_proxy_mode_and_existing_rows_default_to_static_direct() {
    let path = temp_db("v14-migrate");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(r#"
            CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO schema_meta(key, value) VALUES('schema_version', '14');
            CREATE TABLE account_routes (
                account_id INTEGER PRIMARY KEY,
                country TEXT NOT NULL DEFAULT '', exit_ip TEXT NOT NULL DEFAULT '', org TEXT NOT NULL DEFAULT '',
                proxy_url TEXT NOT NULL DEFAULT '', proxy_source TEXT NOT NULL DEFAULT '',
                bound_at INTEGER NOT NULL DEFAULT 0, last_ok_at INTEGER NOT NULL DEFAULT 0,
                last_country TEXT NOT NULL DEFAULT '', last_checked_at INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO account_routes(account_id, country, exit_ip, proxy_url) VALUES(7, 'US', '198.51.100.9', 'http://u:p@fixed.example.io:3010');
        "#).unwrap();
    }
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), 20);
    let route = store.get_account_route(7).unwrap().unwrap();
    assert_eq!(route.proxy_mode, exit_guard::ROUTE_MODE_STATIC);
    assert_eq!(route.proxy_url, "http://u:p@fixed.example.io:3010");
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn hot_health_evidence_is_separate_from_later_cold_bearer_updates() {
    let path = temp_db("hot");
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let id = store.save_account(&Account::new("hot@example.test", "pw")).unwrap();
    store.update_account_hot_health(id, "alive", "plus", "eligible", "", 200, 1234).unwrap();
    let hot = store.get_hot_health(id).unwrap().unwrap();
    assert_eq!(hot.health_status, "alive");
    assert_eq!(hot.plan_type, "plus");
    assert_eq!(hot.trial_eligibility, "eligible");
    assert_eq!(hot.http_status, 200);
    assert_eq!(hot.checked_at, 1234);
    // 冷测活只更新主字段，hot_* 首测证据仍在。
    store.update_account_health(id, "failed", "free", "unknown", "account_deactivated", 9999).unwrap();
    assert_eq!(store.get_hot_health(id).unwrap().unwrap(), hot);
    let (status, source): (String, String) = {
        // 通过公开连接查询验证主/来源字段；不依赖内部结构。
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.query_row("SELECT health_status, health_source FROM accounts WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    };
    assert_eq!(status, "failed");
    assert_eq!(source, "cold_bearer");
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bare_userinfo_sid_template_keeps_host_port_and_heals_v14_dynamic_route() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = temp_db("bare-tpl-v14");
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let acc_id = store.save_account(&Account::new("v14-dyn@example.test", "pw")).unwrap();
    let fp = DeviceFingerprint::generate_for_country(Some("v14-dyn-fp"), Some("JP"));
    store.save_account_device_profile(acc_id, &fp).unwrap();
    // 模拟 v14→v15 升级后遗留的短命 sid- 行（proxy_mode 默认 static_direct）。
    store.save_account_route(&AccountRoute {
        account_id: acc_id,
        country: "JP".into(),
        exit_ip: "198.51.100.99".into(),
        org: "Residential ISP".into(),
        proxy_mode: exit_guard::ROUTE_MODE_STATIC.into(),
        proxy_url: "http://u-region-JP-sid-deadbeef:old-secret@old.example.io:3010".into(),
        proxy_source: "registration_preflight".into(),
        bound_at: 100, last_ok_at: 100, last_country: "JP".into(), last_checked_at: 100,
    }).unwrap();
    let old = std::env::var(exit_guard::PREFLIGHT_ENV).ok();
    std::env::set_var(exit_guard::PREFLIGHT_ENV, "off");

    // 裸 userinfo 模板 + 预展开过的 host:port：不得把 host:port 覆盖成裸 userinfo。
    let mut cfg = RegisterConfig {
        db_path: path.clone(),
        dry_run: false,
        proxy: Some("http://olduser:oldpass@gw.example.io:3010".into()),
        proxy_sid_template: Some("u-region-{country}-sid-{sid}:newpass".into()),
        proxy_sid_seed: "bare-seed".into(),
        fingerprint: Some(fp),
        fp_country: Some("US".into()),
        ..Default::default()
    };
    rt().block_on(exit_guard::pin_account_proxy(&mut cfg, acc_id)).unwrap();
    assert_eq!(cfg.proxy.as_deref(), Some("http://gw.example.io:3010"), "裸 userinfo 模板必须保留 host:port");
    assert_eq!(cfg.fp_country.as_deref(), Some("JP"));
    let p0 = cfg.proxy_for_account(acc_id as usize).unwrap();
    assert!(p0.ends_with("@gw.example.io:3010") && p0.contains("region-JP") && !p0.contains("deadbeef"), "{p0}");
    let mut r1 = cfg.clone();
    r1.proxy_sid_seed = format!("{}:w1", cfg.proxy_sid_seed);
    let p1 = r1.proxy_for_account(acc_id as usize).unwrap();
    assert!(p1.ends_with("@gw.example.io:3010") && p1.contains("region-JP") && p1 != p0, "{p1}");

    // v14 遗留 sid- 行已被自动升级为 dynamic_sid 并清掉明文旧 URL。
    let healed = store.get_account_route(acc_id).unwrap().unwrap();
    assert_eq!(healed.proxy_mode, exit_guard::ROUTE_MODE_DYNAMIC_SID);
    assert_eq!(healed.proxy_url, "");

    match old { Some(v) => std::env::set_var(exit_guard::PREFLIGHT_ENV, v), None => std::env::remove_var(exit_guard::PREFLIGHT_ENV) }
    drop(store);
    let _ = std::fs::remove_file(&path);
}

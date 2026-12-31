//! 账号级设备档案（schema v13）离线回归：
//! 注册/首次懒生成后完整指纹落库，后续流程与邮箱换绑后仍恢复同一套画像。

use kestrel::fingerprint::DeviceFingerprint;
use kestrel::flow::store::{Account, Store};
use kestrel::flow::{prepare_account_fingerprint, RegisterConfig};
use std::path::PathBuf;

fn temp_db(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "sentinel-device-profile-{tag}-{}-{}.db",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn schema_v13_migrates_old_db_and_profile_roundtrips_by_stable_account_id() {
    let path = temp_db("store");
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), 20);

    let mut acc = Account::new("old@example.test", "pw");
    acc.status = "imported".into();
    let id = store.save_account(&acc).unwrap();
    let fp = DeviceFingerprint::generate_for_country(Some("profile-store-seed"), Some("US"));
    store.save_account_device_profile(id, &fp).unwrap();
    assert_eq!(store.get_account_device_profile(id).unwrap(), Some(fp.clone()));
    assert_eq!(store.get_account_device_profile_by_email("OLD@example.test").unwrap(), Some(fp.clone()));

    // 已有档案不可被后续 ensure 覆盖（并发/重试先到先得）。
    let other = DeviceFingerprint::generate_for_country(Some("other"), Some("JP"));
    assert_ne!(fp.fingerprint_id, other.fingerprint_id);
    assert!(!store.ensure_account_device_profile(id, &other).unwrap());
    let (_, stored) = store.ensure_account_device_profile_by_email("old@example.test", &other).unwrap().unwrap();
    assert_eq!(stored, fp);

    // 模拟 old schema v12 库：缺新表时 init 应原地建表并升 13。
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute_batch("DROP TABLE account_device_profiles; UPDATE schema_meta SET value='12' WHERE key='schema_version';").unwrap();
    drop(raw);
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), 20);
    assert_eq!(store.get_account_device_profile(id).unwrap(), None);
    store.save_account_device_profile(id, &fp).unwrap();

    // 邮箱换绑只改 accounts.email；档案按 id 关联，因此新邮箱仍读到同一指纹。
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute("UPDATE accounts SET email='new@example.test' WHERE id=?1", [id]).unwrap();
    drop(raw);
    assert_eq!(store.get_account_device_profile_by_email("old@example.test").unwrap(), None);
    assert_eq!(store.get_account_device_profile_by_email("new@example.test").unwrap(), Some(fp));
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn legacy_account_lazily_binds_once_then_every_runtime_resolves_same_profile() {
    let path = temp_db("lazy");
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    let mut acc = Account::new("legacy@example.test", "pw");
    acc.totp_secret = "JBSWY3DPEHPK3PXP".into();
    acc.status = "registered".into();
    acc.access_token = "web-at".into();
    let id = store.save_account(&acc).unwrap();
    assert_eq!(store.get_account_device_profile(id).unwrap(), None, "老号初始无档案");

    let mut cfg = RegisterConfig {
        db_path: path.clone(),
        fp_country: Some("US".into()),
        ..Default::default()
    };
    let first = rt().block_on(prepare_account_fingerprint(cfg.clone(), &acc.email));
    let fp = first.fingerprint.clone().expect("老号首次应生成并绑定画像");
    assert!(fp.fingerprint_id.starts_with("fp_"));
    assert_eq!(store.get_account_device_profile(id).unwrap(), Some(fp.clone()));
    assert_eq!(first.user_agent, fp.user_agent);
    assert_eq!(first.accept_language, fp.lang_full);
    assert!(first.emulation_profile().is_some(), "必须按档案档位构造 TLS/HTTP2 emulation");

    // 模拟下一次 OAuth / 测活 / 2FA 换绑 / 邮箱换绑 fresh_web_login：每次都是全新
    // RegisterConfig（无内存 fingerprint、可带不同环境国家），仍必须读回同一档案，
    // 不再消耗随机数重抽设备。
    cfg.fingerprint = None;
    cfg.fp_country = Some("JP".into());
    for _ in 0..6 {
        let again = rt().block_on(prepare_account_fingerprint(cfg.clone(), &acc.email));
        let got = again.fingerprint.as_ref().expect("应恢复持久化画像");
        assert_eq!(got.fingerprint_id, fp.fingerprint_id);
        assert_eq!(got, &fp);
        assert_eq!(again.user_agent, fp.user_agent);
        assert_eq!(again.accept_language, fp.lang_full);
        assert_eq!(again.emulation_profile(), first.emulation_profile());
        assert_eq!(again.fp_country.as_deref(), Some(fp.country_code.as_str()));
    }
    assert_eq!(store.get_account_device_profile(id).unwrap(), Some(fp.clone()));

    // 显式调用方画像优先（调试/复现）；不覆盖持久档案。
    let explicit = DeviceFingerprint::generate_for_country(Some("explicit"), Some("GB"));
    let mut explicit_cfg = cfg.clone();
    explicit_cfg.fingerprint = Some(explicit.clone());
    let resolved = rt().block_on(prepare_account_fingerprint(explicit_cfg, &acc.email));
    assert_eq!(resolved.fingerprint.unwrap().fingerprint_id, explicit.fingerprint_id);
    assert_eq!(store.get_account_device_profile(id).unwrap(), Some(fp.clone()));

    // 显式 UA 覆盖保持旧约定：不启用随机/持久指纹。
    let mut override_cfg = cfg.clone();
    override_cfg.user_agent = "CustomUA/1.0".into();
    let resolved = rt().block_on(prepare_account_fingerprint(override_cfg, &acc.email));
    assert!(resolved.fingerprint.is_none());
    assert_eq!(store.get_account_device_profile(id).unwrap(), Some(fp));
    drop(store);
    let _ = std::fs::remove_file(&path);
}

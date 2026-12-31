//! VM 虚拟浏览器环境与 DeviceFingerprint 同源：高熵 userAgentData 动态真实值、
//! macOS Apple/Metal WebGL；纯离线，不联网。

use kestrel::fingerprint::{DeviceFingerprint, CHROME_VERSIONS};
use kestrel::mint;
use kestrel::token::{parse_brands, Profile, Rng};
use kestrel::value::{new_arr, obj_get, to_string, ObjRef, Value};
use std::rc::Rc;

fn text(s: &str) -> Value { Value::Str(Rc::from(s)) }
fn obj(v: &Value) -> ObjRef {
    match v { Value::Obj(o) => o.clone(), other => panic!("expected object, got {other:?}") }
}
fn make_vm(fp: &DeviceFingerprint) -> kestrel::vm::Vm {
    let profile = Profile::new(&fp.profile_options(), 1_793_036_746_210.0, &mut Rng::constant(0.5));
    if fp.browser_family != "firefox" {
        assert_eq!(profile.chrome_full_version, fp.chrome_full_version);
    }
    assert_eq!(profile.ua_full_version_list, fp.ua_full_version_list);
    mint::new_vm(&profile)
}
fn uad(vm: &kestrel::vm::Vm) -> ObjRef {
    let nav = obj(&obj_get(&vm.window, "navigator").unwrap());
    obj(&obj_get(&nav, "userAgentData").unwrap())
}
fn pairs(v: &Value) -> Vec<(String, String)> {
    match v {
        Value::Arr(a) => a.borrow().iter().map(|item| {
            let o = obj(item);
            (
                to_string(&obj_get(&o, "brand").unwrap()),
                to_string(&obj_get(&o, "version").unwrap()),
            )
        }).collect(),
        other => panic!("expected brand array, got {other:?}"),
    }
}
fn high(vm: &mut kestrel::vm::Vm, hints: &[&str]) -> ObjRef {
    let u = uad(vm);
    let f = obj_get(&u, "getHighEntropyValues").unwrap();
    let args = [Value::Arr(new_arr(hints.iter().map(|h| text(h)).collect()))];
    obj(&vm.call(&f, &args).unwrap())
}
fn gpu(vm: &mut kestrel::vm::Vm, param: i64) -> String {
    let doc = obj(&obj_get(&vm.window, "document").unwrap());
    let el = obj(&obj_get(&doc, "currentScript").unwrap());
    let get_context = obj_get(&el, "getContext").unwrap();
    let gl = obj(&vm.call(&get_context, &[text("webgl")]).unwrap());
    let get_parameter = obj_get(&gl, "getParameter").unwrap();
    to_string(&vm.call(&get_parameter, &[Value::Num(param as f64)]).unwrap())
}

#[test]
fn vm_high_entropy_values_follow_every_active_chrome_fingerprint() {
    let all_hints = ["architecture", "bitness", "fullVersionList", "model", "platformVersion", "uaFullVersion", "wow64"];
    for cv in CHROME_VERSIONS {
        let fp = (0..600)
            .map(|i| DeviceFingerprint::generate_for_country(Some(&format!("vm-dynamic-{}-{i}", cv.ver)), Some("US")))
            .find(|fp| fp.chrome_major == cv.ver)
            .unwrap_or_else(|| panic!("no deterministic fingerprint for {}", cv.ver));
        let mut vm = make_vm(&fp);
        let he = high(&mut vm, &all_hints);
        assert_eq!(to_string(&obj_get(&he, "architecture").unwrap()), fp.ua_arch, "arch {}", cv.ver);
        assert_eq!(to_string(&obj_get(&he, "bitness").unwrap()), fp.ua_bitness);
        assert_eq!(to_string(&obj_get(&he, "platformVersion").unwrap()), fp.ua_platform_version);
        assert_eq!(to_string(&obj_get(&he, "uaFullVersion").unwrap()), fp.chrome_full_version);
        assert_eq!(to_string(&obj_get(&he, "model").unwrap()), "");
        assert!(matches!(obj_get(&he, "wow64"), Some(Value::Bool(false))));
        assert!(matches!(obj_get(&he, "mobile"), Some(Value::Bool(false))));
        let want_platform = if fp.platform == "MacIntel" { "macOS" } else { "Windows" };
        assert_eq!(to_string(&obj_get(&he, "platform").unwrap()), want_platform);
        let want_low: Vec<(String, String)> = fp.ua_brands().into_iter().map(|b| (b.brand, b.version)).collect();
        assert_eq!(pairs(&obj_get(&he, "brands").unwrap()), want_low, "低熵 brands 同源 {}", cv.ver);
        let want_full: Vec<(String, String)> = parse_brands(&fp.ua_full_version_list)
            .into_iter().map(|b| (b.brand, b.version)).collect();
        assert_eq!(pairs(&obj_get(&he, "fullVersionList").unwrap()), want_full, "fullVersionList 真值 {}", cv.ver);
        assert!(want_full.iter().any(|(_, v)| v == &cv.full_ver), "{} 必须带真实构建号", cv.ver);
        assert_ne!(
            to_string(&obj_get(&he, "uaFullVersion").unwrap()),
            "152.0.7977.83",
            "不得回落旧硬编码 152.0.7977.83"
        );
        // 只索取一个 hint：高熵仅返回所索取项 + 必然返回的低熵 brands/mobile/platform。
        let only = high(&mut vm, &["platformVersion"]);
        assert!(obj_get(&only, "platformVersion").is_some());
        assert!(obj_get(&only, "fullVersionList").is_none());
        assert!(obj_get(&only, "architecture").is_none());
        assert!(obj_get(&only, "brands").is_some() && obj_get(&only, "mobile").is_some() && obj_get(&only, "platform").is_some());
        // 直接属性也必须与 getHighEntropyValues 同源对齐（防止直接读取 navigator.userAgentData.architecture 等失配）。
        let uad_direct = uad(&vm);
        assert_eq!(to_string(&obj_get(&uad_direct, "architecture").unwrap()), fp.ua_arch);
        assert_eq!(to_string(&obj_get(&uad_direct, "bitness").unwrap()), fp.ua_bitness);
        assert_eq!(to_string(&obj_get(&uad_direct, "platformVersion").unwrap()), fp.ua_platform_version);
        assert_eq!(pairs(&obj_get(&uad_direct, "fullVersionList").unwrap()), want_full);

        // toJSON 仅低熵可见字段，不含 $he 内部元数据。
        let f = obj_get(&uad(&vm), "toJSON").unwrap();
        let json = obj(&vm.call(&f, &[]).unwrap());
        assert!(obj_get(&json, "brands").is_some() && obj_get(&json, "platform").is_some());
        assert!(obj_get(&json, "$he").is_none());
    }
}

#[test]
fn vm_live_runtime_enables_non_zero_webcrypto_while_default_keeps_oracle_pins() {
    let fp = DeviceFingerprint::generate_for_country(Some("vm-crypto-check"), Some("US"));
    let mut pinned_vm = make_vm(&fp);
    let crypto_pinned = obj(&obj_get(&pinned_vm.window, "crypto").unwrap());
    let uuid_fn = obj_get(&crypto_pinned, "randomUUID").unwrap();
    assert_eq!(
        to_string(&pinned_vm.call(&uuid_fn, &[]).unwrap()),
        "00000000-0000-4000-8000-000000000000"
    );

    let mut live_vm = make_vm(&fp);
    live_vm.enable_live_runtime();
    let crypto_live = obj(&obj_get(&live_vm.window, "crypto").unwrap());
    let live_uuid_fn = obj_get(&crypto_live, "randomUUID").unwrap();
    let u1 = to_string(&live_vm.call(&live_uuid_fn, &[]).unwrap());
    let u2 = to_string(&live_vm.call(&live_uuid_fn, &[]).unwrap());
    assert_ne!(u1, "00000000-0000-4000-8000-000000000000");
    assert_ne!(u1, u2);
    assert_eq!(u1.len(), 36);

    let grv_fn = obj_get(&crypto_live, "getRandomValues").unwrap();
    let buf = Value::Arr(new_arr(vec![Value::Num(0.0); 32]));
    let filled = live_vm.call(&grv_fn, &[buf]).unwrap();
    if let Value::Arr(arr) = filled {
        let non_zero = arr.borrow().iter().filter(|v| !matches!(v, Value::Num(n) if *n == 0.0)).count();
        assert!(non_zero > 0, "live WebCrypto getRandomValues 32 字节不应全为 0");
    } else {
        panic!("expected array from getRandomValues");
    }
}

#[test]
fn macos_vm_reports_arch_consistent_metal_webgl_while_windows_stays_intel_angle() {
    let mac_arm = (0..1000)
        .map(|i| DeviceFingerprint::generate_for_country(Some(&format!("vm-mac-gpu-{i}")), Some("US")))
        .find(|fp| fp.platform == "MacIntel" && fp.ua_arch == "arm")
        .expect("deterministic Apple Silicon macOS fingerprint");
    let mac_x86 = (0..1000)
        .map(|i| DeviceFingerprint::generate_for_country(Some(&format!("vm-mac-x86-gpu-{i}")), Some("US")))
        .find(|fp| fp.platform == "MacIntel" && fp.ua_arch == "x86")
        .expect("deterministic Intel macOS fingerprint");
    let win = (0..500)
        .map(|i| DeviceFingerprint::generate_for_country(Some(&format!("vm-win-gpu-{i}")), Some("US")))
        .find(|fp| fp.platform == "Win32")
        .expect("deterministic Windows fingerprint");
    let mut mac_arm_vm = make_vm(&mac_arm);
    assert!(gpu(&mut mac_arm_vm, 37445).contains("Apple"), "Apple Silicon WebGL vendor 必须 Apple: {}", gpu(&mut mac_arm_vm, 37445));
    let arm_gl = gpu(&mut mac_arm_vm, 37446);
    assert!(arm_gl.contains("Apple") && arm_gl.contains("Metal"), "Apple Silicon WebGL 必须 Apple/Metal: {arm_gl}");
    assert!(!arm_gl.contains("D3D11"), "macOS 不能出现 Windows D3D11: {arm_gl}");
    let mut mac_x86_vm = make_vm(&mac_x86);
    let x86_vendor = gpu(&mut mac_x86_vm, 37445);
    let x86_gl = gpu(&mut mac_x86_vm, 37446);
    assert!(x86_vendor.contains("Intel"), "Intel Mac WebGL vendor 必须 Intel: {x86_vendor}");
    assert!(x86_gl.contains("Intel") && x86_gl.contains("Metal"), "Intel Mac WebGL 必须 Intel Metal: {x86_gl}");
    assert!(!x86_gl.contains("Apple M1") && !x86_gl.contains("D3D11"), "Intel Mac 不得报 Apple M1 或 D3D11: {x86_gl}");
    let mut win_vm = make_vm(&win);
    let win_gl = gpu(&mut win_vm, 37446);
    assert!(win_gl.contains("Intel") && win_gl.contains("D3D11"), "Windows 保持 Intel ANGLE: {win_gl}");
    assert!(!win_gl.contains("Metal"));
}

#[test]
fn firefox_vm_removes_chromium_surfaces_and_exposes_gecko_properties() {
    let win_ff = (0..200)
        .map(|i| DeviceFingerprint::generate_firefox_for_country(Some(&format!("ff-vm-win-{i}")), Some("US")))
        .find(|fp| fp.platform == "Win32")
        .expect("deterministic Windows Firefox fingerprint");
    let mac_ff = (0..200)
        .map(|i| DeviceFingerprint::generate_firefox_for_country(Some(&format!("ff-vm-mac-{i}")), Some("US")))
        .find(|fp| fp.platform == "MacIntel")
        .expect("deterministic macOS Firefox fingerprint");

    let mut win_vm = make_vm(&win_ff);
    let win_nav_val = obj_get(&win_vm.window, "navigator").unwrap();
    let win_nav = obj(&win_nav_val);
    assert!(matches!(win_vm.index(&win_nav_val, &text("userAgentData")).unwrap(), Value::Undef));
    assert!(matches!(win_vm.index(&win_nav_val, &text("deviceMemory")).unwrap(), Value::Undef));
    assert!(matches!(win_vm.index(&win_nav_val, &text("connection")).unwrap(), Value::Undef));
    let win_root = Value::Obj(win_vm.window.clone());
    assert!(matches!(win_vm.index(&win_root, &text("chrome")).unwrap(), Value::Undef));
    assert!(matches!(win_vm.index(&win_root, &text("styleMedia")).unwrap(), Value::Undef));
    assert_eq!(to_string(&obj_get(&win_nav, "vendor").unwrap()), "");
    assert_eq!(to_string(&obj_get(&win_nav, "productSub").unwrap()), "20100101");
    assert_eq!(to_string(&obj_get(&win_nav, "buildID").unwrap()), "20181001000000");
    assert_eq!(to_string(&obj_get(&win_nav, "oscpu").unwrap()), "Windows NT 10.0; Win64; x64");
    assert_eq!(
        gpu(&mut win_vm, 37446),
        "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0), or similar"
    );

    let mut mac_vm = make_vm(&mac_ff);
    let mac_nav = obj(&obj_get(&mac_vm.window, "navigator").unwrap());
    assert_eq!(to_string(&obj_get(&mac_nav, "oscpu").unwrap()), "Intel Mac OS X 10.15");
    assert_eq!(gpu(&mut mac_vm, 37445), "Apple");
    assert_eq!(gpu(&mut mac_vm, 37446), "Apple M1");
}

#[test]
fn vm_live_runtime_web_api_stubs_work_while_default_stays_pinned() {
    let fp = DeviceFingerprint::generate_for_country(Some("vm-webapi-check"), Some("US"));

    // 1) live_entropy == true：增强后的 Web API 桩全部正常。
    let mut live_vm = make_vm(&fp);
    live_vm.enable_live_runtime();

    let math = obj(&obj_get(&live_vm.window, "Math").unwrap());
    let floor_fn = obj_get(&math, "floor").unwrap();
    let to_str_fn = live_vm.index(&floor_fn, &text("toString")).unwrap();
    assert_eq!(
        to_string(&live_vm.call(&to_str_fn, &[]).unwrap()),
        "function () { [native code] }"
    );
    assert!(matches!(live_vm.index(&floor_fn, &text("length")).unwrap(), Value::Num(n) if n == 0.0));

    let object_ctor = obj(&obj_get(&live_vm.window, "Object").unwrap());
    let gopd = obj_get(&object_ctor, "getOwnPropertyDescriptor").unwrap();
    let nav_val = obj_get(&live_vm.window, "navigator").unwrap();
    let desc = obj(&live_vm.call(&gopd, &[nav_val.clone(), text("platform")]).unwrap());
    assert_eq!(to_string(&obj_get(&desc, "value").unwrap()), fp.platform);
    assert!(matches!(obj_get(&desc, "writable"), Some(Value::Bool(true))));
    assert!(matches!(obj_get(&desc, "enumerable"), Some(Value::Bool(true))));
    assert!(matches!(obj_get(&desc, "configurable"), Some(Value::Bool(true))));
    assert!(matches!(live_vm.call(&gopd, &[nav_val, text("$hidden")]).unwrap(), Value::Undef));

    let date_obj = obj(&obj_get(&live_vm.window, "Date").unwrap());
    let date_utc = obj_get(&date_obj, "UTC").unwrap();
    let date_parse = obj_get(&date_obj, "parse").unwrap();
    let ts_2024 = live_vm
        .call(
            &date_utc,
            &[
                Value::Num(2024.0),
                Value::Num(0.0),
                Value::Num(1.0),
                Value::Num(0.0),
                Value::Num(0.0),
                Value::Num(0.0),
                Value::Num(0.0),
            ],
        )
        .unwrap();
    assert!(matches!(ts_2024, Value::Num(n) if (n - 1_704_067_200_000.0).abs() < 1e-6));
    let ts_leap = live_vm
        .call(
            &date_utc,
            &[
                Value::Num(2024.0),
                Value::Num(1.0),
                Value::Num(29.0),
                Value::Num(12.0),
                Value::Num(30.0),
                Value::Num(45.0),
                Value::Num(500.0),
            ],
        )
        .unwrap();
    assert!(matches!(ts_leap, Value::Num(n) if (n - 1_709_209_845_500.0).abs() < 1e-6));
    assert!(matches!(live_vm.call(&date_parse, &[text("2024-01-01")]).unwrap(), Value::Num(n) if (n - 1_704_067_200_000.0).abs() < 1e-6));
    assert!(matches!(live_vm.call(&date_parse, &[text("2024-01-01T00:00:00Z")]).unwrap(), Value::Num(n) if (n - 1_704_067_200_000.0).abs() < 1e-6));
    assert!(matches!(live_vm.call(&date_parse, &[text("invalid")]).unwrap(), Value::Num(n) if n == 0.0));

    let doc = obj(&obj_get(&live_vm.window, "document").unwrap());
    let create_el = obj_get(&doc, "createElement").unwrap();
    let canvas = obj(&live_vm.call(&create_el, &[text("canvas")]).unwrap());
    let to_data_url = obj_get(&canvas, "toDataURL").unwrap();
    assert_eq!(
        to_string(&live_vm.call(&to_data_url, &[]).unwrap()),
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
    );
    let get_ctx = obj_get(&canvas, "getContext").unwrap();
    let ctx2d = obj(&live_vm.call(&get_ctx, &[text("2d")]).unwrap());
    let measure = obj_get(&ctx2d, "measureText").unwrap();
    let m = obj(&live_vm.call(&measure, &[text("hello")]).unwrap());
    assert!(matches!(obj_get(&m, "width"), Some(Value::Num(n)) if (n - 36.0).abs() < 1e-6));
    assert!(matches!(obj_get(&m, "actualBoundingBoxAscent"), Some(Value::Num(n)) if n == 10.0));
    assert!(matches!(obj_get(&m, "actualBoundingBoxDescent"), Some(Value::Num(n)) if n == 3.0));
    let get_img = obj_get(&ctx2d, "getImageData").unwrap();
    let img = obj(&live_vm.call(&get_img, &[Value::Num(0.0), Value::Num(0.0), Value::Num(4.0), Value::Num(3.0)]).unwrap());
    assert!(matches!(obj_get(&img, "width"), Some(Value::Num(n)) if n == 4.0));
    assert!(matches!(obj_get(&img, "height"), Some(Value::Num(n)) if n == 3.0));
    match obj_get(&img, "data") {
        Some(Value::Arr(a)) => assert_eq!(a.borrow().len(), 48),
        other => panic!("expected data array, got {other:?}"),
    }
    let clamped = obj(&live_vm.call(&get_img, &[Value::Num(0.0), Value::Num(0.0), Value::Num(100.0), Value::Num(0.0)]).unwrap());
    assert!(matches!(obj_get(&clamped, "width"), Some(Value::Num(n)) if n == 32.0));
    assert!(matches!(obj_get(&clamped, "height"), Some(Value::Num(n)) if n == 1.0));

    let match_media = obj_get(&live_vm.window, "matchMedia").unwrap();
    for query in ["(pointer: fine)", "(hover: hover)", "(prefers-color-scheme: light)"] {
        let mq = obj(&live_vm.call(&match_media, &[text(query)]).unwrap());
        assert!(matches!(obj_get(&mq, "matches"), Some(Value::Bool(true))), "query={query}");
        assert!(obj_get(&mq, "addListener").unwrap().is_callable());
        assert!(obj_get(&mq, "removeListener").unwrap().is_callable());
        assert!(obj_get(&mq, "addEventListener").unwrap().is_callable());
        assert!(obj_get(&mq, "removeEventListener").unwrap().is_callable());
    }
    let dark_mq = obj(&live_vm.call(&match_media, &[text("(prefers-color-scheme: dark)")]).unwrap());
    assert!(matches!(obj_get(&dark_mq, "matches"), Some(Value::Bool(false))));

    // 2) live_entropy == false：保持与 so_check oracle 完全一致的旧桩返回值。
    let mut pinned_vm = make_vm(&fp);
    let p_doc = obj(&obj_get(&pinned_vm.window, "document").unwrap());
    let p_canvas = obj(&pinned_vm.call(&obj_get(&p_doc, "createElement").unwrap(), &[text("canvas")]).unwrap());
    assert_eq!(
        to_string(&pinned_vm.call(&obj_get(&p_canvas, "toDataURL").unwrap(), &[]).unwrap()),
        "data:image/png;base64,"
    );
    let p_ctx = obj(&pinned_vm.call(&obj_get(&p_canvas, "getContext").unwrap(), &[text("2d")]).unwrap());
    let p_m = obj(&pinned_vm.call(&obj_get(&p_ctx, "measureText").unwrap(), &[text("hello")]).unwrap());
    assert!(matches!(obj_get(&p_m, "width"), Some(Value::Num(n)) if n == 0.0));
    let p_img = obj(&pinned_vm.call(&obj_get(&p_ctx, "getImageData").unwrap(), &[Value::Num(0.0), Value::Num(0.0), Value::Num(4.0), Value::Num(3.0)]).unwrap());
    match obj_get(&p_img, "data") {
        Some(Value::Arr(a)) => assert_eq!(a.borrow().len(), 0),
        other => panic!("expected empty data array, got {other:?}"),
    }
    let p_date = obj(&obj_get(&pinned_vm.window, "Date").unwrap());
    assert!(matches!(pinned_vm.call(&obj_get(&p_date, "UTC").unwrap(), &[Value::Num(2024.0), Value::Num(0.0), Value::Num(1.0)]).unwrap(), Value::Num(n) if n == 0.0));
    assert!(matches!(pinned_vm.call(&obj_get(&p_date, "parse").unwrap(), &[text("2024-01-01")]).unwrap(), Value::Num(n) if n == 0.0));
    let p_mq = obj(&pinned_vm.call(&obj_get(&pinned_vm.window, "matchMedia").unwrap(), &[text("(pointer: fine)")]).unwrap());
    assert!(matches!(obj_get(&p_mq, "matches"), Some(Value::Bool(false))));
}

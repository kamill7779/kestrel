//! 资格检测离线回归：对齐 Go backend 单次 accounts/check 判定（Team/Plus/Go + 多 workspace 付费优先）、
//! 过期 token 预检与回退、支付证据解析（含 Stripe billing_cycle_anchor 兜底）与 SQLite 同步落库。

use base64::Engine as _;
use kestrel::fingerprint::DeviceFingerprint;
use kestrel::flow::qualification::*;
use kestrel::flow::store::{Account, PhoneBinding, Store};
use kestrel::flow::RegisterConfig;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn check_body(plan: &str, promo_plus: bool, active: bool) -> Value {
    let mut promos = serde_json::Map::new();
    if promo_plus {
        promos.insert("plus".into(), json!({
            "id": "plus-1-month-free",
            "metadata": {"title":"Plus 1个月免费","discount":{"percentage":100},"duration":{"num_periods":1,"period":"month"}}
        }));
    }
    json!({
        "accounts": {
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa": {
                "account": {"account_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","plan_type":plan,"structure":"personal"},
                "entitlement": {"subscription_plan": if plan=="free" {"chatgptfreeplan"} else {"chatgptplusplan"},"has_active_subscription":active},
                "eligible_promo_campaigns": Value::Object(promos),
                "eligible_offers": {"offers":[{"id":"offer-x"}]}
            }
        }
    })
}

fn from_check(c: AccountsCheck) -> PromotionResult {
    PromotionResult {
        ok: true,
        status_code: 200,
        current_plan_type: c.current_plan_type,
        subscription_plan: c.subscription_plan,
        has_active_subscription: c.has_active_subscription,
        is_active_subscription_gratis: c.is_active_subscription_gratis,
        personal_account_id: c.personal_account_id,
        plus_trial_hint: c.plus_trial_hint,
        plus_trial_eligible: c.plus_trial_hint,
        plus_trial_campaign_id: c.plus_trial_campaign_id,
        plus_trial_title: c.plus_trial_title,
        plus_trial_summary: c.plus_trial_summary,
        plus_trial_promotion_type_label: c.plus_trial_promotion_type_label,
        plus_trial_discount_percentage: c.plus_trial_discount_percentage,
        plus_trial_duration_num_periods: c.plus_trial_duration_num_periods,
        plus_trial_duration_period: c.plus_trial_duration_period,
        team_trial_eligible: c.team_trial_eligible,
        team_trial_campaign_id: c.team_trial_campaign_id,
        go_trial_eligible: c.go_trial_eligible,
        go_trial_campaign_id: c.go_trial_campaign_id,
        go_trial_title: c.go_trial_title,
        go_trial_summary: c.go_trial_summary,
        go_trial_promotion_type_label: c.go_trial_promotion_type_label,
        go_trial_discount_percentage: c.go_trial_discount_percentage,
        go_trial_duration_num_periods: c.go_trial_duration_num_periods,
        go_trial_duration_period: c.go_trial_duration_period,
        trial_campaign_id: c.trial_campaign_id,
        eligible_campaign_ids: c.eligible_campaign_ids,
        eligible_promo_campaigns: c.eligible_promo_campaigns,
        eligible_offer_ids: c.eligible_offer_ids,
        ..Default::default()
    }
}

fn synthetic_jwt(payload: Value) -> String {
    let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
    format!("{hdr}.{body}.sig")
}

#[test]
fn accounts_check_directly_determines_team_plus_and_go_trials() {
    // 1. Plus 1 个月免费：直接由 accounts/check 判定为可试用（不再依赖 check_coupon）。
    let plus = finish_promotion(from_check(parse_accounts_check(
        &check_body("free", true, false),
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    )));
    assert!(plus.plus_trial_eligible && !plus.team_trial_eligible && !plus.go_trial_eligible);
    assert_eq!(plus.plus_trial_campaign_id, "plus-1-month-free");
    assert_eq!(plus.trial_campaign_id, "plus-1-month-free");
    assert_eq!(plus.eligible_campaign_ids, vec!["plus-1-month-free"]);
    assert_eq!(plus.trial_eligibility, "eligible");
    assert_eq!(plus.promotion_state, PROMO_TRIAL_ELIGIBLE);
    assert!(plus.promotion_label.contains("可试用Plus") && plus.promotion_label.contains("-100%"));

    // 2. Team + Plus 同存：Team 优先级高于 Plus，并保留全部 campaign IDs。
    let team_and_plus_body = json!({
        "accounts": {
            "default": {
                "account": {"plan_type": "free"},
                "eligible_promo_campaigns": {
                    "plus": {"id": "plus-1-month-free", "metadata": {"discount": {"percentage": 100}, "duration": {"num_periods": 1, "period": "month"}}},
                    "team": {"id": "team-1-month-free"}
                }
            }
        }
    });
    let team_plus = finish_promotion(from_check(parse_accounts_check(&team_and_plus_body, "")));
    assert!(team_plus.team_trial_eligible && team_plus.plus_trial_eligible);
    assert_eq!(team_plus.trial_campaign_id, "team-1-month-free");
    assert_eq!(team_plus.team_trial_state, "eligible");
    assert!(team_plus.eligible_campaign_ids.contains(&"team-1-month-free".to_string()));
    assert!(team_plus.eligible_campaign_ids.contains(&"plus-1-month-free".to_string()));
    assert_eq!(team_plus.promotion_state, PROMO_TRIAL_ELIGIBLE);
    assert!(team_plus.promotion_label.contains("可试用Team(5席)") && team_plus.promotion_label.contains("可试用Plus"));

    // 3. key-only Team 活动：非 plus-1-month-free 不进资格号池，但保留可读标签与 team_trial_eligible 证据。
    let key_team = finish_promotion(from_check(parse_accounts_check(
        &json!({"accounts":{"default":{"account":{"plan_type":"free"},"eligible_promo_campaigns":{"team-1-month-free":{"metadata":{"title":"Team Promo"}}}}}}),
        "",
    )));
    assert!(key_team.team_trial_eligible && !key_team.plus_trial_eligible);
    assert_eq!(key_team.trial_campaign_id, "team-1-month-free");
    assert_eq!(key_team.eligible_campaign_ids, vec!["team-1-month-free"]);
    assert_eq!(key_team.trial_eligibility, "ineligible");
    assert_eq!(key_team.promotion_state, PROMO_FREE);
    assert_eq!(key_team.promotion_label, "可试用Team(5席)");

    // 4. Go 活动与 50% 折扣 Plus 均不进资格号池（仅 plus-1-month-free 可入池），但保留中文标签与 campaign IDs。
    let go_free = finish_promotion(from_check(parse_accounts_check(
        &json!({"accounts":{"default":{"account":{"plan_type":"free"},"eligible_promo_campaigns":{"go":{"id":"go-1-month-free","metadata":{"title":"Try ChatGPT Go","discount":{"percentage":100},"duration":{"num_periods":1,"period":"month"}}}}}}}),
        "",
    )));
    assert!(go_free.go_trial_eligible && !go_free.plus_trial_eligible && !go_free.team_trial_eligible);
    assert_eq!(go_free.go_trial_campaign_id, "go-1-month-free");
    assert_eq!(go_free.trial_campaign_id, "go-1-month-free");
    assert_eq!(go_free.trial_eligibility, "ineligible");
    assert_eq!(go_free.promotion_state, PROMO_FREE);
    assert!(go_free.promotion_label.contains("可试用Go") && go_free.promotion_label.contains("-100%"));

    let go_key_only = finish_promotion(from_check(parse_accounts_check(
        &json!({"accounts":{"default":{"account":{"plan_type":"free"},"eligible_promo_campaigns":{"go-2-months-50-pct-off":true}}}}),
        "",
    )));
    assert!(go_key_only.go_trial_eligible && !go_key_only.plus_trial_eligible);
    assert_eq!(go_key_only.go_trial_campaign_id, "go-2-months-50-pct-off");
    assert_eq!(go_key_only.eligible_campaign_ids, vec!["go-2-months-50-pct-off"]);
    assert_eq!(go_key_only.promotion_state, PROMO_FREE);

    let plus_50_and_go = finish_promotion(from_check(parse_accounts_check(
        &json!({"accounts":{"default":{"account":{"plan_type":"free"},"eligible_promo_campaigns":{"plus":{"id":"plus-1-month-50-pct-off","metadata":{"discount":{"percentage":50},"duration":{"num_periods":1,"period":"month"}}},"go":{"id":"go-1-month-free"}}}}}),
        "",
    )));
    assert!(!plus_50_and_go.plus_trial_eligible && plus_50_and_go.plus_trial_hint && plus_50_and_go.go_trial_eligible);
    assert_eq!(plus_50_and_go.trial_campaign_id, "plus-1-month-50-pct-off", "Plus 优先级高于 Go");
    assert_eq!(plus_50_and_go.promotion_state, PROMO_FREE, "半价 Plus 不得进入资格号池");
    assert_eq!(plus_50_and_go.trial_eligibility, "ineligible");
    assert!(plus_50_and_go.promotion_label.contains("可试用Plus·-50%·×1month"), "保留原标签便于辨识");
    assert!(plus_50_and_go.promotion_label.contains("可试用Go"));
    assert!(plus_50_and_go.eligible_campaign_ids.contains(&"plus-1-month-50-pct-off".to_string()));
    assert!(plus_50_and_go.eligible_campaign_ids.contains(&"go-1-month-free".to_string()));

    // 5. Free 无任何活动 → ineligible / Free·无优惠。
    let free_none = finish_promotion(from_check(parse_accounts_check(
        &check_body("free", false, false),
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    )));
    assert!(!free_none.plus_trial_eligible && !free_none.team_trial_eligible && !free_none.go_trial_eligible);
    assert_eq!(free_none.trial_eligibility, "ineligible");
    assert_eq!(free_none.promotion_state, PROMO_FREE);
    assert_eq!(free_none.promotion_label, "Free·无优惠");
}

#[test]
fn paid_workspace_takes_precedence_over_claimed_free_workspace() {
    // 对齐 Go TestPaidWorkspaceTakesPrecedenceOverClaimedFree：
    // claimed=personal 为 free 且带 plus 活动，但同号挂靠 chatgptteamplan 空间 → 整号判 team/subscribed。
    let body = json!({
        "accounts": {
            "default": {"account": {"plan_type": "free"}},
            "personal": {
                "account": {"plan_type": "free", "structure": "personal"},
                "eligible_promo_campaigns": {"plus": {"id": "plus-1-month-free"}}
            },
            "paid": {
                "entitlement": {"subscription_plan": "chatgptteamplan"}
            }
        }
    });
    let parsed = parse_accounts_check_with_token_plan(&body, "personal", "free");
    assert!(parsed.ok);
    assert_eq!(parsed.current_plan_type, "team");
    assert!(!parsed.plus_trial_hint && !parsed.team_trial_eligible && !parsed.go_trial_eligible);
    assert!(parsed.trial_campaign_id.is_empty() && parsed.eligible_campaign_ids.is_empty());

    let out = finish_promotion(from_check(parsed));
    assert_eq!(out.promotion_state, PROMO_SUBSCRIBED);
    assert_eq!(out.promotion_label, "已订阅·Team");
    assert_eq!(out.trial_eligibility, "unknown");
    assert!(!out.plus_trial_eligible && !out.team_trial_eligible && !out.go_trial_eligible);

    // 实时 accounts/check 返回明确 free 时，不应被陈旧 JWT 中的 plus 覆盖；
    // 仅当响应未携带任何套餐字段时才回退 JWT token_plan。
    let live_free = parse_accounts_check_with_token_plan(&check_body("free", true, false), "", "plus");
    assert_eq!(live_free.current_plan_type, "free");
    assert!(live_free.plus_trial_hint);
    let missing_plan = parse_accounts_check_with_token_plan(
        &json!({"accounts":{"default":{"account":{"id":"default"}}}}),
        "",
        "plus",
    );
    assert_eq!(missing_plan.current_plan_type, "plus");
    assert!(!missing_plan.plus_trial_hint);
}

#[test]
fn probe_promotion_calls_only_accounts_check_without_origin_and_handles_cf_and_expired_jwt() {
    let now = 1_900_000_000i64;
    let db_path = std::env::temp_dir().join(format!("sentinel-promo-loop-{}.db", uuid::Uuid::new_v4()));
    let mut cfg = RegisterConfig {
        db_path: db_path.clone(),
        fingerprint: Some(DeviceFingerprint::generate_for_country(Some("promo-loop"), Some("US"))),
        ..RegisterConfig::default()
    };
    cfg.proxy = None;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // 1. 过期 JWT 在本地直接拦下（0 次网络请求）。
    let expired_jwt = synthetic_jwt(json!({
        "exp": now + 10,
        "https://api.openai.com/auth": {"chatgpt_account_id": "acc-1", "chatgpt_plan_type": "free"}
    }));
    let expired_res = rt.block_on(probe_promotion_at(&cfg, 1, &expired_jwt, "http://127.0.0.1:1", now));
    assert!(!expired_res.ok);
    assert_eq!(expired_res.error, "token_expired");
    assert_eq!(expired_res.promotion_state, PROMO_AUTH_INVALID);

    // 2. 正常请求：仅发 1 次 GET /backend-api/accounts/check/v4-2023-04-27，不发 Origin，不发 check_coupon。
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 { break; }
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") { break; }
            }
            let text = String::from_utf8_lossy(&raw).into_owned();
            seen.push(text);
            let reply = if idx == 0 {
                let body = r#"{"accounts":{"default":{"account":{"plan_type":"free"},"eligible_promo_campaigns":{"go":{"id":"go-1-month-free","metadata":{"discount":{"percentage":100},"duration":{"num_periods":1,"period":"month"}}}}}}}"#;
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
            } else {
                let body = "<html><title>Just a moment...</title>Cloudflare</html>";
                format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\ncf-mitigated: challenge\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
            };
            let _ = stream.write_all(reply.as_bytes());
        }
        seen
    });

    let fresh_jwt = synthetic_jwt(json!({
        "exp": now + 3600,
        "https://api.openai.com/auth": {"chatgpt_account_id": "acc-1", "chatgpt_plan_type": "free"}
    }));
    let origin = format!("http://{addr}");
    let ok_res = rt.block_on(probe_promotion_at(&cfg, 1, &fresh_jwt, &origin, now));
    assert!(ok_res.ok && ok_res.go_trial_eligible && !ok_res.plus_trial_eligible);
    assert_eq!(ok_res.trial_eligibility, "ineligible");
    assert_eq!(ok_res.promotion_state, PROMO_FREE);
    assert!(ok_res.promotion_label.contains("可试用Go") && ok_res.promotion_label.contains("-100%"));
    assert_eq!(ok_res.go_trial_campaign_id, "go-1-month-free");

    // 3. Cloudflare 403 HTML 挑战不得误判为 auth_invalid，必须归类为 probe_failed / health_network_challenge。
    let cf_res = rt.block_on(probe_promotion_at(&cfg, 1, &fresh_jwt, &origin, now));
    assert!(!cf_res.ok);
    assert_eq!(cf_res.error, "health_network_challenge");
    assert_eq!(cf_res.promotion_state, PROMO_PROBE_FAILED);

    let seen = server.join().unwrap();
    assert_eq!(seen.len(), 2, "两次探测各仅发 1 次 accounts/check，绝不额外请求 check_coupon");
    for req in &seen {
        let head = req.split("\r\n\r\n").next().unwrap_or("");
        let first = head.lines().next().unwrap_or("");
        assert!(first.starts_with("GET /backend-api/accounts/check/v4-2023-04-27?timezone_offset_min="), "unexpected req: {first}");
        assert!(!head.to_ascii_lowercase().contains("\r\norigin:"), "GET accounts/check 不应带 Origin: {head}");
    }
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn token_for_account_falls_back_to_fresh_web_token_when_oauth_token_expired() {
    let now = 1_900_000_000i64;
    let expired_oauth = synthetic_jwt(json!({"exp": now - 60}));
    let fresh_web = synthetic_jwt(json!({"exp": now + 3600}));
    let fresh_oauth = synthetic_jwt(json!({"exp": now + 7200}));
    let expired_web = synthetic_jwt(json!({"exp": now - 10}));

    let mut acc = Account { access_token: fresh_web.clone(), ..Default::default() };
    let mut binding = PhoneBinding { oauth_access_token: expired_oauth.clone(), ..Default::default() };

    assert_eq!(token_for_account_at(&acc, Some(&binding), now), fresh_web, "OAuth AT 过期时必须回退未过期的 Web AT");

    binding.oauth_access_token = fresh_oauth.clone();
    assert_eq!(token_for_account_at(&acc, Some(&binding), now), fresh_oauth, "OAuth AT 未过期时优先使用 OAuth AT");

    binding.oauth_access_token = expired_oauth.clone();
    acc.access_token = expired_web;
    assert_eq!(token_for_account_at(&acc, Some(&binding), now), expired_oauth, "两者都过期时仍返回非空 token 交由上层判 token_expired");

    // 两者均未过期但 Web AT 签发时间更新（例如刚刷新网页 AT 救活 401 失效的旧 OAuth AT）时优先新 Web AT。
    let older_oauth = synthetic_jwt(json!({"iat": now - 600, "exp": now + 7200}));
    let newer_web = synthetic_jwt(json!({"iat": now - 10, "exp": now + 7800}));
    binding.oauth_access_token = older_oauth;
    acc.access_token = newer_web.clone();
    assert_eq!(token_for_account_at(&acc, Some(&binding), now), newer_web, "签发时间更新的新鲜 Web AT 应优先于旧 OAuth AT");
}

#[test]
fn coupon_state_and_redemption_are_parsed_conservatively() {
    let eligible = parse_coupon_check(
        &json!({"coupon":TEAM_CAMPAIGN_ID,"state":"eligible","redemption":{"redeemed":false,"expires_at":"2027-01-01T00:00:00Z"}}),
        TEAM_CAMPAIGN_ID,
    );
    assert!(eligible.ok && eligible.coupon_trial_eligible && eligible.coupon_redeemed_at.is_empty());
    assert_eq!(eligible.coupon_expires_at, "2027-01-01T00:00:00Z");
    for state in ["not_eligible", "ineligible", "redeemed", ""] {
        let c = parse_coupon_check(&json!({"coupon":PLUS_CAMPAIGN_ID,"state":state}), PLUS_CAMPAIGN_ID);
        assert!(!c.coupon_trial_eligible, "state={state} 不得当作肯定答复");
    }
    let redeemed = parse_coupon_check(
        &json!({"coupon":PLUS_CAMPAIGN_ID,"state":"eligible","redemption":{"redeemed":true,"user_redeemed_at":"2026-12-01"}}),
        PLUS_CAMPAIGN_ID,
    );
    assert!(redeemed.coupon_trial_eligible && redeemed.coupon_redeemed);
    assert_eq!(redeemed.coupon_redeemed_at, "2026-12-01");
}

#[test]
fn malformed_upstream_and_probe_failures_remain_non_eligible() {
    let empty = parse_accounts_check(&json!({}), "");
    assert!(!empty.ok && empty.error == "accounts_check_missing_accounts");
    let missing = parse_accounts_check(&json!({"accounts":{"somebody-else":{"account":{"plan_type":"free"}}}}), "requested-id");
    assert!(missing.ok, "无 structure 时回退首个条目");
    let invalid = parse_accounts_check(&json!({"accounts":[]}), "");
    assert!(!invalid.ok);
    let auth = finish_promotion(PromotionResult { error: "token_invalid".into(), ..Default::default() });
    assert_eq!(auth.promotion_state, PROMO_AUTH_INVALID);
    assert!(!auth.plus_trial_eligible && !auth.team_trial_eligible && !auth.go_trial_eligible);
    assert_eq!(auth.promotion_label, "AT失效");
    let failed = finish_promotion(PromotionResult { error: "http_502".into(), ..Default::default() });
    assert_eq!(failed.promotion_state, PROMO_PROBE_FAILED);
    assert_eq!(failed.promotion_label, "检测失败");
}

#[test]
fn personal_account_id_selection_is_strict_about_structure() {
    use serde_json::Map;
    let mut accounts = Map::new();
    accounts.insert("11111111-1111-1111-1111-111111111111".into(), json!({"account":{"id":"11111111-1111-1111-1111-111111111111","structure":"workspace"}}));
    accounts.insert("22222222-2222-2222-2222-222222222222".into(), json!({"account":{"account_id":"22222222-2222-2222-2222-222222222222","structure":"personal"}}));
    accounts.insert("default".into(), json!({"account":{"id":"default","structure":"personal"}}));
    assert_eq!(extract_personal_account_id(&accounts,"fallback"), "22222222-2222-2222-2222-222222222222");
    accounts.retain(|k,_| k == "11111111-1111-1111-1111-111111111111");
    assert_eq!(extract_personal_account_id(&accounts,"fallback"), "", "只有workspace时不得误用为Team个人账号");
    let mut no_structure = Map::new();
    no_structure.insert("default".into(), json!({"account":{"id":"default"}}));
    assert_eq!(extract_personal_account_id(&no_structure,"fallback-uuid"), "fallback-uuid");
}

#[test]
fn stripe_payable_amount_prefers_authoritative_due_and_supports_billing_cycle_anchor_zero_fallback() {
    assert_eq!(extract_payable_amount(&json!({"total_summary":{"due":0},"total":{"total":2300,"taxInclusive":110}})), Some(0));
    assert_eq!(extract_payable_amount(&json!({"invoice":{"amount_due":"1,234"},"amount_total":9})), Some(1234));
    assert_eq!(extract_payable_amount(&json!({"data":{"session":{"total":{"due":0}}}})), Some(0));
    assert_eq!(extract_payable_amount(&json!({"total":{"total":1800,"taxInclusive":50}})), Some(1800), "税额不是应付金额");
    assert_eq!(extract_payable_amount(&json!({"amount_due":{"amount":250}})), Some(250));
    // 对齐 Go checkout.go:169-178：缺 total_summary.due 且 billing_cycle_anchor 为真、无 proration → 0 元首期（优先于续费 amount_due）。
    assert_eq!(
        extract_payable_amount(&json!({"invoice":{"billing_cycle_anchor":1735689600,"has_prorations":false,"amount_due":2000}})),
        Some(0)
    );
    assert_eq!(
        extract_payable_amount(&json!({"invoice":{"billing_cycle_anchor":1735689600,"has_prorations":true}})),
        None,
        "存在 proration 且无显式金额时不能假设 0 元"
    );
    assert_eq!(
        extract_payable_amount(&json!({"total_summary":{"due":2000},"invoice":{"billing_cycle_anchor":1735689600,"has_prorations":false}})),
        Some(2000),
        "显式 total_summary.due 始终优先于 billing_cycle_anchor 兜底"
    );
    assert_eq!(extract_payable_amount(&json!({"no_amount":true})), None, "读不到金额时必须是 unknown，不能假设 0 元");
    assert_eq!(stripe_offer_state(Some(0)), "zero_due");
    assert_eq!(stripe_offer_state(Some(100)), "nonzero_due");
    assert_eq!(stripe_offer_state(None), "unknown_amount");
}

#[test]
fn stripe_currency_and_visible_payment_methods_are_extracted() {
    let payload = json!({
        "total_summary":{"due":0},"currency":"usd",
        "ordered_payment_method_types":["grabpay","card"],
        "payment_method_types":[{"type":"card"},"link"],
        "custom_payment_methods":[{"id":"gopay"}],
        "nested":{"payment_method_specs":[{"type":"direct_card"},{"type":"paypal"}]}
    });
    assert_eq!(extract_stripe_currency(&payload), "USD");
    let std = collect_stripe_methods(&payload, &["payment_method_types","payment_method_specs"]);
    assert_eq!(std, vec!["card","link","paypal"], "direct_card 规范化为 card；link不替代card证据");
    let ordered = collect_stripe_methods(&payload, &["ordered_payment_method_types"]);
    assert_eq!(ordered, vec!["grabpay","card"]);
    let custom = collect_stripe_methods(&payload, &["custom_payment_methods","customPaymentMethods"]);
    assert_eq!(custom, vec!["gopay"]);
    assert_eq!(extract_stripe_currency(&json!({"currency":"dollars"})), "");
    assert!(collect_stripe_methods(&json!({"payment_method_types":[]}), &["payment_method_types"]).is_empty());
}

/// 结构按 2026-12-20 真机 `oaics_` 自定义 Checkout 响应裁剪（值已替换，不含任何真实凭据）。
fn oaics_custom_checkout_body(total_minor: i64, discount_minor: i64) -> Value {
    json!({
        "billing_details": {"country":"US","currency":"USD"},
        "checkout_session_id": "oaics_0000000000000000000000000000",
        "checkout_state": {
            "canConfirm": false,
            "currency": "usd",
            "lineItems": [{
                "productId": "prod_TEST", "quantity": 1,
                "recurring": {"interval":"month"},
                "discount": null,
                "subtotal": {"amount": null, "minorUnitsAmount": total_minor + discount_minor}
            }],
            "total": {
                "appliedBalance": {"amount": null, "minorUnitsAmount": 0},
                "discount": {"amount": null, "minorUnitsAmount": discount_minor},
                "subtotal": {"amount": null, "minorUnitsAmount": total_minor + discount_minor},
                "taxInclusive": {"amount": null, "minorUnitsAmount": 0},
                "total": {"amount": null, "minorUnitsAmount": total_minor}
            }
        },
        "payment_method_types": ["link","card","paypal"],
        "payment_status": "unpaid",
        "status": "open"
    })
}

#[test]
fn oaics_custom_checkout_amount_uses_minor_units_amount_when_amount_is_null() {
    assert_eq!(extract_payable_amount(&oaics_custom_checkout_body(0, 2000)), Some(0));
    assert_eq!(extract_payable_amount(&oaics_custom_checkout_body(2000, 0)), Some(2000));
    assert_eq!(extract_stripe_currency(&oaics_custom_checkout_body(2000, 0)), "USD");
    let methods = collect_stripe_methods(&oaics_custom_checkout_body(2000, 0), &["payment_method_types","payment_method_specs"]);
    assert!(methods.contains(&"card".to_string()));
    let mut missing = oaics_custom_checkout_body(2000, 0);
    missing["checkout_state"]["total"]["total"] = json!({"amount": null});
    missing["checkout_state"]["lineItems"] = json!([]);
    assert_eq!(extract_payable_amount(&missing), None);
}

#[test]
fn market_currency_table_and_browser_profiles_cover_supported_regions() {
    for (cc, cur) in [("US","USD"),("PH","PHP"),("JP","JPY"),("GB","GBP"),("DE","EUR"),("IE","EUR"),("CH","CHF"),("NZ","NZD"),("ZA","ZAR"),("IN","INR")] {
        assert_eq!(market_currency(cc), Some(cur));
    }
    assert_eq!(market_currency("us"), Some("USD"));
    assert_eq!(market_currency("XX"), None);
    let _ = browser_profile("JP");
}

#[test]
fn qualification_results_persist_in_v11_columns_sync_plan_trial_and_preserve_on_failure() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("sentinel-qual-{}.db", uuid::Uuid::new_v4()));
    let store = Store::open(&path).unwrap();
    store.init().unwrap();
    assert_eq!(store.schema_version().unwrap(), 20);
    let id = store.save_account(&Account {
        email: "probe@example.test".into(),
        password: "p".into(),
        access_token: "secret-at".into(),
        totp_secret: "".into(),
        cookies: "".into(),
        status: "registered".into(),
        ..Default::default()
    }).unwrap();

    let mut promo = finish_promotion(from_check(parse_accounts_check(
        &check_body("free", true, false),
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    )));
    promo.checked_at = 1_900_000_001;
    store.save_promotion_result(id, &promo).unwrap();

    // 验证 accounts.plan_type 与 accounts.trial_eligibility 已同步刷新（对齐 Go trialprobe/store.go）。
    let page = store.list_accounts_page(None, None, None, None, None, false, None, Some("probe@example.test"), 10, 0).unwrap();
    assert_eq!(page.items[0].plan_type, "free");
    assert_eq!(page.items[0].trial_eligibility, "eligible");

    let pay = PaymentResult {
        requested: true,
        ok: true,
        state: PAYMENT_ELIGIBLE.into(),
        label: payment_decision_label(PAYMENT_ELIGIBLE, "payment_method_available", "卡支付", "stripe", false),
        checkout_kind: "stripe".into(),
        conclusive: true,
        payment_method: "direct_card".into(),
        eligible_methods: vec!["direct_card".into()],
        country: "US".into(),
        country_source: "explicit".into(),
        currency: "USD".into(),
        amount_minor: Some(0),
        checked_at: 1_900_000_002,
        methods: vec![PaymentRow {
            payment_method: "direct_card".into(),
            state: PAYMENT_ELIGIBLE.into(),
            eligible: Some(true),
            amount_minor: Some(0),
            currency: "USD".into(),
            offer_state: "zero_due".into(),
            payment_method_types: vec!["card".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    store.save_payment_result(id, &pay).unwrap();

    let snap = store.get_qualification_snapshot(id).unwrap().unwrap();
    assert_eq!(snap["email"], "probe@example.test");
    assert_eq!(snap["plus_trial_eligible"], true);
    assert_eq!(snap["team_trial_eligible"], false);
    assert_eq!(snap["team_trial_state"], "ineligible");
    assert_eq!(snap["promotion_state"], PROMO_TRIAL_ELIGIBLE);
    assert_eq!(snap["promotion_checked_at"], 1_900_000_001);
    assert_eq!(snap["payment_qualification_state"], PAYMENT_ELIGIBLE);
    assert_eq!(snap["payment_qualification_label"], "可用·卡支付（Stripe）");
    assert_eq!(snap["payment_checked_at"], 1_900_000_002);
    assert_eq!(snap["raw_json"]["promotion"]["trial_eligibility"], "eligible");
    assert_eq!(snap["raw_json"]["promotion"]["trial_campaign_id"], "plus-1-month-free");
    assert_eq!(snap["raw_json"]["payment"]["amount_minor"], 0);
    assert_eq!(snap["raw_json"]["payment"]["methods"][0]["payment_method_types"][0], "card");
    assert!(!snap.to_string().contains("secret-at"), "资格快照不应泄露AT");

    // 探测失败时不应抹掉历史已确认的 plan_type / trial_eligibility。
    let mut failed = finish_promotion(PromotionResult { ok: false, error: "http_502".into(), checked_at: 1_900_000_009, ..Default::default() });
    failed.checked_at = 1_900_000_009;
    store.save_promotion_result(id, &failed).unwrap();
    let page2 = store.list_accounts_page(None, None, None, None, None, false, None, Some("probe@example.test"), 10, 0).unwrap();
    assert_eq!(page2.items[0].plan_type, "free");
    assert_eq!(page2.items[0].trial_eligibility, "eligible", "失败探测不得覆写历史 trial_eligibility");

    drop(store);
    for suffix in ["", "-wal", "-shm"] { let _ = std::fs::remove_file(format!("{}{}", path.display(), suffix)); }
}

#[test]
fn payment_badge_text_follows_decision_not_method_visibility() {
    assert_eq!(payment_decision_label(PAYMENT_INELIGIBLE, "nonzero_offer", "卡支付", "oaics", false), "无0元优惠");
    assert_eq!(payment_decision_label(PAYMENT_INELIGIBLE, "checkout_currency_mismatch", "卡支付", "oaics", false), "币种不符");
    assert_eq!(payment_decision_label(PAYMENT_INELIGIBLE, "checkout_country_mismatch", "卡支付", "", false), "无可用方式·地区不符");
    assert_eq!(payment_decision_label(PAYMENT_INELIGIBLE, "payment_method_unavailable", "卡支付", "stripe", false), "无可用方式");
    assert_eq!(payment_decision_label(PAYMENT_ELIGIBLE, "payment_method_available", "卡支付", "oaics", false), "可用·卡支付（自定义）");
    assert_eq!(payment_decision_label(PAYMENT_ELIGIBLE, "payment_method_available", "卡支付", "stripe", false), "可用·卡支付（Stripe）");
    assert_eq!(payment_decision_label(PAYMENT_AUTH_INVALID, "checkout_unauthorized", "卡支付", "", false), "AT失效");
    assert_eq!(payment_decision_label(PAYMENT_PROBE_FAILED, "checkout_risk_blocked", "卡支付", "", true), "风控拦截");
    assert_eq!(payment_decision_label(PAYMENT_PROBE_FAILED, "stripe_init_failed", "卡支付", "", false), "检测失败");
    assert_eq!(payment_decision_label(PAYMENT_UNKNOWN, "checkout_amount_unknown", "卡支付", "", false), "未确定");
}

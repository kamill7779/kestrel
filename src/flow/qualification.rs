//! 资格检测：优惠/试用资格（Team / Plus / Go）与支付资格只读探测。
//!
//! 优惠判定对齐 Go backend（`internal/accounts/trialprobe` + `health/payload.go`）：
//!   * 单次 `GET /backend-api/accounts/check/v4-2023-04-27` 直接判定套餐与试用资格
//!     （不再额外请求 `promo_campaign/check_coupon`，减少请求量与风控暴露）；
//!   * 扫描 `accounts` 下全部 workspace：任意 workspace 为付费套餐（`team` > 其他付费 > `free`）
//!     即判 `subscribed`（`trial_eligibility = "unknown"`），不误把挂靠付费空间的账号当 Free；
//!   * 仅当整号为 `free` 时从 `eligible_promo_campaigns` 识别三类活动（优先级 Team > Plus > Go）：
//!     `team-1-month-free`、`plus`、`go` / `go-*`；并保留全部 `eligible_campaign_ids`。
//! 支付 0 元资格探测见本文件后半部分（保留 `oaics_*` 与 Sentinel 抗风控，同时补齐 Go 的
//! `billing_details` 国家回退、内联 `checkout_state` 直读与 Stripe `billing_cycle_anchor` 兜底）。

use super::health;
use super::http::{self, RequestSpec};
use super::{oauth_export, sentinel, store, RegisterConfig};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use tracing::{info, warn};

pub const ACCOUNTS_CHECK_PATH: &str = "/backend-api/accounts/check/v4-2023-04-27";
pub const COUPON_PATH: &str = "/backend-api/promo_campaign/check_coupon";
pub const PLUS_CAMPAIGN_ID: &str = "plus-1-month-free";
pub const TEAM_CAMPAIGN_ID: &str = "team-1-month-free";
pub const CHATGPT_BASE: &str = "https://chatgpt.com";

pub const PROMO_TRIAL_ELIGIBLE: &str = "trial_eligible";
pub const PROMO_SUBSCRIBED: &str = "subscribed";
pub const PROMO_FREE: &str = "free";
pub const PROMO_AUTH_INVALID: &str = "auth_invalid";
pub const PROMO_PROBE_FAILED: &str = "probe_failed";
pub const PROMO_UNKNOWN: &str = "unknown";

fn value_text(v: Option<&JsonValue>) -> String {
    match v {
        Some(JsonValue::String(s)) => s.trim().to_string(),
        Some(JsonValue::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn value_bool(v: Option<&JsonValue>) -> bool {
    v.and_then(JsonValue::as_bool).unwrap_or(false)
}

fn prefer_plan(plan: &str, candidate: &str) -> String {
    if plan.is_empty() || candidate == "team" || (plan == "free" && !candidate.is_empty()) {
        candidate.to_string()
    } else {
        plan.to_string()
    }
}

fn workspace_plan(item: &serde_json::Map<String, JsonValue>) -> String {
    let acct_plan = item
        .get("account")
        .and_then(JsonValue::as_object)
        .and_then(|a| a.get("plan_type"))
        .map(|v| oauth_export::normalize_plan(&value_text(Some(v))))
        .unwrap_or_default();
    let ent_plan = item
        .get("entitlement")
        .and_then(JsonValue::as_object)
        .and_then(|e| e.get("subscription_plan"))
        .map(|v| oauth_export::normalize_plan(&value_text(Some(v))))
        .unwrap_or_default();
    prefer_plan(&acct_plan, &ent_plan)
}

/// `accounts/check` 的纯解析结果（对齐 Go `trialprobe/accounts.go::parseAccounts`）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AccountsCheck {
    pub ok: bool,
    pub error: String,
    pub personal_account_id: String,
    pub current_plan_type: String,
    pub subscription_plan: String,
    pub has_active_subscription: bool,
    pub is_active_subscription_gratis: bool,
    pub expires_at: Option<JsonValue>,
    pub plus_trial_hint: bool,
    pub plus_trial_campaign_id: String,
    pub plus_trial_title: String,
    pub plus_trial_summary: String,
    pub plus_trial_promotion_type_label: String,
    pub plus_trial_discount_percentage: Option<JsonValue>,
    pub plus_trial_duration_num_periods: Option<JsonValue>,
    pub plus_trial_duration_period: String,
    #[serde(default)]
    pub team_trial_eligible: bool,
    #[serde(default)]
    pub team_trial_campaign_id: String,
    #[serde(default)]
    pub go_trial_eligible: bool,
    #[serde(default)]
    pub go_trial_campaign_id: String,
    #[serde(default)]
    pub go_trial_title: String,
    #[serde(default)]
    pub go_trial_summary: String,
    #[serde(default)]
    pub go_trial_promotion_type_label: String,
    #[serde(default)]
    pub go_trial_discount_percentage: Option<JsonValue>,
    #[serde(default)]
    pub go_trial_duration_num_periods: Option<JsonValue>,
    #[serde(default)]
    pub go_trial_duration_period: String,
    #[serde(default)]
    pub trial_campaign_id: String,
    #[serde(default)]
    pub eligible_campaign_ids: Vec<String>,
    pub eligible_promo_campaigns: JsonValue,
    pub eligible_offer_ids: Vec<String>,
}

/// 兼容旧快照反序列化的 coupon 字段结构（Go 路线下不再发 coupon 网络请求）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CouponResult {
    pub ok: bool,
    pub coupon_campaign_id: String,
    pub coupon: String,
    pub coupon_state: String,
    pub coupon_redeemed: bool,
    pub coupon_trial_eligible: bool,
    pub coupon_ineligibility_reason: String,
    pub coupon_redeemed_at: String,
    pub coupon_expires_at: String,
    pub status_code: u16,
    pub error: String,
}

/// 落库的完整优惠/试用资格（保持控制台扁平字段兼容，并补充 Go 活动与全量 campaign IDs）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PromotionResult {
    pub ok: bool,
    pub status_code: u16,
    pub error: String,
    pub current_plan_type: String,
    pub subscription_plan: String,
    pub has_active_subscription: bool,
    pub is_active_subscription_gratis: bool,
    pub expires_at: Option<JsonValue>,
    pub personal_account_id: String,
    pub plus_trial_hint: bool,
    pub plus_trial_eligible: bool,
    pub plus_trial_campaign_id: String,
    pub plus_trial_title: String,
    pub plus_trial_summary: String,
    pub plus_trial_promotion_type_label: String,
    pub plus_trial_discount_percentage: Option<JsonValue>,
    pub plus_trial_duration_num_periods: Option<JsonValue>,
    pub plus_trial_duration_period: String,
    #[serde(default)]
    pub go_trial_eligible: bool,
    #[serde(default)]
    pub go_trial_campaign_id: String,
    #[serde(default)]
    pub go_trial_title: String,
    #[serde(default)]
    pub go_trial_summary: String,
    #[serde(default)]
    pub go_trial_promotion_type_label: String,
    #[serde(default)]
    pub go_trial_discount_percentage: Option<JsonValue>,
    #[serde(default)]
    pub go_trial_duration_num_periods: Option<JsonValue>,
    #[serde(default)]
    pub go_trial_duration_period: String,
    #[serde(default)]
    pub trial_campaign_id: String,
    #[serde(default)]
    pub eligible_campaign_ids: Vec<String>,
    /// 与 `accounts.trial_eligibility` 对齐的三态：`eligible` / `ineligible` / `unknown`。
    #[serde(default)]
    pub trial_eligibility: String,
    pub eligible_promo_campaigns: JsonValue,
    pub eligible_offer_ids: Vec<String>,
    pub coupon: CouponResult,
    pub plus_trial_ineligibility_reason: String,
    pub team_trial_campaign_id: String,
    pub team_trial_state: String,
    pub team_trial_redeemed: bool,
    pub team_trial_eligible: bool,
    pub team_trial_ineligibility_reason: String,
    pub team_trial_ineligibility_reason_label: String,
    pub team_trial_redeemed_at: String,
    pub team_trial_expires_at: String,
    pub team_coupon: CouponResult,
    pub promotion_state: String,
    pub promotion_label: String,
    pub checked_at: i64,
}

fn accounts_mapping(body: &JsonValue) -> Option<&serde_json::Map<String, JsonValue>> {
    body.get("accounts")
        .and_then(JsonValue::as_object)
        .or_else(|| body.get("data")?.get("accounts")?.as_object())
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// 参考 `_extract_personal_account_id`：优先 `structure=personal`；若响应带 structure
/// 但无 personal 则返回空；只有所有条目都省略 structure 时才回退第一个非 default id。
pub fn extract_personal_account_id(
    accounts: &serde_json::Map<String, JsonValue>,
    fallback_account_id: &str,
) -> String {
    let mut unique: Vec<(String, String)> = Vec::new();
    let mut has_structure = false;
    for (key, value) in accounts {
        let Some(obj) = value.as_object() else { continue };
        let account = obj.get("account").and_then(JsonValue::as_object).unwrap_or(obj);
        let structure = account.get("structure").and_then(JsonValue::as_str).unwrap_or("").trim().to_string();
        if !structure.is_empty() {
            has_structure = true;
        }
        let mut aid = account.get("account_id").map(|v| value_text(Some(v))).unwrap_or_default();
        if aid.is_empty() {
            aid = account.get("id").map(|v| value_text(Some(v))).unwrap_or_default();
        }
        if aid.is_empty() && is_uuid(key) {
            aid = key.clone();
        }
        if aid.is_empty() || aid == "default" {
            continue;
        }
        if !unique.iter().any(|(id, _)| id == &aid) {
            unique.push((aid, structure));
        }
    }
    if let Some((id, _)) = unique.iter().find(|(_, s)| s.eq_ignore_ascii_case("personal")) {
        return id.clone();
    }
    if has_structure {
        return String::new();
    }
    if let Some((id, _)) = unique.first() {
        return id.clone();
    }
    let fallback = fallback_account_id.trim();
    if fallback == "default" { String::new() } else { fallback.to_string() }
}

fn pick_account_item<'a>(
    accounts: &'a serde_json::Map<String, JsonValue>,
    account_id: &str,
) -> Option<&'a JsonValue> {
    if !account_id.is_empty() {
        if let Some(v) = accounts.get(account_id) {
            return Some(v);
        }
    }
    if let Some(v) = accounts.get("default") {
        return Some(v);
    }
    accounts.iter().find(|(k, v)| k.as_str() != "default" && v.is_object()).map(|(_, v)| v)
}

/// 纯函数：解析 `accounts/check`（对齐 Go `trialprobe/accounts.go::parseAccounts`）。
///
/// 关键不变量：
///   1. 遍历 `accounts` 下全部 workspace，任意 workspace 为付费套餐（`team` > 其他付费 > `free`）
///      即把整号归为付费套餐，不再把个人空间里的 Plus 活动误报为可试用；
///   2. 仅当整号为 `free` 时，从选中条目的 `eligible_promo_campaigns` 提取 Team / Plus / Go
///      三类活动，按 Go 优先级 `Team > Plus > Go` 确定主活动并保留全部 `eligible_campaign_ids`。
pub fn parse_accounts_check(body: &JsonValue, account_id: &str) -> AccountsCheck {
    parse_accounts_check_with_token_plan(body, account_id, "")
}

/// 同 [`parse_accounts_check`]，当 `accounts/check` 响应未携带任何套餐字段时回退 JWT `token_plan`
/// （对齐 Go `trialprobe/accounts.go:109`：`PreferPlan` 非空时不让陈旧 JWT 覆盖实时 `"free"`）。
pub fn parse_accounts_check_with_token_plan(
    body: &JsonValue,
    account_id: &str,
    token_plan: &str,
) -> AccountsCheck {
    let Some(accounts) = accounts_mapping(body) else {
        return AccountsCheck { error: "accounts_check_missing_accounts".to_string(), ..Default::default() };
    };
    let personal_account_id = extract_personal_account_id(accounts, account_id);
    // 扫描全部 workspace，防止 claimed=personal(free) 遮蔽另一个付费 team/plus workspace。
    let mut observed_plan = String::new();
    for value in accounts.values() {
        let Some(obj) = value.as_object() else { continue };
        if obj.is_empty() {
            continue;
        }
        observed_plan = prefer_plan(&observed_plan, &workspace_plan(obj));
    }
    let Some(item) = pick_account_item(accounts, account_id).and_then(JsonValue::as_object) else {
        return AccountsCheck { error: "accounts_check_no_entry".to_string(), ..Default::default() };
    };
    let entitlement = item.get("entitlement").and_then(JsonValue::as_object);
    let promo = item.get("eligible_promo_campaigns").and_then(JsonValue::as_object);
    let selected_plan = workspace_plan(item);
    let mut effective_plan = prefer_plan(&selected_plan, &observed_plan);
    if effective_plan.is_empty() {
        effective_plan = oauth_export::normalize_plan(token_plan);
    }
    let subscription_plan = entitlement
        .and_then(|e| e.get("subscription_plan"))
        .map(|v| value_text(Some(v)))
        .unwrap_or_default();
    let item_has_active = value_bool(entitlement.and_then(|e| e.get("has_active_subscription")));
    let is_free = effective_plan.is_empty() || effective_plan == "free";
    let has_active = item_has_active || !is_free;
    let current_plan_type = if effective_plan.is_empty() {
        "free".to_string()
    } else {
        effective_plan
    };

    let mut eligible_promo_campaigns = serde_json::Map::new();
    let mut eligible_campaign_ids: Vec<String> = Vec::new();
    let mut plus_present = false;
    let mut plus_campaign: Option<&serde_json::Map<String, JsonValue>> = None;
    let mut has_team = false;
    let mut has_go = false;
    let mut go_id = String::new();
    let mut go_meta: Option<&serde_json::Map<String, JsonValue>> = None;

    if is_free {
        if let Some(p) = promo {
            if let Some(pv) = p.get("plus") {
                if let Some(obj) = pv.as_object() {
                    if !obj.is_empty() {
                        plus_present = true;
                        plus_campaign = Some(obj);
                    }
                } else if pv.as_bool() == Some(true) {
                    plus_present = true;
                }
            }
            for (k, v) in p {
                if v.is_object() || v.as_bool() == Some(true) {
                    eligible_promo_campaigns.insert(k.clone(), v.clone());
                }
                let obj = v.as_object();
                let mut cid = obj
                    .and_then(|o| o.get("id"))
                    .map(|x| value_text(Some(x)))
                    .unwrap_or_default();
                let key_low = k.trim().to_ascii_lowercase();
                let id_low = cid.to_ascii_lowercase();
                let is_present = obj.is_some_and(|o| !o.is_empty()) || v.as_bool() == Some(true);

                let is_team = id_low == TEAM_CAMPAIGN_ID
                    || (cid.is_empty() && key_low == TEAM_CAMPAIGN_ID && is_present);
                if is_team {
                    cid = TEAM_CAMPAIGN_ID.to_string();
                    has_team = true;
                }

                let is_go = (key_low == "go" && is_present)
                    || id_low.starts_with("go-")
                    || (cid.is_empty() && key_low.starts_with("go-") && is_present);
                if is_go {
                    if cid.is_empty() && key_low.starts_with("go-") {
                        cid = key_low.clone();
                    }
                    if !has_go {
                        has_go = true;
                        go_id = cid.clone();
                        go_meta = obj.and_then(|o| o.get("metadata")).and_then(JsonValue::as_object);
                    }
                }

                if !cid.is_empty() && !eligible_campaign_ids.contains(&cid) {
                    eligible_campaign_ids.push(cid);
                }
            }
        }
    }

    let plus_meta = plus_campaign.and_then(|c| c.get("metadata")).and_then(JsonValue::as_object);
    let plus_discount = plus_meta.and_then(|m| m.get("discount")).and_then(JsonValue::as_object);
    let plus_duration = plus_meta.and_then(|m| m.get("duration")).and_then(JsonValue::as_object);
    let plus_cid = if is_free && plus_present {
        plus_campaign
            .and_then(|c| c.get("id"))
            .map(|v| value_text(Some(v)))
            .unwrap_or_default()
    } else {
        String::new()
    };

    let go_discount = go_meta.and_then(|m| m.get("discount")).and_then(JsonValue::as_object);
    let go_duration = go_meta.and_then(|m| m.get("duration")).and_then(JsonValue::as_object);

    let trial_campaign_id = if has_team {
        TEAM_CAMPAIGN_ID.to_string()
    } else if is_free && plus_present {
        plus_cid.clone()
    } else if has_go {
        go_id.clone()
    } else {
        String::new()
    };

    let eligible_offer_ids = item
        .get("eligible_offers")
        .and_then(|v| v.get("offers"))
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|o| o.get("id").map(|id| value_text(Some(id))))
                .filter(|id| !id.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    AccountsCheck {
        ok: true,
        error: String::new(),
        personal_account_id,
        current_plan_type,
        subscription_plan,
        has_active_subscription: has_active,
        is_active_subscription_gratis: value_bool(entitlement.and_then(|e| e.get("is_active_subscription_gratis"))),
        expires_at: entitlement.and_then(|e| e.get("expires_at")).cloned(),
        plus_trial_hint: is_free && plus_present,
        plus_trial_campaign_id: plus_cid,
        plus_trial_title: plus_meta.and_then(|m| m.get("title")).map(|v| value_text(Some(v))).unwrap_or_default(),
        plus_trial_summary: plus_meta.and_then(|m| m.get("summary")).map(|v| value_text(Some(v))).unwrap_or_default(),
        plus_trial_promotion_type_label: plus_meta
            .and_then(|m| m.get("promotion_type_label"))
            .map(|v| value_text(Some(v)))
            .unwrap_or_default(),
        plus_trial_discount_percentage: plus_discount.and_then(|d| d.get("percentage")).cloned(),
        plus_trial_duration_num_periods: plus_duration.and_then(|d| d.get("num_periods")).cloned(),
        plus_trial_duration_period: plus_duration.and_then(|d| d.get("period")).map(|v| value_text(Some(v))).unwrap_or_default(),
        team_trial_eligible: is_free && has_team,
        team_trial_campaign_id: if is_free && has_team { TEAM_CAMPAIGN_ID.to_string() } else { String::new() },
        go_trial_eligible: is_free && has_go,
        go_trial_campaign_id: if is_free && has_go { go_id } else { String::new() },
        go_trial_title: go_meta.and_then(|m| m.get("title")).map(|v| value_text(Some(v))).unwrap_or_default(),
        go_trial_summary: go_meta.and_then(|m| m.get("summary")).map(|v| value_text(Some(v))).unwrap_or_default(),
        go_trial_promotion_type_label: go_meta
            .and_then(|m| m.get("promotion_type_label"))
            .map(|v| value_text(Some(v)))
            .unwrap_or_default(),
        go_trial_discount_percentage: go_discount.and_then(|d| d.get("percentage")).cloned(),
        go_trial_duration_num_periods: go_duration.and_then(|d| d.get("num_periods")).cloned(),
        go_trial_duration_period: go_duration.and_then(|d| d.get("period")).map(|v| value_text(Some(v))).unwrap_or_default(),
        trial_campaign_id,
        eligible_campaign_ids,
        eligible_promo_campaigns: JsonValue::Object(eligible_promo_campaigns),
        eligible_offer_ids,
    }
}

/// 纯函数：coupon 响应解析（保留导出兼容性；当前 Go 对齐路线不发起 coupon 网络请求）。
pub fn parse_coupon_check(body: &JsonValue, campaign_id: &str) -> CouponResult {
    let redemption = body.get("redemption").and_then(JsonValue::as_object);
    let state = body
        .get("state")
        .or_else(|| body.get("status"))
        .map(|v| value_text(Some(v)).to_ascii_lowercase())
        .unwrap_or_default();
    let redeemed_at = ["user_redeemed_at", "redeemed_at", "workspace_redeemed_at"]
        .iter()
        .find_map(|k| redemption.and_then(|r| r.get(*k)).map(|v| value_text(Some(v))))
        .unwrap_or_default();
    CouponResult {
        ok: true,
        coupon_campaign_id: campaign_id.to_string(),
        coupon: body.get("coupon").map(|v| value_text(Some(v))).unwrap_or_default(),
        coupon_state: state.clone(),
        coupon_redeemed: value_bool(redemption.and_then(|r| r.get("redeemed"))),
        coupon_trial_eligible: state == "eligible",
        coupon_ineligibility_reason: body
            .get("ineligibility_reason")
            .map(|v| value_text(Some(v)))
            .unwrap_or_default(),
        coupon_redeemed_at: redeemed_at,
        coupon_expires_at: redemption
            .and_then(|r| r.get("expires_at"))
            .map(|v| value_text(Some(v)))
            .unwrap_or_default(),
        status_code: 200,
        error: String::new(),
    }
}

fn promo_headers(
    builder: &super::auth::AuthRequestBuilder,
    token: &str,
    personal_id: &str,
    did: &str,
) -> Vec<(String, String)> {
    // 同源只读 GET 不发 Origin（真实 Chrome 只在 POST / 跨源 CORS 发 Origin）。
    let mut h = vec![
        ("authorization".to_string(), format!("Bearer {token}")),
        ("accept".to_string(), "application/json,text/plain,*/*".to_string()),
        ("referer".to_string(), "https://chatgpt.com/".to_string()),
        ("oai-device-id".to_string(), did.to_string()),
        ("oai-language".to_string(), builder.primary_language().to_string()),
        ("sec-fetch-site".to_string(), "same-origin".to_string()),
        ("sec-fetch-mode".to_string(), "cors".to_string()),
        ("sec-fetch-dest".to_string(), "empty".to_string()),
        ("x-openai-target-path".to_string(), ACCOUNTS_CHECK_PATH.to_string()),
        ("x-openai-target-route".to_string(), "/backend-api/accounts/check/{version}".to_string()),
    ];
    if !personal_id.is_empty() {
        h.push(("ChatGPT-Account-ID".to_string(), personal_id.to_string()));
    }
    builder.xhr_wire_headers(h)
}

/// 资格/支付探针统一恢复账号持久设备档案。`rc.proxy` 保留原始模板，只有给
/// `prepare_account_fingerprint` 做老号首次地理探测的副本提前展开出口。
async fn pinned_probe_cfg(
    cfg: &RegisterConfig,
    account_id: i64,
) -> Result<(RegisterConfig, Option<store::Account>)> {
    let account = store::Store::open(&cfg.db_path).ok().and_then(|s| {
        s.init().ok()?;
        s.get_account_with_id(account_id).ok().flatten().map(|(_, a)| a)
    });
    let mut rc = cfg.clone();
    rc.account_index = account_id.max(0) as usize;
    let mut gen = rc.clone();
    gen.proxy = gen.proxy_for_account(gen.account_index);
    let email = account.as_ref().map(|a| a.email.as_str()).unwrap_or("");
    let prepared = super::prepare_account_fingerprint(gen, email).await;
    rc.fingerprint = prepared.fingerprint;
    rc.fp_country = prepared.fp_country;
    rc = rc.with_fingerprint();
    super::exit_guard::pin_account_proxy(&mut rc, account_id).await?;
    Ok((rc, account))
}

/// 优先复用账号真实 `oai-did`；没有 cookie 时按账号 id + 持久指纹 id 派生稳定
/// UUID，而不是每次资格检测都 `Uuid::new_v4()` 冒充一台新设备。
pub(super) fn stable_probe_device_id(cookies: &str, rc: &RegisterConfig, account_id: i64) -> String {
    super::stable_account_device_id(cookies, rc, account_id)
}

fn safe_http_error(err: &anyhow::Error) -> String {
    health::classify_transport_error(err).to_string()
}

fn json_u64(v: &JsonValue) -> Option<u64> {
    v.as_u64().or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok())).or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f.round() as u64))
}

fn is_paid_plan(r: &PromotionResult) -> bool {
    let plan = oauth_export::normalize_plan(&r.current_plan_type);
    if !plan.is_empty() {
        plan != "free"
    } else {
        r.has_active_subscription
    }
}

fn is_cloudflare_403(resp: &http::HttpResponse) -> bool {
    if resp.status != 403 {
        return false;
    }
    let body = http::body_string(resp).to_ascii_lowercase();
    let ct = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
    let cf = resp.header("cf-mitigated").unwrap_or("").to_ascii_lowercase();
    cf.contains("challenge")
        || ct.contains("text/html")
        || body.contains("just a moment")
        || body.contains("cloudflare")
        || body.contains("cf-mitigated")
}

/// 判断促销结果是否命中唯一的资格号准入活动 `plus-1-month-free`。
pub fn is_plus_free_campaign(campaign_id: &str, eligible_campaign_ids: &[String]) -> bool {
    campaign_id.trim().eq_ignore_ascii_case(PLUS_CAMPAIGN_ID)
        || eligible_campaign_ids
            .iter()
            .any(|c| c.trim().eq_ignore_ascii_case(PLUS_CAMPAIGN_ID))
}

/// 紧凑徽章文案（覆盖已订阅、Team 5席、Plus 与 Go 试用；非 `plus-1-month-free` 促销也保留标签便于人工辨识）。
pub fn promotion_label(r: &PromotionResult) -> String {
    if !r.ok {
        return if r.promotion_state == PROMO_AUTH_INVALID { "AT失效".to_string() } else { "检测失败".to_string() };
    }
    let plan = oauth_export::normalize_plan(&r.current_plan_type);
    if is_paid_plan(r) {
        let name = if plan.is_empty() || plan == "free" { "Paid".to_string() } else if plan.contains("plus") { "Plus".to_string() } else if plan == "team" { "Team".to_string() } else { plan };
        if r.is_active_subscription_gratis {
            return format!("{name}(赠)");
        }
        let mut c = name.chars();
        let title = c.next().map(|x| x.to_uppercase().collect::<String>()).unwrap_or_default() + c.as_str();
        return format!("已订阅·{title}");
    }
    let mut parts: Vec<String> = Vec::new();
    if r.team_trial_eligible {
        parts.push("可试用Team(5席)".to_string());
    }
    if r.plus_trial_eligible || r.plus_trial_hint {
        let mut p = "可试用Plus".to_string();
        if let Some(pct) = r.plus_trial_discount_percentage.as_ref().and_then(json_u64) {
            p.push_str(&format!("·-{pct}%"));
        }
        if let Some(periods) = r.plus_trial_duration_num_periods.as_ref().and_then(json_u64) {
            if !r.plus_trial_duration_period.is_empty() {
                p.push_str(&format!("·×{periods}{}", r.plus_trial_duration_period));
            }
        }
        parts.push(p);
    }
    if r.go_trial_eligible {
        let mut g = "可试用Go".to_string();
        if let Some(pct) = r.go_trial_discount_percentage.as_ref().and_then(json_u64) {
            g.push_str(&format!("·-{pct}%"));
        }
        if let Some(periods) = r.go_trial_duration_num_periods.as_ref().and_then(json_u64) {
            if !r.go_trial_duration_period.is_empty() {
                g.push_str(&format!("·×{periods}{}", r.go_trial_duration_period));
            }
        }
        parts.push(g);
    }
    if !parts.is_empty() {
        return parts.join("·");
    }
    "Free·无优惠".to_string()
}

/// 稳定机器状态；筛选/排序只依赖此枚举，不依赖中文文案。
/// 仅 `plus-1-month-free`（`plus_trial_eligible == true`）归入 `trial_eligible`，
/// 其余半价 Plus / Go / Team 优惠维持 `free` 状态但保留可读 `promotion_label`。
pub fn promotion_state(r: &PromotionResult) -> String {
    if !r.ok {
        return if r.error.contains("token") || r.error.contains("401") || r.error.contains("unauthorized") {
            PROMO_AUTH_INVALID.to_string()
        } else {
            PROMO_PROBE_FAILED.to_string()
        };
    }
    if is_paid_plan(r) {
        return PROMO_SUBSCRIBED.to_string();
    }
    if r.plus_trial_eligible {
        return PROMO_TRIAL_ELIGIBLE.to_string();
    }
    PROMO_FREE.to_string()
}

/// 按严格资格号口径收敛最终字段：仅 `plus-1-month-free` 可进入资格号池，
/// 其余促销（50% 折扣 Plus / Go / Team）不设 `plus_trial_eligible`，但保留标签与原始证据。
pub fn finish_promotion(mut r: PromotionResult) -> PromotionResult {
    if !r.ok {
        r.plus_trial_hint = false;
        r.plus_trial_eligible = false;
        r.team_trial_eligible = false;
        r.go_trial_eligible = false;
        r.trial_eligibility = "unknown".to_string();
    } else if is_paid_plan(&r) {
        r.plus_trial_hint = false;
        r.plus_trial_eligible = false;
        r.team_trial_eligible = false;
        r.go_trial_eligible = false;
        r.team_trial_state.clear();
        r.trial_eligibility = "unknown".to_string();
    } else {
        let has_any_plus = r.plus_trial_eligible || r.plus_trial_hint;
        r.plus_trial_hint = has_any_plus;
        r.plus_trial_eligible = has_any_plus
            && is_plus_free_campaign(&r.plus_trial_campaign_id, &r.eligible_campaign_ids);
        r.team_trial_state = if r.team_trial_eligible { "eligible".to_string() } else { "ineligible".to_string() };
        r.trial_eligibility = if r.plus_trial_eligible {
            "eligible".to_string()
        } else {
            "ineligible".to_string()
        };
    }
    r.promotion_state = promotion_state(&r);
    r.promotion_label = promotion_label(&r);
    r
}

/// 真实只读探测一个账号：对齐 Go `trialprobe`，仅调用一次 `accounts/check` 判定套餐与 Team/Plus/Go 试用。
pub async fn probe_promotion(cfg: &RegisterConfig, account_id: i64, token: &str) -> PromotionResult {
    probe_promotion_at(cfg, account_id, token, CHATGPT_BASE, store::now_ts()).await
}

pub async fn probe_promotion_at(
    cfg: &RegisterConfig,
    account_id: i64,
    token: &str,
    origin: &str,
    now_unix: i64,
) -> PromotionResult {
    let token = token.trim();
    let mut out = PromotionResult { checked_at: now_unix, trial_eligibility: "unknown".to_string(), ..Default::default() };
    if token.is_empty() {
        out.error = "missing_access_token".to_string();
        out.promotion_state = PROMO_PROBE_FAILED.to_string();
        out.promotion_label = "缺少AT".to_string();
        return out;
    }
    let claims = oauth_export::extract_claims(token, "", 0);
    if claims.exp_unix > 0 && claims.exp_unix <= now_unix + 30 {
        out.error = "token_expired".to_string();
        out.promotion_state = PROMO_AUTH_INVALID.to_string();
        out.promotion_label = "AT失效".to_string();
        return out;
    }
    // 恢复该账号注册时的完整设备画像（UA/语言/时区/屏幕/硬件/TLS）；rc 保留
    // 原始代理模板，客户端与后续探测都从同一档案派生。
    let (rc, account) = match pinned_probe_cfg(cfg, account_id).await {
        Ok(v) => v,
        Err(e) => {
            out.error = format!("account_route_error:{}", safe_http_error(&e));
            out.promotion_state = PROMO_PROBE_FAILED.to_string();
            out.promotion_label = "出口校验失败".to_string();
            return out;
        }
    };
    let dynamic_sid = super::exit_guard::configured_dynamic_sid(&rc);
    let max_rounds: usize = if dynamic_sid { 3 } else { 1 };
    let per_round_policy = http::RetryPolicy {
        max_attempts: if dynamic_sid { 2 } else { 3 },
        base_delay_ms: 300,
        retry_on_429: true,
    };
    let timeout_secs = if dynamic_sid { 15 } else { http::DEFAULT_TIMEOUT_SECS };
    let cookies = account.as_ref().map(|a| a.cookies.as_str()).unwrap_or("");
    let did = stable_probe_device_id(cookies, &rc, account_id);
    let builder = rc.auth_builder(&did);
    let headers = promo_headers(&builder, token, &claims.chatgpt_account_id, &did);
    let origin = origin.trim().trim_end_matches('/');
    let url = format!(
        "{origin}{ACCOUNTS_CHECK_PATH}?timezone_offset_min={}",
        rc.api_timezone_offset_min()
    );
    let base_seed = rc.proxy_sid_seed.clone();
    let mut last_resp: Option<http::HttpResponse> = None;
    let mut last_err = String::new();
    for round in 0..max_rounds {
        let mut round_rc = rc.clone();
        if round > 0 {
            round_rc.proxy_sid_seed = format!("{base_seed}:qr{round}");
        }
        let proxy = round_rc.proxy_for_account(round_rc.account_index);
        let http_client = match http::Client::build_with_timeout(
            &round_rc.user_agent,
            proxy.as_deref(),
            per_round_policy,
            round_rc.emulation_profile(),
            timeout_secs,
        ) {
            Ok(c) => c.with_fingerprint_hints(round_rc.fingerprint.as_ref()),
            Err(e) => {
                out.error = format!("client_build_failed:{}", safe_http_error(&e));
                out.promotion_state = PROMO_PROBE_FAILED.to_string();
                out.promotion_label = "检测失败".to_string();
                return out;
            }
        };
        let spec = RequestSpec::get("qualification.accounts_check", url.clone()).with_headers(headers.clone());
        match http_client.execute(&spec).await {
            Ok(r) => {
                if is_cloudflare_403(&r) && round + 1 < max_rounds {
                    warn!(
                        "[qualification] id={account_id} 第 {}/{max_rounds} 轮触发 Cloudflare 403，换新 sid 重试",
                        round + 1
                    );
                    last_resp = Some(r);
                    continue;
                }
                last_resp = Some(r);
                last_err.clear();
                break;
            }
            Err(e) => {
                let err_code = safe_http_error(&e);
                last_err = err_code.clone();
                if round + 1 < max_rounds {
                    warn!(
                        "[qualification] id={account_id} 第 {}/{max_rounds} 轮传输失败（{err_code}），换新 sid 重试",
                        round + 1
                    );
                    continue;
                }
            }
        }
    }
    let Some(resp) = last_resp else {
        out.error = last_err;
        out.promotion_state = PROMO_PROBE_FAILED.to_string();
        out.promotion_label = "检测失败".to_string();
        return out;
    };
    out.status_code = resp.status;
    if is_cloudflare_403(&resp) {
        out.error = "health_network_challenge".to_string();
        out.promotion_state = PROMO_PROBE_FAILED.to_string();
        out.promotion_label = "检测失败".to_string();
        return out;
    }
    if resp.status == 401 {
        out.error = "token_invalid".to_string();
        out.promotion_state = PROMO_AUTH_INVALID.to_string();
        out.promotion_label = "AT失效".to_string();
        return out;
    }
    if !(200..300).contains(&resp.status) {
        let lower = http::body_string(&resp).to_ascii_lowercase();
        if lower.contains("token") && ["invalidated", "invalid", "expired", "revoked"].iter().any(|m| lower.contains(m)) {
            out.error = "token_invalid".to_string();
            out.promotion_state = PROMO_AUTH_INVALID.to_string();
            out.promotion_label = "AT失效".to_string();
            return out;
        }
        out.error = format!("http_{}", resp.status);
        out.promotion_state = PROMO_PROBE_FAILED.to_string();
        out.promotion_label = "检测失败".to_string();
        return out;
    }
    let body = http::body_string(&resp);
    let Ok(val) = serde_json::from_str::<JsonValue>(body.trim()) else {
        out.error = "invalid_json".to_string();
        out.promotion_state = PROMO_PROBE_FAILED.to_string();
        out.promotion_label = "检测失败".to_string();
        return out;
    };
    let parsed = parse_accounts_check_with_token_plan(&val, &claims.chatgpt_account_id, &claims.plan_type);
    if !parsed.ok {
        out.error = parsed.error.clone();
        out.promotion_state = PROMO_PROBE_FAILED.to_string();
        out.promotion_label = "检测失败".to_string();
        return out;
    }
    out = PromotionResult {
        ok: true,
        status_code: resp.status,
        current_plan_type: parsed.current_plan_type,
        subscription_plan: parsed.subscription_plan,
        has_active_subscription: parsed.has_active_subscription,
        is_active_subscription_gratis: parsed.is_active_subscription_gratis,
        expires_at: parsed.expires_at,
        personal_account_id: parsed.personal_account_id,
        plus_trial_hint: parsed.plus_trial_hint,
        plus_trial_eligible: parsed.plus_trial_hint,
        plus_trial_campaign_id: parsed.plus_trial_campaign_id,
        plus_trial_title: parsed.plus_trial_title,
        plus_trial_summary: parsed.plus_trial_summary,
        plus_trial_promotion_type_label: parsed.plus_trial_promotion_type_label,
        plus_trial_discount_percentage: parsed.plus_trial_discount_percentage,
        plus_trial_duration_num_periods: parsed.plus_trial_duration_num_periods,
        plus_trial_duration_period: parsed.plus_trial_duration_period,
        team_trial_eligible: parsed.team_trial_eligible,
        team_trial_campaign_id: parsed.team_trial_campaign_id,
        go_trial_eligible: parsed.go_trial_eligible,
        go_trial_campaign_id: parsed.go_trial_campaign_id,
        go_trial_title: parsed.go_trial_title,
        go_trial_summary: parsed.go_trial_summary,
        go_trial_promotion_type_label: parsed.go_trial_promotion_type_label,
        go_trial_discount_percentage: parsed.go_trial_discount_percentage,
        go_trial_duration_num_periods: parsed.go_trial_duration_num_periods,
        go_trial_duration_period: parsed.go_trial_duration_period,
        trial_campaign_id: parsed.trial_campaign_id,
        eligible_campaign_ids: parsed.eligible_campaign_ids,
        eligible_promo_campaigns: parsed.eligible_promo_campaigns,
        eligible_offer_ids: parsed.eligible_offer_ids,
        checked_at: out.checked_at,
        ..Default::default()
    };
    finish_promotion(out)
}

/// 选取账号可用 AT：优先未过期的 OAuth AT，若已过期则回退未过期的 Web AT，
/// 两者均过期时仍返回非空值交由上层给出 `token_expired` / `auth_invalid`。
pub fn token_for_account(account: &store::Account, binding: Option<&store::PhoneBinding>) -> String {
    token_for_account_at(account, binding, store::now_ts())
}

pub fn token_for_account_at(
    account: &store::Account,
    binding: Option<&store::PhoneBinding>,
    now_unix: i64,
) -> String {
    let jwt_times = |tok: &str| -> (i64, i64) {
        let Some(v) = oauth_export::decode_jwt_claims(tok) else {
            return (0, 0);
        };
        let iat = v
            .get("iat")
            .and_then(|x| x.as_f64())
            .filter(|n| n.is_finite() && *n > 0.0)
            .map(|n| n as i64)
            .unwrap_or(0);
        let exp = v
            .get("exp")
            .and_then(|x| x.as_f64())
            .filter(|n| n.is_finite() && *n > 0.0)
            .map(|n| n as i64)
            .unwrap_or(0);
        (iat, exp)
    };
    let oauth = binding.map(|b| b.oauth_access_token.trim()).unwrap_or("");
    let web = account.access_token.trim();
    let (oauth_iat, oauth_exp) = jwt_times(oauth);
    let (web_iat, web_exp) = jwt_times(web);
    let oauth_fresh = !oauth.is_empty() && (oauth_exp == 0 || oauth_exp > now_unix + 30);
    let web_fresh = !web.is_empty() && (web_exp == 0 || web_exp > now_unix + 30);
    // 两者均未过期且 Web AT 的签发时间明确更新（例如刚点「刷新网页 AT」救活 401 失效的旧 OAuth AT）时优先用新 Web AT。
    if web_fresh && oauth_fresh && web_iat > 0 && oauth_iat > 0 && web_iat > oauth_iat {
        return web.to_string();
    }
    if oauth_fresh {
        return oauth.to_string();
    }
    if web_fresh {
        return web.to_string();
    }
    if !oauth.is_empty() {
        oauth.to_string()
    } else {
        web.to_string()
    }
}

/// 一次优惠资格检测（含“失败后网页登录刷新 AT 并自动重试一次”）的完整结果。
pub struct PromotionAttempt {
    /// 最终用于落库的检测结果：首次成功或刷新后重试的结果；刷新失败时保留首次失败结果。
    pub result: PromotionResult,
    /// 首次检测失败后是否发起了免接码网页登录。
    pub refresh_attempted: bool,
    /// 是否成功拿到了新 Web AT（并已写回数据库）。
    pub refreshed_web_at: bool,
    /// 是否用新 Web AT 重试过资格探测。
    pub retried: bool,
    pub refresh_error: String,
    /// 最终检测实际使用的 token/cookie（刷新后为重试所用的新 Web 会话，供支付探测复用）。
    pub effective_token: String,
    pub effective_cookies: String,
}

/// 仅当失败原因是 AT 缺失/过期/401 失效时才需要触发免接码 Web 重登刷新 AT；
/// 纯网络/代理传输失败已在 `probe_promotion_at` 内通过换新 `{sid}` 重试，不再盲目重登。
pub fn should_refresh_web_at_for_promo(r: &PromotionResult) -> bool {
    !r.ok
        && (r.promotion_state == PROMO_AUTH_INVALID
            || r.error == "missing_access_token"
            || r.error == "token_expired"
            || r.error == "token_invalid"
            || r.status_code == 401)
}

/// 优惠资格探测；首次失败且确认为 AT 失效/缺失（401 / 过期 / 无 AT）时，
/// 使用原密码 + TOTP（必要时邮箱 OTP）走原生 ChatGPT Web 登录刷新网页 AT 与 Cookie，
/// 再复用刚登录成功的健康 `{sid}` 用新 Web AT 自动重试一次。全程免手机接码，不改 `phone_bindings`。
pub async fn probe_promotion_with_web_refresh(
    cfg: &RegisterConfig,
    account_id: i64,
    initial_token: &str,
    initial_cookies: &str,
    refresh_run_id: &str,
) -> PromotionAttempt {
    let initial_token = initial_token.trim().to_string();
    let first = probe_promotion(cfg, account_id, &initial_token).await;
    let mut attempt = PromotionAttempt {
        result: first.clone(),
        refresh_attempted: false,
        refreshed_web_at: false,
        retried: false,
        refresh_error: String::new(),
        effective_token: initial_token,
        effective_cookies: initial_cookies.to_string(),
    };
    if !should_refresh_web_at_for_promo(&first) {
        return attempt;
    }

    attempt.refresh_attempted = true;
    info!(
        "[qualification] id={} 首次资格检测鉴权失败（state={} error={}），自动重登网页端刷新 AT（免接码）",
        account_id, first.promotion_state, first.error
    );
    match super::rebind::refresh_web_token_once(cfg, account_id, refresh_run_id).await {
        Ok(fresh) => {
            attempt.refreshed_web_at = true;
            attempt.retried = true;
            attempt.effective_token = fresh.access_token.clone();
            attempt.effective_cookies = fresh.cookies;
            info!(
                "[qualification] id={} 已取得新 Web AT（{} chars），用健康会话自动重试资格检测",
                account_id, fresh.at_len
            );
            let mut retry_cfg = cfg.clone();
            retry_cfg.proxy_sid_seed = format!("{refresh_run_id}:web{account_id}");
            attempt.result = probe_promotion(&retry_cfg, account_id, &fresh.access_token).await;
            info!(
                "[qualification] id={} 刷新网页 AT 后重试结果：ok={} state={} plus={} team={} error={}",
                account_id,
                attempt.result.ok,
                attempt.result.promotion_state,
                attempt.result.plus_trial_eligible,
                attempt.result.team_trial_eligible,
                attempt.result.error
            );
        }
        Err(err) => {
            let detail = safe_http_error(&err);
            warn!(
                "[qualification] id={} 刷新网页 AT 失败，保留首次检测结果（state={} error={}）：{}",
                account_id, first.promotion_state, first.error, detail
            );
            attempt.refresh_error = detail;
        }
    }
    attempt
}

/// 从 cfg 的 DB 读取账号并执行优惠探测 + 真实落库。
pub async fn check_promotion_for_account(cfg: &RegisterConfig, account_id: i64) -> Result<PromotionResult> {
    let store = store::Store::open(&cfg.db_path)?;
    store.init()?;
    let Some((_id, acc)) = store.get_account_with_id(account_id)? else {
        anyhow::bail!("账号 id={account_id} 不存在");
    };
    let binding = store.get_phone_binding(&acc.email)?;
    let token = token_for_account(&acc, binding.as_ref());
    let mut check_cfg = cfg.clone();
    check_cfg.proxy_sid_seed = format!("qualification:{account_id}");
    let attempt = probe_promotion_with_web_refresh(
        &check_cfg,
        account_id,
        &token,
        &acc.cookies,
        "qualification",
    )
    .await;
    let res = attempt.result;
    store.save_promotion_result(account_id, &res)?;
    info!(id = account_id, state = %res.promotion_state, plus = res.plus_trial_eligible, team = res.team_trial_eligible, go = res.go_trial_eligible, "优惠资格检测完成");
    Ok(res)
}

// ─────────────────────────── 支付资格（Payment Qualification）───────────────────────────
//
// 对 direct_card 走与参考项目相同的「0元资格」只读链路：
//   JIT使用已保存OAuth AT → POST /backend-api/payments/checkout（Plus月付、custom）
//   → POST api.stripe.com/v1/payment_pages/{cs}/init
//   → 读取应付金额/币种/可见支付方式后立即停止。
// **绝不创建 PaymentMethod、不 confirm、不 approve、不提交支付。**
// Checkout 对象本身由 OpenAI 创建（一次性服务端记录），因此仍需显式传 --payment。

pub const PAYMENT_ELIGIBLE: &str = "eligible";
pub const PAYMENT_INELIGIBLE: &str = "ineligible";
pub const PAYMENT_AUTH_INVALID: &str = "auth_invalid";
pub const PAYMENT_PROBE_FAILED: &str = "probe_failed";
pub const PAYMENT_UNKNOWN: &str = "unknown";
pub const PAYMENT_DEFAULT_METHOD: &str = "direct_card";
pub const DEFAULT_STRIPE_VERSION: &str =
    "2025-03-31.basil; checkout_server_update_beta=v1; checkout_manual_approval_preview=v1";
const DEFAULT_STRIPE_PK: &str =
    "pk_live_51HOrSwC6h1nxGoI3lTAgRjYVrz4dU3fVOabyCcKR3pbEJguCVAlqCxdxCUvoRh1XWwRacViovU3kLKvpkjh7IqkW00iXQsjo3n";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PaymentRow {
    pub payment_method: String,
    pub method_label: String,
    pub state: String,
    pub label: String,
    pub eligible: Option<bool>,
    pub conclusive: bool,
    pub decision: String,
    pub error: String,
    pub error_code: String,
    pub error_stage: String,
    pub http_status: u16,
    pub amount_minor: Option<i64>,
    pub currency: String,
    pub currency_present: bool,
    pub amount_present: bool,
    pub offer_state: String,
    pub payment_method_types: Vec<String>,
    pub ordered_payment_method_types: Vec<String>,
    pub custom_payment_methods: Vec<String>,
    pub checkout_session_present: bool,
    /// `oaics`（OpenAI 自定义 Checkout）或 `stripe`（cs_ 会话）。
    pub checkout_kind: String,
    pub evidence_source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PaymentResult {
    pub ok: bool,
    pub requested: bool,
    pub state: String,
    pub label: String,
    pub conclusive: bool,
    pub payment_method: String,
    pub eligible_methods: Vec<String>,
    pub methods: Vec<PaymentRow>,
    pub country: String,
    pub country_source: String,
    pub currency: String,
    pub amount_minor: Option<i64>,
    pub error: String,
    pub error_code: String,
    pub error_stage: String,
    pub http_status: u16,
    pub checkout_session_id: String,
    pub processor_entity: String,
    pub checkout_kind: String,
    pub checked_at: i64,
}

/// 参考项目内核的市场币种表（30个市场）。country-agnostic 的卡支付按出口国账单币种。
pub fn market_currency(country: &str) -> Option<&'static str> {
    match country.trim().to_ascii_uppercase().as_str() {
        "US" => Some("USD"), "PH" => Some("PHP"), "CL" => Some("CLP"), "EG" => Some("EGP"),
        "JP" => Some("JPY"), "GB" => Some("GBP"), "TR" => Some("TRY"), "BR" => Some("BRL"),
        "MX" => Some("MXN"), "IN" => Some("INR"), "ID" => Some("IDR"), "VN" => Some("VND"),
        "TH" => Some("THB"), "MY" => Some("MYR"), "SG" => Some("SGD"), "KR" => Some("KRW"),
        "AU" => Some("AUD"), "CA" => Some("CAD"), "DE" | "NL" | "IE" | "FR" | "ES" => Some("EUR"),
        "PL" => Some("PLN"), "AR" => Some("ARS"), "SA" => Some("SAR"), "AE" => Some("AED"),
        "ZA" => Some("ZAR"), "CH" => Some("CHF"), "NZ" => Some("NZD"),
        _ => None,
    }
}

pub fn browser_profile(country: &str) -> (&'static str, &'static str) {
    match country.trim().to_ascii_uppercase().as_str() {
        "US" => ("en-US", "America/New_York"), "PH" => ("en-PH", "Asia/Manila"),
        "CL" => ("es-CL", "America/Santiago"), "EG" => ("ar-EG", "Africa/Cairo"),
        "JP" => ("ja-JP", "Asia/Tokyo"), "GB" => ("en-GB", "Europe/London"),
        "TR" => ("tr-TR", "Europe/Istanbul"), "BR" => ("pt-BR", "America/Sao_Paulo"),
        "MX" => ("es-MX", "America/Mexico_City"), "IN" => ("en-IN", "Asia/Kolkata"),
        "ID" => ("id-ID", "Asia/Jakarta"), "VN" => ("vi-VN", "Asia/Ho_Chi_Minh"),
        "TH" => ("th-TH", "Asia/Bangkok"), "MY" => ("en-MY", "Asia/Kuala_Lumpur"),
        "SG" => ("en-SG", "Asia/Singapore"), "KR" => ("ko-KR", "Asia/Seoul"),
        "AU" => ("en-AU", "Australia/Sydney"), "CA" => ("en-CA", "America/Toronto"),
        "DE" => ("de-DE", "Europe/Berlin"), "NL" => ("nl-NL", "Europe/Amsterdam"),
        "PL" => ("pl-PL", "Europe/Warsaw"), "AR" => ("es-AR", "America/Argentina/Buenos_Aires"),
        "SA" => ("ar-SA", "Asia/Riyadh"), "AE" => ("en-AE", "Asia/Dubai"),
        "ZA" => ("en-ZA", "Africa/Johannesburg"), "IE" => ("en-IE", "Europe/Dublin"),
        "FR" => ("fr-FR", "Europe/Paris"), "CH" => ("de-CH", "Europe/Zurich"),
        "ES" => ("es-ES", "Europe/Madrid"), "NZ" => ("en-NZ", "Pacific/Auckland"),
        _ => ("en-US", "America/New_York"),
    }
}

fn normalize_pm_token(v: &str) -> String {
    let s = v.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    match s.as_str() {
        "kakao" => "kakao_pay".to_string(),
        "card_payment" | "direct_card" => "card".to_string(),
        "go_pay" => "gopay".to_string(), "grab_pay" => "grabpay".to_string(),
        _ => s,
    }
}

/// 递归收集支付方式字段。返回规范化的可见方式，保留首次出现顺序。
pub fn collect_stripe_methods(payload: &JsonValue, keys: &[&str]) -> Vec<String> {
    fn walk(v: &JsonValue, keys: &[&str], want: &str, out: &mut Vec<String>, depth: usize) {
        if depth > 12 { return; }
        match v {
            JsonValue::Object(m) => {
                for (k, val) in m {
                    if k.eq_ignore_ascii_case(want) {
                        fn add(x: &JsonValue, out: &mut Vec<String>) {
                            match x {
                                JsonValue::String(s) => {
                                    let t = normalize_pm_token(s);
                                    if !t.is_empty() && !out.contains(&t) { out.push(t); }
                                }
                                JsonValue::Array(a) => for y in a { add(y, out); },
                                JsonValue::Object(o) => {
                                    if let Some(s) = o.get("type").or_else(|| o.get("payment_method_type")).or_else(|| o.get("id")).and_then(JsonValue::as_str) { add(&JsonValue::String(s.to_string()), out); }
                                }
                                _ => {}
                            }
                        }
                        add(val, out);
                    }
                    if val.is_object() || val.is_array() { walk(val, keys, want, out, depth + 1); }
                }
            }
            JsonValue::Array(a) => for x in a { walk(x, keys, want, out, depth + 1); },
            _ => {}
        }
    }
    let mut out = Vec::new();
    // Collect in caller-specified key priority order (standard inventory, then specs),
    // not in JSON object key order.
    for want in keys { walk(payload, keys, want, &mut out, 0); }
    out
}

fn minor_units(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64)),
        JsonValue::String(s) => {
            let t = s.trim().replace(',', "");
            if !t.is_empty() && t.trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) { t.parse().ok() } else { None }
        }
        // Stripe 用 amount；OpenAI 自定义 Checkout（oaics_）的 checkout_state 用
        // minorUnitsAmount 且同级 amount 为 null（2026-12-20 真机实测），必须继续找下一个键。
        JsonValue::Object(_) => [
            "amount",
            "value",
            "unit_amount",
            "amount_minor",
            "minorUnitsAmount",
            "minor_units_amount",
        ]
        .iter()
        .find_map(|k| v.get(*k).and_then(minor_units)),
        _ => None,
    }
}

fn nested_path<'a>(root: &'a JsonValue, path: &[&str]) -> Option<&'a JsonValue> {
    path.iter().try_fold(root, |cur, key| cur.get(*key))
}

fn json_truthy(v: &JsonValue) -> bool {
    match v {
        JsonValue::Bool(b) => *b,
        JsonValue::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && f.is_finite()),
        JsonValue::String(s) => !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("false") && s.trim() != "0",
        _ => false,
    }
}

/// 提取「实际应付」金额（单位为最小货币单位），优先级与 Go `trialprobe` 及参考路径一致。
/// 会展开 checkout_session/session/data/result/payload/checkout_state 等包装；排除 taxInclusive 税额字段；
/// 并支持 Stripe 试用的 `invoice.billing_cycle_anchor && !has_prorations => 0` 兜底。
pub fn extract_payable_amount(payload: &JsonValue) -> Option<i64> {
    const FALLBACK_PATHS: &[&[&str]] = &[
        &["invoice", "amount_due"], &["elements_options", "amount"],
        &["payment_intent", "amount"], &["amount_due"], &["checkout_amount_minor"],
        &["amount_total"], &["total", "due"], &["total", "total"],
    ];
    fn walk(v: &JsonValue, out: &mut Vec<JsonValue>, depth: usize) {
        if depth > 10 { return; }
        let Some(m) = v.as_object() else { return };
        out.push(v.clone());
        for k in ["checkout_session","checkoutSession","session","checkout","data","result","payload","response","checkout_state","checkoutState","checkout_snapshot","checkoutSnapshot"] {
            if let Some(n)=m.get(k) { if n.is_object() { walk(n,out,depth+1); } }
        }
    }
    let mut nodes = Vec::new();
    walk(payload, &mut nodes, 0);
    // 1. 最权威字段：total_summary.due（对齐 Go `trialprobe/checkout.go:169`）。
    for node in &nodes {
        if let Some(v) = nested_path(node, &["total_summary", "due"]) {
            if let Some(n) = minor_units(v) { return Some(n); }
        }
    }
    // 2. 对齐 Go `trialprobe/checkout.go:171-178`：省略 total_summary.due 时，
    //    Stripe 试用页若 invoice.billing_cycle_anchor 为真且 has_prorations != true，
    //    即代表首期 0 元（优先于 invoice.amount_due 里的后续续费金额）。
    for node in &nodes {
        if let Some(inv) = node.get("invoice").and_then(JsonValue::as_object) {
            let anchor = inv.get("billing_cycle_anchor").is_some_and(json_truthy);
            let prorated = inv.get("has_prorations").and_then(JsonValue::as_bool) == Some(true);
            if anchor && !prorated {
                return Some(0);
            }
        }
    }
    // 3. 依次回退其余金额路径（含 OpenAI 自定义 Checkout 的 checkout_state.total.total.minorUnitsAmount）。
    for node in &nodes {
        for path in FALLBACK_PATHS {
            if let Some(v) = nested_path(node, path) {
                if let Some(n) = minor_units(v) { return Some(n); }
            }
        }
    }
    None
}

pub fn extract_stripe_currency(payload: &JsonValue) -> String {
    fn walk(v: &JsonValue) -> Option<String> {
        match v {
            JsonValue::Object(m) => {
                for (k, val) in m {
                    if (k.eq_ignore_ascii_case("currency") || k.eq_ignore_ascii_case("currency_code")) && val.as_str().is_some_and(|s| s.trim().len()==3 && s.trim().chars().all(|c| c.is_ascii_alphabetic())) {
                        return Some(val.as_str().unwrap().trim().to_ascii_uppercase());
                    }
                    if val.is_object() || val.is_array() { if let Some(c)=walk(val){return Some(c);} }
                }
                None
            }
            JsonValue::Array(a) => a.iter().find_map(walk),
            _ => None,
        }
    }
    walk(payload).unwrap_or_default()
}

pub fn stripe_offer_state(amount: Option<i64>) -> String {
    match amount {
        Some(0) => "zero_due".to_string(), Some(_) => "nonzero_due".to_string(), None => "unknown_amount".to_string(),
    }
}

/// 与参考 `qualification_label` 一致的徽章文案；判定只看稳定 state/decision，不看文案。
pub fn payment_decision_label(state: &str, decision: &str, method_label: &str, checkout_kind: &str, risk_blocked: bool) -> String {
    match state {
        PAYMENT_ELIGIBLE => {
            let mut label = if method_label.is_empty() { "可用".to_string() } else { format!("可用·{method_label}") };
            match checkout_kind {
                "oaics" => label.push_str("（自定义）"),
                "stripe" => label.push_str("（Stripe）"),
                _ => {}
            }
            label
        }
        PAYMENT_INELIGIBLE => match decision {
            "nonzero_offer" => "无0元优惠".to_string(),
            "checkout_currency_mismatch" => "币种不符".to_string(),
            "checkout_country_mismatch" | "method_country_mismatch" => "无可用方式·地区不符".to_string(),
            _ => "无可用方式".to_string(),
        },
        PAYMENT_AUTH_INVALID => "AT失效".to_string(),
        PAYMENT_PROBE_FAILED if risk_blocked => "风控拦截".to_string(),
        PAYMENT_PROBE_FAILED => "检测失败".to_string(),
        _ => "未确定".to_string(),
    }
}

fn payment_failure(mut out: PaymentResult, state: &str, code: &str, stage: &str, error: String) -> PaymentResult {
    out.state = state.to_string();
    out.label = payment_decision_label(state, code, "", &out.checkout_kind, code == "checkout_risk_blocked");
    out.conclusive = false;
    out.error = error;
    out.error_code = code.to_string();
    out.error_stage = stage.to_string();
    out.ok = false;
    out
}

fn form_encode(s: &str) -> String {
    let mut o=String::new(); for b in s.as_bytes(){ if b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'~'){o.push(*b as char)}else{o.push_str(&format!("%{b:02X}"))}} o
}

fn cookie_header_for_payment(raw: &str, did: &str) -> String {
    let mut c=raw.trim().to_string();
    if c.starts_with('[') || c.starts_with('{') {
        if let Ok(v)=serde_json::from_str::<JsonValue>(&c) {
            let arr=v.as_array().cloned().or_else(||v.get("cookies").and_then(JsonValue::as_array).cloned()).unwrap_or_default();
            c=arr.iter().filter_map(|x| Some(format!("{}={}",x.get("name")?.as_str()?,x.get("value")?.as_str()?))).collect::<Vec<_>>().join("; ");
        }
    }
    if super::auth::cookie_value(&c,"oai-did").map(|s|s.is_empty()).unwrap_or(true) {
        if c.is_empty(){c=format!("oai-did={did}");}else{c.push_str(&format!("; oai-did={did}"));}
    }
    c
}

fn checkout_post_headers(builder:&super::auth::AuthRequestBuilder,token:&str,account_id:&str,did:&str,cookie:&str)->Vec<(String,String)>{
    let mut h=vec![
        ("authorization".into(),format!("Bearer {token}")),("accept".into(),"application/json".into()),
        ("content-type".into(),"application/json".into()),("origin".into(),"https://chatgpt.com".into()),
        ("referer".into(),"https://chatgpt.com/".into()),("oai-device-id".into(),did.to_string()),
        ("oai-language".into(),builder.primary_language().to_string()),("x-openai-target-path".into(),"/backend-api/payments/checkout".into()),
        ("x-openai-target-route".into(),"/backend-api/payments/checkout".into()),
        ("cookie".into(),cookie.to_string()),
    ];
    if !account_id.is_empty(){h.push(("ChatGPT-Account-ID".into(),account_id.to_string()));}
    builder.xhr_wire_headers(h)
}

/// `oaics_` 自定义结账只读 GET：同源 fetch 没有 JSON 请求体，不能复用 POST 的
/// content-type/origin，也不能把 target path 写死为创建结账的 POST 路由；目标必须
/// 指向实际读取的 `/{processor}/{sid}` 证据路径。
fn checkout_get_headers(builder:&super::auth::AuthRequestBuilder,token:&str,account_id:&str,did:&str,cookie:&str,target_path:&str)->Vec<(String,String)>{
    let mut h=vec![
        ("authorization".into(),format!("Bearer {token}")),("accept".into(),"application/json".into()),
        ("referer".into(),"https://chatgpt.com/".into()),("oai-device-id".into(),did.to_string()),
        ("oai-language".into(),builder.primary_language().to_string()),
        ("x-openai-target-path".into(),target_path.to_string()),
        ("x-openai-target-route".into(),target_path.to_string()),
        ("cookie".into(),cookie.to_string()),
    ];
    if !account_id.is_empty(){h.push(("ChatGPT-Account-ID".into(),account_id.to_string()));}
    builder.xhr_wire_headers(h)
}

/// 真实支付资格探测：仅创建一次性 Checkout + 读取应付金额/支付方式即停止。
pub async fn probe_payment(cfg:&RegisterConfig,account_id:i64,token:&str,cookies:&str,method:&str,country:&str)->PaymentResult{
    probe_payment_with_campaign(cfg, account_id, token, cookies, method, country, None).await
}

/// 同 [`probe_payment`]，允许传入当前账号检出的实际 Plus campaign ID（空则默认 `plus-1-month-free`）。
pub async fn probe_payment_with_campaign(
    cfg: &RegisterConfig,
    account_id: i64,
    token: &str,
    cookies: &str,
    method: &str,
    country: &str,
    campaign_id: Option<&str>,
) -> PaymentResult {
    probe_payment_at(cfg, account_id, token, cookies, method, country, campaign_id, CHATGPT_BASE).await
}

async fn probe_payment_at(
    cfg: &RegisterConfig,
    account_id: i64,
    token: &str,
    cookies: &str,
    method: &str,
    country: &str,
    campaign_id: Option<&str>,
    origin: &str,
) -> PaymentResult {
    let mut out=PaymentResult{requested:true,payment_method:method.to_string(),country:country.trim().to_ascii_uppercase(),country_source:if country.trim().is_empty(){"missing".into()}else{"explicit".into()},checked_at:store::now_ts(),..Default::default()};
    let token=token.trim();
    if token.is_empty(){return payment_failure(out,PAYMENT_AUTH_INVALID,"missing_access_token","auth","missing_access_token".into());}
    let m=normalize_pm_token(method);
    if m!="direct_card" && m!="card" { return payment_failure(out,PAYMENT_UNKNOWN,"unsupported_method","method_selection","目前支付资格仅实现 direct_card（Stripe卡）只读探针".into()); }
    let Some(currency)=market_currency(&out.country) else { return payment_failure(out,PAYMENT_UNKNOWN,"country_currency_unknown","method_selection","country_currency_unknown".into()); };
    out.currency=currency.to_string();
    let claims=oauth_export::extract_claims(token,"",0);
    if claims.exp_unix > 0 && claims.exp_unix <= out.checked_at + 30 {
        return payment_failure(out, PAYMENT_AUTH_INVALID, "token_expired", "auth", "token_expired".into());
    }
    let (rc, _account)=match pinned_probe_cfg(cfg,account_id).await{Ok(v)=>v,Err(e)=>return payment_failure(out,PAYMENT_PROBE_FAILED,"account_route_error","transport",safe_http_error(&e))};
    let proxy=rc.proxy_for_account(rc.account_index);
    let policy=http::RetryPolicy{max_attempts:3,base_delay_ms:300,retry_on_429:true};
    let client=std::sync::Arc::new(match http::Client::build_with_emulation(&rc.user_agent,proxy.as_deref(),policy,rc.emulation_profile()){Ok(c)=>c.with_fingerprint_hints(rc.fingerprint.as_ref()),Err(e)=>return payment_failure(out,PAYMENT_PROBE_FAILED,"client_build_failed","transport",safe_http_error(&e))});
    let did=stable_probe_device_id(cookies,&rc,account_id);
    let builder=rc.auth_builder(&did);
    let cookie=cookie_header_for_payment(cookies,&did);
    let mut headers=checkout_post_headers(&builder,token,&claims.chatgpt_account_id,&did,&cookie);
    // Optional advisory checkout Sentinel pair. Missing pair often surfaces as risk 400; log why.
    if origin == CHATGPT_BASE {
        let source = sentinel::live_tiered_or_local_with_client(
            std::sync::Arc::clone(&client),
            &rc.user_agent,
            &rc.accept_language,
            rc.fingerprint.as_ref(),
            proxy.as_deref(),
            None,
            None,
        );
        match source.token_async("chatgpt_checkout",&did).await{
            Ok(st)=>{if !st.token.is_empty(){headers.push(("openai-sentinel-token".into(),st.token));} if let Some(so)=st.so_token.filter(|s|!s.is_empty()){headers.push(("openai-sentinel-so-token".into(),so));}},
            Err(e)=>warn!("[qualification] checkout sentinel 获取失败（继续，由上游风险响应决定）: {e:#}"),
        }
    }
    let campaign = campaign_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(PLUS_CAMPAIGN_ID);
    let mut payload=json!({
        "entry_point":"all_plans_pricing_modal","plan_name":"chatgptplusplan",
        "billing_details":{"country":out.country,"currency":currency},
        "checkout_ui_mode":"custom",
        "promo_campaign":{"promo_campaign_id":campaign,"is_coupon_from_query_param":false}
    });
    let origin_base = origin.trim().trim_end_matches('/');
    let checkout_url = format!("{origin_base}/backend-api/payments/checkout");
    let spec=RequestSpec::post_json("qualification.checkout_create",checkout_url.clone(),Some(headers.clone()),Some(payload.clone()));
    let mut resp=match client.execute(&spec).await{Ok(r)=>r,Err(e)=>return payment_failure(out,PAYMENT_PROBE_FAILED,"checkout_transport_failed","checkout_create",safe_http_error(&e))};
    let mut country_fallback = false;
    if !(200..300).contains(&resp.status) {
        let low = http::body_string(&resp).to_ascii_lowercase();
        // 对齐 Go `trialprobe/checkout.go:99-106`：账单国家与代理出口国家不一致时，去掉 billing_details 自动重试一次。
        if low.contains("billing country must match") || low.contains("country must match request country") {
            if let Some(obj) = payload.as_object_mut() {
                obj.remove("billing_details");
            }
            let retry_spec = RequestSpec::post_json("qualification.checkout_create_fallback", checkout_url, Some(headers), Some(payload));
            resp = match client.execute(&retry_spec).await {
                Ok(r) => r,
                Err(e) => return payment_failure(out, PAYMENT_PROBE_FAILED, "checkout_transport_failed", "checkout_create", safe_http_error(&e)),
            };
            country_fallback = true;
            out.country_source = "checkout_fallback".into();
        }
    }
    out.http_status=resp.status;let body=http::body_string(&resp);let val=serde_json::from_str::<JsonValue>(body.trim()).unwrap_or(JsonValue::Null);
    if resp.status==401||resp.status==403{return payment_failure(out,PAYMENT_AUTH_INVALID,if resp.status==401{"checkout_unauthorized"}else{"checkout_forbidden"},"checkout_create",format!("checkout HTTP {}",resp.status));}
    if !(200..300).contains(&resp.status){
        let detail=val.get("detail");
        let dt=detail.map(|d|d.as_str().map(str::to_string).unwrap_or_else(||d.to_string())).unwrap_or_default();
        let low=dt.to_ascii_lowercase();
        if low.contains("unusual activity") {return payment_failure(out,PAYMENT_PROBE_FAILED,"checkout_risk_blocked","checkout_create","上游风控 unusual activity".into());}
        if low.contains("billing country must match")||low.contains("country must match request country"){let mut x=payment_failure(out,PAYMENT_INELIGIBLE,"checkout_country_mismatch","checkout_create",dt);x.conclusive=true;x.ok=true;x.label=payment_decision_label(PAYMENT_INELIGIBLE,"checkout_country_mismatch","","",false);return x;}
        return payment_failure(out,PAYMENT_PROBE_FAILED,&format!("checkout_http_{}",resp.status),"checkout_create",format!("checkout HTTP {}",resp.status));
    }
    if !val.is_object(){return payment_failure(out,PAYMENT_PROBE_FAILED,"checkout_bad_response","checkout_response","checkout response not JSON object".into());}
    if country_fallback {
        if let Some(fb_country) = val.get("billing_details").and_then(|b| b.get("country")).and_then(JsonValue::as_str).map(str::trim).filter(|s| s.len() == 2) {
            out.country = fb_country.to_ascii_uppercase();
        }
    }
    let sid=val.get("checkout_session_id").or_else(||val.get("session_id")).or_else(||val.get("id")).map(|v|value_text(Some(v))).unwrap_or_default();
    let inline_amount = extract_payable_amount(&val);
    let inline_methods = collect_stripe_methods(&val, &["payment_method_types", "payment_method_specs"]);
    let use_inline = inline_amount.is_some() && (!inline_methods.is_empty() || !(sid.starts_with("cs_") || sid.starts_with("oaics_")));

    let evidence_status: u16;
    let evidence_source: &str;
    let evidence: JsonValue;
    if use_inline {
        out.checkout_session_id = sid.clone();
        out.checkout_kind = if sid.starts_with("oaics_") { "oaics".into() } else if sid.starts_with("cs_") { "stripe".into() } else { "inline".into() };
        evidence_status = resp.status;
        evidence_source = "checkout_inline";
        evidence = val;
    } else {
        if !(sid.starts_with("cs_")||sid.starts_with("oaics_")){return payment_failure(out,PAYMENT_PROBE_FAILED,"checkout_session_missing","checkout_response","checkout response missing session id".into());}
        out.checkout_session_id=sid.clone();
        let processor=val.get("processor_entity").map(|v|value_text(Some(v))).filter(|s|!s.is_empty()).unwrap_or_else(||if out.country=="US"{"openai_llc".into()}else{"openai_ie".into()});
        out.processor_entity=processor.clone();
        let pk=val.get("publishable_key").map(|v|value_text(Some(v))).filter(|s|!s.is_empty()).unwrap_or_else(||DEFAULT_STRIPE_PK.to_string());
        if sid.starts_with("oaics_") {
            if processor.is_empty() || !processor.chars().filter(|c| *c != '_').all(|c| c.is_ascii_alphabetic()) {
                return payment_failure(out,PAYMENT_PROBE_FAILED,"checkout_session_invalid","checkout_response","custom checkout processor invalid".into());
            }
            let target_path=format!("/backend-api/payments/checkout/{processor}/{sid}");
            let url=format!("{origin_base}{target_path}");
            let gh=checkout_get_headers(&builder,token,&claims.chatgpt_account_id,&did,&cookie,&target_path);
            let get_spec=RequestSpec::get("qualification.custom_checkout",url).with_headers(gh);
            let gresp=match client.execute(&get_spec).await{Ok(r)=>r,Err(e)=>return payment_failure(out,PAYMENT_PROBE_FAILED,"custom_checkout_transport_failed","custom_checkout",safe_http_error(&e))};
            evidence_status=gresp.status;evidence_source="custom_checkout";out.checkout_kind="oaics".into();
            if !(200..300).contains(&gresp.status){let code=if gresp.status==401||gresp.status==403{"custom_checkout_unauthorized"}else{"custom_checkout_failed"};return payment_failure(out,PAYMENT_PROBE_FAILED,code,"custom_checkout",format!("custom checkout HTTP {}",gresp.status));}
            let body=http::body_string(&gresp);
            let Ok(v)=serde_json::from_str::<JsonValue>(body.trim()) else{return payment_failure(out,PAYMENT_PROBE_FAILED,"custom_checkout_bad_json","custom_checkout","custom checkout invalid JSON".into());};
            if !v.is_object(){return payment_failure(out,PAYMENT_PROBE_FAILED,"custom_checkout_bad_json","custom_checkout","custom checkout non-object JSON".into());}
            evidence=v;
        } else {
            let (browser_locale,browser_tz)=browser_profile(&out.country);
            let params=[
                ("browser_locale",browser_locale.to_string()),("browser_timezone",browser_tz.to_string()),
                ("elements_session_client[client_betas][0]","custom_checkout_server_updates_1".into()),
                ("elements_session_client[client_betas][1]","custom_checkout_manual_approval_1".into()),
                ("elements_session_client[elements_init_source]","custom_checkout".into()),
                ("elements_session_client[referrer_host]","chatgpt.com".into()),
                ("elements_session_client[stripe_js_id]",uuid::Uuid::new_v4().to_string()),
                ("elements_session_client[locale]","en".into()),("elements_session_client[is_aggregation_expected]","false".into()),
                ("elements_options_client[saved_payment_method][enable_save]","never".into()),
                ("elements_options_client[saved_payment_method][enable_redisplay]","never".into()),
                ("key",pk),("_stripe_version",DEFAULT_STRIPE_VERSION.to_string()),
            ];
            let form=params.iter().map(|(k,v)|format!("{}={}",form_encode(k),form_encode(v))).collect::<Vec<_>>().join("&");
            let stripe_url=format!("https://api.stripe.com/v1/payment_pages/{sid}/init");
            let stripe_headers=vec![
                ("accept".into(),"application/json".into()),
                ("origin".into(),"https://chatgpt.com".into()),
                ("referer".into(),"https://chatgpt.com/".into()),
                ("sec-fetch-site".into(),"cross-site".into()),
            ];
            let stripe_headers=builder.xhr_wire_headers(stripe_headers);
            let stripe_spec=RequestSpec::post_form("qualification.stripe_init",stripe_url,Some(stripe_headers),form);
            let sresp=match client.execute(&stripe_spec).await{Ok(r)=>r,Err(e)=>return payment_failure(out,PAYMENT_PROBE_FAILED,"stripe_init_transport_failed","stripe_init",safe_http_error(&e))};
            evidence_status=sresp.status;evidence_source="stripe_init";out.checkout_kind="stripe".into();
            if !(200..300).contains(&sresp.status){let code=if sresp.status==401||sresp.status==403{"stripe_init_unauthorized"}else{"stripe_init_failed"};return payment_failure(out,PAYMENT_PROBE_FAILED,code,"stripe_init",format!("stripe init HTTP {}",sresp.status));}
            let sbody=http::body_string(&sresp);
            let sval=serde_json::from_str::<JsonValue>(sbody.trim()).ok().or_else(||sbody.lines().rev().find_map(|l|l.strip_prefix("data:").and_then(|s|serde_json::from_str::<JsonValue>(s.trim()).ok())));
            let Some(v)=sval.filter(JsonValue::is_object) else {return payment_failure(out,PAYMENT_PROBE_FAILED,"stripe_init_bad_json","stripe_init","stripe init invalid JSON".into());};
            evidence=v;
        }
    }
    out.http_status=evidence_status;
    if crate::env_compat::var_os("QUALIFICATION_DEBUG_EVIDENCE").is_some() {
        eprintln!("[qualification-debug] evidence_source={evidence_source} evidence={evidence}");
    }
    let amount=extract_payable_amount(&evidence);let raw_cur=extract_stripe_currency(&evidence);let currency_present=!raw_cur.is_empty();let actual_cur=if currency_present{raw_cur.clone()}else{currency.to_string()};
    let expected_cur = if country_fallback && currency_present { actual_cur.as_str() } else { currency };
    out.currency = actual_cur.clone();
    let pm=collect_stripe_methods(&evidence,&["payment_method_types","payment_method_specs"]);let ordered=collect_stripe_methods(&evidence,&["ordered_payment_method_types"]);let custom=collect_stripe_methods(&evidence,&["custom_payment_methods","customPaymentMethods"]);let mut all=pm.clone();for x in ordered.iter().chain(custom.iter()){if !all.contains(x){all.push(x.clone());}}
    let available=if all.is_empty(){if evidence_source=="checkout_inline"&&amount.is_some(){Some(true)}else{None}}else{Some(all.iter().any(|x|x=="card"))};
    let (mut state,mut decision,mut err)=(PAYMENT_UNKNOWN.to_string(),"checkout_amount_unknown".to_string(),String::new());
    if available==Some(false)&&currency_present&&actual_cur!=expected_cur{state=PAYMENT_UNKNOWN.into();decision="checkout_currency_mismatch".into();}
    else if available==Some(true)&&!currency_present{state=PAYMENT_UNKNOWN.into();decision="checkout_currency_unknown".into();}
    else if available==Some(true)&&actual_cur!=expected_cur{state=PAYMENT_INELIGIBLE.into();decision="checkout_currency_mismatch".into();}
    else if available==Some(true)&&amount.is_none(){state=PAYMENT_UNKNOWN.into();decision="checkout_amount_unknown".into();}
    else if available==Some(true)&&amount!=Some(0){state=PAYMENT_INELIGIBLE.into();decision="nonzero_offer".into();}
    else if available==Some(true){state=PAYMENT_ELIGIBLE.into();decision="payment_method_available".into();}
    else if available==Some(false){state=PAYMENT_INELIGIBLE.into();decision="payment_method_unavailable".into();}
    if state==PAYMENT_UNKNOWN{err=decision.clone();}
    let conclusive=state==PAYMENT_ELIGIBLE||state==PAYMENT_INELIGIBLE;
    let label="卡支付";
    let badge=payment_decision_label(&state,&decision,label,&out.checkout_kind,false);
    let row=PaymentRow{payment_method:PAYMENT_DEFAULT_METHOD.into(),method_label:label.into(),state:state.clone(),label:badge.clone(),eligible:if state==PAYMENT_ELIGIBLE{Some(true)}else if state==PAYMENT_INELIGIBLE{Some(false)}else{None},conclusive,decision:decision.clone(),error:err.clone(),error_code:err.clone(),error_stage:if err.is_empty(){String::new()}else{"capability_classification".into()},http_status:evidence_status,amount_minor:amount,currency:actual_cur,currency_present,amount_present:amount.is_some(),offer_state:stripe_offer_state(amount),payment_method_types:all.clone(),ordered_payment_method_types:ordered,custom_payment_methods:custom,checkout_session_present:!out.checkout_session_id.is_empty(),checkout_kind:out.checkout_kind.clone(),evidence_source:evidence_source.into()};
    out.conclusive=conclusive;out.ok=conclusive;out.state=state.clone();out.label=badge;out.eligible_methods=if state==PAYMENT_ELIGIBLE{vec![PAYMENT_DEFAULT_METHOD.into()]}else{vec![]};out.amount_minor=amount;out.error=err.clone();out.error_code=err;out.error_stage=if out.error.is_empty(){String::new()}else{"capability_classification".into()};out.methods=vec![row];
    out
}

/// 从DB读取账号、显式执行一次支付资格探测并落库；未请求 payment 的纯优惠检测不受影响。
pub async fn check_payment_for_account(cfg:&RegisterConfig,account_id:i64,method:&str,country:&str)->Result<PaymentResult>{
    check_payment_for_account_with_campaign(cfg, account_id, method, country, None).await
}

pub async fn check_payment_for_account_with_campaign(cfg:&RegisterConfig,account_id:i64,method:&str,country:&str,campaign_id:Option<&str>)->Result<PaymentResult>{
    let store=store::Store::open(&cfg.db_path)?;store.init()?;let Some((_id,acc))=store.get_account_with_id(account_id)?else{anyhow::bail!("账号 id={account_id} 不存在");};let binding=store.get_phone_binding(&acc.email)?;let token=token_for_account(&acc,binding.as_ref());let res=probe_payment_with_campaign(cfg,account_id,&token,&acc.cookies,method,country,campaign_id).await;store.save_payment_result(account_id,&res)?;info!(id=account_id,state=%res.state,amount=?res.amount_minor,currency=%res.currency,"支付资格检测完成");Ok(res)
}

#[cfg(test)]
mod device_affinity_tests {
    use super::*;

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn promotion_and_payment_headers_restore_persisted_device_and_never_leak_navigation_headers() {
        let path = std::env::temp_dir().join(format!(
            "sentinel-qualification-device-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let store = store::Store::open(&path).unwrap();
        store.init().unwrap();
        let mut acc = store::Account::new("qualify@example.test", "pw");
        acc.cookies = "oai-did=real-account-did; foo=bar".into();
        let id = store.save_account(&acc).unwrap();
        let mut fp = super::super::fingerprint::DeviceFingerprint::generate_for_country(
            Some("qualification-profile"),
            Some("US"),
        );
        fp.timezone = "America/Los_Angeles".into();
        fp.lang = "en-US".into();
        fp.lang_full = "en-US,en;q=0.9,es;q=0.8".into();
        store.save_account_device_profile(id, &fp).unwrap();
        let cfg = RegisterConfig {
            db_path: path.clone(),
            proxy: Some("u-region-US-sid-{sid}-t-30:p@us.example.io:3010".into()),
            ..RegisterConfig::default()
        };

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (rc, loaded) = rt.block_on(pinned_probe_cfg(&cfg, id)).unwrap();
        assert!(loaded.is_some());
        assert_eq!(rc.fingerprint.as_ref().unwrap().fingerprint_id, fp.fingerprint_id);
        assert_eq!(rc.user_agent, fp.user_agent);
        assert_eq!(rc.accept_language, fp.lang_full);
        assert!(rc.emulation_profile().is_some());
        assert_eq!(rc.api_timezone_offset_min(), 480, "洛杉矶 JS getTimezoneOffset=+480");

        let did = stable_probe_device_id(&acc.cookies, &rc, id);
        assert_eq!(did, "real-account-did");
        let fallback1 = stable_probe_device_id("", &rc, id);
        let fallback2 = stable_probe_device_id("", &rc, id);
        assert_eq!(fallback1, fallback2, "无 cookie 时也必须稳定，不再每轮随机");
        assert_eq!(fallback1.chars().nth(14), Some('4'));

        let builder = rc.auth_builder(&did);
        let promo = promo_headers(&builder, "at", "personal", &did);
        assert_eq!(header(&promo, "authorization"), Some("Bearer at"));
        assert_eq!(header(&promo, "origin"), None, "同源只读 GET accounts/check 不应带 Origin");
        assert_eq!(header(&promo, "x-openai-target-path"), Some(ACCOUNTS_CHECK_PATH));
        assert_eq!(header(&promo, "oai-language"), Some(fp.lang.as_str()));
        assert_eq!(header(&promo, "accept-language"), Some(fp.lang_full.as_str()));
        assert_eq!(header(&promo, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
        assert_eq!(header(&promo, "sec-ch-ua-platform"), Some(fp.sec_ch_ua_platform.as_str()));
        assert_eq!(header(&promo, "sec-fetch-dest"), Some("empty"));
        assert_eq!(header(&promo, "sec-fetch-mode"), Some("cors"));
        assert_eq!(header(&promo, "sec-fetch-site"), Some("same-origin"));
        assert_eq!(header(&promo, "accept-encoding"), Some("gzip, deflate, br, zstd"));
        assert_eq!(header(&promo, "priority"), Some("u=1, i"));
        assert_eq!(header(&promo, "sec-fetch-user"), None);
        assert_eq!(header(&promo, "upgrade-insecure-requests"), None);

        let payment = checkout_post_headers(&builder, "at", "personal", &did, "oai-did=real-account-did");
        assert_eq!(header(&payment, "oai-language"), Some(fp.lang.as_str()));
        assert_eq!(header(&payment, "accept-language"), Some(fp.lang_full.as_str()));
        assert_eq!(header(&payment, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
        assert_eq!(header(&payment, "sec-fetch-dest"), Some("empty"));
        assert_eq!(header(&payment, "sec-fetch-mode"), Some("cors"));
        assert_eq!(header(&payment, "sec-fetch-site"), Some("same-origin"));
        assert_eq!(header(&payment, "sec-fetch-user"), None);
        assert_eq!(header(&payment, "upgrade-insecure-requests"), None);
        assert_eq!(header(&payment, "content-type"), Some("application/json"));
        assert_eq!(header(&payment, "origin"), Some("https://chatgpt.com"));
        assert_eq!(header(&payment, "x-openai-target-path"), Some("/backend-api/payments/checkout"));

        let target = "/backend-api/payments/checkout/card/oaics_wire_test";
        let custom_get = checkout_get_headers(&builder, "at", "personal", &did, "oai-did=real-account-did", target);
        assert_eq!(header(&custom_get, "authorization"), Some("Bearer at"));
        assert_eq!(header(&custom_get, "accept"), Some("application/json"));
        assert_eq!(header(&custom_get, "content-type"), None, "无 body 的 GET 不应带 POST content-type");
        assert_eq!(header(&custom_get, "origin"), None, "同源只读 GET 不应复用 POST origin");
        assert_eq!(header(&custom_get, "x-openai-target-path"), Some(target));
        assert_eq!(header(&custom_get, "x-openai-target-route"), Some(target));
        assert_eq!(header(&custom_get, "oai-language"), Some(fp.lang.as_str()));
        assert_eq!(header(&custom_get, "accept-language"), Some(fp.lang_full.as_str()));
        assert_eq!(header(&custom_get, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
        assert_eq!(header(&custom_get, "sec-fetch-dest"), Some("empty"));
        assert_eq!(header(&custom_get, "sec-fetch-mode"), Some("cors"));
        assert_eq!(header(&custom_get, "sec-fetch-site"), Some("same-origin"));
        assert_eq!(header(&custom_get, "priority"), Some("u=1, i"));
        assert_eq!(header(&custom_get, "sec-fetch-user"), None);
        assert_eq!(header(&custom_get, "upgrade-insecure-requests"), None);
        // 原始代理模板不得被 pinned_probe_cfg 污染，后续每账号仍可派生 {sid}。
        assert!(rc.proxy.as_deref().unwrap().contains("{sid}"));
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn custom_checkout_get_wire_has_no_post_body_headers_and_targets_session_path() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let fp = super::super::fingerprint::DeviceFingerprint::generate_for_country(
            Some("qualification-wire-get"),
            Some("US"),
        );
        let rc = RegisterConfig {
            fingerprint: Some(fp.clone()),
            ..RegisterConfig::default()
        };
        let builder = rc.auth_builder("did-wire");
        let target = "/backend-api/payments/checkout/card/oaics_wire_test";
        let custom_get = checkout_get_headers(
            &builder,
            "at",
            "acct-1",
            "did-wire",
            "oai-did=did-wire",
            target,
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
            String::from_utf8_lossy(&raw).into_owned()
        });
        let client = http::Client::build_with_emulation(
            &fp.user_agent,
            None,
            http::RetryPolicy { max_attempts: 1, base_delay_ms: 1, retry_on_429: false },
            Some(http::parse_emulation(&format!("Chrome{}", fp.chrome_major)).unwrap()),
        )
        .unwrap();
        let spec = RequestSpec::get("qualification.custom_checkout", format!("http://{addr}{target}"))
            .with_headers(custom_get);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let resp = rt.block_on(client.execute(&spec)).unwrap();
        assert_eq!(resp.status, 200);
        let raw = server.join().unwrap();
        let mut lines = raw.split("\r\n\r\n").next().unwrap_or("").lines();
        assert_eq!(lines.next(), Some(format!("GET {target} HTTP/1.1").as_str()));
        let wire: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        assert_eq!(header(&wire, "content-type"), None);
        assert_eq!(header(&wire, "origin"), None);
        assert_eq!(header(&wire, "x-openai-target-path"), Some(target));
        assert_eq!(header(&wire, "x-openai-target-route"), Some(target));
        assert_eq!(header(&wire, "accept"), Some("application/json"));
        assert_eq!(header(&wire, "authorization"), Some("Bearer at"));
        assert_eq!(header(&wire, "oai-device-id"), Some("did-wire"));
        assert_eq!(header(&wire, "oai-language"), Some(fp.lang.as_str()));
        assert_eq!(header(&wire, "sec-ch-ua"), Some(fp.sec_ch_ua.as_str()));
        assert_eq!(header(&wire, "sec-fetch-dest"), Some("empty"));
    }

    #[test]
    fn payment_probe_retries_without_billing_details_uses_campaign_and_reads_inline_checkout_state() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        fn read_http_request(stream: &mut std::net::TcpStream) -> (String, String) {
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if raw.len() >= end + content_len {
                        break;
                    }
                }
            }
            let end = header_end.unwrap_or(raw.len());
            let head = String::from_utf8_lossy(&raw[..end]).into_owned();
            let body = String::from_utf8_lossy(&raw[end..raw.len().min(end + content_len)]).into_owned();
            (head, body)
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (head, body) = read_http_request(&mut stream);
                let first_line = head.lines().next().unwrap_or("").to_string();
                let parsed: JsonValue = serde_json::from_str(body.trim()).unwrap_or(JsonValue::Null);
                seen.push((first_line, parsed));
                let (status, resp_body) = if idx == 0 {
                    ("400 Bad Request", r#"{"detail":"billing country must match request country"}"#)
                } else {
                    (
                        "200 OK",
                        r#"{"billing_details":{"country":"JP","currency":"JPY"},"checkout_session_id":"oaics_inline_1","checkout_state":{"currency":"JPY","total":{"total":{"amount":null,"minorUnitsAmount":0}}},"payment_method_types":["card"]}"#,
                    )
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
            }
            seen
        });

        let db_path = std::env::temp_dir().join(format!(
            "sentinel-pay-fallback-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let fp = super::super::fingerprint::DeviceFingerprint::generate_for_country(
            Some("pay-fallback-test"),
            Some("US"),
        );
        let mut cfg = RegisterConfig {
            db_path: db_path.clone(),
            fingerprint: Some(fp),
            ..RegisterConfig::default()
        };
        cfg.proxy = None;

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let res = rt.block_on(probe_payment_at(
            &cfg,
            1,
            "opaque-token",
            "oai-did=did-pay-1",
            "direct_card",
            "US",
            Some("plus-1-month-50-pct-off"),
            &format!("http://{addr}"),
        ));

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 2, "内联 checkout_state 命中后应短路，不发第 3 次 GET");
        assert_eq!(seen[0].0, "POST /backend-api/payments/checkout HTTP/1.1");
        assert_eq!(seen[0].1["promo_campaign"]["promo_campaign_id"], "plus-1-month-50-pct-off");
        assert_eq!(seen[0].1["billing_details"]["country"], "US");
        assert_eq!(seen[1].0, "POST /backend-api/payments/checkout HTTP/1.1");
        assert_eq!(seen[1].1["promo_campaign"]["promo_campaign_id"], "plus-1-month-50-pct-off");
        assert!(seen[1].1.get("billing_details").is_none(), "国家不符重试必须去掉 billing_details");

        assert!(res.ok);
        assert_eq!(res.state, PAYMENT_ELIGIBLE);
        assert_eq!(res.amount_minor, Some(0));
        assert_eq!(res.country, "JP");
        assert_eq!(res.country_source, "checkout_fallback");
        assert_eq!(res.currency, "JPY");
        assert_eq!(res.methods[0].evidence_source, "checkout_inline");
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn should_refresh_web_at_only_for_auth_or_missing_token_failures() {
        let auth_invalid = PromotionResult {
            ok: false,
            promotion_state: PROMO_AUTH_INVALID.to_string(),
            error: "token_invalid".to_string(),
            status_code: 401,
            ..Default::default()
        };
        assert!(should_refresh_web_at_for_promo(&auth_invalid));

        let missing_at = PromotionResult {
            ok: false,
            promotion_state: PROMO_PROBE_FAILED.to_string(),
            error: "missing_access_token".to_string(),
            ..Default::default()
        };
        assert!(should_refresh_web_at_for_promo(&missing_at));

        let transport_fail = PromotionResult {
            ok: false,
            promotion_state: PROMO_PROBE_FAILED.to_string(),
            error: "health_transport_connect".to_string(),
            ..Default::default()
        };
        assert!(!should_refresh_web_at_for_promo(&transport_fail));

        let cf_403 = PromotionResult {
            ok: false,
            promotion_state: PROMO_PROBE_FAILED.to_string(),
            error: "health_network_challenge".to_string(),
            status_code: 403,
            ..Default::default()
        };
        assert!(!should_refresh_web_at_for_promo(&cf_403));

        let ok_res = PromotionResult { ok: true, ..Default::default() };
        assert!(!should_refresh_web_at_for_promo(&ok_res));
    }
}

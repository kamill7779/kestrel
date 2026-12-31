//! OAuth 账号导出：`sub2api` 导入格式与 `CPA`（CLIProxyAPI `CodexTokenStorage`）格式。
//!
//! * 仅允许完整 OAuth 账号（`oauth_access_token` 与 `oauth_refresh_token` 均非空）导出；
//! * 两者均支持 **单 JSON** 与 **单号单文件 ZIP**（纯 Rust STORE 打包 + IEEE CRC-32，零新依赖）；
//! * 缺失的 `chatgpt_account_id` / `chatgpt_user_id` / `plan_type` / `expires_at` 通过 JWT payload 解码补齐。

use super::store::PhoneBinding;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Map, Value as JsonValue};
use std::collections::HashSet;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuthClaims {
    pub chatgpt_account_id: String,
    pub chatgpt_user_id: String,
    pub plan_type: String,
    pub exp_unix: i64,
    /// `access_token` JWT 的 `https://api.openai.com/profile.phone_number_verified == true`
    pub phone_number_verified: bool,
}

/// 解析 JWT payload（不做验签，仅读取元数据字段；容忍带或不带 `=` padding）。
pub fn decode_jwt_claims(token: &str) -> Option<JsonValue> {
    let payload = token.trim().split('.').nth(1)?;
    if payload.is_empty() || payload.len() > (128 << 10) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn str_at(v: Option<&JsonValue>) -> String {
    v.and_then(|x| x.as_str()).map(str::trim).unwrap_or("").to_string()
}

fn first_non_empty(vals: &[String]) -> String {
    vals.iter().find(|s| !s.is_empty()).cloned().unwrap_or_default()
}

fn exp_from_claims(v: &JsonValue) -> i64 {
    v.get("exp")
        .and_then(|x| x.as_f64())
        .filter(|n| n.is_finite() && *n > 0.0 && *n < 253_402_300_800.0)
        .map(|n| n as i64)
        .unwrap_or(0)
}

pub fn normalize_plan(raw: &str) -> String {
    let v = raw.trim().to_ascii_lowercase();
    if v.is_empty() || v == "unknown" {
        return String::new();
    }
    for plan in ["enterprise", "team", "pro", "plus", "free"] {
        if v.contains(plan) {
            return plan.to_string();
        }
    }
    if v == "go"
        || v.contains("chatgptgo")
        || v.contains("chatgpt_go")
        || v.contains("chatgpt-go")
        || v.starts_with("go_")
        || v.starts_with("go-")
    {
        return "go".to_string();
    }
    v
}

/// 从 `access_token` 与 `id_token` 提取 OAuth 元数据（优先 `access_token`）。
pub fn extract_claims(access_token: &str, id_token: &str, stored_exp: i64) -> OAuthClaims {
    let at = decode_jwt_claims(access_token).unwrap_or(JsonValue::Null);
    let id = decode_jwt_claims(id_token).unwrap_or(JsonValue::Null);
    let at_auth = at.get("https://api.openai.com/auth");
    let id_auth = id.get("https://api.openai.com/auth");

    let chatgpt_account_id = first_non_empty(&[
        str_at(at_auth.and_then(|a| a.get("chatgpt_account_id"))),
        str_at(at_auth.and_then(|a| a.get("account_id"))),
        str_at(at.get("account_id")),
        str_at(id_auth.and_then(|a| a.get("chatgpt_account_id"))),
        str_at(id_auth.and_then(|a| a.get("account_id"))),
        str_at(id.get("account_id")),
    ]);
    let chatgpt_user_id = first_non_empty(&[
        str_at(at_auth.and_then(|a| a.get("chatgpt_user_id"))),
        str_at(at_auth.and_then(|a| a.get("user_id"))),
        str_at(id_auth.and_then(|a| a.get("chatgpt_user_id"))),
        str_at(id_auth.and_then(|a| a.get("user_id"))),
        str_at(at.get("sub")),
        str_at(id.get("sub")),
    ]);
    let plan_raw = first_non_empty(&[
        str_at(at_auth.and_then(|a| a.get("chatgpt_plan_type"))),
        str_at(at.get("chatgpt_plan_type")),
        str_at(at.get("plan_type")),
        str_at(id_auth.and_then(|a| a.get("chatgpt_plan_type"))),
        str_at(id.get("plan_type")),
    ]);
    let exp_unix = if stored_exp > 0 {
        stored_exp
    } else {
        let e = exp_from_claims(&at);
        if e > 0 { e } else { exp_from_claims(&id) }
    };
    let phone_number_verified = at
        .get("https://api.openai.com/profile")
        .and_then(|p| p.get("phone_number_verified"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    OAuthClaims {
        chatgpt_account_id,
        chatgpt_user_id,
        plan_type: normalize_plan(&plan_raw),
        exp_unix,
        phone_number_verified,
    }
}

/// 纯函数 Unix 秒 → RFC3339 UTC 字符串（Howard Hinnant civil-from-days 算法，零日期库依赖）。
pub fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub fn has_oauth_pair(binding: &PhoneBinding) -> bool {
    !binding.oauth_access_token.trim().is_empty() && !binding.oauth_refresh_token.trim().is_empty()
}

pub fn build_sub2api_entry(email: &str, binding: &PhoneBinding, claims: &OAuthClaims) -> JsonValue {
    let mut creds = Map::new();
    creds.insert("access_token".into(), JsonValue::String(binding.oauth_access_token.clone()));
    creds.insert("refresh_token".into(), JsonValue::String(binding.oauth_refresh_token.clone()));
    if !binding.oauth_id_token.trim().is_empty() {
        creds.insert("id_token".into(), JsonValue::String(binding.oauth_id_token.clone()));
    }
    if claims.exp_unix > 0 {
        creds.insert("expires_at".into(), json!(claims.exp_unix));
    }
    if !claims.chatgpt_account_id.is_empty() {
        creds.insert("chatgpt_account_id".into(), JsonValue::String(claims.chatgpt_account_id.clone()));
    }
    if !claims.chatgpt_user_id.is_empty() {
        creds.insert("chatgpt_user_id".into(), JsonValue::String(claims.chatgpt_user_id.clone()));
    }
    json!({
        "name": email,
        "platform": "openai",
        "type": "oauth",
        "concurrency": 10,
        "priority": 1,
        "rate_multiplier": 1,
        "auto_pause_on_expired": true,
        "credentials": JsonValue::Object(creds),
        "extra": {
            "email": email,
            "source": "kestrel"
        }
    })
}

pub fn build_cpa_entry(
    email: &str,
    binding: &PhoneBinding,
    claims: &OAuthClaims,
    stored_plan: &str,
    now_ts: i64,
) -> JsonValue {
    let mut obj = Map::new();
    obj.insert("type".into(), JsonValue::String("codex".into()));
    obj.insert("email".into(), JsonValue::String(email.to_string()));
    if !claims.chatgpt_account_id.is_empty() {
        obj.insert("account_id".into(), JsonValue::String(claims.chatgpt_account_id.clone()));
    }
    obj.insert("id_token".into(), JsonValue::String(binding.oauth_id_token.clone()));
    obj.insert("access_token".into(), JsonValue::String(binding.oauth_access_token.clone()));
    obj.insert("refresh_token".into(), JsonValue::String(binding.oauth_refresh_token.clone()));
    if claims.exp_unix > 0 {
        obj.insert("expired".into(), JsonValue::String(format_rfc3339_utc(claims.exp_unix)));
    }
    let refreshed = if binding.oauth_updated_at > 0 { binding.oauth_updated_at } else { now_ts };
    obj.insert("last_refresh".into(), JsonValue::String(format_rfc3339_utc(refreshed)));
    let plan = if !claims.plan_type.is_empty() {
        claims.plan_type.as_str()
    } else if !stored_plan.trim().is_empty() {
        stored_plan.trim()
    } else {
        "free"
    };
    obj.insert("plan_type".into(), JsonValue::String(plan.to_string()));
    JsonValue::Object(obj)
}

pub fn safe_file_name(prefix: &str, email: &str, used: &mut HashSet<String>) -> String {
    let stem: String = email
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = if stem.is_empty() { "account".to_string() } else { stem };
    let base = format!("{prefix}-{stem}.json");
    if used.insert(base.clone()) {
        return base;
    }
    for n in 2.. {
        let candidate = format!("{prefix}-{stem}-{n}.json");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    base
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

/// 纯 Rust 无压缩（STORE）ZIP 打包器：零外部依赖，兼容所有系统解压工具。
pub fn build_zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut count = 0u16;

    for (name, data) in files {
        let name_bytes = name.as_bytes();
        let offset = out.len() as u32;
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;

        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&0u16.to_le_bytes()); // STORE
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (1980-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
        central.extend_from_slice(&0u16.to_le_bytes()); // STORE
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x0021u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
        count = count.saturating_add(1);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

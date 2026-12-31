//! 统一环境变量双兼容读取层：`KESTREL_*` 优先，自动回退兼容历史 `SENTINEL_*`。

use std::env::VarError;
use std::ffi::OsString;

pub const PRIMARY_PREFIX: &str = "KESTREL_";
pub const LEGACY_PREFIX: &str = "SENTINEL_";

/// 按后缀读取环境变量（例如传 `"PROXY"`：优先 `KESTREL_PROXY`，回退 `SENTINEL_PROXY`）。
///
/// 若 `KESTREL_<SUFFIX>` 已设置但为空串/纯空白，则继续回退到 `SENTINEL_<SUFFIX>`，
/// 防止 `.env` 中的空占位行遮蔽有效的历史配置。
pub fn var(suffix: &str) -> Result<String, VarError> {
    let primary = format!("{PRIMARY_PREFIX}{suffix}");
    if let Ok(v) = std::env::var(&primary) {
        if !v.trim().is_empty() {
            return Ok(v);
        }
    }
    let legacy = format!("{LEGACY_PREFIX}{suffix}");
    std::env::var(&legacy)
}

/// 按后缀读取并去除首尾空白；空值视作未设置。
pub fn var_trimmed(suffix: &str) -> Option<String> {
    var(suffix)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 按后缀读取 `OsString`（优先 `KESTREL_<SUFFIX>`，回退 `SENTINEL_<SUFFIX>`）。
pub fn var_os(suffix: &str) -> Option<OsString> {
    let primary = format!("{PRIMARY_PREFIX}{suffix}");
    if let Some(v) = std::env::var_os(&primary) {
        if !v.is_empty() {
            return Some(v);
        }
    }
    let legacy = format!("{LEGACY_PREFIX}{suffix}");
    std::env::var_os(&legacy).filter(|v| !v.is_empty())
}

/// 可注入查找器的双兼容版本（供 `from_lookup` 配置解析与单元测试使用）。
pub fn lookup<F>(getter: &F, suffix: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    let primary = format!("{PRIMARY_PREFIX}{suffix}");
    if let Some(v) = getter(&primary)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Some(v);
    }
    let legacy = format!("{LEGACY_PREFIX}{suffix}");
    getter(&legacy)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 解析 `env:VAR_NAME` 密钥引用时的双向兼容回退：
/// 1. 优先按原名读取 `VAR_NAME`；
/// 2. 若未设置且以 `KESTREL_` 开头，回退读取同名 `SENTINEL_*`；
/// 3. 若未设置且以 `SENTINEL_` 开头，回退读取同名 `KESTREL_*`。
pub fn resolve_env_ref(var_name: &str) -> Option<String> {
    let key = var_name.trim();
    if key.is_empty() {
        return None;
    }
    if let Ok(v) = std::env::var(key) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let alt = if let Some(rest) = key.strip_prefix(PRIMARY_PREFIX) {
        Some(format!("{LEGACY_PREFIX}{rest}"))
    } else if let Some(rest) = key.strip_prefix(LEGACY_PREFIX) {
        Some(format!("{PRIMARY_PREFIX}{rest}"))
    } else {
        None
    };
    if let Some(alt_key) = alt {
        if let Ok(v) = std::env::var(&alt_key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn lookup_prefers_kestrel_and_falls_back_to_sentinel() {
        let mut map = HashMap::new();
        map.insert("SENTINEL_PROXY".to_string(), "http://legacy:8080".to_string());
        let get = |k: &str| map.get(k).cloned();
        assert_eq!(lookup(&get, "PROXY").as_deref(), Some("http://legacy:8080"));

        map.insert("KESTREL_PROXY".to_string(), "   ".to_string());
        let get = |k: &str| map.get(k).cloned();
        assert_eq!(lookup(&get, "PROXY").as_deref(), Some("http://legacy:8080"));

        map.insert("KESTREL_PROXY".to_string(), "http://new:9090".to_string());
        let get = |k: &str| map.get(k).cloned();
        assert_eq!(lookup(&get, "PROXY").as_deref(), Some("http://new:9090"));
    }
}

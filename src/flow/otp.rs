//! 从邮件正文 / 取码页 HTML 提取 6 位验证码。
//!
//! 取码页契约见 [`super::email`]：
//!   * 验证码正则语义：`(?<!\d)(\d{6})(?!\d)` —— 前后不能是数字
//!   * `<article>` 卡片收集 `class="meta"` / `class="code"` 文本
//!   * 有时间的卡片按 `after_ts` 过滤；无时间的卡片必须"新出现"
//!
//! 取码页是"最新在前"的卡片列表，所以按文档顺序取第一个满足条件的即可。

use std::collections::HashSet;

/// 从任意文本里取第一个 6 位验证码（前后不能紧邻数字）。
pub fn extract_otp(text: &str) -> Option<String> {
    extract_all(text).into_iter().next()
}

/// 取出文本里全部 6 位验证码（按出现顺序）。
pub fn extract_all(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - start == 6 {
                out.push(text[start..i].to_string());
            }
            continue;
        }
        i += 1;
    }
    out
}

/// 一张邮件卡片：`meta`（时间等元信息）+ `codes`（显式验证码块）+ `body_texts`（邮件正文可见文本）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboxCard {
    pub meta: Vec<String>,
    pub codes: Vec<String>,
    pub body_texts: Vec<String>,
}

impl InboxCard {
    /// 卡片里的第一个 6 位验证码（显式 `.code` 块优先，其次正文可见文本；自动跳过 `#123456` 色值与 HTML 实体）。
    pub fn otp(&self) -> Option<String> {
        self.codes
            .iter()
            .find_map(|raw| extract_otp_skipping_markup_numbers(raw))
            .or_else(|| {
                self.body_texts
                    .iter()
                    .find_map(|raw| extract_otp_skipping_markup_numbers(raw))
            })
    }
}

enum Token<'a> {
    Start { name: &'a str, attrs: &'a str },
    End(&'a str),
    Text(&'a str),
}

fn tokenize(html: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let bytes = html.as_bytes();
    while i < html.len() {
        if bytes[i] == b'<' {
            match html[i..].find('>') {
                Some(offset) => {
                    let raw = &html[i + 1..i + offset];
                    i += offset + 1;
                    if raw.starts_with('!') || raw.starts_with('?') {
                        continue; // doctype / 注释 / 处理指令
                    }
                    let (raw, closing) = match raw.strip_prefix('/') {
                        Some(rest) => (rest, true),
                        None => (raw, false),
                    };
                    let raw = raw.trim_end_matches('/');
                    let name_end = raw
                        .find(|c: char| c.is_whitespace())
                        .unwrap_or(raw.len());
                    let name = &raw[..name_end];
                    if name.is_empty() {
                        continue;
                    }
                    if closing {
                        out.push(Token::End(name));
                    } else {
                        out.push(Token::Start {
                            name,
                            attrs: &raw[name_end..],
                        });
                    }
                }
                None => {
                    out.push(Token::Text(&html[i..]));
                    break;
                }
            }
        } else {
            let end = html[i..].find('<').map(|p| i + p).unwrap_or(html.len());
            out.push(Token::Text(&html[i..end]));
            i = end;
        }
    }
    out
}

/// `class` 属性是否包含某个类名（大小写不敏感）。
fn has_class(attrs: &str, wanted: &str) -> bool {
    let lower = attrs.to_ascii_lowercase();
    let Some(pos) = lower.find("class") else {
        return false;
    };
    let rest = &attrs[pos + "class".len()..];
    let Some(eq) = rest.find('=') else {
        return false;
    };
    let rest = rest[eq + 1..].trim_start();
    let value = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("")
    } else if let Some(stripped) = rest.strip_prefix('\'') {
        stripped.split('\'').next().unwrap_or("")
    } else {
        rest.split(|c: char| c.is_whitespace() || c == '>')
            .next()
            .unwrap_or("")
    };
    value
        .split_whitespace()
        .any(|c| c.eq_ignore_ascii_case(wanted))
}

/// 解析取码页 HTML 里的邮件卡片：
/// - 兼容经典 `<article>` + `.meta` / `.code` 模板；
/// - 兼容常见 `<div class="card">` + `.dt`/`.date`/`.time` + `.su`/`.subject`/`.bd`/`.body`/`.content` 模板
///   （支持卡片内嵌套完整邮件 `<html>` 并自动跳过 `<style>` / `<script>` 内容）。
pub fn parse_cards(html: &str) -> Vec<InboxCard> {
    let mut cards = Vec::new();
    let mut current: Option<InboxCard> = None;
    let mut card_tag: Option<&'static str> = None;
    let mut card_depth = 0usize;
    let mut capture: Option<(&'static str, String, usize)> = None;
    let mut ignored_depth = 0usize;

    for token in tokenize(html) {
        match token {
            Token::Start { name, attrs } => {
                let tag = name.to_ascii_lowercase();
                if tag == "style" || tag == "script" {
                    ignored_depth += 1;
                    continue;
                }
                if ignored_depth > 0 {
                    continue;
                }

                if current.is_none() {
                    if tag == "article" {
                        current = Some(InboxCard::default());
                        card_tag = Some("article");
                        card_depth = 1;
                        capture = None;
                        continue;
                    }
                    if tag == "div" && has_class(attrs, "card") {
                        current = Some(InboxCard::default());
                        card_tag = Some("div");
                        card_depth = 1;
                        capture = None;
                        continue;
                    }
                } else {
                    if Some(tag.as_str()) == card_tag {
                        card_depth += 1;
                    }
                    if let Some((_, ref cap_tag, ref mut cap_depth)) = capture {
                        if *cap_tag == tag {
                            *cap_depth += 1;
                        }
                    } else if has_class(attrs, "meta")
                        || has_class(attrs, "dt")
                        || has_class(attrs, "date")
                        || has_class(attrs, "time")
                    {
                        capture = Some(("meta", tag, 1));
                    } else if has_class(attrs, "code") {
                        capture = Some(("codes", tag, 1));
                    } else if has_class(attrs, "su")
                        || has_class(attrs, "subject")
                        || has_class(attrs, "bd")
                        || has_class(attrs, "body")
                        || has_class(attrs, "content")
                    {
                        capture = Some(("body", tag, 1));
                    }
                }
            }
            Token::Text(text) => {
                if ignored_depth > 0 {
                    continue;
                }
                if let (Some(card), Some((slot, _, _))) = (current.as_mut(), capture.as_ref()) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        match *slot {
                            "meta" => card.meta.push(trimmed.to_string()),
                            "codes" => card.codes.push(trimmed.to_string()),
                            _ => card.body_texts.push(trimmed.to_string()),
                        }
                    }
                }
            }
            Token::End(name) => {
                let tag = name.to_ascii_lowercase();
                if tag == "style" || tag == "script" {
                    ignored_depth = ignored_depth.saturating_sub(1);
                    continue;
                }
                if current.is_none() {
                    continue;
                }
                if let Some((_, ref cap_tag, ref mut cap_depth)) = capture {
                    if *cap_tag == tag {
                        *cap_depth = cap_depth.saturating_sub(1);
                        if *cap_depth == 0 {
                            capture = None;
                        }
                    }
                }
                if Some(tag.as_str()) == card_tag {
                    card_depth = card_depth.saturating_sub(1);
                    if card_depth == 0 {
                        if let Some(card) = current.take() {
                            cards.push(card);
                        }
                        card_tag = None;
                        capture = None;
                    }
                }
            }
        }
    }
    if let Some(card) = current.take() {
        cards.push(card);
    }
    cards
}

/// 从卡片里挑"本次请求之后"的新验证码。
///
/// * 卡片带时间戳：`received_ts >= after_ts - 5` 即认为新鲜（对齐 Python 的 5 秒容差）。
/// * 卡片无时间戳：必须不在 `baseline`（发码前已存在的码）里。
pub fn select_fresh_otp(
    html: &str,
    after_ts: Option<i64>,
    baseline: &HashSet<String>,
) -> Option<String> {
    for card in parse_cards(html) {
        let Some(code) = card.otp() else { continue };
        match card_timestamp(&card) {
            Some(ts) => {
                let fresh = match after_ts {
                    Some(after) => ts >= after - 5,
                    None => true,
                };
                if fresh {
                    return Some(code);
                }
            }
            None => {
                if !baseline.contains(&code) {
                    return Some(code);
                }
            }
        }
    }
    None
}

/// 卡片里最早出现的可解析时间戳（unix 秒）。
pub fn card_timestamp(card: &InboxCard) -> Option<i64> {
    card.meta.iter().find_map(|raw| parse_meta_timestamp(raw))
}

/// 解析 meta 文本里的时间：
/// - `时间：2026-10-27 02:33:10` / `Time: 2026/10/27 02:33` / 纯 ISO-8601（含 RFC3339 时区偏移）
/// - RFC 2822 邮件日期（如 `Thu, 31 Dec 2026 17:41:11 +0000 (UTC)` / `31 Dec 2026 17:41:11 GMT`）
///
/// 解析失败返回 `None`（卡片按"无时间"处理）。
pub fn parse_meta_timestamp(raw: &str) -> Option<i64> {
    let lower = raw.to_ascii_lowercase();
    // 取冒号后面的部分（中文全角/半角、英文 time/date 都覆盖）
    let payload = ["时间", "時間", "time", "date"]
        .iter()
        .find_map(|key| {
            lower
                .find(key)
                .map(|pos| raw[pos + key.len()..].trim_start_matches([':', '：', ' ', '\t']))
        })
        .unwrap_or(raw);
    parse_rfc3339_secs(payload)
        .or_else(|| parse_datetime_prefix(payload))
        .or_else(|| parse_rfc2822_secs(payload))
}

/// 解析 RFC 2822 邮件日期（如 `Thu, 31 Dec 2026 17:41:11 +0000 (UTC)`）为 UTC unix 秒。
pub fn parse_rfc2822_secs(raw: &str) -> Option<i64> {
    let mut s = raw.trim();
    // 去掉可选的星期前缀（如 "Thu," / "Thursday,"）
    if let Some((head, tail)) = s.split_once(',') {
        if head.trim().chars().all(|c| c.is_ascii_alphabetic()) {
            s = tail.trim_start();
        }
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: i64 = parts[0].parse().ok()?;
    let month: i64 = match parts[1].to_ascii_lowercase().as_str() {
        "jan" | "january" => 1,
        "feb" | "february" => 2,
        "mar" | "march" => 3,
        "apr" | "april" => 4,
        "may" => 5,
        "jun" | "june" => 6,
        "jul" | "july" => 7,
        "aug" | "august" => 8,
        "sep" | "sept" | "september" => 9,
        "oct" | "october" => 10,
        "nov" | "november" => 11,
        "dec" | "december" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    if !(1970..=3000).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let mut time_iter = parts[3].split(':');
    let hour: i64 = time_iter.next()?.parse().ok()?;
    let minute: i64 = time_iter.next()?.parse().ok()?;
    let second: i64 = match time_iter.next() {
        Some(sec) => sec.parse().ok()?,
        None => 0,
    };
    if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    let offset_secs = match parts.get(4).copied() {
        None => 0i64,
        Some(tz) => {
            let tz_clean = tz.trim_matches(['(', ')']);
            if (tz_clean.starts_with('+') || tz_clean.starts_with('-')) && tz_clean.len() == 5 {
                let sign = if tz_clean.starts_with('+') { 1i64 } else { -1i64 };
                let hh: i64 = tz_clean[1..3].parse().ok()?;
                let mm: i64 = tz_clean[3..5].parse().ok()?;
                if hh > 23 || mm > 59 {
                    return None;
                }
                sign * (hh * 3600 + mm * 60)
            } else {
                match tz_clean.to_ascii_uppercase().as_str() {
                    "UTC" | "GMT" | "UT" | "Z" => 0,
                    "EDT" => -4 * 3600,
                    "EST" | "CDT" => -5 * 3600,
                    "CST" | "MDT" => -6 * 3600,
                    "MST" | "PDT" => -7 * 3600,
                    "PST" => -8 * 3600,
                    _ => 0,
                }
            }
        }
    };
    Some(civil_to_unix(year, month, day, hour, minute, second) - offset_secs)
}

fn parse_datetime_prefix(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.len() < 10 || !text.is_char_boundary(10) {
        return None;
    }
    let (date_part, rest) = (&text[..10], text[10..].trim_start());
    let mut date_iter = date_part.split(['-', '/']);
    let year: i64 = date_iter.next()?.parse().ok()?;
    let month: i64 = date_iter.next()?.parse().ok()?;
    let day: i64 = date_iter.next()?.parse().ok()?;
    if !(1970..=3000).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (mut hour, mut minute, mut second) = (0i64, 0i64, 0i64);
    let time_part = rest.trim_start_matches('T');
    if !time_part.is_empty() {
        let mut time_iter = time_part.split(':');
        if let Some(h) = time_iter.next() {
            hour = h.trim().parse().unwrap_or(0);
        }
        if let Some(m) = time_iter.next() {
            minute = m.trim().parse().unwrap_or(0);
        }
        if let Some(s) = time_iter.next() {
            let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
            second = digits.parse().unwrap_or(0);
        }
    }
    if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    Some(civil_to_unix(year, month, day, hour, minute, second))
}

/// 民用日期 → unix 秒（Howard Hinnant 的 `days_from_civil`，UTC，无外部依赖）。
fn civil_to_unix(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hour * 3_600 + minute * 60 + second
}

// ─────────────────────── JSON 取码页（固定邮箱服务常见形态）───────────────────────

/// `email-otp/validate` 返回的业务错误码：验证码错 / 过期。
///
/// 这两类**不是**致命错误 —— 服务端仍停在 `email-verification` 页，换个码再提交
/// 就能继续（对齐 Python `_validate_email_otp` 的 `wrong_email_otp_code` 判定）。
pub const WRONG_CODE_ERRORS: &[&str] = &["wrong_email_otp_code", "invalid_otp", "otp_expired"];

/// 响应体是否表示"这个码不对，可以再试"。
///
/// 认两种信号：`error.code` 命中 [`WRONG_CODE_ERRORS`]，或 message 里出现
/// `wrong code` / `incorrect code` / `code expired` 之类的人话。
pub fn is_wrong_code(body: &str) -> bool {
    if !looks_like_json(body) {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    if let Some(code) = value
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_str)
    {
        if WRONG_CODE_ERRORS
            .iter()
            .any(|known| code.eq_ignore_ascii_case(known))
        {
            return true;
        }
    }
    let message = message_text(&value).unwrap_or_default().to_ascii_lowercase();
    ["wrong code", "incorrect code", "invalid code", "code expired"]
        .iter()
        .any(|needle| message.contains(needle))
}

/// 在 JSON 里递归找一句人类可读的 message / detail（深度受限）。
fn message_text(value: &serde_json::Value) -> Option<String> {
    let mut found = None;
    collect_message(value, &mut found, 0);
    found
}

/// 判错响应的可读原因（`error.code` 优先，其次 message），日志用。
pub fn wrong_code_reason(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    if let Some(code) = value
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_str)
    {
        return Some(code.to_string());
    }
    message_text(&value)
}

fn collect_message(value: &serde_json::Value, out: &mut Option<String>, depth: usize) {
    const MSG_KEYS: &[&str] = &["message", "detail", "error_description", "msg"];
    if depth > 6 || out.is_some() {
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, inner) in map {
                if MSG_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                    if let Some(text) = inner.as_str() {
                        *out = Some(text.to_string());
                        return;
                    }
                }
                collect_message(inner, out, depth + 1);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_message(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// 正文看起来像 JSON（对象 / 数组），供日志与分支判断。
pub fn looks_like_json(body: &str) -> bool {
    let trimmed = body.trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[')
}

/// "还没有验证码"的占位标记（`{"code":"no_code",...}` 这类）。
const PENDING_MARKERS: &[&str] = &[
    "no_code",
    "nocode",
    "no-code",
    "none",
    "null",
    "pending",
    "empty",
    "waiting",
    "not_found",
    "notfound",
];

/// 该 `code` 字段值是否是"还没有码"的占位符。
fn is_pending_marker(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || PENDING_MARKERS
            .iter()
            .any(|m| trimmed.eq_ignore_ascii_case(m))
}

/// JSON 是否明确表示"还没有验证码"；是则返回原因（日志用）。
///
/// 认这三种形态：
///   * `{"success": false, ...}` / `{"ok": false, ...}`
///   * `{"code": "no_code", ...}`（占位符，不是 6 位数字）
///   * 既没有 `code` 也没有 `otp` 等字段的 JSON（纯状态页）
///
/// 返回 `None` 表示"不是待机响应"（有码 / 不是 JSON）。
pub fn json_pending_reason(body: &str) -> Option<String> {
    if !looks_like_json(body) {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    pending_reason(&value)
}

fn pending_reason(value: &serde_json::Value) -> Option<String> {
    let serde_json::Value::Object(map) = value else {
        return None;
    };
    if map.get("success").and_then(serde_json::Value::as_bool) == Some(false) {
        return Some("success=false".to_string());
    }
    if map.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
        return Some("ok=false".to_string());
    }
    match map.get("code") {
        Some(serde_json::Value::String(raw)) if is_pending_marker(raw) => {
            return Some(format!("code={raw:?}"));
        }
        Some(serde_json::Value::Null) => return Some("code=null".to_string()),
        _ => {}
    }
    // 优先检查邮件列表数组（如 Duck 取码接口的 `{"messages":[{"body":"...","preview":"...","receivedAt":"..."}]}`），
    // 逐封配对各自正文与时间戳，避免新旧邮件时间串台。
    if let Some(items) = find_message_list(value) {
        let has_any = items.iter().any(|item| extract_json_code_and_ts(item).0.is_some());
        if !has_any {
            return Some("无 code 字段".to_string());
        }
        return None;
    }
    // 完全没有码字段（且邮件正文也无 6 位码）的 JSON（例如 `{"message":"暂未收到验证码","retryable":true}` 或 `{"message":null}`）
    let (code, _) = extract_json_code_and_ts(value);
    if code.is_none() {
        let retryable = map
            .get("retryable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        return Some(if retryable {
            "无 code 字段（retryable=true）".to_string()
        } else {
            "无 code 字段".to_string()
        });
    }
    None
}

/// 定位 JSON 中的邮件列表数组（`messages` / `emails` / `mails` / `items` / `results` / `rows` 或其 `data.*` 包装）。
fn find_message_list(value: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    const LIST_KEYS: &[&str] = &["messages", "emails", "mails", "items", "results", "rows"];
    let map = value.as_object()?;
    for key in LIST_KEYS {
        if let Some(arr) = map.get(*key).and_then(serde_json::Value::as_array) {
            return Some(arr);
        }
    }
    if let Some(data) = map.get("data").and_then(serde_json::Value::as_object) {
        for key in LIST_KEYS {
            if let Some(arr) = data.get(*key).and_then(serde_json::Value::as_array) {
                return Some(arr);
            }
        }
    }
    None
}

/// 从**JSON** 取码页里取验证码（`{"ok":true,"code":"746194","received_at":1794929150}`），
/// 同时兼容返回原始邮件对象的取码 API（例如 `mail.oai.do/?email=...&format=json` 的
/// `{"message":{"receivedAt":"...","subject":"...","text":"...","html":"..."}}`）。
///
/// **待机响应不算码**（返回 `None`，调用方继续轮询，不报错）：
///   * `success=false` / `ok=false`
///   * `code` 不是 6 位数字（典型：`"no_code"`、`null`、`""`）
///   * JSON 里既无显式码字段，也无邮件正文中的 6 位码
///
/// 新鲜度：
///   * 有 `received_at` / `receivedAt` → `received_at >= after_ts - 5` 即认为新鲜
///     （对齐 HTML 卡片路径的 5 秒容差）；
///   * 没有时间戳 → 只要不在 `baseline` 里就算新鲜。
pub fn select_code_from_json(
    body: &str,
    after_ts: Option<i64>,
    baseline: &HashSet<String>,
) -> Option<String> {
    if !looks_like_json(body) {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    // 待机响应（`success=false` / `code="no_code"`）一律当"还没有码"。
    if pending_reason(&value).is_some() {
        return None;
    }

    // 若包含邮件数组（如 Duck API 的 `messages: [...]`），逐封独立提取 (code, received_at)，
    // 按时间降序挑选第一封满足新鲜度且不在 baseline 里的验证码，避免新旧邮件时间错配。
    if let Some(items) = find_message_list(&value) {
        let mut candidates: Vec<(Option<i64>, usize, String)> = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            let (Some(code), received_at) = extract_json_code_and_ts(item) else {
                continue;
            };
            if baseline.contains(&code) {
                continue;
            }
            let fresh = match (received_at, after_ts) {
                (Some(ts), Some(after)) => ts >= after - 5,
                _ => true,
            };
            if fresh {
                candidates.push((received_at, idx, code));
            }
        }
        candidates.sort_by(|a, b| match (a.0, b.0) {
            (Some(ta), Some(tb)) => tb.cmp(&ta).then(a.1.cmp(&b.1)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.1.cmp(&b.1),
        });
        return candidates.into_iter().next().map(|(_, _, code)| code);
    }

    let (code, received_at) = extract_json_code_and_ts(&value);
    let code = code?;
    if baseline.contains(&code) {
        return None;
    }
    match (received_at, after_ts) {
        (Some(ts), Some(after)) => (ts >= after - 5).then_some(code),
        _ => Some(code),
    }
}

#[derive(Default)]
struct JsonCodeScan {
    explicit_code: Option<String>,
    text_code: Option<String>,
    html_code: Option<String>,
    raw_code: Option<String>,
    received_at: Option<i64>,
}

fn extract_json_code_and_ts(value: &serde_json::Value) -> (Option<String>, Option<i64>) {
    let mut scan = JsonCodeScan::default();
    collect_code_fields(value, &mut scan, 0);
    let code = scan
        .explicit_code
        .or(scan.text_code)
        .or(scan.html_code)
        .or(scan.raw_code);
    (code, scan.received_at)
}

/// 从纯文本中提取 6 位验证码：跳过 `#123456` CSS 色值与 `&#128075;` HTML 数字实体。
fn extract_otp_skipping_markup_numbers(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - start == 6 {
                let preceded_by_hash = start > 0 && bytes[start - 1] == b'#';
                let is_html_entity =
                    start >= 2 && bytes[start - 2] == b'&' && bytes[start - 1] == b'#' && bytes.get(i) == Some(&b';');
                if !preceded_by_hash && !is_html_entity {
                    return Some(text[start..i].to_string());
                }
            }
            continue;
        }
        i += 1;
    }
    None
}

/// 提取 HTML 中的可见文本节点（跳过 `<style>` / `<script>`，避免误匹配样式色值或链接中的 6 位数字）。
fn extract_otp_from_html_text(html: &str) -> Option<String> {
    let mut in_ignored = false;
    for tok in tokenize(html) {
        match tok {
            Token::Start { name, .. } => {
                if name.eq_ignore_ascii_case("style") || name.eq_ignore_ascii_case("script") {
                    in_ignored = true;
                }
            }
            Token::End(name) => {
                if name.eq_ignore_ascii_case("style") || name.eq_ignore_ascii_case("script") {
                    in_ignored = false;
                }
            }
            Token::Text(text) if !in_ignored => {
                if let Some(code) = extract_otp_skipping_markup_numbers(text) {
                    return Some(code);
                }
            }
            _ => {}
        }
    }
    None
}

/// 从邮件正文字段提取 6 位验证码：跳过 `#123456` 这类 CSS 十六进制色值与 HTML 数字实体，
/// 若字段本身含 HTML 标签则优先走 HTML 可见文本提取。
fn extract_otp_from_body_text(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("<style") || lower.contains("<html") || lower.contains("<body") {
        if let Some(code) = extract_otp_from_html_text(text) {
            return Some(code);
        }
    }
    extract_otp_skipping_markup_numbers(text)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_quoted_printable(input: &str, underscore_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if underscore_as_space && bytes[i] == b'_' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'=' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_base64_text(input: &str) -> String {
    use base64::Engine as _;
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(compact.trim_end_matches('=')));
    match decoded {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => input.to_string(),
    }
}

/// 解码 RFC2047 编码的邮件主题词（`=?UTF-8?B?...?=` / `=?UTF-8?Q?...?=`）。
fn decode_rfc2047_words(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + 2..];
        let Some(q1) = after_prefix.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let after_charset = &after_prefix[q1 + 1..];
        let Some(q2) = after_charset.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let encoding = &after_charset[..q2];
        let after_enc = &after_charset[q2 + 1..];
        let Some(end) = after_enc.find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let payload = &after_enc[..end];
        if encoding.eq_ignore_ascii_case("B") {
            out.push_str(&decode_base64_text(payload));
        } else if encoding.eq_ignore_ascii_case("Q") {
            out.push_str(&decode_quoted_printable(payload, true));
        } else {
            out.push_str(&rest[start..start + 2 + q1 + 1 + q2 + 1 + end + 2]);
        }
        rest = &after_enc[end + 2..];
    }
    out.push_str(rest);
    out
}

fn split_mime_headers_and_body(raw: &str) -> Option<(&str, &str)> {
    let crlf = raw.find("\r\n\r\n");
    let lf = raw.find("\n\n");
    match (crlf, lf) {
        (Some(a), Some(b)) if a <= b => Some((&raw[..a], &raw[a + 4..])),
        (Some(_), Some(b)) => Some((&raw[..b], &raw[b + 2..])),
        (Some(a), None) => Some((&raw[..a], &raw[a + 4..])),
        (None, Some(b)) => Some((&raw[..b], &raw[b + 2..])),
        (None, None) => None,
    }
}

fn parse_mime_headers(header_block: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in header_block.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, val)) = headers.last_mut() {
                val.push(' ');
                val.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), val.trim().to_string()));
        }
    }
    headers
}

fn extract_mime_boundary(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    let pos = lower.find("boundary=")?;
    let rest = content_type[pos + "boundary=".len()..].trim_start();
    let val = if let Some(quoted) = rest.strip_prefix('"') {
        quoted.split('"').next().unwrap_or("")
    } else if let Some(quoted) = rest.strip_prefix('\'') {
        quoted.split('\'').next().unwrap_or("")
    } else {
        rest.split([';', ' ', '\t']).next().unwrap_or("")
    };
    let trimmed = val.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn decode_mime_transfer_body(body: &str, encoding: &str) -> String {
    let enc = encoding.trim().to_ascii_lowercase();
    if enc == "quoted-printable" {
        decode_quoted_printable(body, false)
    } else if enc == "base64" {
        decode_base64_text(body)
    } else {
        body.to_string()
    }
}

/// RFC822/MIME 邮件摘要（用于对外收件接口与简洁预览页）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MimeSummary {
    pub from: String,
    pub subject: String,
    pub preview: String,
    pub code: Option<String>,
}

fn extract_visible_text_from_html(html: &str) -> String {
    let mut in_ignored = false;
    let mut out = String::new();
    for tok in tokenize(html) {
        match tok {
            Token::Start { name, .. } => {
                if name.eq_ignore_ascii_case("style") || name.eq_ignore_ascii_case("script") {
                    in_ignored = true;
                } else if matches!(name.to_ascii_lowercase().as_str(), "br" | "p" | "div" | "tr" | "li") {
                    out.push(' ');
                }
            }
            Token::End(name) => {
                if name.eq_ignore_ascii_case("style") || name.eq_ignore_ascii_case("script") {
                    in_ignored = false;
                } else if matches!(name.to_ascii_lowercase().as_str(), "p" | "div" | "tr" | "li") {
                    out.push(' ');
                }
            }
            Token::Text(text) if !in_ignored => {
                out.push_str(text);
                out.push(' ');
            }
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_mime_preview(raw: &str, depth: usize) -> String {
    if depth > 4 {
        return String::new();
    }
    let Some((header_block, body)) = split_mime_headers_and_body(raw) else {
        return raw.split_whitespace().collect::<Vec<_>>().join(" ");
    };
    let headers = parse_mime_headers(header_block);
    if headers.is_empty() {
        return raw.split_whitespace().collect::<Vec<_>>().join(" ");
    }
    let header_val = |name: &str| -> &str {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    if header_val("content-disposition")
        .to_ascii_lowercase()
        .starts_with("attachment")
    {
        return String::new();
    }
    let ct = header_val("content-type");
    let ct_low = ct.to_ascii_lowercase();
    if ct_low.starts_with("multipart/") {
        if let Some(boundary) = extract_mime_boundary(ct) {
            let delimiter = format!("--{boundary}");
            let mut plain_parts = Vec::new();
            let mut other_parts = Vec::new();
            for chunk in body.split(&delimiter).skip(1) {
                if chunk.starts_with("--") {
                    break;
                }
                let part = chunk.trim_start_matches(['\r', '\n']);
                if part.trim().is_empty() {
                    continue;
                }
                let is_plain = split_mime_headers_and_body(part)
                    .map(|(h, _)| {
                        parse_mime_headers(h)
                            .iter()
                            .any(|(k, v)| k == "content-type" && v.to_ascii_lowercase().starts_with("text/plain"))
                    })
                    .unwrap_or(false);
                if is_plain {
                    plain_parts.push(part);
                } else {
                    other_parts.push(part);
                }
            }
            for part in plain_parts.into_iter().chain(other_parts) {
                let text = extract_mime_preview(part, depth + 1);
                if !text.is_empty() {
                    return text;
                }
            }
            return String::new();
        }
    }
    if !ct_low.is_empty() && !ct_low.starts_with("text/") && !ct_low.starts_with("multipart/") {
        return String::new();
    }
    let decoded = decode_mime_transfer_body(body, header_val("content-transfer-encoding"));
    if ct_low.starts_with("text/html") || decoded.to_ascii_lowercase().contains("<html") {
        extract_visible_text_from_html(&decoded)
    } else {
        decoded.split_whitespace().collect::<Vec<_>>().join(" ")
    }
}

/// 解析 RFC822/MIME 原文摘要（发件人、主题、纯文本预览、6 位验证码），不暴露邮件头敏感信息。
pub fn summarize_raw_mime(raw: &str) -> MimeSummary {
    let (from, subject) = split_mime_headers_and_body(raw)
        .map(|(header_block, _)| {
            let headers = parse_mime_headers(header_block);
            let get = |name: &str| -> String {
                headers
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| decode_rfc2047_words(v).trim().to_string())
                    .unwrap_or_default()
            };
            (get("from"), get("subject"))
        })
        .unwrap_or_default();
    let preview: String = extract_mime_preview(raw, 0).chars().take(240).collect();
    let code = extract_otp_from_raw_mime(raw);
    MimeSummary { from, subject, preview, code }
}

/// 从完整 RFC822/MIME 原文（如 Cloudflare Temp Email `/api/mails` 的 `raw` 字段）提取 6 位验证码：
/// 严格剥离邮件头（避开 `Received` / `Message-ID` / `DKIM-Signature` 中的假 6 位数字），
/// 支持 RFC2047 主题、单块与 `multipart/*` 子块，以及 `quoted-printable` / `base64` / `7bit` 解码。
pub fn extract_otp_from_raw_mime(raw: &str) -> Option<String> {
    extract_otp_from_mime_part(raw, 0)
}

fn extract_otp_from_mime_part(raw: &str, depth: usize) -> Option<String> {
    if depth > 4 {
        return None;
    }
    let Some((header_block, body)) = split_mime_headers_and_body(raw) else {
        return extract_otp_from_body_text(raw);
    };
    let headers = parse_mime_headers(header_block);
    // 若头部为空（非 RFC822 格式），直接按普通正文处理。
    if headers.is_empty() {
        return extract_otp_from_body_text(raw);
    }
    let header_val = |name: &str| -> &str {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };

    // 1) 解码后的邮件 Subject 若直接含 6 位验证码（如 "Your ChatGPT code is 123456"）优先命中。
    let subject = header_val("subject");
    if !subject.is_empty() {
        let decoded_subject = decode_rfc2047_words(subject);
        if let Some(code) = extract_otp_skipping_markup_numbers(&decoded_subject) {
            return Some(code);
        }
    }

    let content_type = header_val("content-type");
    let content_type_lower = content_type.to_ascii_lowercase();
    let disposition_lower = header_val("content-disposition").to_ascii_lowercase();
    if disposition_lower.starts_with("attachment") {
        return None;
    }

    // 2) multipart/*：按 boundary 拆分，优先 text/plain，再 text/html 与嵌套 multipart。
    if content_type_lower.starts_with("multipart/") {
        if let Some(boundary) = extract_mime_boundary(content_type) {
            let delimiter = format!("--{boundary}");
            let mut plain_parts = Vec::new();
            let mut other_parts = Vec::new();
            for chunk in body.split(&delimiter).skip(1) {
                if chunk.starts_with("--") {
                    break;
                }
                let part = chunk.trim_start_matches(['\r', '\n']);
                if part.trim().is_empty() {
                    continue;
                }
                let is_plain = split_mime_headers_and_body(part)
                    .map(|(h, _)| {
                        parse_mime_headers(h)
                            .iter()
                            .any(|(k, v)| k == "content-type" && v.to_ascii_lowercase().starts_with("text/plain"))
                    })
                    .unwrap_or(false);
                if is_plain {
                    plain_parts.push(part);
                } else {
                    other_parts.push(part);
                }
            }
            for part in plain_parts.into_iter().chain(other_parts) {
                if let Some(code) = extract_otp_from_mime_part(part, depth + 1) {
                    return Some(code);
                }
            }
            return None;
        }
    }

    // 跳过图片/二进制附件等非文本类型。
    if !content_type_lower.is_empty()
        && !content_type_lower.starts_with("text/")
        && !content_type_lower.starts_with("multipart/")
    {
        return None;
    }

    // 3) 单块正文：按 Content-Transfer-Encoding 解码后走 HTML 可见文本或纯文本提取。
    let decoded = decode_mime_transfer_body(body, header_val("content-transfer-encoding"));
    if content_type_lower.starts_with("text/html") {
        extract_otp_from_html_text(&decoded)
    } else {
        extract_otp_from_body_text(&decoded)
    }
}

/// 在 JSON 里递归找验证码字段、邮件正文字段与时间戳字段（深度受限，避免病态输入）。
fn collect_code_fields(
    value: &serde_json::Value,
    scan: &mut JsonCodeScan,
    depth: usize,
) {
    const CODE_KEYS: &[&str] = &[
        "code",
        "otp",
        "verification_code",
        "verificationcode",
        "verify_code",
    ];
    const TEXT_KEYS: &[&str] = &[
        "text",
        "body",
        "preview",
        "bodypreview",
        "body_preview",
        "plain",
        "plaintext",
        "body_text",
        "subject",
        "snippet",
        "content",
    ];
    const HTML_KEYS: &[&str] = &["html", "html_body", "body_html"];
    const RAW_KEYS: &[&str] = &["raw", "mime"];
    const TS_KEYS: &[&str] = &[
        "received_at",
        "receivedat",
        "created_at",
        "createdat",
        "receiveddatetime",
        "timestamp",
        "ts",
        "time",
    ];

    if depth > 6 || value.is_null() {
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                let key_lower = key.to_ascii_lowercase();
                if scan.explicit_code.is_none() && CODE_KEYS.contains(&key_lower.as_str()) {
                    let raw = match item {
                        serde_json::Value::String(s) => s.clone(),
                        serde_json::Value::Number(n) => n.to_string(),
                        _ => String::new(),
                    };
                    if let Some(found) = extract_otp(&raw) {
                        scan.explicit_code = Some(found);
                    }
                }
                if scan.text_code.is_none() && TEXT_KEYS.contains(&key_lower.as_str()) {
                    if let Some(s) = item.as_str() {
                        if let Some(found) = extract_otp_from_body_text(s) {
                            scan.text_code = Some(found);
                        }
                    }
                }
                if scan.html_code.is_none() && HTML_KEYS.contains(&key_lower.as_str()) {
                    if let Some(s) = item.as_str() {
                        if let Some(found) = extract_otp_from_html_text(s) {
                            scan.html_code = Some(found);
                        }
                    }
                }
                if scan.raw_code.is_none() && RAW_KEYS.contains(&key_lower.as_str()) {
                    if let Some(s) = item.as_str() {
                        if let Some(found) = extract_otp_from_raw_mime(s) {
                            scan.raw_code = Some(found);
                        }
                    }
                }
                if scan.received_at.is_none() && TS_KEYS.contains(&key_lower.as_str()) {
                    if let Some(ts) = item
                        .as_i64()
                        .map(|n| if n > 1_000_000_000_000 { n / 1000 } else { n })
                        .or_else(|| item.as_str().and_then(parse_rfc3339_secs))
                    {
                        scan.received_at = Some(ts);
                    }
                }
                collect_code_fields(item, scan, depth + 1);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_code_fields(item, scan, depth + 1);
            }
        }
        _ => {}
    }
}


/// 解析取码 JSON 常见的 ISO-8601/RFC3339 时间（如 `2026-12-19T02:55:12+00:00`）为 unix 秒。
/// 只处理本接口的日期时间形态；不引入 chrono。无时区视为 UTC；支持 `Z`、`±HH:MM` 与小数秒。
pub fn parse_rfc3339_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 19 || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if !matches!(b[13], b':') || !matches!(b[16], b':') {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = s.get(range)?;
        if part.bytes().all(|c| c.is_ascii_digit()) { part.parse().ok() } else { None }
    };
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // 公历民用日 → 自 1970-01-01 起的天数（Howard Hinnant 算法，全程整数）。
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    let mut rest = &s[19..];
    if rest.starts_with('.') {
        let frac = rest[1..].bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac == 0 { return None; }
        rest = &rest[1 + frac..];
    }
    let offset_secs = match rest {
        "" | "Z" | "z" => 0i64,
        _ => {
            let sign = match rest.as_bytes().first()? { b'+' => 1i64, b'-' => -1i64, _ => return None };
            let zone = rest.get(1..)?;
            if zone.len() != 5 || zone.as_bytes()[2] != b':' { return None; }
            let hh: i64 = zone.get(0..2)?.parse().ok()?;
            let mm: i64 = zone.get(3..5)?.parse().ok()?;
            if hh > 23 || mm > 59 { return None; }
            sign * (hh * 3600 + mm * 60)
        }
    };
    let epoch = days.checked_mul(86_400)?.checked_add(hour * 3600 + minute * 60 + second)?.checked_sub(offset_secs)?;
    Some(epoch)
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    #[test]
    fn rfc3339_timestamp_parsing_for_fresh_otp() {
        assert_eq!(parse_rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_secs("2026-12-19T02:55:12+00:00"), Some(1_797_648_912));
        assert_eq!(parse_rfc3339_secs("2026-12-19T10:55:12.987+08:00"), Some(1_797_648_912));
        assert_eq!(parse_rfc3339_secs("2026-12-18T21:55:12-05:00"), Some(1_797_648_912));
        assert_eq!(parse_rfc3339_secs("bad"), None);
        assert_eq!(parse_rfc3339_secs("2026-13-19T02:55:12Z"), None);
    }

    #[test]
    fn json_old_received_at_is_not_fresh_but_new_after_start_is() {
        let old = r#"{"code":"166717","received_at":"2026-12-19T02:51:11+00:00","message_id":"3898077"}"#;
        let new = r#"{"code":"662202","received_at":"2026-12-19T02:55:12+00:00","message_id":"3900388"}"#;
        let started = 1_797_648_908; // 02:55:08，与上一封相差4分钟、新码早4秒
        let empty = std::collections::HashSet::new();
        assert_eq!(select_code_from_json(old, Some(started), &empty), None, "旧登录码不能冒充本轮新码");
        assert_eq!(select_code_from_json(new, Some(started), &empty), Some("662202".to_string()));
        assert_eq!(select_code_from_json(old, None, &empty), Some("166717".to_string()), "无新鲜度要求保持兼容");
    }

    #[test]
    fn json_message_object_extracts_otp_from_text_and_respects_received_at() {
        let empty = std::collections::HashSet::new();
        let mail_oai_do = r#"{
            "email": "user999999@outlook.com",
            "message": {
                "id": "AQMk123",
                "receivedAt": "2026-12-20T07:35:25Z",
                "folder": "inbox",
                "subject": "Your temporary ChatGPT login code",
                "html": "<style>body{color:#111111}</style><p>482913</p>",
                "text": "Enter this temporary verification code to continue: \n482913 \n"
            },
            "fetchedAt": "2026-12-20T07:43:37.705Z"
        }"#;
        let ts = parse_rfc3339_secs("2026-12-20T07:35:25Z").unwrap();
        assert_eq!(json_pending_reason(mail_oai_do), None);
        assert_eq!(select_code_from_json(mail_oai_do, Some(ts - 7), &empty), Some("482913".to_string()));
        assert_eq!(select_code_from_json(mail_oai_do, Some(ts + 60), &empty), None, "早于本轮发码时间的旧邮件不得命中");

        let empty_box = r#"{"email":"user999999@outlook.com","message":null,"fetchedAt":"2026-12-20T07:43:37Z"}"#;
        assert!(json_pending_reason(empty_box).is_some(), "无邮件时应继续等待，不得误抓邮箱里的 6 位数字");
        assert_eq!(select_code_from_json(empty_box, Some(ts), &empty), None);

        let html_only = r#"{"message":{"receivedAt":"2026-12-20T07:35:25Z","html":"<style>.x{color:#123456}</style><p>Code: 654321</p>"}}"#;
        assert_eq!(select_code_from_json(html_only, Some(ts - 1), &empty), Some("654321".to_string()));
    }

    #[test]
    fn json_messages_array_extracts_body_preview_and_skips_css_colors_and_stale_items() {
        let empty = std::collections::HashSet::new();
        let duck_payload = r#"{
            "accountId": "1c41f076",
            "address": "alias@duck.com",
            "provider": "cloudflare_temp",
            "messages": [
                {
                    "id": "174",
                    "subject": "Welcome",
                    "preview": "just a newer non-otp note",
                    "body": "just a newer non-otp note",
                    "receivedAt": "2026-12-20T12:55:00Z"
                },
                {
                    "id": "173",
                    "subject": "Your temporary ChatGPT verification code",
                    "preview": "body { color: #111111; } Enter this temporary verification code to continue: 739104",
                    "body": "body { color: #111111; } Enter this temporary verification code to continue: 739104",
                    "receivedAt": "2026-12-20T12:54:45Z"
                },
                {
                    "id": "171",
                    "subject": "Old code",
                    "body": "Old code 112233",
                    "receivedAt": "2026-12-20T12:30:00Z"
                }
            ],
            "fetchedAt": "2026-12-20T12:56:00Z"
        }"#;
        let ts_otp = parse_rfc3339_secs("2026-12-20T12:54:45Z").unwrap();
        assert_eq!(json_pending_reason(duck_payload), None);
        assert_eq!(
            select_code_from_json(duck_payload, Some(ts_otp - 9), &empty),
            Some("739104".to_string()),
            "应跳过 #111111 色值并提取 12:54:45 的真实验证码"
        );
        // 若轮询起点在 12:54:55，即便 msg[0] 是 12:55:00（无码），也不得把 msg[1] 的旧码错配成新时间
        assert_eq!(
            select_code_from_json(duck_payload, Some(ts_otp + 10), &empty),
            None,
            "新无码邮件的 receivedAt 不得污染旧验证码邮件的新鲜度判定"
        );
    }

    #[test]
    fn cloudflare_temp_results_decodes_raw_mime_skips_headers_qp_base64_and_respects_created_at() {
        let empty = std::collections::HashSet::new();
        // 1) 还原真实 Cloudflare Temp /api/mails 结构：results 数组 + created_at + raw RFC822 MIME
        //    头部含假 6 位数字（682375、719129），正文含 CSS 色值 #111111、数字实体 &#128075;，
        //    以及 quoted-printable 软换行拆开的真实验证码 482=\r\n913 -> 482913。
        let raw_qp = concat!(
            "Received: from mx.openai.com (id 682375)\r\n",
            "Message-ID: <20261221155127.719129bf959b12f0@tm1.openai.com>\r\n",
            "From: ChatGPT <otp@tm1.openai.com>\r\n",
            "Subject: Your temporary ChatGPT login code\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n",
            "\r\n",
            "<html><head><style>body{color:#111111}</style></head>\r\n",
            "<body><p>Hi &#128075; Enter this code: 482=\r\n913</p></body></html>"
        );
        let raw_mfa_notice = concat!(
            "Message-ID: <378047@tm.openai.com>\r\n",
            "Subject: Your multi-factor authentication settings have been changed\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n",
            "\r\n",
            "<html><style>a{color:#222222}</style><body>MFA updated</body></html>"
        );
        let payload = serde_json::json!({
            "results": [
                {
                    "id": 9079,
                    "message_id": "<378047@tm.openai.com>",
                    "raw": raw_mfa_notice,
                    "created_at": "2026-12-21 15:51:35"
                },
                {
                    "id": 9078,
                    "message_id": "<20261221155127.719129bf959b12f0@tm1.openai.com>",
                    "raw": raw_qp,
                    "created_at": "2026-12-21 15:51:29"
                }
            ],
            "count": 2
        })
        .to_string();

        let ts_new = parse_rfc3339_secs("2026-12-21 15:51:29").unwrap();
        assert_eq!(json_pending_reason(&payload), None);
        assert_eq!(
            select_code_from_json(&payload, Some(ts_new - 2), &empty),
            Some("482913".to_string()),
            "应忽略非 OTP 通知与 MIME 头/色值/HTML 实体里的假 6 位数字，提取解码后的 482913"
        );
        assert_eq!(
            select_code_from_json(&payload, Some(ts_new + 30), &empty),
            None,
            "旧 created_at 不得命中"
        );

        // 2) 空 results 数组视为等待中
        let empty_results = r#"{"results":[],"count":0}"#;
        assert!(json_pending_reason(empty_results).is_some());
        assert_eq!(select_code_from_json(empty_results, Some(ts_new), &empty), None);

        // 3) multipart/alternative + base64 正文 + 邮件头假 6 位数字
        use base64::Engine as _;
        let b64_plain = base64::engine::general_purpose::STANDARD
            .encode("Your temporary verification code is 739204.");
        let raw_multipart = format!(
            "Message-ID: <999888@tm.openai.com>\r\n\
             Subject: Temporary login code\r\n\
             Content-Type: multipart/alternative; boundary=\"bnd_123\"\r\n\
             \r\n\
             --bnd_123\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {b64_plain}\r\n\
             --bnd_123--\r\n"
        );
        assert_eq!(extract_otp_from_raw_mime(&raw_multipart), Some("739204".to_string()));

        // 4) RFC2047 UTF-8 Base64 编码主题里的验证码
        let b64_subj = base64::engine::general_purpose::STANDARD
            .encode("您的 OpenAI 验证码是 518294");
        let raw_subj = format!(
            "Message-ID: <112233@tm.openai.com>\r\n\
             Subject: =?UTF-8?B?{b64_subj}?=\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             \r\n\
             Hello"
        );
        assert_eq!(extract_otp_from_raw_mime(&raw_subj), Some("518294".to_string()));

        let summary = super::summarize_raw_mime(&raw_subj);
        assert_eq!(summary.code.as_deref(), Some("518294"));
        assert!(summary.subject.contains("518294"));
        assert_eq!(summary.preview, "Hello");
    }

    #[test]
    fn html_div_card_with_rfc2822_date_and_nested_email_body_extracts_fresh_otp() {
        let html = r#"<!DOCTYPE html><html><head><style>.card{color:#111111}</style></head><body>
            <div class="cnt">2 封</div>
            <div class="card">
                <div class="fr">ChatGPT <noreply_at_tm_openai_com_abc@icloud.com></div>
                <div class="su">Your temporary ChatGPT verification code</div>
                <div class="dt">Thu, 31 Dec 2026 17:41:11 +0000 (UTC)</div>
                <div class="bd"><html><head><style type="text/css">body{color:#222222;width:560px}</style></head>
                <body><div class="wrap"><p>Enter this temporary verification code to continue:</p><div><strong>136708</strong></div></div></body></html></div>
            </div>
            <div class="card">
                <div class="fr">ChatGPT</div>
                <div class="su">Old verification code</div>
                <div class="dt">Thu, 31 Dec 2026 17:30:00 +0000 (UTC)</div>
                <div class="bd"><p>Old code: 999888</p></div>
            </div>
        </body></html>"#;

        let cards = parse_cards(html);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].otp().as_deref(), Some("136708"));
        assert_eq!(cards[1].otp().as_deref(), Some("999888"));

        let ts_new = parse_rfc2822_secs("Thu, 31 Dec 2026 17:41:11 +0000 (UTC)").unwrap();
        let ts_old = parse_rfc2822_secs("Thu, 31 Dec 2026 17:30:00 +0000 (UTC)").unwrap();
        assert_eq!(card_timestamp(&cards[0]), Some(ts_new));
        assert_eq!(card_timestamp(&cards[1]), Some(ts_old));
        assert_eq!(parse_rfc2822_secs("Fri, 01 Jan 2027 01:41:11 +0800"), Some(ts_new));

        let empty = HashSet::new();
        assert_eq!(select_fresh_otp(html, Some(ts_new - 10), &empty).as_deref(), Some("136708"));
        assert_eq!(select_fresh_otp(html, Some(ts_new + 60), &empty), None, "旧于发码时间的卡片不得命中");

        // 无邮件页面不误抓样式色值
        let no_mail = r#"<html><head><style>body{color:#123456}</style></head><body><div class="no">暂无邮件</div></body></html>"#;
        assert!(parse_cards(no_mail).is_empty());
        assert_eq!(select_fresh_otp(no_mail, Some(ts_new), &empty), None);
    }
}

//! 高兼容账号导入解析器（纯函数，无 IO）：
//! 支持 `email----password----2fa`（可选附加接码链接 / Microsoft Graph / IMAP(如 GMX.CH `账号:授权码`) 凭据）。
//!
//! 兼容的分隔符：优先 `----`（也容忍 4+ 个连字符如 `-----`？否，只认 `----` 防密码末尾带 `-` 误切），
//! 其次 `\t`、其次 `|`；跳过空行、`#` 注释与 UTF-8 BOM。
//!
//! 兼容的尾部邮箱形态：
//! - 3 段：`email----password----totp` -> `mailbox_kind = "none"`
//! - 4 段（URL）：`email----password----totp----https://...` -> `url`
//! - 4 段（GMX `账号:授权码`）：`email----password----totp----user@gmx.ch:authcode` -> `imap`
//! - 4 段（JSON）：`email----password----totp----{"client_id":...,"refresh_token":...}` -> `graph`
//!   或 `{"host":"imap.gmx.net","port":993,"username":"...","password":"..."}` -> `imap`
//! - 5 段：`client_id----refresh_token`（任意顺序，按 UUID 自动识别）或 `任意字段----https://...`
//!   或 `user@gmx.ch----authcode` / `password----imap.example.com[:993]` -> `imap`
//! - 6+ 段（如 `ms_email----ms_pwd----client_id----refresh_token`）：自动扫描 URL 或 UUID `client_id` + 长 `refresh_token` + 可选 `mailbox_email`

use super::imap;
use super::twofa;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::collections::{HashMap, HashSet};

pub const MAX_IMPORT_LINES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAccountImport {
    pub line: usize,
    pub email: String,
    pub password: String,
    pub totp_secret: String,
    /// `none` / `url` / `graph` / `imap`
    pub mailbox_kind: String,
    /// URL 原文，或紧凑 JSON（Graph / IMAP 凭证）
    pub mailbox_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPreviewRow {
    pub line: usize,
    pub email: String,
    pub mailbox_kind: String,
    /// 脱敏展示（不含密码 / TOTP / refresh_token）
    pub mailbox_preview: String,
    /// `create` / `update` / `skip_dup` / `error`
    pub action: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportMailboxCounts {
    pub none: usize,
    pub url: usize,
    pub graph: usize,
    #[serde(default)]
    pub imap: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportParseResult {
    pub requested: usize,
    pub valid: usize,
    pub skipped_dup: usize,
    pub error_count: usize,
    pub mailbox_counts: ImportMailboxCounts,
    pub items: Vec<ParsedAccountImport>,
    pub rows: Vec<ImportPreviewRow>,
}

fn valid_email(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.contains(char::is_whitespace) {
        return false;
    }
    if s.to_ascii_lowercase().starts_with("codex.local.") {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn normalize_totp(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

fn is_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn validate_mailbox_url(url: &str, allow_insecure: bool) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        let rest = &url[8..];
        return if rest.is_empty() || rest.starts_with('/') {
            Err("接码链接缺少 host".to_string())
        } else {
            Ok(())
        };
    }
    if lower.starts_with("http://") {
        if !allow_insecure {
            return Err("明文 http:// 接码链接需开启 REG_MAIL_ALLOW_INSECURE=1".to_string());
        }
        let rest = &url[7..];
        return if rest.is_empty() || rest.starts_with('/') {
            Err("接码链接缺少 host".to_string())
        } else {
            Ok(())
        };
    }
    Err("不是合法的 http(s):// 接码链接".to_string())
}

fn looks_like_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn build_graph_ref(client_id: &str, refresh_token: &str, mailbox_email: Option<&str>) -> String {
    let mut obj = json!({
        "client_id": client_id.trim(),
        "refresh_token": refresh_token.trim(),
    });
    if let Some(m) = mailbox_email.map(str::trim).filter(|s| valid_email(s)) {
        obj["mailbox_email"] = JsonValue::String(m.to_string());
    }
    serde_json::to_string(&obj).unwrap_or_default()
}

pub fn build_imap_ref(host: &str, port: u16, username: &str, password: &str) -> String {
    let obj = json!({
        "host": host.trim().to_ascii_lowercase(),
        "port": if port == 0 { imap::DEFAULT_IMAPS_PORT } else { port },
        "username": username.trim().to_ascii_lowercase(),
        "password": password.trim(),
    });
    serde_json::to_string(&obj).unwrap_or_default()
}

/// 严格检查 `:` 左侧是否为纯邮箱地址（排除 `email----https://...` / `email,https://...` 等其他分隔符粘连）。
fn strict_email_for_colon(s: &str) -> bool {
    let s = s.trim();
    if !valid_email(s) {
        return false;
    }
    if s.contains("----")
        || s.contains("--")
        || s.contains('|')
        || s.contains('\t')
        || s.contains(',')
        || s.contains(';')
        || s.contains('/')
        || s.contains(':')
    {
        return false;
    }
    let Some((_local, domain)) = s.split_once('@') else {
        return false;
    };
    domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// 解析 `账号:授权码` 形态（按首个 `:` 切分，保留授权码中可能存在的后续 `:` 或特殊字符）。
fn parse_email_colon_secret(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (left, right) = trimmed.split_once(':')?;
    let left_t = left.trim();
    let right_t = right.trim();
    if right_t.is_empty() || right_t.starts_with("//") {
        return None;
    }
    if !strict_email_for_colon(left_t) {
        return None;
    }
    Some((left_t.to_ascii_lowercase(), right_t.to_string()))
}

/// 解析显式 IMAP 服务器地址（如 `imap.gmx.net` / `imap.gmx.net:993` / `imaps://imap.gmx.net:993`）。
fn parse_imap_host_spec(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let stripped = if let Some(rest) = lower.strip_prefix("imaps://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("imap://") {
        rest
    } else if lower.starts_with("imap.") {
        lower.as_str()
    } else {
        return None;
    };
    let authority = stripped.split(['/', '?', '#']).next().unwrap_or("").trim();
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            let port = p.parse::<u16>().ok().filter(|&n| n > 0)?;
            (h, port)
        }
        _ => (hostport, imap::DEFAULT_IMAPS_PORT),
    };
    if host.is_empty() || !host.contains('.') || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    Some((host.to_string(), port))
}

fn is_pop3_host_token(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low.starts_with("pop3.") || low.starts_with("pop3://") || low.starts_with("pop.")
}

fn parse_imap_json(
    obj: &serde_json::Map<String, JsonValue>,
    fallback_email: Option<&str>,
) -> Result<(String, u16, String, String), String> {
    let get_str = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|x| x.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let username = get_str(&["username", "email", "mailbox_email", "user", "account"])
        .or_else(|| fallback_email.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
        .ok_or_else(|| "IMAP JSON 缺少 username / email".to_string())?;
    let password = get_str(&["password", "auth_code", "authCode", "app_password", "appPassword", "imap_password", "pass"])
        .ok_or_else(|| "IMAP JSON 缺少 password / auth_code".to_string())?;
    let default_srv = imap::default_imap_server_for_email(&username);
    let host = get_str(&["host", "imap_host", "imapHost", "server"])
        .or_else(|| default_srv.map(|(h, _)| h.to_string()))
        .ok_or_else(|| "IMAP JSON 缺少 host（或使用 GMX 等支持自动推断服务器的域名）".to_string())?;
    let (host_clean, host_port) = parse_imap_host_spec(&host)
        .unwrap_or_else(|| (host.to_ascii_lowercase(), default_srv.map(|(_, p)| p).unwrap_or(imap::DEFAULT_IMAPS_PORT)));
    let port = ["port", "imap_port", "imapPort"]
        .iter()
        .find_map(|k| obj.get(*k))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        })
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0)
        .unwrap_or(host_port);
    Ok((host_clean, port, username.to_ascii_lowercase(), password))
}

pub fn redact_mailbox_preview(kind: &str, raw_ref: &str) -> String {
    match kind {
        "url" => {
            let trimmed = raw_ref.trim();
            if let Some(pos) = trimmed.find('?') {
                format!("{}?***", &trimmed[..pos])
            } else if trimmed.chars().count() > 48 {
                format!("{}…", trimmed.chars().take(48).collect::<String>())
            } else {
                trimmed.to_string()
            }
        }
        "graph" => {
            let Ok(v) = serde_json::from_str::<JsonValue>(raw_ref) else {
                return "Graph(已配置)".to_string();
            };
            let cid = v.get("client_id").and_then(|x| x.as_str()).unwrap_or("");
            let short_cid: String = cid.chars().take(8).collect();
            match v.get("mailbox_email").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                Some(mail) => format!("Graph({mail}, cid={short_cid}…)"),
                None => format!("Graph(cid={short_cid}…)"),
            }
        }
        "imap" => {
            let Ok(v) = serde_json::from_str::<JsonValue>(raw_ref) else {
                return "IMAP(已配置)".to_string();
            };
            let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("imap");
            let port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(imap::DEFAULT_IMAPS_PORT as u64);
            let user = v.get("username").and_then(|x| x.as_str()).unwrap_or("");
            if !user.is_empty() {
                format!("IMAP({host}:{port}, {user})")
            } else {
                format!("IMAP({host}:{port})")
            }
        }
        "smsbower_gmail" => format!("SMSBower Gmail (订单 #{})", raw_ref.trim()),
        _ => "无".to_string(),
    }
}

fn split_line_parts(line: &str) -> Vec<&str> {
    if line.contains("----") {
        return line.split("----").map(str::trim).collect();
    }
    if line.contains('\t') {
        return line.split('\t').map(str::trim).collect();
    }
    if line.contains('|') {
        return line.split('|').map(str::trim).collect();
    }
    if line.contains("--") {
        return line.split("--").map(str::trim).collect();
    }
    vec![line.trim()]
}

fn parse_graph_json(raw: &str) -> Result<(String, String, Option<String>), String> {
    let v: JsonValue = serde_json::from_str(raw).map_err(|_| "第 4 段不是合法 JSON".to_string())?;
    let obj = v.as_object().ok_or_else(|| "Graph JSON 必须是对象".to_string())?;
    let get_str = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|x| x.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let client_id = get_str(&["client_id", "clientId"])
        .ok_or_else(|| "Graph JSON 缺少 client_id".to_string())?;
    let refresh_token = get_str(&["refresh_token", "refreshToken"])
        .ok_or_else(|| "Graph JSON 缺少 refresh_token".to_string())?;
    let mailbox_email = get_str(&["mailbox_email", "mailboxEmail", "email"]);
    Ok((client_id, refresh_token, mailbox_email))
}

fn parse_mailbox_tail(
    account_email: Option<&str>,
    tail: &[&str],
    allow_insecure: bool,
) -> Result<(String, String), String> {
    let non_empty: Vec<&str> = tail.iter().copied().filter(|s| !s.is_empty()).collect();
    if non_empty.is_empty() {
        return Ok(("none".to_string(), String::new()));
    }

    // 1) 任意尾部字段只要包含 http(s):// 接码链接，优先按 url 处理（兼容多出邮箱密码列等场景）
    if let Some(url) = non_empty.iter().copied().find(|s| is_url(s)) {
        validate_mailbox_url(url, allow_insecure)?;
        return Ok(("url".to_string(), url.to_string()));
    }

    // 2) 单尾部字段：JSON（Graph 或 IMAP）、GMX `账号:授权码`、或 GMX 账号单独的授权码
    if non_empty.len() == 1 {
        let single = non_empty[0];
        if single.starts_with('{') {
            let v: JsonValue =
                serde_json::from_str(single).map_err(|_| "邮箱凭证 JSON 格式无效".to_string())?;
            let obj = v.as_object().ok_or_else(|| "邮箱凭证 JSON 必须是对象".to_string())?;
            if obj.contains_key("client_id") || obj.contains_key("clientId") {
                let (cid, rt, mail) = parse_graph_json(single)?;
                return Ok(("graph".to_string(), build_graph_ref(&cid, &rt, mail.as_deref())));
            }
            if obj.contains_key("host")
                || obj.contains_key("imap_host")
                || obj.contains_key("password")
                || obj.contains_key("auth_code")
                || obj.contains_key("app_password")
            {
                let (host, port, user, pass) = parse_imap_json(obj, account_email)?;
                return Ok(("imap".to_string(), build_imap_ref(&host, port, &user, &pass)));
            }
            return Err("邮箱凭证 JSON 缺少 Graph (client_id + refresh_token) 或 IMAP (password/auth_code) 字段".to_string());
        }
        if let Some((mb_email, secret)) = parse_email_colon_secret(single) {
            if is_url(&secret) {
                validate_mailbox_url(&secret, allow_insecure)?;
                return Ok(("url".to_string(), secret));
            }
            if let Some((host, port)) = imap::default_imap_server_for_email(&mb_email) {
                return Ok(("imap".to_string(), build_imap_ref(host, port, &mb_email, &secret)));
            }
            return Err(format!(
                "暂不支持该域名的「账号:授权码」自动推断 IMAP 服务器（{mb_email}）；GMX（如 @gmx.ch）可直接用 账号:授权码，其他邮箱请附带 imap.* 主机地址"
            ));
        }
        if let Some(acc_email) = account_email.map(str::trim).filter(|s| valid_email(s)) {
            if let Some((host, port)) = imap::default_imap_server_for_email(acc_email) {
                if !single.contains(char::is_whitespace) {
                    return Ok((
                        "imap".to_string(),
                        build_imap_ref(host, port, acc_email, single),
                    ));
                }
            }
        }
        return Err("无法识别邮箱凭证：支持 http(s):// 取码链接、GMX 账号:授权码（如 user@gmx.ch:授权码）、IMAP 或 Microsoft Graph JSON".to_string());
    }

    // 3) 多尾部字段（2+）：优先按 UUID 自动识别 client_id，取最长的非邮箱/非 UUID 字段作为 refresh_token
    let uuid_pos = non_empty.iter().position(|s| looks_like_uuid(s));
    let mailbox_email = non_empty.iter().copied().find(|s| valid_email(s));
    if let Some(idx) = uuid_pos {
        let cid = non_empty[idx];
        let rt = non_empty
            .iter()
            .enumerate()
            .filter(|(i, s)| *i != idx && !valid_email(s) && s.len() >= 16)
            .max_by_key(|(_, s)| s.len())
            .map(|(_, s)| *s)
            .ok_or_else(|| "已识别到 client_id(UUID)，但未找到有效的 refresh_token（长度 >= 16）".to_string())?;
        return Ok(("graph".to_string(), build_graph_ref(cid, rt, mailbox_email)));
    }

    // 4) 拒绝 POP3（尚未实现 POP3 轮询），但支持显式 IMAP 主机（如 `pwd----imap.example.com[:993]`）与 GMX `email----authcode`
    if non_empty.iter().any(|s| is_pop3_host_token(s)) {
        return Err("暂未启用 POP3 直连轮询；请改用 IMAP（imap.* 或 GMX 账号:授权码）、取码链接 URL 或 Microsoft Graph".to_string());
    }
    if let Some((host_idx, (host, mut port))) = non_empty
        .iter()
        .enumerate()
        .find_map(|(i, s)| parse_imap_host_spec(s).map(|hp| (i, hp)))
    {
        // 支持可选独立端口列（如 `pwd----imap.example.com----993`）
        let mut port_idx: Option<usize> = None;
        for (i, s) in non_empty.iter().enumerate() {
            if i != host_idx && s.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(p) = s.parse::<u16>() {
                    if p > 0 {
                        port = p;
                        port_idx = Some(i);
                        break;
                    }
                }
            }
        }
        let user = mailbox_email
            .or(account_email.filter(|s| valid_email(s)))
            .ok_or_else(|| "已识别到 IMAP 主机，但缺少邮箱用户名".to_string())?;
        let pass = non_empty
            .iter()
            .enumerate()
            .find(|(i, s)| {
                *i != host_idx
                    && Some(*i) != port_idx
                    && !valid_email(s)
                    && !s.trim().is_empty()
            })
            .map(|(_, s)| *s)
            .ok_or_else(|| "已识别到 IMAP 主机，但缺少邮箱密码/授权码".to_string())?;
        return Ok(("imap".to_string(), build_imap_ref(&host, port, user, pass)));
    }
    if non_empty.len() == 2 && valid_email(non_empty[0]) {
        if let Some((host, port)) = imap::default_imap_server_for_email(non_empty[0]) {
            if !non_empty[1].contains(char::is_whitespace) {
                return Ok((
                    "imap".to_string(),
                    build_imap_ref(host, port, non_empty[0], non_empty[1]),
                ));
            }
        }
    }

    // 5) 无 UUID 时的 Graph 位置回退
    if non_empty.len() == 2 {
        if non_empty[1].len() < 16 {
            return Err("无法识别为 Graph / IMAP 凭据：refresh_token 长度不足（>= 16），或缺少 http(s):// 取码链接 / GMX 账号:授权码".to_string());
        }
        return Ok((
            "graph".to_string(),
            build_graph_ref(non_empty[0], non_empty[1], None),
        ));
    }
    let cid = non_empty[1];
    let rt = non_empty[2];
    if rt.len() < 16 {
        return Err("无法从扩展字段识别 Graph / IMAP 凭据（未发现 UUID client_id、有效 IMAP 主机或足够长的 refresh_token）".to_string());
    }
    Ok((
        "graph".to_string(),
        build_graph_ref(cid, rt, Some(non_empty[0])),
    ))
}

/// 解析多行导入文本；`existing_emails` 为数据库已存在的 lower(email) 集合（用于预览 `create`/`update`）。
pub fn parse_import_text(
    text: &str,
    allow_insecure: bool,
    existing_emails: &HashSet<String>,
) -> Result<ImportParseResult, String> {
    let cleaned = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut active_lines: Vec<(usize, &str)> = Vec::new();
    for (idx, raw) in cleaned.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        active_lines.push((idx + 1, line));
    }
    if active_lines.is_empty() {
        return Err("导入内容为空，请按 email----password----2fa（可选接码链接或 Graph 凭据）每行一条".to_string());
    }
    if active_lines.len() > MAX_IMPORT_LINES {
        return Err(format!("单次最多导入 {MAX_IMPORT_LINES} 行（当前 {} 行）", active_lines.len()));
    }

    let mut result = ImportParseResult {
        requested: active_lines.len(),
        ..Default::default()
    };
    let mut last_index_by_email: HashMap<String, usize> = HashMap::new();
    let mut row_index_by_email: HashMap<String, usize> = HashMap::new();

    for (line_no, line) in active_lines {
        let parts = split_line_parts(line);
        if parts.len() < 3 {
            result.error_count += 1;
            result.rows.push(ImportPreviewRow {
                line: line_no,
                email: parts.first().copied().unwrap_or("").to_string(),
                mailbox_kind: "none".to_string(),
                mailbox_preview: String::new(),
                action: "error".to_string(),
                error: format!("至少需要 3 段（email / password / 2fa），当前 {} 段", parts.len()),
            });
            continue;
        }

        let email = parts[0].trim().to_ascii_lowercase();
        // 兼容密码末尾带 `-` 紧贴 `--`/`----` 分隔符（例如 `pass---TOTP`）：
        // `split` 会把多余的 `-` 留在 `parts[2]` 开头，这里无损迁回密码末尾。
        let mut password = parts[1].to_string();
        let trimmed_lead = parts[2].trim_start_matches('-');
        let stolen_dashes = parts[2].len() - trimmed_lead.len();
        if stolen_dashes > 0 && !trimmed_lead.is_empty() && twofa::decode_secret(&normalize_totp(trimmed_lead)).is_ok() {
            password.push_str(&parts[2][..stolen_dashes]);
        }
        let totp_secret = normalize_totp(trimmed_lead);

        let err = if !valid_email(&email) {
            Some("email 不是有效邮箱地址（或为占位假邮箱）".to_string())
        } else if password.trim().is_empty() {
            Some("password 不能为空".to_string())
        } else if totp_secret.is_empty() || twofa::decode_secret(&totp_secret).is_err() {
            Some("2FA 密钥不是合法的 Base32 TOTP secret".to_string())
        } else {
            None
        };
        if let Some(msg) = err {
            result.error_count += 1;
            result.rows.push(ImportPreviewRow {
                line: line_no,
                email,
                mailbox_kind: "none".to_string(),
                mailbox_preview: String::new(),
                action: "error".to_string(),
                error: msg,
            });
            continue;
        }

        let (mailbox_kind, mailbox_ref) =
            match parse_mailbox_tail(Some(&email), &parts[3..], allow_insecure) {
            Ok(v) => v,
            Err(msg) => {
                result.error_count += 1;
                result.rows.push(ImportPreviewRow {
                    line: line_no,
                    email,
                    mailbox_kind: "none".to_string(),
                    mailbox_preview: String::new(),
                    action: "error".to_string(),
                    error: msg,
                });
                continue;
            }
        };

        // 批内重复 email：保留最后一条，旧条目标记 skip_dup
        if let Some(prev_row_idx) = row_index_by_email.insert(email.clone(), result.rows.len()) {
            result.rows[prev_row_idx].action = "skip_dup".to_string();
            result.rows[prev_row_idx].error = "批内重复，已由后续行覆盖".to_string();
            result.skipped_dup += 1;
        }

        let action = if existing_emails.contains(&email) { "update" } else { "create" };
        let preview = redact_mailbox_preview(&mailbox_kind, &mailbox_ref);
        let item = ParsedAccountImport {
            line: line_no,
            email: email.clone(),
            password,
            totp_secret,
            mailbox_kind: mailbox_kind.clone(),
            mailbox_ref,
        };
        if let Some(&prev_item_idx) = last_index_by_email.get(&email) {
            result.items[prev_item_idx] = item;
        } else {
            last_index_by_email.insert(email, result.items.len());
            result.items.push(item);
        }
        result.rows.push(ImportPreviewRow {
            line: line_no,
            email: parts[0].trim().to_ascii_lowercase(),
            mailbox_kind,
            mailbox_preview: preview,
            action: action.to_string(),
            error: String::new(),
        });
    }

    result.valid = result.items.len();
    for item in &result.items {
        match item.mailbox_kind.as_str() {
            "url" => result.mailbox_counts.url += 1,
            "graph" => result.mailbox_counts.graph += 1,
            "imap" => result.mailbox_counts.imap += 1,
            _ => result.mailbox_counts.none += 1,
        }
    }
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEmailPoolImport {
    pub line: usize,
    pub email: String,
    /// `url` / `graph` / `imap`
    pub mailbox_kind: String,
    pub mailbox_ref: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailPoolPreviewRow {
    pub line: usize,
    pub email: String,
    pub mailbox_kind: String,
    pub mailbox_preview: String,
    /// `create` / `update` / `skip_dup` / `error`
    pub action: String,
    pub account_registered: bool,
    pub account_oauth_done: bool,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailPoolMailboxCounts {
    pub url: usize,
    pub graph: usize,
    #[serde(default)]
    pub imap: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailPoolParseResult {
    pub requested: usize,
    pub valid: usize,
    pub skipped_dup: usize,
    pub error_count: usize,
    pub mailbox_counts: EmailPoolMailboxCounts,
    pub items: Vec<ParsedEmailPoolImport>,
    pub rows: Vec<EmailPoolPreviewRow>,
}

fn split_email_pool_line(line: &str) -> Vec<&str> {
    // 优先识别 `账号:授权码`（如 GMX.CH 的 `user@gmx.ch:AppPassword123`），
    // 要求冒号左侧严格为纯邮箱（不含 ---- / | / \t / , / ; / --），避免误切 URL 或密码含特殊符号的整行。
    if let Some((left, right)) = line.split_once(':') {
        let left_t = left.trim();
        let right_t = right.trim();
        if !right_t.is_empty() && !right_t.starts_with("//") && strict_email_for_colon(left_t) {
            return vec![left_t, right_t];
        }
    }
    if line.contains("----") {
        return line.split("----").map(str::trim).collect();
    }
    if line.contains('\t') {
        return line.split('\t').map(str::trim).collect();
    }
    if line.contains('|') {
        return line.split('|').map(str::trim).collect();
    }
    if line.contains("--") {
        return line.split("--").map(str::trim).collect();
    }
    if let Some((head, rest)) = line.split_once(',') {
        let rt = rest.trim();
        if rt.starts_with('{') {
            return vec![head.trim(), rt];
        }
    }
    if let Some((head, rest)) = line.split_once(';') {
        let rt = rest.trim();
        if rt.starts_with('{') {
            return vec![head.trim(), rt];
        }
    }
    if line.contains(';') {
        return line.split(';').map(str::trim).collect();
    }
    if line.contains(',') && !line.contains("http://") && !line.contains("https://") {
        return line.split(',').map(str::trim).collect();
    }
    if let Some((head, rest)) = line.split_once(',') {
        return vec![head.trim(), rest.trim()];
    }
    vec![line.trim()]
}

fn parse_email_pool_json_obj(
    obj: &serde_json::Map<String, JsonValue>,
    allow_insecure: bool,
) -> Result<(String, String, String, String), String> {
    let get_str = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|x| x.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let email = get_str(&["email", "mailbox_email", "address"])
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "JSON 缺少 email 字段".to_string())?;
    if !valid_email(&email) {
        return Err(format!("非法邮箱地址: {email}"));
    }
    let note = get_str(&["note", "remark"]).unwrap_or_default();

    if let Some(url) = get_str(&["code_url", "url", "otp_url", "receive_url"]) {
        validate_mailbox_url(&url, allow_insecure)?;
        return Ok((email, "url".to_string(), url, note));
    }
    if let Some(raw_kind) = get_str(&["mailbox_kind", "kind"]) {
        if raw_kind.eq_ignore_ascii_case("url") {
            let url = get_str(&["mailbox_ref", "ref"])
                .ok_or_else(|| "url 类型缺少 mailbox_ref / code_url".to_string())?;
            validate_mailbox_url(&url, allow_insecure)?;
            return Ok((email, "url".to_string(), url, note));
        }
        if raw_kind.eq_ignore_ascii_case("graph") {
            if let Some(mref_obj) = obj.get("mailbox_ref").and_then(|x| x.as_object()) {
                let cid = mref_obj
                    .get("client_id")
                    .or_else(|| mref_obj.get("clientId"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Graph mailbox_ref 缺少 client_id".to_string())?;
                let rt = mref_obj
                    .get("refresh_token")
                    .or_else(|| mref_obj.get("refreshToken"))
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Graph mailbox_ref 缺少 refresh_token".to_string())?;
                return Ok((email.clone(), "graph".to_string(), build_graph_ref(cid, rt, Some(&email)), note));
            }
            if let Some(raw_ref) = get_str(&["mailbox_ref", "ref"]) {
                let (cid, rt, mail) = parse_graph_json(&raw_ref)?;
                return Ok((
                    email.clone(),
                    "graph".to_string(),
                    build_graph_ref(&cid, &rt, mail.as_deref().or(Some(&email))),
                    note,
                ));
            }
        }
        if raw_kind.eq_ignore_ascii_case("imap") {
            if let Some(mref_obj) = obj.get("mailbox_ref").and_then(|x| x.as_object()) {
                let (host, port, user, pass) = parse_imap_json(mref_obj, Some(&email))?;
                return Ok((email, "imap".to_string(), build_imap_ref(&host, port, &user, &pass), note));
            }
            if let Some(raw_ref) = get_str(&["mailbox_ref", "ref"]) {
                let v: JsonValue = serde_json::from_str(&raw_ref)
                    .map_err(|_| "IMAP mailbox_ref 不是合法 JSON".to_string())?;
                let mref_obj = v.as_object().ok_or_else(|| "IMAP mailbox_ref 必须是 JSON 对象".to_string())?;
                let (host, port, user, pass) = parse_imap_json(mref_obj, Some(&email))?;
                return Ok((email, "imap".to_string(), build_imap_ref(&host, port, &user, &pass), note));
            }
        }
    }
    if let (Some(cid), Some(rt)) = (
        get_str(&["client_id", "clientId"]),
        get_str(&["refresh_token", "refreshToken"]),
    ) {
        return Ok((email.clone(), "graph".to_string(), build_graph_ref(&cid, &rt, Some(&email)), note));
    }
    if obj.contains_key("password")
        || obj.contains_key("auth_code")
        || obj.contains_key("authCode")
        || obj.contains_key("app_password")
        || obj.contains_key("appPassword")
        || obj.contains_key("imap_password")
    {
        let (host, port, user, pass) = parse_imap_json(obj, Some(&email))?;
        return Ok((email, "imap".to_string(), build_imap_ref(&host, port, &user, &pass), note));
    }
    Err("JSON 缺少可识别的收件凭证（支持 code_url、client_id + refresh_token 或 GMX/IMAP password/auth_code）".to_string())
}

/// 多格式邮箱池导入解析（纯函数）：
/// 支持 JSON 数组、JSONL、以及 `----` / `\t` / `|` / `--` / `;` / `,` 分隔的 URL 或 Graph 邮箱行。
pub fn parse_email_pool_import(
    text: &str,
    existing_emails: &HashSet<String>,
    existing_accounts: &HashMap<String, (bool, bool)>,
    allow_insecure: bool,
    skip_existing: bool,
) -> Result<EmailPoolParseResult, String> {
    let cleaned = text.strip_prefix('\u{feff}').unwrap_or(text);
    let trimmed_all = cleaned.trim();
    let mut result = EmailPoolParseResult::default();
    let mut last_index_by_email: HashMap<String, usize> = HashMap::new();
    let mut row_index_by_email: HashMap<String, usize> = HashMap::new();

    let mut push_valid = |result: &mut EmailPoolParseResult, line_no: usize, email: String, kind: String, mref: String, note: String| {
        if let Some(prev_row_idx) = row_index_by_email.insert(email.clone(), result.rows.len()) {
            result.rows[prev_row_idx].action = "skip_dup".to_string();
            result.rows[prev_row_idx].error = "批内重复，已由后续行覆盖".to_string();
            result.skipped_dup += 1;
        }
        let exists = existing_emails.contains(&email);
        let action = if exists && skip_existing {
            "skip_dup"
        } else if exists {
            "update"
        } else {
            "create"
        };
        let (acc_reg, acc_oauth) = existing_accounts.get(&email).copied().unwrap_or((false, false));
        let preview = redact_mailbox_preview(&kind, &mref);
        let item = ParsedEmailPoolImport {
            line: line_no,
            email: email.clone(),
            mailbox_kind: kind.clone(),
            mailbox_ref: mref,
            note,
        };
        if let Some(&prev_idx) = last_index_by_email.get(&email) {
            result.items[prev_idx] = item;
        } else {
            last_index_by_email.insert(email.clone(), result.items.len());
            result.items.push(item);
        }
        result.rows.push(EmailPoolPreviewRow {
            line: line_no,
            email,
            mailbox_kind: kind,
            mailbox_preview: preview,
            action: action.to_string(),
            account_registered: acc_reg,
            account_oauth_done: acc_oauth,
            error: String::new(),
        });
    };

    if trimmed_all.starts_with('[') {
        let arr: JsonValue = serde_json::from_str(trimmed_all)
            .map_err(|_| "输入以 [ 开头但不是合法的 JSON 数组".to_string())?;
        let Some(entries) = arr.as_array() else {
            return Err("JSON 顶层必须是数组".to_string());
        };
        if entries.len() > MAX_IMPORT_LINES {
            return Err(format!("单次最多导入 {MAX_IMPORT_LINES} 条邮箱"));
        }
        for (idx, entry) in entries.iter().enumerate() {
            result.requested += 1;
            let line_no = idx + 1;
            let Some(obj) = entry.as_object() else {
                result.error_count += 1;
                result.rows.push(EmailPoolPreviewRow {
                    line: line_no,
                    email: String::new(),
                    mailbox_kind: "none".to_string(),
                    mailbox_preview: String::new(),
                    action: "error".to_string(),
                    account_registered: false,
                    account_oauth_done: false,
                    error: "数组元素不是 JSON 对象".to_string(),
                });
                continue;
            };
            match parse_email_pool_json_obj(obj, allow_insecure) {
                Ok((email, kind, mref, note)) => push_valid(&mut result, line_no, email, kind, mref, note),
                Err(msg) => {
                    result.error_count += 1;
                    result.rows.push(EmailPoolPreviewRow {
                        line: line_no,
                        email: obj.get("email").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        mailbox_kind: "none".to_string(),
                        mailbox_preview: String::new(),
                        action: "error".to_string(),
                        account_registered: false,
                        account_oauth_done: false,
                        error: msg,
                    });
                }
            }
        }
    } else {
        for (idx, raw_line) in cleaned.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim().trim_start_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            result.requested += 1;
            if result.requested > MAX_IMPORT_LINES {
                return Err(format!("单次最多导入 {MAX_IMPORT_LINES} 条邮箱"));
            }
            if line.starts_with('{') {
                match serde_json::from_str::<JsonValue>(line)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .ok_or_else(|| "不是合法的单行 JSON 对象".to_string())
                    .and_then(|obj| parse_email_pool_json_obj(&obj, allow_insecure))
                {
                    Ok((email, kind, mref, note)) => push_valid(&mut result, line_no, email, kind, mref, note),
                    Err(msg) => {
                        result.error_count += 1;
                        result.rows.push(EmailPoolPreviewRow {
                            line: line_no,
                            email: String::new(),
                            mailbox_kind: "none".to_string(),
                            mailbox_preview: String::new(),
                            action: "error".to_string(),
                            account_registered: false,
                            account_oauth_done: false,
                            error: msg,
                        });
                    }
                }
                continue;
            }

            let parts = split_email_pool_line(line);
            let email = parts[0].trim().to_ascii_lowercase();
            if !valid_email(&email) {
                result.error_count += 1;
                result.rows.push(EmailPoolPreviewRow {
                    line: line_no,
                    email: parts[0].trim().to_string(),
                    mailbox_kind: "none".to_string(),
                    mailbox_preview: String::new(),
                    action: "error".to_string(),
                    account_registered: false,
                    account_oauth_done: false,
                    error: "第 1 列不是合法邮箱地址".to_string(),
                });
                continue;
            }
            if parts.len() < 2 {
                result.error_count += 1;
                result.rows.push(EmailPoolPreviewRow {
                    line: line_no,
                    email,
                    mailbox_kind: "none".to_string(),
                    mailbox_preview: String::new(),
                    action: "error".to_string(),
                    account_registered: false,
                    account_oauth_done: false,
                    error: "缺少收件凭证：支持取码链接 http(s)://、GMX 账号:授权码、IMAP 或 Microsoft Graph (client_id + refresh_token)".to_string(),
                });
                continue;
            }

            let parsed_tail = parse_mailbox_tail(Some(&email), &parts[1..], allow_insecure).and_then(|(kind, mref)| {
                if kind == "none" {
                    Err("缺少收件凭证：支持取码链接 http(s)://、GMX 账号:授权码、IMAP 或 Microsoft Graph (client_id + refresh_token)".to_string())
                } else {
                    Ok((kind, mref))
                }
            });
            match parsed_tail {
                Ok((kind, mref)) => push_valid(&mut result, line_no, email, kind, mref, String::new()),
                Err(msg) => {
                    let lower = line.to_ascii_lowercase();
                    let friendly = if lower.contains("pop3") || lower.contains("pop.") {
                        "暂未启用 POP3 直连轮询；请改用 IMAP（imap.* 或 GMX 账号:授权码）、取码链接 URL 或 Microsoft Graph".to_string()
                    } else {
                        msg
                    };
                    result.error_count += 1;
                    result.rows.push(EmailPoolPreviewRow {
                        line: line_no,
                        email,
                        mailbox_kind: "none".to_string(),
                        mailbox_preview: String::new(),
                        action: "error".to_string(),
                        account_registered: false,
                        account_oauth_done: false,
                        error: friendly,
                    });
                }
            }
        }
    }

    result.valid = result.items.len();
    for item in &result.items {
        match item.mailbox_kind.as_str() {
            "url" => result.mailbox_counts.url += 1,
            "graph" => result.mailbox_counts.graph += 1,
            "imap" => result.mailbox_counts.imap += 1,
            _ => {}
        }
    }
    Ok(result)
}

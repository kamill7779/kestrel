//! 原生异步 IMAPS 客户端（复用 `wreq` 已链接的 BoringSSL / `btls` + `tokio-btls` + Chromium 根证书，
//! 零额外 TLS 栈冲突），支持 GMX.CH 等邮箱通过 `账号:授权码` 轮询 6 位验证码与拉取近期邮件摘要。
//!
//! ### 设计要点
//! - **只读安全**：全程使用 `EXAMINE` 与 `BODY.PEEK[]`，绝不修改服务端已读标记（`\Seen`）或删除邮件。
//! - **自动发现垃圾箱**：登录后执行 `LIST "" "*"`，优先巡检 `INBOX` 及带 `\Junk` 属性的目录
//!   （例如 GMX 德/瑞语区的 `Spamverdacht`，以及常见 `Spam` / `Junk`），防止验证码落入垃圾箱漏检。
//! - **单连接长轮询**：单次 `poll_imap_otp` 内复用一条已认证连接周期 `EXAMINE`，减少高频重复登录触发限流；
//!   若远端断开则自动重连直至超时。
//! - **脱敏与错误分级**：密码绝不写入日志或报错；永久鉴权失败（密码错误 / 未开启 IMAP）带
//!   [`ERR_IMAP_AUTH_FAILED`] 终态标记，临时繁忙/限流按瞬态错误继续重试。

use super::otp;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use btls::ssl::{SslConnector, SslMethod, SslVerifyMode};
use btls::x509::store::X509StoreBuilder;
use btls::x509::X509;
use percent_encoding::percent_decode_str;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

pub const DEFAULT_IMAPS_PORT: u16 = 993;
pub const ERR_IMAP_AUTH_FAILED: &str = "EMAIL_OTP_IMAP_AUTH_FAILED";

const CONNECT_TIMEOUT_SECS: u64 = 15;
const COMMAND_TIMEOUT_SECS: u64 = 20;
const MAX_LITERAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_UNTAGGED_LINES: usize = 2048;
const MAX_FULL_BODY_SIZE: u64 = 512 * 1024;
const PARTIAL_BODY_BYTES: usize = 256 * 1024;
const RECENT_SCAN_WINDOW: u32 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapCredentials {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImapMessageSummary {
    pub uid: u32,
    pub folder: String,
    pub received_at: i64,
    pub received_at_iso: String,
    pub from: String,
    pub subject: String,
    pub preview: String,
    pub code: Option<String>,
}

/// 根据已知邮箱域名推断默认 IMAPS 服务器（`host`, `port`）。
///
/// - GMX 德瑞奥及 DACH 域名（`gmx.ch` / `gmx.de` / `gmx.at` / `gmx.net` / `gmx.li` 等）使用 `imap.gmx.net:993`
///   （实测其 TLS 证书 SAN 为 `imap.gmx.net` / `imap.gmx.de`，不能直连 `imap.gmx.ch`）。
/// - 其他 GMX 国际域名（`gmx.com` / `gmx.us` / `gmx.co.uk` / `gmx.fr` / `gmx.es` 等）使用 `imap.gmx.com:993`。
pub fn default_imap_server_for_email(email: &str) -> Option<(&'static str, u16)> {
    let (_, domain) = email.trim().split_once('@')?;
    let domain = domain.trim().to_ascii_lowercase();
    match domain.as_str() {
        "gmx.ch" | "gmx.de" | "gmx.at" | "gmx.net" | "gmx.li" | "gmx.info" | "gmx.org"
        | "gmx.eu" | "gmx.biz" => Some(("imap.gmx.net", DEFAULT_IMAPS_PORT)),
        d if d.starts_with("gmx.") && d.len() > 4 => Some(("imap.gmx.com", DEFAULT_IMAPS_PORT)),
        _ => None,
    }
}

fn shared_tls_connector() -> Result<&'static SslConnector> {
    static CONNECTOR: OnceLock<std::result::Result<SslConnector, String>> = OnceLock::new();
    let res = CONNECTOR.get_or_init(|| {
        let mut store = X509StoreBuilder::new().map_err(|e| format!("初始化 X509Store 失败: {e}"))?;
        let mut loaded = 0usize;
        for der in chromium_roots::TLS_SERVER_ROOT_CERTS {
            if let Ok(cert) = X509::from_der(der.as_ref()) {
                if store.add_cert(cert).is_ok() {
                    loaded += 1;
                }
            }
        }
        if loaded == 0 {
            return Err("内置 Chromium 根证书加载为空".to_string());
        }
        let mut builder = SslConnector::builder(SslMethod::tls())
            .map_err(|e| format!("初始化 BoringSSL SslConnector 失败: {e}"))?;
        builder.set_verify(SslVerifyMode::PEER);
        builder.set_cert_store(store.build());
        Ok(builder.build())
    });
    match res {
        Ok(c) => Ok(c),
        Err(msg) => bail!("{msg}"),
    }
}

// ─────────────────────────── 代理隧道与 TLS 连接 ───────────────────────────

#[derive(Debug, Clone)]
struct ParsedProxy {
    scheme: String,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

fn parse_proxy_url(raw: &str) -> Result<ParsedProxy> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        (s.to_ascii_lowercase(), r)
    } else {
        ("http".to_string(), trimmed)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        bail!("代理地址缺少主机名");
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (host, port) = split_host_port(hostport, default_proxy_port(&scheme))?;
    let (username, password) = match userinfo {
        Some(u) => match u.rsplit_once(':') {
            Some((usr, pwd)) => (
                Some(percent_decode_str(usr).decode_utf8_lossy().into_owned()),
                Some(percent_decode_str(pwd).decode_utf8_lossy().into_owned()),
            ),
            None => (
                Some(percent_decode_str(u).decode_utf8_lossy().into_owned()),
                Some(String::new()),
            ),
        },
        None => (None, None),
    };
    Ok(ParsedProxy {
        scheme,
        host,
        port,
        username,
        password,
    })
}

fn default_proxy_port(scheme: &str) -> u16 {
    match scheme {
        "socks5" | "socks5h" | "socks4" => 1080,
        "https" => 443,
        _ => 8080,
    }
}

fn split_host_port(hostport: &str, default_port: u16) -> Result<(String, u16)> {
    let hp = hostport.trim();
    if let Some(rest) = hp.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .context("IPv6 主机地址缺少闭合 ]")?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().context("端口无效")?
        } else {
            default_port
        };
        if h.is_empty() {
            bail!("主机名为空");
        }
        return Ok((h.to_string(), port));
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            let port = p.parse::<u16>().context("端口无效")?;
            return Ok((h.to_string(), port));
        }
    }
    if hp.is_empty() {
        bail!("主机名为空");
    }
    Ok((hp.to_string(), default_port))
}

async fn connect_via_http_proxy(
    proxy: &ParsedProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .with_context(|| format!("连接 HTTP 代理 {}:{} 失败", proxy.host, proxy.port))?;
    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(user) = proxy.username.as_deref() {
        let pass = proxy.password.as_deref().unwrap_or("");
        let cred = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            bail!("HTTP 代理在 CONNECT 响应前关闭连接");
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&buf);
    let status_line = header_text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        bail!("HTTP 代理 CONNECT 失败: {status_line}");
    }
    Ok(stream)
}

async fn connect_via_socks5_proxy(
    proxy: &ParsedProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .with_context(|| format!("连接 SOCKS5 代理 {}:{} 失败", proxy.host, proxy.port))?;
    let has_auth = proxy.username.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        bail!("SOCKS5 协议版本异常: {}", greeting[0]);
    }
    match greeting[1] {
        0x00 => {}
        0x02 => {
            let user = proxy.username.as_deref().unwrap_or("").as_bytes();
            let pass = proxy.password.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                bail!("SOCKS5 代理用户名或密码过长");
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth).await?;
            stream.flush().await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[1] != 0x00 {
                bail!("SOCKS5 代理鉴权失败");
            }
        }
        other => bail!("SOCKS5 代理不支持当前认证方式: 0x{other:02x}"),
    }

    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > 255 {
        bail!("目标 IMAP 主机名过长");
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        bail!("SOCKS5 CONNECT 失败: rep=0x{:02x}", head[1]);
    }
    match head[3] {
        0x01 => {
            let mut discard = [0u8; 6];
            stream.read_exact(&mut discard).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut discard = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut discard).await?;
        }
        0x04 => {
            let mut discard = [0u8; 18];
            stream.read_exact(&mut discard).await?;
        }
        other => bail!("SOCKS5 响应地址类型异常: 0x{other:02x}"),
    }
    Ok(stream)
}

async fn connect_tcp_stream(
    host: &str,
    port: u16,
    proxy: Option<&str>,
) -> Result<TcpStream> {
    let proxy = proxy.map(str::trim).filter(|s| !s.is_empty());
    let fut = async {
        match proxy {
            None => TcpStream::connect((host, port))
                .await
                .with_context(|| format!("连接 IMAP 服务器 {host}:{port} 失败")),
            Some(p) => {
                let parsed = parse_proxy_url(p)?;
                match parsed.scheme.as_str() {
                    "socks5" | "socks5h" => connect_via_socks5_proxy(&parsed, host, port).await,
                    "http" | "https" => connect_via_http_proxy(&parsed, host, port).await,
                    other => bail!("IMAP 代理暂不支持协议 {other}（仅支持 http / socks5 / socks5h）"),
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS), fut)
        .await
        .with_context(|| format!("连接 IMAP 服务器 {host}:{port} 超时（{CONNECT_TIMEOUT_SECS}s）"))?
}

async fn connect_imaps_stream(
    host: &str,
    port: u16,
    proxy: Option<&str>,
) -> Result<tokio_btls::SslStream<TcpStream>> {
    let tcp = connect_tcp_stream(host, port, proxy).await?;
    let connector = shared_tls_connector()?;
    let ssl = connector
        .configure()
        .context("创建 BoringSSL 连接配置失败")?
        .into_ssl(host)
        .with_context(|| format!("配置 TLS SNI/主机名校验失败: {host}"))?;
    let mut tls = tokio_btls::SslStream::new(ssl, tcp)
        .context("初始化 BoringSSL 异步 TLS 流失败")?;
    tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        Pin::new(&mut tls).connect(),
    )
    .await
    .with_context(|| format!("IMAPS TLS 握手超时（{host}:{port}）"))?
    .map_err(|e| anyhow!("IMAPS TLS 握手失败（{host}:{port}）: {e}"))?;
    Ok(tls)
}

// ─────────────────────────── IMAP4rev1 协议帧读写 ───────────────────────────

#[derive(Debug, Clone)]
struct UntaggedItem {
    line: String,
    literals: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct CommandResponse {
    status: String,
    detail: String,
    untagged: Vec<UntaggedItem>,
}

struct ImapSession<S> {
    reader: BufReader<S>,
    next_tag: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ImapSession<S> {
    fn new(stream: S) -> Self {
        Self {
            reader: BufReader::with_capacity(16 * 1024, stream),
            next_tag: 1,
        }
    }

    async fn read_line_raw(&mut self) -> Result<String> {
        let mut buf = Vec::with_capacity(256);
        let n = self.reader.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            bail!("IMAP 连接被远端关闭（EOF）");
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    async fn read_greeting(&mut self) -> Result<String> {
        let line = tokio::time::timeout(
            Duration::from_secs(COMMAND_TIMEOUT_SECS),
            self.read_line_raw(),
        )
        .await
        .context("等待 IMAP 服务端问候超时")??;
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("* OK") || upper.starts_with("* PREAUTH") {
            return Ok(trimmed.to_string());
        }
        bail!("IMAP 服务端问候异常: {}", trimmed.chars().take(180).collect::<String>());
    }

    async fn read_logical_response(&mut self) -> Result<UntaggedItem> {
        let first = self.read_line_raw().await?;
        let mut seg = first.trim_end_matches(['\r', '\n']).to_string();
        let mut full_line = seg.clone();
        let mut literals = Vec::new();
        while let Some(lit_len) = parse_trailing_literal_len(&seg) {
            if lit_len > MAX_LITERAL_BYTES {
                bail!("IMAP literal 超出大小上限（{lit_len} bytes）");
            }
            let mut data = vec![0u8; lit_len];
            self.reader
                .read_exact(&mut data)
                .await
                .context("读取 IMAP literal 正文失败")?;
            literals.push(data);
            let cont = self.read_line_raw().await?;
            seg = cont.trim_end_matches(['\r', '\n']).to_string();
            if !seg.is_empty() {
                full_line.push(' ');
                full_line.push_str(&seg);
            }
        }
        Ok(UntaggedItem {
            line: full_line,
            literals,
        })
    }

    async fn command(&mut self, cmd: &str) -> Result<CommandResponse> {
        let tag = format!("A{:04}", self.next_tag);
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        let wire = format!("{tag} {cmd}\r\n");

        tokio::time::timeout(Duration::from_secs(COMMAND_TIMEOUT_SECS), async {
            self.reader.get_mut().write_all(wire.as_bytes()).await?;
            self.reader.get_mut().flush().await?;
            let mut untagged = Vec::new();
            let prefix = format!("{tag} ");
            for _ in 0..MAX_UNTAGGED_LINES {
                let item = self.read_logical_response().await?;
                if let Some(rest) = item.line.strip_prefix(&prefix) {
                    let mut parts = rest.trim().splitn(2, char::is_whitespace);
                    let status = parts.next().unwrap_or("").to_ascii_uppercase();
                    let detail = parts.next().unwrap_or("").trim().to_string();
                    return Ok(CommandResponse {
                        status,
                        detail,
                        untagged,
                    });
                }
                untagged.push(item);
            }
            bail!("IMAP 响应行数超过上限（{MAX_UNTAGGED_LINES}）")
        })
        .await
        .context("IMAP 命令执行超时")?
    }

    async fn login(&mut self, username: &str, password: &str) -> Result<()> {
        let q_user = imap_quote_string(username).context("IMAP 用户名含非法换行字符")?;
        let q_pass = imap_quote_string(password).context("IMAP 授权码含非法换行字符")?;
        let resp = self
            .command(&format!("LOGIN {q_user} {q_pass}"))
            .await
            .context("IMAP LOGIN 请求失败")?;
        if resp.status == "OK" {
            return Ok(());
        }
        let detail_short: String = resp.detail.chars().take(200).collect();
        if is_transient_imap_login_error(&resp.detail) {
            bail!("IMAP 登录暂时不可用（{} {}）", resp.status, detail_short);
        }
        bail!(
            "{ERR_IMAP_AUTH_FAILED}: IMAP 登录被拒（{} {}）",
            resp.status,
            detail_short
        );
    }

    async fn discover_folders(&mut self) -> Vec<String> {
        let mut folders = vec!["INBOX".to_string()];
        let Ok(resp) = self.command("LIST \"\" \"*\"").await else {
            return folders;
        };
        if resp.status != "OK" {
            return folders;
        }
        let mut special_junk: Vec<String> = Vec::new();
        let mut fallback_junk: Vec<String> = Vec::new();
        for item in &resp.untagged {
            let Some((attrs, name)) = parse_list_response_item(item) else {
                continue;
            };
            if name.eq_ignore_ascii_case("INBOX") {
                continue;
            }
            let attr_lower = attrs.to_ascii_lowercase();
            if attr_lower.contains("\\noselect") {
                continue;
            }
            if attr_lower.contains("\\junk") {
                special_junk.push(name);
            } else {
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "spamverdacht" | "spam" | "junk" | "junk e-mail" | "junk email" | "bulk mail" | "[gmail]/spam"
                ) {
                    fallback_junk.push(name);
                }
            }
        }
        let extra = if !special_junk.is_empty() {
            special_junk
        } else {
            fallback_junk
        };
        for f in extra {
            if !folders.iter().any(|existing| existing.eq_ignore_ascii_case(&f)) {
                folders.push(f);
            }
        }
        folders
    }

    async fn examine_folder(&mut self, folder: &str) -> Result<u32> {
        let q = imap_quote_string(folder).context("IMAP 目录名非法")?;
        let resp = self
            .command(&format!("EXAMINE {q}"))
            .await
            .with_context(|| format!("IMAP EXAMINE {folder} 失败"))?;
        if resp.status != "OK" {
            bail!("IMAP EXAMINE {folder} 返回 {} {}", resp.status, resp.detail);
        }
        let mut exists = 0u32;
        for item in &resp.untagged {
            if let Some(n) = parse_exists_count(&item.line) {
                exists = n;
            }
        }
        Ok(exists)
    }

    async fn fetch_recent_metas(&mut self, exists: u32, window: u32) -> Result<Vec<ImapMsgMeta>> {
        if exists == 0 {
            return Ok(Vec::new());
        }
        let start = exists.saturating_sub(window.saturating_sub(1)).max(1);
        let resp = self
            .command(&format!("FETCH {start}:{exists} (UID INTERNALDATE RFC822.SIZE)"))
            .await
            .context("IMAP FETCH 元数据失败")?;
        if resp.status != "OK" {
            bail!("IMAP FETCH 元数据返回 {} {}", resp.status, resp.detail);
        }
        let mut metas = Vec::new();
        for item in &resp.untagged {
            if let Some(meta) = parse_fetch_meta_line(&item.line) {
                metas.push(meta);
            }
        }
        Ok(metas)
    }

    async fn fetch_raw_message(&mut self, uid: u32, size: u64) -> Result<String> {
        let fetch_item = if size > MAX_FULL_BODY_SIZE {
            format!("BODY.PEEK[]<0.{PARTIAL_BODY_BYTES}>")
        } else {
            "BODY.PEEK[]".to_string()
        };
        let resp = self
            .command(&format!("UID FETCH {uid} ({fetch_item})"))
            .await
            .with_context(|| format!("IMAP UID FETCH {uid} 正文失败"))?;
        if resp.status != "OK" {
            bail!("IMAP UID FETCH {uid} 返回 {} {}", resp.status, resp.detail);
        }
        for item in &resp.untagged {
            if let Some(lit) = item.literals.iter().max_by_key(|b| b.len()) {
                return Ok(String::from_utf8_lossy(lit).into_owned());
            }
        }
        Ok(String::new())
    }

    async fn logout(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.command("LOGOUT")).await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ImapMsgMeta {
    seq: u32,
    uid: u32,
    received_at: Option<i64>,
    size: u64,
}

fn imap_quote_string(raw: &str) -> Result<String> {
    if raw.contains('\r') || raw.contains('\n') {
        bail!("IMAP 字符串不得包含换行符");
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

fn is_transient_imap_login_error(detail: &str) -> bool {
    let low = detail.to_ascii_lowercase();
    low.contains("[unavailable]")
        || low.contains("temporary")
        || low.contains("temporarily")
        || low.contains("too many")
        || low.contains("rate limit")
        || low.contains("try again")
        || low.contains("overloaded")
        || low.contains("busy")
}

fn parse_trailing_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end();
    if !trimmed.ends_with('}') {
        return None;
    }
    let open = trimmed.rfind('{')?;
    let inner = &trimmed[open + 1..trimmed.len() - 1];
    let digits = inner.strip_suffix('+').unwrap_or(inner);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()
}

fn parse_exists_count(line: &str) -> Option<u32> {
    let rest = line.trim().strip_prefix('*')?.trim();
    let mut parts = rest.split_whitespace();
    let n = parts.next()?.parse::<u32>().ok()?;
    let kw = parts.next()?;
    if kw.eq_ignore_ascii_case("EXISTS") {
        Some(n)
    } else {
        None
    }
}

fn parse_list_response_item(item: &UntaggedItem) -> Option<(String, String)> {
    let trimmed = item.line.trim();
    let rest = trimmed.strip_prefix('*')?.trim();
    let after_list = if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("LIST") {
        rest[4..].trim_start()
    } else {
        return None;
    };
    let after_open = after_list.strip_prefix('(')?;
    let close_idx = after_open.find(')')?;
    let attrs = after_open[..close_idx].trim().to_string();
    let mut tail = after_open[close_idx + 1..].trim_start();
    // 跳过 hierarchy delimiter（如 `"/"` 或 `NIL`）
    if let Some(after_q) = tail.strip_prefix('"') {
        let mut chars = after_q.char_indices();
        let mut end = None;
        while let Some((i, ch)) = chars.next() {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '"' {
                end = Some(i);
                break;
            }
        }
        let end_idx = end?;
        tail = after_q[end_idx + 1..].trim_start();
    } else {
        let sp = tail.find(char::is_whitespace)?;
        tail = tail[sp..].trim_start();
    }
    if tail.is_empty() {
        return None;
    }
    // 邮箱目录名可能是 literal `{N}`、quoted string `"..."` 或普通 atom
    if tail.starts_with('{') && !item.literals.is_empty() {
        let name = String::from_utf8_lossy(&item.literals[0]).trim().to_string();
        return (!name.is_empty()).then_some((attrs, name));
    }
    let name = if let Some(after_q) = tail.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_q.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else if ch == '"' {
                break;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        tail.trim().to_string()
    };
    (!name.is_empty()).then_some((attrs, name))
}

fn parse_fetch_meta_line(line: &str) -> Option<ImapMsgMeta> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('*')?.trim();
    let mut parts = rest.splitn(3, char::is_whitespace);
    let seq = parts.next()?.parse::<u32>().ok()?;
    let kw = parts.next()?;
    if !kw.eq_ignore_ascii_case("FETCH") {
        return None;
    }
    let payload = parts.next()?.trim();
    let inner = payload
        .strip_prefix('(')
        .unwrap_or(payload)
        .trim_end_matches(')')
        .trim();

    let uid = extract_numeric_attr(inner, "UID").and_then(|n| u32::try_from(n).ok())?;
    let size = extract_numeric_attr(inner, "RFC822.SIZE").unwrap_or(0);
    let received_at = extract_quoted_attr(inner, "INTERNALDATE")
        .as_deref()
        .and_then(parse_imap_internaldate);

    Some(ImapMsgMeta {
        seq,
        uid,
        received_at,
        size,
    })
}

fn find_attr_value_start<'a>(inner: &'a str, key: &str) -> Option<&'a str> {
    let upper = inner.to_ascii_uppercase();
    let key_upper = key.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let klen = key_upper.len();
    let mut i = 0usize;
    let mut in_quotes = false;
    while i + klen <= bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if in_quotes {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let boundary_left = i == 0 || matches!(bytes[i - 1], b' ' | b'(' | b'\t');
        let boundary_right = i + klen == bytes.len() || matches!(bytes[i + klen], b' ' | b'\t');
        if boundary_left && boundary_right && &bytes[i..i + klen] == key_upper.as_bytes() {
            return Some(inner[i + klen..].trim_start());
        }
        i += 1;
    }
    None
}

fn extract_numeric_attr(inner: &str, key: &str) -> Option<u64> {
    let val = find_attr_value_start(inner, key)?;
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn extract_quoted_attr(inner: &str, key: &str) -> Option<String> {
    let val = find_attr_value_start(inner, key)?;
    let after_q = val.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after_q.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                out.push(esc);
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

/// 解析 RFC 3501 `INTERNALDATE`（如 `27-Dec-2026 05:45:12 +0100` / ` 5-Jan-2026 12:00:00 -0500`）为 UTC Unix 秒。
pub fn parse_imap_internaldate(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let mut parts = s.split_whitespace();
    let date_part = parts.next()?;
    let time_part = parts.next()?;
    let tz_part = parts.next().unwrap_or("+0000");

    let mut date_iter = date_part.split('-');
    let day: i64 = date_iter.next()?.parse().ok()?;
    let mon_str = date_iter.next()?;
    let year: i64 = date_iter.next()?.parse().ok()?;
    let month: i64 = match mon_str.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    if !(1970..=3000).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }

    let mut time_iter = time_part.split(':');
    let hour: i64 = time_iter.next()?.parse().ok()?;
    let minute: i64 = time_iter.next()?.parse().ok()?;
    let second: i64 = time_iter.next()?.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }

    let offset_secs = parse_imap_tz_offset(tz_part)?;
    let local_epoch = civil_to_unix(year, month, day, hour, minute, second);
    Some(local_epoch - offset_secs)
}

fn parse_imap_tz_offset(tz: &str) -> Option<i64> {
    let t = tz.trim();
    if t.eq_ignore_ascii_case("GMT") || t.eq_ignore_ascii_case("UTC") || t.eq_ignore_ascii_case("Z") {
        return Some(0);
    }
    let bytes = t.as_bytes();
    if bytes.len() != 5 {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let hh: i64 = t[1..3].parse().ok()?;
    let mm: i64 = t[3..5].parse().ok()?;
    if hh > 23 || mm > 59 {
        return None;
    }
    Some(sign * (hh * 3600 + mm * 60))
}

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

/// 将 Unix 秒格式化为 RFC3339 UTC 字符串（供 `/v1/email/{token}` 展示收信时间）。
pub fn format_unix_iso_utc(ts: i64) -> String {
    if ts <= 0 {
        return String::new();
    }
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let hour = secs / 3_600;
    let minute = (secs % 3_600) / 60;
    let second = secs % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ─────────────────────────── 轮询取码与收件箱摘要 ───────────────────────────

async fn poll_imap_otp_with_connector<S, F, Fut>(
    connect: F,
    label: &str,
    username: &str,
    password: &str,
    max_wait_secs: u64,
    poll_interval_secs: u64,
    avoiding: &[String],
    after_ts: i64,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn() -> Fut,
    Fut: Future<Output = Result<S>>,
{
    let deadline = Instant::now() + Duration::from_secs(max_wait_secs.max(1));
    let interval = Duration::from_secs(poll_interval_secs.max(1));
    let mut attempt = 0u32;
    let mut seen_uids: HashSet<(String, u32)> = HashSet::new();
    let mut session: Option<ImapSession<S>> = None;
    let mut folders: Vec<String> = vec!["INBOX".to_string()];
    let mut last_err = String::from("尚未出现本次请求之后的新验证码");

    info!(
        "[imap] 开始轮询邮箱验证码（{}，最长 {}s，间隔 {}s）",
        label,
        max_wait_secs,
        interval.as_secs()
    );

    loop {
        if Instant::now() >= deadline {
            break;
        }
        attempt += 1;

        if session.is_none() {
            match connect().await {
                Ok(stream) => {
                    let mut s = ImapSession::new(stream);
                    match async {
                        s.read_greeting().await?;
                        s.login(username, password).await?;
                        let discovered = s.discover_folders().await;
                        Ok::<Vec<String>, anyhow::Error>(discovered)
                    }
                    .await
                    {
                        Ok(discovered) => {
                            debug!("[imap] {} 登录成功，巡检目录={:?}", label, discovered);
                            folders = discovered;
                            session = Some(s);
                        }
                        Err(err) => {
                            let msg = format!("{err:#}");
                            if msg.contains(ERR_IMAP_AUTH_FAILED) {
                                return Err(err);
                            }
                            last_err = msg;
                            warn!("[imap] 第 {attempt} 次连接/登录失败（将重试）: {last_err}");
                        }
                    }
                }
                Err(err) => {
                    last_err = format!("{err:#}");
                    warn!("[imap] 第 {attempt} 次建立连接失败（将重试）: {last_err}");
                }
            }
        }

        if let Some(sess) = session.as_mut() {
            let mut drop_session = false;
            for folder in &folders {
                let exists = match sess.examine_folder(folder).await {
                    Ok(n) => n,
                    Err(err) => {
                        let msg = format!("{err:#}");
                        if folder.eq_ignore_ascii_case("INBOX") {
                            last_err = msg;
                            drop_session = true;
                            break;
                        }
                        debug!("[imap] 跳过目录 {folder}: {msg}");
                        continue;
                    }
                };
                if exists == 0 {
                    continue;
                }
                let mut metas = match sess.fetch_recent_metas(exists, RECENT_SCAN_WINDOW).await {
                    Ok(m) => m,
                    Err(err) => {
                        last_err = format!("{err:#}");
                        drop_session = true;
                        break;
                    }
                };
                metas.sort_by(|a, b| {
                    b.received_at
                        .unwrap_or(0)
                        .cmp(&a.received_at.unwrap_or(0))
                        .then_with(|| b.uid.cmp(&a.uid))
                        .then_with(|| b.seq.cmp(&a.seq))
                });

                for meta in metas {
                    if let Some(ts) = meta.received_at {
                        if ts < after_ts {
                            continue;
                        }
                    }
                    let key = (folder.clone(), meta.uid);
                    if seen_uids.contains(&key) {
                        continue;
                    }
                    let raw = match sess.fetch_raw_message(meta.uid, meta.size).await {
                        Ok(r) => r,
                        Err(err) => {
                            last_err = format!("{err:#}");
                            drop_session = true;
                            break;
                        }
                    };
                    seen_uids.insert(key);
                    if let Some(code) = otp::extract_otp_from_raw_mime(&raw) {
                        if !avoiding.iter().any(|a| a == &code) {
                            info!(
                                "[imap] 命中邮箱验证码（{}，folder={}，uid={}，第 {} 次轮询）",
                                label, folder, meta.uid, attempt
                            );
                            sess.logout().await;
                            return Ok(code);
                        }
                        debug!("[imap] 跳过已尝试过的旧验证码（uid={}）", meta.uid);
                    }
                }
                if drop_session {
                    break;
                }
            }
            if drop_session {
                session = None;
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(interval.min(remaining)).await;
    }

    if let Some(mut sess) = session {
        sess.logout().await;
    }
    bail!("IMAP 邮箱等待验证码超时（{max_wait_secs}s，共轮询 {attempt} 次）: {last_err}")
}

/// 通过 IMAPS（TLS over BoringSSL）轮询邮箱最新 6 位验证码。
pub async fn poll_imap_otp(
    creds: &ImapCredentials,
    proxy: Option<&str>,
    max_wait_secs: u64,
    poll_interval_secs: u64,
    avoiding: &[String],
    after_ts: i64,
) -> Result<String> {
    let host = creds.host.clone();
    let port = creds.port;
    let proxy_owned = proxy.map(str::to_string);
    let label = format!("{host}:{port}");
    poll_imap_otp_with_connector(
        move || {
            let h = host.clone();
            let p = proxy_owned.clone();
            async move { connect_imaps_stream(&h, port, p.as_deref()).await }
        },
        &label,
        &creds.username,
        &creds.password,
        max_wait_secs,
        poll_interval_secs,
        avoiding,
        after_ts,
    )
    .await
}

/// 明文 TCP IMAP 轮询入口（仅用于本地回环集成单测，不用于生产外部连接）。
pub async fn poll_imap_otp_plain_at(
    addr: &str,
    username: &str,
    password: &str,
    max_wait_secs: u64,
    poll_interval_secs: u64,
    avoiding: &[String],
    after_ts: i64,
) -> Result<String> {
    let addr_owned = addr.to_string();
    poll_imap_otp_with_connector(
        move || {
            let a = addr_owned.clone();
            async move { TcpStream::connect(&a).await.context("连接本地测试 IMAP 失败") }
        },
        addr,
        username,
        password,
        max_wait_secs,
        poll_interval_secs,
        avoiding,
        after_ts,
    )
    .await
}

/// 一次性拉取 IMAP 收件箱与垃圾箱的最新邮件摘要（供 `/v1/email/{token}` 对外收件页复用）。
pub async fn fetch_recent_messages(
    creds: &ImapCredentials,
    proxy: Option<&str>,
    limit: usize,
) -> Result<Vec<ImapMessageSummary>> {
    let stream = connect_imaps_stream(&creds.host, creds.port, proxy).await?;
    fetch_recent_messages_on_stream(stream, &creds.username, &creds.password, limit).await
}

pub async fn fetch_recent_messages_plain_at(
    addr: &str,
    username: &str,
    password: &str,
    limit: usize,
) -> Result<Vec<ImapMessageSummary>> {
    let stream = TcpStream::connect(addr)
        .await
        .context("连接本地测试 IMAP 失败")?;
    fetch_recent_messages_on_stream(stream, username, password, limit).await
}

async fn fetch_recent_messages_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    username: &str,
    password: &str,
    limit: usize,
) -> Result<Vec<ImapMessageSummary>> {
    let limit = limit.clamp(1, 20);
    let mut sess = ImapSession::new(stream);
    sess.read_greeting().await?;
    sess.login(username, password).await?;
    let folders = sess.discover_folders().await;

    let mut collected = Vec::new();
    for folder in &folders {
        let Ok(exists) = sess.examine_folder(folder).await else {
            continue;
        };
        if exists == 0 {
            continue;
        }
        let Ok(mut metas) = sess.fetch_recent_metas(exists, limit as u32).await else {
            continue;
        };
        metas.sort_by(|a, b| {
            b.received_at
                .unwrap_or(0)
                .cmp(&a.received_at.unwrap_or(0))
                .then_with(|| b.uid.cmp(&a.uid))
        });
        for meta in metas.into_iter().take(limit) {
            let Ok(raw) = sess.fetch_raw_message(meta.uid, meta.size).await else {
                continue;
            };
            let summary = otp::summarize_raw_mime(&raw);
            let ts = meta.received_at.unwrap_or(0);
            collected.push(ImapMessageSummary {
                uid: meta.uid,
                folder: folder.clone(),
                received_at: ts,
                received_at_iso: format_unix_iso_utc(ts),
                from: summary.from,
                subject: summary.subject,
                preview: summary.preview,
                code: summary.code,
            });
        }
    }
    sess.logout().await;

    collected.sort_by(|a, b| b.received_at.cmp(&a.received_at).then_with(|| b.uid.cmp(&a.uid)));
    collected.truncate(limit);
    Ok(collected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_gmx_servers_map_ch_to_net_and_com_to_com() {
        assert_eq!(
            default_imap_server_for_email("alice@gmx.ch"),
            Some(("imap.gmx.net", 993))
        );
        assert_eq!(
            default_imap_server_for_email("ALICE@GMX.DE"),
            Some(("imap.gmx.net", 993))
        );
        assert_eq!(
            default_imap_server_for_email("bob@gmx.at"),
            Some(("imap.gmx.net", 993))
        );
        assert_eq!(
            default_imap_server_for_email("carol@gmx.com"),
            Some(("imap.gmx.com", 993))
        );
        assert_eq!(default_imap_server_for_email("user@example.com"), None);
    }

    #[test]
    fn internaldate_parsing_handles_timezones_and_single_digit_day() {
        assert_eq!(
            parse_imap_internaldate("27-Dec-2026 05:45:12 +0100"),
            Some(1_798_346_712)
        );
        assert_eq!(
            parse_imap_internaldate(" 1-Jan-1970 00:00:00 +0000"),
            Some(0)
        );
        assert_eq!(
            parse_imap_internaldate("01-Jan-1970 08:00:00 +0800"),
            Some(0)
        );
        assert_eq!(
            parse_imap_internaldate("31-Dec-1969 19:00:00 -0500"),
            None // year < 1970
        );
        assert_eq!(format_unix_iso_utc(1_798_346_712), "2026-12-27T04:45:12Z");
    }

    #[test]
    fn parses_gmx_list_and_fetch_meta_lines() {
        let junk = UntaggedItem {
            line: r#"* LIST (\Junk \NoInferiors) "/" Spamverdacht"#.to_string(),
            literals: vec![],
        };
        assert_eq!(
            parse_list_response_item(&junk),
            Some((r"\Junk \NoInferiors".to_string(), "Spamverdacht".to_string()))
        );
        let quoted = UntaggedItem {
            line: r#"* LIST (\HasNoChildren \Junk) "/" "Junk E-mail""#.to_string(),
            literals: vec![],
        };
        assert_eq!(
            parse_list_response_item(&quoted),
            Some((r"\HasNoChildren \Junk".to_string(), "Junk E-mail".to_string()))
        );

        let meta = parse_fetch_meta_line(
            r#"* 68 FETCH (RFC822.SIZE 4821 UID 1099 INTERNALDATE "27-Dec-2026 05:45:12 +0100")"#,
        )
        .unwrap();
        assert_eq!(meta.seq, 68);
        assert_eq!(meta.uid, 1099);
        assert_eq!(meta.size, 4821);
        assert_eq!(meta.received_at, Some(1_798_346_712));
    }

    #[test]
    fn literal_length_parser_handles_standard_and_non_sync_literals() {
        assert_eq!(parse_trailing_literal_len("* 1 FETCH (BODY[] {5120}"), Some(5120));
        assert_eq!(parse_trailing_literal_len("* 1 FETCH (BODY[] {42+}"), Some(42));
        assert_eq!(parse_trailing_literal_len("* 1 FETCH (UID 10)"), None);
    }
}

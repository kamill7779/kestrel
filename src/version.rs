//! 版本号元信息、语义化版本比较与 GitHub Release 更新检查。
//!
//! 设计原则：
//! * 单一版本源：`Cargo.toml` 的 `CARGO_PKG_VERSION`；可选编译期注入 `KESTREL_GIT_SHA` 与 `KESTREL_REPO`。
//! * 隐私友好：默认源码不硬编码任何私有仓库地址；GitHub Actions 发布构建时自动注入 `${{ github.repository }}`，
//!   本地或自托管部署可通过 `KESTREL_UPDATE_REPO=owner/repo` 显式开启，或设置 `KESTREL_UPDATE_CHECK=0` 完全禁用。
//! * 节流与降级：内存 6 小时缓存 + 手动刷新 30 秒冷却；当仓库尚未发布 GitHub Release（HTTP 404）时自动降级检查 `/tags`。

use crate::flow::http::{self, Client, RequestSpec, RetryPolicy};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value as JsonValue;
use std::cmp::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub const APP_NAME: &str = "Kestrel";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_GIT_SHA: Option<&str> = option_env!("KESTREL_GIT_SHA");
pub const BUILD_REPO: Option<&str> = option_env!("KESTREL_REPO");
pub const DEFAULT_PUBLIC_REPO: &str = "kamill7779/kestrel";

const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
const CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
const MANUAL_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_RELEASE_NOTES_CHARS: usize = 800;

/// 返回规范化后的短提交哈希（最长 7 位十六进制）。
pub fn short_git_sha() -> String {
    let raw = BUILD_GIT_SHA.unwrap_or("").trim();
    if raw.is_empty() {
        return String::new();
    }
    raw.chars().take(7).collect()
}

/// CLI `--version` 输出行。
pub fn cli_version_line() -> String {
    let sha = short_git_sha();
    if sha.is_empty() {
        format!("kestrel {CURRENT_VERSION}")
    } else {
        format!("kestrel {CURRENT_VERSION} ({sha})")
    }
}

/// 语义化版本（支持 `v` 前缀、预发布标识与忽略 `+build` 元数据）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<PreIdent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreIdent {
    Num(u64),
    Alpha(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreIdent::Num(a), PreIdent::Num(b)) => a.cmp(b),
            (PreIdent::Num(_), PreIdent::Alpha(_)) => Ordering::Less,
            (PreIdent::Alpha(_), PreIdent::Num(_)) => Ordering::Greater,
            (PreIdent::Alpha(a), PreIdent::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                // SemVer 2.0: 正式版高于任意同号预发布版
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let no_build = stripped.split('+').next().unwrap_or(stripped);
    let (core, pre_str) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    let pre = match pre_str {
        Some(p) if !p.is_empty() => p
            .split('.')
            .map(|seg| {
                if !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()) {
                    seg.parse::<u64>()
                        .map(PreIdent::Num)
                        .unwrap_or_else(|_| PreIdent::Alpha(seg.to_string()))
                } else {
                    PreIdent::Alpha(seg.to_string())
                }
            })
            .collect(),
        _ => Vec::new(),
    };
    Some(SemVer { major, minor, patch, pre })
}

/// 去掉前导 `v`/`V` 并返回规范版本号字符串。
pub fn normalize_version_str(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
        .to_string()
}

/// 判断 `latest` 是否严格新于 `current`。
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// 校验 GitHub `owner/repo` slug 合法性，防止路径注入。
pub fn is_valid_repo_slug(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return false;
    };
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return false;
    }
    let ok_seg = |s: &str| {
        !s.starts_with('.')
            && !s.ends_with('.')
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    ok_seg(owner) && ok_seg(repo)
}

#[derive(Debug, Clone)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub repo: Option<String>,
    pub github_token: Option<String>,
}

pub fn resolve_update_config() -> UpdateConfig {
    let enabled = match crate::env_compat::var_trimmed("UPDATE_CHECK") {
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no" | "disabled"
        ),
        None => true,
    };
    let repo_raw = crate::env_compat::var_trimmed("UPDATE_REPO")
        .or_else(|| BUILD_REPO.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
        .or_else(|| Some(DEFAULT_PUBLIC_REPO.to_string()));
    let repo = repo_raw.filter(|r| is_valid_repo_slug(r));
    let github_token = crate::env_compat::var_trimmed("GITHUB_TOKEN")
        .or_else(|| std::env::var("GITHUB_TOKEN").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()));
    UpdateConfig { enabled, repo, github_token }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseInfo {
    pub version: String,
    pub tag_name: String,
    pub name: String,
    pub html_url: String,
    pub published_at: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionStatus {
    pub ok: bool,
    pub name: String,
    pub current_version: String,
    pub git_sha: String,
    pub update_check_enabled: bool,
    pub repo: String,
    /// `up_to_date` | `update_available` | `disabled` | `unconfigured` | `error`
    pub status: String,
    pub has_update: bool,
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub release_name: Option<String>,
    pub published_at: Option<String>,
    pub release_notes: Option<String>,
    pub checked_at: i64,
    pub error: Option<String>,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn truncate_notes(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else {
        let cut: String = trimmed.chars().take(max_chars).collect();
        format!("{}…", cut.trim_end())
    }
}

/// 解析 GitHub `/repos/{owner}/{repo}/releases/latest` 响应 JSON。
pub fn parse_github_release(body: &str, repo: &str) -> Result<ReleaseInfo> {
    let v: JsonValue = serde_json::from_str(body.trim()).context("GitHub Release 响应不是合法 JSON")?;
    let tag_name = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("GitHub Release 响应缺少 tag_name")?
        .to_string();
    let version = normalize_version_str(&tag_name);
    if parse_semver(&version).is_none() {
        bail!("GitHub Release tag 不是合法 SemVer: {tag_name}");
    }
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&tag_name)
        .to_string();
    let html_url = v
        .get("html_url")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases/tag/{tag_name}"));
    let published_at = v
        .get("published_at")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let notes = v
        .get("body")
        .and_then(|x| x.as_str())
        .map(|s| truncate_notes(s, MAX_RELEASE_NOTES_CHARS))
        .unwrap_or_default();

    Ok(ReleaseInfo { version, tag_name, name, html_url, published_at, notes })
}

/// 当仓库尚未创建正式 Release（HTTP 404）时，从 `/repos/{owner}/{repo}/tags` 中挑选最高稳定 SemVer tag。
pub fn parse_github_tags_latest(body: &str, repo: &str) -> Result<Option<ReleaseInfo>> {
    let arr: Vec<JsonValue> =
        serde_json::from_str(body.trim()).context("GitHub Tags 响应不是合法 JSON 数组")?;
    let mut best: Option<(SemVer, String)> = None;
    for item in arr {
        let Some(tag_name) = item
            .get("name")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(sv) = parse_semver(tag_name) else {
            continue;
        };
        // 优先稳定版（非预发布）；若此前无候选则允许预发布兜底
        let replace = match &best {
            None => true,
            Some((cur_sv, _)) => match (cur_sv.pre.is_empty(), sv.pre.is_empty()) {
                (false, true) => true,
                (true, false) => false,
                _ => sv > *cur_sv,
            },
        };
        if replace {
            best = Some((sv, tag_name.to_string()));
        }
    }
    Ok(best.map(|(_, tag_name)| ReleaseInfo {
        version: normalize_version_str(&tag_name),
        html_url: format!("https://github.com/{repo}/releases/tag/{tag_name}"),
        name: tag_name.clone(),
        tag_name,
        published_at: String::new(),
        notes: String::new(),
    }))
}

fn base_status(cfg: &UpdateConfig, status: &str) -> VersionStatus {
    VersionStatus {
        ok: true,
        name: APP_NAME.to_string(),
        current_version: CURRENT_VERSION.to_string(),
        git_sha: short_git_sha(),
        update_check_enabled: cfg.enabled,
        repo: cfg.repo.clone().unwrap_or_default(),
        status: status.to_string(),
        has_update: false,
        latest_version: None,
        release_url: cfg.repo.as_ref().map(|r| format!("https://github.com/{r}/releases")),
        release_name: None,
        published_at: None,
        release_notes: None,
        checked_at: now_unix_secs(),
        error: None,
    }
}

/// 请求指定 GitHub API 基地址（默认 `https://api.github.com`，单测可注入本地 stub）执行一次版本检查。
pub async fn fetch_version_status_with_base(
    cfg: &UpdateConfig,
    current_version: &str,
    api_base: &str,
) -> VersionStatus {
    if !cfg.enabled {
        let mut s = base_status(cfg, "disabled");
        s.current_version = current_version.to_string();
        return s;
    }
    let Some(repo) = cfg.repo.as_deref().filter(|r| is_valid_repo_slug(r)) else {
        let mut s = base_status(cfg, "unconfigured");
        s.current_version = current_version.to_string();
        return s;
    };

    let ua = format!("{APP_NAME}/{current_version}");
    let client = match Client::build_with_timeout(
        &ua,
        None,
        RetryPolicy { max_attempts: 1, base_delay_ms: 0, retry_on_429: false },
        None,
        8,
    ) {
        Ok(c) => c,
        Err(err) => {
            let mut s = base_status(cfg, "error");
            s.current_version = current_version.to_string();
            s.error = Some(format!("初始化 HTTP 客户端失败: {err:#}"));
            return s;
        }
    };

    let mut headers = vec![
        ("Accept".to_string(), "application/vnd.github+json".to_string()),
        ("X-GitHub-Api-Version".to_string(), "2022-11-28".to_string()),
    ];
    if let Some(tok) = cfg.github_token.as_deref().filter(|t| !t.is_empty()) {
        headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
    }

    let api_root = api_base.trim_end_matches('/');
    let release_url = format!("{api_root}/repos/{repo}/releases/latest");
    let spec = RequestSpec::get("version.github_release", release_url).with_headers(headers.clone());

    let release_opt: Result<Option<ReleaseInfo>> = match client.execute(&spec).await {
        Ok(resp) if resp.is_success() => parse_github_release(&resp.body, repo).map(Some),
        Ok(resp) if resp.status == 404 => {
            // 仓库尚无正式 Release：尝试回退读取 tags
            let tags_url = format!("{api_root}/repos/{repo}/tags?per_page=10");
            let tags_spec = RequestSpec::get("version.github_tags", tags_url).with_headers(headers);
            match client.execute(&tags_spec).await {
                Ok(tresp) if tresp.is_success() => parse_github_tags_latest(&tresp.body, repo),
                Ok(tresp) if tresp.status == 404 => Ok(None),
                Ok(tresp) => Err(anyhow::anyhow!("GitHub Tags 接口返回 HTTP {}", tresp.status)),
                Err(e) => Err(e.context("请求 GitHub Tags 失败")),
            }
        }
        Ok(resp) => {
            let hint = if resp.status == 403 {
                "GitHub API 触发匿名限流（可配置 KESTREL_GITHUB_TOKEN 提升配额）".to_string()
            } else {
                format!("GitHub Releases 接口返回 HTTP {}", resp.status)
            };
            Err(anyhow::anyhow!(hint))
        }
        Err(err) => Err(err.context("连接 GitHub 更新源失败")),
    };

    match release_opt {
        Ok(Some(rel)) => {
            let has_update = is_newer_version(current_version, &rel.version);
            VersionStatus {
                ok: true,
                name: APP_NAME.to_string(),
                current_version: current_version.to_string(),
                git_sha: short_git_sha(),
                update_check_enabled: true,
                repo: repo.to_string(),
                status: if has_update {
                    "update_available".to_string()
                } else {
                    "up_to_date".to_string()
                },
                has_update,
                latest_version: Some(rel.version),
                release_url: Some(rel.html_url),
                release_name: Some(rel.name),
                published_at: (!rel.published_at.is_empty()).then_some(rel.published_at),
                release_notes: (!rel.notes.is_empty()).then_some(rel.notes),
                checked_at: now_unix_secs(),
                error: None,
            }
        }
        Ok(None) => {
            let mut s = base_status(cfg, "up_to_date");
            s.current_version = current_version.to_string();
            s.latest_version = Some(current_version.to_string());
            s
        }
        Err(err) => {
            let mut s = base_status(cfg, "error");
            s.current_version = current_version.to_string();
            s.error = Some(http::mask_url_query_secrets(&format!("{err:#}")));
            s
        }
    }
}

/// 进程级带 TTL 内存缓存与刷新防抖的版本检查器。
#[derive(Default)]
pub struct VersionCache {
    inner: Mutex<Option<(Instant, VersionStatus)>>,
}

impl VersionCache {
    pub fn new() -> Self {
        Self { inner: Mutex::new(None) }
    }

    pub async fn get_or_refresh(&self, force_refresh: bool) -> VersionStatus {
        let cfg = resolve_update_config();
        let mut guard = self.inner.lock().await;
        if let Some((at, ref cached)) = *guard {
            let same_config = cached.update_check_enabled == cfg.enabled
                && cached.repo == cfg.repo.as_deref().unwrap_or("");
            if same_config {
                let ttl = if force_refresh {
                    MANUAL_REFRESH_COOLDOWN
                } else {
                    CACHE_TTL
                };
                if at.elapsed() < ttl {
                    return cached.clone();
                }
            }
        }
        let fresh = fetch_version_status_with_base(&cfg, CURRENT_VERSION, DEFAULT_GITHUB_API_BASE).await;
        *guard = Some((Instant::now(), fresh.clone()));
        fresh
    }
}

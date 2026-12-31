//! kestrel CLI：`mint`（sentinel token）+ `register`（注册流程骨架）。
//!
//! 用法见 `--help`。默认 **dry-run**：`register` 只构造并打印请求计划，不联网。

use anyhow::{bail, Context, Result};
use base64::Engine;
use kestrel::flow::{self, RegisterConfig};
use kestrel::value::*;
use kestrel::vm::Vm;

const VERSION: &str = kestrel::version::CURRENT_VERSION;

fn main() {
    if let Err(err) = run() {
        eprintln!("错误: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn raise_nofile_limit() {
    #[repr(C)]
    struct Rlimit {
        rlim_cur: u64,
        rlim_max: u64,
    }
    #[cfg(target_os = "linux")]
    const RLIMIT_NOFILE: i32 = 7;
    #[cfg(target_os = "macos")]
    const RLIMIT_NOFILE: i32 = 8;
    const TARGET_NOFILE: u64 = 65_536;

    extern "C" {
        fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
        fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
    }

    let mut rl = Rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe {
        if getrlimit(RLIMIT_NOFILE, &mut rl) == 0 && rl.rlim_cur < TARGET_NOFILE {
            let desired = rl.rlim_max.min(TARGET_NOFILE);
            if desired > rl.rlim_cur {
                rl.rlim_cur = desired;
                let _ = setrlimit(RLIMIT_NOFILE, &rl);
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn raise_nofile_limit() {}

fn run() -> Result<()> {
    raise_nofile_limit();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        print_help();
        return Ok(());
    }

    let command = argv[0].as_str();
    let rest = &argv[1..];

    match command {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "-V" | "--version" => {
            println!("{}", kestrel::version::cli_version_line());
            Ok(())
        }
        "mint" => cmd_mint(rest),
        "register" => cmd_register(rest),
        "export" | "accounts-export" => cmd_export(rest),
        "phone-bind" | "bind-phone" | "oauth-phone" => cmd_phone_bind(rest),
        "auto-run" | "run-remaining" | "overnight" => cmd_auto_run(rest),
        "reconcile-orders" | "reconcile" => cmd_reconcile_orders(rest),
        "recover-pending" | "recover-accounts" => cmd_recover_pending(rest),
        "email-pool" | "mail-pool" | "pool" => cmd_email_pool(rest),
        "check-qualification" | "check-promotion" | "qualification" => cmd_check_qualification(rest),
        "rebind-email" | "change-email" => cmd_rebind_email(rest),
        "serve" | "console" | "ui" => cmd_serve(rest),
        other => {
            print_help();
            bail!("未知子命令: {other:?}（可选：mint / register / export / phone-bind / auto-run / check-qualification / rebind-email / serve / email-pool / help）")
        }
    }
}

// ─────────────────────────── mint ───────────────────────────



fn cmd_mint(argv: &[String]) -> Result<()> {
    let mut file = String::from("tests/fixtures/sample_challenge.json");
    let mut p_override: Option<String> = None;
    let mut run_vm = false;
    let mut want_so = false;
    let mut oracle_env = false;
    let mut flow = flow::sentinel::FLOW_AUTHORIZE_CONTINUE.to_string();

    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--file" | "-f" => {
                file = iter
                    .next()
                    .context("--file 需要一个路径参数")?
                    .to_string();
            }
            "--p" => {
                p_override = Some(iter.next().context("--p 需要一个 key 参数")?.to_string());
            }
            "--run-vm" => run_vm = true,
            "--so" => want_so = true,
            "--oracle-env" => oracle_env = true,
            "--flow" => {
                let raw = iter.next().context("--flow 需要一个名字")?.trim().to_string();
                if raw.is_empty() {
                    bail!("--flow 不能为空（例：--flow email_otp_validate）");
                }
                flow = raw;
            }
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other => bail!("mint 未识别的参数: {other:?}"),
        }
    }

    // 默认文件名允许在仓库根里找（从任意 cwd 运行也能跑）
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(err) => match kestrel::paths::find_repo_file(&file) {
            Ok(path) => std::fs::read_to_string(&path)
                .with_context(|| format!("读取 challenge 文件失败: {}", path.display()))?,
            Err(_) => {
                return Err(err).with_context(|| format!("读取 challenge 文件失败: {file}"));
            }
        },
    };
    let blob: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("{file} 不是合法 JSON"))?;

    let p = p_override
        .or_else(|| blob.get("p").and_then(|v| v.as_str()).map(str::to_string))
        .unwrap_or_default();
    if p.is_empty() {
        bail!("{file} 里没有 p（XOR key），可用 --p 显式指定");
    }

    let dx = blob
        .pointer("/challenge/turnstile/dx")
        .or_else(|| blob.pointer("/turnstile/dx"))
        .or_else(|| blob.get("dx"))
        .and_then(|v| v.as_str())
        .context("文件里找不到 turnstile.dx")?;

    let program = load_program(dx, &p).map_err(anyhow::Error::msg)?;
    println!("challenge: {file}");
    println!("flow     : {flow}");
    println!("dx 解码成功：指令数 = {}", program.len());

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0);
    let mut rng = kestrel::token::Rng::System(rand::thread_rng());
    let fp = blob.get("fp").cloned().unwrap_or(serde_json::Value::Null);
    let profile = if fp.get("user_agent").is_some() {
        kestrel::token::Profile::from_fingerprint(&fp, now_ms, &mut rng)
            .map_err(anyhow::Error::msg)?
    } else {
        kestrel::token::Profile::new(
            &kestrel::token::ProfileOptions::default(),
            now_ms,
            &mut rng,
        )
    };

    let t = if oracle_env {
        kestrel::mint::mint_t_oracle(dx, &p).map_err(anyhow::Error::msg)?
    } else {
        kestrel::mint::mint_t(dx, &p, &profile).map_err(anyhow::Error::msg)?
    };
    println!("t 长度 = {}", t.len());
    println!("{t}");

    // 文件里若带 challenge.token / did，就把真实头载荷也拼出来看一眼
    // （p 用 requirements token = 文件的 p；PoW 不要求 enforcement 时 Python 同样回退它）。
    let challenge = flow::sentinel::Challenge::from_blob(&blob).ok();
    let c_value = challenge.as_ref().map(|c| c.c_value()).unwrap_or_default();
    let did = blob
        .get("did")
        .or_else(|| blob.get("device_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if c_value.is_empty() || did.is_empty() {
        println!("（文件里缺 challenge.token / did，跳过 sentinel 头载荷预览）");
    } else {
        println!(
            "openai-sentinel-token = {}",
            flow::sentinel::token_payload_json(&p, &t, &c_value, &did, &flow)
        );
    }

    if want_so {
        print_so(&blob, challenge.as_ref(), &p, &profile, &c_value, &did, &flow);
    }

    if run_vm {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36";
        let window = kestrel::env::build_window(ua, "ja-JP", 1366, 768);
        let mut machine = Vm::new(window);
        match machine.run_program(program, &p) {
            Ok(()) => {}
            Err(err) => println!("VM 执行错误 = {}", err.0),
        }
        println!(
            "VM: steps = {}  t_len = {}  err = {:?}",
            machine.steps,
            machine.out.as_ref().map(|s| s.len()).unwrap_or(0),
            machine.err
        );
        if let Some(t) = &machine.out {
            println!("t head = {}", &t[..t.len().min(80)]);
        }
    }

    Ok(())
}

/// `--so`：跑 SO 的 collector + snapshot，打印 `openai-sentinel-so-token` 载荷。
///
/// so 依赖（`mint::mint_so` / `src/so.rs`）未就绪时**只打印明确提示并正常返回**
/// （exit 0），不把整个 mint 命令拖挂。
fn print_so(
    blob: &serde_json::Value,
    challenge: Option<&flow::sentinel::Challenge>,
    p: &str,
    profile: &kestrel::token::Profile,
    c_value: &str,
    did: &str,
    flow_name: &str,
) {
    println!("-- so --");
    let Some(challenge) = challenge else {
        println!("文件里没有 challenge 块，无法判断 so 依赖；跳过");
        return;
    };
    if !challenge.so_required() {
        println!("challenge.so.required = false：flow={flow_name} 这次不需要 SO token，跳过");
        return;
    }
    let Some(collector) = challenge.collector_dx() else {
        println!("challenge.so.required = true 但没有 collector_dx：没有 SO 程序可跑，跳过");
        return;
    };
    let snapshot = challenge.snapshot_dx();
    println!(
        "so.required = true  collector_dx = {} 字符  snapshot_dx = {}",
        collector.len(),
        snapshot
            .map(|s| format!("{} 字符", s.len()))
            .unwrap_or_else(|| "<无>".to_string())
    );
    match flow::sentinel::mint_so_best_effort(collector, snapshot, p, profile) {
        flow::sentinel::SoMint::Ready(so) => {
            println!("so 长度 = {}", so.len());
            println!("{so}");
            if !c_value.is_empty() && !did.is_empty() {
                println!(
                    "openai-sentinel-so-token = {}",
                    flow::sentinel::so_payload_json(&so, c_value, did, flow_name)
                );
            } else {
                println!("（文件里缺 challenge.token / did，跳过 SO 头载荷预览）");
            }
        }
        flow::sentinel::SoMint::NotReady(reason) => {
            println!("SO 生成未执行：{reason}");
            println!("提示：拿不到 SO token 时主 token 仍可用（与 Python 一致，不带 SO 头）；exit 0。");
            let _ = blob; // 保留参数，方便落地后直接读更多 so 字段
        }
        flow::sentinel::SoMint::Skipped => println!("SO 程序为空，跳过"),
    }
}

/// base64(XOR(JSON, key)) → 指令数组（dx 的编码方式，与 Python 版一致）。
fn load_program(encoded: &str, key: &str) -> Result<Vec<Vec<Value>>, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded.as_bytes()))
        .map_err(|e| format!("base64: {e}"))?;
    let k = key.as_bytes();
    if k.is_empty() {
        return Err("p（XOR key）为空".into());
    }
    let plain: Vec<u8> = raw.iter().enumerate().map(|(i, b)| b ^ k[i % k.len()]).collect();
    let text = String::from_utf8(plain).map_err(|e| format!("utf8: {e}"))?;
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("json: {e}"))?;
    let rows = parsed.as_array().ok_or("program 不是数组")?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let items = row.as_array().ok_or("指令不是数组")?;
        out.push(items.iter().map(from_json).collect::<Vec<Value>>());
    }
    Ok(out)
}

// ─────────────────────────── email-pool ───────────────────────────

/// `email-pool`：解析任意多格式邮箱文件（URL / Graph / JSON）；加 `--import` 可直接写入 SQLite `email_pool` 并迁移同名 `.used`。
fn cmd_email_pool(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();

    let mut file: Option<String> = None;
    let mut db_path: Option<String> = None;
    let mut do_import = false;
    let mut limit: usize = 5;
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--file" | "-f" => {
                file = Some(iter.next().context("--file 需要一个路径参数")?.to_string());
            }
            "--db" => {
                db_path = Some(iter.next().context("--db 需要一个路径参数")?.to_string());
            }
            "--import" => do_import = true,
            "--limit" => {
                let raw = iter.next().context("--limit 需要一个数字")?;
                limit = raw
                    .parse()
                    .with_context(|| format!("--limit 解析失败: {raw:?}"))?;
            }
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other => bail!("email-pool 未识别的参数: {other:?}"),
        }
    }

    let path = file
        .or_else(|| std::env::var(flow::email::ENV_EMAIL_FILE).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .context(format!(
            "缺少邮箱池文件：用 --file <PATH> 或设置 {}",
            flow::email::ENV_EMAIL_FILE
        ))?;
    let allow_insecure = flow::email::allow_insecure_from_env();
    let text = std::fs::read_to_string(&path).with_context(|| format!("读取邮箱文件失败: {path}"))?;
    let parsed = flow::import::parse_email_pool_import(
        &text,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        allow_insecure,
        true,
    )
    .map_err(|e| anyhow::anyhow!("解析邮箱文件失败: {e}"))?;

    println!("== 邮箱文件解析（支持 URL / Graph / IMAP(GMX) / 多分隔符 / JSON）==");
    println!("  文件      : {path}");
    println!(
        "  有效条目  : {}（链接 {} / Graph {} / IMAP {}）",
        parsed.valid,
        parsed.mailbox_counts.url,
        parsed.mailbox_counts.graph,
        parsed.mailbox_counts.imap
    );
    println!("  错误行数  : {}", parsed.error_count);
    for row in parsed.rows.iter().filter(|r| r.action == "error").take(limit) {
        println!("  ! 第 {} 行跳过：{}", row.line, row.error);
    }
    for row in parsed.rows.iter().filter(|r| r.action != "error").take(limit) {
        println!("  [{}] {} ({}) {}", row.line, row.email, row.mailbox_kind, row.mailbox_preview);
    }
    if do_import {
        let db = db_path
            .or_else(|| kestrel::env_compat::var_trimmed("DB_PATH"))
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("data/accounts.db"));
        let (created, updated, skipped, used_marked) =
            flow::import_email_file_into_db(std::path::Path::new(&path), &db, allow_insecure)?;
        println!("  已导入 DB : {}（新增 {created} / 更新 {updated} / 跳过 {skipped} / 迁移 .used {used_marked}）", db.display());
    } else {
        println!("  提示      : 加 --import 可直接导入 SQLite 数据库邮箱池并自动迁移同名 .used");
    }
    Ok(())
}

// ─────────────────────────── register ───────────────────────────

fn cmd_register(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    // 先装日志：配置解析阶段就可能打印「明文 http」告警（REG_MAIL_ALLOW_INSECURE），
    // 晚于 from_env 初始化会把那条 WARN 吞掉。
    init_tracing();

    let mut cfg = RegisterConfig::from_env().context("读取注册配置失败")?;
    let mut concurrency: usize = 1;

    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-n" | "--count" => {
                let raw = iter.next().context("-n/--count 需要一个数字")?;
                let count: usize = raw
                    .parse()
                    .with_context(|| format!("-n/--count 解析失败: {raw:?}"))?;
                if count == 0 {
                    bail!("-n/--count 必须 >= 1");
                }
                cfg.count = count;
            }
            "--db" => {
                cfg.db_path = std::path::PathBuf::from(iter.next().context("--db 需要一个路径")?);
            }
            "--proxy" => {
                let raw = iter.next().context("--proxy 需要一个地址")?.to_string();
                flow::http::normalize_proxy_url(&raw)?;
                // `--proxy` 优先于 `--proxy-file`（本地 10808 → 上游动态的链式场景）
                cfg.proxy = Some(raw);
            }
            "--proxy-file" => {
                let raw = iter.next().context("--proxy-file 需要一个路径")?;
                cfg.proxy_pool = Some(
                    flow::http::ProxyPool::load(&raw)
                        .with_context(|| format!("加载代理清单失败: {raw}"))?,
                );
            }
            "--email-file" => {
                let raw = iter.next().context("--email-file 需要一个路径")?;
                let path = std::path::PathBuf::from(&raw);
                if !path.exists() {
                    bail!("--email-file 指向的文件不存在: {raw}");
                }
                cfg.email_file = Some(path);
            }
            "--2fa" => cfg.enable_2fa = true,
            "--concurrency" | "-c" => {
                let raw = iter.next().context("--concurrency 需要一个数字")?;
                concurrency = raw
                    .parse()
                    .with_context(|| format!("--concurrency 解析失败: {raw:?}"))?;
                if concurrency == 0 {
                    bail!("--concurrency 必须 >= 1");
                }
            }
            "--live" => cfg.dry_run = false,
            "--dry-run" => cfg.dry_run = true,
            "--preflight" => {
                // 只验证 authorize 会话建立（warmup → signin → authorize init），
                // 不领邮箱、不注册；等价于 live 模式但不消耗邮箱。
                cfg.preflight = true;
                cfg.dry_run = false;
            }
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other => bail!("register 未识别的参数: {other:?}"),
        }
    }

    // 单账号：先把本次要用的设备指纹定下来，配置里打印的就是这次真正使用的那一套。
    // 多账号（-n > 1）留给 register_once 逐账号生成，避免 N 个号共用一张画像。
    //
    // 顺序与 Python `_probe_country_before_fingerprint` 一致：先探测出口国家，
    // 再按该国画像生成指纹。dry-run 承诺"不联网"，所以只在真实链路里探测。
    if cfg.fingerprint.is_none() && cfg.count == 1 {
        if cfg.fp_country.is_none() && !cfg.dry_run && !cfg.has_ua_override() {
            let proxy = cfg.proxy_for_account(0);
            cfg.account_index = 0;
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                cfg.fp_country = rt.block_on(flow::probe_exit_country_if(
                    flow::geo_probe_enabled(),
                    proxy.as_deref(),
                ));
            }
        }
        cfg.fingerprint = cfg.resolve_fingerprint();
    }

    println!("== 注册配置 ==");
    println!("  模式      : {}", if cfg.dry_run { "dry-run（不联网）" } else { "LIVE（真实联网注册）" });
    println!("  数量      : {}", cfg.count);
    // 凭据里的账号密码不打印（会进日志/截图），但 sid 要看得见：它唯一决定出口 IP。
    match (&cfg.proxy, &cfg.proxy_pool) {
        (Some(proxy), _) => println!(
            "  代理      : {}（--proxy / SENTINEL_PROXY 优先）",
            // 多账号时打印的是 0 号样例，运行期逐账号重算
            flow::mask_proxy(&cfg.proxy_for_account(0).unwrap_or_else(|| proxy.clone()))
        ),
        (None, Some(pool)) => println!(
            "  代理      : 清单轮换 {} 条（{}），第 N 个账号用第 N % {} 条{}",
            pool.len(),
            pool.path().display(),
            pool.len(),
            if cfg.proxy_sid_template.is_some() { "，sid 逐账号派生" } else { "" }
        ),
        (None, None) => println!("  代理      : <直连>"),
    }
    if cfg.proxy_sid_template.is_some() && cfg.proxy.is_some() {
        println!("  一号一 IP : 是（按账号下标派生 sid）");
    }
    println!("  邮箱来源  : {}", cfg.mailbox_source());
    println!("  2FA       : {}", if cfg.enable_2fa { "enroll+activate" } else { "关闭" });
    println!("  数据库    : {}", cfg.db_path.display());
    println!("  取码超时  : {}s（间隔 {}s）", cfg.otp_max_wait_secs, cfg.otp_poll_interval_secs);
    println!("  指纹      : {}", fingerprint_line(&cfg));

    // preflight 不领邮箱 / 不注册，所以不要求邮箱来源；只有真实注册才强制。
    if !cfg.preflight {
        cfg.require_live_prerequisites()?;
    }

    if cfg.preflight {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("创建 tokio runtime 失败")?;
        println!("\n-- preflight：只验证 authorize 会话（不领邮箱 / 不注册）--");
        let lines = runtime
            .block_on(flow::preflight_authorize(&cfg))
            .context("preflight 失败")?;
        for line in lines {
            println!("  {line}");
        }
        return Ok(());
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 tokio runtime 失败")?;

    let mut ok = 0usize;
    let mut failed = 0usize;

    if concurrency > 1 {
        println!(
            "\n-- 并发模式：{concurrency} 并发（滑动窗口，导出防抖 {}s），共 {} 个 --",
            flow::export::DEFAULT_DEBOUNCE_SECS,
            cfg.count
        );
        let (okn, failedn) = runtime.block_on(async {
            let mut ok = 0usize;
            let mut failed = 0usize;
            let mut launched = 0usize;
            let mut done = 0usize;
            let mut exporter = flow::export::ExportDebouncer::with_default_interval(&cfg.db_path);
            let mut set: tokio::task::JoinSet<anyhow::Result<flow::RegistrationOutcome>> =
                tokio::task::JoinSet::new();
            while launched < cfg.count && set.len() < concurrency {
                let mut c = cfg.clone();
                // 账号下标：决定代理清单取第几条（并发下每任务独立一份配置）
                c.account_index = launched;
                launched += 1;
                set.spawn(async move { flow::register_once(&c).await });
            }
            while let Some(joined) = set.join_next().await {
                done += 1;
                match joined {
                    Ok(Ok(o)) => {
                        ok += 1;
                        println!("[{done}/{}] OK   {}", cfg.count, o.email);
                        if !cfg.dry_run {
                            exporter.mark_dirty();
                            log_debounced_export(exporter.maybe_flush());
                        }
                    }
                    Ok(Err(err)) => {
                        failed += 1;
                        println!("[{done}/{}] FAIL {err:#}", cfg.count);
                    }
                    Err(err) => {
                        failed += 1;
                        println!("[{done}/{}] JOIN-ERR {err}", cfg.count);
                    }
                }
                while launched < cfg.count && set.len() < concurrency {
                    let mut c = cfg.clone();
                    c.account_index = launched;
                    launched += 1;
                    set.spawn(async move { flow::register_once(&c).await });
                }
            }
            if !cfg.dry_run {
                // 所有并发任务已结束：若仍有未落盘的新成功账号，收尾导出一次。
                log_debounced_export(exporter.flush_if_dirty());
            }
            (ok, failed)
        });
        ok = okn;
        failed = failedn;
        println!("\n== 汇总 ==  成功 {ok} / 失败 {failed} / 总计 {}", cfg.count);
        if failed > 0 && ok == 0 {
            bail!("全部 {failed} 次注册均失败");
        }
        return Ok(());
    }

    for index in 1..=cfg.count {
        println!("\n-- [{index}/{}] --", cfg.count);
        // 账号下标（0 起）：同一份配置跑 N 次时，代理按这个下标轮换
        cfg.account_index = index - 1;
        match runtime.block_on(flow::register_once(&cfg)) {
            Ok(outcome) => {
                ok += 1;
                if outcome.dry_run {
                    println!("dry-run 计划（{} 步，均未发送）：", outcome.plan.len());
                    for (i, line) in outcome.plan.iter().enumerate() {
                        println!("  {:>2}. {}", i + 1, line);
                    }
                    println!("占位身份: {}（密码长度 {}）", outcome.email, outcome.password.len());
                } else {
                    println!(
                        "注册完成: {}  account_id={:?}  access_token={}  2fa={}",
                        outcome.email,
                        outcome.account_id,
                        if outcome.access_token.is_some() { "有" } else { "无" },
                        outcome.totp_secret.is_some()
                    );
                    // 成品凭据立即刷新到数据库同目录的 accounts.txt / accounts.csv。
                    export_after_registration(&cfg.db_path);
                }
            }
            Err(err) => {
                failed += 1;
                eprintln!("本次失败: {err:#}");
            }
        }
    }

    println!("\n== 汇总 ==  成功 {ok} / 失败 {failed} / 总计 {}", cfg.count);
    if failed > 0 && ok == 0 {
        bail!("全部 {failed} 次注册均失败");
    }
    Ok(())
}

// ─────────────────────────── export ───────────────────────────

/// 注册流程专用：从当前数据库刷新成品凭据文件；导出失败只告警，不把已成功的注册算失败。
fn log_debounced_export(result: Option<anyhow::Result<flow::export::ExportSummary>>) {
    if let Some(res) = result {
        match res {
            Ok(summary) => println!(
                "产物已写入: {} 与 {}（完整账号 {} 个）",
                summary.lines_path.display(),
                summary.csv_path.display(),
                summary.exported
            ),
            Err(err) => eprintln!(
                "警告: 注册结果已落库，但刷新凭据产物失败: {err:#}（可运行 kestrel export 重新导出）"
            ),
        }
    }
}

fn export_after_registration(db_path: &std::path::Path) {
    log_debounced_export(Some(flow::export::export_default(db_path)));
}

/// `kestrel export [--db PATH] [--out PATH] [--csv PATH]`
///
/// 从 SQLite 重新生成成品凭据文件：只导出四要素齐全且 `status=registered` 的账号。
/// 默认输出到数据库同目录的 `accounts.txt` / `accounts.csv`，权限 `0600`。
fn cmd_export(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    let env_db = kestrel::env_compat::var_trimmed("DB_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(flow::default_db_path);
    let mut db_path = env_db;
    let mut lines_path: Option<std::path::PathBuf> = None;
    let mut csv_path: Option<std::path::PathBuf> = None;

    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--db" => {
                db_path = std::path::PathBuf::from(iter.next().context("--db 需要一个路径")?);
            }
            "--out" | "--lines-out" => {
                lines_path = Some(std::path::PathBuf::from(
                    iter.next().context("--out 需要一个路径")?,
                ));
            }
            "--csv" | "--csv-out" => {
                csv_path = Some(std::path::PathBuf::from(
                    iter.next().context("--csv 需要一个路径")?,
                ));
            }
            "-h" | "--help" => {
                println!(
                    "用法: kestrel export [--db PATH] [--out PATH] [--csv PATH]\n\n\
                     \x20 从 SQLite 重新生成成品凭据（仅 status=registered 且邮箱/密码/2FA 密钥/AT 四要素齐全）：\n\
                     \x20   accounts.txt : 每行 email----password----totp_secret----access_token，无表头\n\
                     \x20   accounts.csv : 同顺序 CSV，带表头，按 RFC 4180 转义\n\n\
                     \x20 --db <PATH>   数据库路径（默认取 KESTREL_DB_PATH（兼容 SENTINEL_DB_PATH），再缺省 data/kestrel.db）\n\
                     \x20 --out <PATH>  主产物路径（默认与数据库同目录的 accounts.txt）\n\
                     \x20 --csv <PATH>  CSV 路径（默认与数据库同目录的 accounts.csv）\n\n\
                     \x20 文件含明文凭据，Unix 权限 0600；不要提交到 git，也不要公开粘贴。"
                );
                return Ok(());
            }
            other => bail!("export 未识别的参数: {other:?}"),
        }
    }

    let lines_path = lines_path.unwrap_or_else(|| flow::export::default_lines_path(&db_path));
    let csv_path = csv_path.unwrap_or_else(|| flow::export::default_csv_path(&db_path));
    let summary = flow::export::export_accounts(&db_path, &lines_path, &csv_path)?;
    println!("产物已写入: {}", summary.lines_path.display());
    println!("  CSV      : {}", summary.csv_path.display());
    println!(
        "  完整账号 : {} / {}（仅 status=registered 且邮箱/密码/2FA 密钥/AT 均非空）",
        summary.exported, summary.total
    );
    println!(
        "  手机成品 : {} / {} -> {} 与 {}",
        summary.phone_exported,
        summary.total,
        summary.phone_lines_path.display(),
        summary.phone_json_path.display()
    );
    println!("  提示     : 文件含明文凭据（权限 0600），请妥善保管，勿提交到 git。");
    Ok(())
}

/// 纯协议邮箱换绑 CLI：固定从 `email_pool`（可指定 `--pool-group`）领取可用新邮箱执行换绑。
fn cmd_rebind_email(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    let mut cfg = RegisterConfig::from_env()?;
    // 后链路真实操作：确保 exit_guard::pin_account_proxy 不因默认 dry_run=true 被跳过。
    cfg.dry_run = false;
    let mut ids: Vec<i64> = Vec::new();
    let mut emails: Vec<String> = Vec::new();
    let mut opts = flow::email_rebind::EmailRebindOptions::default();
    let mut as_json = false;
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--db" => cfg.db_path = std::path::PathBuf::from(it.next().context("--db 需要路径")?),
            "--id" | "--ids" => {
                let raw = it.next().context("--id/--ids 需要账号ID")?;
                for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    ids.push(part.parse::<i64>().with_context(|| format!("非法账号ID: {part}"))?);
                }
            }
            "--email" | "--emails" => {
                let raw = it.next().context("--email/--emails 需要邮箱")?;
                emails.extend(raw.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()));
            }
            "--pool-group" => opts.pool_group = it.next().context("--pool-group 需要分组名")?.trim().to_string(),
            "--force" | "--no-only-unrebound" => opts.only_unrebound = false,
            "--no-relogin" => opts.relogin_verify = false,
            "--no-verify-oauth" => opts.verify_oauth = false,
            "--auto-reauth-oauth" => opts.auto_reauth_oauth = true,
            "--mail-timeout" => {
                let raw = it.next().context("--mail-timeout 需要秒数")?;
                opts.mail_timeout_secs = raw.trim().parse::<u64>().context("非法 --mail-timeout")?;
            }
            "--export-bundle" => {
                opts.export_bundle_dir = Some(std::path::PathBuf::from(
                    it.next().context("--export-bundle 需要输出目录")?,
                ));
            }
            "--json" => as_json = true,
            "-h" | "--help" => {
                println!(
                    "用法: kestrel rebind-email (--id N[,N] | --email E[,E]) [选项]\n\n\
  从数据库 email_pool（可固定指定 --pool-group）领取可用新邮箱执行纯协议换绑：\n\
  旧号登录 → eligibility 检查（不通过不消耗新邮箱）→ begin → 新邮箱收码 → verify 原子迁库 → 新号重登验收。\n\n\
  --db PATH            SQLite 路径（默认 KESTREL_DB_PATH（兼容 SENTINEL_DB_PATH））\n\
  --id, --ids          目标账号ID，逗号分隔\n\
  --email, --emails    目标旧邮箱，逗号分隔\n\
  --pool-group NAME    固定从 email_pool 指定分组取号（默认不限分组）\n\
  --force              允许对已换绑账号再次换绑\n\
  --no-relogin         跳过换绑后新邮箱重登验收\n\
  --no-verify-oauth    跳过换绑后 OAuth 真实刷新核验\n\
  --mail-timeout SECS  等待新邮箱验证码超时（默认 120s）\n\
  --export-bundle DIR  按需导出 login_bundle（含分片 session cookie）\n\
  --json               输出 JSON 结果"
                );
                return Ok(());
            }
            other => bail!("rebind-email 未识别参数: {other:?}"),
        }
    }
    if ids.is_empty() && emails.is_empty() {
        bail!("请通过 --id 或 --email 指定要换绑邮箱的账号");
    }
    if cfg.proxy_for_account(0).as_deref().map(str::trim).unwrap_or("").is_empty() {
        bail!("换绑邮箱必须配置代理（SENTINEL_PROXY），禁止隐式直连");
    }
    let store = flow::store::Store::open(&cfg.db_path)?;
    store.init()?;
    let mut target_ids: Vec<i64> = Vec::new();
    for (id, acc) in store.list_accounts_with_ids_ascending()? {
        if (ids.contains(&id) || emails.contains(&acc.email.to_ascii_lowercase()))
            && !target_ids.contains(&id)
        {
            target_ids.push(id);
        }
    }
    if target_ids.is_empty() {
        bail!("未找到匹配账号；数据库={}", cfg.db_path.display());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let run_id = uuid::Uuid::new_v4().simple().to_string();
    let mut ok_cnt = 0usize;
    let mut rebound_cnt = 0usize;
    for id in target_ids {
        let out = runtime.block_on(flow::email_rebind::rebind_email_one_account(
            &cfg, id, &opts, &run_id, None,
        ));
        if out.ok {
            ok_cnt += 1;
        }
        if out.rebound {
            rebound_cnt += 1;
        }
        if as_json {
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else {
            println!(
                "[{}] ok={} rebound={} relogin={} skipped={} oauth={} err={} {}",
                out.account_id,
                out.ok,
                out.rebound,
                out.relogin_ok,
                if out.skipped.is_empty() { "-" } else { &out.skipped },
                if out.oauth_state.is_empty() { "-" } else { &out.oauth_state },
                if out.error_code.is_empty() { "-" } else { &out.error_code },
                out.error
            );
        }
    }
    if !as_json {
        println!("换绑邮箱完成: ok={ok_cnt} rebound={rebound_cnt}");
    }
    Ok(())
}

/// 资格检测 CLI：优惠/试用只读探测默认执行；仅显式 `--payment` 才创建一次性 Checkout+Stripe init。
fn cmd_check_qualification(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    let mut cfg = RegisterConfig::from_env()?;
    // 后链路真实探测：确保 exit_guard::pin_account_proxy 正常执行出口国家校验与老号补绑。
    cfg.dry_run = false;
    let mut ids: Vec<i64> = Vec::new();
    let mut emails: Vec<String> = Vec::new();
    let mut all = false;
    let mut payment = false;
    let mut method = flow::qualification::PAYMENT_DEFAULT_METHOD.to_string();
    let mut country = String::new();
    let mut as_json = false;
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--db" => cfg.db_path = std::path::PathBuf::from(it.next().context("--db 需要路径")?),
            "--id" | "--ids" => {
                let raw = it.next().context("--id/--ids 需要账号ID")?;
                for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    ids.push(part.parse::<i64>().with_context(|| format!("无效账号ID: {part}"))?);
                }
            }
            "--email" | "--emails" => {
                let raw = it.next().context("--email/--emails 需要邮箱")?;
                emails.extend(raw.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()));
            }
            "--all" => all = true,
            "--payment" | "--check-payment" => payment = true,
            "--method" => method = it.next().context("--method 需要支付方式")?.to_string(),
            "--country" => country = it.next().context("--country 需要两位国家码")?.trim().to_ascii_uppercase(),
            "--json" => as_json = true,
            "-h" | "--help" => {
                println!("用法: kestrel check-qualification (--id N[,N] | --email E[,E] | --all) [选项]\n\n\
  \x20 默认只读：accounts/check 取套餐线索 → Plus coupon + Team 5席 coupon；\n\
  \x20 只有 coupon 的 state=eligible 才记 plus_trial_eligible/team_trial_eligible=true。\n\n\
  \x20 --db PATH        SQLite 路径（默认 KESTREL_DB_PATH（兼容 SENTINEL_DB_PATH））\n\
  \x20 --id, --ids     账号ID，逗号分隔\n\
  \x20 --email, --emails 邮箱，逗号分隔\n\
  \x20 --all           所有账号（有OAuth AT优先用OAuth AT，否则用账号AT）\n\
  \x20 --payment       额外做支付资格探测：创建一次性Plus Checkout + Stripe init，不提交支付\n\
  \x20 --method NAME   支付方式（当前只读实现：direct_card；默认 direct_card）\n\
  \x20 --country CC    支付探测账单国家（如 US/PH/JP；不传记 unknown，不发Checkout）\n\
  \x20 --json          输出完整 JSON（写入 qualification_raw_json 的脱敏检测证据）\n\
  \x20 环境变量 SENTINEL_QUALIFICATION_DEBUG_EVIDENCE=1 时把支付证据原始响应打到 stderr（仅排查用，含账号资料）\n\n\
  结果写入 accounts：promotion_state/plus_trial_eligible/team_trial_eligible/team_trial_state、\n\
  payment_qualification_state 及 qualification_raw_json；schema v11。");
                return Ok(());
            }
            other => bail!("check-qualification 未识别参数: {other:?}"),
        }
    }
    let store = flow::store::Store::open(&cfg.db_path)?;
    store.init()?;
    let mut targets: Vec<(i64, flow::store::Account)> = Vec::new();
    for (id, acc) in store.list_accounts_with_ids_ascending()? {
        let wanted = all || ids.contains(&id) || emails.contains(&acc.email.to_ascii_lowercase());
        if wanted && !targets.iter().any(|(x, _)| *x == id) {
            targets.push((id, acc));
        }
    }
    if targets.is_empty() {
        bail!("没有匹配的账号；请用 --id/--email/--all 指定。数据库={}", cfg.db_path.display());
    }
    if payment && country.trim().is_empty() {
        eprintln!("提示: 未传 --country，支付探测将记 unknown 且不创建 Checkout。");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut promo_eligible = 0usize;
    let mut payment_eligible = 0usize;
    for (id, _) in &targets {
        let promo = runtime.block_on(flow::qualification::check_promotion_for_account(&cfg, *id))?;
        if promo.promotion_state == flow::qualification::PROMO_TRIAL_ELIGIBLE { promo_eligible += 1; }
        let pay = if payment {
            let campaign = (!promo.plus_trial_campaign_id.is_empty())
                .then_some(promo.plus_trial_campaign_id.as_str());
            Some(runtime.block_on(flow::qualification::check_payment_for_account_with_campaign(&cfg, *id, &method, &country, campaign))?)
        } else { None };
        if let Some(p) = &pay { if p.state == flow::qualification::PAYMENT_ELIGIBLE { payment_eligible += 1; } }
        if as_json {
            let Some(snapshot) = store.get_qualification_snapshot(*id)? else { continue };
            println!("{}", serde_json::to_string_pretty(&snapshot)?);
        } else {
            println!("[{}] {} | 优惠: {} state={} plus={} team={} team_state={}",
                id, targets.iter().find(|(x, _)| x == id).map(|(_, a)| a.email.as_str()).unwrap_or(""),
                promo.promotion_label, promo.promotion_state, promo.plus_trial_eligible,
                promo.team_trial_eligible, if promo.team_trial_state.is_empty() { "-" } else { &promo.team_trial_state });
            if let Some(p) = &pay {
                println!("    支付: {} state={} country={} currency={} amount_minor={:?} methods={:?} error={}",
                    p.label, p.state, p.country, p.currency, p.amount_minor, p.methods.first().map(|r| r.payment_method_types.clone()).unwrap_or_default(), p.error);
            }
        }
    }
    if !as_json {
        println!("资格检测完成: accounts={} promo_trial_eligible={} payment_requested={} payment_eligible={}",
            targets.len(), promo_eligible, payment, payment_eligible);
    }
    Ok(())
}

// ─────────────────────────── phone-bind（Codex OAuth + 接码）───────────────────────────

fn print_phone_bind_help() {
    println!(
        "用法: kestrel phone-bind (--id N | --email EMAIL) [--db PATH] [--proxy URL] [--probe]\n\n\
         \x20 Codex OAuth(PKCE) 用已注册的 邮箱+密码+TOTP 登录 → 检测 add-phone → 供应商租号 →\n\
         \x20 add-phone/send → 轮询短信 → phone-otp/validate → 继续 OAuth 换 AT/RT/id_token → 落库并导出。\n\n\
         \x20 --id <N>         从 SQLite 选择 accounts.id\n\
         \x20 --email <EMAIL>  从 SQLite 选择账号邮箱（与 --id 二选一）\n\
         \x20 --db <PATH>      SQLite 路径（默认取 KESTREL_DB_PATH（兼容 SENTINEL_DB_PATH））\n\
         \x20 --proxy <URL>    临时覆盖 OpenAI 代理（接码供应商代理用 SMS_PROXY）\n\
         \x20 --probe          只做 OAuth 登录探测：到达 add-phone 即成功；不租号、不发短信、不写库、不需 Key\n\
         \x20 --probe-send-to <PHONE>  诊断 OpenAI add-phone/send：登录后向该号码真实发一条短信，不租号/不轮询/不写库\n\n\
         接码配置（.env/环境变量）:\n\
         \x20 KESTREL_SMS_PROVIDER=smsbower|herosms|grizzly|smsactivate（默认 smsbower）\n\
         \x20 KESTREL_SMS_API_KEY=<Key>（也认 SMS_API_KEY 或供应商专用变量，如 SMSBOWER_API_KEY）\n\
         \x20 SENTINEL_SMS_ENDPOINT=<URL>（可选；兼容 handler_api.php 的其它厂商可覆盖端点）\n\
         \x20 SENTINEL_SMS_SERVICE=dr  SENTINEL_SMS_COUNTRY=auto|38|151|43,78,56…\n\
         \x20   auto=实时 getPrices 自动选国并轮换；也支持显式逗号国家池。\n\
         \x20 SENTINEL_SMS_PREFERRED_PREFIXES=25,21（高成功率国际前缀优先，none 关闭；非优先仍回退）\n\
         \x20 SENTINEL_SMS_MAX_PRICE / SENTINEL_SMS_MIN_PRICE（可选价格上限/下限；含边界）\n\
         \x20 SENTINEL_SMS_TIMEOUT=180  SENTINEL_SMS_POLL_INTERVAL=5  SENTINEL_SMS_RETRY_DELAY=5\n\
         \x20 SENTINEL_SMS_NUMBER_ATTEMPTS=5（实际租号次数上限；0=不限次数，测试期用）\n\
         \x20 SMS_PROXY=<URL>（可选，供应商 API 代理；默认直连）\n\
         \x20 自动重试：NO_NUMBERS 跳过换下一国；超时/号码被拒/geoblock/风控/校验不可用自动取消或完成并换下一国；\n\
         \x20   发码/校验前 Sentinel 传输失败、上游 OAuth 代理连接失败均自动重试，无需人工改配置或取消订单。\n\n\
         成品: 数据库同目录 accounts_phone.txt / accounts_phone.json（仅 oauth_complete）；\n\
         \x20\x20\x20 accounts_phone.txt 每行: email----password----totp_secret----phone_number----oauth_access_token----oauth_refresh_token----oauth_id_token----chatgpt_access_token"
    );
}

fn cmd_phone_bind(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    init_tracing();
    let mut cfg = RegisterConfig::from_env().context("读取配置失败")?;
    // 后链路真实 OAuth / 接码：确保 exit_guard::pin_account_proxy 正常执行。
    cfg.dry_run = false;
    let mut email: Option<String> = None;
    let mut id: Option<i64> = None;
    let mut probe = false;
    let mut probe_send_to: Option<String> = None;
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--email" => {
                let raw = iter.next().context("--email 需要一个邮箱")?.trim().to_string();
                if raw.is_empty() {
                    bail!("--email 不能为空");
                }
                email = Some(raw);
            }
            "--id" => {
                let raw = iter.next().context("--id 需要一个数字")?;
                let n: i64 = raw.parse().with_context(|| format!("--id 解析失败: {raw:?}"))?;
                if n <= 0 {
                    bail!("--id 必须 >= 1");
                }
                id = Some(n);
            }
            "--db" => cfg.db_path = std::path::PathBuf::from(iter.next().context("--db 需要一个路径")?),
            "--proxy" => {
                let raw = iter.next().context("--proxy 需要一个地址")?.to_string();
                flow::http::normalize_proxy_url(&raw)?;
                cfg.proxy = Some(raw);
            }
            "--probe" => probe = true,
            "--probe-send-to" => {
                probe_send_to = Some(iter.next().context("--probe-send-to 需要一个电话号码")?.to_string());
            }
            "-h" | "--help" => {
                print_phone_bind_help();
                return Ok(());
            }
            other => bail!("phone-bind 未识别的参数: {other:?}"),
        }
    }
    if email.is_none() && id.is_none() {
        bail!("phone-bind 需要 --id <N> 或 --email <EMAIL>（例如: kestrel phone-bind --id 35 --probe）");
    }
    let store = flow::store::Store::open(&cfg.db_path).context("打开数据库失败")?;
    store.init()?;
    let account = match (email, id) {
        (Some(mail), maybe_id) => {
            let by_mail = store.get_account(&mail)?.with_context(|| format!("数据库中没有账号 {mail}"))?;
            if let Some(n) = maybe_id {
                let by_id = store.get_account_by_id(n)?.with_context(|| format!("数据库中没有 accounts.id={n}"))?;
                if !by_id.email.eq_ignore_ascii_case(&by_mail.email) {
                    bail!("--id {n} 与 --email {mail} 指向不同账号");
                }
            }
            by_mail.email
        }
        (None, Some(n)) => store
            .get_account_by_id(n)?
            .with_context(|| format!("数据库中没有 accounts.id={n}"))?
            .email,
        (None, None) => unreachable!(),
    };
    drop(store);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 tokio runtime 失败")?;
    if let Some(raw_phone) = probe_send_to {
        if probe {
            bail!("--probe 与 --probe-send-to 不能同时使用");
        }
        let result = runtime.block_on(flow::codex::probe_add_phone_send(&cfg, &account, &raw_phone))?;
        println!(
            "add-phone/send 诊断: email={} phone={} HTTP={} ok={} error_code={} message={}",
            result.email,
            result.phone_number,
            result.http_status,
            result.ok,
            if result.error_code.is_empty() { "-" } else { result.error_code.as_str() },
            if result.error_message.is_empty() { "-" } else { result.error_message.as_str() }
        );
        println!("说明：本次只真实发送了一条短信用于诊断；未租号、未轮询、未校验、未写库。");
        if result.ok {
            return Ok(());
        }
        bail!(
            "add-phone/send 诊断未成功（HTTP {}，code={:?}，message={:?}）",
            result.http_status,
            result.error_code,
            result.error_message
        );
    }
    let summary = runtime.block_on(flow::codex::bind_phone(&cfg, &account, probe))?;
    let stage_label = summary
        .stage
        .as_ref()
        .map(|s| s.label())
        .unwrap_or_else(|| "unknown".to_string());
    if probe {
        println!(
            "Codex OAuth 探测: email={} stage={} url={}",
            summary.email, stage_label, summary.current_url
        );
        match summary.stage {
            Some(flow::codex::CodexStage::AddPhone) => {
                println!("已确认：邮箱+密码+TOTP 登录成功，Codex OAuth 要求手机号验证（add-phone）；本轮未租号、未发短信、未改 2FA、未写库。");
                Ok(())
            }
            Some(flow::codex::CodexStage::Completed) => {
                println!("Codex OAuth 已完成并换到 tokens；未要求新增手机号。");
                Ok(())
            }
            other => bail!("Codex OAuth 探测落点不是 add-phone/Completed: {other:?}"),
        }
    } else if let (Some(phone), Some(tokens)) = (&summary.phone_number, &summary.tokens) {
        let exported = flow::export::export_default(&cfg.db_path).context("导出成品失败")?;
        println!(
            "手机绑定完成: {}  手机号: {}  provider={}  activation_id={}",
            summary.email,
            phone,
            summary.provider.as_deref().unwrap_or("?"),
            summary.activation_id.as_deref().unwrap_or("?")
        );
        println!(
            "OAuth/AT: access_token={} 位  refresh_token={} 位  id_token={} 位  expires_in={}s",
            tokens.access_token.len(),
            tokens.refresh_token.len(),
            tokens.id_token.len(),
            tokens.expires_in
        );
        println!("手机成品已写入: {}", exported.phone_lines_path.display());
        println!("               {}", exported.phone_json_path.display());
        println!(
            "完整手机成品: {} 个（旧 2FA 成品 accounts.txt 仍有 {} 个）",
            exported.phone_exported, exported.exported
        );
        Ok(())
    } else {
        println!(
            "Codex OAuth 已更新: email={} stage={} url={}",
            summary.email, stage_label, summary.current_url
        );
        Ok(())
    }
}

fn cmd_reconcile_orders(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    init_tracing();
    let mut cfg = RegisterConfig::from_env().context("读取配置失败")?;
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--db" => cfg.db_path = std::path::PathBuf::from(iter.next().context("--db 需要一个路径")?),
            "-h" | "--help" => { println!("用法: kestrel reconcile-orders [--db PATH]\n\n只处理 SQLite 中 pending 的订单最终动作，并接管尚无动作行的未结算 phone_bindings。"); return Ok(()); }
            other => bail!("reconcile-orders 未识别的参数: {other:?}"),
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let r = rt.block_on(flow::orders::reconcile_startup(&cfg.db_path, &cfg.user_agent))?;
    println!("== reconcile-orders 汇总 == 接管 {} / 尝试 {} / 确认 {} / 未决 {}", r.discovered, r.attempted, r.confirmed, r.unresolved);
    Ok(())
}

fn cmd_recover_pending(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    init_tracing();
    let mut cfg = RegisterConfig::from_env().context("读取配置失败")?;
    // 真实恢复中间态账号（--dry-list 在下方提前返回，不触网）：确保出口绑定校验生效。
    cfg.dry_run = false;
    let mut only_ids: Vec<i64> = Vec::new();
    let mut limit: Option<usize> = None;
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--db" => cfg.db_path = std::path::PathBuf::from(iter.next().context("--db 需要一个路径")?),
            "--id" => only_ids.push(iter.next().context("--id 需要一个账号数字 id")?.parse::<i64>().context("--id 必须是整数")?),
            "--limit" => limit = Some(iter.next().context("--limit 需要正整数")?.parse::<usize>().context("--limit 必须是正整数")?),
            "--dry-list" => {
                let list = flow::recovery::list_recoverable(&cfg.db_path)?;
                println!("可恢复账号 {} 个：", list.len());
                for (id, a) in list { println!("  id={id} status={} email={}", a.status, a.email); }
                return Ok(());
            }
            "-h" | "--help" => { println!("用法: kestrel recover-pending [--db PATH] [--id N]... [--limit N] [--dry-list]\n\n复用原 Cookie/原账号密码与邮箱池，恢复 pending_otp/registered_no_token/registered_no_2fa/2fa_pending/历史无TOTP。\n可重复 --id 只处理指定账号，或 --limit 限制本轮条数；--dry-list 只列候选不联网。"); return Ok(()); }
            other => bail!("recover-pending 未识别的参数: {other:?}"),
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    if limit == Some(0) { bail!("--limit 必须 >= 1"); }
    let r = rt.block_on(flow::recovery::recover_incomplete_accounts_force(&cfg, &only_ids, limit))?;
    println!("== recover-pending 汇总 == 尝试 {} / 恢复为完整2FA {} / 未完成 {}", r.attempted, r.registered, r.failed);
    Ok(())
}

/// 配置打印里的「指纹」一行：`<版本> / <平台> / <时区> / <屏幕>/<dpr> / fp=<id>`。
// ─────────────────────────── auto-run（剩余邮箱批处理）───────────────────────────

fn print_auto_run_help() {
    println!(
        "用法: kestrel auto-run [选项]\n\n\
         \x20 阶段1：按 REG_MAIL_EMAIL_FILE 静态池顺序消耗全部剩余未用邮箱；每个邮箱注册成功并自动2FA。\n\
         \x20 阶段2：为所有已注册且2FA完整、尚无手机/OAuth成品的账号自动执行 phone-bind（含 id33 等历史号）。\n\
         \x20 每成功一个账号立即原子刷新 accounts*.txt/json；进程重启自动跳过已用邮箱/已完成手机账号。\n\n\
         \x20 --db <PATH>             SQLite 路径（默认 KESTREL_DB_PATH（兼容 SENTINEL_DB_PATH））\n\
         \x20 --register-workers <N>  注册并发（默认2）\n\
         \x20 --phone-workers <N>     接码并发（默认2；每人账号独立代理 sid）\n\
         \x20 --max-register <N>      本次最多消耗 N 个剩余邮箱（默认全部；测试 smoke 用1）\n\
         \x20 --no-register           跳过注册，只给当前待绑定账号接码\n\
         \x20 -h, --help             显示帮助\n\n\
         自动接码沿用 .env：SMS_COUNTRY=auto、PREFERRED_PREFIXES、MAX_PRICE=0.06、NUMBER_ATTEMPTS=0(不限) 等。"
    );
}

fn cmd_auto_run(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    init_tracing();
    let mut cfg = RegisterConfig::from_env().context("读取配置失败")?;
    let mut opts = flow::batch::BatchOptions::default();
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--db" => cfg.db_path = std::path::PathBuf::from(iter.next().context("--db 需要一个路径")?),
            "--register-workers" => {
                let raw = iter.next().context("--register-workers 需要一个数字")?;
                let n: usize = raw.parse().with_context(|| format!("--register-workers 解析失败: {raw:?}"))?;
                if n == 0 { bail!("--register-workers 必须 >= 1"); }
                opts.register_workers = n;
            }
            "--phone-workers" => {
                let raw = iter.next().context("--phone-workers 需要一个数字")?;
                let n: usize = raw.parse().with_context(|| format!("--phone-workers 解析失败: {raw:?}"))?;
                if n == 0 { bail!("--phone-workers 必须 >= 1"); }
                opts.phone_workers = n;
            }
            "--max-register" => {
                let raw = iter.next().context("--max-register 需要一个数字")?;
                let n: usize = raw.parse().with_context(|| format!("--max-register 解析失败: {raw:?}"))?;
                opts.max_register = Some(n);
            }
            "--no-register" | "--bind-pending-only" => opts.skip_register = true,
            "-h" | "--help" => { print_auto_run_help(); return Ok(()); }
            other => bail!("auto-run 未识别的参数: {other:?}"),
        }
    }
    println!(
        "== auto-run == DB={} register_workers={} phone_workers={} max_register={} skip_register={}",
        cfg.db_path.display(), opts.register_workers, opts.phone_workers,
        opts.max_register.map(|n| n.to_string()).unwrap_or_else(|| "all".into()), opts.skip_register
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 tokio runtime 失败")?;
    let summary = runtime.block_on(flow::batch::run_auto(&cfg, opts))?;
    println!(
        "== auto-run 汇总 == 注册成功 {} / 注册失败 {} / 手机完成 {} / 手机失败 {}",
        summary.registered, summary.register_failed, summary.phone_completed, summary.phone_failed
    );
    Ok(())
}

/// 配置打印里的「指纹」一行：`<版本> / <平台> / <时区> / <屏幕>/<dpr> / fp=<id>`。
///
/// 多账号 / 显式覆盖时不打印具体值（那种情况下每个账号各有一套或干脆固定）。
fn fingerprint_line(cfg: &RegisterConfig) -> String {
    match &cfg.fingerprint {
        Some(fp) => fp.summary(),
        None if cfg.count > 1 => format!(
            "每个账号独立生成（共 {} 套，可用 SENTINEL_FP_SEED 固定）",
            cfg.count
        ),
        None => "固定（SENTINEL_USER_AGENT / SENTINEL_ACCEPT_LANGUAGE 显式覆盖）".to_string(),
    }
}

fn init_tracing() {
    let level = match kestrel::env_compat::var("LOG")
        .unwrap_or_else(|_| "info".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "trace" => tracing::Level::TRACE,
        "debug" => tracing::Level::DEBUG,
        "warn" => tracing::Level::WARN,
        "error" => tracing::Level::ERROR,
        "off" => return,
        _ => tracing::Level::INFO,
    };
    // 交互终端保留颜色；systemd/重定向/NO_COLOR 时输出纯文本，grep/less/告警解析不再被 ANSI 转义干扰。
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stdout())
        && std::env::var_os("NO_COLOR").is_none();
    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_ansi(ansi)
        .try_init();
}

// ─────────────────────────── help ───────────────────────────

fn cmd_serve(argv: &[String]) -> Result<()> {
    let _ = dotenvy::dotenv();
    let mut host = kestrel::web::DEFAULT_HOST.to_string();
    let mut port = kestrel::web::DEFAULT_PORT;
    let mut allow_remote = false;
    let mut auth_token = kestrel::env_compat::var_trimmed("CONSOLE_TOKEN");
    let mut static_dir = std::path::PathBuf::from("console/dist");
    let mut db_override: Option<std::path::PathBuf> = None;

    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--host" => {
                host = iter.next().context("--host 需要地址")?.to_string();
            }
            "--port" => {
                let raw = iter.next().context("--port 需要端口号")?;
                port = raw.parse().with_context(|| format!("无效端口: {raw}"))?;
            }
            "--allow-remote" => allow_remote = true,
            "--token" => {
                auth_token = Some(iter.next().context("--token 需要令牌")?.to_string());
            }
            "--static-dir" => {
                static_dir = std::path::PathBuf::from(iter.next().context("--static-dir 需要路径")?);
            }
            "--db" => {
                db_override = Some(std::path::PathBuf::from(iter.next().context("--db 需要路径")?));
            }
            "-h" | "--help" => {
                println!(
                    "kestrel serve [--host 127.0.0.1] [--port 8787] [--db PATH] [--static-dir console/dist] [--token TOKEN] [--allow-remote]"
                );
                return Ok(());
            }
            other => bail!("serve 未识别的参数: {other:?}"),
        }
    }

    let mut cfg = RegisterConfig::from_env()?;
    if let Some(db) = db_override {
        cfg.db_path = db;
    }
    let opts = kestrel::web::ServeOptions {
        host,
        port,
        allow_remote,
        auth_token,
        static_dir,
        db_path: cfg.db_path.clone(),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 tokio runtime 失败")?;
    runtime.block_on(kestrel::web::run_serve(opts, cfg))
}

fn print_help() {
    println!(
        r#"kestrel {VERSION} — Sentinel token 生成 + 注册流程骨架

用法:
  kestrel <命令> [选项]

命令:
  mint        解码 challenge，生成 sentinel token（可选同时生成 SO token）
  register    跑注册流程；默认 dry-run，只打印计划（含真实 sentinel 步骤），不联网
  export      从 SQLite 重新导出成品凭据 accounts.txt/csv 与手机成品 accounts_phone.txt/json
  phone-bind  Codex OAuth(密码+TOTP) 登录 → add-phone → 接码供应商租号/收短信/校验 → 保存 OAuth/AT
  auto-run    无人值守批处理：先对账旧订单/恢复中间态，再消耗剩余邮箱注册+2FA，最后并发接码并导出
  reconcile-orders  只读启动对账：按 SQLite 意图重试/确认上次未关闭号的 complete/cancel
  recover-pending   恢复 pending_otp/no_token/no_2fa/2fa_pending/历史无TOTP 账号（不改密码/邮箱）
  email-pool  只解析静态邮箱池（不注册）：打印前 N 条 + 总行数 + 跳过行数
  check-qualification  资格检测（默认只读）：accounts/check + Plus/Team 5席 coupon 判定试用资格；
                  显式 --payment 才创建一次性 Checkout 探测 0 元支付资格（不提交支付）
  help        显示本帮助（等价 --help / -h）

全局:
  -h, --help      显示帮助
  -V, --version   显示版本

mint 选项:
  --file <PATH>   challenge JSON 路径（默认 tests/fixtures/sample_challenge.json）
  --p <KEY>       覆盖文件里的 p（dx 的 XOR key）
  --flow <NAME>   sentinel flow 名（默认 authorize_continue；另有 email_otp /
                  email_otp_validate / username_password_create / oauth_create_account）
  --so            额外生成 SO token（openai-sentinel-so-token 载荷）
  --run-vm        解码后额外用内置 VM 跑一遍 dx（打印 steps / t_len）

email-pool 选项:
  --file, -f <PATH>  邮箱池文件（默认取 REG_MAIL_EMAIL_FILE），每行 email----code_url
  --limit <N>        打印前 N 条解析结果（默认 3）

register 选项:
  -n, --count <N> 注册数量（默认取 SENTINEL_COUNT，缺省 1）
  --db <PATH>     SQLite 路径（默认 data/kestrel.db）
  --proxy <URL>   单个代理（host:port 或 http://user:pass@host:port），优先于 --proxy-file
  --proxy-file <PATH>
                  代理清单，每行 host:port:user:pass；第 N 个账号用第 N % 清单条数 条
  --email-file <PATH>
                  静态邮箱池，每行 email----code_url（不调 POST /mailboxes）；
                  已用过的写进 <PATH>.used，下次自动跳过
  --2fa           注册后 enroll+activate TOTP（成品产物必须有 2FA；.env 已默认开启）
  --dry-run       只构造请求计划（默认行为）
  --preflight     只验证 authorize 会话（warmup → signin → authorize init），
                  不领邮箱、不注册、不发码；用来确认 live 链路状态是否正常
  --live          真实联网注册（危险：会真的建号，需自备邮箱与 sentinel token 源）

export 选项:
  --db <PATH>     SQLite 路径（默认取 KESTREL_DB_PATH（兼容 SENTINEL_DB_PATH），再缺省 data/kestrel.db）
  --out <PATH>    主产物路径（默认：数据库同目录 accounts.txt）
  --csv <PATH>    CSV 路径（默认：数据库同目录 accounts.csv）
  产物格式: 每行 email----password----totp_secret----access_token（账号-密码-2FA密钥-AT）
  只导出 status=registered 且四个字段都非空的账号；文件权限 0600，含明文凭据。
  手机成品另写 accounts_phone.txt（8 列，含手机号与 OAuth AT/RT/id_token）和 accounts_phone.json；
  仅导出手机号非空、OAuth AT/RT 已落库且状态 oauth_complete 的账号，不影响旧产物。

auto-run 选项:
  --register-workers <N>  注册并发（默认2）
  --phone-workers <N>     接码并发（默认2）
  --max-register <N>      本次最多尝试 N 个剩余邮箱（默认全部；做 smoke 测试可给1）
  --no-register           跳过注册只接码
  详见 `kestrel auto-run --help`；单进程服务重启后自动跳过 .used 与已完成手机成品。

phone-bind 选项:
  --id <N>        选择 SQLite accounts.id
  --email <EMAIL> 选择账号邮箱（与 --id 二选一）
  --db <PATH>     SQLite 路径
  --proxy <URL>   临时覆盖 OpenAI 代理
  --probe         只探测 Codex OAuth 落点（到达 add-phone 即成功），不租号、不发短信、不写库
  --probe-send-to <PHONE>  诊断 OpenAI add-phone/send 与 Sentinel flow（会真实向该号码发一条短信，不轮询/不校验/不写库）
  见 `kestrel phone-bind --help` 的接码供应商环境变量与手机成品 8 列格式。

环境变量（.env 亦可）:
  SENTINEL_PROXY / HTTPS_PROXY / ALL_PROXY   单个代理（优先于代理清单）
  SENTINEL_PROXY_FILE                        代理清单（每行 host:port:user:pass）
  REG_MAIL_EMAIL_FILE                        静态邮箱池（每行 email----code_url，优先）
  REG_MAIL_API_BASE_URL / REG_MAIL_API_TOKEN  邮箱取码 API（token 可选，见 README）
  REG_MAIL_ALLOW_INSECURE                     1 放行任意 host 的明文 http://（code_url / base_url；
                                              仅限可信内网/自建服务，未开启时明文 http 一律拒绝）
  SENTINEL_COUNT / REGISTER_COUNT            默认数量
  KESTREL_DB_PATH（兼容 SENTINEL_DB_PATH）                           默认数据库路径
  SENTINEL_ENABLE_2FA                        1/true 开启 2FA（.env.example 默认开启；成品必须有 2FA）
  OTP_MAX_WAIT / OTP_POLL_INTERVAL           取码超时 / 轮询间隔（秒）
  SENTINEL_LIVE_REGISTER                     1 才允许真实联网注册
  SENTINEL_USER_AGENT / SENTINEL_ACCEPT_LANGUAGE  显式指定 UA / 语言（给定时不做随机指纹）
  SENTINEL_FP_SEED                           设备指纹 seed（同 seed 可复现整套指纹）
  SENTINEL_FP_COUNTRY                        强制指纹区域（JP / GB / DE …，共 50 国）
  SENTINEL_FP_CHROME                         钉死 Chrome 指纹档位（145 / 146 / 149，UA/CH/TLS 同步）
  SENTINEL_FP_GEO_PROBE                      0 关闭「出口 IP 国家 → 指纹时区/语言」探测（默认开启）
  SENTINEL_PROXY_SID_TEMPLATE                含 {{sid}} 的代理凭据模板，按账号下标派生 8 位十六进制 sid（一号一 IP）
  REG_CREATE_ACCOUNT_BACKOFF                 create_account 被 registration_disallowed 时的退避秒数，如 8,20,45（默认关）
  SENTINEL_SIGNIN_STYLE                      signin 形状：默认 turb（screen_hint=signup）；legacy 才用旧的 prompt=login
  SENTINEL_DUMP_DIR                          调试：把每个 HTTP 响应正文与头写入该目录
  SENTINEL_LOG                               trace/debug/info/warn/error/off
  KESTREL_SMS_PROVIDER / KESTREL_SMS_API_KEY  接码供应商（smsbower/herosms/grizzly/smsactivate）与 Key（也认 SMS_API_KEY、SMSBOWER_API_KEY 等）
  SENTINEL_SMS_SERVICE / SENTINEL_SMS_COUNTRY  OpenAI 服务码（默认 dr）/ 国家：auto 自动报价轮换，或单国/逗号国家池（默认 38）
  SENTINEL_SMS_PREFERRED_PREFIXES            自动选国优先的号段前缀（默认 25,21 即 +25x/+21x；none 关闭）
  SENTINEL_SMS_MAX_PRICE / MIN_PRICE / TIMEOUT / POLL_INTERVAL  租号价格与等待策略（代码默认 180s/5s）
  SENTINEL_SMS_NUMBER_ATTEMPTS / SENTINEL_SMS_RETRY_DELAY  实际租号次数上限（代码默认 5；0=不限次数）/ 空档与传输重试间隔秒（默认 5）
  SMS_PROXY                                   接码供应商 API 代理（可选；默认直连）

示例:
  kestrel --help
  kestrel mint --file tests/fixtures/sample_challenge.json
  kestrel mint --file tests/fixtures/sample_challenge.json --so
  kestrel mint --file tests/fixtures/sample_challenge.json --so --flow email_otp_validate
  kestrel email-pool --file mails.txt --limit 3
  kestrel register -n 1
  kestrel register -n 3 --2fa --dry-run
  kestrel register -n 1 --live     # 成功后自动刷新 data/accounts.txt 与 data/accounts.csv
  kestrel export                   # 随时从数据库重新导出成品凭据（含手机成品）
  kestrel phone-bind --id 35 --probe   # 真实 Codex OAuth 探测：是否要求 add-phone（不租号）
  kestrel phone-bind --id 35           # 配好 SMS Key 后：登录→租号→短信→校验→OAuth tokens→导出

注意:
  * register 默认 dry-run：不联网、不发邮件、不写真实凭证。
  * --live 需要邮箱来源：--email-file / REG_MAIL_EMAIL_FILE（静态池）或 \
REG_MAIL_API_BASE_URL（现领邮箱 API，契约见 README）；sentinel token 由 \
src/flow/sentinel.rs 生成。
  * SO token 依赖 mint_so（src/so.rs），未就绪时 mint --so 只打印提示并 exit 0。
"#
    );
}

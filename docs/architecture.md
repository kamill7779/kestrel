# 系统架构

Kestrel 采用「默认纯协议单一 Rust 控制面二进制 + 静态 React 控制台 + 可选外挂 Headful Chromium 工作池」的轻量架构，所有业务状态持久化于单一 SQLite 数据库（WAL 模式）。

```mermaid
flowchart TB
  UI["React 19 Console (SPA)<br/>REST + SSE (/api/events)"]
  UI -->|"HTTP 127.0.0.1:8787"| CORE["kestrel (Rust / Axum Control Plane)"]

  subgraph ENGINE["Core Pipeline"]
    direction LR
    TLS["BoringSSL Transport (wreq/btls)<br/>7-Dim Fingerprint Guard + Exit Guard"]
    SIGN["Protocol Signer (Default)<br/>Embedded QuickJS + Built-in Rust VM"]
  end

  CORE --> ENGINE
  SIGN -.->|"Optional RPC :18910 (--profile browser-pool)"| BP["kestrel-browser-pool<br/>(Optional Headful Xvfb Chromium)"]
  CORE --> DB[("SQLite WAL<br/>accounts.db")]
  CORE --> MAIL["Mail Sources<br/>(Pool / Graph / IMAPS / CF Temp)"]
  CORE --> SMS["SMS Vendors<br/>(Multi-Provider Dynamic Pool)"]
```

## 1. 传输层与跨层指纹契约

- **TLS / HTTP2 还原**（`src/flow/http.rs`）：通过 `wreq` + `wreq-util`（BoringSSL）按账号持久化画像仿真 Chrome 152–157 与 Firefox 协议栈，拒绝进程内复用不同账号的 Cookie Jar 与连接池。
- **设备画像持久化**（`src/fingerprint.rs`）：为每个账号派生并固定浏览器内核、操作系统、分辨率、时区、语言与 Client Hints；动态代理带 `{country}` 时根据实测出口国家自动对齐时区和语言。
- **出口质量门禁**（`src/flow/exit_guard.rs`）：支持通过 `cloudflare.com/cdn-cgi/trace` 与 ASN 组织过滤数据中心 IP，并对连续 403/429 出口及指纹档位施加有界内存冷却。

## 2. 纯协议签名引擎与可选浏览器池

| 层级 | 模块 | 职责 |
|---|---|---|
| 默认：进程内 QuickJS 沙箱 + 内置字节码 VM | `src/js_runtime.rs` + `src/vm.rs` + `src/env.rs` | 默认零外部浏览器运行，进程内隔离内存/超时配额的 QuickJS 沙箱与纯 Rust 字节码 VM 直接承接全部 Flow 签发 |
| 可选：远端真浏览器池（`--profile browser-pool`） | `src/flow/sentinel_tiered.rs` + `browser-pool/` | 默认关闭；仅在显式设置 `KESTREL_BROWSER_URL` 时启用，按 `KESTREL_BROWSER_FLOWS` 将高敏 Flow 路由至独立 Headful Chromium，支持 fail-open 安全降级回纯协议引擎 |

`src/flow/sentinel_guard.rs` 在签发前校验 7 维跨层契约（UA、sec-ch-ua、平台、语言、时区、TLS 档位、设备 ID），在 `KESTREL_CONTRACT_STRICT=1` 时采用 fail-closed 拦截。

## 3. 核心业务流水线（`src/flow/`）

- **邮箱抽象**（`mailbox.rs`、`email.rs`、`cloudflare_temp.rs`、`smsbower_gmail.rs`）：统一封装 URL 取码、Microsoft Graph、原生 IMAPS、Cloudflare Temp Worker 动态建箱与临时 Gmail 裂变。
- **接码与 OAuth**（`sms.rs`、`codex.rs`）：统一多供应商协议，支持按实时报价与到码率动态选国、号段偏好、限流退避与 OAuth Token 交换核验。
- **账号全生命周期维护**（`rebind.rs`、`email_rebind.rs`、`health.rs`、`qualification.rs`、`recovery.rs`）：支持纯协议 2FA 轮换、邮箱换绑（含 OAuth 自动补跑闭环）、AT 测活、试用/付费资格检测与中断任务恢复。

## 4. 控制面与存储（`src/web.rs`、`src/flow/store.rs`）

- 单一 SQLite 文件存储 `accounts`、`phone_bindings`、`email_pool`、`provider_configs`、`task_runs` 与 `settings`。
- 供应商凭据支持 `env:VAR_NAME`（运行时读取环境变量，零明文落库）或 `enc:v1:...`（通过 `KESTREL_MASTER_KEY` 进行 AES-256-GCM 加密）。
- 环境变量通过 `src/env_compat.rs` 统一读取：`KESTREL_*` 优先，自动回退同名历史 `SENTINEL_*`。

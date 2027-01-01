<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
    <img alt="Kestrel" src="docs/assets/logo-light.svg" width="232" height="56" />
  </picture>

  <p><strong>高并发纯协议 Rust 自动化引擎、进程内签名沙箱与一体化运维控制台</strong></p>

  <p>
    <img alt="Version" src="https://img.shields.io/badge/version-v1.0.0-111111?style=flat-square" />
    <img alt="Rust" src="https://img.shields.io/badge/rust-1.98%2B-111111?style=flat-square&logo=rust&logoColor=white" />
    <img alt="Console" src="https://img.shields.io/badge/console-React%2019%20%2B%20Tailwind%20v4-111111?style=flat-square&logo=react&logoColor=white" />
    <img alt="Docker" src="https://img.shields.io/badge/docker-Compose%20Ready-111111?style=flat-square&logo=docker&logoColor=white" />
    <a href="https://t.me/+tjBc2O5oEMkzN2Jl"><img alt="Telegram" src="https://img.shields.io/badge/Telegram-%E4%BA%A4%E6%B5%81%E7%BE%A4-111111?style=flat-square&logo=telegram&logoColor=white" /></a>
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-111111?style=flat-square" /></a>
  </p>

  <p>
    <strong>简体中文</strong> ·
    <a href="README.en.md">English</a> ·
    <a href="docs/architecture.md">系统架构</a> ·
    <a href="docs/deployment.md">部署指南</a> ·
    <a href="CHANGELOG.md">更新日志</a> ·
    <a href="CONTRIBUTING.md">参与贡献</a> ·
    <a href="https://t.me/+tjBc2O5oEMkzN2Jl">Telegram 交流群</a>
  </p>
</div>

---

## 简介

**Kestrel** 是一套基于 Rust 构建的高并发纯协议自动化与账号全生命周期运维平台，默认零浏览器单容器运行，集成了 BoringSSL 浏览器协议栈还原、进程内 QuickJS 沙箱 + Rust 字节码 VM 签名引擎（可选外挂 Headful Chromium 工作池）、多源邮箱与接码抽象，以及纯中性黑风格的 React 19 单端口运维控制台。

### 核心能力

| 模块 | 说明 |
|---|---|
| **协议栈与跨层指纹契约** | 基于 `wreq` / `btls`（BoringSSL）还原 Chrome 152–157 与 Firefox TLS（JA3/JA4）、HTTP/2 与 Client Hints，配合 7 维跨层契约守卫（`KESTREL_CONTRACT_STRICT`）防止 UA / TLS / 地区 / 时区错配 |
| **默认纯协议签名引擎** | 默认零外部浏览器单二进制运行：内嵌 QuickJS 隔离沙箱 + 内置 Rust 字节码 VM 直接承接全部 Flow 签发；如需对特定高敏 Flow 启用真浏览器代签，可按需开启可选 `browser-pool` 扩展 |
| **加权代理池与出口治理** | 支持多条代理模板的 Nginx 平滑加权轮询（SWRR）并发调度、单条测通与故障主机自动冷却；支持 `{country}` / `{sid}` 一号一 IP、多国出口自动对齐设备画像与机房 ASN 过滤 |
| **多源邮箱与接码调度** | 统一抽象静态邮箱池（URL / Microsoft Graph / 原生 IMAPS）、Cloudflare Temp 动态邮箱与多接码供应商实时报价轮换 |
| **一体化控制台与台账** | 单端口 Axum + SSE 实时日志流 + SQLite WAL，内置总览、任务中心、账号台账（测活、资格检测、2FA/邮箱换绑、跨页批处理、导出与回收站）、接码与邮箱管理 |
| **平滑兼容升级** | 原生使用 `KESTREL_*` 环境变量前缀，同时在核心代码与 Docker Compose 中自动向后兼容历史 `SENTINEL_*` 变量与既有 SQLite 数据 |

---

## 系统架构

```mermaid
flowchart LR
  UI["React 19 Console<br/>(REST + SSE)"] -->|HTTP 127.0.0.1:8787| CORE["Kestrel Core (Rust / Axum)"]
  subgraph CORE_INT["Kestrel 内部流水线"]
    direction TB
    TLS["BoringSSL Transport<br/>7-Dim Fingerprint Guard + Exit Guard"]
    SIGN["Protocol Signer (Default)<br/>Embedded QuickJS / Built-in Rust VM"]
  end
  CORE --> CORE_INT
  SIGN -.->|Optional --profile browser-pool| BP["kestrel-browser-pool<br/>(Optional Headful Chromium :18910)"]
  CORE --> DB[("SQLite WAL<br/>accounts.db")]
  CORE --> MAIL["Mail Sources<br/>(Pool / Graph / IMAP / CF Temp)"]
  CORE --> SMS["SMS Vendors<br/>(Multi-Provider Dynamic Pricing)"]
```

详细模块设计与契约说明见 [docs/architecture.md](docs/architecture.md)。

---

## 快速开始（Docker Compose）

### 1. 准备环境变量

```bash
cp .env.example .env
chmod 600 .env
# 至少配置 KESTREL_PROXY；生产环境建议同时配置 KESTREL_CONSOLE_TOKEN 与 KESTREL_MASTER_KEY
```

### 2. 构建并启动服务（默认纯协议单容器）

```bash
docker compose up -d --build
```

> 默认仅启动轻量 `kestrel` 单容器（零真实浏览器，全部 Flow 由进程内纯协议引擎签发）。如确需启用可选 Headful Chromium 签名工作池，在 `.env` 中配置 `KESTREL_BROWSER_URL=http://kestrel-browser-pool:18910` 后执行 `docker compose --profile browser-pool up -d --build`。
>
> 若使用 GitHub Releases / GHCR 预编译镜像，可将 `docker-compose.yml` 中的 `image:` 指向 `ghcr.io/kamill7779/kestrel:latest` 并执行 `docker compose pull && docker compose up -d`。

### 3. 验证与访问控制台

```bash
curl -fsS http://127.0.0.1:8787/api/health
```

服务默认仅监听 `127.0.0.1:8787`。远程服务器部署请通过 SSH 隧道或带 HTTPS + `KESTREL_CONSOLE_TOKEN` 的反向代理访问，详见 [docs/deployment.md](docs/deployment.md)。

---

## 从源码构建

### 依赖要求
- **Rust**：1.98+（Linux 需 `build-essential cmake nasm perl clang libclang-dev pkg-config`）
- **Node.js**：22+（构建 `console/` 前端）

### Linux / macOS

```bash
make build       # 构建 console/dist 与 Rust kestrel / tls_probe 二进制
make test        # 运行全部单元测试与集成测试
./target/release/kestrel serve --host 127.0.0.1 --port 8787 --db ./data/accounts.db --static-dir ./console/dist
```

### Windows

Windows 下编译 BoringSSL 依赖 MSVC + `nasm` + Strawberry Perl + LLVM `libclang`，请使用根目录脚本（自动探测 VS2022 并处理非 ASCII 路径）：

```powershell
.\build.ps1
.\build.ps1 -Test
```

---

## 仓库结构

```text
.
├── .github/                # CI/Release 工作流与 Issue / PR 模板
├── src/                    # Rust 核心（协议引擎、指纹画像、QuickJS/VM、Axum API）
│   ├── bin/tls_probe.rs    # 独立 TLS/JA3 指纹诊断工具
│   ├── env_compat.rs       # KESTREL_* / SENTINEL_* 环境变量双兼容层
│   └── flow/               # 注册、邮箱、接码、OAuth、换绑、测活与资格检测流水线
├── console/                # React 19 + Vite + Tailwind v4 控制台前端
│   └── src/
│       ├── components/kestrel/
│       ├── features/kestrel/
│       └── lib/kestrel-api.ts
├── browser-pool/           # 可选 Headful Xvfb Chromium 签名工作池（--profile browser-pool）
├── tests/                  # Rust 集成测试与 fixtures/
├── deploy/                 # systemd 服务单元模板
├── docs/                   # 架构、部署文档与 SVG 品牌资产
├── Dockerfile              # 多阶段生产镜像
├── docker-compose.yml      # 默认纯协议单容器编排（含可选 browser-pool profile）
├── Makefile                # 统一构建、测试与容器管理入口
└── .env.example            # 环境变量参考模板
```

---

## 文档与社区

- [Telegram 交流群](https://t.me/+tjBc2O5oEMkzN2Jl)
- [系统架构说明](docs/architecture.md)
- [生产部署与升级指南](docs/deployment.md)
- [环境变量参考模板](.env.example)
- [更新日志（Changelog）](CHANGELOG.md)
- [参与贡献（Contributing）](CONTRIBUTING.md)
- [安全策略（Security Policy）](SECURITY.md)

---

## 许可协议与声明

本项目基于 [MIT License](LICENSE) 开源。请仅在合法授权与合规研究场景下使用本软件，使用者须自行承担相关合规与使用责任。

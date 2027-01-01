<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
    <img alt="Kestrel" src="docs/assets/logo-light.svg" width="232" height="56" />
  </picture>

  <p><strong>High-concurrency pure-protocol Rust automation engine, embedded signing sandbox, and operations console.</strong></p>

  <p>
    <img alt="Version" src="https://img.shields.io/badge/version-v1.0.0-111111?style=flat-square" />
    <img alt="Rust" src="https://img.shields.io/badge/rust-1.98%2B-111111?style=flat-square&logo=rust&logoColor=white" />
    <img alt="Console" src="https://img.shields.io/badge/console-React%2019%20%2B%20Tailwind%20v4-111111?style=flat-square&logo=react&logoColor=white" />
    <img alt="Docker" src="https://img.shields.io/badge/docker-Compose%20Ready-111111?style=flat-square&logo=docker&logoColor=white" />
    <a href="https://t.me/+tjBc2O5oEMkzN2Jl"><img alt="Telegram" src="https://img.shields.io/badge/Telegram-Group-111111?style=flat-square&logo=telegram&logoColor=white" /></a>
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-111111?style=flat-square" /></a>
  </p>

  <p>
    <a href="README.md">简体中文</a> ·
    <strong>English</strong> ·
    <a href="docs/architecture.md">Architecture</a> ·
    <a href="docs/deployment.md">Deployment</a> ·
    <a href="CHANGELOG.md">Changelog</a> ·
    <a href="CONTRIBUTING.md">Contributing</a> ·
    <a href="https://t.me/+tjBc2O5oEMkzN2Jl">Telegram Group</a>
  </p>
</div>

---

## Overview

**Kestrel** is a Rust-based pure-protocol automation and account lifecycle management platform that runs by default as a single zero-browser container, combining native BoringSSL browser emulation, an embedded QuickJS sandbox + built-in Rust bytecode VM signing engine (with an optional Headful Chromium pool), pluggable mailbox & SMS adapters, and an integrated neutral-dark React 19 operations console.

### Key Capabilities

| Area | Highlights |
|---|---|
| **TLS & 7-Dim Fingerprint Guard** | Native `wreq` / `btls` (BoringSSL) emulation for Chrome 152–157 & Firefox (JA3/JA4, HTTP/2, Client Hints) with fail-closed cross-layer consistency enforcement (`KESTREL_CONTRACT_STRICT`) |
| **Pure-Protocol Signing by Default** | Runs zero-browser out of the box via embedded QuickJS isolated sandbox + zero-dependency Rust bytecode VM; an optional Headful Chromium worker pool can still be enabled on demand via `--profile browser-pool` |
| **Weighted Proxy Pool & Egress Governance** | Multi-template smooth weighted round-robin (SWRR) concurrency dispatch with per-node health probing and host cooldowns, plus `{sid}` / `{country}` geo-aligned sticky exits and datacenter ASN filtering |
| **Pluggable Mail & SMS** | Unified adapters for SQLite static pools (URL / Microsoft Graph / native IMAPS), Cloudflare Temp Email Workers, and multi-provider dynamic SMS pricing |
| **Integrated Console** | Single-port Axum control plane + live SSE log stream + SQLite WAL covering Overview, Task Runner, Account Ledger (health checks, qualification probes, 2FA/email rebind, bulk export, trash), SMS & Email management |
| **Backward Compatibility** | Standard `KESTREL_*` environment prefix with automatic fallback to legacy `SENTINEL_*` variables and existing SQLite databases |

---

## Architecture

```mermaid
flowchart LR
  UI["React 19 Console<br/>(REST + SSE)"] -->|HTTP 127.0.0.1:8787| CORE["Kestrel Core (Rust / Axum)"]
  subgraph CORE_INT["Kestrel Pipeline"]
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

---

## Quick Start (Docker Compose)

```bash
cp .env.example .env
chmod 600 .env
# Configure KESTREL_PROXY, and set KESTREL_CONSOLE_TOKEN / KESTREL_MASTER_KEY for production

docker compose up -d --build
curl -fsS http://127.0.0.1:8787/api/health
```

By default, Docker Compose starts only the single pure-protocol `kestrel` container (zero external browsers). To optionally route high-sensitivity flows to the Headful Chromium worker pool, set `KESTREL_BROWSER_URL=http://kestrel-browser-pool:18910` in `.env` and run `docker compose --profile browser-pool up -d --build`.

The control plane binds to `127.0.0.1:8787` by default. Access it remotely via an SSH tunnel or an HTTPS reverse proxy with `KESTREL_CONSOLE_TOKEN` enabled. See [docs/deployment.md](docs/deployment.md) for details.

---

## Build from Source

### Prerequisites
- **Rust 1.98+** (Linux requires `build-essential cmake nasm perl clang libclang-dev pkg-config`)
- **Node.js 22+** (for `console/`)

### Linux / macOS

```bash
make build
make test
./target/release/kestrel serve --host 127.0.0.1 --port 8787 --db ./data/accounts.db --static-dir ./console/dist
```

### Windows

Use the provided PowerShell build helper (auto-detects VS2022 MSVC, LLVM `libclang`, and handles non-ASCII paths for `nasm`):

```powershell
.\build.ps1
.\build.ps1 -Test
```

---

## Documentation & Community

- [Telegram Group](https://t.me/+tjBc2O5oEMkzN2Jl)
- [Architecture Guide](docs/architecture.md)
- [Deployment & Upgrade Guide](docs/deployment.md)
- [Environment Reference](.env.example)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

---

## License & Disclaimer

Licensed under the [MIT License](LICENSE). Intended solely for authorized testing, automation research, and compliant workflows; users are solely responsible for compliance with applicable laws and terms of service.

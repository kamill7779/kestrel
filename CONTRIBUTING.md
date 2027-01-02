# 参与贡献（Contributing to Kestrel）

欢迎提交 Issue 与 Pull Request！为保证代码库清晰、安全且易于维护，请遵循以下约定。

## 开发环境准备

- **Rust**：1.98+（Linux 需安装 `build-essential cmake nasm perl clang libclang-dev pkg-config`；Windows 使用根目录 `.\build.ps1`）
- **Node.js**：22+（用于构建 `console/` 前端与检查 `browser-pool/`）
- **Docker**（可选）：用于一键联调 `kestrel` + `kestrel-browser-pool`

### 常用开发命令

```bash
# 查看所有快捷命令
make help

# 构建前端控制台
make build-console

# 编译 Rust 发行版并运行全量测试
make build-rust
make test

# 启动本地开发前端（代理到 127.0.0.1:8787 后端）
make dev-console
```

## 扩展指南

- **新增接码供应商**：在 `src/flow/sms.rs` 实现 `SmsVendor` trait，并在 `src/flow/registry.rs` 注册动态配置字段描述符，控制台表单将自动渲染。
- **新增邮箱来源**：参考 `src/flow/mailbox.rs`、`src/flow/imap.rs` 与 `src/flow/cloudflare_temp.rs` 的统一取码契约。
- **新增环境变量**：必须通过 `crate::env_compat` 读取（前缀 `KESTREL_*`），并同步更新 `.env.example` 与 `docker-compose.yml`。

## 分支模型与提交 / PR 规范

- **分支工作流（Develop-First）**：
  - `main`：稳定发布分支，受 GitHub Ruleset 保护（禁止直接推送、强制全部 CI 通过，且仅允许从 `develop` / `release/*` / `hotfix/*` 发起 PR 合并）。
  - `develop`：日常集成分支，所有功能开发与缺陷修复先基于 `develop` 拉出特性分支（如 `feat/*`、`fix/*`），向 `develop` 提交 PR 并通过全量 CI。
  - 验证通过后，由维护者发起 `develop -> main` 的 PR 合并，再打 `vX.Y.Z` Tag 触发正式发布。
- Commit Message 遵循 [Conventional Commits](https://www.conventionalcommits.org/)（如 `feat(console): ...`、`fix(flow): ...`、`docs: ...`）。
- 参与社区讨论与协作请遵守 [行为准则（Code of Conduct）](CODE_OF_CONDUCT.md)。
- 提交前务必确认：
  1. `cargo test --release --features js-runtime` 全部通过且无新增编译警告；
  2. `cd console && npm run build` 零报错通过；
  3. **严禁提交任何 `.env`、SQLite `.db`、代理密码、API Key、真实邮箱或个人域名**。

## 版本号与发布流程（Release & Versioning）

本项目遵循 [Semantic Versioning 2.0](https://semver.org/)（`MAJOR.MINOR.PATCH`）：

1. 同步更新以下三处版本号（保持完全一致）：
   - `Cargo.toml` 中的 `package.version`（Rust 后端与 CLI `--version` 的单一版本源）
   - `console/package.json` 中的 `version`
   - `CHANGELOG.md`：将 `## [Unreleased]` 下的变更归档至新的 `## [X.Y.Z] - YYYY-MM-DD` 节
2. 运行全量构建与测试验证（`make build && make test`）后提交版本变更（如 `chore(release): bump version to v1.1.0`）。
3. 推送对应格式的 Git Tag 触发 `.github/workflows/release.yml` 自动构建 GHCR 镜像、Linux 发行包与 GitHub Release：
   ```bash
   git tag -a v1.1.0 -m "Release v1.1.0"
   git push origin main --tags
   ```
   Release 流水线会自动注入 `KESTREL_REPO` 与 `KESTREL_GIT_SHA` 编译元信息，并按 `.github/release.yml` 分类生成 Release Notes。

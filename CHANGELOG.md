# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 规范与 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [1.0.0] - 2027-01-01

### Added
- **全新品牌与发行结构**：正式命名为 **Kestrel**，统一 Rust crate、二进制 `kestrel`、默认纯协议单容器 Docker Compose 编排（可选 `--profile browser-pool`）及前端控制台品牌与 Hover Strike 矢量 Logo。
- **环境变量双兼容层**：新增 `src/env_compat.rs`，所有配置优先读取 `KESTREL_*`，并自动向后兼容历史 `SENTINEL_*` 变量与 `env:` 密钥引用。
- **纯中性黑夜间控制台**：对齐 `shadcn/ui` 零色度暗黑阶梯，重构总览、任务中心、账号台账、接码与订单、邮箱池、系统配置等全站交互、二次确认防呆与无障碍支持。
- **任务级出口国家库配置**：支持在任务中心与邮箱池发起注册/分裂时按单次任务覆写出口国家库（跟随全局 / 指定单国 / 多国随机 + 快捷预设 + 自定义 ISO 国码），母号、重试、裂变与受控重试全链路一致生效，历史任务支持国家库回显。
- **版本号元信息与更新检查提示**：新增 `src/version.rs` 与 `GET /api/version`，支持编译期注入仓库与 Git Commit SHA、SemVer 2.0 比较、GitHub Release / Tags 降级检测与 6 小时缓存；控制台侧边栏、顶栏与系统配置页提供克制的版本展示与更新弹窗。
- **三层分级签名引擎**：内置远端常驻 Headful Chromium 工作池、QuickJS 隔离沙箱（`js-runtime`）与内置字节码 VM 自动兜底，配合 7 维跨层指纹契约与出口 IP 质量门禁。
- **多源邮箱与标准接码协议**：内置 SMSBower、HeroSMS、GrizzlySMS、SMS-Activate 四家标准 `handler_api.php` 供应商并统一支持 `getPrices` 自动报价轮换；邮箱层支持静态池（URL / Graph / 原生 IMAPS）、Cloudflare Temp 与 SMSBower Gmail。
- **开源工程基建**：补齐 GitHub Actions CI/Release 工作流、`.github/release.yml` 自动分类、Issue/PR 模板、`CODE_OF_CONDUCT.md`、`SECURITY.md`、`Makefile`、MIT `LICENSE`、架构与生产部署文档及 Telegram 社区群入口。

### Changed
- **账号台账信息架构精简**：顶层视图精简为 4 个一级标签（全部 / 资格号 / 已出库 / 回收站），将「Plus 账号 / 转正 Plus」与「已完成 OAuth」统一并入筛选能力与顶部可移除筛选芯片栏，兼容旧路由参数。
- **批量导入弹窗交互加固**：邮箱池与账号台账导入弹窗升级为固定顶栏/底栏 + 独立滚动主体 + 固定高度内部滚动输入区，彻底避免粘贴大量长文本时撑爆弹窗或裁切提交按钮。

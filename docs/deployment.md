# 生产部署与升级指南

## 1. Docker Compose 部署（推荐）

`docker-compose.yml` 默认以**单容器纯协议模式（零外部浏览器）**运行：
- `kestrel`（默认启用）：主服务、进程内纯协议签名引擎（QuickJS + Rust VM）与内置 React 控制台，默认绑定宿主机 `127.0.0.1:8787`。
- `kestrel-browser-pool`（可选，位于 `profiles: ["browser-pool"]`）：仅在需要高敏 Flow 走 Headful Xvfb Chromium 代签时按需启用，绑定 `127.0.0.1:18910`。

### 首次启动（默认纯协议单容器）

```bash
cp .env.example .env
chmod 600 .env
# 编辑 .env，至少配置 KESTREL_PROXY；生产环境强烈建议同时配置 KESTREL_CONSOLE_TOKEN 与 KESTREL_MASTER_KEY

mkdir -p data logs
docker compose up -d --build
```

### 按需启用可选浏览器签名池

若需要将高敏 Flow 路由到外部 Headful Chromium 工作池，在 `.env` 中取消注释 `KESTREL_BROWSER_URL=http://kestrel-browser-pool:18910` 后执行：

```bash
docker compose --profile browser-pool up -d --build
```

### 检查运行状态

```bash
docker compose ps
curl -fsS http://127.0.0.1:8787/api/health
```

---

## 2. 安全访问控制台

控制台默认仅监听回环地址 `127.0.0.1:8787`，请勿直接对外暴露 8787 端口。推荐两种方式访问：

### 方式 A：SSH 本地端口转发（推荐）

```bash
ssh -N -L 127.0.0.1:7878:127.0.0.1:8787 \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 \
  -o ServerAliveCountMax=3 \
  your-server
```

随后在本地浏览器打开 `http://127.0.0.1:7878`。

### 方式 B：反向代理 + 访问令牌

1. 在 `.env` 中设置强随机 `KESTREL_CONSOLE_TOKEN` 并重启容器。
2. 通过 Nginx / Caddy 提供 HTTPS，转发到 `http://127.0.0.1:8787`（需透传 SSE，关闭 `proxy_buffering`）。
3. 首次进入控制台在「系统配置 → 安全与存储」中填入令牌并点击「应用并重连」。

---

## 3. Linux 裸机 systemd 部署

若不使用 Docker，可参考 [deploy/kestrel.service](../deploy/kestrel.service)：

```bash
sudo mkdir -p /opt/kestrel/data /opt/kestrel/console
sudo cp target/release/kestrel /opt/kestrel/kestrel
sudo cp -r console/dist /opt/kestrel/console/dist
sudo cp .env.example /opt/kestrel/.env && sudo chmod 600 /opt/kestrel/.env
sudo cp deploy/kestrel.service /etc/systemd/system/kestrel.service
sudo systemctl daemon-reload
sudo systemctl enable --now kestrel
```

---

## 4. 从历史 `sentinel-rs` 平滑升级

Kestrel 1.0 保持对历史配置与数据库的完全向后兼容：

1. **环境变量免立即迁移**：所有 `KESTREL_*` 变量在未设置或为空时自动回退读取同名 `SENTINEL_*` 变量；供应商配置中的 `env:SENTINEL_*` 密钥引用同样支持双向回退解析。
2. **数据库零迁移**：沿用原有 `./data/accounts.db`（或默认 `data/sentinel-rs.db` 自动回退），无破坏性 Schema 变更。
3. **Docker Compose 容器名与纯协议切换**：服务名已升级为 `kestrel`，且默认改为单容器纯协议模式（不再拉起浏览器池）。首次升级前请先确认无运行中任务，停止旧容器后再拉起新编排：

```bash
docker rm -f sentinel-rs sentinel-browser-pool kestrel-browser-pool 2>/dev/null || true
docker compose up -d --build
```

4. **更新前端静态挂载**：若使用宿主机 `./console/dist:/app/console/dist:ro` 挂载，请在原地使用 `rsync -a --delete` 更新目录内容，避免替换目录 inode 导致只读挂载失效。

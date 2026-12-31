.PHONY: help build build-rust build-console test lint dev-console docker-build docker-up docker-down clean

help: ## 显示可用命令
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: build-console build-rust ## 全量构建前端控制台与 Rust 主程序

build-console: ## 构建 React 前端控制台 (console/dist)
	cd console && npm ci --no-audit --no-fund && npm run build

build-rust: ## 构建 Rust 发行版二进制 (kestrel + tls_probe)
	cargo build --release --features js-runtime --bin kestrel --bin tls_probe

test: ## 运行全部 Rust 单元与集成测试
	cargo test --release --features js-runtime

lint: ## 检查前端构建与浏览器池语法
	cd console && npm run build
	node --check browser-pool/server.js

dev-console: ## 启动前端 Vite 开发服务器
	cd console && npm run dev

docker-build: ## 构建默认纯协议 Kestrel Docker 镜像
	docker compose build

docker-up: ## 启动默认纯协议单容器服务（零浏览器）
	docker compose up -d --build

docker-up-browser-pool: ## 按需启用含可选 Headful Chromium 签名池的混合编排
	docker compose --profile browser-pool up -d --build

docker-down: ## 停止 Docker Compose 服务栈（含可选浏览器池）
	docker compose --profile browser-pool down

clean: ## 清理本地构建产物（不删除 data/ 与 .env）
	rm -rf target console/dist

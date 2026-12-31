# syntax=docker/dockerfile:1.7
# Kestrel 生产镜像（Rust + 内嵌 QuickJS 隔离沙箱 + React 控制台）

FROM rust:1-bookworm AS rust-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential cmake nasm perl clang libclang-dev pkg-config ca-certificates git && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests ./tests

ARG KESTREL_REPO=""
ARG KESTREL_GIT_SHA=""
ENV KESTREL_REPO=${KESTREL_REPO} \
    KESTREL_GIT_SHA=${KESTREL_GIT_SHA}

# 默认特性已启用 js-runtime；显式传 --features js-runtime 确保双保险
RUN cargo build --release --features js-runtime --bin kestrel

FROM node:22-bookworm-slim AS web-builder
WORKDIR /web
COPY console ./console
RUN if [ -f /web/console/dist/index.html ]; then \
      echo "Reusing prebuilt console/dist"; \
    elif [ -f /web/console/package.json ]; then \
      cd /web/console && npm ci --no-audit --no-fund && npm run build; \
    else \
      mkdir -p /web/console/dist; \
    fi

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl libstdc++6 tzdata && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=rust-builder /src/target/release/kestrel /usr/local/bin/kestrel
COPY --from=web-builder /web/console/dist /app/console/dist

RUN mkdir -p /app/data /app/logs

# ── 默认纯协议抗风控与运行时配置（可通过 docker-compose / .env 覆写，兼容 SENTINEL_*）──
ENV KESTREL_ENGINE=auto \
    KESTREL_CONTRACT_STRICT=1 \
    KESTREL_TIERED_FAIL_OPEN=1 \
    KESTREL_T_MIN_WARN_LEN=512 \
    KESTREL_SO_MIN_WARN_LEN=200 \
    KESTREL_FP_GEO_PROBE=1 \
    KESTREL_LIVE_REGISTER=1 \
    KESTREL_LOG=info \
    KESTREL_DB_PATH=/app/data/accounts.db

EXPOSE 8787

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8787/api/health >/dev/null || exit 1

ENTRYPOINT ["kestrel"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8787", "--allow-remote", "--db", "/app/data/accounts.db", "--static-dir", "/app/console/dist"]

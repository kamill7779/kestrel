# Headful Xvfb Chromium 常驻 Sentinel 签名工作池镜像
# 支持两种构建模式：
# 1) 默认独立构建：node:22-bookworm-slim 安装 chromium + xvfb + puppeteer-core；
# 2) 极速复用构建：--build-arg BASE_IMAGE=ghcr.io/kamill7779/team-opener-solver:latest（已含 Chromium 156 + Xvfb + puppeteer-core）
ARG BASE_IMAGE=node:22-bookworm-slim
FROM ${BASE_IMAGE}

WORKDIR /app

# 若底层镜像尚未预装 chromium / xvfb，则自动安装；若已有则零耗时跳过
RUN if ! command -v chromium >/dev/null 2>&1 || ! command -v Xvfb >/dev/null 2>&1; then \
      apt-get update && apt-get install -y --no-install-recommends \
        chromium xvfb curl ca-certificates fonts-liberation \
        libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
        libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 \
        libgbm1 libasound2 && \
      rm -rf /var/lib/apt/lists/*; \
    fi

COPY package.json ./
RUN if [ ! -d /app/node_modules/puppeteer-core ]; then \
      npm install --omit=dev --no-audit --no-fund; \
    fi

COPY server.js ./

ENV HOST=0.0.0.0 \
    PORT=18910 \
    HEADLESS=false \
    CHROME_PATH=/usr/bin/chromium \
    MAX_CONCURRENCY=32 \
    BROWSER_INSTANCES=4 \
    MAX_QUEUE=32 \
    TOKEN_TIMEOUT_MS=25000 \
    DISPLAY=:99

EXPOSE 18910

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||18910)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["sh", "-c", "rm -f /tmp/.X99-lock && Xvfb :99 -screen 0 1920x1080x24 -nolisten tcp -ac & export DISPLAY=:99; sleep 1; exec node /app/server.js"]

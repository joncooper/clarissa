# clarissa daemon. Runs the Agent SDK under bun; auth comes from
# CLAUDE_CODE_OAUTH_TOKEN (see docs/SETUP.md — `claude setup-token`).
FROM oven/bun:1-slim

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

COPY src ./src

ENV NODE_ENV=production
ENV STATE_DIR=/data

USER bun
CMD ["bun", "src/main.ts"]

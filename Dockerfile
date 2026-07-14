# clarissa daemon. Runs the Agent SDK under bun; auth comes from
# CLAUDE_CODE_OAUTH_TOKEN (see docs/SETUP.md — `claude setup-token`).
# Keep the credential-bearing daemon on the repository's reviewed Bun release.
# Update the tag and multi-platform manifest digest together.
FROM oven/bun:1.3.2-slim@sha256:5f8d4f7d804311e9dfa3cdaa623ab1d5e9025419dd6531252492b4397be6476c

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

COPY src ./src

ENV NODE_ENV=production
ENV STATE_DIR=/data

USER bun
CMD ["bun", "src/main.ts"]

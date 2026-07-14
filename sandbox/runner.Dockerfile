FROM oven/bun:1.3.2-slim@sha256:5f8d4f7d804311e9dfa3cdaa623ab1d5e9025419dd6531252492b4397be6476c

WORKDIR /opt/clarissa-runner

COPY --chown=65532:65532 guest/sandbox_runner ./guest/sandbox_runner

ENV HOME=/nonexistent \
    NODE_ENV=production \
    NO_COLOR=1

USER 65532:65532

STOPSIGNAL SIGTERM
ENTRYPOINT ["bun", "run", "guest/sandbox_runner/main.ts"]

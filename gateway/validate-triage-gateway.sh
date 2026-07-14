#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG="$ROOT/gateway/triage-config.yaml"
POLICY="$ROOT/gateway/triage-relay-policy.example.yaml"
COMPOSE="$ROOT/compose.triage-gateway.yaml"
IMAGE="ghcr.io/agentgateway/agentgateway:v1.3.1@sha256:c3ce7b75da90fef70239befcc1c3adc05152d7b9dd21fcb8351178026a2c4381"
DUMMY_KEY="validation-only-not-a-provider-key"

require_literal() {
  literal=$1
  file=$2
  if ! grep -Fq -- "$literal" "$file"; then
    echo "missing required text in $file: $literal" >&2
    exit 1
  fi
}

for file in "$CONFIG" "$POLICY" "$COMPOSE"; do
  if [ ! -f "$file" ]; then
    echo "missing required file: $file" >&2
    exit 1
  fi
done

# Guard the properties that make this listener narrow and secret-segregated.
require_literal 'name: "claude-haiku-4-5"' "$CONFIG"
require_literal 'model: "claude-haiku-4-5"' "$CONFIG"
require_literal 'apiKey: "$ANTHROPIC_API_KEY"' "$CONFIG"
require_literal 'TRIAGE_ANTHROPIC_API_KEY' "$COMPOSE"
require_literal 'internal: true' "$COMPOSE"
require_literal 'exactPath: /v1/messages' "$POLICY"
require_literal 'exactPath: /v1/messages/count_tokens' "$POLICY"
require_literal 'eventSinkUnavailable: deny' "$POLICY"
require_literal 'onMatch: tripAndRevoke' "$POLICY"

if grep -Eq "name:[[:space:]]*['\"]?\\*['\"]?" "$CONFIG"; then
  echo "wildcard model match is forbidden in $CONFIG" >&2
  exit 1
fi

if grep -Eq 'sk-ant-[[:alnum:]_-]+' "$CONFIG" "$POLICY" "$COMPOSE"; then
  echo "a value resembling an Anthropic credential was found" >&2
  exit 1
fi

if grep -Eq '^[[:space:]]*ports:' "$COMPOSE"; then
  echo "triage-agentgateway must not publish a host port" >&2
  exit 1
fi

command -v docker >/dev/null 2>&1 || {
  echo "docker is required for pinned-schema validation" >&2
  exit 1
}

# Parse with the exact runtime and with networking disabled. --validate-only
# performs no provider call; the dummy value exists only to expand the config.
docker run --rm --network none \
  -e ANTHROPIC_API_KEY="$DUMMY_KEY" \
  -v "$CONFIG:/config.yaml:ro" \
  "$IMAGE" -f /config.yaml --validate-only

# Compose interpolation is checked separately. --quiet avoids printing the
# dummy environment value into logs.
TRIAGE_ANTHROPIC_API_KEY="$DUMMY_KEY" \
  docker compose -f "$COMPOSE" --profile triage-gateway config --quiet

echo "triage gateway configuration is valid"

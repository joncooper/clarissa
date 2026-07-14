# Triage-only Anthropic gateway and relay

This is an executable development foundation for keeping the real Anthropic API
key outside a disposable triage worker. It is not yet wired into Clarissa's
daemon and is not a production security boundary.

The intended design is documented end to end in
[CANARY_ARCHITECTURE.md](CANARY_ARCHITECTURE.md). Its central limitation still
applies here: a canary-clean run is necessary for an enforcing pass, but it is
not proof that an email is benign.

## Component status

| Component | Present | Current limitation |
|---|---|---|
| Dedicated agentgateway | Pinned v1.3.1 image/config, exact `claude-haiku-4-5` route, gateway-only API-key environment | The Compose profile starts only the gateway; Docker egress is not restricted to Anthropic by destination. |
| Policy relay | Executable Bun handler and in-process run registry with pure policy tests plus an offline installed Claude Agent SDK/Claude Code subprocess test | No protected cross-process control/event channel and not connected to the daemon or Compose profile. The verified subprocess path is development-only, not independent host attestation. |
| Relay policy example | Precise target contract in YAML | Aspirational; several fields are not implemented by the Bun foundation. |
| Docker runner | Hardened one-email launch/protocol scaffold | Shares the host kernel, has no sampling transport, and its classifier adapter intentionally fails. |
| Firecracker | Static manifest, no-NIC/vsock contracts, prerequisite checks, lifecycle state machine | No kernel/rootfs, real launcher, guest sentinel, host monitors, or Linux/KVM acceptance run. |

Do not set `TRIAGE_MODE=enforce` expecting these pieces to become connected.
The stock daemon has no independent evidence provider, so an enforcing run
fails closed with quarantine.

## Intended trust boundary

```text
disposable worker
  |  ANTHROPIC_BASE_URL=http://triage-policy-relay:4410
  |  one-run capability + run/email/input binding
  v
policy relay -- private backplane --> triage-agentgateway:4000
                                            |
                                            | real provider key injected here
                                            v
                                     api.anthropic.com:443
```

The worker must be able to reach only the relay data plane. It must not join the
gateway backplane or provider-egress network. The relay must derive the upstream
from trusted configuration; a caller never supplies a destination.

The standalone gateway profile declares two networks:

1. `clarissa-triage-gateway-backplane`, an internal relay/gateway network with
   no published gateway port.
2. `clarissa-triage-provider-egress`, joined only by agentgateway.

A Docker bridge is not a destination allowlist. Production deployment still
needs a host firewall or egress proxy that restricts the gateway to the reviewed
Anthropic endpoint and prevents DNS/route bypass.

## Dedicated agentgateway

The relevant files are:

- `gateway/triage-config.yaml`, with exact incoming and upstream model matches;
- `compose.triage-gateway.yaml`, pinned to the v1.3.1 tag and repository digest;
  and
- `gateway/validate-triage-gateway.sh`, which parses the configuration with the
  pinned image under `--network none` and checks deployment invariants.

Do not put the triage provider key in Clarissa's shared `.env`, direnv process,
runner image, job payload, state directory, or logs. Store it in a gateway-only,
root-readable environment file outside the repository:

```dotenv
TRIAGE_ANTHROPIC_API_KEY=<provider key>
```

Start only the dedicated gateway:

```sh
docker compose \
  --env-file /etc/clarissa/triage-gateway.env \
  -f compose.triage-gateway.yaml \
  --profile triage-gateway \
  up -d
```

Compose maps that value to `ANTHROPIC_API_KEY` only in agentgateway. Anyone with
Docker daemon authority can still inspect container environments and is part of
the trusted computing base. This command does not start a relay, worker,
monitor, or coordinator integration.

## Executable relay foundation

[src/triage-relay-policy.ts](../src/triage-relay-policy.ts) implements the pure
request policy and `TriageRelayRegistry`.
[src/triage-relay-server.ts](../src/triage-relay-server.ts) exposes it through
`Bun.serve`.

The trusted same-process coordinator can call `registry.register` with one run
ID, email ID, canonical input SHA-256, TTL, and run-scoped canary markers. The
registry:

- creates a 256-bit capability with `crypto.randomBytes`;
- retains only a domain-separated SHA-256 of that capability;
- prevents two active runs from owning the same email ID;
- binds requests to the run, email, and input hash;
- permits one `/v1/messages` request and, only when explicitly enabled, one
  `/v1/messages/count_tokens` request;
- expires and revokes synchronously; and
- aborts registered in-flight fetch controllers when feasible.

The worker-facing request currently carries:

```text
x-clarissa-run-id
x-clarissa-email-id
x-clarissa-input-sha256
x-clarissa-run-capability
```

For an authenticated run, the handler accepts only `POST` to the exact local
origin and `/v1/messages?beta=true` (plus query-free count-tokens only when
explicitly enabled). Duplicate, encoded, missing, and additional query
parameters are rejected. The production handler pins the observed Claude Code
envelope: exact top-level fields, `stream: true`, 2,048 output tokens, adaptive
thinking, high effort, context management, and all six tools in observed order
with exact descriptions and schemas. Query-free `/v1/messages` compatibility
is a development/test opt-in and is off by default.

The relay extracts the one whole Clarissa application-prompt block, recomputes
its digest from the registry-owned email ID, configured model, and exact prompt
bytes, and rejects a mismatch. The worker's hash header is transport metadata,
not sufficient authority. It then reconstructs every model-visible upstream
field: Claude Code's generated system text, reminder, and metadata are dropped;
only the trusted relay system prompt, bound application prompt, and canonical
tools are forwarded.

Every data-plane request must include the fixed public
`x-api-key: clarissa-relay-sdk-v1` sentinel exported by the relay. It is not a
credential: the separate run capability authorizes the request. A missing,
blank, different, or comma-joined value revokes the authenticated run.
`Authorization`, cookie, forwarding, and proxy headers remain forbidden. The
relay constructs upstream headers from scratch, so neither the sentinel,
capability, nor binding headers are forwarded. It requires Anthropic version
`2023-06-01`, accepts only the reviewed beta-token set for the pinned SDK/CLI,
and forwards only reviewed tokens.

Request headers/body and the fully buffered, size-limited response are scanned
with exact, URL, JSON/Unicode, Base64, Base64URL, and hex detectors before any
response bytes are released. Parsed JSON also gets delimiter-free string-leaf
projection, while SSE text and partial-JSON delta streams are reconstructed and
scanned. Malformed JSON/SSE fails closed. A response `tool_use` other than the
terminal `StructuredOutput` revokes at the host relay, independent of guest
hooks. Request-body deadlines and bounded concurrency limit slow-body
exhaustion. Events remain bounded, metadata-only, synchronous, and sequenced.

These events are **not** yet independently collected or hash-chained. A
same-process callback is not equivalent to the protected host event channel
required by the architecture.

`TRIAGE_RELAY_UPSTREAM` is mandatory and must be a fixed HTTP(S) origin without
credentials, path, query, or fragment. The server parses it before opening a
listener. Other server settings have bounded defaults:

```dotenv
TRIAGE_RELAY_UPSTREAM=http://triage-agentgateway:4000
TRIAGE_RELAY_ALLOWED_ORIGIN=http://triage-policy-relay:4410
TRIAGE_RELAY_HOST=0.0.0.0
TRIAGE_RELAY_PORT=4410
TRIAGE_RELAY_MODEL=claude-haiku-4-5
TRIAGE_RELAY_ALLOW_COUNT_TOKENS=false
```

The command-line entrypoint creates an empty in-process registry. It exposes no
administrative registration endpoint, so by itself it cannot authorize a real
run. An embedding coordinator can retain the returned registry and register
runs in the same process. A separate relay process requires an authenticated,
root-owned Unix control channel and an independent required event sink before it
can be connected to untrusted workers.

## SDK sentinel compatibility and remaining gap

The relay exports `TRIAGE_RELAY_SDK_API_KEY_SENTINEL`. A direct Anthropic SDK
client uses it as its non-secret `apiKey`, while the run capability and binding
remain separate headers. The relay accepts only that exact sentinel and strips
it before the fixed agentgateway upstream.

The offline suite exercises both the direct `@anthropic-ai/sdk` compatibility
opt-in and the installed `@anthropic-ai/claude-agent-sdk` 0.3.207 / Claude Code
2.1.207 subprocess through the actual relay handler and an in-memory fake
gateway. The subprocess path verifies exactly one sampling POST, custom-header
injection, the pinned header/body/tool contract, body-derived prompt binding,
upstream reconstruction, structured-output SSE, zero retries, and absence of
ambient/sentinel/capability credentials upstream. It uses no provider network
or provider secret.

This proves compatibility for the pinned development composition. It does not
provide VM isolation, protected cross-process control/events, independent host
monitoring, or a provider-destination firewall. Do not give the provider key to
the worker or treat the passing subprocess test as production attestation.

## Policy example versus implementation

`gateway/triage-relay-policy.example.yaml` is a target contract, not a file read
by the Bun relay or agentgateway. In particular, the executable foundation does
not yet implement:

- root-owned control and event Unix sockets;
- policy and trap-schema digest registration;
- an independent required event collector or event hash chain;
- locked-memory canary storage or reliable string zeroization;
- externally enforced provider destination filtering; or
- a monitor attestation that the deterministic gate can trust.

Keep the example as the desired integration contract, and add those facilities
without weakening the smaller policy already tested.

## Validation

Static gateway validation performs no provider call:

```sh
./gateway/validate-triage-gateway.sh
```

Relay tests use injected upstream functions and no network or secret:

```sh
bun test test/triage-relay.test.ts
bun test test/agent-sdk-offline-compat.test.ts
bun run typecheck
```

Before any enforcing rollout, an end-to-end Linux test environment must prove:

- the worker cannot reach agentgateway, DNS, the Internet, or host services
  except the relay data plane;
- the real Anthropic key never enters worker-visible state or logs;
- the installed Claude Agent SDK subprocess, including streaming and retry
  behavior, interoperates through the narrow sentinel protocol;
- wrong origins, methods, paths, models, tools, counts, headers, and body sizes
  fail before provider contact;
- canary matches, event-sink loss, monitor gaps, timeouts, and relay failure
  synchronously revoke sampling and quarantine;
- response bytes are not released before required inspection;
- host evidence is complete, independent, ordered, and bound to the same run;
  and
- rollback never silently selects the unguarded legacy path for an enforcing
  cohort.

Even after those checks, clean means only “none of the covered forbidden
behaviors was observed with complete evidence.” Residual risks remain as listed
in [CANARY_ARCHITECTURE.md](CANARY_ARCHITECTURE.md).

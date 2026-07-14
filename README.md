# clarissa

A personal email triage and research agent that lives in Slack and runs on your
own machine. It reads Gmail with a read-only OAuth grant, keeps a durable history
cursor and work queue, gives each newly discovered message its own fresh triage
run, and posts interesting results to an operator-controlled Slack channel.

Discovery is account-wide by default. `GMAIL_LABEL` is an optional narrowing
filter for installations that want to watch only one label.

The normal local path uses Claude Code through the
[Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk) and your existing
Claude login. Slack uses Socket Mode, so Clarissa needs outbound connections but
no public webhook endpoint.

## How it works

```text
poll:      Gmail profile + history cursor -> atomic SQLite enqueue/cursor update
           -> recoverable queue lease -> one email / fresh triage session
           -> strict bounded verdict -> legacy, shadow, or enforcing gate
           -> interesting and eligible? -> idempotent Slack notification

feedback:  👍 = more like this; 👎 = fewer like this
           -> validated, hash-bound proposal; local review applies taste.md

research:  👀/🔎 on a notification starts a default research assignment
           reply in its thread to ask a specific question or resume research
           -> search · read_page · quick_answer (optional)
           -> progress and tool actions remain visible in the thread
```

Thumb reactions only tune taste; they do not start research. Eyes/magnifier
reactions and thread replies start research; replies do not rewrite taste. Only
Slack member IDs in `SLACK_OPERATOR_USER_IDS` may do either or approve tools.

Research has no Agent SDK built-in web tools. Every provider-bound `search`,
`read_page`, and optional `quick_answer` call asks an operator for approval.
`read_page` also accepts only an exact URL previously returned by those tools
or present in the email. Every provider-bound call is approved separately;
approval of one query or page never authorizes a later call. Gateway MCP calls
are individually gated as well.

For an enforce-mode passed message, research first re-hashes the exact triage
projection and compares it with the authoritative run. The research agent gets
only that projection (ID, sender, subject, date, and the bounded 4,000-character
body projection) in a fresh session; URL provenance is seeded from that body
only. Attachments, other MIME parts, and content beyond the projection are out
of downstream scope. Research that needs those inputs requires its own sandbox,
not expansion of this gate pass.

“Interesting” is defined by [state/taste.md](state/taste.md). Decisions,
feedback, research activity, and tool approvals are recorded under the state
directory for later evaluation. A feedback model never writes policy directly:
it stages a candidate under `state/taste-proposals`. Review the file, then run
`bun run taste:apply -- <proposal-id>`; stale or altered proposals are rejected
and the prior profile is backed up.

## Triage rollout modes

Every mode processes one canonical email in a fresh runner invocation. The
mode changes which result has authority:

| Mode | Behavior |
|---|---|
| `legacy` | The local one-email classifier is authoritative. It has no canary security attestation. |
| `shadow` | The legacy result remains authoritative while a candidate result is recorded for comparison. Candidate failures may produce a minimal trusted security alert, but do not determine the ordinary notification. |
| `enforce` | Only the deterministic gate may persist `passed`; missing evidence, monitor gaps, or security trips quarantine. There is no automatic legacy fallback for selected enforcing runs. |

The rollout interfaces, durable run ledger, strict verdict schema, and pure gate
exist. The stock daemon does **not** yet wire in a production isolated executor
or independent trusted evidence provider. Consequently, stock `enforce` mode
fails closed with quarantine rather than manufacturing a clean result.
`TRIAGE_RUNNER=container` is currently an integration seam, not a production
activation switch.

## Security status

Implemented baseline controls include:

- Gmail access is constrained by Google's `gmail.readonly` scope.
- Durable ingestion atomically advances Gmail history with queue insertion;
  work leases and Slack notification reservations are retry-safe.
- Triage uses one email per fresh Agent SDK session and validates a strict,
  bounded result before notification.
- Slack feedback, research, and approvals require configured operator IDs and
  are bound to the expected channel and interaction context.
- Research removes built-in tools and exposes a deterministic provider façade
  with URL provenance checks and per-egress human approval.
- Agent SDK runs ignore user settings, skills, and `CLAUDE.md` files.
- Research and feedback SDK subprocesses receive an exact environment that
  omits Slack, Gmail, research-provider, and cloud credentials. Explicit model
  tokens use private SDK config directories; without one, only the host HOME
  and Claude config paths are retained for the existing-login compatibility
  described in setup. That fallback is not filesystem isolation.

The repository also contains experimental canary and isolation foundations:

- fake filesystem, environment, shell, WebFetch, GitHub, and MCP capabilities
  that synchronously trip instead of performing the requested action;
- encoded and semantic/split-canary detection, a fail-closed evidence gate, and
  an adversarial offline corpus;
- an executable in-process triage policy relay with body-derived prompt
  binding, trusted upstream reconstruction, buffered response/tool-intent
  inspection, a pinned offline Agent SDK subprocess compatibility test, and a
  dedicated Anthropic agentgateway configuration;
- a hardened Docker runner prototype whose classifier adapter is deliberately
  unconfigured; and
- a static Firecracker launch contract, not a runnable microVM system.

These pieces do not yet constitute a production sandbox. The relay lacks a
protected cross-process registration/event channel and is not wired into the
daemon. The Docker prototype shares the host kernel and cannot currently sample
Anthropic. The Firecracker scaffold has no guest image, host launcher, or
independent monitors.

Most importantly, **canary-clean is necessary but not sufficient**. It means
the covered decoys and monitors did not observe a forbidden behavior during
that run. It cannot prove that an email is benign or detect every dormant,
decoy-aware, semantic, control-plane, sandbox-escape, or supply-chain attack.
See [the canary architecture and residual threat model](docs/CANARY_ARCHITECTURE.md)
and [the triage gateway status](docs/TRIAGE_GATEWAY.md).

## Requirements

- [Bun](https://bun.sh) and [Claude Code](https://claude.com/claude-code),
  installed and logged in for the normal local path.
- A Slack workspace where you can create an app and identify the authorized
  operator member ID(s).
- A Google Cloud project for the Gmail read-only OAuth client.
- An [Exa](https://exa.ai) API key for research; Perplexity is optional.
- macOS for the included launchd service. The Bun daemon itself is portable;
  future Firecracker work requires a separate Linux/KVM host.

## Run

Full setup is in [docs/SETUP.md](docs/SETUP.md).

```sh
bun install
cp env.example .env             # fill Slack, operator IDs, Gmail, providers
cp envrc.example .envrc
direnv allow
bun run auth:gmail              # one-time read-only consent
bun run smoke:triage            # optional live local-model check
bun start
```

The first durable scan establishes a race-safe Gmail cursor and queues the
existing mailbox or selected-label backlog. Initial and later `messageAdded`
or watched-label `labelAdded` history items are drained through the same
one-email lease, per-cycle limit, settlement, and notification policy.

The bootstrap snapshot itself is not checkpointed page by page: it is bounded
in memory and committed to SQLite as one discovery transaction. Clarissa fails
closed when the race-folded snapshot exceeds `GMAIL_BOOTSTRAP_MAX_MESSAGES`
(default 10,000; enforced maximum 100,000). Raising the bound deliberately
increases pagination memory and transaction work; this implementation does not
claim readiness for arbitrarily large mailboxes.

The optional research gateway remains available with
`docker compose up -d agentgateway`. The separate triage-only gateway, policy
relay, Docker runner, and Firecracker artifacts are development foundations;
follow [docs/TRIAGE_GATEWAY.md](docs/TRIAGE_GATEWAY.md) rather than attaching
them to live mail by assumption.

## Layout

```text
src/main.ts                 Slack Socket Mode app, authorization, poll timer
src/gmail.ts / ingest.ts    read-only history discovery and recovery
src/db.ts                   durable mail queue, run/event ledger, notifications
src/triage-runner.ts        one-email runner contract and local SDK runner
src/triage-schema.ts        strict bounded verdict contract
src/triage-gate.ts          deterministic enforcing decision
src/poll.ts                 leases, rollout modes, notification settlement
src/research*.ts            research sessions and least-privilege tool façade
src/approval.ts             operator-bound Approve/Deny interactions
src/taste.ts                validated, backed-up taste evolution
src/taste-proposals.ts      hash-bound review/apply workflow for policy changes
src/triage-relay-*.ts       executable in-process relay foundation
src/security/               canary protocols, encodings, traps, fake MCP surface
sandbox/                    non-production Docker and Firecracker scaffolds
eval/                       offline adversarial corpus and harness
gateway/                    research and triage agentgateway configurations
```

## Deliberate tradeoffs

- Polling avoids a public Gmail push endpoint but adds polling latency.
- The initial account-wide or selected-label backlog is durably queued and
  drained through the ordinary one-email lease and cycle limit. Operators
  should size rollout budgets and notification policy for that first scan.
- Bootstrap pagination has a fail-closed size bound, not a durable page-level
  checkpoint. Large-mailbox support requires a resumable snapshot design.
- Legacy mode remains useful while isolation evidence is developed, but its
  `completed` result is not a security attestation.
- Buffering and scanning in the relay foundation favors fail-closed inspection
  over streaming latency; production performance has not yet been established.

This is a personal tool published as-is. The prompts and seed taste profile are
personalized; fork and revise both before treating its ranking as yours.

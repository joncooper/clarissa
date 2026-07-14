# Setup

Set up Slack, Google OAuth, the local environment, and research providers, then
run Clarissa in legacy mode first. The canary, relay, Docker, and Firecracker
work is an experimental security path and is covered separately below.

## 1. Slack app and operators

Go to <https://api.slack.com/apps>, choose **Create New App** → **From a
manifest**, select the workspace, and paste this in the JSON tab:

```json
{
  "display_information": {
    "name": "clarissa",
    "description": "Email triage and research assistant",
    "background_color": "#4a154b"
  },
  "features": {
    "bot_user": { "display_name": "clarissa", "always_online": true }
  },
  "oauth_config": {
    "scopes": {
      "bot": [
        "chat:write",
        "reactions:read",
        "channels:history",
        "groups:history",
        "im:history",
        "canvases:write",
        "files:write",
        "files:read"
      ]
    }
  },
  "settings": {
    "event_subscriptions": {
      "bot_events": ["message.channels", "message.groups", "message.im", "reaction_added"]
    },
    "interactivity": { "is_enabled": true },
    "socket_mode_enabled": true,
    "org_deploy_enabled": false,
    "token_rotation_enabled": false
  }
}
```

Then:

1. Under **Basic Information** → **App-Level Tokens**, generate a token with
   `connections:write`; copy it to `SLACK_APP_TOKEN`.
2. Install the app and copy its Bot User OAuth Token to `SLACK_BOT_TOKEN`.
3. Create the Clarissa channel, invite the bot, and copy the channel ID to
   `SLACK_CHANNEL`. Private channels work with the manifest above.
4. In each human operator's Slack profile, choose **More** → **Copy member ID**.
   Put the comma-separated IDs in `SLACK_OPERATOR_USER_IDS`.

Operator IDs are required. Clarissa refuses to start without them. Only those
users, acting in the configured channel, may tune taste, start research, or
approve tools. Approval buttons are additionally bound to their request,
action, message, thread, channel, and expiry.

If an older app installation used fewer scopes or events, update the manifest
and reinstall it to the workspace.

## 2. Google and Gmail read-only access

1. Create a Google Cloud project and enable the Gmail API.
2. Configure the OAuth consent screen. For a personal installation, add
   yourself as a test user and publish the app when ready. Apps left in testing
   can receive short-lived refresh tokens for sensitive Gmail scopes.
3. Create an OAuth client with application type **Desktop app**. Put its values
   in `GMAIL_CLIENT_ID` and `GMAIL_CLIENT_SECRET`. Desktop clients permit the
   `http://localhost:43110/oauth2callback` loopback flow.
4. Decide the discovery scope:

   - Omit `GMAIL_LABEL` for account-wide polling.
   - Set `GMAIL_LABEL=clarissa` (or another exact Gmail label name) to narrow
     both bootstrap and incremental history discovery.

Clarissa requests only `gmail.readonly`; it cannot modify Gmail through this
OAuth grant.

Discovery is cursor-based and durable. The initial or recovery scan paginates
the entire selected scope and folds in changes that arrive during pagination.
SQLite commits queue insertion and cursor advancement atomically. Subsequent
polls consume all pages of Gmail `messageAdded` and selected-label `labelAdded`
history, while expiring queue leases make interrupted work recoverable.

The current bootstrap collects the race-folded snapshot before one atomic
SQLite commit; it does not checkpoint individual Gmail pages. It fails closed
above `GMAIL_BOOTSTRAP_MAX_MESSAGES` (10,000 by default, with a hard configured
maximum of 100,000). Increasing that value deliberately increases bounded
memory and transaction work. Use a narrower `GMAIL_LABEL` or implement a
resumable snapshot before treating this as large-mailbox ready.

## 3. Research providers

Research uses a deterministic façade rather than generic Agent SDK web tools:

1. Create an [Exa](https://dashboard.exa.ai) key and set `EXA_API_KEY`.
2. Optionally set `PERPLEXITY_API_KEY` to enable `quick_answer`.

Without Exa, research requests report that research is unavailable. Triage and
taste updates do not use Exa or Perplexity.

## 4. Environment and first run

```sh
cd ~/src/clarissa
cp env.example .env
cp envrc.example .envrc
direnv allow
bun install
bun run auth:gmail
bun run smoke:triage       # optional live local-model check
bun start
```

At minimum, fill in:

```dotenv
SLACK_BOT_TOKEN=xoxb-...
SLACK_APP_TOKEN=xapp-...
SLACK_CHANNEL=C...
SLACK_OPERATOR_USER_IDS=U...
GMAIL_CLIENT_ID=....apps.googleusercontent.com
GMAIL_CLIENT_SECRET=...
# GMAIL_LABEL is optional; omitted means account-wide
EXA_API_KEY=...
```

Research and taste feedback pass the Claude subprocess an exact environment;
they do not implicitly inherit Slack, Gmail, research-provider, cloud, or other
daemon variables. If `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, or
`ANTHROPIC_AUTH_TOKEN` is set, the model token intentionally remains in that
subprocess while HOME, `CLAUDE_CONFIG_DIR`, and `TMPDIR` point at private
Clarissa directories. Without an explicit model token, Clarissa retains only
the daemon's HOME and `CLAUDE_CONFIG_DIR` as additional host state paths so the
normal filesystem-backed `claude login` continues to work. This compatibility
fallback is not a filesystem sandbox. Taste feedback still uses a private
disposable cwd and `TMPDIR`, disables session persistence, and deletes the
workspace afterward.

The first durable scan records the current account or selected-label backlog,
establishes the Gmail history cursor, and leaves every discovered message in
the durable queue. That backlog and later history items follow the same path:
they are claimed with leases, processed one email at a time under the ordinary
per-cycle limit, and settled only after the outcome and notification state are
recorded. Plan rollout budgets, alert aggregation, and notification volume for
the first account-wide scan rather than assuming it is skipped.

### Interaction map

- 👍 means “more like this” and stages a validated taste proposal.
- 👎 means “fewer like this” and stages a validated taste proposal.
- 👀 or a magnifier reaction starts a default research assignment.
- A reply inside a Clarissa notification thread is an explicit research
  question. Legacy-compatible research may resume its stored Claude session;
  enforce-passed research starts from a fresh verified projection.

Thumbs never start research, and research replies never mutate taste. Only
configured operators have these authorities.

Every provider-bound search, page read, external quick answer, and optional
gateway MCP call uses per-call Approve/Deny buttons. Approval of one call never
authorizes a later query, page read, quick answer, or gateway call. Unanswered
approvals deny after `APPROVAL_TIMEOUT_MIN`.

An enforce-passed research request is bound to the persisted triage input hash.
Before creating SDK tools or a session, Clarissa rebuilds the exact triage
projection and verifies that hash. Only the projected ID, sender, subject, date,
and bounded 4,000-character body are placed in the fresh research prompt, and
only URLs in that projected body seed `read_page` provenance. Attachments,
unprojected MIME content, and body content beyond that boundary are deliberately
out of downstream scope. A workflow that needs broader email access must use a
separate research sandbox.

Thumb feedback cannot directly replace persistent policy. It writes a bounded,
hash-bound candidate under `state/taste-proposals` and reports its proposal ID
in Slack. Review that Markdown locally, then apply exactly that version:

```sh
bun run taste:apply -- <proposal-id>
```

The command rejects altered candidates and proposals based on a stale
`taste.md`, backs up the current profile under `state/taste-history`, and records
the applied hashes.

## 5. Run with launchd

```sh
mkdir -p logs
cp launchd/ai.clarissa.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.clarissa.plist

tail -f logs/clarissa.log
launchctl print gui/$(id -u)/ai.clarissa | head -20
```

Stop and restart with:

```sh
launchctl bootout gui/$(id -u)/ai.clarissa.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.clarissa.plist
```

The plist runs through `direnv exec`, so the host daemon receives `.env` via
`.envrc`. `KeepAlive` restarts it after crashes and reboots.

## 6. Optional research agentgateway

[agentgateway](https://agentgateway.dev) can hold research-provider keys and
inject them at egress:

| localhost port | Upstream | Injected credential |
|---:|---|---|
| 3001 | Exa | `x-api-key: $EXA_API_KEY` |
| 3002 | Perplexity | `Authorization: Bearer $PERPLEXITY_API_KEY` |
| 3003 | Optional MCP multiplexer | Per target |

For the hybrid mode:

```sh
docker compose up -d agentgateway
# Set EXA_BASE_URL=http://localhost:3001 and optionally
# PERPLEXITY_BASE_URL=http://localhost:3002, then restart Clarissa.
docker compose logs -f agentgateway
```

These ports bind to `127.0.0.1` because anyone who can reach them can use the
injected provider credentials. In hybrid mode, putting provider keys in the
same `.env` read by direnv gives centralized logging but only partial key
isolation.

For full Docker mode, create the Gmail token on the host first, set all required
Slack/operator/Gmail values, and provide the Claude subscription token expected
by the existing container path:

```sh
claude setup-token
docker compose up -d --build
```

The mounted `state` directory holds Gmail OAuth, SQLite, taste history, and
decision records. Docker administrators remain part of the trusted computing
base.

If `GATEWAY_MCP_URL` is configured, gateway MCP tools join research sessions.
Each call is operator approval-gated. Treat every target as privileged code and
review it before enabling it.

## 7. Triage rollout and canary foundations

The configuration accepts:

```dotenv
TRIAGE_MODE=legacy              # legacy | shadow | enforce
TRIAGE_RUNNER=local             # legacy only; shadow/enforce require container
TRIAGE_ENFORCE_PERCENT=100      # deterministic message-ID cohort
# TRIAGE_ANTHROPIC_BASE_URL=http://relay:4410
```

Unknown or misspelled security values are startup errors; Clarissa never turns
`TRIAGE_MODE=enforce` into legacy. `shadow` and `enforce` additionally require
`TRIAGE_RUNNER=container` and `TRIAGE_ANTHROPIC_BASE_URL`, even though the stock
daemon currently fails the unavailable integration closed.

Start with `legacy`. `shadow` keeps the legacy verdict authoritative while a
candidate run is recorded. `enforce` requires a complete, independently sourced
evidence set for the same run and email; a missing provider or monitor causes
quarantine and never silent fallback for the selected cohort.

This repository does not yet wire an isolated runner or trusted evidence
provider into the stock daemon. Therefore:

- setting `TRIAGE_RUNNER=container` does not by itself launch the Docker
  scaffold;
- the Docker guest adapter intentionally returns `adapter_not_configured` and
  has no sampling network;
- stock enforcing runs quarantine because trusted evidence is unavailable; and
- the Firecracker directory is a statically validated launch contract, not a
  runnable VM implementation.

The dedicated triage agentgateway configuration can be validated offline:

```sh
./gateway/validate-triage-gateway.sh
```

Its separate Compose profile starts only the credential-injecting gateway; it
does not start a policy relay, isolated worker, or monitor collector. Keep the
Anthropic API key out of Clarissa's shared `.env`; follow
[TRIAGE_GATEWAY.md](TRIAGE_GATEWAY.md) for the gateway-only environment model
and current relay limitations.

The executable relay foundation is designed to be embedded with a trusted
coordinator-owned registry. An offline upgrade gate exercises the pinned
installed Claude Agent SDK/Claude Code subprocess through the real relay policy
and an in-memory fake upstream, including prompt binding, canonical tool
schemas, streaming, zero retries, credential isolation, and upstream-envelope
reconstruction. It still has no protected cross-process registration/event
channel, independent host attestation, daemon wiring, or destination-filtered
provider egress. Treat that test as development compatibility, not authority to
point live triage at the foundation.

The Docker prototype is documented in [sandbox/README.md](../sandbox/README.md),
and the Firecracker contract in
[sandbox/firecracker/README.md](../sandbox/firecracker/README.md). The complete
flow, trust boundaries, rollout states, and residual threats are in
[CANARY_ARCHITECTURE.md](CANARY_ARCHITECTURE.md).

## Operational notes

- A `completed` legacy/shadow run is useful classification data, not a security
  attestation. Only the enforcing gate can create `passed`.
- Minimal security alerts contain trusted identifiers/status, not email or model
  prose. `SLACK_SECURITY_CHANNEL` may separate them from ordinary notifications.
- Notification reservations use stable client message IDs to make retries
  idempotent.
- Taste rewrites are structurally validated and staged for explicit local
  review. Applying an exact proposal backs up the previous file under
  `state/taste-history` and records both hashes. You can still edit
  `state/taste.md` directly; doing so invalidates stale proposals.
- A clean canary result is necessary for an enforcing pass but is never proof
  that an email is safe. Dormant, decoy-aware, semantic, model/provider,
  sandbox-escape, account, operator, and supply-chain attacks remain in scope.

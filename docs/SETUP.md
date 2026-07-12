# Setup

Three one-time setups (Slack app, Google OAuth, env + research keys), then run it.

## 1. Slack app

1. Go to https://api.slack.com/apps → **Create New App** → **From a manifest** → pick your workspace → paste (JSON tab):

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

2. **Basic Information → App-Level Tokens → Generate**: name it `socket`, scope `connections:write`. Copy the `xapp-…` token → `SLACK_APP_TOKEN`.
3. **Install App** (sidebar) → install to workspace. Copy the **Bot User OAuth Token** (`xoxb-…`) → `SLACK_BOT_TOKEN`.
4. Create a channel for it (e.g. `#clarissa`), then `/invite @clarissa` there. Channel details → copy the **Channel ID** (`C…`) → `SLACK_CHANNEL`. A private channel works (that's what `groups:history` is for).

Already created the app with an older manifest? **App Manifest** page → paste the JSON above → save → **Reinstall to workspace** (scopes changed).

## 2. Google / Gmail (read-only)

1. https://console.cloud.google.com → new project (e.g. `clarissa`).
2. **APIs & Services → Library** → enable **Gmail API**.
3. **OAuth consent screen** → External → app name `clarissa`, your email everywhere → add yourself under **Test users** → then **Publish app** (publishing status: *In production*, left unverified). This matters: apps left in *Testing* get **7-day refresh tokens** for Gmail scopes, i.e. weekly re-auth. In production you'll click through one "Google hasn't verified this app" warning during consent (Advanced → continue) and the token persists; verification only matters for distributing to other users.
4. **Credentials → Create Credentials → OAuth client ID** → application type **Desktop app**. Copy client ID and secret → `GMAIL_CLIENT_ID` / `GMAIL_CLIENT_SECRET`.
   Desktop-app clients allow the `http://localhost:43110/oauth2callback` loopback redirect without registering it.
5. In Gmail, create the label you want watched (e.g. `clarissa`) → `GMAIL_LABEL`. Add Gmail filters to auto-apply it, or drag mail there manually.

## 3. Research provider keys

Research sessions have no generic web access — all search/fetch goes through
Exa (and optionally Perplexity), so the daemon's egress is a short, fixed
list of APIs.

1. **Exa** (required for research): create a key at https://dashboard.exa.ai → `EXA_API_KEY`. Pay-as-you-go is fine at personal volume.
2. **Perplexity** (optional, enables the `quick_answer` tool): API settings at https://www.perplexity.ai/settings/api → `PERPLEXITY_API_KEY`. Without it the tool simply isn't offered.

Triage and taste updates never touch these — they're tool-less. If `EXA_API_KEY` is missing, research runs say so in the thread instead of starting.

## 4. Env + first run

```sh
cd ~/src/clarissa
cp env.example .env       # fill in the values above (KEY=value; shared with docker compose)
cp envrc.example .envrc   # just `dotenv .env` — lets direnv load the same file
direnv allow
bun install
bun run auth:gmail        # one-time browser consent; token → state/gmail-token.json
bun run smoke:triage      # optional: proves the model path works
bun start
```

First poll cycle marks everything already in the label as seen without notifying (no history flood). After that: label an email, wait for the next cycle (or restart), and it should show up in the channel.

## 5. Run it under launchd

```sh
mkdir -p logs
cp launchd/ai.clarissa.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.clarissa.plist

# watch
tail -f logs/clarissa.log
# status
launchctl print gui/$(id -u)/ai.clarissa | head -20
# stop / start
launchctl bootout gui/$(id -u)/ai.clarissa
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.clarissa.plist
```

`KeepAlive` restarts it on crash and on reboot. The plist runs through `direnv exec`, so `.env` (loaded via `.envrc`) is the single source of secrets.

## 6. agentgateway (optional): secret injection, logging, MCP gateway

[agentgateway](https://agentgateway.dev) runs as a small container (~85 MB) in
front of the research providers:

| localhost port | upstream | injected credential |
|---|---|---|
| 3001 | api.exa.ai | `x-api-key: $EXA_API_KEY` |
| 3002 | api.perplexity.ai | `Authorization: Bearer $PERPLEXITY_API_KEY` |
| 3003 | MCP multiplexer | per-target (empty by default) |

What it buys: provider keys are read **only** by the gateway container (the
daemon calls it keyless via `EXA_BASE_URL`/`PERPLEXITY_BASE_URL`), and every
provider call is logged centrally with route, upstream, status, and latency.

### Hybrid mode (recommended start) — gateway in docker, daemon on host

```sh
docker compose up -d agentgateway
# in .env: uncomment EXA_BASE_URL / PERPLEXITY_BASE_URL, then restart the daemon
docker compose logs -f agentgateway     # the observability feed
```

Honest caveat: in hybrid mode the keys still sit in the same `.env` the
daemon's direnv reads (same machine, same file). The logging win is full;
the key-isolation win is partial. For real isolation, run full docker.

### Full docker — both containers

The containerized daemon can't use your macOS-keychain Claude login. Mint a
long-lived subscription token once:

```sh
claude setup-token     # → paste result into CLAUDE_CODE_OAUTH_TOKEN in .env
docker compose up -d --build
```

`./state` is bind-mounted, so the Gmail token (from `bun run auth:gmail` on
the host), sqlite db, and taste.md are shared with host mode. In this mode
the daemon's environment contains no provider keys at all.

### MCP gateway

Uncomment the port-3003 block in [gateway/config.yaml](../gateway/config.yaml)
and add targets (any stdio/HTTP MCP server). Set `GATEWAY_MCP_URL` for the
daemon and every tool those servers expose becomes available in research
sessions — each call individually Approve/Deny-gated in the thread, and
logged by the gateway. (Not exercised by default; treat the first target you
add as a test.)

Security note: the gateway's ports are bound to `127.0.0.1` in
[compose.yaml](../compose.yaml) on purpose — anything that can reach them has
keyed provider access. Keep them off the LAN.

## Notes

- **Read-only guarantee**: the OAuth scope is `gmail.readonly`; nothing in this codebase can write to Gmail regardless of what any model does.
- **Tool approvals**: research sessions get exactly three tools — `search` and `quick_answer` run freely (a query can only reach the provider) and every action is traced in the thread; `read_page` posts Approve/Deny buttons and only accepts URLs that came back from search results or appeared verbatim in the email (enforced in code, so an injected URL can't smuggle appended data). Unanswered approvals deny after `APPROVAL_TIMEOUT_MIN` (default 10m). "Approve all" is scoped to that one thread.
- **Egress**: the daemon talks to Anthropic, Slack, Google (readonly), Exa, and optionally Perplexity. Nothing fetches arbitrary URLs from your machine.
- **Tuning**: 👍/👎 a notification, or reply in its thread with feedback ("stop showing me these"). Both rewrite `state/taste.md` — you can also just edit that file.
- **Audit trail**: every verdict and feedback event is appended to `state/decisions.jsonl`.

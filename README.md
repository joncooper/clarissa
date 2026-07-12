# clarissa

Personal email triage + research agent. One Bun daemon on this machine:
Slack (Socket Mode) is the UI, Gmail (read-only API) is the source, Claude Code
(Agent SDK, rides the existing `claude` login) is the brain.

## Flows

```
poll:      15-min timer → gmail fetch (label, readonly) → triage (no tools, haiku)
           → interesting? → Slack message (summary + why + 👍/👎)
feedback:  👍/👎 or thread reply → rewrite state/taste.md → next poll uses it
research:  thread reply → Agent SDK session (WebSearch/WebFetch only)
           → every tool call: Approve/Deny buttons in the thread → report in thread
           → follow-ups resume the same session
```

Safety shape: email and web content only ever meet a tool-less model or a
human-gated one. Gmail write access doesn't exist (OAuth scope is
`gmail.readonly`). Approval buttons show the exact query/URL; timeout = deny.

## Layout

```
src/main.ts       daemon: bolt socket-mode app + poll timer + event routing
src/poll.ts       fetch → triage → notify
src/triage.ts     no-tools verdict call + reply router
src/research.ts   per-thread agent sessions
src/approval.ts   canUseTool → Slack buttons (the HITL gate)
src/taste.ts      feedback → rewrite taste.md
src/gmail.ts      readonly Gmail client + body extraction
src/agent.ts      Agent SDK wrapper (hermetic: no user settings/skills)
src/db.ts         bun:sqlite (seen ids, thread↔session map) + decisions.jsonl
state/taste.md    living definition of "interesting" (tracked in git)
```

## Run

Setup (Slack app, Google OAuth, .envrc): see [docs/SETUP.md](docs/SETUP.md).

```sh
bun install
bun run auth:gmail     # once
bun start              # foreground
bun test               # unit tests
bun run smoke:triage   # live end-to-end triage check (1 haiku call)
```

Daemonize with launchd: `launchd/ai.clarissa.plist` (see SETUP §4).

## Known tradeoffs

- Emails are marked seen before Slack delivery: a crash in that window drops a
  notification rather than risking duplicate spam on every restart.
- Triage failures are surfaced as one warning message per batch, not per email.
- `state/taste.md` is tracked in git so its evolution is diffable; commit it
  when you feel like it.

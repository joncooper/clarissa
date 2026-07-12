# clarissa

A personal email agent that lives in Slack and runs entirely on your own
machine. It watches one Gmail label (read-only), pings you when something
worth your attention arrives, learns what "interesting" means from your
👍/👎 and replies, and does on-demand research about any email — with a
human-in-the-loop approval button on every web access.

The brain is Claude Code via the
[Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk), riding your
existing `claude` login — no API key; usage comes out of your Claude
subscription. Slack connects over Socket Mode, so nothing is exposed to the
internet: no webhook URL, no tunnel, no cloud.

## How it works

```
poll:      timer (15m) → gmail fetch (one label, readonly scope) → triage (no-tools haiku call)
           → interesting? → Slack message (summary + why)
research:  👍 a notification (or reply with a question) → Agent SDK session in that thread
           → tools: search (Exa) · read_page (Exa contents) · quick_answer (Perplexity, optional)
           → live trace underneath: progress notes + every tool call
             (searches run freely and are logged; page reads = Approve/Deny buttons,
              and only URLs that came from search results or the email are fetchable)
           → long answers land as a Slack canvas; the thread gets highlights + link
           → follow-ups in the thread resume the same session
feedback:  👍 also counts as "more like this"; 👎 = "fewer like this"; either
           (or a written correction) rewrites state/taste.md for the next poll
```

"Interesting" is defined by [state/taste.md](state/taste.md), a living
markdown file the agent rewrites when you react or push back. It is the whole
filter — edit it by hand any time. Every verdict and feedback event is also
appended to `state/decisions.jsonl` so the classifier can be evaluated later.

## Security shape

Built so prompt injection has nowhere to go:

- **Gmail can't be written.** Fetching is deterministic code under the
  `gmail.readonly` OAuth scope. There are no email tools for a malicious
  email to abuse; read-only is enforced by Google, not by model behavior.
- **Triage is tool-less.** The classifier call has zero tools; a hostile
  email can at worst mis-rank itself.
- **Research has no generic web access.** Sessions get exactly three tools,
  implemented in this repo, with all policy in deterministic code: `search`
  and `quick_answer` run freely (a query can only reach the provider);
  `read_page` needs per-call approval in the thread and rejects any URL that
  didn't come back from a search result or appear verbatim in the email — so
  an injected URL can't smuggle appended data out. Unanswered approvals deny
  on timeout; "approve all" is scoped to a single thread.
- **Short, fixed egress.** The daemon talks to Anthropic, Slack, Google
  (readonly), Exa, and optionally Perplexity. Nothing fetches arbitrary URLs
  from your machine — firewall-able if you want the paranoid tier.
- **Optional [agentgateway](https://agentgateway.dev) in front of providers.**
  A small container that holds the Exa/Perplexity keys and injects them at
  egress — the daemon calls it keyless — while logging every provider call
  (route, upstream, status, latency). Its MCP multiplexer can also expose
  extra tool servers to research sessions, each call approval-gated. See
  SETUP §6 and [compose.yaml](compose.yaml).
- **Hermetic agent runs.** The SDK is invoked with no user settings, skills,
  or CLAUDE.md, so nothing from your Claude Code environment leaks into
  sessions that read untrusted email/web content.

## Requirements

- [bun](https://bun.sh), plus [Claude Code](https://claude.com/claude-code)
  installed and logged in (the Agent SDK drives it)
- A Slack workspace where you can create an app; a Google Cloud project
  (free) for the Gmail OAuth client
- An [Exa](https://exa.ai) API key for research; Perplexity key optional
- macOS for the included launchd daemonization; the daemon itself is plain Bun

## Run

Full setup — Slack app manifest, Google OAuth flow, env — is in
[docs/SETUP.md](docs/SETUP.md).

```sh
bun install
cp envrc.example .envrc && direnv allow   # tokens + config
bun run auth:gmail                        # one-time browser consent (read-only)
bun run smoke:triage                      # optional: live end-to-end model check
bun start                                 # foreground; launchd plist in launchd/
```

Optional: put [agentgateway](https://agentgateway.dev) in front of the
research providers — `docker compose up -d agentgateway` — for key isolation
and per-call logging, or run the whole thing containerized (SETUP §6).

The first poll cycle marks the label's backlog as seen without notifying, so
a fresh install doesn't flood the channel.

## Layout

```
src/main.ts       daemon: bolt socket-mode app + poll timer + event routing
src/poll.ts       fetch → triage → notify
src/triage.ts     no-tools verdict call + reply router (feedback vs research)
src/research.ts     per-thread agent sessions (progress → highlights → artifact)
src/research-tools.ts search/read_page/quick_answer façade + URL allowlist policy
src/artifact.ts     full reports as Slack canvases (file-upload fallback)
src/approval.ts     Approve/Deny buttons + action-trace lines
src/taste.ts      feedback → rewrite taste.md
src/gmail.ts      readonly Gmail client + body extraction
src/agent.ts      Agent SDK wrapper (hermetic)
src/db.ts         bun:sqlite (seen ids, thread↔session map) + decisions.jsonl
state/taste.md    living definition of "interesting" (tracked in git)
gateway/          agentgateway config (key injection + logging + MCP multiplexer)
compose.yaml      agentgateway (+ optionally the daemon) in containers
```

## Tradeoffs, deliberately taken

- Emails are marked seen before Slack delivery: a crash in that window drops
  a notification rather than risking duplicate spam on every restart.
- Triage failures surface as one warning message per batch, not per email.
- Polling, not Gmail push — push needs a public endpoint, which this design
  refuses on principle.

## Caveats

This is a personal tool published as-is: the prompts literally address the
author by name, and `state/taste.md` ships with his seed preferences. Fork
and make both yours.

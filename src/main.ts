import path from "node:path";
import fs from "node:fs";
import { App, LogLevel } from "@slack/bolt";
import { loadConfig } from "./config";
import { Store } from "./db";
import { GmailReader, hasToken } from "./gmail";
import { registerApprovalActions } from "./approval";
import { tastePath } from "./triage";
import { applyFeedback } from "./taste";
import { DEFAULT_BRIEF, runResearch } from "./research";
import { effectiveTriageMode, pollOnce } from "./poll";
import { log, logErr } from "./log";
import { escapeMrkdwn } from "./slackfmt";
import {
  authorizeSlackActor,
  decisionForAuthoritativeTriageRun,
  type DownstreamGuard,
  type SlackCapability,
} from "./authz";

const UP = new Set(["+1", "thumbsup"]);
const DOWN = new Set(["-1", "thumbsdown"]);
const RESEARCH = new Set(["eyes", "mag", "mag_right", "mag_left"]);

const cfg = (() => {
  try {
    return loadConfig();
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
})();
const operatorUserIds = new Set(cfg.slackOperatorUserIds);
if (operatorUserIds.size === 0) {
  console.error(
    "Missing SLACK_OPERATOR_USER_IDS — set it to the comma-separated Slack user ID(s) allowed to give feedback, start research, and approve tools.",
  );
  process.exit(1);
}

if (!fs.existsSync(tastePath(cfg))) {
  console.error(`Missing ${tastePath(cfg)} — restore it from the repo (state/taste.md).`);
  process.exit(1);
}
if (!hasToken(cfg)) {
  console.error("No Gmail token found. Run once: bun run auth:gmail");
  process.exit(1);
}

const store = new Store(path.join(cfg.stateDir, "clarissa.db"));
const gmail = new GmailReader(cfg);
const app = new App({
  token: cfg.slackBotToken,
  appToken: cfg.slackAppToken,
  socketMode: true,
  logLevel: LogLevel.WARN,
});

const auth = await app.client.auth.test();
const botUserId = auth.user_id ?? "";
registerApprovalActions(app);

const authorize = <C extends SlackCapability>(
  capability: C,
  userId: string | undefined,
  channelId: string | undefined,
) =>
  authorizeSlackActor({
    userId,
    channelId,
    expectedChannelId: cfg.slackChannel,
    allowedUserIds: operatorUserIds,
    capability,
  });

const downstreamGuard: DownstreamGuard = ({ emailId, threadTs }) => {
  const expectedMode = effectiveTriageMode(cfg.triageMode, cfg.triageEnforcePercent, emailId);
  const run = threadTs
    ? store.getBoundTriageRunForThread(threadTs)
    : store.getLatestTriageRunForEmail(emailId);
  return decisionForAuthoritativeTriageRun(expectedMode, run);
};

const researchDeps = { app, cfg, store, operatorUserIds, downstreamGuard };

// Feedback and research are deliberately separate authorities:
// 👍/👎 tune taste; 👀/🔎 starts a fresh research assignment.
app.event("reaction_added", async ({ event }) => {
  if (event.item.type !== "message" || event.item.channel !== cfg.slackChannel) return;
  if (event.user === botUserId) return;
  const signal = UP.has(event.reaction)
    ? "up"
    : DOWN.has(event.reaction)
      ? "down"
      : RESEARCH.has(event.reaction)
        ? "research"
        : null;
  if (!signal) return;
  const feedbackActor = signal === "research" ? null : authorize("feedback", event.user, event.item.channel);
  const researchActor = signal === "research" ? authorize("research", event.user, event.item.channel) : null;
  if (signal === "research" ? !researchActor : !feedbackActor) return;
  const row = store.getThread(event.item.ts);
  if (!row) return;

  // Handlers return fast; real work runs detached so Socket Mode acks promptly.
  void (async () => {
    const email = await gmail.getEmail(row.email_id);
    if (signal === "research") {
      if (!researchActor) return;
      if (row.session_id) return; // already engaged in this thread; nothing to kick off
      await runResearch(researchDeps, row, DEFAULT_BRIEF, email, researchActor);
      return;
    }
    if (!feedbackActor) return;
    const ack = await applyFeedback(
      cfg,
      {
        emailId: row.email_id,
        threadTs: event.item.ts,
        from: email.from,
        subject: email.subject,
        signal,
      },
      feedbackActor,
      { downstreamGuard },
    );
    await app.client.chat.postMessage({
      channel: cfg.slackChannel,
      thread_ts: event.item.ts,
      text: ack,
    });
  })().catch((err) => logErr("feedback", "reaction handling failed", err));
});

// Replies in a notification thread are explicit research assignments.
app.event("message", async ({ event }) => {
  const m = event as unknown as {
    channel?: string;
    user?: string;
    text?: string;
    ts?: string;
    thread_ts?: string;
    subtype?: string;
    bot_id?: string;
  };
  if (m.channel !== cfg.slackChannel || m.subtype || m.bot_id) return;
  if (!m.user || m.user === botUserId || !m.text?.trim() || !m.ts) return;
  const researchActor = authorize("research", m.user, m.channel);
  if (!researchActor) return;

  const inThread = m.thread_ts && m.thread_ts !== m.ts;
  if (!inThread) {
    // Top-level chatter: gentle usage hint, at most once an hour.
    const last = Number(store.kvGet("last_hint_at") ?? 0);
    if (Date.now() - last > 3_600_000) {
      store.kvSet("last_hint_at", String(Date.now()));
      await app.client.chat.postMessage({
        channel: cfg.slackChannel,
        thread_ts: m.ts,
        text: "I work inside email threads — 👍/👎 tunes the filter, 👀 starts research, or reply under a 📬 notification with a research question.",
      });
    }
    return;
  }

  const row = store.getThread(m.thread_ts!);
  if (!row) return; // not one of our threads
  const text = m.text.trim();
  const threadTs = m.thread_ts!;

  void (async () => {
    const email = await gmail.getEmail(row.email_id);
    // A reply is an explicit research request. Taste changes use only the
    // dedicated reactions above, so a model never chooses the authority path.
    if (!researchActor) return;
    log("router", `thread ${threadTs}: explicit research request`);
    await runResearch(researchDeps, row, text, email, researchActor);
  })().catch(async (err) => {
    logErr("router", `thread ${threadTs} handling failed`, err);
    await app.client.chat
      .postMessage({
        channel: cfg.slackChannel,
        thread_ts: threadTs,
        text: `⚠️ that broke: ${escapeMrkdwn(err instanceof Error ? err.message : String(err))}`,
      })
      .catch(() => {});
  });
});

// ---- poll loop ----
let polling = false;
let consecutiveFailures = 0;

async function tick(): Promise<void> {
  if (polling) return;
  polling = true;
  try {
    await pollOnce({ app, cfg, store, gmail });
    consecutiveFailures = 0;
  } catch (err) {
    consecutiveFailures++;
    logErr("poll", `cycle failed (${consecutiveFailures} in a row)`, err);
    if (consecutiveFailures === 3) {
      await app.client.chat
        .postMessage({
          channel: cfg.slackChannel,
          text: `⚠️ 3 poll cycles in a row have failed — last error: ${escapeMrkdwn(err instanceof Error ? err.message : String(err))}`,
        })
        .catch(() => {});
    }
  } finally {
    polling = false;
  }
}

await app.start();
log(
  "main",
  `clarissa up — ${cfg.gmailLabel === "*" ? "all mail" : `label "${cfg.gmailLabel}"`} every ${cfg.pollIntervalMin}m → channel ${cfg.slackChannel} (bot ${botUserId}, ${operatorUserIds.size} operator${operatorUserIds.size === 1 ? "" : "s"})`,
);
await tick();
setInterval(() => void tick(), cfg.pollIntervalMin * 60_000);

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    log("main", `${sig} — shutting down`);
    void app.stop().finally(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000);
  });
}

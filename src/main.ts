import path from "node:path";
import fs from "node:fs";
import { App, LogLevel } from "@slack/bolt";
import { loadConfig } from "./config";
import { Store } from "./db";
import { GmailReader, hasToken } from "./gmail";
import { registerApprovalActions } from "./approval";
import { classifyReply, tastePath } from "./triage";
import { applyFeedback } from "./taste";
import { DEFAULT_BRIEF, runResearch } from "./research";
import { pollOnce } from "./poll";
import { log, logErr } from "./log";

const UP = new Set(["+1", "thumbsup"]);
const DOWN = new Set(["-1", "thumbsdown"]);

const cfg = (() => {
  try {
    return loadConfig();
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
})();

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

// 👍 = "worth my attention": kick off research in the thread + silent positive
// taste signal. 👎 = pure taste feedback.
app.event("reaction_added", async ({ event }) => {
  if (event.item.type !== "message" || event.item.channel !== cfg.slackChannel) return;
  if (event.user === botUserId) return;
  const signal = UP.has(event.reaction) ? "up" : DOWN.has(event.reaction) ? "down" : null;
  if (!signal) return;
  const row = store.getThread(event.item.ts);
  if (!row) return;

  // Handlers return fast; real work runs detached so Socket Mode acks promptly.
  void (async () => {
    const email = await gmail.getEmail(row.email_id);
    if (signal === "up") {
      // Reinforce taste quietly; the research thread itself is the ack.
      void applyFeedback(cfg, {
        emailId: row.email_id,
        from: email.from,
        subject: email.subject,
        signal: "up",
      }).catch((err) => logErr("feedback", "taste update from 👍 failed", err));
      if (row.session_id) return; // already engaged in this thread; nothing to kick off
      await runResearch({ app, cfg, store }, row, DEFAULT_BRIEF, email);
      return;
    }
    const ack = await applyFeedback(cfg, {
      emailId: row.email_id,
      from: email.from,
      subject: email.subject,
      signal: "down",
    });
    await app.client.chat.postMessage({
      channel: cfg.slackChannel,
      thread_ts: event.item.ts,
      text: ack,
    });
  })().catch((err) => logErr("feedback", "reaction handling failed", err));
});

// Replies in a notification thread → taste feedback or a research session.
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

  const inThread = m.thread_ts && m.thread_ts !== m.ts;
  if (!inThread) {
    // Top-level chatter: gentle usage hint, at most once an hour.
    const last = Number(store.kvGet("last_hint_at") ?? 0);
    if (Date.now() - last > 3_600_000) {
      store.kvSet("last_hint_at", String(Date.now()));
      await app.client.chat.postMessage({
        channel: cfg.slackChannel,
        thread_ts: m.ts,
        text: "I work inside email threads — 👍 a 📬 notification to have me dig in, 👎 for fewer like it, or reply under one with a question.",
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
    const kind = await classifyReply(cfg, email.subject, text);
    log("router", `thread ${threadTs}: reply classified as ${kind}`);
    if (kind === "feedback") {
      const ack = await applyFeedback(cfg, {
        emailId: row.email_id,
        from: email.from,
        subject: email.subject,
        signal: "comment",
        comment: text,
      });
      await app.client.chat.postMessage({ channel: cfg.slackChannel, thread_ts: threadTs, text: ack });
    } else {
      await runResearch({ app, cfg, store }, row, text, email);
    }
  })().catch(async (err) => {
    logErr("router", `thread ${threadTs} handling failed`, err);
    await app.client.chat
      .postMessage({
        channel: cfg.slackChannel,
        thread_ts: threadTs,
        text: `⚠️ that broke: ${err instanceof Error ? err.message : String(err)}`,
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
          text: `⚠️ 3 poll cycles in a row have failed — last error: ${err instanceof Error ? err.message : String(err)}`,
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
  `clarissa up — label "${cfg.gmailLabel}" every ${cfg.pollIntervalMin}m → channel ${cfg.slackChannel} (bot ${botUserId})`,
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

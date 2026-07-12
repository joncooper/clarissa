import type { App } from "@slack/bolt";
import type { Config } from "./config";
import { appendDecision, type Store } from "./db";
import type { Email, GmailReader } from "./gmail";
import { runTriage, TriageError, type Verdict } from "./triage";
import { escapeMrkdwn, truncate } from "./slackfmt";
import { log, logErr } from "./log";

export type PollDeps = {
  app: App;
  cfg: Config;
  store: Store;
  gmail: GmailReader;
};

export async function pollOnce({ app, cfg, store, gmail }: PollDeps): Promise<void> {
  const ids = await gmail.listMessageIds(50);

  // First run: mark the label's backlog as seen without notifying, so a fresh
  // install doesn't flood Slack with history.
  if (!store.kvGet("seeded")) {
    store.markSeen(ids);
    store.kvSet("seeded", "1");
    log("poll", `first run — seeded ${ids.length} existing message(s) silently`);
    return;
  }

  const fresh = ids.filter((id) => !store.isSeen(id)).reverse(); // oldest first
  if (fresh.length === 0) {
    log("poll", "nothing new");
    return;
  }
  log("poll", `${fresh.length} new email(s)`);

  const emails = await Promise.all(fresh.map((id) => gmail.getEmail(id)));
  // Mark seen before notifying: a crash here means a missed notification,
  // which beats duplicate notifications on every restart.
  store.markSeen(fresh);

  let verdicts: Verdict[];
  try {
    verdicts = await runTriage(cfg, emails);
  } catch (err) {
    if (err instanceof TriageError) {
      const subjects = err.emails.map((e) => escapeMrkdwn(truncate(e.subject, 80))).join(" · ");
      await app.client.chat.postMessage({
        channel: cfg.slackChannel,
        text: `⚠️ Triage failed for ${err.emails.length} new email(s): ${subjects} — check them in Gmail; see logs for details.`,
      });
    }
    throw err;
  }

  const byId = new Map(emails.map((e) => [e.id, e]));
  let notified = 0;
  for (const v of verdicts) {
    const email = byId.get(v.id);
    if (!email) continue;
    appendDecision(cfg.stateDir, {
      type: "verdict",
      emailId: v.id,
      from: email.from,
      subject: email.subject,
      interesting: v.interesting,
      reason: v.reason,
      confidence: v.confidence,
    });
    if (!v.interesting) continue;
    await notify(app, cfg, store, email, v);
    notified++;
  }
  log("poll", `triaged ${emails.length}, notified ${notified}`);
}

async function notify(app: App, cfg: Config, store: Store, email: Email, v: Verdict): Promise<void> {
  const posted = await app.client.chat.postMessage({
    channel: cfg.slackChannel,
    unfurl_links: false,
    text: `📬 ${email.subject} — ${v.reason}`,
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `📬 *${escapeMrkdwn(email.subject)}*\n${escapeMrkdwn(email.from)}`,
        },
      },
      {
        type: "section",
        text: { type: "mrkdwn", text: `_${escapeMrkdwn(v.reason)}_` },
      },
      {
        type: "context",
        elements: [
          { type: "mrkdwn", text: escapeMrkdwn(truncate(email.body.replace(/\s+/g, " "), 280)) || " " },
        ],
      },
      {
        type: "context",
        elements: [{ type: "mrkdwn", text: "👍 dig in · 👎 fewer like this · or reply with a question" }],
      },
    ],
  });
  if (posted.ts) store.createThread(posted.ts, email.id);
  else logErr("poll", `notification for ${email.id} returned no ts`);
}

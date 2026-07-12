// Human-in-the-loop machinery: Approve/Deny buttons in the thread, plus the
// action-trace lines that keep the thread a complete record. Policy about
// WHICH calls need approval lives in the research tools themselves
// (src/research-tools.ts) — this module just asks and records.
import crypto from "node:crypto";
import type { App } from "@slack/bolt";
import type { CanUseTool } from "@anthropic-ai/claude-agent-sdk";
import type { Config } from "./config";
import { truncate } from "./slackfmt";
import { log, logErr } from "./log";

export type Decision = "allow" | "allow_all" | "deny" | "timeout" | "aborted";

export type ApprovalContext = {
  app: App;
  cfg: Config;
  channel: string;
  threadTs: string;
};

type PendingApproval = { resolve: (d: Decision) => void };
const pending = new Map<string, PendingApproval>();

export function registerApprovalActions(app: App): void {
  const wire = (actionId: string, decision: Decision) => {
    app.action(actionId, async ({ ack, action }) => {
      await ack();
      const requestId = (action as { value?: string }).value ?? "";
      pending.get(requestId)?.resolve(decision);
    });
  };
  wire("tool_allow", "allow");
  wire("tool_allow_all", "allow_all");
  wire("tool_deny", "deny");
}

/** Post a non-interactive trace line (⚙️ auto-approved, ⛔ blocked, …). */
export function postActionLine(ctx: ApprovalContext, text: string): void {
  void ctx.app.client.chat
    .postMessage({ channel: ctx.channel, thread_ts: ctx.threadTs, text, unfurl_links: false })
    .catch((err) => logErr("approval", "failed to post action line", err));
}

/** Ask Jon in the thread; resolves deny on timeout or abort. */
export async function requestApproval(
  ctx: ApprovalContext,
  desc: string,
  signal?: AbortSignal,
): Promise<Decision> {
  const requestId = crypto.randomUUID();

  const posted = await ctx.app.client.chat.postMessage({
    channel: ctx.channel,
    thread_ts: ctx.threadTs,
    text: `Approval needed — ${desc}`,
    unfurl_links: false,
    blocks: [
      { type: "section", text: { type: "mrkdwn", text: `🔐 ${desc}` } },
      {
        type: "actions",
        elements: [
          btn("✅ Approve", "tool_allow", requestId, "primary"),
          btn("✅ Approve all (this thread)", "tool_allow_all", requestId),
          btn("❌ Deny", "tool_deny", requestId, "danger"),
        ],
      },
    ],
  });

  const decision = await new Promise<Decision>((resolve) => {
    const timer = setTimeout(() => finish("timeout"), ctx.cfg.approvalTimeoutMin * 60_000);
    const onAbort = () => finish("aborted");
    signal?.addEventListener("abort", onAbort, { once: true });
    const finish = (d: Decision) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      pending.delete(requestId);
      resolve(d);
    };
    pending.set(requestId, { resolve: finish });
  });

  const outcome: Record<Decision, string> = {
    allow: "✅ approved",
    allow_all: "✅ approved — auto-approving the rest of this thread",
    deny: "❌ denied",
    timeout: `⏱️ no answer in ${ctx.cfg.approvalTimeoutMin} min — denied`,
    aborted: "⚪ research ended before a decision",
  };
  if (posted.ts) {
    await ctx.app.client.chat
      .update({
        channel: ctx.channel,
        ts: posted.ts,
        text: `${desc}: ${outcome[decision]}`,
        blocks: [
          { type: "section", text: { type: "mrkdwn", text: `🔐 ${desc}` } },
          { type: "context", elements: [{ type: "mrkdwn", text: outcome[decision] }] },
        ],
      })
      .catch((err) => logErr("approval", "failed to update approval message", err));
  }
  log("approval", `${truncate(desc, 80)} → ${decision}`);
  return decision;
}

/**
 * canUseTool gate for research sessions:
 * - our façade tools pass through (they enforce policy + approvals internally)
 * - gateway MCP tools (if configured) need per-call approval buttons here,
 *   since their implementations are remote
 * - everything else is refused with a visible trace line. Built-ins are
 *   already removed via `tools: []` — this is the backstop.
 */
export function makeResearchGate(
  ctx: ApprovalContext,
  prefixes: { allow: string; hitl?: string },
): CanUseTool {
  return async (toolName, input, opts) => {
    if (toolName.startsWith(prefixes.allow)) return { behavior: "allow" };
    if (prefixes.hitl && toolName.startsWith(prefixes.hitl)) {
      const shortName = toolName.slice(prefixes.hitl.length);
      const decision = await requestApproval(
        ctx,
        `*${shortName}* (gateway): \`${truncate(JSON.stringify(input), 300)}\``,
        opts.signal,
      );
      if (decision === "allow" || decision === "allow_all") return { behavior: "allow" };
      return {
        behavior: "deny",
        message:
          decision === "deny"
            ? "Jon denied this tool call. Adjust your approach or conclude."
            : "No approval arrived in time. Conclude with what you have.",
      };
    }
    postActionLine(ctx, `⛔ *${toolName}*: \`${truncate(JSON.stringify(input), 300)}\` — blocked (not permitted here)`);
    return {
      behavior: "deny",
      message: `${toolName} is not available. Use the research tools, or finish with what you have.`,
    };
  };
}

function btn(text: string, actionId: string, value: string, style?: "primary" | "danger") {
  return {
    type: "button" as const,
    text: { type: "plain_text" as const, text },
    action_id: actionId,
    value,
    ...(style ? { style } : {}),
  };
}

// Human-in-the-loop gate: every research tool call becomes Approve/Deny
// buttons in the Slack thread. Unanswered requests deny on timeout.
import crypto from "node:crypto";
import type { App } from "@slack/bolt";
import type { CanUseTool } from "@anthropic-ai/claude-agent-sdk";
import type { Config } from "./config";
import { truncate } from "./slackfmt";
import { log, logErr } from "./log";

const RESEARCH_TOOLS = new Set(["WebSearch", "WebFetch"]);

type Decision = "allow" | "allow_all" | "deny" | "timeout" | "aborted";

type PendingApproval = {
  resolve: (d: Decision) => void;
};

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

export function describeToolCall(toolName: string, input: Record<string, unknown>): string {
  if (toolName === "WebSearch" && typeof input.query === "string") {
    return `*WebSearch*: \`${truncate(input.query, 300)}\``;
  }
  if (toolName === "WebFetch" && typeof input.url === "string") {
    const prompt = typeof input.prompt === "string" ? `\n> ${truncate(input.prompt, 200)}` : "";
    return `*WebFetch*: ${truncate(input.url, 300)}${prompt}`;
  }
  return `*${toolName}*: \`${truncate(JSON.stringify(input), 400)}\``;
}

export function makeApprovalGate(deps: {
  app: App;
  cfg: Config;
  channel: string;
  threadTs: string;
  getAutoApprove: () => boolean;
  setAutoApprove: () => void;
}): CanUseTool {
  const postLine = (text: string) =>
    deps.app.client.chat
      .postMessage({ channel: deps.channel, thread_ts: deps.threadTs, text, unfurl_links: false })
      .catch((err) => logErr("approval", "failed to post action line", err));

  return async (toolName, input, opts) => {
    if (!RESEARCH_TOOLS.has(toolName)) {
      void postLine(`⛔ ${describeToolCall(toolName, input)} — blocked (not permitted here)`);
      return {
        behavior: "deny",
        message: `${toolName} is not permitted in clarissa research sessions. Use WebSearch/WebFetch, or finish with what you have.`,
      };
    }
    if (deps.getAutoApprove()) {
      // Still show the action so the thread stays a complete trace.
      void postLine(`⚙️ ${describeToolCall(toolName, input)} — auto-approved`);
      return { behavior: "allow" };
    }

    const requestId = crypto.randomUUID();
    const desc = describeToolCall(toolName, input);

    const posted = await deps.app.client.chat.postMessage({
      channel: deps.channel,
      thread_ts: deps.threadTs,
      text: `Approval needed — ${toolName}`,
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
      const timer = setTimeout(() => finish("timeout"), deps.cfg.approvalTimeoutMin * 60_000);
      const onAbort = () => finish("aborted");
      opts.signal.addEventListener("abort", onAbort, { once: true });
      const finish = (d: Decision) => {
        clearTimeout(timer);
        opts.signal.removeEventListener("abort", onAbort);
        pending.delete(requestId);
        resolve(d);
      };
      pending.set(requestId, { resolve: finish });
    });

    const outcome: Record<Decision, string> = {
      allow: "✅ approved",
      allow_all: "✅ approved — auto-approving the rest of this thread",
      deny: "❌ denied",
      timeout: `⏱️ no answer in ${deps.cfg.approvalTimeoutMin} min — denied`,
      aborted: "⚪ research ended before a decision",
    };
    if (posted.ts) {
      await deps.app.client.chat
        .update({
          channel: deps.channel,
          ts: posted.ts,
          text: `${toolName}: ${outcome[decision]}`,
          blocks: [
            { type: "section", text: { type: "mrkdwn", text: `🔐 ${desc}` } },
            { type: "context", elements: [{ type: "mrkdwn", text: outcome[decision] }] },
          ],
        })
        .catch((err) => logErr("approval", "failed to update approval message", err));
    }
    log("approval", `${toolName} → ${decision}`);

    if (decision === "allow") return { behavior: "allow" };
    if (decision === "allow_all") {
      deps.setAutoApprove();
      return { behavior: "allow" };
    }
    return {
      behavior: "deny",
      message:
        decision === "deny"
          ? "Jon denied this tool call. Adjust your approach or wrap up with what you have."
          : "No human approval arrived in time. Wrap up with what you have.",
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

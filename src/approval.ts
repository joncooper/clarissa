// Human-in-the-loop machinery: Approve/Deny buttons in the thread, plus the
// action-trace lines that keep the thread a complete record. Policy about
// WHICH calls need approval lives in the research tools themselves
// (src/research-tools.ts) — this module just asks and records.
import crypto from "node:crypto";
import type { App } from "@slack/bolt";
import type { CanUseTool } from "@anthropic-ai/claude-agent-sdk";
import type { Config } from "./config";
import { appendDecision } from "./db";
import {
  isApprovalActionAuthorized,
  type ApprovalActionBinding,
  type ApprovalActionAttempt,
} from "./authz";
import { escapeMrkdwn, truncate } from "./slackfmt";
import { log, logErr } from "./log";

export type Decision = "allow" | "deny" | "timeout" | "aborted";

export type ApprovalRequest = {
  /** Fixed, application-owned label (for example, "search"). */
  tool: string;
  /** Fixed, application-owned provider label. */
  provider: string;
  /** Host parsed from trusted configuration, never from the requested input. */
  host: string;
  /** Model-controlled input. It must fit in full after normalization to be approvable. */
  detail: string;
};

const MAX_APPROVAL_DETAIL_CHARS = 300;
const MAX_APPROVAL_LABEL_CHARS = 80;

export type ApprovalContext = {
  app: App;
  cfg: Config;
  channel: string;
  threadTs: string;
  allowedUserIds: ReadonlySet<string>;
};

type ResolvedDecision = { decision: Decision; actorUserId?: string };
type PendingApproval = {
  bindings: ReadonlyMap<string, ApprovalActionBinding>;
  resolve: (result: ResolvedDecision) => void;
};
const pending = new Map<string, PendingApproval>();

export function registerApprovalActions(app: App): void {
  const wire = (actionId: string, decision: Decision) => {
    app.action(actionId, async ({ ack, action, body }) => {
      await ack();
      const requestId = (action as { value?: string }).value ?? "";
      const request = pending.get(requestId);
      const binding = request?.bindings.get(actionId);
      if (!request || !binding) return;

      const attempt = approvalActionAttempt(body, requestId, actionId);
      if (!isApprovalActionAuthorized(binding, attempt)) {
        log(
          "approval",
          `ignored unauthorized ${actionId} by ${attempt.userId ?? "unknown"} in ${attempt.channelId ?? "unknown"}`,
        );
        return;
      }
      request.resolve({ decision, actorUserId: attempt.userId });
    });
  };
  wire("tool_allow", "allow");
  wire("tool_deny", "deny");
}

/** Post a non-interactive trace line (⛔ blocked, …). */
export function postActionLine(ctx: ApprovalContext, text: string): void {
  void ctx.app.client.chat
    .postMessage({ channel: ctx.channel, thread_ts: ctx.threadTs, text, unfurl_links: false })
    .catch((err) => logErr("approval", "failed to post action line", err));
}

/** Ask an authorized operator in the thread; resolves deny on timeout or abort. */
export async function requestApproval(
  ctx: ApprovalContext,
  request: ApprovalRequest,
  signal?: AbortSignal,
): Promise<Decision> {
  if (ctx.allowedUserIds.size === 0) {
    postActionLine(ctx, "⛔ Approval blocked: no authorized Slack operator is configured.");
    return "deny";
  }
  const requestId = crypto.randomUUID();
  const expiresAt = Date.now() + ctx.cfg.approvalTimeoutMin * 60_000;
  const display = approvalDisplay(request);
  if (display.detail.length > MAX_APPROVAL_DETAIL_CHARS) {
    const digest = crypto.createHash("sha256").update(display.detail).digest("hex");
    const trace =
      `⛔ Approval blocked: ${escapeMrkdwn(display.tool)} via ${escapeMrkdwn(display.provider)} ` +
      `(${escapeMrkdwn(display.host)}) has ${display.detail.length} normalized input characters; ` +
      `maximum ${MAX_APPROVAL_DETAIL_CHARS}; sha256=${digest}.`;
    postActionLine(ctx, trace);
    appendDecision(ctx.cfg.stateDir, {
      type: "tool_approval_rejected",
      threadTs: ctx.threadTs,
      requestId,
      decision: "deny",
      reason: "approval_detail_too_long",
      tool: display.tool,
      provider: display.provider,
      host: display.host,
      detailChars: display.detail.length,
      detailSha256: digest,
    });
    log(
      "approval",
      `${display.tool} via ${display.provider} (${display.host}) blocked before approval: ` +
        `${display.detail.length} chars, sha256=${digest}`,
    );
    return "deny";
  }
  const fallback = `Approval needed for ${display.tool} via ${display.provider} (${display.host})`;

  const posted = await ctx.app.client.chat.postMessage({
    channel: ctx.channel,
    thread_ts: ctx.threadTs,
    text: fallback,
    mrkdwn: false,
    unfurl_links: false,
    blocks: [
      { type: "header", text: { type: "plain_text", text: "🔐 Approval needed" } },
      {
        type: "section",
        fields: [
          { type: "plain_text", text: `Tool\n${display.tool}` },
          { type: "plain_text", text: `Provider\n${display.provider}` },
          { type: "plain_text", text: `Host\n${display.host}` },
        ],
      },
      {
        type: "section",
        text: {
          type: "plain_text",
          text: `Requested input (untrusted)\n${display.detail}`,
        },
      },
      {
        type: "actions",
        elements: [
          btn("✅ Approve", "tool_allow", requestId, "primary"),
          btn("❌ Deny", "tool_deny", requestId, "danger"),
        ],
      },
    ],
  });

  const messageTs = posted.ts ?? "";
  if (!messageTs) {
    log("approval", "approval message had no timestamp — denying");
    return "deny";
  }
  const bindings = new Map(
    ["tool_allow", "tool_deny"].map((actionId) => [
      actionId,
      {
        requestId,
        actionId,
        channelId: ctx.channel,
        threadTs: ctx.threadTs,
        messageTs,
        allowedUserIds: ctx.allowedUserIds,
        expiresAt,
      } satisfies ApprovalActionBinding,
    ]),
  );

  const result = await new Promise<ResolvedDecision>((resolve) => {
    let settled = false;
    const timer = setTimeout(() => finish({ decision: "timeout" }), Math.max(0, expiresAt - Date.now()));
    const onAbort = () => finish({ decision: "aborted" });
    signal?.addEventListener("abort", onAbort, { once: true });
    const finish = (resolved: ResolvedDecision) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      pending.delete(requestId);
      resolve(resolved);
    };
    pending.set(requestId, { bindings, resolve: finish });
  });
  const { decision } = result;

  const outcome: Record<Decision, string> = {
    allow: "✅ approved",
    deny: "❌ denied",
    timeout: `⏱️ no answer in ${ctx.cfg.approvalTimeoutMin} min — denied`,
    aborted: "⚪ research ended before a decision",
  };
  if (posted.ts) {
    await ctx.app.client.chat
      .update({
        channel: ctx.channel,
        ts: posted.ts,
        text: `${fallback}: ${outcome[decision]}`,
        blocks: [
          { type: "header", text: { type: "plain_text", text: "🔐 Approval request" } },
          {
            type: "section",
            fields: [
              { type: "plain_text", text: `Tool\n${display.tool}` },
              { type: "plain_text", text: `Provider\n${display.provider}` },
              { type: "plain_text", text: `Host\n${display.host}` },
            ],
          },
          {
            type: "section",
            text: {
              type: "plain_text",
              text: `Requested input (untrusted)\n${display.detail}`,
            },
          },
          { type: "context", elements: [{ type: "plain_text", text: outcome[decision] }] },
        ],
      })
      .catch((err) => logErr("approval", "failed to update approval message", err));
  }
  appendDecision(ctx.cfg.stateDir, {
    type: "tool_approval",
    threadTs: ctx.threadTs,
    requestId,
    decision,
    actorUserId: result.actorUserId ?? null,
    description: truncate(
      `tool=${display.tool}; provider=${display.provider}; host=${display.host}; input=${display.detail}`,
      700,
    ),
  });
  const logDescription = `${display.tool} via ${display.provider} (${display.host}): ${display.detail}`;
  log(
    "approval",
    `${truncate(logDescription, 120)} → ${decision}${result.actorUserId ? ` by ${result.actorUserId}` : ""}`,
  );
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
      const rawDetail = `remote tool=${shortName}; input=${JSON.stringify(input)}`;
      const canonicalDetail = normalizeApprovalDetail(rawDetail);
      if (canonicalDetail !== rawDetail) {
        const digest = crypto.createHash("sha256").update(rawDetail).digest("hex");
        postActionLine(
          ctx,
          `⛔ Gateway call blocked: its input cannot be represented exactly in the approval UI; sha256=${digest}.`,
        );
        return {
          behavior: "deny",
          message: "Gateway input could not be represented exactly for operator approval.",
        };
      }
      const decision = await requestApproval(
        ctx,
        {
          tool: "gateway call",
          provider: "agentgateway",
          host: approvalHost(ctx.cfg.gatewayMcpUrl),
          detail: canonicalDetail,
        },
        opts.signal,
      );
      if (decision === "allow") return { behavior: "allow", updatedInput: input };
      return {
        behavior: "deny",
        message:
          decision === "deny"
            ? "The operator denied this tool call. Adjust your approach or conclude."
            : "No approval arrived in time. Conclude with what you have.",
      };
    }
    postActionLine(
      ctx,
      `⛔ *${escapeMrkdwn(toolName)}*: \`${escapeMrkdwn(truncate(JSON.stringify(input), 300))}\` — blocked (not permitted here)`,
    );
    return {
      behavior: "deny",
      message: `${toolName} is not available. Use the research tools, or finish with what you have.`,
    };
  };
}

/** Canonicalize attacker-controlled layout/control characters without hiding any suffix. */
export function normalizeApprovalDetail(value: string): string {
  return canonicalApprovalText(value, "(empty)");
}

/** Return only the endpoint host so paths/query data cannot masquerade as approval context. */
export function approvalHost(endpoint: string | undefined): string {
  if (!endpoint) return "configured endpoint";
  try {
    return normalizeApprovalText(new URL(endpoint).host, MAX_APPROVAL_LABEL_CHARS, "configured endpoint");
  } catch {
    return "configured endpoint";
  }
}

function approvalDisplay(request: ApprovalRequest): ApprovalRequest {
  return {
    tool: normalizeApprovalText(request.tool, MAX_APPROVAL_LABEL_CHARS, "unknown tool"),
    provider: normalizeApprovalText(request.provider, MAX_APPROVAL_LABEL_CHARS, "unknown provider"),
    host: normalizeApprovalText(request.host, MAX_APPROVAL_LABEL_CHARS, "configured endpoint"),
    detail: normalizeApprovalDetail(request.detail),
  };
}

function normalizeApprovalText(value: string, maxChars: number, fallback: string): string {
  return truncate(canonicalApprovalText(value, fallback), maxChars);
}

function canonicalApprovalText(value: string, fallback: string): string {
  const normalized = value
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/gu, " ")
    .replace(/\s+/gu, " ")
    .trim();
  return normalized || fallback;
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

type SlackActionBody = {
  user?: { id?: string };
  channel?: { id?: string };
  message?: { ts?: string; thread_ts?: string };
  container?: { channel_id?: string; message_ts?: string; thread_ts?: string };
};

function approvalActionAttempt(
  body: unknown,
  requestId: string,
  actionId: string,
): ApprovalActionAttempt {
  const payload = body as SlackActionBody;
  return {
    requestId,
    actionId,
    userId: payload.user?.id,
    channelId: payload.channel?.id ?? payload.container?.channel_id,
    threadTs: payload.message?.thread_ts ?? payload.container?.thread_ts,
    messageTs: payload.message?.ts ?? payload.container?.message_ts,
  };
}

// Thin wrapper around the Claude Agent SDK. All model calls go through here.
// Hermetic on purpose: settingSources [] means no user/project settings, no
// CLAUDE.md, no skills, and no pre-approved permission rules — every tool call
// routes through the canUseTool gate we pass in.
import fs from "node:fs";
import path from "node:path";
import { query, type CanUseTool, type McpServerConfig } from "@anthropic-ai/claude-agent-sdk";
import { logErr } from "./log";

export type AgentRunOpts = {
  prompt: string;
  systemPrompt?: string;
  model?: string;
  /** Exact built-in tool surface. [] = no built-in tools. */
  tools: string[];
  /** In-process (or external) MCP servers providing additional tools. */
  mcpServers?: Record<string, McpServerConfig>;
  canUseTool?: CanUseTool;
  resume?: string;
  maxTurns?: number;
  timeoutMs?: number;
  cwd?: string;
  onSessionId?: (id: string) => void;
  /** Interim narration: assistant text that precedes tool calls (not the final answer). */
  onNarration?: (text: string) => void;
};

export type AgentRunResult = {
  text: string;
  sessionId: string | null;
  isError: boolean;
  errorSubtype?: string;
  costUsd?: number;
  numTurns?: number;
};

/** canUseTool that refuses everything — used for no-tools calls as belt and braces. */
export const denyAllTools: CanUseTool = async (toolName) => ({
  behavior: "deny",
  message: `Tool ${toolName} is not available in this context.`,
});

export async function runAgent(o: AgentRunOpts): Promise<AgentRunResult> {
  if (o.cwd) fs.mkdirSync(o.cwd, { recursive: true });

  const q = query({
    prompt: o.prompt,
    options: {
      model: o.model,
      tools: o.tools,
      mcpServers: o.mcpServers,
      canUseTool: o.canUseTool ?? denyAllTools,
      permissionMode: "default",
      settingSources: [],
      systemPrompt: o.systemPrompt,
      resume: o.resume,
      maxTurns: o.maxTurns,
      cwd: o.cwd,
    },
  });

  let timedOut = false;
  const timer = o.timeoutMs
    ? setTimeout(() => {
        timedOut = true;
        void q.interrupt().catch(() => {});
      }, o.timeoutMs)
    : null;

  let sessionId: string | null = null;
  let lastAssistantText = "";
  let result: AgentRunResult | null = null;

  try {
    for await (const message of q) {
      if (message.type === "system" && message.subtype === "init") {
        sessionId = message.session_id;
        o.onSessionId?.(message.session_id);
      } else if (message.type === "assistant") {
        const blocks = message.message.content;
        const text = blocks.flatMap((b) => (b.type === "text" ? [b.text] : [])).join("\n");
        if (text.trim()) {
          lastAssistantText = text;
          // Text alongside tool_use blocks is working narration, not the answer.
          if (blocks.some((b) => b.type === "tool_use")) o.onNarration?.(text.trim());
        }
      } else if (message.type === "result") {
        const meta = message as { total_cost_usd?: number; num_turns?: number };
        if (message.subtype === "success") {
          result = {
            text: message.result,
            sessionId,
            isError: false,
            costUsd: meta.total_cost_usd,
            numTurns: meta.num_turns,
          };
        } else {
          result = {
            text: lastAssistantText,
            sessionId,
            isError: true,
            errorSubtype: message.subtype,
            costUsd: meta.total_cost_usd,
            numTurns: meta.num_turns,
          };
        }
      }
    }
  } catch (err) {
    logErr("agent", "query stream failed", err);
    return { text: lastAssistantText, sessionId, isError: true, errorSubtype: "stream_error" };
  } finally {
    if (timer) clearTimeout(timer);
  }

  if (result) {
    if (timedOut) result.errorSubtype = result.errorSubtype ?? "timeout";
    return result;
  }
  return {
    text: lastAssistantText,
    sessionId,
    isError: true,
    errorSubtype: timedOut ? "timeout" : "no_result",
  };
}

export function agentWorkspaceDir(stateDir: string): string {
  return path.join(stateDir, "agent-home");
}

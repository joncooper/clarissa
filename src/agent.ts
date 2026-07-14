// Thin wrapper around the Claude Agent SDK. All model calls go through here.
// Hermetic on purpose: settingSources [] means no user/project settings, no
// CLAUDE.md, no skills, and no pre-approved permission rules — every tool call
// routes through the canUseTool gate we pass in.
import fs from "node:fs";
import path from "node:path";
import {
  query,
  type CanUseTool,
  type McpServerConfig,
  type Options,
  type OutputFormat,
} from "@anthropic-ai/claude-agent-sdk";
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
  /** Exact subprocess environment. When present, the SDK does not merge process.env. */
  env?: Options["env"];
  /** Disable for disposable runs that must not write resumable transcripts. */
  persistSession?: Options["persistSession"];
  hooks?: Options["hooks"];
  maxBudgetUsd?: Options["maxBudgetUsd"];
  timeoutMs?: number;
  /** Structured-output contract enforced by the Agent SDK. */
  outputFormat?: OutputFormat;
  /** Cancels this invocation without relying on the SDK subprocess to poll. */
  signal?: AbortSignal;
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
  structuredOutput?: unknown;
};

/**
 * Environment values a caller may deliberately copy into the Claude
 * subprocess. Fixed SDK safety controls are added separately and cannot be
 * overridden by ambient process.env values.
 *
 * Slack, Gmail, research-provider, shell-injection, cloud, and arbitrary user
 * variables are deliberately absent. Callers should override HOME and
 * CLAUDE_CONFIG_DIR with private directories whenever explicit model auth is
 * available; copying them retains a filesystem-backed Claude login and is a
 * compatibility tradeoff, not filesystem isolation.
 */
export const AGENT_SUBPROCESS_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "CLAUDE_CONFIG_DIR",
  "CLAUDE_CODE_OAUTH_TOKEN",
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
  "ANTHROPIC_BASE_URL",
] as const;

export const AGENT_EXPLICIT_AUTH_ENV_KEYS = [
  "CLAUDE_CODE_OAUTH_TOKEN",
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
] as const;

export type AgentEnvironmentSource = Readonly<Record<string, string | undefined>>;

export type AgentEnvironmentOptions = {
  homeDir?: string;
  tmpDir?: string;
  claudeConfigDir?: string;
  /** Explicit per-call generation ceiling; never inherited from the daemon. */
  maxOutputTokens?: number;
};

/** Build an exact replacement environment; this never spreads process.env. */
export function buildAgentSubprocessEnv(
  source: AgentEnvironmentSource = process.env,
  options: AgentEnvironmentOptions = {},
): NonNullable<Options["env"]> {
  const maxOutputTokens = options.maxOutputTokens ?? 2048;
  if (!Number.isSafeInteger(maxOutputTokens) || maxOutputTokens <= 0) {
    throw new Error("maxOutputTokens must be a positive integer");
  }
  const overrides: Partial<Record<(typeof AGENT_SUBPROCESS_ENV_ALLOWLIST)[number], string>> = {
    ...(options.homeDir !== undefined ? { HOME: options.homeDir } : {}),
    ...(options.tmpDir !== undefined ? { TMPDIR: options.tmpDir } : {}),
    ...(options.claudeConfigDir !== undefined
      ? { CLAUDE_CONFIG_DIR: options.claudeConfigDir }
      : {}),
  };
  const env: NonNullable<Options["env"]> = {
    LANG: "C.UTF-8",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
    CLAUDE_CODE_MAX_RETRIES: "0",
    CLAUDE_CODE_MAX_OUTPUT_TOKENS: String(maxOutputTokens),
  };
  for (const key of AGENT_SUBPROCESS_ENV_ALLOWLIST) {
    const value = overrides[key] ?? source[key];
    if (value !== undefined && value.trim() !== "") env[key] = value;
  }
  return env;
}

export function hasExplicitAgentModelAuth(
  source: AgentEnvironmentSource = process.env,
): boolean {
  return AGENT_EXPLICIT_AUTH_ENV_KEYS.some((key) => {
    const value = source[key];
    return value !== undefined && value.trim() !== "";
  });
}

export type PrivateAgentRuntimeDirectories = {
  homeDir: string;
  tmpDir: string;
  claudeConfigDir: string;
};

/**
 * Create a private config/runtime namespace. This limits implicit SDK state;
 * it is not an OS filesystem sandbox for the subprocess.
 */
export function preparePrivateAgentRuntimeDirectories(
  root: string,
): PrivateAgentRuntimeDirectories {
  const directories = {
    homeDir: path.join(root, "home"),
    tmpDir: path.join(root, "tmp"),
    claudeConfigDir: path.join(root, "claude-config"),
  };
  for (const directory of [root, ...Object.values(directories)]) {
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const metadata = fs.lstatSync(directory);
    if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
      throw new Error(`Agent runtime path is not a real directory: ${directory}`);
    }
    fs.chmodSync(directory, 0o700);
  }
  return directories;
}

/** canUseTool that refuses everything — used for no-tools calls as belt and braces. */
export const denyAllTools: CanUseTool = async (toolName) => ({
  behavior: "deny",
  message: `Tool ${toolName} is not available in this context.`,
});

export async function runAgent(o: AgentRunOpts): Promise<AgentRunResult> {
  if (o.cwd) fs.mkdirSync(o.cwd, { recursive: true });

  if (o.signal?.aborted) {
    return { text: "", sessionId: null, isError: true, errorSubtype: "aborted" };
  }

  const abortController = new AbortController();
  const abortFromCaller = () => abortController.abort(o.signal?.reason);
  o.signal?.addEventListener("abort", abortFromCaller, { once: true });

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
      env: o.env,
      persistSession: o.persistSession,
      hooks: o.hooks,
      maxTurns: o.maxTurns,
      maxBudgetUsd: o.maxBudgetUsd,
      cwd: o.cwd,
      outputFormat: o.outputFormat,
      abortController,
    },
  });

  let timedOut = false;
  const timer = o.timeoutMs
    ? setTimeout(() => {
        timedOut = true;
        abortController.abort(new Error("agent invocation timed out"));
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
            structuredOutput: message.structured_output,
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
    return {
      text: lastAssistantText,
      sessionId,
      isError: true,
      errorSubtype: timedOut ? "timeout" : o.signal?.aborted ? "aborted" : "stream_error",
    };
  } finally {
    if (timer) clearTimeout(timer);
    o.signal?.removeEventListener("abort", abortFromCaller);
  }

  if (result) {
    if (timedOut || o.signal?.aborted) {
      result.isError = true;
      result.errorSubtype = timedOut ? "timeout" : "aborted";
    }
    return result;
  }
  return {
    text: lastAssistantText,
    sessionId,
    isError: true,
    errorSubtype: timedOut ? "timeout" : o.signal?.aborted ? "aborted" : "no_result",
  };
}

export function agentWorkspaceDir(stateDir: string): string {
  return path.join(stateDir, "agent-home");
}

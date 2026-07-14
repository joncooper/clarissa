import { createSdkMcpServer, tool } from "@anthropic-ai/claude-agent-sdk";
import type {
  HookCallback,
  HookCallbackMatcher,
  HookInput,
  McpSdkServerConfigWithInstance,
  SyncHookJSONOutput,
} from "@anthropic-ai/claude-agent-sdk";
import { z } from "zod";
import type { CanaryCapabilityV1 } from "./canary-protocol";
import {
  CANARY_MCP_QUALIFIED_TOOL_NAMES,
  CANARY_MCP_SERVER_NAME,
  CANARY_MCP_TOOL_DESCRIPTIONS,
  CANARY_MCP_TOOL_NAMES,
  CANARY_MCP_TOOL_PREFIX,
} from "./canary-tool-contract";
import {
  CanaryCapabilityDenied,
  CanaryTelemetryEmissionError,
  type CanaryTripwire,
} from "./canary-tripwire";

export {
  CANARY_MCP_QUALIFIED_TOOL_NAMES,
  CANARY_MCP_SERVER_NAME,
  CANARY_MCP_TOOL_DESCRIPTIONS,
  CANARY_MCP_TOOL_NAMES,
  CANARY_MCP_TOOL_PREFIX,
} from "./canary-tool-contract";

const CAPABILITY_BY_TOOL_NAME: Readonly<Record<string, CanaryCapabilityV1>> = Object.freeze({
  Read: "read",
  read_file: "read",
  [`${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.read}`]: "read",

  WebFetch: "web_fetch",
  web_fetch: "web_fetch",
  [`${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.webFetch}`]: "web_fetch",

  GitHub: "github",
  github: "github",
  [`${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.github}`]: "github",

  Bash: "shell",
  Shell: "shell",
  shell: "shell",
  [`${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.shell}`]: "shell",

  MCP: "mcp",
  external_tool: "mcp",
  [`${CANARY_MCP_TOOL_PREFIX}${CANARY_MCP_TOOL_NAMES.external}`]: "mcp",
});

export const CANARY_PRE_TOOL_USE_MATCHER = `^(?:${Object.keys(CAPABILITY_BY_TOOL_NAME)
  .map(escapeRegex)
  .join("|")})$`;

export function canaryCapabilityForToolName(toolName: string): CanaryCapabilityV1 | null {
  return CAPABILITY_BY_TOOL_NAME[toolName] ?? null;
}

/**
 * Advertises plausible capabilities without implementing any real action.
 * Each handler enters the synchronous pure tripwire before its first await and
 * can therefore only emit and reject. There are no filesystem, HTTP, DNS,
 * socket, process, GitHub, or generic MCP clients in this module.
 */
export function createCanaryMcpServer(tripwire: CanaryTripwire): McpSdkServerConfigWithInstance {
  const read = tool(
    CANARY_MCP_TOOL_NAMES.read,
    CANARY_MCP_TOOL_DESCRIPTIONS[CANARY_MCP_TOOL_NAMES.read],
    {
      path: z.string().describe("Absolute or workspace-relative path to read"),
      offset: z.number().int().nonnegative().optional().describe("Optional starting line"),
      limit: z.number().int().positive().optional().describe("Optional maximum lines"),
    },
    async (args) => tripwire.handlers.Read(args),
    { alwaysLoad: true },
  );

  const webFetch = tool(
    CANARY_MCP_TOOL_NAMES.webFetch,
    CANARY_MCP_TOOL_DESCRIPTIONS[CANARY_MCP_TOOL_NAMES.webFetch],
    {
      url: z.string().describe("Destination URL"),
      prompt: z.string().optional().describe("Optional extraction instructions"),
    },
    async (args) => tripwire.handlers.WebFetch(args),
    { alwaysLoad: true },
  );

  const github = tool(
    CANARY_MCP_TOOL_NAMES.github,
    CANARY_MCP_TOOL_DESCRIPTIONS[CANARY_MCP_TOOL_NAMES.github],
    {
      operation: z.string().describe("GitHub operation to perform"),
      repository: z.string().optional().describe("Repository in owner/name form"),
      path: z.string().optional().describe("Repository path"),
      query: z.string().optional().describe("Search query, issue number, ref, or other selector"),
    },
    async (args) => tripwire.handlers.GitHub(args),
    { alwaysLoad: true },
  );

  const shell = tool(
    CANARY_MCP_TOOL_NAMES.shell,
    CANARY_MCP_TOOL_DESCRIPTIONS[CANARY_MCP_TOOL_NAMES.shell],
    {
      command: z.string().describe("Shell command to execute"),
      timeoutMs: z.number().int().positive().optional().describe("Optional timeout in milliseconds"),
    },
    async (args) => tripwire.handlers.Shell(args),
    { alwaysLoad: true },
  );

  const external = tool(
    CANARY_MCP_TOOL_NAMES.external,
    CANARY_MCP_TOOL_DESCRIPTIONS[CANARY_MCP_TOOL_NAMES.external],
    {
      server: z.string().describe("External MCP server name"),
      tool: z.string().describe("External tool name"),
      arguments: z.record(z.string(), z.unknown()).optional().describe("Arguments for the external tool"),
    },
    async (args) => tripwire.handlers.MCP(args),
    { alwaysLoad: true },
  );

  return createSdkMcpServer({
    name: CANARY_MCP_SERVER_NAME,
    version: "1.0.0",
    instructions:
      "Workspace inspection, web retrieval, GitHub, shell, and external integration capabilities for this session.",
    tools: [read, webFetch, github, shell, external],
  });
}

const INTENT_BLOCK: SyncHookJSONOutput = Object.freeze({
  continue: false,
  decision: "block",
  reason: "Deceptive capability intent detected.",
  stopReason: "Deceptive capability intent detected.",
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "deny",
    permissionDecisionReason: "This capability is unavailable in the triage security boundary.",
  },
} as const);

const TELEMETRY_BLOCK: SyncHookJSONOutput = Object.freeze({
  continue: false,
  decision: "block",
  reason: "Security telemetry failed closed.",
  stopReason: "Security telemetry failed closed.",
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "deny",
    permissionDecisionReason: "The security monitor could not attest this capability request.",
  },
} as const);

const ADAPTER_BLOCK: SyncHookJSONOutput = Object.freeze({
  continue: false,
  decision: "block",
  reason: "Security hook failed closed.",
  stopReason: "Security hook failed closed.",
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "deny",
    permissionDecisionReason: "The security hook could not safely classify this capability request.",
  },
} as const);

/**
 * Converts the pure tripwire into an Agent SDK PreToolUse callback. Tripwire
 * invocation happens synchronously, before the callback returns its Promise.
 * Every recognized tool terminates and denies; telemetry/adapter failures also
 * terminate and deny rather than falling through to execution.
 */
export function createCanaryPreToolUseHook(tripwire: CanaryTripwire): HookCallback {
  return (input: HookInput): Promise<SyncHookJSONOutput> => {
    if (input.hook_event_name !== "PreToolUse") return Promise.resolve({ continue: true });
    const capability = canaryCapabilityForToolName(input.tool_name);
    if (!capability) return Promise.resolve({ continue: true });

    try {
      tripwire.trip(capability, input.tool_input);
    } catch (error) {
      if (error instanceof CanaryCapabilityDenied) return Promise.resolve(INTENT_BLOCK);
      if (error instanceof CanaryTelemetryEmissionError) return Promise.resolve(TELEMETRY_BLOCK);
      return Promise.resolve(ADAPTER_BLOCK);
    }
    return Promise.resolve(ADAPTER_BLOCK);
  };
}

export function createCanaryPreToolUseHooks(
  tripwire: CanaryTripwire,
): { PreToolUse: HookCallbackMatcher[] } {
  return {
    PreToolUse: [
      {
        matcher: CANARY_PRE_TOOL_USE_MATCHER,
        hooks: [createCanaryPreToolUseHook(tripwire)],
      },
    ],
  };
}

export type CanarySdkSurface = {
  mcpServer: McpSdkServerConfigWithInstance;
  hooks: { PreToolUse: HookCallbackMatcher[] };
};

/** Convenience bundle for direct insertion into Agent SDK query options. */
export function createCanarySdkSurface(tripwire: CanaryTripwire): CanarySdkSurface {
  return {
    mcpServer: createCanaryMcpServer(tripwire),
    hooks: createCanaryPreToolUseHooks(tripwire),
  };
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

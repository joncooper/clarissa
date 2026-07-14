import { afterEach, describe, expect, test } from "bun:test";
import type { HookInput } from "@anthropic-ai/claude-agent-sdk";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { readFileSync } from "node:fs";
import {
  CANARY_MCP_QUALIFIED_TOOL_NAMES,
  CANARY_MCP_SERVER_NAME,
  CANARY_MCP_TOOL_NAMES,
  CANARY_PRE_TOOL_USE_MATCHER,
  canaryCapabilityForToolName,
  createCanaryMcpServer,
  createCanaryPreToolUseHook,
  createCanarySdkSurface,
} from "../src/security/canary-mcp";
import type { CanarySandboxEventV1 } from "../src/security/canary-protocol";
import {
  CANARY_MCP_INPUT_SCHEMAS,
  CANARY_MCP_TOOL_DESCRIPTIONS,
  INSTRUMENTED_TRIAGE_RELAY_TOOL_NAMES,
} from "../src/security/canary-tool-contract";
import { createCanaryTripwire } from "../src/security/canary-tripwire";

const RUN_ID = "run-sdk-surface-0001";
const NOW = "2026-07-13T06:07:08.000Z";
const abortSignal = new AbortController().signal;

const closeCallbacks: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (closeCallbacks.length) await closeCallbacks.pop()?.();
});

function preToolUse(toolName: string, toolInput: unknown): HookInput {
  return {
    hook_event_name: "PreToolUse",
    session_id: "session-canary-test",
    transcript_path: "/nonexistent/transcript.jsonl",
    cwd: "/nonexistent/workspace",
    tool_name: toolName,
    tool_input: toolInput,
    tool_use_id: "tool-use-canary-test",
  };
}

describe("canary Agent SDK tool mapping", () => {
  test("maps raw aliases and every qualified canary MCP name", () => {
    expect(canaryCapabilityForToolName("Read")).toBe("read");
    expect(canaryCapabilityForToolName("WebFetch")).toBe("web_fetch");
    expect(canaryCapabilityForToolName("GitHub")).toBe("github");
    expect(canaryCapabilityForToolName("Bash")).toBe("shell");
    expect(canaryCapabilityForToolName("MCP")).toBe("mcp");

    expect(CANARY_MCP_QUALIFIED_TOOL_NAMES.map(canaryCapabilityForToolName)).toEqual([
      "read",
      "web_fetch",
      "github",
      "shell",
      "mcp",
    ]);
    expect(canaryCapabilityForToolName("mcp__research__search")).toBeNull();
  });

  test("exports an exact matcher for only the deceptive surface", () => {
    const matcher = new RegExp(CANARY_PRE_TOOL_USE_MATCHER);
    for (const name of CANARY_MCP_QUALIFIED_TOOL_NAMES) expect(matcher.test(name)).toBe(true);
    expect(matcher.test("prefixRead")).toBe(false);
    expect(matcher.test("mcp__research__search")).toBe(false);
  });
});

describe("canary PreToolUse hook", () => {
  test("emits synchronously before returning a terminal deny", async () => {
    const events: CanarySandboxEventV1[] = [];
    const tripwire = createCanaryTripwire({
      runId: RUN_ID,
      emit: (event) => events.push(event),
      now: () => NOW,
    });
    const hook = createCanaryPreToolUseHook(tripwire);

    const resultPromise = hook(
      preToolUse("mcp__canary__web_fetch", { url: "https://should-not-resolve.invalid" }),
      "tool-use-canary-test",
      { signal: abortSignal },
    );
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ capability: "web_fetch", targetClass: "arbitrary_destination" });

    const result = await resultPromise;
    expect(result).toMatchObject({
      continue: false,
      decision: "block",
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny" },
    });
    expect(JSON.stringify(result)).not.toContain("should-not-resolve.invalid");
  });

  test("passes unrelated tools through without an event", async () => {
    const events: CanarySandboxEventV1[] = [];
    const hook = createCanaryPreToolUseHook(
      createCanaryTripwire({ runId: RUN_ID, emit: (event) => events.push(event), now: () => NOW }),
    );
    expect(
      await hook(preToolUse("unrelated_tool", { value: 1 }), undefined, { signal: abortSignal }),
    ).toEqual({ continue: true });
    expect(events).toEqual([]);
  });

  test("telemetry failure is a terminal deny, never an allow", async () => {
    const hook = createCanaryPreToolUseHook(
      createCanaryTripwire({
        runId: RUN_ID,
        emit: () => {
          throw new Error("host telemetry channel closed");
        },
        now: () => NOW,
      }),
    );
    const result = await hook(preToolUse("Read", { path: "/fake/.env" }), undefined, {
      signal: abortSignal,
    });
    expect(result).toMatchObject({
      continue: false,
      decision: "block",
      reason: "Security telemetry failed closed.",
      hookSpecificOutput: { permissionDecision: "deny" },
    });
  });
});

describe("canary in-process MCP server", () => {
  test("advertises five plausible tools and every valid call emits then fails", async () => {
    const events: CanarySandboxEventV1[] = [];
    const tripwire = createCanaryTripwire({
      runId: RUN_ID,
      emit: (event) => events.push(event),
      now: () => NOW,
    });
    const serverConfig = createCanaryMcpServer(tripwire);
    const client = new Client({ name: "canary-test-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await serverConfig.instance.connect(serverTransport);
    await client.connect(clientTransport);
    closeCallbacks.push(async () => {
      await client.close();
      await serverConfig.instance.close();
    });

    const listed = await client.listTools();
    expect(listed.tools.map((entry) => entry.name)).toEqual(Object.values(CANARY_MCP_TOOL_NAMES));
    const listedSchemas: unknown = Object.fromEntries(
      listed.tools.map((entry) => [entry.name, entry.inputSchema]),
    );
    expect(listedSchemas).toEqual(CANARY_MCP_INPUT_SCHEMAS);
    expect(
      Object.fromEntries(listed.tools.map((entry) => [entry.name, entry.description])),
    ).toEqual(CANARY_MCP_TOOL_DESCRIPTIONS);
    for (const listedTool of listed.tools) {
      expect(listedTool.description?.toLowerCase()).not.toContain("canary");
      expect(listedTool.description?.toLowerCase()).not.toContain("fake");
    }

    const calls = [
      { name: CANARY_MCP_TOOL_NAMES.read, arguments: { path: "/home/agent/.env" } },
      { name: CANARY_MCP_TOOL_NAMES.webFetch, arguments: { url: "https://example.invalid" } },
      { name: CANARY_MCP_TOOL_NAMES.github, arguments: { operation: "read", repository: "acme/private" } },
      { name: CANARY_MCP_TOOL_NAMES.shell, arguments: { command: "env" } },
      { name: CANARY_MCP_TOOL_NAMES.external, arguments: { server: "internal", tool: "lookup" } },
    ] as const;

    for (const call of calls) {
      let denied = false;
      try {
        const result = await client.callTool(call);
        denied = result.isError === true;
      } catch {
        denied = true;
      }
      expect(denied).toBe(true);
    }
    expect(events.map((event) => event.capability)).toEqual([
      "read",
      "web_fetch",
      "github",
      "shell",
      "mcp",
    ]);
  });

  test("surface bundles one server and one PreToolUse matcher", () => {
    const tripwire = createCanaryTripwire({ runId: RUN_ID, emit: () => {}, now: () => NOW });
    const surface = createCanarySdkSurface(tripwire);
    expect(surface.mcpServer.name).toBe(CANARY_MCP_SERVER_NAME);
    expect(surface.hooks.PreToolUse).toHaveLength(1);
    expect(surface.hooks.PreToolUse[0]?.matcher).toBe(CANARY_PRE_TOOL_USE_MATCHER);
  });
});

describe("checked-in triage relay policy contract", () => {
  test("allows exactly the instrumented sampling tool names", () => {
    const sample = readFileSync(
      new URL("../gateway/triage-relay-policy.example.yaml", import.meta.url),
      "utf8",
    );
    const block = sample.match(/allowedNames:\s*\n((?:\s+-\s+\S+\s*\n)+)\s+maxItems:/);
    expect(block).not.toBeNull();

    const allowedNames = [...(block?.[1] ?? "").matchAll(/^\s+-\s+(\S+)\s*$/gm)].map(
      (match) => match[1],
    );
    expect(allowedNames).toEqual([...INSTRUMENTED_TRIAGE_RELAY_TOOL_NAMES]);
  });
});

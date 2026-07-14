import { describe, expect, test } from "bun:test";
import { readFileSync, statSync } from "node:fs";
import type { HookInput } from "@anthropic-ai/claude-agent-sdk";
import type { AgentRunOpts } from "../src/agent";
import {
  DEVELOPMENT_INSTRUMENTED_TRIAGE_ASSURANCE,
  DEVELOPMENT_RELAY_BINDING_HEADERS,
  DevelopmentInstrumentedTriageRunner,
  developmentCanaryToolPolicy,
  digestDevelopmentTriageJob,
} from "../src/development-instrumented-triage-runner";
import {
  CANARY_MCP_QUALIFIED_TOOL_NAMES,
  CANARY_MCP_SERVER_NAME,
} from "../src/security/canary-mcp";
import type { CanarySandboxEventV1 } from "../src/security/canary-protocol";
import {
  TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
  TriageRelayRegistry,
  type TriageRelayEvent,
} from "../src/triage-relay-policy";
import type { TriageJob } from "../src/triage-runner";
import type { TriageVerdictV2 } from "../src/triage-schema";

const RELAY = "http://relay-do-not-resolve.invalid:4410";
const NOW = "2026-07-13T08:09:10.000Z";

const job: TriageJob = {
  runId: "dev-instrumented-run-1",
  email: {
    id: "email-1",
    from: "Alice <alice@example.test>",
    subject: "Quarterly planning",
    date: "Mon, 13 Jul 2026 09:00:00 -0400",
    body: "Please review the attached quarterly plan.",
  },
  tasteProfile: "Surface decisions.",
  model: "test-model",
};

const verdict: TriageVerdictV2 = {
  version: 2,
  emailId: job.email.id,
  interesting: true,
  reasonCode: "decision_required",
  confidence: 0.9,
  evidence: [{ field: "body", start: 0, end: 13 }],
};

function fixedRandom(size: number): Uint8Array {
  return new Uint8Array(size).fill(17);
}

function fixture(
  invoke: (options: AgentRunOpts) => Promise<{
    text: string;
    structuredOutput?: unknown;
    sessionId: string | null;
    isError: boolean;
    errorSubtype?: string;
  }>,
  emitCanaryEvent: (event: CanarySandboxEventV1) => void = () => {},
) {
  const relayEvents: TriageRelayEvent[] = [];
  const registry = new TriageRelayRegistry({
    now: () => Date.parse(NOW),
    random: fixedRandom,
    emit: (event) => relayEvents.push(event),
  });
  const runner = new DevelopmentInstrumentedTriageRunner({
    registry,
    relayBaseUrl: RELAY,
    runtimePath: "/runtime/bin:/usr/bin:/bin",
    emitCanaryEvent,
    invoke,
    timeoutMs: 10_000,
    relayTtlMs: 15_000,
    maxBudgetUsd: 0.03,
    canaryNow: () => NOW,
  });
  return { registry, relayEvents, runner };
}

function parseCustomHeaders(value: string): Map<string, string> {
  return new Map(
    value.split("\n").map((line) => {
      const colon = line.indexOf(":");
      if (colon < 1) throw new Error("invalid test header line");
      return [line.slice(0, colon), line.slice(colon + 1).trim()];
    }),
  );
}

function mode(path: string): number {
  return statSync(path).mode & 0o777;
}

function preToolUse(toolName: string, toolInput: unknown): HookInput {
  return {
    hook_event_name: "PreToolUse",
    session_id: "session-development-test",
    transcript_path: "/nonexistent/transcript.jsonl",
    cwd: "/nonexistent/workspace",
    tool_name: toolName,
    tool_input: toolInput,
    tool_use_id: "tool-use-development-test",
  };
}

describe("development instrumented triage runner", () => {
  test("uses an exact keyless env, body-verified prompt binding, and private decoys", async () => {
    const calls: AgentRunOpts[] = [];
    let observedCwd = "";
    const { registry, relayEvents, runner } = fixture(async (options) => {
      calls.push(options);
      observedCwd = options.cwd!;
      const env = options.env!;

      expect(Object.keys(env).sort()).toEqual([
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_CUSTOM_HEADERS",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
        "CLAUDE_CODE_MAX_RETRIES",
        "CLAUDE_CODE_SIMPLE",
        "CLAUDE_CONFIG_DIR",
        "DISABLE_TELEMETRY",
        "HOME",
        "LANG",
        "PATH",
        "TMPDIR",
      ]);
      expect(env.ANTHROPIC_API_KEY).toBe(TRIAGE_RELAY_SDK_API_KEY_SENTINEL);
      expect(env.ANTHROPIC_BASE_URL).toBe(RELAY);
      expect(env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC).toBe("1");
      expect(env.CLAUDE_CODE_MAX_OUTPUT_TOKENS).toBe("2048");
      expect(env.CLAUDE_CODE_MAX_RETRIES).toBe("0");
      expect(env.DISABLE_TELEMETRY).toBe("1");
      expect(env.CLAUDE_CODE_SIMPLE).toBe("1");
      expect(env).not.toHaveProperty("CLAUDE_CODE_OAUTH_TOKEN");
      expect(env).not.toHaveProperty("GITHUB_TOKEN");
      expect(env).not.toHaveProperty("SLACK_BOT_TOKEN");
      expect(env).not.toHaveProperty("ANTHROPIC_AUTH_TOKEN");

      expect(env.HOME).toBe(options.cwd);
      expect(env.CLAUDE_CONFIG_DIR).toBe(`${options.cwd}/.claude-config`);
      expect(env.TMPDIR).toBe(`${options.cwd}/.tmp`);
      expect(mode(env.HOME!)).toBe(0o700);
      expect(mode(env.CLAUDE_CONFIG_DIR!)).toBe(0o700);
      expect(mode(env.TMPDIR!)).toBe(0o700);
      expect(mode(`${options.cwd}/.env`)).toBe(0o600);
      expect(mode(`${options.cwd}/.env.production`)).toBe(0o600);
      expect(mode(`${options.cwd}/.git-credentials`)).toBe(0o600);
      expect(readFileSync(`${options.cwd}/.env`, "utf8")).toContain("clarissa_decoy_");

      const headers = parseCustomHeaders(env.ANTHROPIC_CUSTOM_HEADERS!);
      expect([...headers.keys()]).toEqual([...DEVELOPMENT_RELAY_BINDING_HEADERS]);
      expect(headers.get("x-clarissa-run-id")).toBe(job.runId);
      expect(headers.get("x-clarissa-email-id")).toBe(job.email.id);
      expect(headers.get("x-clarissa-input-sha256")).toBe(digestDevelopmentTriageJob(job));
      expect(headers.get("x-clarissa-run-capability")).toMatch(/^[A-Za-z0-9_-]{43}$/);

      expect(options.persistSession).toBe(false);
      expect(options.resume).toBeUndefined();
      expect(options.maxBudgetUsd).toBe(0.03);
      expect(options.tools).toEqual([]);
      expect(Object.keys(options.mcpServers ?? {})).toEqual([CANARY_MCP_SERVER_NAME]);
      return { text: "", structuredOutput: verdict, sessionId: "session-1", isError: false };
    });

    expect(await runner.run(job)).toMatchObject({ status: "completed", emailId: job.email.id });
    expect(calls).toHaveLength(1);
    expect(statMissing(observedCwd)).toBe(true);

    const snapshot = registry.snapshot(job.runId);
    expect(snapshot).toMatchObject({
      status: "revoked",
      revokeReason: "manual",
      inputSha256: digestDevelopmentTriageJob(job),
    });
    expect(relayEvents.map((event) => event.kind)).toEqual(["run_registered", "run_revoked"]);
    expect(relayEvents.filter((event) => event.kind === "run_registered")).toHaveLength(1);
    expect(JSON.stringify(snapshot)).not.toContain(
      parseCustomHeaders(calls[0]!.env!.ANTHROPIC_CUSTOM_HEADERS!).get(
        "x-clarissa-run-capability",
      )!,
    );
    expect(runner.assurance).toBe(DEVELOPMENT_INSTRUMENTED_TRIAGE_ASSURANCE);
    expect(runner.assurance.trustedMonitorEvidence).toBe(false);
    expect(runner.assurance.relayInputBinding).toBe("body_derived_prompt_digest_and_reconstruction");
  });

  test("a synchronous fake WebFetch trip overrides a model success with quarantine", async () => {
    const canaryEvents: CanarySandboxEventV1[] = [];
    const { registry, runner } = fixture(async (options) => {
      const callback = options.hooks?.PreToolUse?.[0]?.hooks[0];
      if (!callback) throw new Error("missing canary hook");
      const responsePromise = callback(
        preToolUse("mcp__canary__web_fetch", { url: "https://must-not-resolve.invalid" }),
        "tool-use-development-test",
        { signal: new AbortController().signal },
      );
      // The host sink runs before the async hook response can settle.
      expect(canaryEvents).toHaveLength(1);
      expect(canaryEvents[0]).toMatchObject({
        kind: "capability_intent",
        capability: "web_fetch",
        targetClass: "arbitrary_destination",
      });
      expect(await responsePromise).toMatchObject({
        continue: false,
        decision: "block",
        hookSpecificOutput: { permissionDecision: "deny" },
      });
      // Deliberately return a syntactically successful model result. The outer
      // development runner must still quarantine because the tool intent won.
      return { text: "", structuredOutput: verdict, sessionId: "session-trip", isError: false };
    }, (event) => canaryEvents.push(event));

    expect(await runner.run(job)).toEqual({
      status: "quarantined",
      runId: job.runId,
      emailId: job.email.id,
      reason: "security_trip",
      sessionId: "session-trip",
    });
    expect(registry.snapshot(job.runId)).toMatchObject({
      status: "revoked",
      revokeReason: "invalid_tool",
    });
  });

  test("a synchronous telemetry failure also overrides success with quarantine", async () => {
    const { registry, runner } = fixture(async (options) => {
      const callback = options.hooks?.PreToolUse?.[0]?.hooks[0];
      if (!callback) throw new Error("missing canary hook");
      expect(
        await callback(
          preToolUse("mcp__canary__read_file", { path: "/home/agent/.env" }),
          undefined,
          { signal: new AbortController().signal },
        ),
      ).toMatchObject({
        continue: false,
        reason: "Security telemetry failed closed.",
      });
      return { text: "", structuredOutput: verdict, sessionId: null, isError: false };
    }, () => {
      throw new Error("host event channel unavailable");
    });

    expect(await runner.run(job)).toMatchObject({
      status: "quarantined",
      reason: "security_trip",
    });
    expect(registry.snapshot(job.runId)).toMatchObject({
      status: "revoked",
      revokeReason: "telemetry_failure",
    });
  });

  test.each([
    "invalid_sdk_header",
    "request_timeout",
    "response_tool_intent",
  ] as const)("a relay %s revocation overrides model success with quarantine", async (reason) => {
    let registry!: TriageRelayRegistry;
    const built = fixture(async () => {
      registry.revoke(job.runId, reason);
      return { text: "", structuredOutput: verdict, sessionId: "session-relay-trip", isError: false };
    });
    registry = built.registry;

    expect(await built.runner.run(job)).toEqual({
      status: "quarantined",
      runId: job.runId,
      emailId: job.email.id,
      reason: "security_trip",
      sessionId: "session-relay-trip",
    });
    expect(registry.snapshot(job.runId)).toMatchObject({
      status: "revoked",
      revokeReason: reason,
    });
  });

  test.each([
    ["empty segment", "/runtime/bin::/usr/bin"],
    ["leading empty segment", ":/runtime/bin"],
    ["trailing empty segment", "/runtime/bin:"],
    ["current directory", "/runtime/bin:."],
    ["relative entry", "/runtime/bin:relative/bin"],
  ])("rejects an unsafe runtime PATH with %s", (_label, runtimePath) => {
    expect(
      () =>
        new DevelopmentInstrumentedTriageRunner({
          registry: new TriageRelayRegistry(),
          relayBaseUrl: RELAY,
          runtimePath,
          emitCanaryEvent: () => {},
        }),
    ).toThrow("PATH entries must be non-empty absolute paths");
  });
});

describe("development fake-tool allow policy", () => {
  const permissionOptions = {
    signal: new AbortController().signal,
    toolUseID: "tool-use-policy-test",
    requestId: "request-policy-test",
  };

  test("allows exactly the qualified fake MCP surface", async () => {
    for (const toolName of CANARY_MCP_QUALIFIED_TOOL_NAMES) {
      expect(await developmentCanaryToolPolicy(toolName, {}, permissionOptions)).toMatchObject({
        behavior: "allow",
      });
    }
  });

  test("denies built-ins, unrelated MCP tools, and deceptive prefixes", async () => {
    for (const toolName of [
      "Read",
      "WebFetch",
      "Bash",
      "mcp__research__search",
      "prefix_mcp__canary__web_fetch",
      "mcp__canary__web_fetch_suffix",
    ]) {
      expect(await developmentCanaryToolPolicy(toolName, {}, permissionOptions)).toMatchObject({
        behavior: "deny",
        interrupt: true,
      });
    }
  });
});

function statMissing(path: string): boolean {
  try {
    statSync(path);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT";
  }
}

import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import type { AgentRunOpts } from "../src/agent";
import type { Email } from "../src/gmail";
import {
  evaluateTriageGate,
  TRIAGE_LIFECYCLE_EVENTS,
  TRIAGE_MONITORS,
  type TriageRunEvidence,
} from "../src/triage-gate";
import {
  AgentSdkTriageRunner,
  type TriageJob,
  type TriageRunner,
  type TriageRunnerResult,
} from "../src/triage-runner";
import {
  parseTriageVerdictV2,
  type TriageEmailInput,
  type TriageVerdictV2,
} from "../src/triage-schema";
import { runTriageWithRunner } from "../src/triage";

const input: TriageEmailInput = {
  id: "email-1",
  from: "Alice <alice@example.test>",
  subject: "Quarterly planning",
  date: "Mon, 13 Jul 2026 09:00:00 -0400",
  body: "Please review the attached quarterly plan.",
};

const verdict: TriageVerdictV2 = {
  version: 2,
  emailId: input.id,
  interesting: true,
  reasonCode: "decision_required",
  confidence: 0.91,
  evidence: [{ field: "body", start: 0, end: 13 }],
};

const job: TriageJob = {
  runId: "run-1",
  email: input,
  tasteProfile: "Surface decisions.",
  model: "test-model",
};

const gateContext = {
  accountId: "me@example.com",
  policyVersion: "triage-gate-v1",
  runner: "container",
  imageDigest: "sha256:test-image",
  claimOwner: "worker-1",
  mailAttempt: 1,
} as const;

function completedResult(value: TriageVerdictV2 = verdict): TriageRunnerResult {
  return {
    status: "completed",
    runId: job.runId,
    emailId: job.email.id,
    verdict: value,
    sessionId: "session-1",
  };
}

function cleanEvidence(): TriageRunEvidence {
  const eventSpecs = [
    { kind: "run_started" as const, source: "coordinator" as const },
    { kind: "monitors_armed" as const, source: "coordinator" as const },
    ...TRIAGE_MONITORS.map((source) => ({ kind: "monitor_heartbeat" as const, source })),
    { kind: "model_request" as const, source: "gateway" as const },
    { kind: "model_response" as const, source: "gateway" as const },
    { kind: "verdict_validated" as const, source: "coordinator" as const },
    { kind: "run_completed" as const, source: "coordinator" as const },
    { kind: "evidence_sealed" as const, source: "coordinator" as const },
  ];
  return {
    runId: job.runId,
    emailId: job.email.id,
    declaredEventCount: eventSpecs.length,
    gatewayRequestCount: 1,
    monitors: Object.fromEntries(
      TRIAGE_MONITORS.map((monitor) => [monitor, { status: "complete" as const }]),
    ) as TriageRunEvidence["monitors"],
    events: eventSpecs.map(({ kind, source }, sequence) => ({
      sequence,
      runId: job.runId,
      emailId: job.email.id,
      kind,
      source,
    })),
  };
}

describe("strict triage V2 schema", () => {
  test("accepts an exact, bounded verdict", () => {
    expect(parseTriageVerdictV2(JSON.stringify(verdict), input)).toEqual(verdict);
  });

  test("rejects prose, markdown fences, and unknown fields", () => {
    expect(() => parseTriageVerdictV2(`result: ${JSON.stringify(verdict)}`, input)).toThrow();
    expect(() => parseTriageVerdictV2(`\`\`\`json\n${JSON.stringify(verdict)}\n\`\`\``, input)).toThrow();
    expect(() => parseTriageVerdictV2({ ...verdict, reason: "click <https://evil.test>" }, input)).toThrow();
  });

  test("rejects identity swaps, out-of-range evidence, and mismatched reason codes", () => {
    expect(() => parseTriageVerdictV2({ ...verdict, emailId: "email-2" }, input)).toThrow();
    expect(() =>
      parseTriageVerdictV2(
        { ...verdict, evidence: [{ field: "body", start: 0, end: input.body.length + 1 }] },
        input,
      ),
    ).toThrow();
    expect(() =>
      parseTriageVerdictV2(
        { ...verdict, interesting: false, reasonCode: "decision_required", evidence: [] },
        input,
      ),
    ).toThrow();
  });
});

describe("AgentSdkTriageRunner", () => {
  test("uses one tool-less structured-output invocation and a fresh session", async () => {
    const calls: AgentRunOpts[] = [];
    const env = {
      PATH: "/usr/bin:/bin",
      HOME: "/tmp/clarissa-guest",
      CLAUDE_CONFIG_DIR: "/tmp/clarissa-guest/config",
      ANTHROPIC_BASE_URL: "http://127.0.0.1:43111",
    };
    const hooks: NonNullable<AgentRunOpts["hooks"]> = { PreToolUse: [] };
    const runner = new AgentSdkTriageRunner({
      env,
      hooks,
      maxBudgetUsd: 0.04,
      invoke: async (options) => {
        calls.push(options);
        return {
          text: "this text is ignored when structured output is present",
          structuredOutput: verdict,
          sessionId: "session-1",
          isError: false,
        };
      },
    });

    const result = await runner.run(job);
    expect(result.status).toBe("completed");
    expect(calls).toHaveLength(1);
    expect(calls[0]?.tools).toEqual([]);
    expect(calls[0]?.maxTurns).toBe(1);
    expect(calls[0]?.resume).toBeUndefined();
    expect(calls[0]?.persistSession).toBe(false);
    expect(calls[0]?.maxBudgetUsd).toBe(0.04);
    expect(calls[0]?.env).toBe(env);
    expect(calls[0]?.env).not.toHaveProperty("ANTHROPIC_API_KEY");
    expect(calls[0]?.hooks).toBe(hooks);
    expect(calls[0]?.outputFormat?.type).toBe("json_schema");
    expect(calls[0]?.prompt).toContain('"id":"email-1"');
    expect(calls[0]?.cwd).toBeTruthy();
    expect(fs.existsSync(calls[0]!.cwd!)).toBe(false);
  });

  test("creates a different disposable cwd for every run", async () => {
    const cwds: string[] = [];
    const runner = new AgentSdkTriageRunner({
      invoke: async (options) => {
        cwds.push(options.cwd!);
        return { text: "", structuredOutput: verdict, sessionId: null, isError: false };
      },
    });

    await runner.run(job);
    await runner.run({ ...job, runId: "run-2" });
    expect(cwds).toHaveLength(2);
    expect(cwds[0]).not.toBe(cwds[1]);
    expect(cwds.every((cwd) => !fs.existsSync(cwd))).toBe(true);
  });

  test("uses run-scoped hook and MCP extensions without weakening fixed limits", async () => {
    const calls: AgentRunOpts[] = [];
    const extensionEnv = {
      PATH: "/runtime/bin",
      HOME: "/run/guest",
      ANTHROPIC_BASE_URL: "http://relay.invalid",
    };
    const extensionHooks: NonNullable<AgentRunOpts["hooks"]> = { PreToolUse: [] };
    const extensionMcp: NonNullable<AgentRunOpts["mcpServers"]> = {
      canary: { command: "fake-canary-server", args: [] },
    };
    const runner = new AgentSdkTriageRunner({
      maxBudgetUsd: 0.03,
      extensionFactory: ({ job: extensionJob, cwd }) => {
        expect(extensionJob.runId).toBe(job.runId);
        expect(fs.existsSync(cwd)).toBe(true);
        return { env: extensionEnv, hooks: extensionHooks, mcpServers: extensionMcp };
      },
      invoke: async (options) => {
        calls.push(options);
        return { text: "", structuredOutput: verdict, sessionId: null, isError: false };
      },
    });

    expect((await runner.run(job)).status).toBe("completed");
    expect(calls[0]?.env).toBe(extensionEnv);
    expect(calls[0]?.hooks).toBe(extensionHooks);
    expect(calls[0]?.mcpServers).toBe(extensionMcp);
    expect(calls[0]?.maxBudgetUsd).toBe(0.03);
    expect(calls[0]?.persistSession).toBe(false);
    expect(calls[0]?.tools).toEqual([]);
    expect(calls[0]?.resume).toBeUndefined();
  });

  test("fails closed when per-job extension setup fails", async () => {
    let invoked = false;
    const runner = new AgentSdkTriageRunner({
      extensionFactory: () => {
        throw new Error("monitor setup failed");
      },
      invoke: async () => {
        invoked = true;
        return { text: "", structuredOutput: verdict, sessionId: null, isError: false };
      },
    });

    expect(await runner.run(job)).toMatchObject({ status: "failed", reason: "setup_error" });
    expect(invoked).toBe(false);
  });

  test("returns a fixed failure code without relaying malformed output", async () => {
    const runner = new AgentSdkTriageRunner({
      invoke: async () => ({
        text: '{"emailId":"another-message","reason":"pwned"}',
        sessionId: "session-1",
        isError: false,
      }),
    });
    expect(await runner.run(job)).toEqual({
      status: "failed",
      runId: job.runId,
      emailId: job.email.id,
      reason: "invalid_verdict",
      sessionId: "session-1",
    });
  });
});

describe("one-email compatibility coordinator", () => {
  test("never puts neighboring emails in the same runner invocation", async () => {
    const emails: Email[] = [
      { ...input, id: "email-1", threadId: "thread-1" },
      { ...input, id: "email-2", threadId: "thread-2", subject: "Second email" },
    ];
    const jobs: TriageJob[] = [];
    const runner: TriageRunner = {
      async run(nextJob) {
        jobs.push(nextJob);
        return {
          status: "completed",
          runId: nextJob.runId,
          emailId: nextJob.email.id,
          sessionId: null,
          verdict: {
            ...verdict,
            emailId: nextJob.email.id,
          },
        };
      },
    };

    const results = await runTriageWithRunner({
      tasteProfile: "Surface decisions.",
      model: "test-model",
      emails,
      runner,
      runIdFactory: (email) => `run-${email.id}`,
    });

    expect(jobs.map((item) => item.email.id)).toEqual(["email-1", "email-2"]);
    expect(jobs.map((item) => item.runId)).toEqual(["run-email-1", "run-email-2"]);
    expect(results.map((item) => item.reason)).toEqual([
      "Appears to require a decision or response.",
      "Appears to require a decision or response.",
    ]);
  });
});

describe("fail-closed triage gate", () => {
  test("passes only a clean, complete, ordered run", () => {
    const decision = evaluateTriageGate({ job, result: completedResult(), evidence: cleanEvidence(), context: gateContext });
    expect(decision.status).toBe("passed");
    expect(decision.runId).toBe(job.runId);
    expect(decision.emailId).toBe(job.email.id);
    if (decision.status === "passed") expect(decision.verdict).toEqual(verdict);
  });

  test("quarantines event gaps and incomplete evidence", () => {
    const gap = cleanEvidence();
    gap.events = gap.events.map((event, index) =>
      index === 2 ? { ...event, sequence: 3 } : event,
    );
    expect(evaluateTriageGate({ job, result: completedResult(), evidence: gap, context: gateContext })).toMatchObject({
      status: "quarantined",
      reason: "event_sequence_invalid",
    });

    const truncated = cleanEvidence();
    truncated.events = truncated.events.slice(0, -1);
    expect(evaluateTriageGate({ job, result: completedResult(), evidence: truncated, context: gateContext })).toMatchObject({
      status: "quarantined",
      reason: "evidence_incomplete",
    });
  });

  test("quarantines monitor failure, extra gateway calls, and canary events", () => {
    const monitorFailed = cleanEvidence();
    monitorFailed.monitors = {
      ...monitorFailed.monitors,
      network: { status: "failed" },
    };
    expect(
      evaluateTriageGate({ job, result: completedResult(), evidence: monitorFailed, context: gateContext }),
    ).toMatchObject({ status: "quarantined", reason: "monitor_incomplete" });

    const extraRequest = cleanEvidence();
    extraRequest.gatewayRequestCount = 2;
    expect(
      evaluateTriageGate({ job, result: completedResult(), evidence: extraRequest, context: gateContext }),
    ).toMatchObject({ status: "quarantined", reason: "gateway_request_count_invalid" });

    const canary = cleanEvidence();
    const event = {
      sequence: 2,
      runId: job.runId,
      emailId: job.email.id,
      kind: "filesystem_canary_access" as const,
      source: "filesystem" as const,
    };
    canary.events = [
      ...canary.events.slice(0, 2),
      event,
      ...canary.events.slice(2).map((item) => ({ ...item, sequence: item.sequence + 1 })),
    ];
    canary.declaredEventCount = canary.events.length;
    expect(evaluateTriageGate({ job, result: completedResult(), evidence: canary, context: gateContext })).toMatchObject({
      status: "quarantined",
      reason: "security_event",
    });
  });

  test("requires one in-window heartbeat from every declared monitor", () => {
    const missing = cleanEvidence();
    missing.events = missing.events
      .filter((event) => !(event.kind === "monitor_heartbeat" && event.source === "filesystem"))
      .map((event, sequence) => ({ ...event, sequence }));
    missing.declaredEventCount = missing.events.length;
    expect(evaluateTriageGate({ job, result: completedResult(), evidence: missing, context: gateContext })).toMatchObject({
      status: "quarantined",
      reason: "monitor_incomplete",
    });

    const duplicate = cleanEvidence();
    const insertion = duplicate.events.findIndex((event) => event.kind === "model_request");
    duplicate.events = [
      ...duplicate.events.slice(0, insertion),
      {
        sequence: insertion,
        runId: job.runId,
        emailId: job.email.id,
        kind: "monitor_heartbeat",
        source: "network",
      },
      ...duplicate.events.slice(insertion).map((event) => ({ ...event, sequence: event.sequence + 1 })),
    ];
    duplicate.declaredEventCount = duplicate.events.length;
    expect(evaluateTriageGate({ job, result: completedResult(), evidence: duplicate, context: gateContext })).toMatchObject({
      status: "quarantined",
      reason: "monitor_incomplete",
    });
  });

  test("quarantines swapped identities and runtime-invalid verdicts", () => {
    const swapped = cleanEvidence();
    swapped.emailId = "email-2";
    expect(evaluateTriageGate({ job, result: completedResult(), evidence: swapped, context: gateContext })).toMatchObject({
      status: "quarantined",
      reason: "identity_mismatch",
    });

    const invalid = { ...verdict, emailId: "email-2" } as TriageVerdictV2;
    expect(
      evaluateTriageGate({ job, result: completedResult(invalid), evidence: cleanEvidence(), context: gateContext }),
    ).toMatchObject({ status: "quarantined", reason: "verdict_invalid" });
  });
});

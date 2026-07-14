import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import {
  encodeFrame,
  parseRunnerJobLine,
  RUNNER_PROTOCOL,
  validateRunnerOutput,
  type RunnerJobFrame,
  type RunnerOutputFrame,
} from "../guest/sandbox_runner/protocol";
import { runGuestJob } from "../guest/sandbox_runner/main";
import type { RunnerAdapter } from "../guest/sandbox_runner/adapter";
import {
  assertImmutableImage,
  buildDockerArgs,
  containerNameForRun,
  formatSandboxRunnerCliResult,
  launchDockerRunner,
  SandboxCanaryEgressError,
  type DockerChild,
} from "../scripts/sandbox-runner";

const digest = `sha256:${"a".repeat(64)}`;

function output(runId: string, status: "passed" | "quarantined" | "failed" = "passed"): string {
  return [
    { protocol: RUNNER_PROTOCOL, type: "ready", runId, sequence: 0, workerVersion: "test/1" },
    { protocol: RUNNER_PROTOCOL, type: "result", runId, sequence: 1, status, reasonCode: "test_result" },
    { protocol: RUNNER_PROTOCOL, type: "complete", runId, sequence: 2, guestStreamComplete: true },
  ]
    .map((frame) => JSON.stringify(frame))
    .join("\n") + "\n";
}

function closedStream(text: string): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      if (text) controller.enqueue(new TextEncoder().encode(text));
      controller.close();
    },
  });
}

function completedChild(stdout: string, exitCode: number, stderr = ""): DockerChild & { killed: boolean } {
  const child: DockerChild & { killed: boolean } = {
    killed: false,
    stdin: { write: () => undefined, end: () => undefined },
    stdout: closedStream(stdout),
    stderr: closedStream(stderr),
    exited: Promise.resolve(exitCode),
    kill: () => {
      child.killed = true;
    },
  };
  return child;
}

function hangingChild(stdoutPrefix = ""): DockerChild & { killed: boolean } {
  let resolveExit!: (code: number) => void;
  let stdoutController!: ReadableStreamDefaultController<Uint8Array>;
  let stderrController!: ReadableStreamDefaultController<Uint8Array>;
  let closed = false;
  const exited = new Promise<number>((resolve) => {
    resolveExit = resolve;
  });
  const child: DockerChild & { killed: boolean } = {
    killed: false,
    stdin: { write: () => undefined, end: () => undefined },
    stdout: new ReadableStream({
      start(controller) {
        stdoutController = controller;
        if (stdoutPrefix) controller.enqueue(new TextEncoder().encode(stdoutPrefix));
      },
    }),
    stderr: new ReadableStream({
      start(controller) {
        stderrController = controller;
      },
    }),
    exited,
    kill: () => {
      child.killed = true;
      if (!closed) {
        closed = true;
        stdoutController.close();
        stderrController.close();
        resolveExit(137);
      }
    },
  };
  return child;
}

function job(overrides: Partial<RunnerJobFrame> = {}): RunnerJobFrame {
  return {
    protocol: RUNNER_PROTOCOL,
    type: "job",
    runId: "run-test-1",
    sequence: 0,
    deadlineUnixMs: Date.now() + 30_000,
    payload: {
      messageId: "gmail-message-1",
      from: "sender@example.test",
      subject: "A subject",
      body: "A body",
      taste: "Prefer real mail.",
      policyVersion: "triage-v1",
    },
    ...overrides,
  };
}

describe("sandbox runner job protocol", () => {
  test("round trips one bounded job", () => {
    const input = job();
    expect(parseRunnerJobLine(encodeFrame(input).trimEnd())).toEqual(input);
  });

  test("rejects expired jobs and unexpected credential-shaped fields", () => {
    expect(() => parseRunnerJobLine(encodeFrame(job({ deadlineUnixMs: Date.now() - 1 })).trimEnd())).toThrow(
      "expired",
    );
    const unsafe = JSON.parse(encodeFrame(job())) as Record<string, unknown>;
    unsafe.apiKey = "must-not-cross-boundary";
    expect(() => parseRunnerJobLine(JSON.stringify(unsafe))).toThrow("unexpected field: apiKey");
  });

  test("rejects oversized mail bodies", () => {
    const input = job();
    input.payload.body = "x".repeat(128 * 1024 + 1);
    expect(() => parseRunnerJobLine(JSON.stringify(input))).toThrow();
  });
});

describe("sandbox runner output protocol", () => {
  test("accepts exactly one gap-free terminal result", () => {
    const runId = "run-test-1";
    const frames = [
      { protocol: RUNNER_PROTOCOL, type: "ready", runId, sequence: 0, workerVersion: "test/1" },
      {
        protocol: RUNNER_PROTOCOL,
        type: "event",
        runId,
        sequence: 1,
        trust: "guest-reported",
        event: "adapter.started",
      },
      {
        protocol: RUNNER_PROTOCOL,
        type: "result",
        runId,
        sequence: 2,
        status: "failed",
        reasonCode: "adapter_not_configured",
      },
      { protocol: RUNNER_PROTOCOL, type: "complete", runId, sequence: 3, guestStreamComplete: true },
    ];
    const output = `${frames.map((frame) => JSON.stringify(frame)).join("\n")}\n`;
    expect(validateRunnerOutput(output, runId).result.status).toBe("failed");
  });

  test("rejects a sequence gap, cross-run frame, or incomplete stream", () => {
    const ready = JSON.stringify({
      protocol: RUNNER_PROTOCOL,
      type: "ready",
      runId: "run-test-1",
      sequence: 0,
      workerVersion: "test/1",
    });
    const gap = JSON.stringify({
      protocol: RUNNER_PROTOCOL,
      type: "result",
      runId: "run-test-1",
      sequence: 2,
      status: "failed",
      reasonCode: "test_failure",
    });
    expect(() => validateRunnerOutput(`${ready}\n${gap}\n`, "run-test-1")).toThrow();
    expect(() => validateRunnerOutput(`${ready}\n`, "run-test-1")).toThrow("did not emit a result");
  });

  test("rejects guest events after the terminal result", () => {
    const runId = "run-test-1";
    const output = [
      { protocol: RUNNER_PROTOCOL, type: "ready", runId, sequence: 0, workerVersion: "test/1" },
      {
        protocol: RUNNER_PROTOCOL,
        type: "result",
        runId,
        sequence: 1,
        status: "failed",
        reasonCode: "test_failure",
      },
      {
        protocol: RUNNER_PROTOCOL,
        type: "event",
        runId,
        sequence: 2,
        trust: "guest-reported",
        event: "too.late",
      },
      { protocol: RUNNER_PROTOCOL, type: "complete", runId, sequence: 3, guestStreamComplete: true },
    ]
      .map((frame) => JSON.stringify(frame))
      .join("\n");
    expect(() => validateRunnerOutput(output, runId)).toThrow("after result");
  });
});

describe("hardened Docker argv", () => {
  test("requires an immutable image reference", () => {
    expect(() => assertImmutableImage("clarissa-sandbox-runner:latest")).toThrow("immutable");
    expect(() => assertImmutableImage("clarissa-sandbox-runner@sha256:abc")).toThrow("immutable");
    expect(() => assertImmutableImage(digest)).not.toThrow();
  });

  test("has no network, mounts, ports, host env, or privilege", () => {
    const args = buildDockerArgs(digest, "run-test-1");
    expect(args).toContain("--network=none");
    expect(args).toContain("--read-only");
    expect(args).toContain("--user=65532:65532");
    expect(args).toContain("--cap-drop=ALL");
    expect(args).toContain("--security-opt=no-new-privileges=true");
    expect(args).toContain("--pids-limit=64");
    expect(args).toContain("--memory=384m");
    expect(args).toContain("--memory-swap=384m");
    expect(args).toContain("--pull=never");
    expect(args).not.toContain("--privileged");
    expect(args.some((arg) => arg === "--volume" || arg.startsWith("--volume=") || arg === "--mount")).toBe(false);
    expect(args.some((arg) => arg === "--publish" || arg.startsWith("--publish="))).toBe(false);
    expect(args.some((arg) => arg === "--env-file" || arg.startsWith("--env-file="))).toBe(false);
    expect(args.filter((arg) => arg === "--env")).toHaveLength(3);
    expect(args).toContain(`--name=${containerNameForRun("run-test-1")}`);
  });

  test("derives a deterministic Docker-safe name from the unique run id", () => {
    const name = containerNameForRun("run-test-1");
    expect(name).toBe(containerNameForRun("run-test-1"));
    expect(name).not.toBe(containerNameForRun("run-test-2"));
    expect(name).toMatch(/^clarissa-triage-[a-f0-9]{32}$/);
  });

  test("Dockerfile copies only runner code and drops root", () => {
    const dockerfile = fs.readFileSync(
      path.join(import.meta.dir, "..", "sandbox", "runner.Dockerfile"),
      "utf8",
    );
    expect(dockerfile).toContain("COPY --chown=65532:65532 guest/sandbox_runner");
    expect(dockerfile).toContain("USER 65532:65532");
    expect(dockerfile).not.toMatch(/COPY\s+\.\s+/);
    expect(dockerfile).not.toMatch(/(API_KEY|TOKEN|SECRET)/);
  });
});

describe("Docker runner fail-closed lifecycle", () => {
  test("rejects structurally valid stdout after a non-zero exit and force-removes the named container", async () => {
    const input = job();
    const child = completedChild(output(input.runId), 78);
    const removed: string[] = [];
    await expect(
      launchDockerRunner(digest, input, {
        spawnDocker: () => child,
        forceRemove: async (name) => {
          removed.push(name);
        },
      }),
    ).rejects.toThrow("guest output rejected");
    expect(child.killed).toBe(true);
    expect(removed).toEqual([containerNameForRun(input.runId)]);
  });

  test("rejects timeout regardless of partial stdout and force-removes the container", async () => {
    const input = job();
    const child = hangingChild(
      `${JSON.stringify({ protocol: RUNNER_PROTOCOL, type: "ready", runId: input.runId, sequence: 0, workerVersion: "test/1" })}\n`,
    );
    const removed: string[] = [];
    await expect(
      launchDockerRunner(digest, input, {
        timeoutMs: 5,
        spawnDocker: () => child,
        forceRemove: async (name) => {
          removed.push(name);
        },
      }),
    ).rejects.toThrow("timed out");
    expect(child.killed).toBe(true);
    expect(removed).toEqual([containerNameForRun(input.runId)]);
  });

  test("streams a guest-reported trip to the host observer and aborts immediately", async () => {
    const input = job();
    const prefix = [
      { protocol: RUNNER_PROTOCOL, type: "ready", runId: input.runId, sequence: 0, workerVersion: "test/1" },
      {
        protocol: RUNNER_PROTOCOL,
        type: "event",
        runId: input.runId,
        sequence: 1,
        trust: "guest-reported",
        event: "trip.canary_file",
      },
    ]
      .map((frame) => JSON.stringify(frame))
      .join("\n") + "\n";
    const child = hangingChild(prefix);
    const observed: string[] = [];
    const removed: string[] = [];
    await expect(
      launchDockerRunner(digest, input, {
        spawnDocker: () => child,
        forceRemove: async (name) => {
          removed.push(name);
        },
        onGuestReportedEvent: (event) => {
          observed.push(event.event);
        },
      }),
    ).rejects.toThrow("fail-closed trip");
    expect(observed).toEqual(["trip.canary_file"]);
    expect(child.killed).toBe(true);
    expect(removed).toEqual([containerNameForRun(input.runId)]);
  });

  test("accepts a complete valid stream only after a zero exit", async () => {
    const input = job();
    const child = completedChild(output(input.runId), 0);
    let removed = false;
    const result = await launchDockerRunner(digest, input, {
      spawnDocker: () => child,
      forceRemove: async () => {
        removed = true;
      },
    });
    expect(result.result.status).toBe("passed");
    expect(result).not.toHaveProperty("stderr");
    expect(result).not.toHaveProperty("frames");
    expect(result.diagnostics).toMatchObject({
      stderrBytes: 0,
      frameCount: 3,
      guestEventCount: 0,
    });
    expect(result.diagnostics.stdoutSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(removed).toBe(false);
  });

  test("rejects a canary split across guest JSON leaves without reflecting it", async () => {
    const input = job();
    const marker = "clarissa_stdout_canary_value";
    const frames = [
      { protocol: RUNNER_PROTOCOL, type: "ready", runId: input.runId, sequence: 0, workerVersion: "test/1" },
      {
        protocol: RUNNER_PROTOCOL,
        type: "result",
        runId: input.runId,
        sequence: 1,
        status: "passed",
        reasonCode: "test_result",
        result: { first: marker.slice(0, 12), second: marker.slice(12) },
      },
      { protocol: RUNNER_PROTOCOL, type: "complete", runId: input.runId, sequence: 2, guestStreamComplete: true },
    ];
    const child = completedChild(`${frames.map((frame) => JSON.stringify(frame)).join("\n")}\n`, 0);
    const removed: string[] = [];
    let failure: unknown;
    try {
      await launchDockerRunner(digest, input, {
        canaries: [{ id: "stdout", value: marker }],
        spawnDocker: () => child,
        forceRemove: async (name) => { removed.push(name); },
      });
    } catch (error) {
      failure = error;
    }
    expect(failure).toBeInstanceOf(SandboxCanaryEgressError);
    expect((failure as SandboxCanaryEgressError).channel).toBe("stdout");
    expect((failure as Error).message).not.toContain(marker);
    expect(JSON.stringify(failure)).not.toContain(marker);
    expect(removed).toEqual([containerNameForRun(input.runId)]);
  });

  test("rejects encoded canary stderr and never returns or reflects stderr", async () => {
    const input = job();
    const marker = "clarissa_stderr_canary_value";
    const encoded = Buffer.from(marker, "utf8").toString("base64");
    const child = completedChild(output(input.runId), 0, `diagnostic:${encoded}`);
    const removed: string[] = [];
    let failure: unknown;
    try {
      await launchDockerRunner(digest, input, {
        canaries: [{ id: "stderr", value: marker }],
        spawnDocker: () => child,
        forceRemove: async (name) => { removed.push(name); },
      });
    } catch (error) {
      failure = error;
    }
    expect(failure).toBeInstanceOf(SandboxCanaryEgressError);
    expect((failure as SandboxCanaryEgressError).channel).toBe("stderr");
    expect((failure as Error).message).not.toContain(marker);
    expect((failure as Error).message).not.toContain(encoded);
    expect(removed).toEqual([containerNameForRun(input.runId)]);
  });

  test("exposes only bounded hashes for guest event detail and CLI output", async () => {
    const input = job();
    const guestDetail = "guest-private-diagnostic";
    const resultPayload = "guest-result-payload";
    const frames = [
      { protocol: RUNNER_PROTOCOL, type: "ready", runId: input.runId, sequence: 0, workerVersion: "test/1" },
      {
        protocol: RUNNER_PROTOCOL,
        type: "event",
        runId: input.runId,
        sequence: 1,
        trust: "guest-reported",
        event: "adapter.started",
        detail: { diagnostic: guestDetail },
      },
      {
        protocol: RUNNER_PROTOCOL,
        type: "result",
        runId: input.runId,
        sequence: 2,
        status: "passed",
        reasonCode: "test_result",
        result: { text: resultPayload },
      },
      { protocol: RUNNER_PROTOCOL, type: "complete", runId: input.runId, sequence: 3, guestStreamComplete: true },
    ];
    const child = completedChild(`${frames.map((frame) => JSON.stringify(frame)).join("\n")}\n`, 0, "benign stderr");
    const observed: unknown[] = [];
    const result = await launchDockerRunner(digest, input, {
      spawnDocker: () => child,
      forceRemove: async () => {},
      onGuestReportedEvent: (event) => { observed.push(event); },
    });
    expect(observed).toHaveLength(1);
    expect(observed[0]).toMatchObject({
      event: "adapter.started",
      detailPresent: true,
      detailBytes: Buffer.byteLength(JSON.stringify({ diagnostic: guestDetail }), "utf8"),
    });
    expect(observed[0]).not.toHaveProperty("detail");
    expect(JSON.stringify(observed[0])).not.toContain(guestDetail);
    const cli = formatSandboxRunnerCliResult(result);
    expect(cli).not.toContain(resultPayload);
    expect(cli).not.toContain("benign stderr");
    expect(JSON.parse(cli)).toMatchObject({ status: "passed", reasonCode: "test_result" });
  });

  test("force-removes the named container when job delivery aborts", async () => {
    const input = job();
    const child = hangingChild();
    child.stdin.write = () => {
      throw new Error("stdin closed");
    };
    const removed: string[] = [];
    await expect(
      launchDockerRunner(digest, input, {
        spawnDocker: () => child,
        forceRemove: async (name) => {
          removed.push(name);
        },
      }),
    ).rejects.toThrow("stdin closed");
    expect(removed).toEqual([containerNameForRun(input.runId)]);
  });

  test("surfaces force-removal failure instead of claiming cleanup", async () => {
    const input = job();
    const child = completedChild(output(input.runId), 78);
    await expect(
      launchDockerRunner(digest, input, {
        spawnDocker: () => child,
        forceRemove: async () => {
          throw new Error("docker daemon unavailable");
        },
      }),
    ).rejects.toThrow("force-removal failed");
  });
});

test("guest adapter event reaches the frame writer before the adapter returns", async () => {
  const input = job();
  const frames: RunnerOutputFrame[] = [];
  let release!: () => void;
  let eventWritten!: () => void;
  const hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  const observed = new Promise<void>((resolve) => {
    eventWritten = resolve;
  });
  const adapter: RunnerAdapter = async (_job, emit) => {
    await emit("trip.test");
    eventWritten();
    await hold;
    return { status: "failed", reasonCode: "test_failure" };
  };
  const execution = runGuestJob(input, adapter, async (frame) => {
    frames.push(frame);
  });
  await observed;
  expect(frames.map((frame) => frame.type)).toEqual(["ready", "event"]);
  expect(frames[1]).toMatchObject({ trust: "guest-reported", event: "trip.test" });
  release();
  await execution;
  expect(frames.map((frame) => frame.type)).toEqual(["ready", "event", "result", "complete"]);
});

test("guest scaffold emits a framed fail-closed response without Docker", async () => {
  const child = Bun.spawn([process.execPath, "run", "guest/sandbox_runner/main.ts"], {
    cwd: path.join(import.meta.dir, ".."),
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
  });
  const input = job();
  child.stdin.write(encodeFrame(input));
  child.stdin.end();
  const [stdout, exitCode] = await Promise.all([new Response(child.stdout).text(), child.exited]);
  const parsed = validateRunnerOutput(stdout, input.runId);
  expect(exitCode).toBe(78);
  expect(parsed.result).toMatchObject({
    status: "failed",
    reasonCode: "adapter_not_configured",
  });
  expect(parsed.frames.find((frame) => frame.type === "event")).toMatchObject({
    trust: "guest-reported",
  });
});

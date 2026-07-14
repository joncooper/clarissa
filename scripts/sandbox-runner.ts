import { createHash } from "node:crypto";
import policy from "../sandbox/runner-policy.json" with { type: "json" };
import {
  encodeFrame,
  parseRunnerOutputLine,
  parseRunnerJobLine,
  validateRunnerOutput,
  type RunnerEventFrame,
  type RunnerCompleteFrame,
  type RunnerJobFrame,
  type RunnerResultFrame,
} from "../guest/sandbox_runner/protocol";
import {
  detectRunCanaries,
  detectRunCanariesInJsonValue,
} from "../src/security/canary-encoding";
import type {
  CanaryMarkerV1,
  CanaryMatchV1,
} from "../src/security/canary-protocol";

const IMMUTABLE_IMAGE_RE = /^(?:sha256:[a-f0-9]{64}|[^\s@]+@sha256:[a-f0-9]{64})$/;
const MAX_CAPTURE_BYTES = 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;
const CLEANUP_TIMEOUT_MS = 5_000;
const RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export type DockerChild = {
  stdin: { write: (value: string) => unknown; end: () => unknown };
  stdout: ReadableStream<Uint8Array>;
  stderr: ReadableStream<Uint8Array>;
  exited: Promise<number>;
  kill: (signal?: number | NodeJS.Signals) => unknown;
};

export type LaunchDockerRunnerOptions = {
  timeoutMs?: number;
  spawnDocker?: (argv: string[]) => DockerChild;
  forceRemove?: (containerName: string) => Promise<void>;
  canaries?: readonly CanaryMarkerV1[];
  /** Guest-reported, bounded metadata only: this may close a gate but can never open it. */
  onGuestReportedEvent?: (event: GuestReportedEventMetadata) => void | Promise<void>;
};

export type GuestReportedEventMetadata = Readonly<{
  runId: string;
  sequence: number;
  event: string;
  detailPresent: boolean;
  detailBytes: number;
  detailSha256?: string;
}>;

export type SandboxRunnerDiagnostics = Readonly<{
  stdoutBytes: number;
  stderrBytes: number;
  stdoutSha256: string;
  stderrSha256: string;
  frameCount: number;
  guestEventCount: number;
}>;

export type SandboxRunnerResult = Readonly<{
  result: RunnerResultFrame;
  complete: RunnerCompleteFrame;
  exitCode: number;
  diagnostics: SandboxRunnerDiagnostics;
}>;

export class SandboxCanaryEgressError extends Error {
  readonly code = "SANDBOX_CANARY_EGRESS";

  constructor(
    readonly channel: "stdout" | "stderr",
    readonly canaryMatches: readonly CanaryMatchV1[],
  ) {
    super("Sandbox output contained protected canary material.");
    this.name = "SandboxCanaryEgressError";
  }
}

export function assertImmutableImage(image: string): void {
  if (!IMMUTABLE_IMAGE_RE.test(image)) {
    throw new Error("runner image must be an immutable sha256 image ID or repository digest");
  }
}

export function containerNameForRun(runId: string): string {
  if (!RUN_ID_RE.test(runId)) throw new Error("runId has an invalid format for a container lease");
  const digest = createHash("sha256").update(`clarissa-sandbox-runner\0${runId}`, "utf8").digest("hex");
  return `clarissa-triage-${digest.slice(0, 32)}`;
}

export function buildDockerArgs(image: string, runId = "dry-run"): string[] {
  assertImmutableImage(image);
  const c = policy.container;
  const args = [
    "run",
    "--rm",
    "--interactive",
    `--name=${containerNameForRun(runId)}`,
    `--pull=${c.pull}`,
    `--network=${c.network}`,
    `--ipc=${c.ipc}`,
    `--user=${c.user}`,
    `--pids-limit=${c.pidsLimit}`,
    `--memory=${c.memory}`,
    `--memory-swap=${c.memorySwap}`,
    `--cpus=${c.cpus}`,
    `--cpu-shares=${c.cpuShares}`,
    `--log-driver=${c.logDriver}`,
    `--stop-timeout=${c.stopTimeoutSeconds}`,
  ];
  if (c.readOnlyRoot) args.push("--read-only");
  if (c.init) args.push("--init");
  for (const capability of c.capDrop) args.push(`--cap-drop=${capability}`);
  for (const option of c.securityOpts) args.push(`--security-opt=${option}`);
  for (const tmpfs of c.tmpfs) args.push(`--tmpfs=${tmpfs}`);
  for (const ulimit of c.ulimits) args.push(`--ulimit=${ulimit}`);
  for (const [name, value] of Object.entries(c.environment)) args.push("--env", `${name}=${value}`);
  args.push(image);
  return args;
}

async function readCapped(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
  onLine?: (line: string) => void | Promise<void>,
): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  const streamingDecoder = onLine ? new TextDecoder("utf-8", { fatal: true }) : null;
  let pending = "";
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) throw new Error(`runner stream exceeds ${maxBytes} bytes`);
      chunks.push(value);
      if (streamingDecoder) {
        pending += streamingDecoder.decode(value, { stream: true });
        pending = await drainLines(pending, onLine!);
      }
    }
    if (streamingDecoder) {
      pending += streamingDecoder.decode();
      if (pending.length > 0) await onLine!(pending);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(joined);
}

async function drainLines(text: string, onLine: (line: string) => void | Promise<void>): Promise<string> {
  let start = 0;
  while (true) {
    const end = text.indexOf("\n", start);
    if (end === -1) return text.slice(start);
    const line = text.slice(start, end);
    if (line.length > 0) await onLine(line);
    start = end + 1;
  }
}

function defaultSpawnDocker(argv: string[]): DockerChild {
  return Bun.spawn(argv, {
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
    // This environment is for the Docker CLI only. Container env is explicit.
    env: process.env,
  }) as unknown as DockerChild;
}

async function defaultForceRemove(containerName: string): Promise<void> {
  const child = Bun.spawn(["docker", "rm", "--force", "--volumes", containerName], {
    stdin: "ignore",
    stdout: "ignore",
    stderr: "ignore",
    env: process.env,
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`docker force-remove timed out for ${containerName}`));
    }, CLEANUP_TIMEOUT_MS);
  });
  try {
    // A non-zero code also means the uniquely named container no longer exists,
    // but we cannot safely distinguish that from a daemon/permission failure.
    // Treat every non-zero cleanup result as fail-closed operational evidence.
    const exitCode = await Promise.race([child.exited, timeout]);
    if (exitCode !== 0) throw new Error(`docker force-remove exited non-zero (${exitCode}) for ${containerName}`);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function isGuestReportedTrip(frame: RunnerEventFrame): boolean {
  return frame.event === "trip" || frame.event.startsWith("trip.");
}

function validateCanaries(value: readonly CanaryMarkerV1[] | undefined): readonly CanaryMarkerV1[] {
  const canaries = [...(value ?? [])];
  if (canaries.length > 32) throw new Error("sandbox runner accepts at most 32 canaries");
  const ids = new Set<string>();
  for (const canary of canaries) {
    if (
      !/^[A-Za-z0-9._:@+-]{1,64}$/.test(canary.id) ||
      ids.has(canary.id) ||
      !canary.value ||
      canary.value.length > 4096
    ) throw new Error("sandbox runner canary configuration is invalid");
    ids.add(canary.id);
  }
  return Object.freeze(canaries);
}

function assertNoCanaryText(
  value: string,
  channel: "stdout" | "stderr",
  runId: string,
  canaries: readonly CanaryMarkerV1[],
): void {
  const matches = detectRunCanaries(value, runId, canaries);
  if (matches.length) throw new SandboxCanaryEgressError(channel, matches);
}

function assertNoCanaryJson(
  value: unknown,
  channel: "stdout" | "stderr",
  runId: string,
  canaries: readonly CanaryMarkerV1[],
): void {
  const matches = detectRunCanariesInJsonValue(value, runId, canaries, {
    maxNodes: 262_144,
    maxProjectionBytes: MAX_CAPTURE_BYTES,
  });
  if (matches.length) throw new SandboxCanaryEgressError(channel, matches);
}

function guestEventMetadata(frame: RunnerEventFrame): GuestReportedEventMetadata {
  const detail = frame.detail === undefined ? undefined : JSON.stringify(frame.detail);
  return Object.freeze({
    runId: frame.runId,
    sequence: frame.sequence,
    event: frame.event,
    detailPresent: detail !== undefined,
    detailBytes: detail === undefined ? 0 : Buffer.byteLength(detail, "utf8"),
    ...(detail === undefined
      ? {}
      : { detailSha256: createHash("sha256").update(detail, "utf8").digest("hex") }),
  });
}

function sha256Text(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export async function launchDockerRunner(
  image: string,
  job: RunnerJobFrame,
  options: LaunchDockerRunnerOptions | number = {},
) {
  const normalized = typeof options === "number" ? { timeoutMs: options } : options;
  const canaries = validateCanaries(normalized.canaries);
  const timeoutMs = normalized.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) {
    throw new Error("timeoutMs must be an integer between 1 and 120000");
  }
  parseRunnerJobLine(encodeFrame(job).trimEnd());
  const containerName = containerNameForRun(job.runId);
  const spawnDocker = normalized.spawnDocker ?? defaultSpawnDocker;
  const forceRemove = normalized.forceRemove ?? defaultForceRemove;
  const child = spawnDocker(["docker", ...buildDockerArgs(image, job.runId)]);

  let timedOut = false;
  let expectedSequence = 0;
  const observeLine = async (line: string): Promise<void> => {
    assertNoCanaryText(line, "stdout", job.runId, canaries);
    const frame = parseRunnerOutputLine(line);
    assertNoCanaryJson(frame, "stdout", job.runId, canaries);
    if (frame.runId !== job.runId) throw new Error("runner emitted a frame for another run");
    if (frame.sequence !== expectedSequence++) throw new Error("runner frame sequence has a gap or duplicate");
    if (frame.sequence === 0 && frame.type !== "ready") throw new Error("first runner frame must be ready");
    if (frame.type !== "event") return;
    await normalized.onGuestReportedEvent?.(guestEventMetadata(frame));
    if (isGuestReportedTrip(frame)) {
      throw new Error("guest reported a fail-closed trip");
    }
  };

  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    child.stdin.write(encodeFrame(job));
    child.stdin.end();
    const timeoutFailure = new Promise<never>((_resolve, reject) => {
      timeout = setTimeout(() => {
        timedOut = true;
        try {
          child.kill("SIGKILL");
        } finally {
          reject(new Error(`runner timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);
    });
    const execution = Promise.all([
      readCapped(child.stdout, MAX_CAPTURE_BYTES, observeLine),
      readCapped(child.stderr, MAX_CAPTURE_BYTES),
      child.exited,
    ]);
    const [stdout, stderr, exitCode] = await Promise.race([execution, timeoutFailure]);
    if (timedOut) throw new Error(`runner timed out after ${timeoutMs}ms`);
    assertNoCanaryText(stdout, "stdout", job.runId, canaries);
    assertNoCanaryText(stderr, "stderr", job.runId, canaries);
    if (exitCode !== 0) {
      throw new Error(`runner container exited non-zero (${exitCode}); guest output rejected`);
    }
    const validated = validateRunnerOutput(stdout, job.runId);
    assertNoCanaryJson(validated.frames, "stdout", job.runId, canaries);
    const guestEventCount = validated.frames.filter((frame) => frame.type === "event").length;
    return Object.freeze({
      result: validated.result,
      complete: validated.complete,
      exitCode,
      diagnostics: Object.freeze({
        stdoutBytes: Buffer.byteLength(stdout, "utf8"),
        stderrBytes: Buffer.byteLength(stderr, "utf8"),
        stdoutSha256: sha256Text(stdout),
        stderrSha256: sha256Text(stderr),
        frameCount: validated.frames.length,
        guestEventCount,
      }),
    }) satisfies SandboxRunnerResult;
  } catch (error) {
    try {
      child.kill("SIGKILL");
    } catch {
      // Force-removal by deterministic container name is the authoritative
      // cleanup path even if the local Docker CLI process cannot be signalled.
    }
    let cleanupError: unknown;
    try {
      await forceRemove(containerName);
    } catch (failure) {
      cleanupError = failure;
    }
    await Promise.race([child.exited.catch(() => undefined), Bun.sleep(1_000)]);
    if (cleanupError) {
      throw new Error(
        `runner aborted and force-removal failed: ${cleanupError instanceof Error ? cleanupError.message : String(cleanupError)}`,
        { cause: error },
      );
    }
    throw error;
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

function parseCliArgs(argv: string[]): { image: string; dryRun: boolean } {
  let image = "";
  let dryRun = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--dry-run") dryRun = true;
    else if (arg === "--image") image = argv[++i] ?? "";
    else throw new Error(`unknown argument: ${arg}`);
  }
  if (!image) throw new Error("--image is required");
  assertImmutableImage(image);
  return { image, dryRun };
}

/** Fixed-shape CLI projection; guest result payloads and stderr never print. */
export function formatSandboxRunnerCliResult(output: SandboxRunnerResult): string {
  return JSON.stringify({
    runId: output.result.runId,
    status: output.result.status,
    reasonCode: output.result.reasonCode,
    guestStreamComplete: output.complete.guestStreamComplete,
    exitCode: output.exitCode,
    diagnostics: output.diagnostics,
  });
}

async function cli(): Promise<void> {
  const { image, dryRun } = parseCliArgs(process.argv.slice(2));
  if (dryRun) {
    console.log(JSON.stringify({ executable: "docker", argv: buildDockerArgs(image, "dry-run") }, null, 2));
    return;
  }
  const input = await Bun.stdin.text();
  const lines = input.split("\n").filter((line) => line.length > 0);
  if (lines.length !== 1) throw new Error("expected exactly one job frame on stdin");
  const job = parseRunnerJobLine(lines[0]!);
  const output = await launchDockerRunner(image, job);
  console.log(formatSandboxRunnerCliResult(output));
  if (output.result.status !== "passed") process.exitCode = 78;
}

if (import.meta.main) {
  cli().catch(() => {
    console.error("sandbox runner failed");
    process.exitCode = 1;
  });
}

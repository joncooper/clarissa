export const RUNNER_PROTOCOL = "clarissa.sandbox-runner/v1" as const;
export const MAX_INPUT_FRAME_BYTES = 256 * 1024;
export const MAX_OUTPUT_FRAME_BYTES = 256 * 1024;

const RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MESSAGE_ID_RE = /^[^\s\u0000-\u001f]{1,512}$/;
const REASON_CODE_RE = /^[a-z][a-z0-9_.-]{0,63}$/;

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

export interface RunnerJobPayload {
  messageId: string;
  from: string;
  subject: string;
  body: string;
  taste: string;
  policyVersion: string;
}

export interface RunnerJobFrame {
  protocol: typeof RUNNER_PROTOCOL;
  type: "job";
  runId: string;
  sequence: 0;
  deadlineUnixMs: number;
  payload: RunnerJobPayload;
}

export interface RunnerReadyFrame {
  protocol: typeof RUNNER_PROTOCOL;
  type: "ready";
  runId: string;
  sequence: number;
  workerVersion: string;
}

export interface RunnerEventFrame {
  protocol: typeof RUNNER_PROTOCOL;
  type: "event";
  runId: string;
  sequence: number;
  /**
   * These events are reported by the untrusted guest process. They are useful
   * for debugging, but are not host monitor evidence and cannot open the gate.
   */
  trust: "guest-reported";
  event: string;
  detail?: JsonValue;
}

export interface RunnerResultFrame {
  protocol: typeof RUNNER_PROTOCOL;
  type: "result";
  runId: string;
  sequence: number;
  status: "passed" | "quarantined" | "failed";
  reasonCode: string;
  /** Untrusted classifier result. The trusted coordinator validates its schema. */
  result?: JsonValue;
}

export interface RunnerCompleteFrame {
  protocol: typeof RUNNER_PROTOCOL;
  type: "complete";
  runId: string;
  sequence: number;
  /** Only means the guest finished writing its stream; it is not monitor completeness. */
  guestStreamComplete: true;
}

export type RunnerOutputFrame =
  | RunnerReadyFrame
  | RunnerEventFrame
  | RunnerResultFrame
  | RunnerCompleteFrame;

export interface ValidatedRunnerOutput {
  frames: RunnerOutputFrame[];
  result: RunnerResultFrame;
  complete: RunnerCompleteFrame;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertExactKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): void {
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!(key in value)) throw new Error(`missing required field: ${key}`);
  }
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new Error(`unexpected field: ${key}`);
  }
}

function assertString(value: unknown, name: string, max: number): asserts value is string {
  if (typeof value !== "string") throw new Error(`${name} must be a string`);
  if (Buffer.byteLength(value, "utf8") > max) throw new Error(`${name} exceeds ${max} bytes`);
}

function assertRunId(value: unknown): asserts value is string {
  if (typeof value !== "string" || !RUN_ID_RE.test(value)) {
    throw new Error("runId has an invalid format");
  }
}

function assertSequence(value: unknown): asserts value is number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw new Error("sequence must be a non-negative safe integer");
  }
}

function assertJsonValue(value: unknown, depth = 0): asserts value is JsonValue {
  if (depth > 20) throw new Error("JSON value is too deeply nested");
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("JSON numbers must be finite");
    return;
  }
  if (Array.isArray(value)) {
    for (const child of value) assertJsonValue(child, depth + 1);
    return;
  }
  if (isRecord(value)) {
    for (const [key, child] of Object.entries(value)) {
      if (key.length > 128) throw new Error("JSON object key is too long");
      assertJsonValue(child, depth + 1);
    }
    return;
  }
  throw new Error("value is not JSON-safe");
}

function parseJsonLine(line: string, maxBytes: number): unknown {
  if (Buffer.byteLength(line, "utf8") > maxBytes) {
    throw new Error(`frame exceeds ${maxBytes} bytes`);
  }
  if (line.includes("\u0000")) throw new Error("frame contains a NUL byte");
  try {
    return JSON.parse(line);
  } catch {
    throw new Error("frame is not valid JSON");
  }
}

export function encodeFrame(frame: RunnerJobFrame | RunnerOutputFrame): string {
  const line = JSON.stringify(frame);
  const limit = frame.type === "job" ? MAX_INPUT_FRAME_BYTES : MAX_OUTPUT_FRAME_BYTES;
  if (Buffer.byteLength(line, "utf8") > limit) throw new Error(`frame exceeds ${limit} bytes`);
  return `${line}\n`;
}

export function parseRunnerJobLine(line: string, nowUnixMs = Date.now()): RunnerJobFrame {
  const value = parseJsonLine(line, MAX_INPUT_FRAME_BYTES);
  if (!isRecord(value)) throw new Error("job frame must be an object");
  assertExactKeys(value, ["protocol", "type", "runId", "sequence", "deadlineUnixMs", "payload"]);
  if (value.protocol !== RUNNER_PROTOCOL) throw new Error("unsupported protocol");
  if (value.type !== "job") throw new Error("expected a job frame");
  assertRunId(value.runId);
  if (value.sequence !== 0) throw new Error("job sequence must be zero");
  if (!Number.isSafeInteger(value.deadlineUnixMs)) throw new Error("deadlineUnixMs must be a safe integer");
  if ((value.deadlineUnixMs as number) <= nowUnixMs) throw new Error("job deadline has expired");
  if ((value.deadlineUnixMs as number) > nowUnixMs + 10 * 60_000) {
    throw new Error("job deadline is more than ten minutes in the future");
  }
  if (!isRecord(value.payload)) throw new Error("payload must be an object");
  assertExactKeys(value.payload, ["messageId", "from", "subject", "body", "taste", "policyVersion"]);
  assertString(value.payload.messageId, "payload.messageId", 512);
  if (!MESSAGE_ID_RE.test(value.payload.messageId)) throw new Error("payload.messageId has an invalid format");
  assertString(value.payload.from, "payload.from", 4 * 1024);
  assertString(value.payload.subject, "payload.subject", 16 * 1024);
  assertString(value.payload.body, "payload.body", 128 * 1024);
  assertString(value.payload.taste, "payload.taste", 64 * 1024);
  assertString(value.payload.policyVersion, "payload.policyVersion", 128);
  if (value.payload.policyVersion.length === 0) throw new Error("payload.policyVersion must not be empty");
  return value as unknown as RunnerJobFrame;
}

export function parseRunnerOutputLine(line: string): RunnerOutputFrame {
  const value = parseJsonLine(line, MAX_OUTPUT_FRAME_BYTES);
  if (!isRecord(value)) throw new Error("output frame must be an object");
  if (value.protocol !== RUNNER_PROTOCOL) throw new Error("unsupported protocol");
  assertRunId(value.runId);
  assertSequence(value.sequence);

  switch (value.type) {
    case "ready":
      assertExactKeys(value, ["protocol", "type", "runId", "sequence", "workerVersion"]);
      assertString(value.workerVersion, "workerVersion", 128);
      return value as unknown as RunnerReadyFrame;
    case "event":
      assertExactKeys(value, ["protocol", "type", "runId", "sequence", "trust", "event"], ["detail"]);
      if (value.trust !== "guest-reported") throw new Error("event trust marker is invalid");
      assertString(value.event, "event", 128);
      if ("detail" in value) assertJsonValue(value.detail);
      return value as unknown as RunnerEventFrame;
    case "result":
      assertExactKeys(value, ["protocol", "type", "runId", "sequence", "status", "reasonCode"], ["result"]);
      if (value.status !== "passed" && value.status !== "quarantined" && value.status !== "failed") {
        throw new Error("result status is invalid");
      }
      if (typeof value.reasonCode !== "string" || !REASON_CODE_RE.test(value.reasonCode)) {
        throw new Error("reasonCode has an invalid format");
      }
      if ("result" in value) assertJsonValue(value.result);
      return value as unknown as RunnerResultFrame;
    case "complete":
      assertExactKeys(value, ["protocol", "type", "runId", "sequence", "guestStreamComplete"]);
      if (value.guestStreamComplete !== true) throw new Error("guestStreamComplete must be true");
      return value as unknown as RunnerCompleteFrame;
    default:
      throw new Error("unknown output frame type");
  }
}

export function validateRunnerOutput(text: string, expectedRunId: string): ValidatedRunnerOutput {
  assertRunId(expectedRunId);
  if (Buffer.byteLength(text, "utf8") > 1024 * 1024) {
    throw new Error("runner output exceeds one MiB");
  }
  const lines = text.split("\n").filter((line) => line.length > 0);
  if (lines.length === 0) throw new Error("runner emitted no frames");
  const frames = lines.map(parseRunnerOutputLine);
  let result: RunnerResultFrame | undefined;
  let complete: RunnerCompleteFrame | undefined;

  frames.forEach((frame, index) => {
    if (frame.runId !== expectedRunId) throw new Error("runner emitted a frame for another run");
    if (frame.sequence !== index) throw new Error("runner frame sequence has a gap or duplicate");
    if (index === 0 && frame.type !== "ready") throw new Error("first runner frame must be ready");
    if (index > 0 && frame.type === "ready") throw new Error("runner emitted more than one ready frame");
    if (complete) throw new Error("runner emitted a frame after complete");
    if (result && frame.type !== "complete") throw new Error("runner emitted a non-complete frame after result");
    if (frame.type === "result") {
      if (result) throw new Error("runner emitted more than one result");
      result = frame;
    }
    if (frame.type === "complete") {
      if (!result) throw new Error("runner completed before emitting a result");
      complete = frame;
    }
  });

  if (!result) throw new Error("runner did not emit a result");
  if (!complete) throw new Error("runner did not complete its output stream");
  return { frames, result, complete };
}

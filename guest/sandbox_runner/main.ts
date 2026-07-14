import { runAdapter, type AdapterResult, type RunnerAdapter } from "./adapter";
import {
  encodeFrame,
  parseRunnerJobLine,
  RUNNER_PROTOCOL,
  type RunnerJobFrame,
  type RunnerOutputFrame,
} from "./protocol";

const WORKER_VERSION = "sandbox-runner-scaffold/1";

export type WriteGuestFrame = (frame: RunnerOutputFrame) => Promise<void>;

async function writeFrame(frame: RunnerOutputFrame): Promise<void> {
  await Bun.write(Bun.stdout, encodeFrame(frame));
}

/**
 * Run one already-validated job. Event writes are serialized and start as
 * soon as the adapter calls emit; they are never buffered behind its result.
 * Events remain guest-reported evidence and can only close, never open, a
 * trusted host gate.
 */
export async function runGuestJob(
  job: RunnerJobFrame,
  adapter: RunnerAdapter = runAdapter,
  output: WriteGuestFrame = writeFrame,
): Promise<AdapterResult> {
  let sequence = 0;
  let writes = Promise.resolve();

  const enqueue = (frame: RunnerOutputFrame): Promise<void> => {
    writes = writes.then(() => output(frame));
    return writes;
  };

  await enqueue({
    protocol: RUNNER_PROTOCOL,
    type: "ready",
    runId: job.runId,
    sequence: sequence++,
    workerVersion: WORKER_VERSION,
  });

  const result = await adapter(job, (event, detail) =>
    enqueue({
      protocol: RUNNER_PROTOCOL,
      type: "event",
      runId: job.runId,
      sequence: sequence++,
      trust: "guest-reported",
      event,
      ...(detail === undefined ? {} : { detail }),
    }),
  );

  // An adapter that forgot to await emit still cannot let its result overtake
  // an event already handed to this writer.
  await writes;
  await enqueue({
    protocol: RUNNER_PROTOCOL,
    type: "result",
    runId: job.runId,
    sequence: sequence++,
    status: result.status,
    reasonCode: result.reasonCode,
    ...(result.result === undefined ? {} : { result: result.result }),
  });
  await enqueue({
    protocol: RUNNER_PROTOCOL,
    type: "complete",
    runId: job.runId,
    sequence: sequence++,
    guestStreamComplete: true,
  });
  return result;
}

async function main(): Promise<void> {
  const input = await Bun.stdin.text();
  const lines = input.split("\n").filter((line) => line.length > 0);
  if (lines.length !== 1) throw new Error("runner requires exactly one job frame followed by EOF");
  const job = parseRunnerJobLine(lines[0]!);
  const result = await runGuestJob(job);

  if (result.status !== "passed") process.exitCode = 78;
}

if (import.meta.main) {
  main().catch((error) => {
    const message = error instanceof Error ? error.message : "unknown runner error";
    console.error(`sandbox runner rejected input: ${message}`);
    process.exitCode = 64;
  });
}

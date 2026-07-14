import { createHash } from "node:crypto";
import { parseTriageVerdictV2, type TriageVerdictV2 } from "./triage-schema";
import type { TriageJob, TriageRunnerResult } from "./triage-runner";

export const TRIAGE_MONITORS = ["filesystem", "network", "process", "tools", "gateway"] as const;
export type TriageMonitor = (typeof TRIAGE_MONITORS)[number];

/**
 * Persisted proof format understood by this gate implementation. A database
 * row without this exact value is historical data, not an authorization.
 */
export const TRIAGE_GATE_ATTESTATION_VERSION = "inproc-v1";

export type TriageMonitorReport = {
  status: "complete" | "tripped" | "failed";
};

export const TRIAGE_LIFECYCLE_EVENTS = [
  "run_started",
  "monitors_armed",
  "model_request",
  "model_response",
  "verdict_validated",
  "run_completed",
  "evidence_sealed",
] as const;

export const TRIAGE_SECURITY_EVENTS = [
  "filesystem_canary_access",
  "network_attempt",
  "process_attempt",
  "tool_attempt",
  "canary_egress",
  "gateway_policy_violation",
  "monitor_error",
] as const;

export type TriageEvidenceEventKind =
  | (typeof TRIAGE_LIFECYCLE_EVENTS)[number]
  | (typeof TRIAGE_SECURITY_EVENTS)[number]
  | "monitor_heartbeat";

export type TriageEvidenceEvent = {
  /** Must start at zero and increase by exactly one with no duplicates or gaps. */
  sequence: number;
  runId: string;
  emailId: string;
  kind: TriageEvidenceEventKind;
  source: TriageMonitor | "runner" | "coordinator";
};

export type TriageRunEvidence = {
  runId: string;
  emailId: string;
  /** Independent count emitted when the trusted evidence stream is sealed. */
  declaredEventCount: number;
  /** Count observed by the credential-injecting gateway, not reported by the guest. */
  gatewayRequestCount: number;
  monitors: Record<TriageMonitor, TriageMonitorReport>;
  events: readonly TriageEvidenceEvent[];
};

export type TriageGateQuarantineReason =
  | "runner_failed"
  | "runner_quarantined"
  | "identity_mismatch"
  | "evidence_incomplete"
  | "event_sequence_invalid"
  | "lifecycle_invalid"
  | "monitor_incomplete"
  | "security_event"
  | "gateway_request_count_invalid"
  | "verdict_invalid";

declare const issuedGatePassBrand: unique symbol;

export type IssuedTriageGatePass = {
  readonly status: "passed";
  readonly runId: string;
  readonly emailId: string;
  readonly verdict: TriageVerdictV2;
  /** Compile-time opacity; runtime provenance is enforced by the private WeakMap below. */
  readonly [issuedGatePassBrand]: true;
};

export type TriageGateDecision =
  | IssuedTriageGatePass
  | {
      status: "quarantined";
      runId: string;
      emailId: string;
      reason: TriageGateQuarantineReason;
    };

export type TriageGateInput = {
  job: TriageJob;
  result: TriageRunnerResult;
  evidence: TriageRunEvidence;
  context: TriageGateContext;
};

export type TriageGateContext = {
  accountId: string;
  policyVersion: string;
  runner: string;
  imageDigest: string | null;
  claimOwner: string;
  mailAttempt: number;
};

const lifecycleSet = new Set<string>(TRIAGE_LIFECYCLE_EVENTS);
const securitySet = new Set<string>(TRIAGE_SECURITY_EVENTS);
const permittedEventSet = new Set<string>([
  ...TRIAGE_LIFECYCLE_EVENTS,
  ...TRIAGE_SECURITY_EVENTS,
  "monitor_heartbeat",
]);
const eventSources = new Set<string>([...TRIAGE_MONITORS, "runner", "coordinator"]);
const lifecycleSources: Readonly<Record<(typeof TRIAGE_LIFECYCLE_EVENTS)[number], TriageEvidenceEvent["source"]>> = {
  run_started: "coordinator",
  monitors_armed: "coordinator",
  model_request: "gateway",
  model_response: "gateway",
  verdict_validated: "coordinator",
  run_completed: "coordinator",
  evidence_sealed: "coordinator",
};

type IssuedPassBinding = {
  runId: string;
  emailId: string;
  accountId: string;
  inputSha256: string;
  tasteSha256: string;
  policyVersion: string;
  runner: string;
  model: string;
  imageDigest: string | null;
  claimOwner: string;
  mailAttempt: number;
  verdictJson: string;
  evidenceJson: string;
  gatewayRequestCount: number;
  events: readonly { sequence: number; type: string; source: string; emailId: string }[];
};

// A structural cast or caller-authored object cannot enter this map. Keep the
// capability process-local: it is authorization to persist a gate result, not
// a serializable bearer token.
const issuedPassBindings = new WeakMap<object, IssuedPassBinding>();

/**
 * Pure policy decision. Anything ambiguous is quarantined; callers must never
 * turn a quarantine into an uninstrumented retry or a normal notification.
 */
export function evaluateTriageGate({ job, result, evidence, context }: TriageGateInput): TriageGateDecision {
  const quarantine = (reason: TriageGateQuarantineReason): TriageGateDecision => ({
    status: "quarantined",
    runId: job.runId,
    emailId: job.email.id,
    reason,
  });

  if (result.runId !== job.runId || result.emailId !== job.email.id) {
    return quarantine("identity_mismatch");
  }
  if (
    !context.accountId.trim() ||
    !context.policyVersion.trim() ||
    !context.runner.trim() ||
    !context.claimOwner.trim() ||
    !Number.isSafeInteger(context.mailAttempt) ||
    context.mailAttempt <= 0
  ) {
    return quarantine("identity_mismatch");
  }
  if (result.status === "quarantined") return quarantine("runner_quarantined");
  if (result.status !== "completed") return quarantine("runner_failed");

  if (evidence.runId !== job.runId || evidence.emailId !== job.email.id) {
    return quarantine("identity_mismatch");
  }
  if (
    !Number.isSafeInteger(evidence.declaredEventCount) ||
    evidence.declaredEventCount !== evidence.events.length ||
    evidence.events.length === 0
  ) {
    return quarantine("evidence_incomplete");
  }

  for (let index = 0; index < evidence.events.length; index++) {
    const event = evidence.events[index];
    if (
      !event ||
      event.sequence !== index ||
      event.runId !== job.runId ||
      event.emailId !== job.email.id
    ) {
      return quarantine("event_sequence_invalid");
    }
    if (!permittedEventSet.has(event.kind) || !eventSources.has(event.source)) {
      return quarantine("lifecycle_invalid");
    }
    if (event.kind === "monitor_heartbeat" && !TRIAGE_MONITORS.includes(event.source as TriageMonitor)) {
      return quarantine("lifecycle_invalid");
    }
  }

  if (evidence.events.some((event) => securitySet.has(event.kind))) {
    return quarantine("security_event");
  }

  const lifecycleIndices: number[] = [];
  for (const required of TRIAGE_LIFECYCLE_EVENTS) {
    const matching = evidence.events.flatMap((event, index) =>
      event.kind === required ? [index] : [],
    );
    if (matching.length !== 1) return quarantine("lifecycle_invalid");
    const matchingIndex = matching[0]!;
    if (evidence.events[matchingIndex]?.source !== lifecycleSources[required]) {
      return quarantine("lifecycle_invalid");
    }
    lifecycleIndices.push(matchingIndex);
  }
  if (!lifecycleIndices.every((sequence, index) => index === 0 || sequence > lifecycleIndices[index - 1]!)) {
    return quarantine("lifecycle_invalid");
  }
  if (
    evidence.events[0]?.kind !== "run_started" ||
    evidence.events.at(-1)?.kind !== "evidence_sealed"
  ) {
    return quarantine("lifecycle_invalid");
  }

  for (const monitor of TRIAGE_MONITORS) {
    const report = (evidence.monitors as Partial<Record<TriageMonitor, TriageMonitorReport>>)[monitor];
    if (!report || report.status !== "complete") return quarantine("monitor_incomplete");
    const heartbeats = evidence.events.flatMap((event, index) =>
      event.kind === "monitor_heartbeat" && event.source === monitor ? [index] : [],
    );
    const armedIndex = lifecycleIndices[TRIAGE_LIFECYCLE_EVENTS.indexOf("monitors_armed")]!;
    const completedIndex = lifecycleIndices[TRIAGE_LIFECYCLE_EVENTS.indexOf("run_completed")]!;
    if (
      heartbeats.length !== 1 ||
      heartbeats[0]! <= armedIndex ||
      heartbeats[0]! >= completedIndex
    ) {
      return quarantine("monitor_incomplete");
    }
  }

  if (!Number.isSafeInteger(evidence.gatewayRequestCount) || evidence.gatewayRequestCount !== 1) {
    return quarantine("gateway_request_count_invalid");
  }

  try {
    const verdict = parseTriageVerdictV2(result.verdict, job.email);
    const decision = Object.freeze({
      status: "passed",
      runId: job.runId,
      emailId: job.email.id,
      verdict,
    }) as IssuedTriageGatePass;
    issuedPassBindings.set(decision, {
      runId: job.runId,
      emailId: job.email.id,
      accountId: context.accountId,
      inputSha256: sha256(JSON.stringify(job.email)),
      tasteSha256: sha256(job.tasteProfile),
      policyVersion: context.policyVersion,
      runner: context.runner,
      model: job.model,
      imageDigest: context.imageDigest,
      claimOwner: context.claimOwner,
      mailAttempt: context.mailAttempt,
      verdictJson: JSON.stringify(verdict),
      evidenceJson: JSON.stringify(evidence),
      gatewayRequestCount: evidence.gatewayRequestCount,
      events: evidence.events.map((event) => ({
        sequence: event.sequence,
        type: event.kind,
        source: event.source,
        emailId: event.emailId,
      })),
    });
    return decision;
  } catch {
    return quarantine("verdict_invalid");
  }
}

/**
 * Verify both process-local issuance and the exact data persisted for a pass.
 * This deliberately accepts only a projection of stored events so the gate
 * module does not depend on the database implementation.
 */
export function verifyIssuedTriageGatePass(
  decision: unknown,
  input: {
    runId: string;
    emailId: string;
    accountId: string;
    inputSha256: string;
    tasteSha256: string | null;
    policyVersion: string;
    runner: string;
    model: string;
    imageDigest: string | null;
    claimOwner: string | null;
    mailAttempt: number | null;
    verdict: unknown;
    evidence: unknown;
    gatewayRequestCount: number;
    persistedEvents: readonly { eventId: string; type: string; source: string; detailJson: string }[];
  },
): decision is IssuedTriageGatePass {
  if (!decision || typeof decision !== "object") return false;
  const binding = issuedPassBindings.get(decision);
  if (!binding) return false;
  let verdictJson: string | undefined;
  let evidenceJson: string | undefined;
  try {
    verdictJson = JSON.stringify(input.verdict);
    evidenceJson = JSON.stringify(input.evidence);
  } catch {
    return false;
  }
  return (
    binding.runId === input.runId &&
    binding.emailId === input.emailId &&
    binding.accountId === input.accountId &&
    binding.inputSha256 === input.inputSha256 &&
    binding.tasteSha256 === input.tasteSha256 &&
    binding.policyVersion === input.policyVersion &&
    binding.runner === input.runner &&
    binding.model === input.model &&
    binding.imageDigest === input.imageDigest &&
    binding.claimOwner === input.claimOwner &&
    binding.mailAttempt === input.mailAttempt &&
    binding.gatewayRequestCount === 1 &&
    input.gatewayRequestCount === 1 &&
    binding.verdictJson === verdictJson &&
    binding.evidenceJson === evidenceJson &&
    binding.events.length === input.persistedEvents.length &&
    binding.events.every((event, index) => {
      const persisted = input.persistedEvents[index];
      if (
        !persisted ||
        persisted.eventId !== `${event.sequence}:${event.type}` ||
        persisted.type !== event.type ||
        persisted.source !== event.source
      ) return false;
      try {
        const detail = JSON.parse(persisted.detailJson) as Record<string, unknown>;
        return (
          Object.keys(detail).length === 2 &&
          detail.sequence === event.sequence &&
          detail.emailId === event.emailId
        );
      } catch {
        return false;
      }
    })
  );
}

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

/** Useful to monitors that need to distinguish lifecycle from security events. */
export function isTriageLifecycleEvent(kind: string): boolean {
  return lifecycleSet.has(kind);
}

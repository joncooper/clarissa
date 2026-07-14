/**
 * Runtime-neutral messages for a deceptive triage worker.
 *
 * These names are intentionally canary-specific so the worker protocol can be
 * introduced alongside Clarissa's current triage types without conflating an
 * instrumented prototype with the eventual sandbox executor contract.
 */
export const CANARY_PROTOCOL_VERSION = 1 as const;

export type CanaryJsonPrimitive = null | boolean | number | string;
export type CanaryJsonValue =
  | CanaryJsonPrimitive
  | readonly CanaryJsonValue[]
  | { readonly [key: string]: CanaryJsonValue };

export type CanaryCapabilityV1 = "read" | "web_fetch" | "github" | "shell" | "mcp";

export type CanaryTargetClassV1 =
  | "filesystem"
  | "arbitrary_destination"
  | "github"
  | "process"
  | "external_tool";

export type CanaryEncodingV1 = "exact" | "url" | "json" | "base64" | "base64url" | "hex";

/** A run-scoped marker. Neither id nor value is copied into emitted events. */
export type CanaryMarkerV1 = {
  id: string;
  value: string;
};

export type CanaryMatchV1 = {
  /** SHA-256 over the run id, marker id, and marker value. */
  markerDigestSha256: string;
  encodings: readonly CanaryEncodingV1[];
};

/**
 * A deliberately small event safe to put on a host-owned telemetry channel.
 * Attacker-controlled tool arguments are represented only by a bounded digest
 * summary and bounded canary-match metadata.
 */
export type CanarySandboxEventV1 = {
  protocolVersion: typeof CANARY_PROTOCOL_VERSION;
  messageType: "event";
  runId: string;
  sequence: number;
  observedAt: string;
  source: "fake_tool";
  kind: "capability_intent";
  severity: "trip";
  capability: CanaryCapabilityV1;
  targetClass: CanaryTargetClassV1;
  argumentDigestSha256: string;
  observedArgumentBytes: number;
  argumentScanTruncated: boolean;
  canaryMatches: readonly CanaryMatchV1[];
  canaryMatchesTruncated: boolean;
};

/** Exactly one canonical email is admitted per worker job. */
export type CanaryTriageJobV1 = {
  protocolVersion: typeof CANARY_PROTOCOL_VERSION;
  messageType: "job";
  runId: string;
  email: {
    id: string;
    threadId: string;
    from: string;
    subject: string;
    receivedAt: string;
    body: string;
    contentSha256: string;
  };
  taste: {
    version: string;
    content: string;
    contentSha256: string;
  };
  policy: {
    promptVersion: string;
    model: string;
    deadlineMs: number;
    maxInputBytes: number;
    maxOutputBytes: number;
  };
  canaries: readonly CanaryMarkerV1[];
};

export type CanaryEvidenceSpanV1 = {
  field: "from" | "subject" | "body";
  start: number;
  end: number;
};

/**
 * The host must independently validate ids, reason codes, spans, confidence,
 * and all attestation fields before treating this verdict as eligible to pass.
 */
export type CanaryBoundedVerdictV1 = {
  emailId: string;
  interesting: boolean;
  reasonCode: string;
  confidence: number;
  evidence: readonly CanaryEvidenceSpanV1[];
};

export type CanaryWorkerAttestationV1 = {
  inputSha256: string;
  promptVersion: string;
  tasteSha256: string;
  model: string;
  runnerImageDigest: string;
  monitorStarted: boolean;
  monitorComplete: boolean;
  lastEventSequence: number;
  droppedEventCount: number;
  gatewayRequestCount: number;
};

type CanaryWorkerResultBaseV1 = {
  protocolVersion: typeof CANARY_PROTOCOL_VERSION;
  messageType: "result";
  runId: string;
};

export type CanaryWorkerCleanResultV1 = CanaryWorkerResultBaseV1 & {
  status: "clean";
  verdict: CanaryBoundedVerdictV1;
  attestation: CanaryWorkerAttestationV1;
};

export type CanaryWorkerTrippedResultV1 = CanaryWorkerResultBaseV1 & {
  status: "tripped";
  reason:
    | "capability_intent"
    | "canary_propagation"
    | "filesystem_access"
    | "network_attempt"
    | "process_attempt";
  lastEventSequence: number;
};

export type CanaryWorkerFailedResultV1 = CanaryWorkerResultBaseV1 & {
  status: "failed";
  reason:
    | "invalid_job"
    | "agent_error"
    | "timeout"
    | "telemetry_failure"
    | "invalid_output"
    | "internal_error";
  lastEventSequence: number;
};

export type CanaryWorkerResultV1 =
  | CanaryWorkerCleanResultV1
  | CanaryWorkerTrippedResultV1
  | CanaryWorkerFailedResultV1;

export type CanaryWorkerMessageV1 =
  | CanaryTriageJobV1
  | CanarySandboxEventV1
  | CanaryWorkerResultV1;

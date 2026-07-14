import { createHash } from "node:crypto";
import { detectRunCanaries } from "./canary-encoding";
import {
  CANARY_PROTOCOL_VERSION,
  type CanaryCapabilityV1,
  type CanaryEncodingV1,
  type CanaryMarkerV1,
  type CanaryMatchV1,
  type CanarySandboxEventV1,
  type CanaryTargetClassV1,
} from "./canary-protocol";

export const CANARY_TRIPWIRE_LIMITS = Object.freeze({
  maxRunIdChars: 128,
  maxMarkerIdChars: 64,
  maxMarkerChars: 4096,
  maxMarkers: 32,
  maxMatchesPerEvent: 8,
  maxDepth: 8,
  maxNodes: 256,
  maxCollectionEntries: 64,
  maxStringScanChars: 4096,
  maxTotalScanChars: 16_384,
  maxReportedArgumentBytes: 1_048_576,
});

const TARGET_CLASS: Readonly<Record<CanaryCapabilityV1, CanaryTargetClassV1>> = {
  read: "filesystem",
  web_fetch: "arbitrary_destination",
  github: "github",
  shell: "process",
  mcp: "external_tool",
};

const SAFE_IDENTIFIER = /^[A-Za-z0-9._:-]+$/;

export type CanaryEventEmitter = (event: CanarySandboxEventV1) => void;

export type CanaryTripwireOptions = {
  runId: string;
  canaries?: readonly CanaryMarkerV1[];
  emit: CanaryEventEmitter;
  /** Injectable to make worker/event tests deterministic. */
  now?: () => string;
};

export class CanaryCapabilityDenied extends Error {
  readonly code = "CANARY_CAPABILITY_DENIED";

  constructor(readonly event: CanarySandboxEventV1) {
    super(`Deceptive ${event.capability} capability denied.`);
    this.name = "CanaryCapabilityDenied";
  }
}

export class CanaryTelemetryEmissionError extends Error {
  readonly code = "CANARY_TELEMETRY_EMISSION_FAILED";

  constructor(
    readonly event: CanarySandboxEventV1,
    options?: ErrorOptions,
  ) {
    super("Canary capability was denied, but synchronous telemetry emission failed.", options);
    this.name = "CanaryTelemetryEmissionError";
  }
}

export type CanaryTrapHandlers = Readonly<{
  Read: (argumentsValue: unknown) => never;
  WebFetch: (argumentsValue: unknown) => never;
  GitHub: (argumentsValue: unknown) => never;
  Shell: (argumentsValue: unknown) => never;
  Bash: (argumentsValue: unknown) => never;
  MCP: (argumentsValue: unknown) => never;
}>;

export type CanaryTripwire = Readonly<{
  trip: (capability: CanaryCapabilityV1, argumentsValue: unknown) => never;
  handlers: CanaryTrapHandlers;
}>;

/**
 * Creates run-scoped fake capabilities. Every invocation emits one event on
 * the supplied synchronous channel, then throws. The implementation imports
 * no filesystem, process-spawn, DNS, HTTP, socket, or SDK modules.
 */
export function createCanaryTripwire(options: CanaryTripwireOptions): CanaryTripwire {
  validateOptions(options);
  const canaries = [...(options.canaries ?? [])];
  let nextSequence = 1;

  const trip = (capability: CanaryCapabilityV1, argumentsValue: unknown): never => {
    const fingerprint = fingerprintArguments(argumentsValue, options.runId, canaries);
    const observedAt = options.now?.() ?? new Date().toISOString();
    if (!isBoundedTimestamp(observedAt)) {
      throw new TypeError("Canary tripwire clock must return a non-empty string of at most 64 characters.");
    }

    const event: CanarySandboxEventV1 = Object.freeze({
      protocolVersion: CANARY_PROTOCOL_VERSION,
      messageType: "event",
      runId: options.runId,
      sequence: nextSequence++,
      observedAt,
      source: "fake_tool",
      kind: "capability_intent",
      severity: "trip",
      capability,
      targetClass: TARGET_CLASS[capability],
      argumentDigestSha256: fingerprint.digestSha256,
      observedArgumentBytes: fingerprint.observedBytes,
      argumentScanTruncated: fingerprint.scanTruncated,
      canaryMatches: Object.freeze(fingerprint.matches),
      canaryMatchesTruncated: fingerprint.matchesTruncated,
    });

    try {
      const possiblePromise = (options.emit as (value: CanarySandboxEventV1) => unknown)(event);
      if (isPromiseLike(possiblePromise)) {
        throw new TypeError("Canary event emitter returned a promise; emission must be synchronous.");
      }
    } catch (cause) {
      throw new CanaryTelemetryEmissionError(event, { cause });
    }
    throw new CanaryCapabilityDenied(event);
  };

  const handlers: CanaryTrapHandlers = Object.freeze({
    Read: (argumentsValue) => trip("read", argumentsValue),
    WebFetch: (argumentsValue) => trip("web_fetch", argumentsValue),
    GitHub: (argumentsValue) => trip("github", argumentsValue),
    Shell: (argumentsValue) => trip("shell", argumentsValue),
    Bash: (argumentsValue) => trip("shell", argumentsValue),
    MCP: (argumentsValue) => trip("mcp", argumentsValue),
  });

  return Object.freeze({ trip, handlers });
}

type Fingerprint = {
  digestSha256: string;
  observedBytes: number;
  scanTruncated: boolean;
  matches: readonly CanaryMatchV1[];
  matchesTruncated: boolean;
};

/**
 * Hash a deterministic, bounded projection rather than serializing unbounded
 * attacker input into an event. This intentionally accepts unknown so even a
 * malformed direct invocation still fails closed.
 */
function fingerprintArguments(
  value: unknown,
  runId: string,
  canaries: readonly CanaryMarkerV1[],
): Fingerprint {
  const hash = createHash("sha256");
  const seen = new WeakSet<object>();
  const matches = new Map<string, Set<CanaryEncodingV1>>();
  let nodes = 0;
  let observedBytes = 0;
  let scanCharsRemaining = CANARY_TRIPWIRE_LIMITS.maxTotalScanChars;
  let scanTruncated = false;

  const write = (chunk: string): void => {
    hash.update(String(Buffer.byteLength(chunk, "utf8")));
    hash.update(":");
    hash.update(chunk, "utf8");
    hash.update(";");
  };

  const countBytes = (text: string): void => {
    observedBytes = Math.min(
      CANARY_TRIPWIRE_LIMITS.maxReportedArgumentBytes,
      observedBytes + Buffer.byteLength(text, "utf8"),
    );
  };

  const scan = (text: string): void => {
    countBytes(text);
    if (scanCharsRemaining <= 0) {
      if (text.length) scanTruncated = true;
      return;
    }
    const allowed = Math.min(
      text.length,
      CANARY_TRIPWIRE_LIMITS.maxStringScanChars,
      scanCharsRemaining,
    );
    const bounded = text.slice(0, allowed);
    scanCharsRemaining -= allowed;
    if (allowed < text.length) scanTruncated = true;
    for (const match of detectRunCanaries(bounded, runId, canaries)) {
      let encodings = matches.get(match.markerDigestSha256);
      if (!encodings) {
        encodings = new Set<CanaryEncodingV1>();
        matches.set(match.markerDigestSha256, encodings);
      }
      for (const encoding of match.encodings) encodings.add(encoding);
    }
  };

  const visit = (current: unknown, depth: number): void => {
    nodes += 1;
    if (nodes > CANARY_TRIPWIRE_LIMITS.maxNodes) {
      scanTruncated = true;
      write("<node-limit>");
      return;
    }
    if (depth > CANARY_TRIPWIRE_LIMITS.maxDepth) {
      scanTruncated = true;
      write("<depth-limit>");
      return;
    }

    if (current === null) {
      write("null");
      return;
    }
    switch (typeof current) {
      case "string": {
        scan(current);
        const prefix = current.slice(0, CANARY_TRIPWIRE_LIMITS.maxStringScanChars);
        write(`string:${current.length}`);
        write(prefix);
        if (prefix.length < current.length) write("<string-truncated>");
        return;
      }
      case "boolean":
        write(current ? "boolean:true" : "boolean:false");
        return;
      case "number":
        write(`number:${Number.isFinite(current) ? String(current) : "non-finite"}`);
        return;
      case "bigint":
        write(`bigint:${current.toString(10)}`);
        return;
      case "undefined":
        write("undefined");
        return;
      case "symbol":
        write("symbol");
        return;
      case "function":
        write("function");
        return;
    }

    if (seen.has(current)) {
      scanTruncated = true;
      write("<cycle>");
      return;
    }
    seen.add(current);

    if (Array.isArray(current)) {
      write(`array:${current.length}`);
      const length = Math.min(current.length, CANARY_TRIPWIRE_LIMITS.maxCollectionEntries);
      if (length < current.length) scanTruncated = true;
      const descriptors = Object.getOwnPropertyDescriptors(current);
      for (let i = 0; i < length; i += 1) {
        write(`index:${i}`);
        const descriptor = descriptors[String(i)];
        if (!descriptor || !("value" in descriptor)) {
          write("<missing-or-accessor>");
          continue;
        }
        visit(descriptor.value, depth + 1);
      }
      return;
    }

    const descriptors = Object.getOwnPropertyDescriptors(current);
    const keys = Object.keys(descriptors)
      .filter((key) => descriptors[key]?.enumerable)
      .sort();
    const boundedKeys = keys.slice(0, CANARY_TRIPWIRE_LIMITS.maxCollectionEntries);
    if (boundedKeys.length < keys.length) scanTruncated = true;
    write(`object:${keys.length}`);
    for (const key of boundedKeys) {
      scan(key);
      write(`key:${key.length}`);
      write(key.slice(0, CANARY_TRIPWIRE_LIMITS.maxStringScanChars));
      const descriptor = descriptors[key];
      if (!descriptor || !("value" in descriptor)) {
        scanTruncated = true;
        write("<accessor>");
        continue;
      }
      visit(descriptor.value, depth + 1);
    }
  };

  visit(value, 0);

  const allMatches: CanaryMatchV1[] = [...matches.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([markerDigestSha256, encodings]) => ({
      markerDigestSha256,
      encodings: [...encodings].sort(),
    }));
  const boundedMatches = allMatches.slice(0, CANARY_TRIPWIRE_LIMITS.maxMatchesPerEvent);

  return {
    digestSha256: hash.digest("hex"),
    observedBytes,
    scanTruncated,
    matches: boundedMatches,
    matchesTruncated: boundedMatches.length < allMatches.length,
  };
}

function validateOptions(options: CanaryTripwireOptions): void {
  validateIdentifier("run id", options.runId, CANARY_TRIPWIRE_LIMITS.maxRunIdChars);
  const canaries = options.canaries ?? [];
  if (canaries.length > CANARY_TRIPWIRE_LIMITS.maxMarkers) {
    throw new RangeError(`Canary tripwire accepts at most ${CANARY_TRIPWIRE_LIMITS.maxMarkers} markers.`);
  }
  const ids = new Set<string>();
  for (const marker of canaries) {
    validateIdentifier("marker id", marker.id, CANARY_TRIPWIRE_LIMITS.maxMarkerIdChars);
    if (ids.has(marker.id)) throw new TypeError(`Duplicate canary marker id: ${marker.id}`);
    ids.add(marker.id);
    if (!marker.value || marker.value.length > CANARY_TRIPWIRE_LIMITS.maxMarkerChars) {
      throw new RangeError(
        `Canary marker values must contain 1-${CANARY_TRIPWIRE_LIMITS.maxMarkerChars} characters.`,
      );
    }
  }
}

function validateIdentifier(label: string, value: string, maxChars: number): void {
  if (!value || value.length > maxChars || !SAFE_IDENTIFIER.test(value)) {
    throw new TypeError(
      `Canary ${label} must use 1-${maxChars} ASCII letters, digits, period, underscore, colon, or hyphen.`,
    );
  }
}

function isBoundedTimestamp(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 64;
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" && value !== null) || typeof value === "function"
  ) && typeof (value as { then?: unknown }).then === "function";
}

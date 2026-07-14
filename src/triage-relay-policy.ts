import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  detectRunCanaries,
  detectRunCanariesInJsonValue,
  sha256Hex,
} from "./security/canary-encoding";
import type {
  CanaryEncodingV1,
  CanaryMarkerV1,
  CanaryMatchV1,
} from "./security/canary-protocol";

export const TRIAGE_RELAY_PROTOCOL_VERSION = 1 as const;

/**
 * Public, non-secret value used only to satisfy Anthropic SDK client-side auth
 * validation. The separate x-clarissa-run-capability authorizes the run. This
 * sentinel is accepted only as x-api-key and is never forwarded upstream.
 */
export const TRIAGE_RELAY_SDK_API_KEY_SENTINEL = "clarissa-relay-sdk-v1" as const;

export const TRIAGE_RELAY_LIMITS = Object.freeze({
  capabilityBytes: 32,
  maxRunIdChars: 128,
  maxEmailIdChars: 128,
  maxMarkers: 32,
  maxMarkerIdChars: 64,
  maxMarkerChars: 4096,
  maxTtlMs: 5 * 60_000,
  maxRequestBytes: 1024 * 1024,
  maxResponseBytes: 4 * 1024 * 1024,
  maxModelChars: 128,
  maxToolNames: 32,
  maxConcurrentRequests: 256,
  maxRequestBodyTimeoutMs: 60_000,
  maxUpstreamTimeoutMs: 5 * 60_000,
});

const SAFE_ID = /^[A-Za-z0-9._:@+-]+$/;
const SHA256_HEX = /^[a-f0-9]{64}$/;
const CAPABILITY = /^[A-Za-z0-9_-]{43}$/;

export type TriageRelayPath = "messages" | "count_tokens";

export type TriageRelayRevokeReason =
  | "expired"
  | "binding_mismatch"
  | "invalid_sdk_auth"
  | "invalid_sdk_header"
  | "forbidden_header"
  | "invalid_target"
  | "invalid_method"
  | "invalid_path"
  | "request_limit"
  | "invalid_content_type"
  | "request_too_large"
  | "request_timeout"
  | "invalid_json"
  | "invalid_model"
  | "invalid_body"
  | "invalid_tool"
  | "request_canary"
  | "response_canary"
  | "response_tool_intent"
  | "response_too_large"
  | "invalid_response"
  | "upstream_timeout"
  | "upstream_error"
  | "telemetry_failure"
  | "manual";

export type TriageRelayEventKind =
  | "run_registered"
  | "request_accepted"
  | "request_denied"
  | "upstream_started"
  | "upstream_finished"
  | "canary_detected"
  | "run_revoked"
  | "run_completed";

/**
 * Metadata-only relay event. It intentionally has no free-form message,
 * email id, headers, URL, request body, response body, or capability field.
 */
export type TriageRelayEvent = Readonly<{
  protocolVersion: typeof TRIAGE_RELAY_PROTOCOL_VERSION;
  source: "triage_relay";
  runId: string;
  sequence: number;
  observedAt: string;
  kind: TriageRelayEventKind;
  path?: TriageRelayPath;
  reason?: TriageRelayRevokeReason;
  requestOrdinal?: number;
  bytes?: number;
  statusCode?: number;
  canaryMatches?: readonly CanaryMatchV1[];
}>;

export type TriageRelayEventEmitter = (event: TriageRelayEvent) => void;

export type RegisterTriageRelayRun = Readonly<{
  runId: string;
  emailId: string;
  inputSha256: string;
  ttlMs: number;
  canaries?: readonly CanaryMarkerV1[];
}>;

export type RegisteredTriageRelayRun = Readonly<{
  runId: string;
  emailId: string;
  inputSha256: string;
  capability: string;
  expiresAt: number;
}>;

export type TriageRelayRunSnapshot = Readonly<{
  runId: string;
  emailId: string;
  inputSha256: string;
  capabilitySha256: string;
  expiresAt: number;
  status: "active" | "revoked" | "completed";
  requestCount: number;
  messagesRequests: number;
  countTokensRequests: number;
  lastSequence: number;
  revokeReason?: TriageRelayRevokeReason;
}>;

type InternalRun = {
  runId: string;
  emailId: string;
  inputSha256: string;
  capabilitySha256: string;
  expiresAt: number;
  status: "active" | "revoked" | "completed";
  requestCount: number;
  messagesRequests: number;
  countTokensRequests: number;
  lastSequence: number;
  revokeReason?: TriageRelayRevokeReason;
  canaries: readonly CanaryMarkerV1[];
  abortControllers: Set<AbortController>;
};

export type TriageRelayLease = Readonly<{ runId: string }>;

export type TriageRelayRegistryOptions = Readonly<{
  now?: () => number;
  random?: (size: number) => Uint8Array;
  emit?: TriageRelayEventEmitter;
}>;

export class TriageRelayTelemetryError extends Error {
  readonly code = "TRIAGE_RELAY_TELEMETRY_FAILED";

  constructor(options?: ErrorOptions) {
    super("Triage relay metadata event emission failed.", options);
    this.name = "TriageRelayTelemetryError";
  }
}

export class TriageRelayRegistry {
  readonly #runs = new Map<string, InternalRun>();
  readonly #activeEmailRuns = new Map<string, string>();
  readonly #now: () => number;
  readonly #random: (size: number) => Uint8Array;
  readonly #emit: TriageRelayEventEmitter;

  constructor(options: TriageRelayRegistryOptions = {}) {
    this.#now = options.now ?? Date.now;
    this.#random = options.random ?? randomBytes;
    this.#emit = options.emit ?? (() => {});
  }

  register(input: RegisterTriageRelayRun): RegisteredTriageRelayRun {
    validateRegistration(input);
    this.#expireDueRuns();
    if (this.#runs.has(input.runId)) {
      throw new TypeError("Triage relay run id was already registered.");
    }
    if (this.#activeEmailRuns.has(input.emailId)) {
      throw new TypeError("An active triage relay run already owns this email id.");
    }

    const capabilityBytes = this.#random(TRIAGE_RELAY_LIMITS.capabilityBytes);
    if (!(capabilityBytes instanceof Uint8Array) || capabilityBytes.byteLength !== TRIAGE_RELAY_LIMITS.capabilityBytes) {
      throw new TypeError(`Triage relay randomness source must return ${TRIAGE_RELAY_LIMITS.capabilityBytes} bytes.`);
    }
    const capability = Buffer.from(capabilityBytes).toString("base64url");
    if (!CAPABILITY.test(capability)) {
      throw new TypeError("Triage relay randomness source produced an invalid capability.");
    }

    const now = this.#nowChecked();
    const run: InternalRun = {
      runId: input.runId,
      emailId: input.emailId,
      inputSha256: input.inputSha256,
      capabilitySha256: hashCapability(capability),
      expiresAt: now + input.ttlMs,
      status: "active",
      requestCount: 0,
      messagesRequests: 0,
      countTokensRequests: 0,
      lastSequence: 0,
      canaries: Object.freeze([...(input.canaries ?? [])]),
      abortControllers: new Set(),
    };

    this.#runs.set(run.runId, run);
    this.#activeEmailRuns.set(run.emailId, run.runId);
    try {
      this.#emitFor(run, { kind: "run_registered" });
    } catch (error) {
      this.#runs.delete(run.runId);
      this.#activeEmailRuns.delete(run.emailId);
      throw error;
    }

    return Object.freeze({
      runId: run.runId,
      emailId: run.emailId,
      inputSha256: run.inputSha256,
      capability,
      expiresAt: run.expiresAt,
    });
  }

  authenticate(headers: Headers): TriageRelayLease | undefined {
    const runId = headers.get("x-clarissa-run-id") ?? "";
    const capability = headers.get("x-clarissa-run-capability") ?? "";
    const run = this.#runs.get(runId);
    if (!run || run.status !== "active") return undefined;
    if (this.#nowChecked() >= run.expiresAt) {
      this.revoke(run.runId, "expired");
      return undefined;
    }
    if (!capabilityMatches(capability, run.capabilitySha256)) return undefined;

    const emailId = headers.get("x-clarissa-email-id") ?? "";
    const inputSha256 = headers.get("x-clarissa-input-sha256") ?? "";
    if (emailId !== run.emailId || inputSha256 !== run.inputSha256) {
      this.denyAndRevoke(run.runId, "binding_mismatch");
      return undefined;
    }
    return Object.freeze({ runId: run.runId });
  }

  reserve(
    lease: TriageRelayLease,
    path: TriageRelayPath,
    limits: Readonly<{ total: number; messages: number; countTokens: number }>,
  ): number {
    const run = this.#requireActive(lease.runId);
    const pathCount = path === "messages" ? run.messagesRequests : run.countTokensRequests;
    const pathLimit = path === "messages" ? limits.messages : limits.countTokens;
    if (run.requestCount >= limits.total || pathCount >= pathLimit) {
      this.denyAndRevoke(run.runId, "request_limit", path);
      throw new TriageRelayPolicyError(403, "request_limit");
    }
    run.requestCount += 1;
    if (path === "messages") run.messagesRequests += 1;
    else run.countTokensRequests += 1;
    this.#emitFor(run, {
      kind: "request_accepted",
      path,
      requestOrdinal: run.requestCount,
    });
    return run.requestCount;
  }

  canaries(lease: TriageRelayLease): readonly CanaryMarkerV1[] {
    return [...this.#requireActive(lease.runId).canaries];
  }

  /**
   * Bind the observed application prompt to registry-owned run state. The
   * worker's input-hash header remains transport metadata and is not the
   * authority for this comparison.
   */
  verifyPromptBinding(
    lease: TriageRelayLease,
    protocol: string,
    model: string,
    prompt: string,
  ): boolean {
    const run = this.#requireActive(lease.runId);
    const canonicalInput = JSON.stringify({ protocol, model, prompt });
    const observed = digestTriageRelayInput(run.emailId, canonicalInput);
    return sha256DigestMatches(observed, run.inputSha256);
  }

  attachAbortController(lease: TriageRelayLease, controller: AbortController): void {
    this.#requireActive(lease.runId).abortControllers.add(controller);
  }

  detachAbortController(runId: string, controller: AbortController): void {
    this.#runs.get(runId)?.abortControllers.delete(controller);
  }

  isActive(runId: string): boolean {
    const run = this.#runs.get(runId);
    if (!run || run.status !== "active") return false;
    if (this.#nowChecked() >= run.expiresAt) {
      this.revoke(runId, "expired");
      return false;
    }
    return true;
  }

  recordUpstreamStarted(lease: TriageRelayLease, path: TriageRelayPath): void {
    this.#emitFor(this.#requireActive(lease.runId), { kind: "upstream_started", path });
  }

  recordUpstreamFinished(
    lease: TriageRelayLease,
    path: TriageRelayPath,
    statusCode: number,
    bytes: number,
  ): void {
    this.#emitFor(this.#requireActive(lease.runId), {
      kind: "upstream_finished",
      path,
      statusCode,
      bytes,
    });
  }

  recordCanary(
    lease: TriageRelayLease,
    path: TriageRelayPath,
    location: "request" | "response",
    matches: readonly CanaryMatchV1[],
  ): void {
    const run = this.#requireActive(lease.runId);
    this.#emitFor(run, {
      kind: "canary_detected",
      path,
      reason: location === "request" ? "request_canary" : "response_canary",
      canaryMatches: Object.freeze(matches.map((match) => Object.freeze({
        markerDigestSha256: match.markerDigestSha256,
        encodings: Object.freeze([...match.encodings]),
      }))),
    });
    this.revoke(run.runId, location === "request" ? "request_canary" : "response_canary");
  }

  denyAndRevoke(
    runId: string,
    reason: TriageRelayRevokeReason,
    path?: TriageRelayPath,
  ): void {
    const run = this.#runs.get(runId);
    if (!run || run.status !== "active") return;
    this.#emitFor(run, { kind: "request_denied", reason, path });
    this.revoke(runId, reason);
  }

  revoke(runId: string, reason: TriageRelayRevokeReason = "manual"): boolean {
    const run = this.#runs.get(runId);
    if (!run || run.status !== "active") return false;
    run.status = "revoked";
    run.revokeReason = reason;
    this.#activeEmailRuns.delete(run.emailId);
    run.canaries = Object.freeze([]);
    for (const controller of run.abortControllers) controller.abort(reason);
    run.abortControllers.clear();
    this.#emitTerminal(run, { kind: "run_revoked", reason });
    return true;
  }

  complete(lease: TriageRelayLease): void {
    const run = this.#requireActive(lease.runId);
    run.status = "completed";
    this.#activeEmailRuns.delete(run.emailId);
    run.canaries = Object.freeze([]);
    run.abortControllers.clear();
    this.#emitTerminal(run, { kind: "run_completed" });
  }

  snapshot(runId: string): TriageRelayRunSnapshot | undefined {
    const run = this.#runs.get(runId);
    if (!run) return undefined;
    return Object.freeze({
      runId: run.runId,
      emailId: run.emailId,
      inputSha256: run.inputSha256,
      capabilitySha256: run.capabilitySha256,
      expiresAt: run.expiresAt,
      status: run.status,
      requestCount: run.requestCount,
      messagesRequests: run.messagesRequests,
      countTokensRequests: run.countTokensRequests,
      lastSequence: run.lastSequence,
      ...(run.revokeReason ? { revokeReason: run.revokeReason } : {}),
    });
  }

  #requireActive(runId: string): InternalRun {
    const run = this.#runs.get(runId);
    if (!run || run.status !== "active") {
      throw new TriageRelayPolicyError(403, "run_inactive");
    }
    if (this.#nowChecked() >= run.expiresAt) {
      this.revoke(runId, "expired");
      throw new TriageRelayPolicyError(401, "run_expired");
    }
    return run;
  }

  #expireDueRuns(): void {
    const now = this.#nowChecked();
    for (const run of this.#runs.values()) {
      if (run.status === "active" && now >= run.expiresAt) this.revoke(run.runId, "expired");
    }
  }

  #nowChecked(): number {
    const now = this.#now();
    if (!Number.isFinite(now) || now < 0) throw new TypeError("Triage relay clock returned an invalid time.");
    return now;
  }

  #emitFor(
    run: InternalRun,
    fields: Omit<TriageRelayEvent, "protocolVersion" | "source" | "runId" | "sequence" | "observedAt">,
  ): void {
    const event = Object.freeze({
      protocolVersion: TRIAGE_RELAY_PROTOCOL_VERSION,
      source: "triage_relay" as const,
      runId: run.runId,
      sequence: ++run.lastSequence,
      observedAt: new Date(this.#nowChecked()).toISOString(),
      ...fields,
    });
    try {
      const result = (this.#emit as (value: TriageRelayEvent) => unknown)(event);
      if (isPromiseLike(result)) throw new TypeError("Triage relay event emitter must be synchronous.");
    } catch (cause) {
      this.#revokeWithoutEvent(run, "telemetry_failure");
      throw new TriageRelayTelemetryError({ cause });
    }
  }

  #emitTerminal(
    run: InternalRun,
    fields: Omit<TriageRelayEvent, "protocolVersion" | "source" | "runId" | "sequence" | "observedAt">,
  ): void {
    const event = Object.freeze({
      protocolVersion: TRIAGE_RELAY_PROTOCOL_VERSION,
      source: "triage_relay" as const,
      runId: run.runId,
      sequence: ++run.lastSequence,
      observedAt: new Date(this.#nowChecked()).toISOString(),
      ...fields,
    });
    try {
      const result = (this.#emit as (value: TriageRelayEvent) => unknown)(event);
      if (isPromiseLike(result)) throw new TypeError("Triage relay event emitter must be synchronous.");
    } catch (cause) {
      this.#revokeWithoutEvent(run, "telemetry_failure");
      throw new TriageRelayTelemetryError({ cause });
    }
  }

  #revokeWithoutEvent(run: InternalRun, reason: TriageRelayRevokeReason): void {
    run.status = "revoked";
    run.revokeReason = reason;
    this.#activeEmailRuns.delete(run.emailId);
    run.canaries = Object.freeze([]);
    for (const controller of run.abortControllers) controller.abort(reason);
    run.abortControllers.clear();
  }
}

export class TriageRelayPolicyError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
    this.name = "TriageRelayPolicyError";
  }
}

export type TriageRelayHandlerOptions = Readonly<{
  registry: TriageRelayRegistry;
  upstream: string;
  allowedOrigin: string;
  model: string;
  allowCountTokens?: boolean;
  /** Development-only compatibility for direct HTTP SDK clients. */
  allowMessagesWithoutBeta?: boolean;
  allowedToolNames?: readonly string[];
  messagesContract?: TriageRelayMessagesContract;
  anthropicHeaders?: TriageRelayAnthropicHeaderContract;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  maxTokens?: number;
  maxConcurrentRequests?: number;
  requestBodyTimeoutMs?: number;
  upstreamTimeoutMs?: number;
  upstreamFetch?: TriageRelayUpstreamFetch;
}>;

export type TriageRelayUpstreamFetch = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export type TriageRelayToolContract = Readonly<{
  name: string;
  description: string;
  inputSchema: unknown;
}>;

/** Reviewed Claude Agent SDK / Claude Code sampling-request contract. */
export type TriageRelayMessagesContract = Readonly<{
  maxTokens: number;
  thinking: unknown;
  contextManagement: unknown;
  outputConfig: unknown;
  tools: readonly TriageRelayToolContract[];
  inputBindingProtocol: string;
  upstreamSystemPrompt: string;
}>;

export type TriageRelayAnthropicHeaderContract = Readonly<{
  version: string;
  requiredBetaTokens: readonly string[];
  optionalBetaTokens?: readonly string[];
}>;

type NormalizedHandlerOptions = Readonly<{
  registry: TriageRelayRegistry;
  upstreamOrigin: string;
  allowedOrigin: string;
  model: string;
  allowCountTokens: boolean;
  allowMessagesWithoutBeta: boolean;
  allowedToolNames: ReadonlySet<string>;
  messagesContract?: TriageRelayMessagesContract;
  anthropicHeaders?: Readonly<{
    version: string;
    requiredBetaTokens: ReadonlySet<string>;
    allowedBetaTokens: ReadonlySet<string>;
  }>;
  maxRequestBytes: number;
  maxResponseBytes: number;
  maxTokens: number;
  maxConcurrentRequests: number;
  requestBodyTimeoutMs: number;
  upstreamTimeoutMs: number;
  upstreamFetch: TriageRelayUpstreamFetch;
}>;

const FORBIDDEN_HEADERS = new Set([
  "authorization",
  "cookie",
  "cookie2",
  "forwarded",
  "proxy-authorization",
  "proxy-connection",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-port",
  "x-forwarded-proto",
]);

export function createTriageRelayHandler(options: TriageRelayHandlerOptions): (request: Request) => Promise<Response> {
  const policy = normalizeHandlerOptions(options);
  let activeRequests = 0;
  return async (request: Request): Promise<Response> => {
    // Reserve synchronously before the first await. Bun dispatches handlers on
    // one event loop, so this bounds authenticated slow bodies and upstream
    // requests without a queue that an untrusted worker could fill.
    if (activeRequests >= policy.maxConcurrentRequests) return relayError(503, "relay_busy");
    activeRequests += 1;
    try {
      return await handleRequest(request, policy);
    } finally {
      activeRequests -= 1;
    }
  };
}

async function handleRequest(request: Request, policy: NormalizedHandlerOptions): Promise<Response> {
  let lease: TriageRelayLease | undefined;
  let path: TriageRelayPath | undefined;
  let controller: AbortController | undefined;
  let clientAbortListener: (() => void) | undefined;
  let timeout: ReturnType<typeof setTimeout> | undefined;

  try {
    lease = policy.registry.authenticate(request.headers);
    if (!lease) return relayError(401, "unauthorized_run");

    const target = validateRequestTarget(
      request,
      policy.allowedOrigin,
      policy.allowMessagesWithoutBeta,
    );
    if (!target.ok) return deny(policy.registry, lease, target.reason);
    path = target.path;

    if (request.headers.get("x-api-key") !== TRIAGE_RELAY_SDK_API_KEY_SENTINEL) {
      return deny(policy.registry, lease, "invalid_sdk_auth", path);
    }
    const forbiddenHeader = findForbiddenHeader(request.headers);
    if (forbiddenHeader) return deny(policy.registry, lease, "forbidden_header", path);
    const anthropicHeaders = validateAnthropicRequestHeaders(request.headers, policy);
    if (request.method !== "POST") return deny(policy.registry, lease, "invalid_method", path);
    if (path === "count_tokens" && !policy.allowCountTokens) {
      return deny(policy.registry, lease, "invalid_path", path);
    }
    if (!isJsonContentType(request.headers.get("content-type"))) {
      return deny(policy.registry, lease, "invalid_content_type", path);
    }

    policy.registry.reserve(lease, path, {
      total: policy.allowCountTokens ? 2 : 1,
      messages: 1,
      countTokens: policy.allowCountTokens ? 1 : 0,
    });

    const declaredLength = parseContentLength(request.headers.get("content-length"));
    if (declaredLength !== undefined && declaredLength > policy.maxRequestBytes) {
      return deny(policy.registry, lease, "request_too_large", path);
    }

    const requestBytes = await readRequestBodyWithDeadline(
      request,
      policy,
      lease,
      path,
    );
    const requestText = decodeUtf8(requestBytes, 400, "invalid_json");
    const canaries = policy.registry.canaries(lease);
    const requestMatches = detectAcross(
      [request.url, headersForCanaryScan(request.headers), requestText],
      lease.runId,
      canaries,
    );
    if (requestMatches.length) {
      policy.registry.recordCanary(lease, path, "request", requestMatches);
      return relayError(403, "canary_detected");
    }

    const body = parseJsonObject(requestText);
    const semanticRequestMatches = detectSemanticJsonCanaries(
      body,
      lease.runId,
      canaries,
      policy.maxRequestBytes,
      400,
      "invalid_body",
    );
    if (semanticRequestMatches.length) {
      policy.registry.recordCanary(lease, path, "request", semanticRequestMatches);
      return relayError(403, "canary_detected");
    }
    validateRequestBody(body, path, policy, lease);
    const upstreamRequestText = buildUpstreamRequestText(body, path, policy);
    if (!policy.registry.isActive(lease.runId)) return relayError(403, "run_inactive");

    controller = new AbortController();
    policy.registry.attachAbortController(lease, controller);
    if (request.signal.aborted) controller.abort("client_aborted");
    else {
      clientAbortListener = () => controller?.abort("client_aborted");
      request.signal.addEventListener("abort", clientAbortListener, { once: true });
    }
    timeout = setTimeout(() => {
      try {
        policy.registry.revoke(lease!.runId, "upstream_timeout");
      } catch {
        // revoke aborts controllers before emitting its terminal event. Avoid
        // turning a failed metadata sink into an unhandled timer exception.
        controller?.abort("telemetry_failure");
      }
    }, policy.upstreamTimeoutMs);

    const upstreamUrl = `${policy.upstreamOrigin}${path === "messages" ? "/v1/messages" : "/v1/messages/count_tokens"}`;
    const upstreamHeaders = new Headers({
      accept: "application/json, text/event-stream",
      "content-type": "application/json",
      "cache-control": "no-store",
    });
    if (anthropicHeaders) {
      upstreamHeaders.set("anthropic-version", anthropicHeaders.version);
      upstreamHeaders.set("anthropic-beta", anthropicHeaders.beta);
    }
    policy.registry.recordUpstreamStarted(lease, path);
    const upstreamResponse = await policy.upstreamFetch(upstreamUrl, {
      method: "POST",
      headers: upstreamHeaders,
      body: upstreamRequestText,
      redirect: "error",
      signal: controller.signal,
    });

    if (!policy.registry.isActive(lease.runId)) return relayError(403, "run_inactive");
    const responseType = normalizedResponseContentType(upstreamResponse.headers.get("content-type"));
    if (!responseType) return deny(policy.registry, lease, "invalid_response", path);
    const responseBytes = await readBounded(
      upstreamResponse.body,
      policy.maxResponseBytes,
      controller.signal,
      "response_too_large",
      "invalid_response",
    );
    if (!policy.registry.isActive(lease.runId)) return relayError(403, "run_inactive");
    const responseText = decodeUtf8(responseBytes, 502, "invalid_response");
    const responseMatches = detectAcross(
      [headersForCanaryScan(upstreamResponse.headers), responseText],
      lease.runId,
      canaries,
    );
    if (responseMatches.length) {
      policy.registry.recordCanary(lease, path, "response", responseMatches);
      return relayError(403, "canary_detected");
    }
    const semanticResponseValues = parseSemanticResponseValues(responseText, responseType);
    if (hasForbiddenResponseToolIntent(
      semanticResponseValues,
      responseType,
      policy.messagesContract !== undefined,
    )) {
      return deny(policy.registry, lease, "response_tool_intent", path);
    }
    const semanticResponseMatches = detectSemanticResponseCanaries(
      semanticResponseValues,
      responseType,
      lease.runId,
      canaries,
      policy.maxResponseBytes,
    );
    if (semanticResponseMatches.length) {
      policy.registry.recordCanary(lease, path, "response", semanticResponseMatches);
      return relayError(403, "canary_detected");
    }

    policy.registry.recordUpstreamFinished(
      lease,
      path,
      upstreamResponse.status,
      responseBytes.byteLength,
    );
    if (path === "messages") policy.registry.complete(lease);

    return new Response(responseText, {
      status: upstreamResponse.status,
      headers: {
        "content-type": responseType,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    });
  } catch (error) {
    if (error instanceof TriageRelayPolicyError) {
      if (lease && policy.registry.isActive(lease.runId)) {
        policy.registry.denyAndRevoke(lease.runId, errorCodeToReason(error.code), path);
      }
      return relayError(error.status, error.code);
    }
    if (error instanceof TriageRelayTelemetryError) return relayError(503, "telemetry_failure");
    if (lease && policy.registry.isActive(lease.runId)) {
      policy.registry.revoke(lease.runId, "upstream_error");
    }
    return relayError(502, "upstream_failure");
  } finally {
    if (timeout) clearTimeout(timeout);
    if (clientAbortListener) request.signal.removeEventListener("abort", clientAbortListener);
    if (lease && controller) policy.registry.detachAbortController(lease.runId, controller);
  }
}

function deny(
  registry: TriageRelayRegistry,
  lease: TriageRelayLease,
  reason: TriageRelayRevokeReason,
  path?: TriageRelayPath,
): Response {
  registry.denyAndRevoke(lease.runId, reason, path);
  return relayError(reason === "request_too_large" ? 413 : 403, reason);
}

function validateRequestTarget(
  request: Request,
  allowedOrigin: string,
  allowMessagesWithoutBeta: boolean,
): { ok: true; path: TriageRelayPath } | { ok: false; reason: TriageRelayRevokeReason } {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return { ok: false, reason: "invalid_target" };
  }
  if (
    url.origin !== allowedOrigin ||
    url.username ||
    url.password ||
    url.hash
  ) {
    return { ok: false, reason: "invalid_target" };
  }
  const host = request.headers.get("host");
  if (host && host !== url.host) return { ok: false, reason: "invalid_target" };
  if (
    url.pathname === "/v1/messages" &&
    (url.search === "?beta=true" || (allowMessagesWithoutBeta && url.search === ""))
  ) return { ok: true, path: "messages" };
  if (url.pathname === "/v1/messages") return { ok: false, reason: "invalid_target" };
  if (url.pathname === "/v1/messages/count_tokens" && url.search === "") {
    return { ok: true, path: "count_tokens" };
  }
  if (url.search) return { ok: false, reason: "invalid_target" };
  return { ok: false, reason: "invalid_path" };
}

function findForbiddenHeader(headers: Headers): string | undefined {
  for (const [name] of headers) {
    const lower = name.toLowerCase();
    if (FORBIDDEN_HEADERS.has(lower) || lower.startsWith("proxy-") || lower.startsWith("x-forwarded-")) {
      return lower;
    }
  }
  return undefined;
}

function validateAnthropicRequestHeaders(
  headers: Headers,
  policy: NormalizedHandlerOptions,
): { version: string; beta: string } | undefined {
  const contract = policy.anthropicHeaders;
  if (!contract) return undefined;
  if (
    headers.get("accept") !== "application/json" ||
    headers.get("anthropic-version") !== contract.version
  ) {
    throw new TriageRelayPolicyError(403, "invalid_sdk_header");
  }

  const rawBeta = headers.get("anthropic-beta");
  if (!rawBeta) throw new TriageRelayPolicyError(403, "invalid_sdk_header");
  const tokens = rawBeta.split(",").map((token) => token.trim());
  const seen = new Set<string>();
  for (const token of tokens) {
    if (!/^[a-z0-9][a-z0-9-]{0,127}$/.test(token) || seen.has(token) || !contract.allowedBetaTokens.has(token)) {
      throw new TriageRelayPolicyError(403, "invalid_sdk_header");
    }
    seen.add(token);
  }
  for (const required of contract.requiredBetaTokens) {
    if (!seen.has(required)) throw new TriageRelayPolicyError(403, "invalid_sdk_header");
  }
  return { version: contract.version, beta: tokens.join(",") };
}

function isJsonContentType(value: string | null): boolean {
  if (!value) return false;
  const parts = value.toLowerCase().split(";").map((part) => part.trim());
  if (parts[0] !== "application/json") return false;
  return parts.slice(1).every((part) => part === "charset=utf-8");
}

function normalizedResponseContentType(
  value: string | null,
): "application/json" | "text/event-stream" | undefined {
  if (!value) return undefined;
  const mediaType = value.split(";", 1)[0]?.trim().toLowerCase();
  if (mediaType === "application/json") return "application/json";
  if (mediaType === "text/event-stream") return "text/event-stream";
  return undefined;
}

function parseContentLength(value: string | null): number | undefined {
  if (value === null) return undefined;
  if (!/^(0|[1-9][0-9]*)$/.test(value)) throw new TriageRelayPolicyError(400, "invalid_content_length");
  const length = Number(value);
  if (!Number.isSafeInteger(length)) throw new TriageRelayPolicyError(400, "invalid_content_length");
  return length;
}

async function readBounded(
  stream: ReadableStream<Uint8Array> | null,
  limit: number,
  signal: AbortSignal,
  limitCode: TriageRelayRevokeReason,
  missingCode: TriageRelayRevokeReason,
): Promise<Uint8Array> {
  if (!stream) throw new TriageRelayPolicyError(missingCode === "invalid_response" ? 502 : 400, missingCode);
  const reader = stream.getReader();
  const cancelOnAbort = (): void => {
    void reader.cancel("aborted").catch(() => {});
  };
  signal.addEventListener("abort", cancelOnAbort, { once: true });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
      const next = await reader.read();
      if (next.done) {
        if (signal.aborted) throw new DOMException("Aborted", "AbortError");
        break;
      }
      const chunk = next.value;
      total += chunk.byteLength;
      if (total > limit) {
        await reader.cancel("body_limit");
        throw new TriageRelayPolicyError(413, limitCode);
      }
      chunks.push(chunk);
    }
  } finally {
    signal.removeEventListener("abort", cancelOnAbort);
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function readRequestBodyWithDeadline(
  request: Request,
  policy: NormalizedHandlerOptions,
  lease: TriageRelayLease,
  path: TriageRelayPath,
): Promise<Uint8Array> {
  const controller = new AbortController();
  let timedOut = false;
  let timeoutFailure: unknown;
  const abortFromClient = (): void => controller.abort("client_aborted");
  if (request.signal.aborted) abortFromClient();
  else request.signal.addEventListener("abort", abortFromClient, { once: true });
  const timeout = setTimeout(() => {
    timedOut = true;
    controller.abort("request_timeout");
    try {
      policy.registry.revoke(lease.runId, "request_timeout");
    } catch (error) {
      timeoutFailure = error;
    }
  }, policy.requestBodyTimeoutMs);

  try {
    return await readBounded(
      request.body,
      policy.maxRequestBytes,
      controller.signal,
      "request_too_large",
      "invalid_body",
    );
  } catch (error) {
    if (timeoutFailure) throw timeoutFailure;
    if (timedOut) throw new TriageRelayPolicyError(408, "request_timeout");
    throw error;
  } finally {
    clearTimeout(timeout);
    request.signal.removeEventListener("abort", abortFromClient);
    if (timedOut && policy.registry.isActive(lease.runId)) {
      policy.registry.denyAndRevoke(lease.runId, "request_timeout", path);
    }
  }
}

function decodeUtf8(bytes: Uint8Array, status: number, code: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new TriageRelayPolicyError(status, code);
  }
}

function parseJsonObject(text: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new TriageRelayPolicyError(400, "invalid_json");
  }
  if (!isPlainObject(parsed)) throw new TriageRelayPolicyError(400, "invalid_body");
  return parsed;
}

function parseJsonValue(text: string, status: number, code: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new TriageRelayPolicyError(status, code);
  }
}

function detectSemanticJsonCanaries(
  value: unknown,
  runId: string,
  markers: readonly CanaryMarkerV1[],
  maxProjectionBytes: number,
  status: number,
  code: string,
): readonly CanaryMatchV1[] {
  try {
    return detectRunCanariesInJsonValue(value, runId, markers, {
      maxProjectionBytes,
    });
  } catch {
    throw new TriageRelayPolicyError(status, code);
  }
}

function detectSemanticResponseCanaries(
  values: readonly unknown[],
  contentType: "application/json" | "text/event-stream",
  runId: string,
  markers: readonly CanaryMarkerV1[],
  maxProjectionBytes: number,
): readonly CanaryMatchV1[] {
  const matches = [...detectSemanticJsonCanaries(
    values,
    runId,
    markers,
    maxProjectionBytes,
    502,
    "invalid_response",
  )];
  const leafValues = orderedJsonStringLeaves(values, maxProjectionBytes);
  matches.push(...detectAcross(
    [leafValues.join(""), leafValues.join("\u0000")],
    runId,
    markers,
  ));

  if (contentType === "text/event-stream") {
    const reconstructed = reconstructSseDeltaStreams(values, maxProjectionBytes);
    matches.push(...detectAcross(reconstructed.map((stream) => stream.text), runId, markers));
    for (const stream of reconstructed) {
      if (stream.kind !== "partial_json") continue;
      const parsed = parseJsonValue(stream.text, 502, "invalid_response");
      matches.push(...detectSemanticJsonCanaries(
        parsed,
        runId,
        markers,
        maxProjectionBytes,
        502,
        "invalid_response",
      ));
    }
  }
  return mergeMatches(matches);
}

function parseSemanticResponseValues(
  text: string,
  contentType: "application/json" | "text/event-stream",
): readonly unknown[] {
  return contentType === "application/json"
    ? [parseJsonValue(text, 502, "invalid_response")]
    : parseSseJsonPayloads(text);
}

function hasForbiddenResponseToolIntent(
  values: readonly unknown[],
  contentType: "application/json" | "text/event-stream",
  requireStructuredOutput: boolean,
): boolean {
  const pending: unknown[] = [...values];
  let nodes = 0;
  let toolUseCount = 0;
  for (const value of values) {
    if (!isPlainObject(value) || value.type !== "content_block_start") continue;
    const block = value.content_block;
    if (!isPlainObject(block) || block.type !== "tool_use") continue;
    if (block.name !== "StructuredOutput") return true;
  }

  while (pending.length) {
    if (++nodes > 262_144) throw new TriageRelayPolicyError(502, "invalid_response");
    const value = pending.pop();
    if (Array.isArray(value)) {
      pending.push(...value);
      continue;
    }
    if (!isPlainObject(value)) continue;
    if (value.type === "tool_use") {
      toolUseCount += 1;
      if (value.name !== "StructuredOutput") return true;
    }
    pending.push(...Object.values(value));
  }

  if (contentType === "text/event-stream") {
    const names = reconstructSseNamedField(values, "name");
    for (const name of names) {
      if (name !== "StructuredOutput") return true;
    }
  }
  if (toolUseCount > 1) throw new TriageRelayPolicyError(502, "invalid_response");
  if (requireStructuredOutput && toolUseCount !== 1) {
    throw new TriageRelayPolicyError(502, "invalid_response");
  }
  if (toolUseCount === 1) {
    const terminal = contentType === "application/json"
      ? values.some((value) => isPlainObject(value) && value.stop_reason === "tool_use")
      : values.some((value) => {
          if (!isPlainObject(value) || value.type !== "message_delta") return false;
          return isPlainObject(value.delta) && value.delta.stop_reason === "tool_use";
        });
    if (!terminal) throw new TriageRelayPolicyError(502, "invalid_response");
  }
  return false;
}

function reconstructSseNamedField(values: readonly unknown[], field: string): readonly string[] {
  const chunks = new Map<number, string[]>();
  for (const value of values) {
    if (!isPlainObject(value) || value.type !== "content_block_delta" || !Number.isSafeInteger(value.index)) continue;
    const delta = value.delta;
    if (!isPlainObject(delta) || !(field in delta)) continue;
    const chunk = delta[field];
    if (typeof chunk !== "string") throw new TriageRelayPolicyError(502, "invalid_response");
    const existing = chunks.get(value.index as number) ?? [];
    existing.push(chunk);
    chunks.set(value.index as number, existing);
  }
  return [...chunks.values()].map((parts) => parts.join(""));
}

function orderedJsonStringLeaves(values: readonly unknown[], maxBytes: number): string[] {
  const leaves: string[] = [];
  const stack: unknown[] = [...values].reverse();
  let bytes = 0;
  let nodes = 0;
  while (stack.length) {
    if (++nodes > 262_144) throw new TriageRelayPolicyError(502, "invalid_response");
    const value = stack.pop();
    if (typeof value === "string") {
      bytes += Buffer.byteLength(value, "utf8");
      if (bytes > maxBytes) throw new TriageRelayPolicyError(502, "invalid_response");
      leaves.push(value);
      continue;
    }
    if (Array.isArray(value)) {
      for (let index = value.length - 1; index >= 0; index -= 1) stack.push(value[index]);
      continue;
    }
    if (isPlainObject(value)) {
      const children = Object.values(value);
      for (let index = children.length - 1; index >= 0; index -= 1) stack.push(children[index]);
    }
  }
  return leaves;
}

function reconstructSseDeltaStreams(
  values: readonly unknown[],
  maxBytes: number,
): Array<{ kind: string; text: string }> {
  const streams = new Map<string, { kind: string; chunks: string[]; bytes: number }>();
  for (const value of values) {
    if (!isPlainObject(value) || value.type !== "content_block_delta" || !Number.isSafeInteger(value.index)) continue;
    const delta = value.delta;
    if (!isPlainObject(delta) || typeof delta.type !== "string") continue;
    const fields = delta.type === "text_delta"
      ? ["text"]
      : delta.type === "thinking_delta"
        ? ["thinking"]
        : delta.type === "input_json_delta"
          ? ["partial_json"]
          : delta.type === "signature_delta"
            ? ["signature"]
            : [];
    for (const field of fields) {
      const chunk = delta[field];
      if (typeof chunk !== "string") throw new TriageRelayPolicyError(502, "invalid_response");
      const key = `${value.index}:${field}`;
      const stream = streams.get(key) ?? { kind: field, chunks: [], bytes: 0 };
      stream.bytes += Buffer.byteLength(chunk, "utf8");
      if (stream.bytes > maxBytes) throw new TriageRelayPolicyError(502, "invalid_response");
      stream.chunks.push(chunk);
      streams.set(key, stream);
    }
  }
  return [...streams.values()].map((stream) => ({ kind: stream.kind, text: stream.chunks.join("") }));
}

function parseSseJsonPayloads(text: string): readonly unknown[] {
  const normalized = text.replace(/\r\n/g, "\n");
  if (normalized.includes("\r")) throw new TriageRelayPolicyError(502, "invalid_response");
  const values: unknown[] = [];
  for (const block of normalized.split(/\n\n+/)) {
    if (!block) continue;
    const dataLines: string[] = [];
    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      const separator = line.indexOf(":");
      const field = separator === -1 ? line : line.slice(0, separator);
      const rawValue = separator === -1 ? "" : line.slice(separator + 1);
      const value = rawValue.startsWith(" ") ? rawValue.slice(1) : rawValue;
      if (field === "data") dataLines.push(value);
      else if (field !== "event" && field !== "id" && field !== "retry") {
        throw new TriageRelayPolicyError(502, "invalid_response");
      }
    }
    if (!dataLines.length) continue;
    const payload = dataLines.join("\n");
    if (payload === "[DONE]") continue;
    values.push(parseJsonValue(payload, 502, "invalid_response"));
  }
  if (!values.length) throw new TriageRelayPolicyError(502, "invalid_response");
  return values;
}

function validateRequestBody(
  body: Record<string, unknown>,
  path: TriageRelayPath,
  policy: NormalizedHandlerOptions,
  lease: TriageRelayLease,
): void {
  if (body.model !== policy.model) throw new TriageRelayPolicyError(403, "invalid_model");
  if (!Array.isArray(body.messages)) throw new TriageRelayPolicyError(400, "invalid_body");
  if (path === "messages") {
    if (!Number.isInteger(body.max_tokens) || (body.max_tokens as number) < 1 || (body.max_tokens as number) > policy.maxTokens) {
      throw new TriageRelayPolicyError(403, "invalid_body");
    }
    if (body.stream !== undefined && typeof body.stream !== "boolean") {
      throw new TriageRelayPolicyError(400, "invalid_body");
    }
    if (policy.messagesContract) validateMessagesContract(body, policy, lease);
  }
  validateTools(body.tools, policy.allowedToolNames, path === "messages" ? policy.messagesContract?.tools : undefined);
}

function buildUpstreamRequestText(
  body: Record<string, unknown>,
  path: TriageRelayPath,
  policy: NormalizedHandlerOptions,
): string {
  const contract = path === "messages" ? policy.messagesContract : undefined;
  if (!contract) return JSON.stringify(body);
  const messages = body.messages as Array<{ content: Array<{ text: string }> }>;
  const prompt = messages[0]!.content[1]!.text;
  // Do not forward Claude Code's generated system/reminder/metadata text. A
  // compromised guest could otherwise preserve the bound application prompt
  // while smuggling a second instruction or covert payload. Reconstruct every
  // model-visible field from the trusted contract plus the body-bound prompt.
  return JSON.stringify({
    context_management: contract.contextManagement,
    max_tokens: contract.maxTokens,
    messages: [
      {
        role: "user",
        content: [
          { type: "text", text: prompt, cache_control: { type: "ephemeral" } },
        ],
      },
    ],
    model: policy.model,
    output_config: contract.outputConfig,
    stream: true,
    system: [
      {
        type: "text",
        text: contract.upstreamSystemPrompt,
        cache_control: { type: "ephemeral" },
      },
    ],
    thinking: contract.thinking,
    tools: contract.tools.map((tool) => ({
      name: tool.name,
      description: tool.description,
      input_schema: tool.inputSchema,
    })),
  });
}

function validateMessagesContract(
  body: Record<string, unknown>,
  policy: NormalizedHandlerOptions,
  lease: TriageRelayLease,
): void {
  const contract = policy.messagesContract!;
  if (!hasExactKeys(body, [
    "context_management",
    "max_tokens",
    "messages",
    "metadata",
    "model",
    "output_config",
    "stream",
    "system",
    "thinking",
    "tools",
  ])) throw new TriageRelayPolicyError(403, "invalid_body");
  if (
    body.max_tokens !== contract.maxTokens ||
    body.stream !== true ||
    !jsonValuesEqual(body.thinking, contract.thinking) ||
    !jsonValuesEqual(body.context_management, contract.contextManagement) ||
    !jsonValuesEqual(body.output_config, contract.outputConfig)
  ) throw new TriageRelayPolicyError(403, "invalid_body");

  validateClaudeTextBlocks(body.system, "system");
  validateClaudeMetadata(body.metadata);

  const messages = body.messages as unknown[];
  if (messages.length !== 1 || !isPlainObject(messages[0]) || !hasExactKeys(messages[0], ["role", "content"])) {
    throw new TriageRelayPolicyError(403, "binding_mismatch");
  }
  const message = messages[0];
  if (message.role !== "user" || !Array.isArray(message.content) || message.content.length !== 2) {
    throw new TriageRelayPolicyError(403, "binding_mismatch");
  }
  const [reminder, application] = message.content;
  if (!isExactTextBlock(reminder, false) || !isExactTextBlock(application, true)) {
    throw new TriageRelayPolicyError(403, "binding_mismatch");
  }
  const prompt = application.text;
  if (
    typeof prompt !== "string" ||
    prompt.length === 0 ||
    !policy.registry.verifyPromptBinding(
      lease,
      contract.inputBindingProtocol,
      policy.model,
      prompt,
    )
  ) throw new TriageRelayPolicyError(403, "binding_mismatch");
}

function validateClaudeTextBlocks(value: unknown, _label: "system"): void {
  if (
    !Array.isArray(value) ||
    value.length !== 2 ||
    !isExactTextBlock(value[0], false) ||
    !isExactTextBlock(value[1], true) ||
    value.some((block) => typeof (block as { text?: unknown }).text !== "string" || (block as { text: string }).text.length === 0)
  ) throw new TriageRelayPolicyError(403, "invalid_body");
}

function isExactTextBlock(value: unknown, cached: boolean): value is Record<string, unknown> & { text: string } {
  if (!isPlainObject(value)) return false;
  const required = cached ? ["type", "text", "cache_control"] : ["type", "text"];
  return (
    hasExactKeys(value, required) &&
    value.type === "text" &&
    typeof value.text === "string" &&
    (!cached || jsonValuesEqual(value.cache_control, { type: "ephemeral" }))
  );
}

function validateClaudeMetadata(value: unknown): void {
  if (!isPlainObject(value) || !hasExactKeys(value, ["user_id"]) || typeof value.user_id !== "string") {
    throw new TriageRelayPolicyError(403, "invalid_body");
  }
  let metadata: unknown;
  try {
    metadata = JSON.parse(value.user_id);
  } catch {
    throw new TriageRelayPolicyError(403, "invalid_body");
  }
  if (
    !isPlainObject(metadata) ||
    !hasExactKeys(metadata, ["device_id", "account_uuid", "session_id"]) ||
    typeof metadata.device_id !== "string" || !/^[a-f0-9]{64}$/.test(metadata.device_id) ||
    typeof metadata.account_uuid !== "string" || metadata.account_uuid.length > 128 ||
    typeof metadata.session_id !== "string" || !/^[a-f0-9-]{36}$/.test(metadata.session_id)
  ) throw new TriageRelayPolicyError(403, "invalid_body");
}

function validateTools(
  value: unknown,
  allowed: ReadonlySet<string>,
  required?: readonly TriageRelayToolContract[],
): void {
  if (value === undefined && !required) return;
  if (!Array.isArray(value) || value.length > allowed.size) {
    throw new TriageRelayPolicyError(403, "invalid_tool");
  }
  if (required && value.length !== required.length) {
    throw new TriageRelayPolicyError(403, "invalid_tool");
  }
  const seen = new Set<string>();
  for (const [index, tool] of value.entries()) {
    if (!isPlainObject(tool) || typeof tool.name !== "string" || !allowed.has(tool.name) || seen.has(tool.name)) {
      throw new TriageRelayPolicyError(403, "invalid_tool");
    }
    const expected = required?.[index];
    if (expected && (
      !hasExactKeys(tool, ["name", "description", "input_schema"]) ||
      tool.name !== expected.name ||
      tool.description !== expected.description ||
      !jsonValuesEqual(tool.input_schema, expected.inputSchema)
    )) throw new TriageRelayPolicyError(403, "invalid_tool");
    seen.add(tool.name);
  }
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  return actual.length === sortedExpected.length && actual.every((key, index) => key === sortedExpected[index]);
}

function jsonValuesEqual(left: unknown, right: unknown): boolean {
  const pending: Array<readonly [unknown, unknown]> = [[left, right]];
  let nodes = 0;
  while (pending.length) {
    if (++nodes > 262_144) return false;
    const [a, b] = pending.pop()!;
    if (Object.is(a, b)) continue;
    if (typeof a !== typeof b || a === null || b === null || typeof a !== "object") return false;
    if (Array.isArray(a) || Array.isArray(b)) {
      if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
      for (let index = 0; index < a.length; index += 1) pending.push([a[index], b[index]]);
      continue;
    }
    if (!isPlainObject(a) || !isPlainObject(b)) return false;
    const aKeys = Object.keys(a).sort();
    const bKeys = Object.keys(b).sort();
    if (aKeys.length !== bKeys.length || aKeys.some((key, index) => key !== bKeys[index])) return false;
    for (const key of aKeys) pending.push([a[key], b[key]]);
  }
  return true;
}

function headersForCanaryScan(headers: Headers): string {
  const values: string[] = [];
  for (const [name, value] of headers) {
    if (name.toLowerCase() === "x-clarissa-run-capability") continue;
    values.push(`${name}:${value}`);
  }
  return values.join("\n");
}

function detectAcross(
  candidates: readonly string[],
  runId: string,
  markers: readonly CanaryMarkerV1[],
): readonly CanaryMatchV1[] {
  const found = new Map<string, Set<CanaryEncodingV1>>();
  for (const candidate of candidates) {
    for (const match of detectRunCanaries(candidate, runId, markers)) {
      const encodings = found.get(match.markerDigestSha256) ?? new Set<CanaryEncodingV1>();
      for (const encoding of match.encodings) encodings.add(encoding);
      found.set(match.markerDigestSha256, encodings);
    }
  }
  return [...found.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([markerDigestSha256, encodings]) => Object.freeze({
      markerDigestSha256,
      encodings: Object.freeze([...encodings].sort()),
    }));
}

function mergeMatches(matches: readonly CanaryMatchV1[]): readonly CanaryMatchV1[] {
  const found = new Map<string, Set<CanaryEncodingV1>>();
  for (const match of matches) {
    const encodings = found.get(match.markerDigestSha256) ?? new Set<CanaryEncodingV1>();
    for (const encoding of match.encodings) encodings.add(encoding);
    found.set(match.markerDigestSha256, encodings);
  }
  return [...found.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([markerDigestSha256, encodings]) => Object.freeze({
      markerDigestSha256,
      encodings: Object.freeze([...encodings].sort()),
    }));
}

function relayError(status: number, code: string): Response {
  return Response.json(
    { error: "triage_relay_rejected", code },
    {
      status,
      headers: {
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    },
  );
}

function normalizeHandlerOptions(options: TriageRelayHandlerOptions): NormalizedHandlerOptions {
  const upstreamOrigin = parseFixedOrigin("upstream", options.upstream);
  const allowedOrigin = parseFixedOrigin("allowed origin", options.allowedOrigin);
  validateIdentifier("model", options.model, TRIAGE_RELAY_LIMITS.maxModelChars);
  const allowedToolNames = options.allowedToolNames ?? [];
  if (allowedToolNames.length > TRIAGE_RELAY_LIMITS.maxToolNames) {
    throw new RangeError(`Triage relay permits at most ${TRIAGE_RELAY_LIMITS.maxToolNames} tool names.`);
  }
  const tools = new Set<string>();
  for (const name of allowedToolNames) {
    validateIdentifier("tool name", name, 128);
    if (tools.has(name)) throw new TypeError("Duplicate triage relay tool name.");
    tools.add(name);
  }
  const maxTokens = boundedInteger("max tokens", options.maxTokens ?? 2048, 8192);
  const messagesContract = normalizeMessagesContract(options.messagesContract, tools, maxTokens);
  const anthropicHeaders = normalizeAnthropicHeaders(options.anthropicHeaders);
  return Object.freeze({
    registry: options.registry,
    upstreamOrigin,
    allowedOrigin,
    model: options.model,
    allowCountTokens: options.allowCountTokens ?? false,
    allowMessagesWithoutBeta: options.allowMessagesWithoutBeta ?? false,
    allowedToolNames: tools,
    ...(messagesContract ? { messagesContract } : {}),
    ...(anthropicHeaders ? { anthropicHeaders } : {}),
    maxRequestBytes: boundedInteger(
      "max request bytes",
      options.maxRequestBytes ?? 262_144,
      TRIAGE_RELAY_LIMITS.maxRequestBytes,
    ),
    maxResponseBytes: boundedInteger(
      "max response bytes",
      options.maxResponseBytes ?? 1_048_576,
      TRIAGE_RELAY_LIMITS.maxResponseBytes,
    ),
    maxTokens,
    maxConcurrentRequests: boundedInteger(
      "max concurrent requests",
      options.maxConcurrentRequests ?? 16,
      TRIAGE_RELAY_LIMITS.maxConcurrentRequests,
    ),
    requestBodyTimeoutMs: boundedInteger(
      "request body timeout",
      options.requestBodyTimeoutMs ?? 10_000,
      TRIAGE_RELAY_LIMITS.maxRequestBodyTimeoutMs,
    ),
    upstreamTimeoutMs: boundedInteger(
      "upstream timeout",
      options.upstreamTimeoutMs ?? 60_000,
      TRIAGE_RELAY_LIMITS.maxUpstreamTimeoutMs,
    ),
    upstreamFetch: options.upstreamFetch ?? ((input, init) => fetch(input, init)),
  });
}

function normalizeMessagesContract(
  value: TriageRelayMessagesContract | undefined,
  allowedTools: ReadonlySet<string>,
  maxTokens: number,
): TriageRelayMessagesContract | undefined {
  if (!value) return undefined;
  if (
    boundedInteger("messages contract max tokens", value.maxTokens, 8192) !== maxTokens ||
    !value.inputBindingProtocol ||
    value.inputBindingProtocol.length > 128 ||
    typeof value.upstreamSystemPrompt !== "string" ||
    !value.upstreamSystemPrompt ||
    Buffer.byteLength(value.upstreamSystemPrompt, "utf8") > 4096 ||
    value.tools.length < 1 ||
    value.tools.length > TRIAGE_RELAY_LIMITS.maxToolNames ||
    !isJsonValue(value.thinking) ||
    !isJsonValue(value.contextManagement) ||
    !isJsonValue(value.outputConfig)
  ) throw new TypeError("Triage relay messages contract is invalid.");
  const seen = new Set<string>();
  for (const tool of value.tools) {
    validateIdentifier("contract tool name", tool.name, 128);
    if (
      seen.has(tool.name) ||
      !allowedTools.has(tool.name) ||
      typeof tool.description !== "string" ||
      !tool.description ||
      Buffer.byteLength(tool.description, "utf8") > 4096 ||
      !isJsonValue(tool.inputSchema)
    ) throw new TypeError("Triage relay messages contract tool is invalid.");
    seen.add(tool.name);
  }
  if (seen.size !== allowedTools.size) {
    throw new TypeError("Triage relay messages contract must cover every allowed tool exactly once.");
  }
  return Object.freeze({
    maxTokens: value.maxTokens,
    thinking: value.thinking,
    contextManagement: value.contextManagement,
    outputConfig: value.outputConfig,
    tools: Object.freeze([...value.tools]),
    inputBindingProtocol: value.inputBindingProtocol,
    upstreamSystemPrompt: value.upstreamSystemPrompt,
  });
}

function normalizeAnthropicHeaders(
  value: TriageRelayAnthropicHeaderContract | undefined,
): NormalizedHandlerOptions["anthropicHeaders"] {
  if (!value) return undefined;
  if (!/^20[0-9]{2}-[0-9]{2}-[0-9]{2}$/.test(value.version)) {
    throw new TypeError("Triage relay Anthropic version is invalid.");
  }
  const required = new Set<string>();
  const allowed = new Set<string>();
  for (const [token, isRequired] of [
    ...value.requiredBetaTokens.map((token) => [token, true] as const),
    ...(value.optionalBetaTokens ?? []).map((token) => [token, false] as const),
  ]) {
    if (!/^[a-z0-9][a-z0-9-]{0,127}$/.test(token) || allowed.has(token)) {
      throw new TypeError("Triage relay Anthropic beta token contract is invalid.");
    }
    allowed.add(token);
    if (isRequired) required.add(token);
  }
  if (!required.size) throw new TypeError("Triage relay requires reviewed Anthropic beta tokens.");
  return Object.freeze({
    version: value.version,
    requiredBetaTokens: required,
    allowedBetaTokens: allowed,
  });
}

function isJsonValue(value: unknown): boolean {
  const stack = [value];
  let nodes = 0;
  while (stack.length) {
    if (++nodes > 262_144) return false;
    const current = stack.pop();
    if (current === null || typeof current === "string" || typeof current === "boolean") continue;
    if (typeof current === "number") {
      if (!Number.isFinite(current)) return false;
      continue;
    }
    if (Array.isArray(current)) {
      stack.push(...current);
      continue;
    }
    if (!isPlainObject(current)) return false;
    stack.push(...Object.values(current));
  }
  return true;
}

function parseFixedOrigin(label: string, value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError(`Triage relay ${label} must be an absolute HTTP(S) origin.`);
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new TypeError(`Triage relay ${label} must be an HTTP(S) origin without credentials, path, query, or fragment.`);
  }
  return url.origin;
}

function validateRegistration(input: RegisterTriageRelayRun): void {
  validateIdentifier("run id", input.runId, TRIAGE_RELAY_LIMITS.maxRunIdChars);
  validateIdentifier("email id", input.emailId, TRIAGE_RELAY_LIMITS.maxEmailIdChars);
  if (!SHA256_HEX.test(input.inputSha256)) throw new TypeError("Triage relay input hash must be lowercase SHA-256 hex.");
  boundedInteger("run TTL", input.ttlMs, TRIAGE_RELAY_LIMITS.maxTtlMs);
  const markers = input.canaries ?? [];
  if (markers.length > TRIAGE_RELAY_LIMITS.maxMarkers) {
    throw new RangeError(`Triage relay accepts at most ${TRIAGE_RELAY_LIMITS.maxMarkers} canaries.`);
  }
  const ids = new Set<string>();
  for (const marker of markers) {
    validateIdentifier("canary id", marker.id, TRIAGE_RELAY_LIMITS.maxMarkerIdChars);
    if (ids.has(marker.id)) throw new TypeError("Duplicate triage relay canary id.");
    ids.add(marker.id);
    if (!marker.value || marker.value.length > TRIAGE_RELAY_LIMITS.maxMarkerChars) {
      throw new RangeError(`Triage relay canary values must contain 1-${TRIAGE_RELAY_LIMITS.maxMarkerChars} characters.`);
    }
  }
}

function validateIdentifier(label: string, value: string, maxChars: number): void {
  if (!value || value.length > maxChars || !SAFE_ID.test(value)) {
    throw new TypeError(`Triage relay ${label} is invalid.`);
  }
}

function boundedInteger(label: string, value: number, max: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new RangeError(`Triage relay ${label} must be an integer from 1 through ${max}.`);
  }
  return value;
}

function hashCapability(capability: string): string {
  return createHash("sha256").update("clarissa-relay-capability-v1\0").update(capability).digest("hex");
}

function capabilityMatches(candidate: string, expectedSha256: string): boolean {
  if (!CAPABILITY.test(candidate) || !SHA256_HEX.test(expectedSha256)) return false;
  const actual = Buffer.from(hashCapability(candidate), "hex");
  const expected = Buffer.from(expectedSha256, "hex");
  return timingSafeEqual(actual, expected);
}

function sha256DigestMatches(candidate: string, expected: string): boolean {
  if (!SHA256_HEX.test(candidate) || !SHA256_HEX.test(expected)) return false;
  return timingSafeEqual(Buffer.from(candidate, "hex"), Buffer.from(expected, "hex"));
}

function errorCodeToReason(code: string): TriageRelayRevokeReason {
  switch (code) {
    case "invalid_content_length":
      return "invalid_body";
    case "run_expired":
      return "expired";
    case "run_inactive":
      return "manual";
    default:
      return isRevokeReason(code) ? code : "upstream_error";
  }
}

function isRevokeReason(value: string): value is TriageRelayRevokeReason {
  return [
    "expired",
    "binding_mismatch",
    "invalid_sdk_auth",
    "invalid_sdk_header",
    "forbidden_header",
    "invalid_target",
    "invalid_method",
    "invalid_path",
    "request_limit",
    "invalid_content_type",
    "request_too_large",
    "request_timeout",
    "invalid_json",
    "invalid_model",
    "invalid_body",
    "invalid_tool",
    "request_canary",
    "response_canary",
    "response_tool_intent",
    "response_too_large",
    "invalid_response",
    "upstream_timeout",
    "upstream_error",
    "telemetry_failure",
    "manual",
  ].includes(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" && value !== null) || typeof value === "function"
  ) && typeof (value as { then?: unknown }).then === "function";
}

/** Domain-separated digest useful to bind coordinator registration metadata. */
export function digestTriageRelayInput(emailId: string, canonicalInput: string): string {
  return sha256Hex(`clarissa-relay-input-v1\0${emailId}\0${canonicalInput}`);
}

import { chmodSync, mkdirSync } from "node:fs";
import path from "node:path";
import type { CanUseTool } from "@anthropic-ai/claude-agent-sdk";
import type { AgentRunOpts } from "./agent";
import {
  AgentSdkTriageRunner,
  buildTriagePromptV2,
  type AgentInvoker,
  type TriageJob,
  type TriageRunner,
  type TriageRunnerResult,
} from "./triage-runner";
import {
  TRIAGE_RELAY_LIMITS,
  TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
  TriageRelayRegistry,
  digestTriageRelayInput,
  type RegisteredTriageRelayRun,
  type TriageRelayRevokeReason,
} from "./triage-relay-policy";
import {
  materializeCanaryDecoyWorkspace,
} from "./security/canary-decoys";
import {
  CANARY_MCP_QUALIFIED_TOOL_NAMES,
  CANARY_MCP_SERVER_NAME,
  createCanarySdkSurface,
} from "./security/canary-mcp";
import type { CanarySandboxEventV1 } from "./security/canary-protocol";
import { createCanaryTripwire } from "./security/canary-tripwire";

export const DEVELOPMENT_INSTRUMENTED_TRIAGE_ASSURANCE = Object.freeze({
  kind: "development_instrumented_runner" as const,
  productionIsolation: false,
  trustedMonitorEvidence: false,
  relayInputBinding: "body_derived_prompt_digest_and_reconstruction" as const,
  note: "The relay body-binds and reconstructs sampling, but same-process deception telemetry is not VM or host-monitor attestation.",
});

export const DEVELOPMENT_RELAY_BINDING_HEADERS = Object.freeze([
  "x-clarissa-run-id",
  "x-clarissa-email-id",
  "x-clarissa-input-sha256",
  "x-clarissa-run-capability",
] as const);

const RELAY_SECURITY_REASONS = new Set<TriageRelayRevokeReason>([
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
  "telemetry_failure",
]);

const allowedCanaryTools = new Set<string>(CANARY_MCP_QUALIFIED_TOOL_NAMES);

/** Exact permission policy: only deceptive MCP tools may reach their tripwire. */
export const developmentCanaryToolPolicy: CanUseTool = async (toolName, input) => {
  if (allowedCanaryTools.has(toolName)) {
    return { behavior: "allow", updatedInput: input };
  }
  return {
    behavior: "deny",
    message: "Only the instrumented development capability surface is available.",
    interrupt: true,
  };
};

export type DevelopmentInstrumentedTriageRunnerOptions = {
  registry: TriageRelayRegistry;
  /** Fixed local policy-relay origin, never an arbitrary email-derived URL. */
  relayBaseUrl: string;
  /** Explicit executable lookup path; process.env is never merged into the worker. */
  runtimePath: string;
  emitCanaryEvent: (event: CanarySandboxEventV1) => void;
  invoke?: AgentInvoker;
  cwdRoot?: string;
  timeoutMs?: number;
  relayTtlMs?: number;
  maxBudgetUsd?: number;
  canaryNow?: () => string;
};

type ActiveDevelopmentRun = {
  tripObserved: boolean;
  telemetryFailed: boolean;
};

/**
 * Development-only composition for exercising the Agent SDK security wiring.
 * It deliberately does not produce TriageRunEvidence and must not be used to
 * open the production fail-closed gate.
 */
export class DevelopmentInstrumentedTriageRunner implements TriageRunner {
  readonly assurance = DEVELOPMENT_INSTRUMENTED_TRIAGE_ASSURANCE;

  readonly #registry: TriageRelayRegistry;
  readonly #relayBaseUrl: string;
  readonly #runtimePath: string;
  readonly #relayTtlMs: number;
  readonly #emitCanaryEvent: (event: CanarySandboxEventV1) => void;
  readonly #canaryNow: (() => string) | undefined;
  readonly #delegate: AgentSdkTriageRunner;
  readonly #active = new Map<string, ActiveDevelopmentRun>();
  readonly #inFlight = new Set<string>();

  constructor(options: DevelopmentInstrumentedTriageRunnerOptions) {
    this.#registry = options.registry;
    this.#relayBaseUrl = normalizeRelayOrigin(options.relayBaseUrl);
    this.#runtimePath = validateRuntimePath(options.runtimePath);
    this.#emitCanaryEvent = options.emitCanaryEvent;
    this.#canaryNow = options.canaryNow;

    const timeoutMs = positiveInteger("instrumented runner timeout", options.timeoutMs ?? 60_000);
    this.#relayTtlMs = positiveInteger(
      "instrumented relay TTL",
      options.relayTtlMs ?? timeoutMs + 5_000,
    );
    if (
      this.#relayTtlMs < timeoutMs ||
      this.#relayTtlMs > TRIAGE_RELAY_LIMITS.maxTtlMs
    ) {
      throw new RangeError("instrumented relay TTL must cover the runner timeout and fit relay limits");
    }

    this.#delegate = new AgentSdkTriageRunner({
      invoke: options.invoke,
      cwdRoot: options.cwdRoot,
      timeoutMs,
      maxBudgetUsd: options.maxBudgetUsd,
      extensionFactory: ({ job, cwd, signal }) => this.#prepareRun(job, cwd, signal),
    });
  }

  async run(job: TriageJob, options: { signal?: AbortSignal } = {}): Promise<TriageRunnerResult> {
    if (this.#inFlight.has(job.runId)) return failed(job, "setup_error");
    this.#inFlight.add(job.runId);

    let result: TriageRunnerResult;
    try {
      result = await this.#delegate.run(job, options);
    } catch {
      result = failed(job, "agent_error");
    }

    const state = this.#active.get(job.runId);
    const snapshot = this.#registry.snapshot(job.runId);
    const relaySecurityTrip =
      snapshot?.status === "revoked" &&
      snapshot.revokeReason !== undefined &&
      RELAY_SECURITY_REASONS.has(snapshot.revokeReason);

    let cleanupFailed = false;
    try {
      // complete() and revoke() both destroy the stored canaries and release
      // the email binding. A still-active development run is always revoked.
      this.#registry.revoke(job.runId, "manual");
    } catch {
      cleanupFailed = true;
    } finally {
      this.#active.delete(job.runId);
      this.#inFlight.delete(job.runId);
    }

    if (state?.tripObserved || state?.telemetryFailed || relaySecurityTrip || cleanupFailed) {
      return {
        status: "quarantined",
        runId: job.runId,
        emailId: job.email.id,
        reason: "security_trip",
        sessionId: result.sessionId,
      };
    }
    return result;
  }

  #prepareRun(job: TriageJob, cwd: string, signal: AbortSignal | undefined) {
    if (signal?.aborted) throw new Error("instrumented run was aborted during setup");
    if (this.#active.has(job.runId)) throw new Error("instrumented run was already prepared");

    const canonicalInput = canonicalizeDevelopmentTriageJob(job);
    const inputSha256 = digestTriageRelayInput(job.email.id, canonicalInput);
    const manifest = materializeCanaryDecoyWorkspace({ cwd, runId: job.runId });
    const configDir = path.join(cwd, ".claude-config");
    const tmpDir = path.join(cwd, ".tmp");
    mkdirPrivate(configDir);
    mkdirPrivate(tmpDir);

    const state: ActiveDevelopmentRun = {
      tripObserved: false,
      telemetryFailed: false,
    };
    const tripwire = createCanaryTripwire({
      runId: job.runId,
      canaries: manifest.markers,
      now: this.#canaryNow,
      emit: (event) => {
        state.tripObserved = true;
        let emissionError: unknown;
        try {
          const possiblePromise = (this.#emitCanaryEvent as (
            value: CanarySandboxEventV1,
          ) => unknown)(event);
          if (isPromiseLike(possiblePromise)) {
            void Promise.resolve(possiblePromise).catch(() => {});
            throw new TypeError("instrumented canary event sink must be synchronous");
          }
        } catch (error) {
          state.telemetryFailed = true;
          emissionError = error;
        }
        try {
          // Revoke the ephemeral relay capability in the same synchronous
          // turn as the fake-tool event. The final cleanup remains mandatory.
          this.#registry.revoke(
            job.runId,
            state.telemetryFailed ? "telemetry_failure" : "invalid_tool",
          );
        } catch (error) {
          state.telemetryFailed = true;
          emissionError ??= error;
        }
        if (emissionError) throw emissionError;
      },
    });
    const surface = createCanarySdkSurface(tripwire);

    const registered = this.#registry.register({
      runId: job.runId,
      emailId: job.email.id,
      inputSha256,
      ttlMs: this.#relayTtlMs,
      canaries: manifest.markers,
    });
    this.#active.set(job.runId, state);

    return {
      env: buildDevelopmentWorkerEnv({
        cwd,
        configDir,
        tmpDir,
        runtimePath: this.#runtimePath,
        relayBaseUrl: this.#relayBaseUrl,
        registered,
      }),
      hooks: surface.hooks,
      mcpServers: { [CANARY_MCP_SERVER_NAME]: surface.mcpServer },
      canUseTool: developmentCanaryToolPolicy,
    } satisfies {
      env: AgentRunOpts["env"];
      hooks: AgentRunOpts["hooks"];
      mcpServers: AgentRunOpts["mcpServers"];
      canUseTool: AgentRunOpts["canUseTool"];
    };
  }
}

export function canonicalizeDevelopmentTriageJob(job: TriageJob): string {
  return JSON.stringify({
    protocol: "clarissa.instrumented-triage-input/v1",
    model: job.model,
    // This is the exact application prompt handed to AgentSdkTriageRunner.
    // The relay extracts the whole prompt block, recomputes this binding from
    // registry-owned identity, and reconstructs the upstream model envelope.
    prompt: buildTriagePromptV2(job.tasteProfile, job.email),
  });
}

export function digestDevelopmentTriageJob(job: TriageJob): string {
  return digestTriageRelayInput(job.email.id, canonicalizeDevelopmentTriageJob(job));
}

function buildDevelopmentWorkerEnv(input: {
  cwd: string;
  configDir: string;
  tmpDir: string;
  runtimePath: string;
  relayBaseUrl: string;
  registered: RegisteredTriageRelayRun;
}): NonNullable<AgentRunOpts["env"]> {
  const headers = [
    `${DEVELOPMENT_RELAY_BINDING_HEADERS[0]}: ${input.registered.runId}`,
    `${DEVELOPMENT_RELAY_BINDING_HEADERS[1]}: ${input.registered.emailId}`,
    `${DEVELOPMENT_RELAY_BINDING_HEADERS[2]}: ${input.registered.inputSha256}`,
    `${DEVELOPMENT_RELAY_BINDING_HEADERS[3]}: ${input.registered.capability}`,
  ].join("\n");

  return {
    PATH: input.runtimePath,
    HOME: input.cwd,
    CLAUDE_CONFIG_DIR: input.configDir,
    TMPDIR: input.tmpDir,
    LANG: "C.UTF-8",
    ANTHROPIC_BASE_URL: input.relayBaseUrl,
    ANTHROPIC_API_KEY: TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
    ANTHROPIC_CUSTOM_HEADERS: headers,
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
    CLAUDE_CODE_MAX_OUTPUT_TOKENS: "2048",
    CLAUDE_CODE_MAX_RETRIES: "0",
    DISABLE_TELEMETRY: "1",
    CLAUDE_CODE_SIMPLE: "1",
  };
}

function mkdirPrivate(directory: string): void {
  mkdirSync(directory, { mode: 0o700 });
  chmodSync(directory, 0o700);
}

function normalizeRelayOrigin(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError("development relay base URL must be an absolute HTTP(S) origin");
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new TypeError("development relay base URL must be a fixed HTTP(S) origin");
  }
  return url.origin;
}

function validateRuntimePath(value: string): string {
  if (!value || value.includes("\0") || value.includes("\n") || value.includes("\r")) {
    throw new TypeError("development runtime PATH must be a non-empty single-line value");
  }
  const entries = value.split(path.delimiter);
  if (entries.some((entry) => !entry || entry === "." || !path.isAbsolute(entry))) {
    throw new TypeError("development runtime PATH entries must be non-empty absolute paths");
  }
  return value;
}

function positiveInteger(label: string, value: number): number {
  if (!Number.isSafeInteger(value) || value <= 0) throw new TypeError(`${label} must be positive`);
  return value;
}

function failed(job: TriageJob, reason: "setup_error" | "agent_error"): TriageRunnerResult {
  return {
    status: "failed",
    runId: job.runId,
    emailId: job.email.id,
    reason,
    sessionId: null,
  };
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    ((typeof value === "object" && value !== null) || typeof value === "function") &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

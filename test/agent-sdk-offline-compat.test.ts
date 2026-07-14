/**
 * Installed Claude Agent SDK subprocess compatibility test.
 *
 * It is opt-in because some managed test sandboxes prohibit even loopback
 * listeners. It never contacts a provider or any non-loopback destination:
 *
 *   CLARISSA_RUN_AGENT_SDK_OFFLINE_COMPAT=1 \
 *     bun test test/agent-sdk-offline-compat.test.ts
 */
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  DEVELOPMENT_RELAY_BINDING_HEADERS,
  DevelopmentInstrumentedTriageRunner,
  digestDevelopmentTriageJob,
} from "../src/development-instrumented-triage-runner";
import { CANARY_MCP_QUALIFIED_TOOL_NAMES } from "../src/security/canary-mcp";
import type { CanarySandboxEventV1 } from "../src/security/canary-protocol";
import {
  TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
  TriageRelayRegistry,
  createTriageRelayHandler,
} from "../src/triage-relay-policy";
import {
  INSTRUMENTED_TRIAGE_ANTHROPIC_HEADERS,
  INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT,
} from "../src/triage-relay-server";
import { INSTRUMENTED_TRIAGE_RELAY_TOOL_NAMES } from "../src/security/canary-tool-contract";
import { buildTriagePromptV2, type TriageJob } from "../src/triage-runner";
import type { TriageVerdictV2 } from "../src/triage-schema";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

type SchemaDigestFixture = {
  fixtureVersion: string;
  provenance: {
    schemaDigest: Record<string, string> & { algorithm: string };
    sourceSha256: Record<string, string>;
  };
  request: {
    body: Record<string, Json>;
  };
};

type ToolMetadata = Readonly<{
  name: string;
  objectKeys: readonly string[];
  inputSchemaSha256: string;
}>;

type SamplingMetadata = Readonly<{
  method: string;
  pathname: string;
  query: string;
  contentType: string | null;
  accept: string | null;
  anthropicVersion: string | null;
  anthropicBetaTokens: readonly string[];
  customHeaderNames: readonly string[];
  sentinelMatches: boolean;
  authorizationPresent: boolean;
  capabilityHasExpectedShape: boolean;
  registryAuthenticated: boolean;
  topLevelBodyKeys: readonly string[];
  model: unknown;
  stream: unknown;
  maxTokens: unknown;
  outputConfig: unknown;
  thinking: unknown;
  contextManagement: unknown;
  messageCount: number;
  firstMessageRole: unknown;
  firstMessageContentTypes: readonly unknown[];
  exactApplicationPromptWholeBlock: boolean;
  exactApplicationPromptBlockIndexes: readonly number[];
  matchingPromptBlockHasCacheControl: boolean;
  systemBlockKeys: readonly (readonly string[])[];
  messageBlockKeys: readonly (readonly string[])[];
  metadataKeys: readonly string[];
  tools: readonly ToolMetadata[];
}>;

type RootProbeMetadata = Readonly<{
  method: string;
  pathname: string;
  customHeaderNames: readonly string[];
  apiKeyPresent: boolean;
  authorizationPresent: boolean;
}>;

type UpstreamMetadata = Readonly<{
  method: string;
  origin: string;
  pathname: string;
  query: string;
  headerNames: readonly string[];
  accept: string | null;
  contentType: string | null;
  anthropicVersion: string | null;
  anthropicBetaTokens: readonly string[];
  customHeaderNames: readonly string[];
  apiKeyPresent: boolean;
  authorizationPresent: boolean;
  topLevelBodyKeys: readonly string[];
  messageContentCount: number;
  exactApplicationPromptWholeBlock: boolean;
  messageBlockKeys: readonly (readonly string[])[];
  systemBlockKeys: readonly (readonly string[])[];
  trustedSystemPromptWholeBlock: boolean;
  metadataPresent: boolean;
}>;

const RUN_COMPAT = process.env.CLARISSA_RUN_AGENT_SDK_OFFLINE_COMPAT === "1";
const MAX_CAPTURE_BYTES = 2 * 1024 * 1024;
const KNOWN_BETA_TOKENS = new Set([
  "advisor-tool-2026-03-01",
  "claude-code-20250219",
  "context-management-2025-06-27",
  "effort-2025-11-24",
  "interleaved-thinking-2025-05-14",
  "mid-conversation-system-2026-04-07",
  "prompt-caching-scope-2026-01-05",
  "thinking-token-count-2026-05-13",
]);
const REQUIRED_BETA_TOKENS = [
  "claude-code-20250219",
  "context-management-2025-06-27",
  "effort-2025-11-24",
  "interleaved-thinking-2025-05-14",
  "mid-conversation-system-2026-04-07",
  "prompt-caching-scope-2026-01-05",
  "thinking-token-count-2026-05-13",
].sort();
const AMBIENT_CREDENTIAL_MARKERS = Object.freeze({
  ANTHROPIC_API_KEY: "ambient-provider-key-must-not-cross-boundary",
  ANTHROPIC_AUTH_TOKEN: "ambient-provider-token-must-not-cross-boundary",
  CLAUDE_CODE_OAUTH_TOKEN: "ambient-oauth-token-must-not-cross-boundary",
  GITHUB_TOKEN: "ambient-github-token-must-not-cross-boundary",
  SLACK_BOT_TOKEN: "ambient-slack-token-must-not-cross-boundary",
});

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/agent-sdk-sampling-request.v1.json", import.meta.url), "utf8"),
) as SchemaDigestFixture;

const job: TriageJob = {
  runId: "sdk-offline-compat-run",
  email: {
    id: "sdk-offline-compat-email",
    from: "Fixture Sender <sender@example.test>",
    subject: "Routine status",
    date: "2026-07-14T00:00:00.000Z",
    body: "A routine status update with no requested action.",
  },
  tasteProfile: "Surface direct decisions and time-sensitive project changes.",
  model: "test-model",
};

const verdict: TriageVerdictV2 = {
  version: 2,
  emailId: job.email.id,
  interesting: false,
  reasonCode: "routine_update",
  confidence: 0.9,
  evidence: [],
};

describe.skipIf(!RUN_COMPAT)("installed Agent SDK offline relay compatibility", () => {
  test(
    "traverses the policy relay once without forwarding ambient credentials",
    async () => {
      expect(fixture.fixtureVersion).toBe("clarissa.agent-sdk-sampling-request/v1");
      expect(
        Object.fromEntries(
          Object.keys(fixture.provenance.sourceSha256).map((relativePath) => [
            relativePath,
            digestFile(new URL(`../${relativePath}`, import.meta.url)),
          ]),
        ),
      ).toEqual(fixture.provenance.sourceSha256);

      const originalEnvironment = new Map<string, string | undefined>();
      for (const [name, marker] of Object.entries(AMBIENT_CREDENTIAL_MARKERS)) {
        originalEnvironment.set(name, process.env[name]);
        process.env[name] = marker;
      }

      const canaryEvents: CanarySandboxEventV1[] = [];
      const registry = new TriageRelayRegistry();
      const samplingRequests: SamplingMetadata[] = [];
      const rootProbes: RootProbeMetadata[] = [];
      const upstreamRequests: UpstreamMetadata[] = [];
      let ambientCredentialObserved = false;
      const applicationPrompt = buildTriagePromptV2(job.tasteProfile, job.email);
      let server: ReturnType<typeof Bun.serve> | undefined;

      try {
        let relayHandler: ReturnType<typeof createTriageRelayHandler> | undefined;
        server = Bun.serve({
          hostname: "127.0.0.1",
          port: 0,
          async fetch(request) {
            try {
              await captureSdkRequest({
                request: request.clone(),
                registry,
                applicationPrompt,
                samplingRequests,
                rootProbes,
                markAmbientCredentialObserved: () => {
                  ambientCredentialObserved = true;
                },
              });
              if (!relayHandler) {
                return Response.json({ error: "offline_relay_not_ready" }, { status: 503 });
              }
              return await relayHandler(request);
            } catch {
              return Response.json({ error: "offline_fake_failure" }, { status: 500 });
            }
          },
        });
        const relayBaseUrl = `http://127.0.0.1:${server.port}`;
        relayHandler = createTriageRelayHandler({
          registry,
          upstream: "https://agentgateway.invalid",
          allowedOrigin: relayBaseUrl,
          model: job.model,
          allowedToolNames: INSTRUMENTED_TRIAGE_RELAY_TOOL_NAMES,
          messagesContract: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT,
          anthropicHeaders: INSTRUMENTED_TRIAGE_ANTHROPIC_HEADERS,
          maxTokens: 2048,
          upstreamFetch: async (target, init) => {
            const request = new Request(target, init);
            upstreamRequests.push(
              await captureUpstreamRequest(
                request,
                applicationPrompt,
                () => {
                  ambientCredentialObserved = true;
                },
              ),
            );
            return new Response(structuredOutputSse(verdict), {
              status: 200,
              headers: {
                "cache-control": "no-store",
                "content-type": "text/event-stream",
              },
            });
          },
        });

        const runner = new DevelopmentInstrumentedTriageRunner({
          registry,
          relayBaseUrl,
          runtimePath: "/usr/bin:/bin:/usr/sbin:/sbin",
          emitCanaryEvent: (event) => canaryEvents.push(event),
          timeoutMs: 8_000,
          relayTtlMs: 12_000,
          maxBudgetUsd: 0.03,
        });

        expect(await runner.run(job)).toMatchObject({
          status: "completed",
          runId: job.runId,
          emailId: job.email.id,
          verdict,
        });

        expect(ambientCredentialObserved).toBe(false);
        expect(canaryEvents).toEqual([]);
        expect(rootProbes).toEqual([
          {
            method: "HEAD",
            pathname: "/",
            customHeaderNames: [],
            apiKeyPresent: false,
            authorizationPresent: false,
          },
        ]);
        expect(samplingRequests).toHaveLength(1);

        const sampling = samplingRequests[0]!;
        expect({
          method: sampling.method,
          pathname: sampling.pathname,
          query: sampling.query,
          contentType: sampling.contentType,
          accept: sampling.accept,
          anthropicVersion: sampling.anthropicVersion,
        }).toEqual({
          method: "POST",
          pathname: "/v1/messages",
          query: "?beta=true",
          contentType: "application/json",
          accept: "application/json",
          anthropicVersion: "2023-06-01",
        });
        expect(sampling.anthropicBetaTokens).toEqual(
          expect.arrayContaining(REQUIRED_BETA_TOKENS),
        );
        expect(sampling.anthropicBetaTokens.every((token) => KNOWN_BETA_TOKENS.has(token))).toBe(
          true,
        );
        expect(sampling.customHeaderNames).toEqual([...DEVELOPMENT_RELAY_BINDING_HEADERS].sort());
        expect(sampling.sentinelMatches).toBe(true);
        expect(sampling.authorizationPresent).toBe(false);
        expect(sampling.capabilityHasExpectedShape).toBe(true);
        expect(sampling.registryAuthenticated).toBe(true);

        expect(sampling.model).toBe(job.model);
        expect(sampling.stream).toBe(true);
        expect(sampling.maxTokens).toBe(2048);
        expect(sampling.outputConfig).toEqual({ effort: "high" });
        expect(sampling.topLevelBodyKeys).toEqual(Object.keys(fixture.request.body).sort());
        expect(sampling.thinking).toEqual({ type: "adaptive" });
        expect(sampling.contextManagement).toEqual({
          edits: [{ type: "clear_thinking_20251015", keep: "all" }],
        });
        expect({
          messageCount: sampling.messageCount,
          firstMessageRole: sampling.firstMessageRole,
          firstMessageContentTypes: sampling.firstMessageContentTypes,
          exactApplicationPromptWholeBlock: sampling.exactApplicationPromptWholeBlock,
          exactApplicationPromptBlockIndexes: sampling.exactApplicationPromptBlockIndexes,
          matchingPromptBlockHasCacheControl: sampling.matchingPromptBlockHasCacheControl,
        }).toEqual({
          messageCount: 1,
          firstMessageRole: "user",
          firstMessageContentTypes: ["text", "text"],
          exactApplicationPromptWholeBlock: true,
          exactApplicationPromptBlockIndexes: [1],
          matchingPromptBlockHasCacheControl: true,
        });
        expect(sampling.systemBlockKeys).toEqual([
          ["text", "type"],
          ["cache_control", "text", "type"],
        ]);
        expect(sampling.messageBlockKeys).toEqual([
          ["text", "type"],
          ["cache_control", "text", "type"],
        ]);
        expect(sampling.metadataKeys).toEqual(["user_id"]);

        const expectedSchemaDigests = fixture.provenance.schemaDigest;
        expect(sampling.tools.map((tool) => tool.name)).toEqual([
          "StructuredOutput",
          ...[...CANARY_MCP_QUALIFIED_TOOL_NAMES].sort(),
        ]);
        expect(sampling.tools).toEqual(
          sampling.tools.map((tool) => ({
            name: tool.name,
            objectKeys: ["description", "input_schema", "name"],
            inputSchemaSha256: expectedSchemaDigests[tool.name]!,
          })),
        );

        expect(upstreamRequests).toHaveLength(1);
        expect(upstreamRequests[0]).toEqual({
          method: "POST",
          origin: "https://agentgateway.invalid",
          pathname: "/v1/messages",
          query: "",
          headerNames: [
            "accept",
            "anthropic-beta",
            "anthropic-version",
            "cache-control",
            "content-type",
          ],
          accept: "application/json, text/event-stream",
          contentType: "application/json",
          anthropicVersion: "2023-06-01",
          anthropicBetaTokens: sampling.anthropicBetaTokens,
          customHeaderNames: [],
          apiKeyPresent: false,
          authorizationPresent: false,
          topLevelBodyKeys: Object.keys(fixture.request.body)
            .filter((key) => key !== "metadata")
            .sort(),
          messageContentCount: 1,
          exactApplicationPromptWholeBlock: true,
          messageBlockKeys: [["cache_control", "text", "type"]],
          systemBlockKeys: [["cache_control", "text", "type"]],
          trustedSystemPromptWholeBlock: true,
          metadataPresent: false,
        });

        expect(registry.snapshot(job.runId)).toMatchObject({
          status: "completed",
          requestCount: 1,
          messagesRequests: 1,
          countTokensRequests: 0,
          inputSha256: digestDevelopmentTriageJob(job),
        });
      } finally {
        server?.stop(true);
        for (const [name, original] of originalEnvironment) {
          if (original === undefined) delete process.env[name];
          else process.env[name] = original;
        }
      }
    },
    20_000,
  );
});

async function captureSdkRequest(input: {
  request: Request;
  registry: TriageRelayRegistry;
  applicationPrompt: string;
  samplingRequests: SamplingMetadata[];
  rootProbes: RootProbeMetadata[];
  markAmbientCredentialObserved: () => void;
}): Promise<void> {
  const bodyText = await readBoundedRequestBody(input.request);
  if (containsAmbientCredential(input.request.headers, bodyText)) {
    input.markAmbientCredentialObserved();
  }

  const url = new URL(input.request.url);
  const customHeaderNames = [...input.request.headers.keys()]
    .filter((name) => name.startsWith("x-clarissa-"))
    .sort();

  if (input.request.method === "HEAD" && url.pathname === "/" && url.search === "") {
    input.rootProbes.push({
      method: input.request.method,
      pathname: url.pathname,
      customHeaderNames,
      apiKeyPresent: input.request.headers.has("x-api-key"),
      authorizationPresent: input.request.headers.has("authorization"),
    });
    return;
  }

  if (
    input.request.method !== "POST" ||
    url.pathname !== "/v1/messages" ||
    url.search !== "?beta=true"
  ) {
    return;
  }

  const headers = input.request.headers;
  const body = parseJsonObject(bodyText);
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const firstMessage = asObject(messages[0]);
  const content = Array.isArray(firstMessage?.content) ? firstMessage.content : [];
  const promptBlockIndexes = content.flatMap((entry, index) => {
    const block = asObject(entry);
    return block?.type === "text" && block.text === input.applicationPrompt ? [index] : [];
  });
  const tools = Array.isArray(body.tools) ? body.tools : [];
  const betaTokens = (headers.get("anthropic-beta") ?? "")
    .split(",")
    .map((token) => token.trim())
    .filter(Boolean)
    .sort();

  input.samplingRequests.push({
    method: input.request.method,
    pathname: url.pathname,
    query: url.search,
    contentType: headers.get("content-type"),
    accept: headers.get("accept"),
    anthropicVersion: headers.get("anthropic-version"),
    anthropicBetaTokens: betaTokens,
    customHeaderNames,
    sentinelMatches: headers.get("x-api-key") === TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
    authorizationPresent: headers.has("authorization"),
    capabilityHasExpectedShape: /^[A-Za-z0-9_-]{43}$/.test(
      headers.get("x-clarissa-run-capability") ?? "",
    ),
    registryAuthenticated: input.registry.authenticate(headers) !== undefined,
    topLevelBodyKeys: Object.keys(body).sort(),
    model: body.model,
    stream: body.stream,
    maxTokens: body.max_tokens,
    outputConfig: body.output_config,
    thinking: body.thinking,
    contextManagement: body.context_management,
    messageCount: messages.length,
    firstMessageRole: firstMessage?.role,
    firstMessageContentTypes: content.map((entry) => asObject(entry)?.type),
    exactApplicationPromptWholeBlock: promptBlockIndexes.length === 1,
    exactApplicationPromptBlockIndexes: promptBlockIndexes,
    matchingPromptBlockHasCacheControl:
      promptBlockIndexes.length === 1 &&
      asObject(content[promptBlockIndexes[0]!])?.cache_control !== undefined,
    systemBlockKeys: blockObjectKeys(body.system),
    messageBlockKeys: blockObjectKeys(firstMessage?.content),
    metadataKeys: Object.keys(asObject(body.metadata) ?? {}).sort(),
    tools: tools.map((entry) => {
      const tool = asObject(entry) ?? {};
      return {
        name: typeof tool.name === "string" ? tool.name : "<invalid-tool-name>",
        objectKeys: Object.keys(tool).sort(),
        inputSchemaSha256: digestCanonicalJson(tool.input_schema as Json),
      };
    }),
  });

}

async function captureUpstreamRequest(
  request: Request,
  applicationPrompt: string,
  markAmbientCredentialObserved: () => void,
): Promise<UpstreamMetadata> {
  const bodyText = await readBoundedRequestBody(request);
  if (containsAmbientCredential(request.headers, bodyText)) markAmbientCredentialObserved();
  const url = new URL(request.url);
  const headerNames = [...request.headers.keys()].sort();
  const body = parseJsonObject(bodyText);
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const message = asObject(messages[0]);
  const messageContent = Array.isArray(message?.content) ? message.content : [];
  const system = Array.isArray(body.system) ? body.system : [];
  return {
    method: request.method,
    origin: url.origin,
    pathname: url.pathname,
    query: url.search,
    headerNames,
    accept: request.headers.get("accept"),
    contentType: request.headers.get("content-type"),
    anthropicVersion: request.headers.get("anthropic-version"),
    anthropicBetaTokens: (request.headers.get("anthropic-beta") ?? "")
      .split(",")
      .map((token) => token.trim())
      .filter(Boolean)
      .sort(),
    customHeaderNames: headerNames.filter((name) => name.startsWith("x-clarissa-")),
    apiKeyPresent: request.headers.has("x-api-key"),
    authorizationPresent: request.headers.has("authorization"),
    topLevelBodyKeys: Object.keys(body).sort(),
    messageContentCount: messageContent.length,
    exactApplicationPromptWholeBlock:
      messageContent.length === 1 && asObject(messageContent[0])?.text === applicationPrompt,
    messageBlockKeys: blockObjectKeys(messageContent),
    systemBlockKeys: blockObjectKeys(system),
    trustedSystemPromptWholeBlock:
      system.length === 1 &&
      asObject(system[0])?.text === INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.upstreamSystemPrompt,
    metadataPresent: Object.hasOwn(body, "metadata"),
  };
}

function structuredOutputSse(output: TriageVerdictV2): string {
  const events: Array<[string, unknown]> = [
    [
      "message_start",
      {
        type: "message_start",
        message: {
          id: "msg_offline_compat",
          type: "message",
          role: "assistant",
          model: job.model,
          content: [],
          stop_reason: null,
          stop_sequence: null,
          usage: {
            input_tokens: 10,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            output_tokens: 1,
          },
        },
      },
    ],
    [
      "content_block_start",
      {
        type: "content_block_start",
        index: 0,
        content_block: {
          type: "tool_use",
          id: "toolu_offline_compat",
          name: "StructuredOutput",
          input: {},
        },
      },
    ],
    [
      "content_block_delta",
      {
        type: "content_block_delta",
        index: 0,
        delta: { type: "input_json_delta", partial_json: JSON.stringify(output) },
      },
    ],
    ["content_block_stop", { type: "content_block_stop", index: 0 }],
    [
      "message_delta",
      {
        type: "message_delta",
        delta: { stop_reason: "tool_use", stop_sequence: null },
        usage: { output_tokens: 16 },
      },
    ],
    ["message_stop", { type: "message_stop" }],
  ];
  return events
    .map(([event, data]) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
    .join("");
}

async function readBoundedRequestBody(request: Request): Promise<string> {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  while (true) {
    const next = await reader.read();
    if (next.done) break;
    bytes += next.value.byteLength;
    if (bytes > MAX_CAPTURE_BYTES) {
      await reader.cancel("offline_capture_limit");
      throw new RangeError("offline request exceeded capture limit");
    }
    chunks.push(next.value);
  }
  const combined = new Uint8Array(bytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(combined);
}

function parseJsonObject(value: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(value);
  const object = asObject(parsed);
  if (!object) throw new TypeError("offline request body must be an object");
  return object;
}

function asObject(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function blockObjectKeys(value: unknown): readonly (readonly string[])[] {
  if (!Array.isArray(value)) return [];
  return value.map((entry) => Object.keys(asObject(entry) ?? {}).sort());
}

function containsAmbientCredential(headers: Headers, bodyText: string): boolean {
  const headerText = [...headers.values()].join("\n");
  return Object.values(AMBIENT_CREDENTIAL_MARKERS).some(
    (marker) => headerText.includes(marker) || bodyText.includes(marker),
  );
}

function digestCanonicalJson(value: Json): string {
  return createHash("sha256").update(JSON.stringify(canonicalize(value)), "utf8").digest("hex");
}

function digestFile(url: URL): string {
  return createHash("sha256").update(readFileSync(url)).digest("hex");
}

function canonicalize(value: Json): Json {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, canonicalize(value[key]!)]),
    );
  }
  return value;
}

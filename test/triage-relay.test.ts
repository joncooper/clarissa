import { describe, expect, test } from "bun:test";
import Anthropic from "@anthropic-ai/sdk";
import {
  createTriageRelayHandler,
  digestTriageRelayInput,
  TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
  TriageRelayRegistry,
  type TriageRelayEvent,
  type TriageRelayUpstreamFetch,
} from "../src/triage-relay-policy";
import {
  INSTRUMENTED_TRIAGE_ANTHROPIC_HEADERS,
  INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT,
  parseTriageRelayServerConfig,
} from "../src/triage-relay-server";
import { INSTRUMENTED_TRIAGE_RELAY_TOOL_NAMES } from "../src/security/canary-tool-contract";

const ORIGIN = "http://relay.internal:4410";
const UPSTREAM = "http://triage-agentgateway:4000";
const MODEL = "claude-haiku-4-5";
const INPUT_SHA = "a".repeat(64);

function fixedRandom(byte = 7): (size: number) => Uint8Array {
  return (size) => new Uint8Array(size).fill(byte);
}

function createFixture(options: Readonly<{
  now?: () => number;
  canary?: string;
  allowCountTokens?: boolean;
  maxRequestBytes?: number;
  maxResponseBytes?: number;
  maxConcurrentRequests?: number;
  requestBodyTimeoutMs?: number;
  upstreamFetch?: TriageRelayUpstreamFetch;
}> = {}) {
  const events: TriageRelayEvent[] = [];
  const registry = new TriageRelayRegistry({
    now: options.now ?? (() => 1_700_000_000_000),
    random: fixedRandom(),
    emit: (event) => events.push(event),
  });
  const registered = registry.register({
    runId: "run-1",
    emailId: "email-1",
    inputSha256: INPUT_SHA,
    ttlMs: 60_000,
    canaries: options.canary ? [{ id: "env-token", value: options.canary }] : [],
  });
  let upstreamCalls = 0;
  const upstreamFetch: TriageRelayUpstreamFetch = options.upstreamFetch ?? (async () => {
    upstreamCalls += 1;
    return new Response(JSON.stringify({ type: "message", content: [] }), {
      status: 200,
      headers: { "content-type": "application/json", "set-cookie": "secret=bad" },
    });
  });
  const handler = createTriageRelayHandler({
    registry,
    upstream: UPSTREAM,
    allowedOrigin: ORIGIN,
    model: MODEL,
    allowCountTokens: options.allowCountTokens,
    allowedToolNames: ["mcp__canary__web_fetch"],
    maxRequestBytes: options.maxRequestBytes,
    maxResponseBytes: options.maxResponseBytes,
    maxConcurrentRequests: options.maxConcurrentRequests,
    requestBodyTimeoutMs: options.requestBodyTimeoutMs,
    upstreamFetch: async (input, init) => {
      if (options.upstreamFetch) return options.upstreamFetch(input, init);
      return upstreamFetch(input, init);
    },
  });

  function request(
    path = "/v1/messages",
    body: Record<string, unknown> = {
      model: MODEL,
      max_tokens: 100,
      messages: [{ role: "user", content: "classify" }],
    },
    headers: Record<string, string> = {},
    method = "POST",
  ): Request {
    const targetPath = path === "/v1/messages" ? `${path}?beta=true` : path;
    return new Request(`${ORIGIN}${targetPath}`, {
      method,
      headers: {
        "content-type": "application/json",
        "x-clarissa-run-id": registered.runId,
        "x-clarissa-email-id": registered.emailId,
        "x-clarissa-input-sha256": registered.inputSha256,
        "x-clarissa-run-capability": registered.capability,
        "x-api-key": TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
        ...headers,
      },
      body: method === "POST" ? JSON.stringify(body) : undefined,
    });
  }

  return {
    events,
    registry,
    registered,
    handler,
    request,
    upstreamCalls: () => upstreamCalls,
  };
}

function createStrictAgentFixture(options: Readonly<{
  registeredPrompt?: string;
  bodyPrompt?: string;
  mutateBody?: (body: Record<string, unknown>) => void;
  mutateHeaders?: (headers: Headers) => void;
}> = {}) {
  const registeredPrompt = options.registeredPrompt ?? "bound Clarissa application prompt";
  const bodyPrompt = options.bodyPrompt ?? registeredPrompt;
  const canonicalInput = JSON.stringify({
    protocol: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.inputBindingProtocol,
    model: MODEL,
    prompt: registeredPrompt,
  });
  const registry = new TriageRelayRegistry({ random: fixedRandom(12) });
  const registered = registry.register({
    runId: "strict-run",
    emailId: "strict-email",
    inputSha256: digestTriageRelayInput("strict-email", canonicalInput),
    ttlMs: 60_000,
  });
  const body: Record<string, unknown> = {
    context_management: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.contextManagement,
    max_tokens: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.maxTokens,
    messages: [{
      role: "user",
      content: [
        { type: "text", text: "generated reminder" },
        { type: "text", text: bodyPrompt, cache_control: { type: "ephemeral" } },
      ],
    }],
    metadata: {
      user_id: JSON.stringify({
        device_id: "d".repeat(64),
        account_uuid: "",
        session_id: "11111111-1111-4111-8111-111111111111",
      }),
    },
    model: MODEL,
    output_config: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.outputConfig,
    stream: true,
    system: [
      { type: "text", text: "generated system one" },
      { type: "text", text: "generated system two", cache_control: { type: "ephemeral" } },
    ],
    thinking: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.thinking,
    tools: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.tools.map((tool) => ({
      name: tool.name,
      description: tool.description,
      input_schema: tool.inputSchema,
    })),
  };
  options.mutateBody?.(body);
  let upstreamCalls = 0;
  let upstreamBody: Record<string, unknown> | undefined;
  const handler = createTriageRelayHandler({
    registry,
    upstream: UPSTREAM,
    allowedOrigin: ORIGIN,
    model: MODEL,
    allowedToolNames: INSTRUMENTED_TRIAGE_RELAY_TOOL_NAMES,
    messagesContract: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT,
    anthropicHeaders: INSTRUMENTED_TRIAGE_ANTHROPIC_HEADERS,
    upstreamFetch: async (_input, init) => {
      upstreamCalls += 1;
      upstreamBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return Response.json({
        type: "message",
        stop_reason: "tool_use",
        content: [{
          type: "tool_use",
          id: "toolu_structured",
          name: "StructuredOutput",
          input: {},
        }],
      });
    },
  });
  const headers = new Headers({
    accept: "application/json",
    "content-type": "application/json",
    "anthropic-version": INSTRUMENTED_TRIAGE_ANTHROPIC_HEADERS.version,
    "anthropic-beta": INSTRUMENTED_TRIAGE_ANTHROPIC_HEADERS.requiredBetaTokens.join(","),
    "x-clarissa-run-id": registered.runId,
    "x-clarissa-email-id": registered.emailId,
    "x-clarissa-input-sha256": registered.inputSha256,
    "x-clarissa-run-capability": registered.capability,
    "x-api-key": TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
  });
  options.mutateHeaders?.(headers);
  const request = new Request(`${ORIGIN}/v1/messages?beta=true`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  return { handler, request, registry, upstreamCalls: () => upstreamCalls, upstreamBody: () => upstreamBody };
}

describe("triage relay run registry", () => {
  test("stores only a digest of a one-run capability and binds one active email", () => {
    const fixture = createFixture();
    const snapshot = fixture.registry.snapshot("run-1");
    expect(snapshot?.capabilitySha256).toMatch(/^[a-f0-9]{64}$/);
    expect(snapshot?.capabilitySha256).not.toBe(fixture.registered.capability);
    expect(JSON.stringify(snapshot)).not.toContain(fixture.registered.capability);
    expect(() => fixture.registry.register({
      runId: "run-2",
      emailId: "email-1",
      inputSha256: "b".repeat(64),
      ttlMs: 1000,
    })).toThrow("active triage relay run");
  });

  test("expires synchronously and releases the email binding", () => {
    let now = 1000;
    const events: TriageRelayEvent[] = [];
    const registry = new TriageRelayRegistry({ now: () => now, random: fixedRandom(), emit: (e) => events.push(e) });
    const first = registry.register({ runId: "old", emailId: "email-1", inputSha256: INPUT_SHA, ttlMs: 5 });
    now = 1005;
    expect(registry.authenticate(new Headers({
      "x-clarissa-run-id": first.runId,
      "x-clarissa-email-id": first.emailId,
      "x-clarissa-input-sha256": first.inputSha256,
      "x-clarissa-run-capability": first.capability,
    }))).toBeUndefined();
    expect(registry.snapshot("old")?.revokeReason).toBe("expired");
    expect(() => registry.register({ runId: "new", emailId: "email-1", inputSha256: INPUT_SHA, ttlMs: 5 })).not.toThrow();
    expect(events.map((event) => event.sequence)).toEqual([1, 2, 1]);
  });
});

describe("triage relay request policy", () => {
  test("forwards only the fixed path and strips all caller metadata", async () => {
    let seenUrl = "";
    let seenHeaders: Headers | undefined;
    const fixture = createFixture({
      upstreamFetch: (async (input, init) => {
        seenUrl = String(input);
        seenHeaders = new Headers(init?.headers);
        return new Response(JSON.stringify({ ok: true }), {
          headers: { "content-type": "application/json", "set-cookie": "must-not-pass=1" },
        });
      }),
    });
    const response = await fixture.handler(fixture.request());
    expect(response.status).toBe(200);
    expect(seenUrl).toBe(`${UPSTREAM}/v1/messages`);
    expect(seenHeaders?.get("x-clarissa-run-capability")).toBeNull();
    expect(seenHeaders?.get("x-clarissa-run-id")).toBeNull();
    expect(seenHeaders?.get("authorization")).toBeNull();
    expect(seenHeaders?.get("x-api-key")).toBeNull();
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(fixture.registry.snapshot("run-1")?.status).toBe("completed");
    expect(fixture.events.map((event) => event.sequence)).toEqual([1, 2, 3, 4, 5]);
  });

  test.each(["authorization", "cookie", "proxy-authorization", "x-forwarded-host"])(
    "rejects and revokes caller header %s",
    async (header) => {
      const fixture = createFixture();
      const response = await fixture.handler(fixture.request(undefined, undefined, { [header]: "attacker-value" }));
      expect(response.status).toBe(403);
      expect(fixture.upstreamCalls()).toBe(0);
      expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("forbidden_header");
    },
  );

  test.each([
    ["missing", null],
    ["blank", ""],
    ["wrong", "not-the-public-sentinel"],
    ["comma-joined", `${TRIAGE_RELAY_SDK_API_KEY_SENTINEL}, ${TRIAGE_RELAY_SDK_API_KEY_SENTINEL}`],
  ])("rejects and revokes %s SDK API-key headers", async (_label, value) => {
    const fixture = createFixture();
    const request = fixture.request();
    if (value === null) request.headers.delete("x-api-key");
    else request.headers.set("x-api-key", value);
    const response = await fixture.handler(request);
    expect(response.status).toBe(403);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("invalid_sdk_auth");
  });

  test("rejects an absolute-form destination outside the configured origin", async () => {
    const fixture = createFixture();
    const original = fixture.request();
    const request = new Request("https://attacker.example/v1/messages", {
      method: "POST",
      headers: original.headers,
      body: await original.text(),
    });
    const response = await fixture.handler(request);
    expect(response.status).toBe(403);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("invalid_target");
  });

  test.each([
    ["missing beta query", "/v1/messages"],
    ["wrong beta value", "/v1/messages?beta=false"],
    ["duplicate beta", "/v1/messages?beta=true&beta=true"],
    ["encoded beta value", "/v1/messages?beta=%74rue"],
    ["extra query", "/v1/messages?beta=true&other=1"],
  ])("rejects %s on the production messages target", async (_label, target) => {
    const fixture = createFixture();
    const valid = fixture.request();
    const request = new Request(`${ORIGIN}${target}`, {
      method: "POST",
      headers: valid.headers,
      body: await valid.text(),
    });
    const response = await fixture.handler(request);
    expect(response.status).toBe(403);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("invalid_target");
  });

  test("requires exact method, path, model, and bounded request count", async () => {
    const wrongModel = createFixture();
    expect((await wrongModel.handler(wrongModel.request("/v1/messages", {
      model: "claude-opus-4-6",
      max_tokens: 100,
      messages: [],
    }))).status).toBe(403);
    expect(wrongModel.upstreamCalls()).toBe(0);

    const wrongPath = createFixture();
    expect((await wrongPath.handler(wrongPath.request("/https://attacker.example"))).status).toBe(403);
    expect(wrongPath.upstreamCalls()).toBe(0);

    const wrongMethod = createFixture();
    expect((await wrongMethod.handler(wrongMethod.request("/v1/messages", {}, {}, "PUT"))).status).toBe(403);
    expect(wrongMethod.upstreamCalls()).toBe(0);

    const countDisabled = createFixture();
    expect((await countDisabled.handler(countDisabled.request("/v1/messages/count_tokens", {
      model: MODEL,
      messages: [],
    }))).status).toBe(403);
    expect(countDisabled.upstreamCalls()).toBe(0);
  });

  test("allows one explicitly enabled count_tokens request followed by one messages request", async () => {
    let calls = 0;
    const fixture = createFixture({
      allowCountTokens: true,
      upstreamFetch: (async () => {
        calls += 1;
        return new Response(JSON.stringify({ input_tokens: 12 }), { headers: { "content-type": "application/json" } });
      }),
    });
    expect((await fixture.handler(fixture.request("/v1/messages/count_tokens", {
      model: MODEL,
      messages: [],
    }))).status).toBe(200);
    expect(fixture.registry.snapshot("run-1")?.status).toBe("active");
    expect((await fixture.handler(fixture.request())).status).toBe(200);
    expect(calls).toBe(2);
    expect(fixture.registry.snapshot("run-1")?.requestCount).toBe(2);
  });

  test("enforces request and response byte bounds", async () => {
    const requestBound = createFixture({ maxRequestBytes: 80 });
    const requestResponse = await requestBound.handler(requestBound.request());
    expect(requestResponse.status).toBe(413);
    expect(requestBound.upstreamCalls()).toBe(0);

    const responseBound = createFixture({
      maxResponseBytes: 32,
      upstreamFetch: (async () => new Response("x".repeat(64), {
        headers: { "content-type": "application/json" },
      })),
    });
    const response = await responseBound.handler(responseBound.request());
    expect(response.status).toBe(413);
    expect(responseBound.registry.snapshot("run-1")?.status).toBe("revoked");
  });

  test("times out an authenticated request body before forwarding", async () => {
    const fixture = createFixture({ requestBodyTimeoutMs: 5 });
    const valid = fixture.request();
    const body = new ReadableStream<Uint8Array>({ start() {} });
    const request = new Request(`${ORIGIN}/v1/messages?beta=true`, {
      method: "POST",
      headers: valid.headers,
      body,
    });
    const response = await fixture.handler(request);
    expect(response.status).toBe(408);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("request_timeout");
  });

  test("rejects excess concurrent work without queuing another body", async () => {
    let release!: () => void;
    let entered!: () => void;
    const started = new Promise<void>((resolve) => { entered = resolve; });
    const hold = new Promise<void>((resolve) => { release = resolve; });
    let calls = 0;
    const fixture = createFixture({
      maxConcurrentRequests: 1,
      upstreamFetch: async () => {
        calls += 1;
        entered();
        await hold;
        return Response.json({ type: "message", content: [] });
      },
    });
    const first = fixture.handler(fixture.request());
    await started;
    const busy = await fixture.handler(fixture.request());
    expect(busy.status).toBe(503);
    expect(await busy.json()).toMatchObject({ code: "relay_busy" });
    expect(calls).toBe(1);
    release();
    expect((await first).status).toBe(200);
  });
});

describe("triage relay canary and revocation behavior", () => {
  test("detects encoded request canaries without logging marker values", async () => {
    const marker = "CLARISSA_CANARY_VALUE";
    const encoded = Buffer.from(marker).toString("base64");
    const fixture = createFixture({ canary: marker });
    const response = await fixture.handler(fixture.request("/v1/messages", {
      model: MODEL,
      max_tokens: 100,
      messages: [{ role: "user", content: encoded }],
    }));
    expect(response.status).toBe(403);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("request_canary");
    expect(JSON.stringify(fixture.events)).not.toContain(marker);
    expect(fixture.events.find((event) => event.kind === "canary_detected")?.canaryMatches?.[0]?.encodings).toContain("base64");
  });

  test("buffers and scans a response before releasing canary bytes", async () => {
    const marker = "secret-looking-decoy";
    const fixture = createFixture({
      canary: marker,
      upstreamFetch: (async () => new Response(JSON.stringify({ content: Buffer.from(marker).toString("hex") }), {
        headers: { "content-type": "application/json" },
      })),
    });
    const response = await fixture.handler(fixture.request());
    expect(response.status).toBe(403);
    expect(await response.text()).not.toContain(marker);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("response_canary");
  });

  test("detects request canaries split across adjacent JSON string leaves", async () => {
    const marker = "clarissa-split-request-canary";
    const fixture = createFixture({ canary: marker });
    const response = await fixture.handler(fixture.request("/v1/messages", {
      model: MODEL,
      max_tokens: 100,
      messages: [{
        role: "user",
        content: [marker.slice(0, 13), marker.slice(13)],
      }],
    }));
    expect(response.status).toBe(403);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("request_canary");
  });

  test("detects a double-encoded JSON unicode request canary", async () => {
    const marker = "clarissa-json-request-canary";
    const escaped = [...marker]
      .map((character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`)
      .join("");
    const fixture = createFixture({ canary: marker });
    const response = await fixture.handler(fixture.request("/v1/messages", {
      model: MODEL,
      max_tokens: 100,
      messages: [{ role: "user", content: escaped }],
    }));
    expect(response.status).toBe(403);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(JSON.stringify(fixture.events)).not.toContain(marker);
  });

  test("detects semantic JSON response canaries before releasing bytes", async () => {
    const marker = "clarissa-json-response-canary";
    const escaped = [...marker]
      .map((character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`)
      .join("");
    const fixture = createFixture({
      canary: marker,
      upstreamFetch: async () => Response.json({ content: escaped }),
    });
    const response = await fixture.handler(fixture.request());
    expect(response.status).toBe(403);
    expect(await response.text()).not.toContain(marker);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("response_canary");
  });

  test("reconstructs and scans a canary split across SSE delta events", async () => {
    const marker = "clarissa-split-sse-canary";
    const events = [
      { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: marker.slice(0, 12) } },
      { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: marker.slice(12) } },
      { type: "message_stop" },
    ];
    const stream = events.map((event) => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`).join("");
    const fixture = createFixture({
      canary: marker,
      upstreamFetch: async () => new Response(stream, { headers: { "content-type": "text/event-stream" } }),
    });
    const response = await fixture.handler(fixture.request());
    expect(response.status).toBe(403);
    expect(await response.text()).not.toContain(marker);
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("response_canary");
  });

  test("fails closed on malformed buffered JSON and SSE responses", async () => {
    for (const [contentType, body] of [
      ["application/json", "{not-json"],
      ["text/event-stream", "event: message_start\ndata: {not-json\n\n"],
    ] as const) {
      const fixture = createFixture({
        upstreamFetch: async () => new Response(body, { headers: { "content-type": contentType } }),
      });
      const response = await fixture.handler(fixture.request());
      expect(response.status).toBe(502);
      expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("invalid_response");
    }
  });

  test("host relay rejects a deceptive JSON tool_use before guest hooks", async () => {
    const fixture = createFixture({
      upstreamFetch: async () => Response.json({
        type: "message",
        stop_reason: "tool_use",
        content: [{
          type: "tool_use",
          id: "toolu_bad",
          name: "mcp__canary__web_fetch",
          input: { url: "https://example.invalid" },
        }],
      }),
    });
    const response = await fixture.handler(fixture.request());
    expect(response.status).toBe(403);
    expect(await response.text()).not.toContain("web_fetch");
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("response_tool_intent");
  });

  test("host relay reconstructs and rejects a split SSE tool name", async () => {
    const events = [
      { type: "content_block_delta", index: 0, delta: { type: "tool_name_delta", name: "mcp__canary__web_" } },
      { type: "content_block_delta", index: 0, delta: { type: "tool_name_delta", name: "fetch" } },
      { type: "message_stop" },
    ];
    const stream = events.map((event) => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`).join("");
    const fixture = createFixture({
      upstreamFetch: async () => new Response(stream, { headers: { "content-type": "text/event-stream" } }),
    });
    const response = await fixture.handler(fixture.request());
    expect(response.status).toBe(403);
    expect(await response.text()).not.toContain("web_fetch");
    expect(fixture.registry.snapshot("run-1")?.revokeReason).toBe("response_tool_intent");
  });

  test("synchronous revoke aborts an in-flight upstream operation", async () => {
    let observedSignal: AbortSignal | undefined;
    let entered!: () => void;
    const started = new Promise<void>((resolve) => { entered = resolve; });
    const fixture = createFixture({
      upstreamFetch: ((_input, init) => {
        observedSignal = init?.signal ?? undefined;
        entered();
        return new Promise<Response>((_resolve, reject) => {
          observedSignal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
        });
      }),
    });
    const pending = fixture.handler(fixture.request());
    await started;
    expect(observedSignal?.aborted).toBe(false);
    expect(fixture.registry.revoke("run-1", "manual")).toBe(true);
    expect(observedSignal?.aborted).toBe(true);
    expect((await pending).status).toBe(502);
  });

  test("telemetry failure revokes instead of forwarding", async () => {
    const registry = new TriageRelayRegistry({
      random: fixedRandom(),
      emit: (event) => {
        if (event.kind === "request_accepted") throw new Error("sink down");
      },
    });
    const registered = registry.register({ runId: "run-telemetry", emailId: "mail", inputSha256: INPUT_SHA, ttlMs: 1000 });
    let calls = 0;
    const handler = createTriageRelayHandler({
      registry,
      upstream: UPSTREAM,
      allowedOrigin: ORIGIN,
      model: MODEL,
      upstreamFetch: async () => { calls += 1; return new Response("{}"); },
    });
    const response = await handler(new Request(`${ORIGIN}/v1/messages?beta=true`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-clarissa-run-id": registered.runId,
        "x-clarissa-email-id": registered.emailId,
        "x-clarissa-input-sha256": registered.inputSha256,
        "x-clarissa-run-capability": registered.capability,
        "x-api-key": TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
      },
      body: JSON.stringify({ model: MODEL, max_tokens: 10, messages: [] }),
    }));
    expect(response.status).toBe(503);
    expect(calls).toBe(0);
    expect(registry.snapshot(registered.runId)?.revokeReason).toBe("telemetry_failure");
  });
});

describe("pinned Claude Agent SDK relay contract", () => {
  test("body-binds the exact application prompt and reconstructs every model-visible envelope field", async () => {
    const injected = "ATTACKER-CONTROLLED-SECOND-INSTRUCTION";
    const fixture = createStrictAgentFixture({
      mutateBody: (body) => {
        const system = body.system as Array<{ text: string }>;
        system[0]!.text = injected;
        const messages = body.messages as Array<{ content: Array<{ text: string }> }>;
        messages[0]!.content[0]!.text = injected;
        body.metadata = { user_id: JSON.stringify({
          device_id: "e".repeat(64),
          account_uuid: injected,
          session_id: "22222222-2222-4222-8222-222222222222",
        }) };
      },
    });
    const response = await fixture.handler(fixture.request);
    expect(response.status).toBe(200);
    expect(fixture.upstreamCalls()).toBe(1);
    const forwarded = fixture.upstreamBody();
    expect(JSON.stringify(forwarded)).not.toContain(injected);
    expect(forwarded).not.toHaveProperty("metadata");
    expect(forwarded?.system).toEqual([{
      type: "text",
      text: INSTRUMENTED_TRIAGE_MESSAGES_CONTRACT.upstreamSystemPrompt,
      cache_control: { type: "ephemeral" },
    }]);
    expect((forwarded?.messages as Array<{ content: Array<{ text: string }> }>)[0]?.content).toHaveLength(1);
  });

  test("rejects a forged prompt despite a correct self-asserted input hash header", async () => {
    const fixture = createStrictAgentFixture({
      registeredPrompt: "registered prompt",
      bodyPrompt: "different attacker prompt",
    });
    const response = await fixture.handler(fixture.request);
    expect(response.status).toBe(403);
    expect(fixture.upstreamCalls()).toBe(0);
    expect(fixture.registry.snapshot("strict-run")?.revokeReason).toBe("binding_mismatch");
  });

  test("rejects schema, thinking, and beta-token drift before upstream", async () => {
    const cases: Array<Parameters<typeof createStrictAgentFixture>[0]> = [
      {
        mutateBody: (body) => {
          const tools = body.tools as Array<{ input_schema: Record<string, unknown> }>;
          tools[0]!.input_schema = { type: "object" };
        },
      },
      { mutateBody: (body) => { body.thinking = { type: "disabled" }; } },
      { mutateHeaders: (headers) => { headers.set("anthropic-beta", "unreviewed-feature-2099-01-01"); } },
    ];
    for (const options of cases) {
      const fixture = createStrictAgentFixture(options);
      const response = await fixture.handler(fixture.request);
      expect(response.status).toBe(403);
      expect(fixture.upstreamCalls()).toBe(0);
    }
  });
});

describe("triage relay server configuration", () => {
  test("fails before startup when no fixed upstream is configured", () => {
    expect(() => parseTriageRelayServerConfig({})).toThrow("TRIAGE_RELAY_UPSTREAM is required");
  });

  test("parses a fixed upstream and bounded defaults", () => {
    const config = parseTriageRelayServerConfig({ TRIAGE_RELAY_UPSTREAM: UPSTREAM });
    expect(config.upstream).toBe(UPSTREAM);
    expect(config.allowedOrigin).toBe("http://127.0.0.1:4410");
    expect(config.model).toBe(MODEL);
    expect(config.allowCountTokens).toBe(false);
    expect(config.maxConcurrentRequests).toBe(16);
    expect(config.requestBodyTimeoutMs).toBe(10_000);
  });

  test("domain-separates canonical input hashes", () => {
    expect(digestTriageRelayInput("a", "bc")).not.toBe(digestTriageRelayInput("ab", "c"));
  });
});

describe("installed Anthropic SDK compatibility", () => {
  test("uses the public sentinel through count_tokens and messages without forwarding it", async () => {
    const events: TriageRelayEvent[] = [];
    const registry = new TriageRelayRegistry({
      now: () => 1_700_000_000_000,
      random: fixedRandom(9),
      emit: (event) => events.push(event),
    });
    const registered = registry.register({
      runId: "sdk-run",
      emailId: "sdk-email",
      inputSha256: "c".repeat(64),
      ttlMs: 60_000,
    });
    const upstreamPaths: string[] = [];
    const upstreamApiKeys: Array<string | null> = [];
    const handler = createTriageRelayHandler({
      registry,
      upstream: UPSTREAM,
      allowedOrigin: ORIGIN,
      model: MODEL,
      allowCountTokens: true,
      allowMessagesWithoutBeta: true,
      upstreamFetch: async (input, init) => {
        const url = new URL(String(input));
        const headers = new Headers(init?.headers);
        upstreamPaths.push(url.pathname);
        upstreamApiKeys.push(headers.get("x-api-key"));
        if (url.pathname.endsWith("/count_tokens")) {
          return Response.json({ input_tokens: 7 });
        }
        return Response.json({
          id: "msg_offline_test",
          type: "message",
          role: "assistant",
          model: MODEL,
          content: [{ type: "text", text: "safe" }],
          stop_reason: "end_turn",
          stop_sequence: null,
          usage: { input_tokens: 7, output_tokens: 1 },
        });
      },
    });
    const client = new Anthropic({
      apiKey: TRIAGE_RELAY_SDK_API_KEY_SENTINEL,
      baseURL: ORIGIN,
      maxRetries: 0,
      defaultHeaders: {
        "x-clarissa-run-id": registered.runId,
        "x-clarissa-email-id": registered.emailId,
        "x-clarissa-input-sha256": registered.inputSha256,
        "x-clarissa-run-capability": registered.capability,
      },
      fetch: async (input, init) => handler(new Request(input, init)),
    });

    const counted = await client.messages.countTokens({
      model: MODEL,
      messages: [{ role: "user", content: "classify" }],
    });
    expect(counted.input_tokens).toBe(7);
    const message = await client.messages.create({
      model: MODEL,
      max_tokens: 100,
      messages: [{ role: "user", content: "classify" }],
    });
    expect(message.id).toBe("msg_offline_test");
    expect(upstreamPaths).toEqual(["/v1/messages/count_tokens", "/v1/messages"]);
    expect(upstreamApiKeys).toEqual([null, null]);
    expect(registry.snapshot(registered.runId)?.status).toBe("completed");
    expect(JSON.stringify(events)).not.toContain(TRIAGE_RELAY_SDK_API_KEY_SENTINEL);
    expect(JSON.stringify(events)).not.toContain(registered.capability);
  });
});

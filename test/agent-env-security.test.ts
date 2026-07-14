import { afterEach, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { App } from "@slack/bolt";
import type { AgentRunOpts } from "../src/agent";
import {
  AGENT_SUBPROCESS_ENV_ALLOWLIST,
  buildAgentSubprocessEnv,
  preparePrivateAgentRuntimeDirectories,
} from "../src/agent";
import { authorizeSlackActor } from "../src/authz";
import type { Config } from "../src/config";
import type { Store, ThreadRow } from "../src/db";
import type { Email } from "../src/gmail";
import { runResearch } from "../src/research";
import { applyFeedback } from "../src/taste";

const roots: string[] = [];
const changedEnv = new Map<string, string | undefined>();
const testTmpRoot = os.tmpdir();

afterEach(() => {
  while (roots.length) fs.rmSync(roots.pop()!, { recursive: true, force: true });
  for (const [key, value] of changedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  changedEnv.clear();
});

function setEnv(key: string, value: string): void {
  if (!changedEnv.has(key)) changedEnv.set(key, process.env[key]);
  process.env[key] = value;
}

function unsetEnv(key: string): void {
  if (!changedEnv.has(key)) changedEnv.set(key, process.env[key]);
  delete process.env[key];
}

function stateDir(): string {
  const root = fs.mkdtempSync(path.join(testTmpRoot, "clarissa-agent-env-test-"));
  roots.push(root);
  return root;
}

function config(state: string): Config {
  return {
    slackChannel: "C1",
    slackOperatorUserIds: ["U1"],
    triageModel: "claude-test",
    researchModel: "claude-test",
    researchTimeoutMin: 1,
    approvalTimeoutMin: 1,
    stateDir: state,
    exaApiKey: "in-process-exa-secret",
    exaBaseUrl: undefined,
    perplexityApiKey: undefined,
    perplexityBaseUrl: undefined,
    gatewayMcpUrl: undefined,
  } as Config;
}

function allowlistedEnvSource(): Record<string, string> {
  return {
    PATH: "/runtime/bin",
    HOME: "/home/clarissa",
    TMPDIR: "/runtime/tmp",
    CLAUDE_CONFIG_DIR: "/home/clarissa/.claude",
    CLAUDE_CODE_OAUTH_TOKEN: "claude-oauth",
    ANTHROPIC_API_KEY: "anthropic-api",
    ANTHROPIC_AUTH_TOKEN: "anthropic-auth",
    ANTHROPIC_BASE_URL: "https://anthropic.invalid",
    SLACK_BOT_TOKEN: "ambient-slack",
    SLACK_APP_TOKEN: "ambient-slack-app",
    GMAIL_CLIENT_ID: "ambient-gmail-id",
    GMAIL_CLIENT_SECRET: "ambient-gmail-secret",
    EXA_API_KEY: "ambient-exa",
    PERPLEXITY_API_KEY: "ambient-perplexity",
    GITHUB_TOKEN: "ambient-github",
    AWS_SECRET_ACCESS_KEY: "ambient-aws",
    SSH_AUTH_SOCK: "/tmp/ambient-agent.sock",
    ANTHROPIC_CUSTOM_HEADERS: "x-secret: ambient",
    NODE_OPTIONS: "--require=/tmp/ambient.js",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "0",
    CLAUDE_CODE_MAX_RETRIES: "99",
    CLAUDE_CODE_MAX_OUTPUT_TOKENS: "999999",
  };
}

function installAmbientEnvironment(): void {
  for (const [key, value] of Object.entries(allowlistedEnvSource())) setEnv(key, value);
  setEnv("TMPDIR", testTmpRoot);
}

function expectExactEnvironment(
  options: AgentRunOpts,
  expected: {
    home: string;
    tmp: string;
    claudeConfig: string;
    maxOutputTokens: number;
    includeExplicitAuth?: boolean;
  },
): void {
  const auth = expected.includeExplicitAuth === false
    ? {}
    : {
        CLAUDE_CODE_OAUTH_TOKEN: "claude-oauth",
        ANTHROPIC_API_KEY: "anthropic-api",
        ANTHROPIC_AUTH_TOKEN: "anthropic-auth",
      };
  expect(options.env).toEqual({
    LANG: "C.UTF-8",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
    CLAUDE_CODE_MAX_RETRIES: "0",
    CLAUDE_CODE_MAX_OUTPUT_TOKENS: String(expected.maxOutputTokens),
    PATH: "/runtime/bin",
    HOME: expected.home,
    TMPDIR: expected.tmp,
    CLAUDE_CONFIG_DIR: expected.claudeConfig,
    ...auth,
    ANTHROPIC_BASE_URL: "https://anthropic.invalid",
  });
}

describe("Agent SDK subprocess environment", () => {
  test("retains only runtime and model-auth fields from an ambient environment", () => {
    const env = buildAgentSubprocessEnv(allowlistedEnvSource());
    expect(Object.keys(env).sort()).toEqual([
      ...AGENT_SUBPROCESS_ENV_ALLOWLIST,
      "LANG",
      "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
      "CLAUDE_CODE_MAX_RETRIES",
      "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
    ].sort());
    expect(env).toEqual({
      LANG: "C.UTF-8",
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      CLAUDE_CODE_MAX_RETRIES: "0",
      CLAUDE_CODE_MAX_OUTPUT_TOKENS: "2048",
      PATH: "/runtime/bin",
      HOME: "/home/clarissa",
      TMPDIR: "/runtime/tmp",
      CLAUDE_CONFIG_DIR: "/home/clarissa/.claude",
      CLAUDE_CODE_OAUTH_TOKEN: "claude-oauth",
      ANTHROPIC_API_KEY: "anthropic-api",
      ANTHROPIC_AUTH_TOKEN: "anthropic-auth",
      ANTHROPIC_BASE_URL: "https://anthropic.invalid",
    });
    for (const key of [
      "SLACK_BOT_TOKEN",
      "SLACK_APP_TOKEN",
      "GMAIL_CLIENT_ID",
      "GMAIL_CLIENT_SECRET",
      "EXA_API_KEY",
      "PERPLEXITY_API_KEY",
      "GITHUB_TOKEN",
      "AWS_SECRET_ACCESS_KEY",
      "SSH_AUTH_SOCK",
      "ANTHROPIC_CUSTOM_HEADERS",
      "NODE_OPTIONS",
    ]) {
      expect(env).not.toHaveProperty(key);
    }
  });

  test("refuses to treat a symlink as a private runtime directory", () => {
    const state = stateDir();
    const target = path.join(state, "target");
    const link = path.join(state, "agent-runtime-link");
    fs.mkdirSync(target);
    fs.symlinkSync(target, link, "dir");

    expect(() => preparePrivateAgentRuntimeDirectories(link)).toThrow(
      "Agent runtime path is not a real directory",
    );
  });

  test("research uses private SDK state with explicit auth while preserving resumable sessions", async () => {
    installAmbientEnvironment();
    const state = stateDir();
    const cfg = config(state);
    const posts: unknown[] = [];
    const app = {
      client: {
        chat: {
          postMessage: async (args: unknown) => {
            posts.push(args);
            return { ts: `${posts.length}.000` };
          },
        },
      },
    } as unknown as App;
    const store = {
      setAutoApprove: () => {},
      setSession: () => {},
    } as unknown as Store;
    const actor = authorizeSlackActor({
      userId: "U1",
      channelId: "C1",
      expectedChannelId: "C1",
      allowedUserIds: new Set(["U1"]),
      capability: "research",
    })!;
    const thread = {
      thread_ts: "1.000",
      email_id: "mail-1",
      session_id: "existing-session",
      triage_run_id: "run-1",
      auto_approve: 0,
      created_at: 1,
    } satisfies ThreadRow;
    const email = {
      id: "mail-1",
      threadId: "gmail-thread",
      from: "sender@example.com",
      subject: "Question",
      date: "today",
      body: "Please investigate.",
    } satisfies Email;
    let captured: AgentRunOpts | undefined;
    let runtimeModes: number[] = [];

    await runResearch(
      {
        app,
        cfg,
        store,
        operatorUserIds: new Set(["U1"]),
        downstreamGuard: () => ({ allowed: true, status: "legacy", runId: "run-1" }),
        agentInvoker: async (options) => {
          captured = options;
          runtimeModes = [
            options.cwd!,
            options.env!.HOME!,
            options.env!.TMPDIR!,
            options.env!.CLAUDE_CONFIG_DIR!,
          ].map((directory) => fs.statSync(directory).mode & 0o777);
          return {
            text: "HIGHLIGHTS\nAll good.\nFULL REPORT\nAll good.",
            sessionId: "existing-session",
            isError: false,
          };
        },
      },
      thread,
      "investigate",
      email,
      actor,
    );

    expect(captured).toBeDefined();
    const researchCwd = path.join(state, "agent-home");
    expect(captured?.cwd).toBe(researchCwd);
    expectExactEnvironment(captured!, {
      home: path.join(researchCwd, "home"),
      tmp: path.join(researchCwd, "tmp"),
      claudeConfig: path.join(researchCwd, "claude-config"),
      maxOutputTokens: 4096,
    });
    expect(runtimeModes).toEqual([0o700, 0o700, 0o700, 0o700]);
    expect(fs.existsSync(researchCwd)).toBe(true);
    expect(captured?.resume).toBe("existing-session");
    expect(captured?.persistSession).toBeUndefined();
    expect(captured?.env).not.toHaveProperty("EXA_API_KEY");
  });

  test("research explicitly retains host login paths only when no model token is available", async () => {
    installAmbientEnvironment();
    for (const key of [
      "CLAUDE_CODE_OAUTH_TOKEN",
      "ANTHROPIC_API_KEY",
      "ANTHROPIC_AUTH_TOKEN",
    ]) unsetEnv(key);
    const state = stateDir();
    const cfg = config(state);
    const app = {
      client: {
        chat: {
          postMessage: async () => ({ ts: "2.001" }),
        },
      },
    } as unknown as App;
    const store = {
      setAutoApprove: () => {},
      setSession: () => {},
    } as unknown as Store;
    const actor = authorizeSlackActor({
      userId: "U1",
      channelId: "C1",
      expectedChannelId: "C1",
      allowedUserIds: new Set(["U1"]),
      capability: "research",
    })!;
    const thread = {
      thread_ts: "2.000",
      email_id: "mail-2",
      session_id: null,
      triage_run_id: "run-2",
      auto_approve: 0,
      created_at: 1,
    } satisfies ThreadRow;
    const email = {
      id: "mail-2",
      threadId: "gmail-thread-2",
      from: "sender@example.com",
      subject: "Question",
      date: "today",
      body: "Please investigate.",
    } satisfies Email;
    let captured: AgentRunOpts | undefined;

    await runResearch(
      {
        app,
        cfg,
        store,
        operatorUserIds: new Set(["U1"]),
        downstreamGuard: () => ({ allowed: true, status: "legacy", runId: "run-2" }),
        agentInvoker: async (options) => {
          captured = options;
          return {
            text: "HIGHLIGHTS\nAll good.\nFULL REPORT\nAll good.",
            sessionId: "new-session",
            isError: false,
          };
        },
      },
      thread,
      "investigate",
      email,
      actor,
    );

    expectExactEnvironment(captured!, {
      home: "/home/clarissa",
      tmp: path.join(state, "agent-home", "tmp"),
      claudeConfig: "/home/clarissa/.claude",
      maxOutputTokens: 4096,
      includeExplicitAuth: false,
    });
    expect(captured?.cwd).toBe(path.join(state, "agent-home"));
    expect(captured?.env?.HOME).not.toContain(state);
  });

  test("taste disables persistence and removes its private disposable workspace", async () => {
    installAmbientEnvironment();
    const state = stateDir();
    const current = "# Taste\n\n## Important\n\nMessages from collaborators.\n\n## Ignore\n\nRoutine promotions.\n";
    const next = current.replace("Messages from collaborators.", "Messages from collaborators that need a decision.");
    fs.writeFileSync(path.join(state, "taste.md"), current, { mode: 0o600 });
    const cfg = config(state);
    const actor = authorizeSlackActor({
      userId: "U1",
      channelId: "C1",
      expectedChannelId: "C1",
      allowedUserIds: new Set(["U1"]),
      capability: "feedback",
    })!;
    let captured: AgentRunOpts | undefined;
    let cwdMode: number | undefined;
    let runtimeModes: number[] = [];

    await applyFeedback(
      cfg,
      {
        emailId: "mail-1",
        threadTs: "1.000",
        from: "sender@example.com",
        subject: "Question",
        signal: "up",
      },
      actor,
      {
        downstreamGuard: () => ({ allowed: true, status: "legacy", runId: "run-1" }),
        agentInvoker: async (options) => {
          captured = options;
          cwdMode = fs.statSync(options.cwd!).mode & 0o777;
          runtimeModes = [
            options.env!.HOME!,
            options.env!.TMPDIR!,
            options.env!.CLAUDE_CONFIG_DIR!,
          ].map((directory) => fs.statSync(directory).mode & 0o777);
          fs.writeFileSync(path.join(options.cwd!, "transient"), "remove me");
          return { text: next, sessionId: null, isError: false };
        },
      },
    );

    expect(captured?.persistSession).toBe(false);
    expect(cwdMode).toBe(0o700);
    expect(runtimeModes).toEqual([0o700, 0o700, 0o700]);
    expect(captured?.cwd).toContain("clarissa-taste-agent-");
    expect(fs.existsSync(captured!.cwd!)).toBe(false);
    expectExactEnvironment(captured!, {
      home: path.join(captured!.cwd!, "home"),
      tmp: path.join(captured!.cwd!, "tmp"),
      claudeConfig: path.join(captured!.cwd!, "claude-config"),
      maxOutputTokens: 2048,
    });
    expect(captured?.env).not.toHaveProperty("GMAIL_CLIENT_SECRET");
    expect(fs.readFileSync(path.join(state, "taste.md"), "utf8")).toBe(current);
  });

  test("taste retains host login paths only when no explicit model token is available", async () => {
    installAmbientEnvironment();
    for (const key of [
      "CLAUDE_CODE_OAUTH_TOKEN",
      "ANTHROPIC_API_KEY",
      "ANTHROPIC_AUTH_TOKEN",
    ]) unsetEnv(key);
    const state = stateDir();
    const current = "# Taste\n\n## Important\n\nMessages from collaborators.\n\n## Ignore\n\nRoutine promotions.\n";
    const next = current.replace(
      "Messages from collaborators.",
      "Messages from collaborators that need a decision.",
    );
    fs.writeFileSync(path.join(state, "taste.md"), current, { mode: 0o600 });
    const cfg = config(state);
    const actor = authorizeSlackActor({
      userId: "U1",
      channelId: "C1",
      expectedChannelId: "C1",
      allowedUserIds: new Set(["U1"]),
      capability: "feedback",
    })!;
    let captured: AgentRunOpts | undefined;
    let cwdMode: number | undefined;
    let tmpMode: number | undefined;

    await applyFeedback(
      cfg,
      {
        emailId: "mail-2",
        threadTs: "2.000",
        from: "sender@example.com",
        subject: "Question",
        signal: "up",
      },
      actor,
      {
        downstreamGuard: () => ({ allowed: true, status: "legacy", runId: "run-2" }),
        agentInvoker: async (options) => {
          captured = options;
          cwdMode = fs.statSync(options.cwd!).mode & 0o777;
          tmpMode = fs.statSync(options.env!.TMPDIR!).mode & 0o777;
          return { text: next, sessionId: null, isError: false };
        },
      },
    );

    expect(captured?.persistSession).toBe(false);
    expect(cwdMode).toBe(0o700);
    expect(tmpMode).toBe(0o700);
    expectExactEnvironment(captured!, {
      home: "/home/clarissa",
      tmp: path.join(captured!.cwd!, "tmp"),
      claudeConfig: "/home/clarissa/.claude",
      maxOutputTokens: 2048,
      includeExplicitAuth: false,
    });
    expect(captured?.env).not.toHaveProperty("SLACK_BOT_TOKEN");
    expect(captured?.env).not.toHaveProperty("GMAIL_CLIENT_SECRET");
    expect(captured?.env).not.toHaveProperty("EXA_API_KEY");
    expect(fs.existsSync(captured!.cwd!)).toBe(false);
    expect(fs.readFileSync(path.join(state, "taste.md"), "utf8")).toBe(current);
  });
});

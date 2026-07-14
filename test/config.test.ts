import { afterEach, describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config";

const KEYS = [
  "SLACK_OPERATOR_USER_IDS",
  "SLACK_SECURITY_CHANNEL",
  "TRIAGE_MODE",
  "TRIAGE_RUNNER",
  "TRIAGE_ENFORCE_PERCENT",
  "TRIAGE_ANTHROPIC_BASE_URL",
  "TRIAGE_MAX_BUDGET_USD",
  "GMAIL_BOOTSTRAP_MAX_MESSAGES",
] as const;

const original = new Map(KEYS.map((key) => [key, process.env[key]]));

afterEach(() => {
  for (const key of KEYS) {
    const value = original.get(key);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe("security configuration", () => {
  test("parses authority, rollout, and keyless gateway settings", () => {
    process.env.SLACK_OPERATOR_USER_IDS = " U1,U2,U1,  ";
    process.env.SLACK_SECURITY_CHANNEL = "C-SECURITY";
    process.env.TRIAGE_MODE = "shadow";
    process.env.TRIAGE_RUNNER = "container";
    process.env.TRIAGE_ENFORCE_PERCENT = "25";
    process.env.TRIAGE_ANTHROPIC_BASE_URL = "http://relay.internal///";
    process.env.TRIAGE_MAX_BUDGET_USD = "0.1";
    process.env.GMAIL_BOOTSTRAP_MAX_MESSAGES = "2500";

    const cfg = loadConfig([]);
    expect(cfg.slackOperatorUserIds).toEqual(["U1", "U2"]);
    expect(cfg.slackSecurityChannel).toBe("C-SECURITY");
    expect(cfg.triageMode).toBe("shadow");
    expect(cfg.triageRunner).toBe("container");
    expect(cfg.triageEnforcePercent).toBe(25);
    expect(cfg.triageAnthropicBaseUrl).toBe("http://relay.internal");
    expect(cfg.triageMaxBudgetUsd).toBe(0.1);
    expect(cfg.gmailBootstrapMaxMessages).toBe(2500);
  });

  test("rejects misspelled security controls instead of falling back to legacy", () => {
    process.env.TRIAGE_MODE = "sometimes";
    expect(() => loadConfig([])).toThrow("TRIAGE_MODE must be one of");

    process.env.TRIAGE_MODE = "legacy";
    process.env.TRIAGE_RUNNER = "host-root";
    expect(() => loadConfig([])).toThrow("TRIAGE_RUNNER must be one of");

    process.env.TRIAGE_RUNNER = "local";
    process.env.TRIAGE_ENFORCE_PERCENT = "101";
    expect(() => loadConfig([])).toThrow("TRIAGE_ENFORCE_PERCENT must be a number from 0 through 100");

    process.env.TRIAGE_ENFORCE_PERCENT = "100";
    process.env.GMAIL_BOOTSTRAP_MAX_MESSAGES = "1.5";
    expect(() => loadConfig([])).toThrow("GMAIL_BOOTSTRAP_MAX_MESSAGES must be a positive safe integer");

    process.env.GMAIL_BOOTSTRAP_MAX_MESSAGES = "100001";
    expect(() => loadConfig([])).toThrow("GMAIL_BOOTSTRAP_MAX_MESSAGES must be at most 100000");
  });

  test("requires isolated-runner settings before shadow or enforce can start", () => {
    process.env.TRIAGE_MODE = "enforce";
    process.env.TRIAGE_RUNNER = "local";
    expect(() => loadConfig([])).toThrow("enforce triage requires TRIAGE_RUNNER=container");

    process.env.TRIAGE_RUNNER = "container";
    delete process.env.TRIAGE_ANTHROPIC_BASE_URL;
    expect(() => loadConfig([])).toThrow("enforce triage requires TRIAGE_ANTHROPIC_BASE_URL");
  });

  test("accepts only a fixed HTTP(S) origin for the triage relay", () => {
    process.env.TRIAGE_MODE = "shadow";
    process.env.TRIAGE_RUNNER = "container";

    for (const value of [
      "file:///tmp/relay",
      "https://user:secret@relay.internal",
      "https://relay.internal/anthropic",
      "https://relay.internal?target=evil.test",
      "not-a-url",
    ]) {
      process.env.TRIAGE_ANTHROPIC_BASE_URL = value;
      expect(() => loadConfig([])).toThrow("TRIAGE_ANTHROPIC_BASE_URL must be an absolute HTTP(S) origin");
    }

    process.env.TRIAGE_ANTHROPIC_BASE_URL = "https://relay.internal///";
    expect(loadConfig([]).triageAnthropicBaseUrl).toBe("https://relay.internal");
  });
});

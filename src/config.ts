import path from "node:path";

export type Config = {
  slackBotToken: string;
  slackAppToken: string;
  slackChannel: string;
  /** Slack users allowed to grant research or mutate persistent taste. */
  slackOperatorUserIds: string[];
  /** Optional separate destination for trusted quarantine/health notices. */
  slackSecurityChannel: string | undefined;
  gmailClientId: string;
  gmailClientSecret: string;
  gmailLabel: string;
  /** Fail-closed bound for the current non-checkpointed full mailbox snapshot. */
  gmailBootstrapMaxMessages: number;
  pollIntervalMin: number;
  triageModel: string;
  triageMode: "legacy" | "shadow" | "enforce";
  triageRunner: "local" | "container";
  triageEnforcePercent: number;
  /** Keyless sampling endpoint exposed to an isolated triage runner. */
  triageAnthropicBaseUrl: string | undefined;
  triageMaxBudgetUsd: number;
  researchModel: string | undefined;
  approvalTimeoutMin: number;
  researchTimeoutMin: number;
  stateDir: string;
  exaApiKey: string | undefined;
  perplexityApiKey: string | undefined;
  /** Override provider base URLs to route through agentgateway (keyless). */
  exaBaseUrl: string | undefined;
  perplexityBaseUrl: string | undefined;
  /** agentgateway MCP endpoint; when set, its tools join research sessions (HITL-gated). */
  gatewayMcpUrl: string | undefined;
};

type Group = "slack" | "gmail";

const REQUIRED: Record<Group, string[]> = {
  slack: ["SLACK_BOT_TOKEN", "SLACK_APP_TOKEN", "SLACK_CHANNEL", "SLACK_OPERATOR_USER_IDS"],
  gmail: ["GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET"],
};

export function loadConfig(need: Group[] = ["slack", "gmail"]): Config {
  const missing = need.flatMap((g) => REQUIRED[g]).filter((k) => !process.env[k]);
  if (missing.length) {
    throw new Error(
      `Missing env vars: ${missing.join(", ")}\n` +
        `Copy env.example to .env and fill it in (host mode: envrc.example → .envrc, then \`direnv allow\`). See docs/SETUP.md.`,
    );
  }
  const config: Config = {
    slackBotToken: process.env.SLACK_BOT_TOKEN ?? "",
    slackAppToken: process.env.SLACK_APP_TOKEN ?? "",
    slackChannel: process.env.SLACK_CHANNEL ?? "",
    slackOperatorUserIds: csv("SLACK_OPERATOR_USER_IDS"),
    slackSecurityChannel: process.env.SLACK_SECURITY_CHANNEL || undefined,
    gmailClientId: process.env.GMAIL_CLIENT_ID ?? "",
    gmailClientSecret: process.env.GMAIL_CLIENT_SECRET ?? "",
    // "*" means account-wide discovery. A label remains available as an
    // explicit narrowing option for existing installations.
    gmailLabel: process.env.GMAIL_LABEL?.trim() || "*",
    gmailBootstrapMaxMessages: integer("GMAIL_BOOTSTRAP_MAX_MESSAGES", 10_000, 100_000),
    pollIntervalMin: num("POLL_INTERVAL_MIN", 15),
    triageModel: process.env.TRIAGE_MODEL || "claude-haiku-4-5",
    triageMode: choice("TRIAGE_MODE", ["legacy", "shadow", "enforce"] as const, "legacy"),
    triageRunner: choice("TRIAGE_RUNNER", ["local", "container"] as const, "local"),
    triageEnforcePercent: percent("TRIAGE_ENFORCE_PERCENT", 100),
    triageAnthropicBaseUrl: fixedHttpOrigin(
      "TRIAGE_ANTHROPIC_BASE_URL",
      process.env.TRIAGE_ANTHROPIC_BASE_URL,
    ),
    triageMaxBudgetUsd: num("TRIAGE_MAX_BUDGET_USD", 0.25),
    researchModel: process.env.RESEARCH_MODEL || undefined,
    approvalTimeoutMin: num("APPROVAL_TIMEOUT_MIN", 10),
    researchTimeoutMin: num("RESEARCH_TIMEOUT_MIN", 30),
    stateDir: process.env.STATE_DIR || path.resolve(import.meta.dir, "../state"),
    exaApiKey: process.env.EXA_API_KEY || undefined,
    perplexityApiKey: process.env.PERPLEXITY_API_KEY || undefined,
    exaBaseUrl: stripSlash(process.env.EXA_BASE_URL),
    perplexityBaseUrl: stripSlash(process.env.PERPLEXITY_BASE_URL),
    gatewayMcpUrl: process.env.GATEWAY_MCP_URL || undefined,
  };
  validateSecurityConfig(config);
  return config;
}

function num(key: string, fallback: number): number {
  const raw = process.env[key];
  if (raw === undefined || raw.trim() === "") return fallback;
  const v = Number(raw);
  if (!Number.isFinite(v) || v <= 0) throw new Error(`${key} must be a positive number`);
  return v;
}

function integer(key: string, fallback: number, maximum = Number.MAX_SAFE_INTEGER): number {
  const value = num(key, fallback);
  if (!Number.isSafeInteger(value)) throw new Error(`${key} must be a positive safe integer`);
  if (value > maximum) throw new Error(`${key} must be at most ${maximum}`);
  return value;
}

function stripSlash(v: string | undefined): string | undefined {
  return v ? v.replace(/\/+$/, "") : undefined;
}

function fixedHttpOrigin(key: string, value: string | undefined): string | undefined {
  if (value === undefined || value.trim() === "") return undefined;

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${key} must be an absolute HTTP(S) origin`);
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username ||
    url.password ||
    (url.pathname !== "/" && !/^\/+$/u.test(url.pathname)) ||
    url.search ||
    url.hash
  ) {
    throw new Error(`${key} must be an absolute HTTP(S) origin without credentials or a path`);
  }
  return url.origin;
}

function csv(key: string): string[] {
  return [...new Set((process.env[key] ?? "").split(",").map((v) => v.trim()).filter(Boolean))];
}

function percent(key: string, fallback: number): number {
  const raw = process.env[key];
  if (raw === undefined || raw.trim() === "") return fallback;
  const v = Number(raw);
  if (!Number.isFinite(v) || v < 0 || v > 100) {
    throw new Error(`${key} must be a number from 0 through 100`);
  }
  return v;
}

function choice<const T extends readonly string[]>(
  key: string,
  allowed: T,
  fallback: T[number],
): T[number] {
  const value = process.env[key];
  if (value === undefined || value.trim() === "") return fallback;
  if (!allowed.includes(value)) {
    throw new Error(`${key} must be one of: ${allowed.join(", ")}`);
  }
  return value as T[number];
}

function validateSecurityConfig(config: Config): void {
  if (config.triageMode === "legacy") return;
  if (config.triageRunner !== "container") {
    throw new Error(`${config.triageMode} triage requires TRIAGE_RUNNER=container`);
  }
  if (!config.triageAnthropicBaseUrl) {
    throw new Error(`${config.triageMode} triage requires TRIAGE_ANTHROPIC_BASE_URL`);
  }
}

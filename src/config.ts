import path from "node:path";

export type Config = {
  slackBotToken: string;
  slackAppToken: string;
  slackChannel: string;
  gmailClientId: string;
  gmailClientSecret: string;
  gmailLabel: string;
  pollIntervalMin: number;
  triageModel: string;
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
  slack: ["SLACK_BOT_TOKEN", "SLACK_APP_TOKEN", "SLACK_CHANNEL"],
  gmail: ["GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET", "GMAIL_LABEL"],
};

export function loadConfig(need: Group[] = ["slack", "gmail"]): Config {
  const missing = need.flatMap((g) => REQUIRED[g]).filter((k) => !process.env[k]);
  if (missing.length) {
    throw new Error(
      `Missing env vars: ${missing.join(", ")}\n` +
        `Copy env.example to .env and fill it in (host mode: envrc.example → .envrc, then \`direnv allow\`). See docs/SETUP.md.`,
    );
  }
  return {
    slackBotToken: process.env.SLACK_BOT_TOKEN ?? "",
    slackAppToken: process.env.SLACK_APP_TOKEN ?? "",
    slackChannel: process.env.SLACK_CHANNEL ?? "",
    gmailClientId: process.env.GMAIL_CLIENT_ID ?? "",
    gmailClientSecret: process.env.GMAIL_CLIENT_SECRET ?? "",
    gmailLabel: process.env.GMAIL_LABEL ?? "",
    pollIntervalMin: num("POLL_INTERVAL_MIN", 15),
    triageModel: process.env.TRIAGE_MODEL || "claude-haiku-4-5",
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
}

function num(key: string, fallback: number): number {
  const v = Number(process.env[key]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

function stripSlash(v: string | undefined): string | undefined {
  return v ? v.replace(/\/+$/, "") : undefined;
}

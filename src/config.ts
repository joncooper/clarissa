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
        `Copy envrc.example to .envrc, fill it in, and run \`direnv allow\`.`,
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
  };
}

function num(key: string, fallback: number): number {
  const v = Number(process.env[key]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

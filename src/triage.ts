import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import type { Config } from "./config";
import type { Email } from "./gmail";
import { buildAgentSubprocessEnv } from "./agent";
import { truncate } from "./slackfmt";
import { log } from "./log";
import {
  AgentSdkTriageRunner,
  buildTriagePromptV2,
  type TriageRunner,
} from "./triage-runner";
import {
  TRIAGE_REASON_TEXT,
  type TriageEmailInput,
  type TriageVerdictV2,
} from "./triage-schema";

export type Verdict = {
  id: string;
  interesting: boolean;
  reason: string;
  confidence: number;
};

export class TriageError extends Error {
  constructor(
    message: string,
    public emails: Email[],
  ) {
    super(message);
  }
}

const BODY_CHARS = 4000;

export function tastePath(cfg: Config): string {
  return path.join(cfg.stateDir, "taste.md");
}

export function readTaste(cfg: Config): string {
  return fs.readFileSync(tastePath(cfg), "utf8");
}

export function buildTriagePrompt(taste: string, emails: Email[]): string {
  if (emails.length !== 1 || !emails[0]) {
    throw new Error("triage prompts must contain exactly one email");
  }
  return buildTriagePromptV2(taste, toTriageEmailInput(emails[0]));
}

/** @deprecated Compatibility parser. Security-sensitive triage uses the strict V2 schema. */
export function parseVerdicts(text: string, expectedIds: string[]): Verdict[] {
  const cleaned = text.replace(/```(?:json)?/g, "");
  const start = cleaned.indexOf("[");
  const end = cleaned.lastIndexOf("]");
  if (start === -1 || end <= start) throw new Error("no JSON array in triage output");
  let parsed: unknown = JSON.parse(cleaned.slice(start, end + 1));
  if (!Array.isArray(parsed)) parsed = [parsed];

  const byId = new Map<string, Verdict>();
  for (const item of parsed as Array<Record<string, unknown>>) {
    if (!item || typeof item.id !== "string") continue;
    const conf = Number(item.confidence);
    byId.set(item.id, {
      id: item.id,
      interesting: item.interesting === true,
      reason: typeof item.reason === "string" ? item.reason : "(no reason given)",
      confidence: Number.isFinite(conf) ? Math.min(1, Math.max(0, conf)) : 0.5,
    });
  }

  return expectedIds.map(
    (id) =>
      byId.get(id) ?? {
        id,
        interesting: false,
        reason: "(no verdict returned)",
        confidence: 0,
      },
  );
}

export async function runTriage(cfg: Config, emails: Email[]): Promise<Verdict[]> {
  return runTriageWithRunner({
    tasteProfile: readTaste(cfg),
    model: cfg.triageModel,
    emails,
    runner: new AgentSdkTriageRunner({
      // The compatibility/smoke API gets the same exact replacement
      // environment as the poller; never inherit the daemon's full env.
      env: buildAgentSubprocessEnv(process.env, { maxOutputTokens: 2048 }),
    }),
  });
}

export type RunTriageWithRunnerOptions = {
  tasteProfile: string;
  model: string;
  emails: readonly Email[];
  runner: TriageRunner;
  maxAttempts?: number;
  signal?: AbortSignal;
  runIdFactory?: (email: Email, attempt: number) => string;
};

/**
 * Compatibility coordinator used by the existing poller. Each invocation of
 * the runner contains one email and a fresh run id; retries cannot reuse model
 * context from either the same email or a neighboring email.
 */
export async function runTriageWithRunner({
  tasteProfile,
  model,
  emails,
  runner,
  maxAttempts = 2,
  signal,
  runIdFactory = () => randomUUID(),
}: RunTriageWithRunnerOptions): Promise<Verdict[]> {
  const verdicts: Verdict[] = [];
  const attempts = Number.isFinite(maxAttempts) ? Math.max(1, Math.floor(maxAttempts)) : 1;

  for (const email of emails) {
    const input = toTriageEmailInput(email);
    let lastFailure = "runner_failed";
    for (let attempt = 1; attempt <= attempts; attempt++) {
      const result = await runner.run(
        {
          runId: runIdFactory(email, attempt),
          email: input,
          tasteProfile,
          model,
        },
        { signal },
      );
      if (result.status === "completed") {
        verdicts.push(verdictV2ToLegacy(result.verdict));
        lastFailure = "";
        break;
      }
      lastFailure = result.reason;
      log("triage", `email ${email.id} attempt ${attempt} failed (${result.reason})`);
      if (result.status === "quarantined" || result.reason === "aborted") break;
    }
    if (lastFailure) {
      throw new TriageError(`triage failed (${lastFailure})`, [email]);
    }
  }

  return verdicts;
}

export function toTriageEmailInput(email: Email): TriageEmailInput {
  return {
    id: email.id,
    from: email.from,
    subject: email.subject,
    date: email.date,
    body: truncate(email.body, BODY_CHARS),
  };
}

export function verdictV2ToLegacy(verdict: TriageVerdictV2): Verdict {
  return {
    id: verdict.emailId,
    interesting: verdict.interesting,
    reason: TRIAGE_REASON_TEXT[verdict.reasonCode],
    confidence: verdict.confidence,
  };
}

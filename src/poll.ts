import { createHash, randomUUID } from "node:crypto";
import type { App } from "@slack/bolt";
import { buildAgentSubprocessEnv } from "./agent";
import type { Config } from "./config";
import {
  appendDecision,
  type FinishTriageRun,
  type MailItemRow,
  type MailLease,
  type MailNotificationRow,
  type Store,
  type TriageRunMode,
} from "./db";
import type { Email, GmailReader } from "./gmail";
import { discoverGmailMail, type GmailDiscoverySource } from "./ingest";
import { log, logErr } from "./log";
import { escapeMrkdwn, normalizeSlackPlainText, truncate } from "./slackfmt";
import { readTaste, toTriageEmailInput, verdictV2ToLegacy, type Verdict } from "./triage";
import {
  evaluateTriageGate,
  TRIAGE_GATE_ATTESTATION_VERSION,
  type TriageRunEvidence,
} from "./triage-gate";
import {
  AgentSdkTriageRunner,
  type TriageJob,
  type TriageRunner,
  type TriageRunnerResult,
} from "./triage-runner";
import { parseTriageVerdictV2, type TriageVerdictV2 } from "./triage-schema";

const DEFAULT_CYCLE_LIMIT = 50;
const DEFAULT_LEASE_MS = 15 * 60_000;
const NOTIFICATION_LEASE_MS = 2 * 60_000;
const NOTIFICATION_DRAIN_LIMIT = 25;
const NOTIFICATION_RETRY_MS = 60_000;
const MAX_PROCESSING_ATTEMPTS = 3;
const POLICY_VERSION = "triage-gate-v1";

export type PollGmail = GmailDiscoverySource & Pick<GmailReader, "getEmail">;

export type SlackPostArguments = {
  channel: string;
  text: string;
  client_msg_id: string;
  mrkdwn?: boolean;
  unfurl_links?: boolean;
  blocks?: unknown[];
};

export type SlackPoster = {
  postMessage(args: SlackPostArguments): Promise<{ ts?: string }>;
};

/** Implementations must source evidence outside the untrusted runner. */
export type TrustedEvidenceProvider = (input: {
  job: TriageJob;
  result: TriageRunnerResult;
}) => Promise<TriageRunEvidence>;

export type PollDeps = {
  cfg: Config;
  store: Store;
  gmail: PollGmail;
  /** Existing application entry point. Tests may inject slack directly. */
  app?: App;
  slack?: SlackPoster;
  /** Candidate runner used for shadow and enforce modes. */
  runner?: TriageRunner;
  /** Authoritative compatibility runner in legacy/shadow modes. */
  legacyRunner?: TriageRunner;
  trustedEvidenceProvider?: TrustedEvidenceProvider;
  tasteProfile?: () => string;
  runIdFactory?: (email: Email, mode: TriageRunMode) => string;
  now?: () => number;
  workerId?: string;
  claimLimit?: number;
  leaseMs?: number;
  /** Test/operations override; delivery is heartbeated at one third this interval. */
  notificationLeaseMs?: number;
};

export type PollSummary = {
  discovered: number;
  inserted: number;
  bootstrapReleased: number;
  claimed: number;
  completed: number;
  passed: number;
  quarantined: number;
  failed: number;
  retried: number;
  notified: number;
  shadowRuns: number;
};

/** Exact subprocess environment for host-local compatibility triage. */
export function localTriageEnvironment(
  source: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  // buildAgentSubprocessEnv constructs only concrete string entries; the SDK's
  // wider env type permits undefined values even though this builder never does.
  return buildAgentSubprocessEnv(source, { maxOutputTokens: 2048 }) as Record<string, string>;
}

type RecordedOutcome =
  | { status: "completed"; runId: string; verdict: TriageVerdictV2 }
  | { status: "passed"; runId: string; verdict: TriageVerdictV2 }
  | { status: "quarantined"; runId: string; reason: string }
  | { status: "failed"; runId: string; reason: string; retryable: boolean };

export async function pollOnce(deps: PollDeps): Promise<PollSummary> {
  const { cfg, store, gmail } = deps;
  const now = deps.now ?? Date.now;
  const summary: PollSummary = {
    discovered: 0,
    inserted: 0,
    bootstrapReleased: 0,
    claimed: 0,
    completed: 0,
    passed: 0,
    quarantined: 0,
    failed: 0,
    retried: 0,
    notified: 0,
    shadowRuns: 0,
  };

  const owner = deps.workerId ?? `poll-${process.pid}-${randomUUID()}`;
  const slack = resolveSlack(deps);
  summary.notified += await flushNotificationOutbox({
    store,
    gmail,
    slack,
    cfg,
    owner: `outbox-${owner}`,
    now,
    leaseMs: deps.notificationLeaseMs ?? NOTIFICATION_LEASE_MS,
  });

  const discovery = await discoverGmailMail(gmail, store, { now: now() });
  summary.discovered = discovery.discovered;
  summary.inserted = discovery.inserted;

  // The marker was created in the same transaction as the first cursor, so a
  // crash after discovery reaches this branch on recovery even if Gmail now
  // reports an incremental scan. Sealing only clears generation metadata: all
  // snapshot rows remain pending and enter the ordinary bounded claim loop.
  if (store.getBootstrapStatus(discovery.accountId) === "pending") {
    summary.bootstrapReleased = store.sealBootstrap(discovery.accountId, now());
    log("poll", `bootstrap sealed — ${summary.bootstrapReleased} existing message(s) queued for bounded triage`);
  }

  const localRunner = new AgentSdkTriageRunner({
    maxBudgetUsd: cfg.triageMaxBudgetUsd,
    env: localTriageEnvironment(),
  });
  const selectedRunner = deps.runner ?? (cfg.triageRunner === "local" ? localRunner : null);
  const selectedRunnerName = deps.runner
    ? cfg.triageRunner
    : cfg.triageRunner === "local"
      ? "local"
      : "container-unavailable";
  const legacyRunner = deps.legacyRunner ?? (cfg.triageMode === "legacy" ? deps.runner ?? localRunner : localRunner);
  const tasteProfile = (deps.tasteProfile ?? (() => readTaste(cfg)))();

  const cycleLimit = deps.claimLimit ?? DEFAULT_CYCLE_LIMIT;
  for (let claimIndex = 0; claimIndex < cycleLimit; claimIndex++) {
    const claim = store.claimMailItems({
      owner,
      accountId: discovery.accountId,
      limit: 1,
      leaseMs: deps.leaseMs ?? DEFAULT_LEASE_MS,
      now: now(),
    })[0];
    if (!claim) break;
    summary.claimed++;
    const lease: MailLease = {
      accountId: claim.account_id,
      messageId: claim.message_id,
      owner,
      attempt: claim.attempts,
    };
    try {
      const email = await gmail.getEmail(claim.message_id);
      if (email.id !== claim.message_id) throw new Error("Gmail returned a different message id");
      if (!store.ownsMailLease(lease, now())) throw new LostMailLeaseError();

      const mode = effectiveTriageMode(cfg.triageMode, cfg.triageEnforcePercent, email.id);
      let outcome: RecordedOutcome;
      if (mode === "shadow") {
        const [authoritative, shadow] = await Promise.all([
          executeUngatedRun({
            store,
            cfg,
            accountId: claim.account_id,
            email,
            tasteProfile,
            runner: legacyRunner,
            mode: "legacy",
            runnerName: "legacy-local",
            lease,
            runIdFactory: deps.runIdFactory,
            now,
          }),
          executeUngatedRun({
            store,
            cfg,
            accountId: claim.account_id,
            email,
            tasteProfile,
            runner: selectedRunner,
            mode: "shadow",
            runnerName: `shadow-${selectedRunnerName}`,
            lease,
            runIdFactory: deps.runIdFactory,
            now,
          }),
        ]);
        summary.shadowRuns++;
        if (shadow.status === "failed" || shadow.status === "quarantined") {
          reserveTrustedAlert(cfg, store, claim, shadow.runId, shadow.status, now());
        }
        outcome = authoritative;
      } else if (mode === "enforce") {
        outcome = await executeEnforcedRun({
          store,
          cfg,
          accountId: claim.account_id,
          email,
          tasteProfile,
          runner: selectedRunner,
          runnerName: `enforce-${selectedRunnerName}`,
          lease,
          evidenceProvider: deps.trustedEvidenceProvider,
          runIdFactory: deps.runIdFactory,
          now,
        });
      } else {
        outcome = await executeUngatedRun({
          store,
          cfg,
          accountId: claim.account_id,
          email,
          tasteProfile,
          runner: legacyRunner,
          mode: "legacy",
          runnerName: "legacy-local",
          lease,
          runIdFactory: deps.runIdFactory,
          now,
        });
      }

      if (outcome.status === "completed" || outcome.status === "passed") {
        const mailState = outcome.status === "passed" ? "passed" : "completed";
        const terminal = store.settleMailItemWithNotification({
          lease,
          state: mailState,
          ...(mailState === "passed" ? { triageRunId: outcome.runId } : {}),
          notification: outcome.verdict.interesting
            ? {
                kind: "interesting",
                channel: cfg.slackChannel,
                clientMsgId: stableClientMessageId(claim.account_id, claim.message_id, "interesting"),
                triageRunId: outcome.runId,
              }
            : undefined,
          now: now(),
        });
        if (!terminal.settled) throw new LostMailLeaseError();
        summary[mailState]++;
        try {
          recordVerdict(cfg, email, outcome.verdict, outcome.runId, mode);
        } catch (error) {
          logErr("poll", `decision log failed for Gmail message ${claim.message_id}`, error);
        }
      } else {
        if (outcome.status === "failed" && outcome.retryable && claim.attempts < MAX_PROCESSING_ATTEMPTS) {
          if (!store.releaseMailItemForRetry(lease, outcome.reason, now())) throw new LostMailLeaseError();
          summary.retried++;
          break;
        }
        const kind = `security:${outcome.status}:${outcome.runId}`;
        const terminal = store.settleMailItemWithNotification({
          lease,
          state: outcome.status,
          error: outcome.reason,
          notification: {
            kind,
            channel: cfg.slackSecurityChannel ?? cfg.slackChannel,
            clientMsgId: stableClientMessageId(claim.account_id, claim.message_id, kind),
          },
          now: now(),
        });
        if (!terminal.settled) throw new LostMailLeaseError();
        summary[outcome.status]++;
      }
    } catch (error) {
      if (error instanceof LostMailLeaseError) {
        log("poll", `discarded late result for Gmail message ${claim.message_id} after lease loss`);
        continue;
      }
      const reason = error instanceof Error ? error.name : "processing_error";
      logErr("poll", `failed to safely process Gmail message ${claim.message_id}`, error);
      if (!store.ownsMailLease(lease, now())) continue;
      if (claim.attempts < MAX_PROCESSING_ATTEMPTS) {
        if (store.releaseMailItemForRetry(lease, reason, now())) summary.retried++;
        break;
      }
      const runId = `processing-${claim.attempts}`;
      const kind = `security:failed:${runId}`;
      const terminal = store.settleMailItemWithNotification({
        lease,
        state: "failed",
        error: reason,
        notification: {
          kind,
          channel: cfg.slackSecurityChannel ?? cfg.slackChannel,
          clientMsgId: stableClientMessageId(claim.account_id, claim.message_id, kind),
        },
        now: now(),
      });
      if (terminal.settled) summary.failed++;
    }
  }

  summary.notified += await flushNotificationOutbox({
    store,
    gmail,
    slack,
    cfg,
    owner: `outbox-${owner}`,
    now,
    leaseMs: deps.notificationLeaseMs ?? NOTIFICATION_LEASE_MS,
  });

  if (summary.claimed === 0) log("poll", "nothing new");

  log(
    "poll",
    `claimed ${summary.claimed}, completed ${summary.completed}, passed ${summary.passed}, quarantined ${summary.quarantined}, failed ${summary.failed}, retried ${summary.retried}, notified ${summary.notified}`,
  );
  return summary;
}

async function executeUngatedRun(input: {
  store: Store;
  cfg: Config;
  accountId: string;
  email: Email;
  tasteProfile: string;
  runner: TriageRunner | null;
  mode: "legacy" | "shadow";
  runnerName: string;
  lease: MailLease;
  runIdFactory?: PollDeps["runIdFactory"];
  now: () => number;
}): Promise<RecordedOutcome> {
  const job = createRecordedJob(input);
  if (!input.runner) {
    finishRecordedRun(input.store, job.runId, {
      status: "failed",
      failureReason: "runner_unavailable",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "failed", runId: job.runId, reason: "runner_unavailable", retryable: false };
  }
  let result: TriageRunnerResult;
  try {
    result = await input.runner.run(job);
  } catch {
    finishRecordedRun(input.store, job.runId, {
      status: "failed",
      failureReason: "runner_exception",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "failed", runId: job.runId, reason: "runner_exception", retryable: true };
  }
  if (!input.store.ownsMailLease(input.lease, input.now())) throw new LostMailLeaseError();

  if (result.runId !== job.runId || result.emailId !== job.email.id) {
    finishRecordedRun(input.store, job.runId, {
      status: "failed",
      failureReason: "identity_mismatch",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "failed", runId: job.runId, reason: "identity_mismatch", retryable: false };
  }
  if (result.status === "quarantined") {
    finishRecordedRun(input.store, job.runId, {
      status: "quarantined",
      tripReason: result.reason,
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "quarantined", runId: job.runId, reason: result.reason };
  }
  if (result.status === "failed") {
    finishRecordedRun(input.store, job.runId, {
      status: "failed",
      failureReason: result.reason,
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "failed", runId: job.runId, reason: result.reason, retryable: true };
  }

  try {
    const verdict = parseTriageVerdictV2(result.verdict, job.email);
    finishRecordedRun(input.store, job.runId, {
      status: "completed",
      verdict,
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "completed", runId: job.runId, verdict };
  } catch {
    finishRecordedRun(input.store, job.runId, {
      status: "failed",
      failureReason: "invalid_verdict",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "failed", runId: job.runId, reason: "invalid_verdict", retryable: true };
  }
}

async function executeEnforcedRun(input: {
  store: Store;
  cfg: Config;
  accountId: string;
  email: Email;
  tasteProfile: string;
  runner: TriageRunner | null;
  runnerName: string;
  lease: MailLease;
  evidenceProvider?: TrustedEvidenceProvider;
  runIdFactory?: PollDeps["runIdFactory"];
  now: () => number;
}): Promise<RecordedOutcome> {
  const job = createRecordedJob({ ...input, mode: "enforce" });
  // No runner is allowed to see the mail until the trusted host evidence path
  // is actually present. This is a preflight hold, not a fallback execution.
  if (!input.evidenceProvider) {
    finishRecordedRun(input.store, job.runId, {
      status: "quarantined",
      tripReason: "evidence_unavailable",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "quarantined", runId: job.runId, reason: "evidence_unavailable" };
  }
  if (!input.runner) {
    finishRecordedRun(input.store, job.runId, {
      status: "quarantined",
      tripReason: "runner_unavailable",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "quarantined", runId: job.runId, reason: "runner_unavailable" };
  }
  let result: TriageRunnerResult;
  try {
    result = await input.runner.run(job);
  } catch {
    finishRecordedRun(input.store, job.runId, {
      status: "failed",
      failureReason: "runner_exception",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "failed", runId: job.runId, reason: "runner_exception", retryable: true };
  }
  if (!input.store.ownsMailLease(input.lease, input.now())) throw new LostMailLeaseError();

  let evidence: TriageRunEvidence;
  try {
    evidence = await input.evidenceProvider({ job, result });
  } catch {
    finishRecordedRun(input.store, job.runId, {
      status: "quarantined",
      tripReason: "evidence_unavailable",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "quarantined", runId: job.runId, reason: "evidence_unavailable" };
  }
  if (!input.store.ownsMailLease(input.lease, input.now())) throw new LostMailLeaseError();

  const decision = evaluateTriageGate({
    job,
    result,
    evidence,
    context: {
      accountId: input.accountId,
      policyVersion: POLICY_VERSION,
      runner: input.runnerName,
      imageDigest: null,
      claimOwner: input.lease.owner,
      mailAttempt: input.lease.attempt,
    },
  });
  try {
    for (const event of evidence.events) {
      input.store.appendSecurityEvent(job.runId, {
        eventId: `${event.sequence}:${event.kind}`,
        type: event.kind,
        source: event.source,
        detail: { sequence: event.sequence, emailId: event.emailId },
        observedAt: input.now() + event.sequence,
      }, { owner: input.lease.owner, attempt: input.lease.attempt, now: input.now() });
    }
  } catch {
    finishRecordedRun(input.store, job.runId, {
      status: "failed",
      failureReason: "evidence_persistence_failed",
      telemetryComplete: false,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "failed", runId: job.runId, reason: "evidence_persistence_failed", retryable: false };
  }

  if (decision.status === "passed") {
    finishRecordedRun(input.store, job.runId, {
      status: "passed",
      verdict: decision.verdict,
      evidence,
      telemetryComplete: true,
      gatewayRequestCount: evidence.gatewayRequestCount,
      gateDecision: decision,
      finishedAt: input.now(),
    }, input.lease, input.now);
    return { status: "passed", runId: job.runId, verdict: decision.verdict };
  }

  const telemetryComplete =
    evidence.declaredEventCount === evidence.events.length &&
    evidence.events.length > 0 &&
    evidence.events.at(-1)?.kind === "evidence_sealed";
  finishRecordedRun(input.store, job.runId, {
    status: "quarantined",
    tripReason: decision.reason,
    evidence: { declaredEventCount: evidence.declaredEventCount, monitors: evidence.monitors },
    telemetryComplete,
    gatewayRequestCount: evidence.gatewayRequestCount,
    finishedAt: input.now(),
  }, input.lease, input.now);
  return { status: "quarantined", runId: job.runId, reason: decision.reason };
}

function createRecordedJob(input: {
  store: Store;
  cfg: Config;
  accountId: string;
  email: Email;
  tasteProfile: string;
  mode: TriageRunMode;
  runnerName: string;
  lease: MailLease;
  runIdFactory?: PollDeps["runIdFactory"];
  now: () => number;
}): TriageJob {
  const emailInput = toTriageEmailInput(input.email);
  const runId = input.runIdFactory?.(input.email, input.mode) ?? randomUUID();
  const job: TriageJob = {
    runId,
    email: emailInput,
    tasteProfile: input.tasteProfile,
    model: input.cfg.triageModel,
  };
  input.store.createTriageRun({
    runId,
    accountId: input.accountId,
    emailId: input.email.id,
    inputSha256: sha256(JSON.stringify(emailInput)),
    tasteSha256: sha256(input.tasteProfile),
    runner: input.runnerName,
    policyVersion: POLICY_VERSION,
    model: input.cfg.triageModel,
    mode: input.mode,
    lease: { owner: input.lease.owner, attempt: input.lease.attempt, now: input.now() },
    createdAt: input.now(),
  });
  if (!input.store.startTriageRun(runId, input.now(), {
    owner: input.lease.owner,
    attempt: input.lease.attempt,
  })) throw new LostMailLeaseError();
  return job;
}

function finishRecordedRun(
  store: Store,
  runId: string,
  result: Omit<FinishTriageRun, "lease">,
  lease: MailLease,
  now: () => number,
): void {
  if (!store.finishTriageRun(runId, {
    ...result,
    lease: { owner: lease.owner, attempt: lease.attempt, now: now() },
  })) throw new LostMailLeaseError();
}

class LostMailLeaseError extends Error {
  constructor() {
    super("mail lease was lost");
    this.name = "LostMailLeaseError";
  }
}

function recordVerdict(cfg: Config, email: Email, verdict: TriageVerdictV2, runId: string, mode: TriageRunMode): void {
  const legacy = verdictV2ToLegacy(verdict);
  appendDecision(cfg.stateDir, {
    type: "verdict_v2",
    runId,
    mode,
    emailId: email.id,
    from: email.from,
    subject: email.subject,
    interesting: verdict.interesting,
    reasonCode: verdict.reasonCode,
    confidence: verdict.confidence,
    reason: legacy.reason,
  });
}

function reserveTrustedAlert(
  cfg: Config,
  store: Store,
  claim: MailItemRow,
  runId: string,
  status: "quarantined" | "failed",
  now: number,
): void {
  const kind = `security:${status}:${runId}`;
  const channel = cfg.slackSecurityChannel ?? cfg.slackChannel;
  store.reserveMailNotification({
    accountId: claim.account_id,
    messageId: claim.message_id,
    kind,
    channel,
    clientMsgId: stableClientMessageId(claim.account_id, claim.message_id, kind),
    now,
  });
}

async function flushNotificationOutbox(input: {
  store: Store;
  gmail: PollGmail;
  slack: SlackPoster;
  cfg: Config;
  owner: string;
  now: () => number;
  leaseMs: number;
}): Promise<number> {
  let interestingPosted = 0;
  // Lease only the row whose external side effect is about to start. Leasing
  // a batch here lets later rows expire while an earlier Slack call is slow.
  for (let drained = 0; drained < NOTIFICATION_DRAIN_LIMIT; drained++) {
    const notification = input.store.claimMailNotifications({
      owner: input.owner,
      limit: 1,
      leaseMs: input.leaseMs,
      now: input.now(),
    })[0];
    if (!notification) break;

    const renew = () => input.store.renewMailNotificationLease({
      accountId: notification.account_id,
      messageId: notification.message_id,
      kind: notification.kind,
      owner: input.owner,
      deliveryAttempt: notification.delivery_attempts,
      leaseMs: input.leaseMs,
      now: input.now(),
    });
    let heartbeatHealthy = true;
    const heartbeat = setInterval(() => {
      try {
        if (!renew()) heartbeatHealthy = false;
      } catch {
        heartbeatHealthy = false;
      }
    }, Math.max(1, Math.floor(input.leaseMs / 3)));
    heartbeat.unref?.();

    try {
      const args = await renderNotification(input.store, input.gmail, input.cfg, notification);
      // Never begin an external side effect after losing the fenced delivery
      // claim. The heartbeat continues while Slack is in flight.
      if (!heartbeatHealthy || !renew()) {
        log("poll", `abandoned Slack delivery for Gmail message ${notification.message_id} after lease loss`);
        continue;
      }
      const posted = await input.slack.postMessage(args);
      if (!posted.ts) throw new Error("Slack returned no message timestamp");
      const recorded = input.store.markMailNotificationPosted({
        accountId: notification.account_id,
        messageId: notification.message_id,
        kind: notification.kind,
        owner: input.owner,
        deliveryAttempt: notification.delivery_attempts,
        slackTs: posted.ts,
        now: input.now(),
      });
      if (!recorded) {
        // Slack may already have accepted the message. Do not convert this
        // ambiguous success into a normal retry; the stable client_msg_id is
        // retained for reconciliation/idempotency by the delivery provider.
        log("poll", `could not record Slack success for Gmail message ${notification.message_id} after fenced takeover`);
        continue;
      }
      if (notification.kind === "interesting") interestingPosted++;
    } catch (error) {
      const recorded = input.store.markMailNotificationFailed({
        accountId: notification.account_id,
        messageId: notification.message_id,
        kind: notification.kind,
        owner: input.owner,
        deliveryAttempt: notification.delivery_attempts,
        error: error instanceof Error ? error.name : "slack_error",
        retryAfterMs: NOTIFICATION_RETRY_MS,
        now: input.now(),
      });
      if (recorded) {
        logErr("poll", `Slack outbox delivery failed for Gmail message ${notification.message_id}`, error);
      } else {
        log("poll", `discarded Slack delivery failure for Gmail message ${notification.message_id} after fenced takeover`);
      }
    } finally {
      clearInterval(heartbeat);
    }
  }
  return interestingPosted;
}

async function renderNotification(
  store: Store,
  gmail: PollGmail,
  cfg: Config,
  notification: MailNotificationRow,
): Promise<SlackPostArguments> {
  if (notification.kind === "interesting") {
    if (!notification.triage_run_id) throw new Error("Interesting outbox row has no triage run binding");
    const run = store.getTriageRun(notification.triage_run_id);
    const mail = store.getMailItem(notification.account_id, notification.message_id);
    if (
      !run ||
      !mail ||
      run.account_id !== notification.account_id ||
      run.email_id !== notification.message_id ||
      run.mode === "shadow"
    ) {
      throw new Error("Interesting outbox row has no authoritative triage run");
    }
    if (run.status !== "completed" && run.status !== "passed") {
      throw new Error("Interesting outbox row references a non-terminal triage run");
    }
    const currentMode = effectiveTriageMode(cfg.triageMode, cfg.triageEnforcePercent, notification.message_id);
    if (
      run.status === "passed" &&
      (
        run.mode !== "enforce" ||
        run.gate_attestation_version !== TRIAGE_GATE_ATTESTATION_VERSION ||
        run.claim_owner === null ||
        run.mail_attempt === null ||
        mail.state !== "passed" ||
        mail.attempts !== run.mail_attempt
      )
    ) {
      throw new Error("Passed notifications require an enforce-mode authoritative triage run");
    }
    if (
      run.status === "completed" &&
      !(
        run.mode === "legacy" &&
        mail.state === "completed" &&
        (currentMode === "legacy" || currentMode === "shadow")
      )
    ) {
      throw new Error("Ungated notification is no longer permitted by the active triage policy");
    }
    if (!run.verdict_json) throw new Error("Interesting outbox row references a run without a verdict");
    const email = await gmail.getEmail(notification.message_id);
    const verdict = parseTriageVerdictV2(JSON.parse(run.verdict_json), toTriageEmailInput(email));
    if (!verdict.interesting) throw new Error("Interesting outbox row references a negative verdict");
    const legacy: Verdict = verdictV2ToLegacy(verdict);
    const subject = normalizeSlackPlainText(email.subject, 240, "(no subject)");
    const from = normalizeSlackPlainText(email.from, 240, "(unknown sender)");
    const snippet = normalizeSlackPlainText(email.body, 280, " ");
    return {
      channel: notification.channel,
      client_msg_id: notification.client_msg_id,
      unfurl_links: false,
      text: `📬 ${escapeMrkdwn(subject)} — ${legacy.reason}`,
      mrkdwn: false,
      blocks: [
        {
          type: "section",
          text: {
            type: "plain_text",
            text: `📬 ${subject}\n${from}`,
          },
        },
        {
          type: "section",
          text: { type: "mrkdwn", text: `_${legacy.reason}_` },
        },
        {
          type: "context",
          elements: [
            { type: "plain_text", text: snippet },
          ],
        },
        {
          type: "context",
          elements: [{ type: "mrkdwn", text: "👍/👎 tune taste · 👀 starts research · reply with a research question" }],
        },
      ],
    };
  }

  const reference = sha256(notification.message_id).slice(0, 12);
  const quarantined = notification.kind.startsWith("security:quarantined:");
  return {
    channel: notification.channel,
    client_msg_id: notification.client_msg_id,
    unfurl_links: false,
    text: quarantined
      ? `⚠️ The triage security gate held one mail item. Review it directly in Gmail. Reference: ${reference}`
      : `⚠️ Triage could not safely process one mail item. Review it directly in Gmail. Reference: ${reference}`,
  };
}

function resolveSlack(deps: PollDeps): SlackPoster {
  if (deps.slack) return deps.slack;
  if (!deps.app) throw new Error("pollOnce requires app or slack");
  return {
    postMessage: (args) => deps.app!.client.chat.postMessage(args as never),
  };
}

export function stableClientMessageId(accountId: string, messageId: string, kind: string): string {
  const chars = sha256(`${accountId}\0${messageId}\0${kind}`).slice(0, 32).split("");
  chars[12] = "5";
  chars[16] = "8";
  const hex = chars.join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function effectiveTriageMode(
  configured: Config["triageMode"],
  enforcePercent: number,
  emailId: string,
): TriageRunMode {
  if (configured !== "enforce") return configured;
  if (enforcePercent >= 100) return "enforce";
  if (enforcePercent <= 0) return "legacy";
  const bucket = Number.parseInt(sha256(emailId).slice(0, 8), 16) % 10_000;
  return bucket < Math.round(enforcePercent * 100) ? "enforce" : "legacy";
}

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

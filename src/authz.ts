import { TRIAGE_GATE_ATTESTATION_VERSION } from "./triage-gate";

export type SlackCapability = "feedback" | "research" | "approve";

const AUTHORIZED_SLACK_ACTOR = Symbol("authorized-slack-actor");

/**
 * A short-lived proof that a specific Slack user was checked for one capability
 * in one channel. Downstream functions require this rather than trusting raw
 * event fields or model-selected routing decisions.
 */
export type AuthorizedSlackActor<C extends SlackCapability = SlackCapability> = {
  readonly userId: string;
  readonly channelId: string;
  readonly capability: C;
  readonly [AUTHORIZED_SLACK_ACTOR]: true;
};

export type SlackAuthorizationRequest<C extends SlackCapability> = {
  userId: string | undefined;
  channelId: string | undefined;
  expectedChannelId: string;
  allowedUserIds: ReadonlySet<string>;
  capability: C;
};

/** Parse a comma- or whitespace-separated list of Slack user IDs. */
export function parseSlackUserIds(raw: string | undefined): ReadonlySet<string> {
  return new Set(
    (raw ?? "")
      .split(/[\s,]+/)
      .map((id) => id.trim())
      .filter(Boolean),
  );
}

/** Authorize an actor for exactly one downstream capability. */
export function authorizeSlackActor<C extends SlackCapability>(
  request: SlackAuthorizationRequest<C>,
): AuthorizedSlackActor<C> | null {
  const { userId, channelId, expectedChannelId, allowedUserIds, capability } = request;
  if (!userId || !channelId || channelId !== expectedChannelId || !allowedUserIds.has(userId)) return null;
  return {
    userId,
    channelId,
    capability,
    [AUTHORIZED_SLACK_ACTOR]: true,
  };
}

/** Re-check a proof at the boundary that performs the privileged action. */
export function isAuthorizedSlackActor<C extends SlackCapability>(
  actor: AuthorizedSlackActor | undefined,
  capability: C,
  channelId: string,
): actor is AuthorizedSlackActor<C> {
  return Boolean(
    actor &&
      actor[AUTHORIZED_SLACK_ACTOR] === true &&
      actor.capability === capability &&
      actor.channelId === channelId,
  );
}

export type DownstreamRequest = {
  emailId: string;
  threadTs?: string;
  operation: "feedback" | "research";
};

export type DownstreamDecision =
  | { allowed: true; status: "legacy" | "passed"; runId?: string }
  | { allowed: false; status: string; reason: string; runId?: string };

export type DownstreamGuard = (
  request: DownstreamRequest,
) => DownstreamDecision | Promise<DownstreamDecision>;

/**
 * Downstream authority is always explicit. Missing guards, malformed decisions,
 * and guard failures deny; the daemon supplies a ledger-backed compatibility
 * decision for recorded legacy runs when legacy/shadow mode is selected.
 */
export async function evaluateDownstreamGuard(
  guard: DownstreamGuard | undefined,
  request: DownstreamRequest,
): Promise<DownstreamDecision> {
  if (!guard) {
    return { allowed: false, status: "missing_guard", reason: "downstream guard is not configured" };
  }
  try {
    const decision = await guard(request);
    if (
      decision?.allowed === true &&
      (decision.status === "legacy" || decision.status === "passed")
    ) {
      return decision;
    }
    if (decision?.allowed === false && typeof decision.status === "string" && typeof decision.reason === "string") {
      return decision;
    }
    return { allowed: false, status: "invalid", reason: "downstream guard returned an invalid decision" };
  } catch {
    return { allowed: false, status: "guard_error", reason: "downstream guard failed" };
  }
}

/** A bare status cannot prove gate issuance, claim fencing, or mail settlement. */
export function decisionForTriageStatus(status: string | null | undefined, runId?: string): DownstreamDecision {
  return {
    allowed: false,
    status: status ?? "missing",
    reason: "triage status alone is not an authoritative gate attestation",
    ...(runId ? { runId } : {}),
  };
}

export type AuthoritativeTriageRun = {
  run_id: string;
  mode: "legacy" | "shadow" | "enforce";
  status: string;
  claim_owner: string | null;
  mail_attempt: number | null;
  gate_attestation_version: string | null;
};

function isCurrentAttestedPass(
  run: AuthoritativeTriageRun | null | undefined,
): run is AuthoritativeTriageRun & {
  mode: "enforce";
  status: "passed";
  claim_owner: string;
  mail_attempt: number;
  gate_attestation_version: typeof TRIAGE_GATE_ATTESTATION_VERSION;
} {
  return Boolean(
    run?.mode === "enforce" &&
      run.status === "passed" &&
      run.gate_attestation_version === TRIAGE_GATE_ATTESTATION_VERSION &&
      typeof run.claim_owner === "string" &&
      run.claim_owner.length > 0 &&
      Number.isSafeInteger(run.mail_attempt) &&
      (run.mail_attempt ?? 0) > 0,
  );
}

/**
 * Bind downstream authority to the mode selected for this exact email. Shadow
 * output is never authoritative; legacy compatibility requires a recorded
 * completed legacy run; enforcing cohorts require the gate-only passed state.
 */
export function decisionForAuthoritativeTriageRun(
  expectedMode: "legacy" | "shadow" | "enforce",
  run: AuthoritativeTriageRun | null | undefined,
): DownstreamDecision {
  if (expectedMode === "enforce") {
    return isCurrentAttestedPass(run)
      ? { allowed: true, status: "passed", runId: run.run_id }
      : {
          allowed: false,
          status: run?.status ?? "missing",
          reason: "enforcing cohorts require an enforce-mode passed triage run",
          ...(run?.run_id ? { runId: run.run_id } : {}),
        };
  }
  if (run?.mode === "legacy" && run.status === "completed") {
    return { allowed: true, status: "legacy", runId: run.run_id };
  }
  if (isCurrentAttestedPass(run)) {
    return { allowed: true, status: "passed", runId: run.run_id };
  }
  return {
    allowed: false,
    status: run?.status ?? "missing",
    reason: "no authoritative triage run is eligible for downstream actions",
    ...(run?.run_id ? { runId: run.run_id } : {}),
  };
}

export type ApprovalActionBinding = {
  requestId: string;
  actionId: string;
  channelId: string;
  threadTs: string;
  messageTs: string;
  allowedUserIds: ReadonlySet<string>;
  expiresAt: number;
};

export type ApprovalActionAttempt = {
  requestId: string;
  actionId: string;
  userId: string | undefined;
  channelId: string | undefined;
  threadTs: string | undefined;
  messageTs: string | undefined;
};

/** Exact-match every field that gives a Slack approval its meaning. */
export function isApprovalActionAuthorized(
  binding: ApprovalActionBinding,
  attempt: ApprovalActionAttempt,
  now = Date.now(),
): boolean {
  return Boolean(
    now < binding.expiresAt &&
      attempt.userId &&
      binding.allowedUserIds.has(attempt.userId) &&
      attempt.requestId === binding.requestId &&
      attempt.actionId === binding.actionId &&
      attempt.channelId === binding.channelId &&
      attempt.threadTs === binding.threadTs &&
      attempt.messageTs === binding.messageTs,
  );
}

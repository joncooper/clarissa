import { describe, expect, test } from "bun:test";
import {
  authorizeSlackActor,
  decisionForAuthoritativeTriageRun,
  decisionForTriageStatus,
  evaluateDownstreamGuard,
  isApprovalActionAuthorized,
  isAuthorizedSlackActor,
  parseSlackUserIds,
  type ApprovalActionAttempt,
  type ApprovalActionBinding,
  type DownstreamGuard,
} from "../src/authz";
import { TRIAGE_GATE_ATTESTATION_VERSION } from "../src/triage-gate";

describe("Slack actor authorization", () => {
  const allowed = new Set(["U123", "U456"]);

  test("parses comma- and whitespace-separated operator IDs", () => {
    expect([...parseSlackUserIds(" U123, U456\nU789 U123 ")]).toEqual(["U123", "U456", "U789"]);
    expect(parseSlackUserIds(undefined).size).toBe(0);
  });

  test("binds an authorized actor to channel and capability", () => {
    const actor = authorizeSlackActor({
      userId: "U123",
      channelId: "C1",
      expectedChannelId: "C1",
      allowedUserIds: allowed,
      capability: "research",
    });
    expect(actor).not.toBeNull();
    expect(isAuthorizedSlackActor(actor ?? undefined, "research", "C1")).toBe(true);
    expect(isAuthorizedSlackActor(actor ?? undefined, "feedback", "C1")).toBe(false);
    expect(isAuthorizedSlackActor(actor ?? undefined, "research", "C2")).toBe(false);
  });

  test("rejects unknown users, wrong channels, and missing identity", () => {
    const base = {
      expectedChannelId: "C1",
      allowedUserIds: allowed,
      capability: "feedback" as const,
    };
    expect(authorizeSlackActor({ ...base, userId: "U999", channelId: "C1" })).toBeNull();
    expect(authorizeSlackActor({ ...base, userId: "U123", channelId: "C2" })).toBeNull();
    expect(authorizeSlackActor({ ...base, userId: undefined, channelId: "C1" })).toBeNull();
  });
});

describe("downstream eligibility", () => {
  const request = { emailId: "e1", threadTs: "1.2", operation: "research" as const };

  test("denies when no explicit downstream guard is installed", async () => {
    expect(await evaluateDownstreamGuard(undefined, request)).toEqual({
      allowed: false,
      status: "missing_guard",
      reason: "downstream guard is not configured",
    });
  });

  test("a bare triage status never grants downstream authority", () => {
    for (const status of ["passed", "quarantined", "failed", "running", "shadow", null, undefined]) {
      expect(decisionForTriageStatus(status).allowed).toBe(false);
    }
  });

  test("guard errors and malformed allows fail closed", async () => {
    const broken: DownstreamGuard = () => {
      throw new Error("db unavailable");
    };
    expect(await evaluateDownstreamGuard(broken, request)).toMatchObject({
      allowed: false,
      status: "guard_error",
    });

    const malformed = (() => ({ allowed: true, status: "quarantined" })) as unknown as DownstreamGuard;
    expect(await evaluateDownstreamGuard(malformed, request)).toMatchObject({
      allowed: false,
      status: "invalid",
    });
  });

  test("binds compatibility and enforcement to an authoritative persisted run", () => {
    const proofless = { claim_owner: null, mail_attempt: null, gate_attestation_version: null } as const;
    const legacy = { run_id: "legacy-1", mode: "legacy", status: "completed", ...proofless } as const;
    const shadow = { run_id: "shadow-1", mode: "shadow", status: "completed", ...proofless } as const;
    const passed = {
      run_id: "enforce-1",
      mode: "enforce",
      status: "passed",
      claim_owner: "worker-1",
      mail_attempt: 1,
      gate_attestation_version: TRIAGE_GATE_ATTESTATION_VERSION,
    } as const;
    const unattestedEnforcePass = {
      run_id: "unattested-enforce",
      mode: "enforce",
      status: "passed",
      ...proofless,
    } as const;
    const migratedLegacyPass = { run_id: "legacy-passed", mode: "legacy", status: "passed", ...proofless } as const;

    expect(decisionForAuthoritativeTriageRun("legacy", legacy)).toEqual({
      allowed: true,
      status: "legacy",
      runId: "legacy-1",
    });
    expect(decisionForAuthoritativeTriageRun("shadow", legacy).allowed).toBe(true);
    expect(decisionForAuthoritativeTriageRun("shadow", shadow).allowed).toBe(false);
    expect(decisionForAuthoritativeTriageRun("enforce", legacy).allowed).toBe(false);
    expect(decisionForAuthoritativeTriageRun("enforce", passed)).toEqual({
      allowed: true,
      status: "passed",
      runId: "enforce-1",
    });
    expect(decisionForAuthoritativeTriageRun("enforce", unattestedEnforcePass).allowed).toBe(false);
    expect(decisionForAuthoritativeTriageRun("legacy", unattestedEnforcePass).allowed).toBe(false);
    expect(decisionForAuthoritativeTriageRun("enforce", migratedLegacyPass).allowed).toBe(false);
    expect(decisionForAuthoritativeTriageRun("legacy", migratedLegacyPass).allowed).toBe(false);
    expect(decisionForAuthoritativeTriageRun("legacy", null).allowed).toBe(false);
  });
});

describe("Slack approval binding", () => {
  const now = 1_000;
  const binding: ApprovalActionBinding = {
    requestId: "request-1",
    actionId: "tool_allow",
    channelId: "C1",
    threadTs: "100.1",
    messageTs: "100.2",
    allowedUserIds: new Set(["U123"]),
    expiresAt: now + 500,
  };
  const attempt: ApprovalActionAttempt = {
    requestId: "request-1",
    actionId: "tool_allow",
    userId: "U123",
    channelId: "C1",
    threadTs: "100.1",
    messageTs: "100.2",
  };

  test("accepts only an exact, unexpired match", () => {
    expect(isApprovalActionAuthorized(binding, attempt, now)).toBe(true);
    expect(isApprovalActionAuthorized(binding, attempt, binding.expiresAt)).toBe(false);
  });

  test("rejects replay or copied buttons in a different context", () => {
    for (const changed of [
      { userId: "U999" },
      { channelId: "C2" },
      { threadTs: "other" },
      { messageTs: "other" },
      { requestId: "other" },
      { actionId: "tool_deny" },
    ]) {
      expect(isApprovalActionAuthorized(binding, { ...attempt, ...changed }, now)).toBe(false);
    }
  });
});

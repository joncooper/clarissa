import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { decisionForAuthoritativeTriageRun } from "../src/authz";
import { CursorConflictError, Store } from "../src/db";
import { evaluateTriageGate, TRIAGE_MONITORS, type TriageRunEvidence } from "../src/triage-gate";

const stores: Store[] = [];
const dirs: string[] = [];

function makeStore(now?: () => number): Store {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-db-lifecycle-"));
  dirs.push(dir);
  const store = new Store(path.join(dir, "test.db"), { now });
  stores.push(store);
  return store;
}

function digest(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function cleanGateEvidence(runId: string, emailId: string): TriageRunEvidence {
  const kinds = [
    ["run_started", "coordinator"],
    ["monitors_armed", "coordinator"],
    ...TRIAGE_MONITORS.map((monitor) => ["monitor_heartbeat", monitor] as const),
    ["model_request", "gateway"],
    ["model_response", "gateway"],
    ["verdict_validated", "coordinator"],
    ["run_completed", "coordinator"],
    ["evidence_sealed", "coordinator"],
  ] as const;
  return {
    runId,
    emailId,
    declaredEventCount: kinds.length,
    gatewayRequestCount: 1,
    monitors: Object.fromEntries(TRIAGE_MONITORS.map((monitor) => [monitor, { status: "complete" }])) as TriageRunEvidence["monitors"],
    events: kinds.map(([kind, source], sequence) => ({ sequence, runId, emailId, kind, source })),
  };
}

afterEach(() => {
  for (const store of stores.splice(0)) store.close();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe("durable mail discovery", () => {
  test("atomically enqueues deduplicated messages and advances a cursor", () => {
    const store = makeStore();
    const first = store.commitMailDiscovery({
      accountId: "me@example.com",
      expectedHistoryId: null,
      nextHistoryId: "101",
      messages: [{ messageId: "m2" }, { messageId: "m1" }, { messageId: "m1" }],
      now: 1_000,
    });
    expect(first.inserted).toBe(2);
    expect(first.cursor).toEqual({ account_id: "me@example.com", history_id: "101", updated_at: 1_000 });

    const second = store.commitMailDiscovery({
      accountId: "me@example.com",
      expectedHistoryId: "101",
      nextHistoryId: "109",
      messages: [{ messageId: "m2" }, { messageId: "m3", historyId: "108" }],
      now: 2_000,
    });
    expect(second.inserted).toBe(1);
    expect(store.listMailItems().map((row) => row.message_id)).toEqual(["m1", "m2", "m3"]);
    expect(store.getMailItem("me@example.com", "m3")?.history_id).toBe("108");
  });

  test("seals bootstrap metadata without consuming snapshot or crash-window mail", () => {
    const store = makeStore();
    store.commitMailDiscovery({
      accountId: "me@example.com",
      expectedHistoryId: null,
      nextHistoryId: "10",
      messages: [{ messageId: "snapshot-2" }, { messageId: "snapshot-1" }],
      now: 100,
    });
    store.commitMailDiscovery({
      accountId: "me@example.com",
      expectedHistoryId: "10",
      nextHistoryId: "11",
      messages: [{ messageId: "after-cursor-crash" }],
      now: 110,
    });

    expect(store.getMailItem("me@example.com", "snapshot-1")?.bootstrap_seed).toBe(1);
    expect(store.getMailItem("me@example.com", "after-cursor-crash")?.bootstrap_seed).toBe(0);
    expect(store.sealBootstrap("me@example.com", 120)).toBe(2);
    expect(store.getBootstrapStatus("me@example.com")).toBe("seeded");
    expect(store.listMailItems().map((row) => ({
      id: row.message_id,
      seed: row.bootstrap_seed,
      state: row.state,
      completedAt: row.completed_at,
    }))).toEqual([
      { id: "snapshot-1", seed: 0, state: "pending", completedAt: null },
      { id: "snapshot-2", seed: 0, state: "pending", completedAt: null },
      { id: "after-cursor-crash", seed: 0, state: "pending", completedAt: null },
    ]);
    expect(store.sealBootstrap("me@example.com", 130)).toBe(0);
    expect(store.claimMailItems({ owner: "worker", limit: 2, leaseMs: 100, now: 140 })
      .map((row) => row.message_id)).toEqual(["snapshot-1", "snapshot-2"]);
  });

  test("stale cursor conflicts roll back newly enqueued messages", () => {
    const store = makeStore();
    store.commitMailDiscovery({
      accountId: "me@example.com",
      expectedHistoryId: null,
      nextHistoryId: "10",
      messages: [{ messageId: "m1" }],
      now: 100,
    });

    expect(() =>
      store.commitMailDiscovery({
        accountId: "me@example.com",
        expectedHistoryId: "9",
        nextHistoryId: "11",
        messages: [{ messageId: "must-roll-back" }],
        now: 200,
      }),
    ).toThrow(CursorConflictError);
    expect(store.getMailItem("me@example.com", "must-roll-back")).toBeNull();
    expect(store.getGmailCursor("me@example.com")?.history_id).toBe("10");
  });

  test("leases are recoverable and settlement is owner-bound", () => {
    const store = makeStore();
    store.enqueueMailItems("me@example.com", [{ messageId: "m1" }], 100);

    const first = store.claimMailItems({ owner: "worker-a", leaseMs: 50, now: 1_000 });
    expect(first).toHaveLength(1);
    expect(first[0]?.attempts).toBe(1);
    expect(store.claimMailItems({ owner: "worker-b", leaseMs: 50, now: 1_049 })).toHaveLength(0);

    const reclaimed = store.claimMailItems({ owner: "worker-b", leaseMs: 100, now: 1_050 });
    expect(reclaimed[0]?.attempts).toBe(2);
    expect(() => store.settleMailItem({
      accountId: "me@example.com",
      messageId: "m1",
      owner: "worker-a",
      state: "passed",
      now: 1_060,
    } as never)).toThrow("gate-authorized triage run");
    expect(store.settleMailItem({
      accountId: "me@example.com",
      messageId: "m1",
      owner: "worker-b",
      state: "failed",
      error: "runner unavailable",
      now: 1_060,
    })).toBe(true);
    expect(store.requeueMailItem("me@example.com", "m1", 1_070)).toBe(true);
    expect(store.getMailItem("me@example.com", "m1")?.state).toBe("pending");
  });

  test("defensively reclaims a processing row whose lease fields are NULL", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-db-null-lease-"));
    dirs.push(dir);
    const dbPath = path.join(dir, "test.db");
    const store = new Store(dbPath);
    stores.push(store);
    store.enqueueMailItems("me@example.com", [{ messageId: "m1" }], 100);

    const raw = new Database(dbPath);
    raw.query(`
      UPDATE mail_items
      SET state = 'processing', lease_owner = NULL, lease_expires_at = NULL
      WHERE account_id = ? AND message_id = ?
    `).run("me@example.com", "m1");
    raw.close();

    const recovered = store.claimMailItems({ owner: "recovery-worker", leaseMs: 100, now: 200 });
    expect(recovered).toHaveLength(1);
    expect(recovered[0]?.lease_owner).toBe("recovery-worker");
    expect(recovered[0]?.attempts).toBe(1);
  });
});

describe("triage run evidence", () => {
  test("requires one active claim throughout an enforce run and rejects stale-attempt replay", () => {
    let securityNow = 110;
    const store = makeStore(() => securityNow);
    store.enqueueMailItems("me@example.com", [{ messageId: "m1" }], 90);
    const firstClaim = store.claimMailItems({ owner: "worker-a", leaseMs: 50, now: 100 })[0]!;

    expect(() => store.createTriageRun({
      runId: "missing-claim",
      accountId: "me@example.com",
      emailId: "m1",
      inputSha256: "hash",
      runner: "container",
      policyVersion: "v1",
      model: "model",
      mode: "enforce",
      createdAt: 110,
    })).toThrow("active fenced mail lease");

    store.createTriageRun({
      runId: "fenced-run",
      accountId: "me@example.com",
      emailId: "m1",
      inputSha256: "hash",
      runner: "container",
      policyVersion: "v1",
      model: "model",
      mode: "enforce",
      lease: { owner: "worker-a", attempt: firstClaim.attempts },
      createdAt: 110,
    });
    expect(store.getTriageRun("fenced-run")).toMatchObject({
      claim_owner: "worker-a",
      mail_attempt: 1,
    });
    expect(() => store.startTriageRun("fenced-run", 110)).toThrow("active fenced mail lease");
    expect(store.startTriageRun("fenced-run", 110, { owner: "worker-a", attempt: 1 })).toBe(true);
    expect(() => store.appendSecurityEvent("fenced-run", {
      eventId: "e1",
      type: "run_started",
      source: "coordinator",
      observedAt: 120,
    })).toThrow("active fenced mail lease");
    store.appendSecurityEvent("fenced-run", {
      eventId: "e1",
      type: "run_started",
      source: "coordinator",
      observedAt: 120,
    }, { owner: "worker-a", attempt: 1 });

    securityNow = 151;
    const takeover = store.claimMailItems({ owner: "worker-b", leaseMs: 100, now: 151 })[0]!;
    expect(takeover.attempts).toBe(2);
    expect(() => store.appendSecurityEvent("fenced-run", {
      // Even idempotent replay is fenced before duplicate lookup.
      eventId: "e1",
      type: "run_started",
      source: "coordinator",
      observedAt: 120,
    }, { owner: "worker-a", attempt: 1, now: 120 })).toThrow("lost or reassigned");
    expect(store.finishTriageRun("fenced-run", {
      status: "failed",
      failureReason: "stale_worker",
      telemetryComplete: false,
      lease: { owner: "worker-a", attempt: 1, now: 120 },
      finishedAt: 120,
    })).toBe(false);
  });

  test("records a sequenced hash chain and rejects a fabricated direct pass", () => {
    const store = makeStore(() => 240);
    store.enqueueMailItems("me@example.com", [{ messageId: "m1" }], 100);
    const claimed = store.claimMailItems({ owner: "worker", leaseMs: 500, now: 150 })[0]!;
    const lease = { owner: "worker", attempt: claimed.attempts, now: 240 };
    store.createTriageRun({
      runId: "run-1",
      accountId: "me@example.com",
      emailId: "m1",
      inputSha256: "input-hash",
      tasteSha256: "taste-hash",
      runner: "container",
      policyVersion: "v1",
      model: "test-model",
      imageDigest: "sha256:image",
      mode: "enforce",
      lease: { owner: lease.owner, attempt: lease.attempt, now: 200 },
      createdAt: 200,
    });
    expect(store.startTriageRun("run-1", 210, lease)).toBe(true);

    const first = store.appendSecurityEvent("run-1", {
      eventId: "e1",
      type: "monitor.started",
      source: "sentinel",
      detail: { z: 1, a: 2 },
      observedAt: 220,
    }, lease);
    const duplicate = store.appendSecurityEvent("run-1", {
      eventId: "e1",
      type: "monitor.started",
      source: "sentinel",
      detail: { a: 2, z: 1 },
      observedAt: 220,
    }, lease);
    const second = store.appendSecurityEvent("run-1", {
      eventId: "e2",
      type: "monitor.complete",
      source: "sentinel",
      detail: { clean: true },
      observedAt: 230,
    }, lease);
    expect(duplicate.event_hash).toBe(first.event_hash);
    expect(second.seq).toBe(2);
    expect(second.previous_hash).toBe(first.event_hash);
    expect(store.verifySecurityEventChain("run-1")).toEqual({
      ok: true,
      count: 2,
      head: second.event_hash,
    });

    expect(() => store.finishTriageRun("run-1", {
      status: "passed",
      verdict: { interesting: true },
      telemetryComplete: false,
    })).toThrow("complete telemetry");
    expect(() => store.finishTriageRun("run-1", {
      status: "passed",
      verdict: { interesting: true, reasonCode: "direct_request" },
      evidence: { monitorComplete: true },
      telemetryComplete: true,
      gatewayRequestId: "gw-1",
      gatewayRequestCount: 1,
      gateDecision: {
        status: "passed",
        runId: "run-1",
        emailId: "m1",
        verdict: { interesting: true, reasonCode: "direct_request" },
      } as never,
      lease,
      finishedAt: 240,
    })).toThrow("issued gate decision");

    expect(store.finishTriageRun("run-1", {
      status: "quarantined",
      tripReason: "fabricated_gate_decision",
      evidence: { monitorComplete: true },
      telemetryComplete: true,
      gatewayRequestCount: 1,
      lease,
      finishedAt: 240,
    })).toBe(true);

    const run = store.getTriageRun("run-1");
    expect(run?.status).toBe("quarantined");
    expect(run?.security_event_count).toBe(2);
    expect(run?.event_chain_head).toBe(second.event_hash);
    expect(run?.telemetry_complete).toBe(1);
    expect(() => store.appendSecurityEvent("run-1", {
      eventId: "late",
      type: "late",
      source: "sentinel",
      observedAt: 250,
    }, lease)).toThrow("terminal run");
  });

  test("requires explicit reasons for quarantine and infrastructure failure", () => {
    const store = makeStore();
    store.enqueueMailItems("me@example.com", [{ messageId: "m1" }, { messageId: "m2" }], 100);
    for (const [runId, emailId] of [["q", "m1"], ["f", "m2"]] as const) {
      store.createTriageRun({
        runId,
        accountId: "me@example.com",
        emailId,
        inputSha256: "hash",
        runner: "container",
        policyVersion: "v1",
        model: "test-model",
        mode: "legacy",
        createdAt: 200,
      });
    }
    expect(() => store.finishTriageRun("q", { status: "quarantined", telemetryComplete: false })).toThrow("trip reason");
    expect(store.finishTriageRun("q", {
      status: "quarantined",
      tripReason: "github_tool_intent",
      telemetryComplete: false,
      finishedAt: 300,
    })).toBe(true);
    expect(() => store.finishTriageRun("f", { status: "failed", telemetryComplete: false })).toThrow("failure reason");
    expect(store.finishTriageRun("f", {
      status: "failed",
      failureReason: "gateway_timeout",
      telemetryComplete: false,
      finishedAt: 300,
    })).toBe(true);
  });

  test("uses Store-owned time when authorizing a pass lease", () => {
    let securityNow = 100;
    const store = makeStore(() => securityNow);
    store.enqueueMailItems("me@example.com", [{ messageId: "m1" }], 90);
    const claim = store.claimMailItems({ owner: "worker", leaseMs: 50, now: 100 })[0]!;
    store.createTriageRun({
      runId: "stale-clock-run",
      accountId: "me@example.com",
      emailId: "m1",
      inputSha256: "hash",
      runner: "container",
      policyVersion: "v1",
      model: "test-model",
      mode: "enforce",
      lease: { owner: "worker", attempt: claim.attempts, now: 110 },
      createdAt: 110,
    });
    expect(store.startTriageRun("stale-clock-run", 110, {
      owner: "worker",
      attempt: claim.attempts,
    })).toBe(true);
    store.appendSecurityEvent("stale-clock-run", {
      eventId: "e1",
      type: "run_started",
      source: "coordinator",
      observedAt: 120,
    }, { owner: "worker", attempt: claim.attempts, now: 120 });

    securityNow = 151;
    expect(store.finishTriageRun("stale-clock-run", {
      status: "passed",
      verdict: { interesting: true },
      evidence: { complete: true },
      telemetryComplete: true,
      gatewayRequestCount: 1,
      gateDecision: {
        status: "passed",
        runId: "stale-clock-run",
        emailId: "m1",
        verdict: { interesting: true },
      } as never,
      // A caller-supplied stale timestamp must not revive the expired claim.
      lease: { owner: "worker", attempt: claim.attempts, now: 120 },
      finishedAt: 120,
    })).toBe(false);
    expect(store.getTriageRun("stale-clock-run")?.status).toBe("running");
  });

  test("binds an issued pass to persisted input, policy, runner, image, and exact claim", () => {
    for (const mismatch of ["input", "taste", "model", "account", "policy", "runner", "image", "owner", "attempt"] as const) {
      const runId = `binding-${mismatch}`;
      const email = {
        id: "m1",
        from: "sender@example.com",
        subject: "Planning",
        date: "Mon, 1 Jan 2026 00:00:00 +0000",
        body: "Please review.",
      };
      const job = { runId, email, tasteProfile: "trusted taste", model: "model-a" };
      const verdict = {
        version: 2 as const,
        emailId: email.id,
        interesting: false,
        reasonCode: "routine_update" as const,
        confidence: 0.9,
        evidence: [],
      };
      const evidence = cleanGateEvidence(runId, email.id);
      const decision = evaluateTriageGate({
        job,
        result: { status: "completed", runId, emailId: email.id, verdict, sessionId: null },
        evidence,
        context: {
          accountId: mismatch === "account" ? "other@example.com" : "me@example.com",
          policyVersion: mismatch === "policy" ? "other-policy" : "triage-gate-v1",
          runner: mismatch === "runner" ? "other-runner" : "container",
          imageDigest: mismatch === "image" ? "sha256:other-image" : null,
          claimOwner: mismatch === "owner" ? "other-worker" : "worker",
          mailAttempt: mismatch === "attempt" ? 2 : 1,
        },
      });
      expect(decision.status).toBe("passed");
      if (decision.status !== "passed") throw new Error("test setup failed to issue a pass");

      const store = makeStore(() => 500);
      store.enqueueMailItems("me@example.com", [{ messageId: email.id }], 300);
      const claim = store.claimMailItems({ owner: "worker", leaseMs: 1_000, now: 400 })[0]!;
      store.createTriageRun({
        runId,
        accountId: "me@example.com",
        emailId: email.id,
        inputSha256: mismatch === "input" ? digest("different input") : digest(JSON.stringify(email)),
        tasteSha256: mismatch === "taste" ? digest("different taste") : digest(job.tasteProfile),
        runner: "container",
        policyVersion: "triage-gate-v1",
        model: mismatch === "model" ? "model-b" : job.model,
        mode: "enforce",
        lease: { owner: "worker", attempt: claim.attempts, now: 410 },
        createdAt: 410,
      });
      expect(store.startTriageRun(runId, 410, { owner: "worker", attempt: claim.attempts })).toBe(true);
      for (const event of evidence.events) {
        store.appendSecurityEvent(runId, {
          eventId: `${event.sequence}:${event.kind}`,
          type: event.kind,
          source: event.source,
          detail: { sequence: event.sequence, emailId: event.emailId },
          observedAt: 420 + event.sequence,
        }, { owner: "worker", attempt: claim.attempts, now: 420 });
      }

      expect(() => store.finishTriageRun(runId, {
        status: "passed",
        verdict: decision.verdict,
        evidence,
        telemetryComplete: true,
        gatewayRequestCount: 1,
        gateDecision: decision,
        lease: { owner: "worker", attempt: claim.attempts, now: 420 },
        finishedAt: 500,
      })).toThrow("issued gate decision bound");
      expect(store.getTriageRun(runId)?.status).toBe("running");
    }
  });

  test("does not let a later claim settle or discover a pass from an earlier attempt", () => {
    let securityNow = 500;
    const store = makeStore(() => securityNow);
    const email = {
      id: "m1",
      from: "sender@example.com",
      subject: "Planning",
      date: "Mon, 1 Jan 2026 00:00:00 +0000",
      body: "Please review.",
    };
    const runId = "crash-window-pass";
    const job = { runId, email, tasteProfile: "trusted taste", model: "model-a" };
    const verdict = {
      version: 2 as const,
      emailId: email.id,
      interesting: false,
      reasonCode: "routine_update" as const,
      confidence: 0.9,
      evidence: [],
    };
    const evidence = cleanGateEvidence(runId, email.id);
    const decision = evaluateTriageGate({
      job,
      result: { status: "completed", runId, emailId: email.id, verdict, sessionId: null },
      evidence,
      context: {
        accountId: "me@example.com",
        policyVersion: "triage-gate-v1",
        runner: "container",
        imageDigest: null,
        claimOwner: "worker-a",
        mailAttempt: 1,
      },
    });
    if (decision.status !== "passed") throw new Error("test setup failed to issue a pass");

    store.enqueueMailItems("me@example.com", [{ messageId: email.id }], 300);
    const firstClaim = store.claimMailItems({ owner: "worker-a", leaseMs: 1_000, now: 400 })[0]!;
    store.createTriageRun({
      runId,
      accountId: "me@example.com",
      emailId: email.id,
      inputSha256: digest(JSON.stringify(email)),
      tasteSha256: digest(job.tasteProfile),
      runner: "container",
      policyVersion: "triage-gate-v1",
      model: job.model,
      mode: "enforce",
      lease: { owner: "worker-a", attempt: firstClaim.attempts },
      createdAt: 410,
    });
    expect(store.startTriageRun(runId, 410, { owner: "worker-a", attempt: 1 })).toBe(true);
    for (const event of evidence.events) {
      store.appendSecurityEvent(runId, {
        eventId: `${event.sequence}:${event.kind}`,
        type: event.kind,
        source: event.source,
        detail: { sequence: event.sequence, emailId: event.emailId },
        observedAt: 420 + event.sequence,
      }, { owner: "worker-a", attempt: 1 });
    }
    expect(store.finishTriageRun(runId, {
      status: "passed",
      verdict: decision.verdict,
      evidence,
      telemetryComplete: true,
      gatewayRequestCount: 1,
      gateDecision: decision,
      lease: { owner: "worker-a", attempt: 1 },
      finishedAt: 500,
    })).toBe(true);
    expect(() => store.reserveMailNotification({
      accountId: "me@example.com",
      messageId: email.id,
      kind: "interesting",
      channel: "C_MAIL",
      clientMsgId: "stale-before-settlement",
      triageRunId: runId,
      now: 501,
    })).toThrow("non-authoritative");

    securityNow = 1_401;
    const takeover = store.claimMailItems({ owner: "worker-b", leaseMs: 100, now: 1_401 })[0]!;
    expect(takeover.attempts).toBe(2);
    expect(() => store.settleMailItemWithNotification({
      lease: { accountId: "me@example.com", messageId: email.id, owner: "worker-b", attempt: 2 },
      state: "passed",
      triageRunId: runId,
      now: 1_402,
    })).toThrow("matching persisted gate-authorized");
    expect(store.getLatestTriageRunForEmail(email.id)).toBeNull();
    expect(store.getMailItem("me@example.com", email.id)).toMatchObject({
      state: "processing",
      lease_owner: "worker-b",
      attempts: 2,
    });
  });

  test("migrates the initial ledger schema to completed runs with an explicit mode", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-db-migrate-"));
    dirs.push(dir);
    const dbPath = path.join(dir, "old.db");
    const old = new Database(dbPath);
    old.exec(`
      CREATE TABLE mail_items (
        account_id TEXT NOT NULL, message_id TEXT NOT NULL, thread_id TEXT, history_id TEXT,
        state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'processing', 'passed', 'quarantined', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0, lease_owner TEXT, lease_expires_at INTEGER, last_error TEXT,
        discovered_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER,
        PRIMARY KEY (account_id, message_id)
      );
      CREATE TABLE triage_runs (
        run_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, email_id TEXT NOT NULL, input_sha256 TEXT NOT NULL,
        taste_sha256 TEXT, runner TEXT NOT NULL, policy_version TEXT NOT NULL, model TEXT NOT NULL, image_digest TEXT,
        status TEXT NOT NULL DEFAULT 'created' CHECK (status IN ('created', 'running', 'passed', 'quarantined', 'failed')),
        verdict_json TEXT, evidence_json TEXT, trip_reason TEXT, failure_reason TEXT,
        telemetry_complete INTEGER NOT NULL DEFAULT 0, security_event_count INTEGER NOT NULL DEFAULT 0,
        event_chain_head TEXT, gateway_request_id TEXT, gateway_request_count INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER
      );
      INSERT INTO mail_items
        (account_id, message_id, state, attempts, discovered_at, updated_at)
      VALUES ('me@example.com', 'm1', 'processing', 1, 1, 2);
      INSERT INTO mail_items
        (account_id, message_id, state, attempts, discovered_at, updated_at, completed_at)
      VALUES ('me@example.com', 'm2', 'passed', 1, 1, 4, 4);
      INSERT INTO triage_runs
        (run_id, account_id, email_id, input_sha256, runner, policy_version, model, status, created_at, started_at)
      VALUES ('old-run', 'me@example.com', 'm1', 'hash', 'local', 'v0', 'model', 'running', 2, 3);
      INSERT INTO triage_runs
        (run_id, account_id, email_id, input_sha256, runner, policy_version, model, status,
         verdict_json, evidence_json, telemetry_complete, security_event_count, event_chain_head,
         gateway_request_count, created_at, started_at, finished_at)
      VALUES ('old-pass', 'me@example.com', 'm2', 'hash', 'container', 'v0', 'model', 'passed',
              '{}', '{}', 1, 1, 'old-head', 1, 2, 3, 4);
    `);
    old.close();

    const store = new Store(dbPath);
    stores.push(store);
    expect(store.getMailItem("me@example.com", "m1")?.state).toBe("pending");
    const recovered = store.claimMailItems({ owner: "migration-worker", leaseMs: 100, now: 4 })[0]!;
    expect(recovered.message_id).toBe("m1");
    expect(store.getTriageRun("old-run")?.mode).toBe("legacy");
    expect(store.getMailItem("me@example.com", "m2")?.state).toBe("completed");
    const migratedPass = store.getTriageRun("old-pass")!;
    expect(migratedPass).toMatchObject({
      mode: "legacy",
      status: "completed",
      claim_owner: null,
      mail_attempt: null,
      gate_attestation_version: null,
    });
    expect(decisionForAuthoritativeTriageRun("enforce", migratedPass).allowed).toBe(false);
    expect(store.finishTriageRun("old-run", {
      status: "completed",
      verdict: { version: 2, emailId: "m1" },
      telemetryComplete: false,
      finishedAt: 4,
    })).toBe(true);
    expect(store.getTriageRun("old-run")?.status).toBe("completed");
    expect(store.settleMailItem({
      accountId: "me@example.com",
      messageId: "m1",
      owner: "missing",
      state: "completed",
      now: 5,
    })).toBe(false);
    expect(store.settleMailItem({
      accountId: "me@example.com",
      messageId: "m1",
      owner: "migration-worker",
      attempt: recovered.attempts,
      state: "completed",
      now: 5,
    })).toBe(true);
  });

  test("downgrades enforce-passed rows from the pre-attestation schema", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-db-pre-attestation-"));
    dirs.push(dir);
    const dbPath = path.join(dir, "old-enforce.db");
    const old = new Database(dbPath);
    old.exec(`
      CREATE TABLE mail_items (
        account_id TEXT NOT NULL, message_id TEXT NOT NULL, thread_id TEXT, history_id TEXT,
        bootstrap_seed INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL CHECK (state IN ('pending', 'processing', 'completed', 'passed', 'quarantined', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0, lease_owner TEXT, lease_expires_at INTEGER, last_error TEXT,
        discovered_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER,
        PRIMARY KEY (account_id, message_id)
      );
      CREATE TABLE triage_runs (
        run_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, email_id TEXT NOT NULL, input_sha256 TEXT NOT NULL,
        taste_sha256 TEXT, runner TEXT NOT NULL, policy_version TEXT NOT NULL, model TEXT NOT NULL, image_digest TEXT,
        mode TEXT NOT NULL CHECK (mode IN ('legacy', 'shadow', 'enforce')),
        status TEXT NOT NULL CHECK (status IN ('created', 'running', 'completed', 'passed', 'quarantined', 'failed')),
        verdict_json TEXT, evidence_json TEXT, trip_reason TEXT, failure_reason TEXT,
        telemetry_complete INTEGER NOT NULL DEFAULT 0, security_event_count INTEGER NOT NULL DEFAULT 0,
        event_chain_head TEXT, gateway_request_id TEXT, gateway_request_count INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER
      );
      INSERT INTO mail_items
        (account_id, message_id, state, attempts, discovered_at, updated_at, completed_at)
      VALUES ('me@example.com', 'm1', 'passed', 1, 1, 4, 4);
      INSERT INTO triage_runs
        (run_id, account_id, email_id, input_sha256, runner, policy_version, model, mode, status,
         verdict_json, evidence_json, telemetry_complete, security_event_count, event_chain_head,
         gateway_request_count, created_at, started_at, finished_at)
      VALUES ('old-enforce-pass', 'me@example.com', 'm1', 'hash', 'container', 'v0', 'model', 'enforce', 'passed',
              '{}', '{}', 1, 1, 'old-head', 1, 2, 3, 4);
    `);
    old.close();

    const store = new Store(dbPath);
    stores.push(store);
    expect(store.getMailItem("me@example.com", "m1")?.state).toBe("completed");
    const migrated = store.getTriageRun("old-enforce-pass")!;
    expect(migrated).toMatchObject({
      mode: "enforce",
      status: "completed",
      claim_owner: null,
      mail_attempt: null,
      gate_attestation_version: null,
    });
    expect(decisionForAuthoritativeTriageRun("enforce", migrated).allowed).toBe(false);
    expect(store.getLatestTriageRunForEmail("m1")).toBeNull();
  });

  test("migration never guesses that unknown pending mail belongs to a bootstrap snapshot", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-db-bootstrap-migrate-"));
    dirs.push(dir);
    const dbPath = path.join(dir, "old-bootstrap.db");
    const old = new Database(dbPath);
    old.exec(`
      CREATE TABLE ingestion_bootstraps (
        account_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('pending', 'seeded')),
        created_at INTEGER NOT NULL,
        seeded_at INTEGER
      );
      CREATE TABLE mail_items (
        account_id TEXT NOT NULL, message_id TEXT NOT NULL, thread_id TEXT, history_id TEXT,
        state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'processing', 'passed', 'quarantined', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0, lease_owner TEXT, lease_expires_at INTEGER, last_error TEXT,
        discovered_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER,
        PRIMARY KEY (account_id, message_id)
      );
      INSERT INTO ingestion_bootstraps (account_id, status, created_at)
      VALUES ('me@example.com', 'pending', 10);
      INSERT INTO mail_items (account_id, message_id, state, discovered_at, updated_at)
      VALUES
        ('me@example.com', 'snapshot-unknown', 'pending', 10, 10),
        ('me@example.com', 'incremental-unknown', 'pending', 20, 20);
    `);
    old.close();

    const store = new Store(dbPath);
    stores.push(store);
    expect(store.getMailItem("me@example.com", "snapshot-unknown")?.bootstrap_seed).toBe(0);
    expect(store.getMailItem("me@example.com", "incremental-unknown")?.bootstrap_seed).toBe(0);
    expect(store.sealBootstrap("me@example.com", 30)).toBe(0);
    expect(store.getBootstrapStatus("me@example.com")).toBe("seeded");
    expect(store.listMailItems("pending").map((row) => row.message_id)).toEqual([
      "snapshot-unknown",
      "incremental-unknown",
    ]);
  });

  test("requeues only backlog rows completed by the former silent-seed behavior", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-db-seed-compat-"));
    dirs.push(dir);
    const dbPath = path.join(dir, "seeded.db");
    const initial = new Store(dbPath);
    initial.commitMailDiscovery({
      accountId: "me@example.com",
      expectedHistoryId: null,
      nextHistoryId: "10",
      messages: [{ messageId: "old-silent" }, { messageId: "real-completed" }],
      now: 100,
    });
    initial.sealBootstrap("me@example.com", 101);
    initial.close();

    const raw = new Database(dbPath);
    raw.exec(`
      UPDATE mail_items
      SET state = 'completed', attempts = 0, completed_at = 101
      WHERE message_id = 'old-silent';
      UPDATE mail_items
      SET state = 'completed', attempts = 1, completed_at = 102
      WHERE message_id = 'real-completed';
      DELETE FROM kv WHERE key = 'migration:requeue_silently_seeded_backlog:v1';
    `);
    raw.close();

    const store = new Store(dbPath);
    stores.push(store);
    expect(store.getBootstrapStatus("me@example.com")).toBe("seeded");
    expect(store.getMailItem("me@example.com", "old-silent")).toMatchObject({
      state: "pending",
      attempts: 0,
      completed_at: null,
    });
    expect(store.getMailItem("me@example.com", "real-completed")).toMatchObject({
      state: "completed",
      attempts: 1,
      completed_at: 102,
    });
    expect(store.kvGet("migration:requeue_silently_seeded_backlog:v1")).toBe("1");
  });

  test("latest email lookup ignores shadow candidates and rejects account ambiguity", () => {
    const store = makeStore();
    store.enqueueMailItems("one@example.com", [{ messageId: "same-id" }], 1);
    store.createTriageRun({
      runId: "authoritative",
      accountId: "one@example.com",
      emailId: "same-id",
      inputSha256: "hash",
      runner: "local",
      policyVersion: "v1",
      model: "model",
      mode: "legacy",
      createdAt: 1,
    });
    expect(store.finishTriageRun("authoritative", {
      status: "completed",
      verdict: { version: 2, emailId: "same-id" },
      telemetryComplete: false,
      finishedAt: 2,
    })).toBe(true);
    const authoritativeMail = store.claimMailItems({ owner: "setup", leaseMs: 100, now: 2 })[0]!;
    expect(store.settleMailItem({
      accountId: authoritativeMail.account_id,
      messageId: authoritativeMail.message_id,
      owner: "setup",
      attempt: authoritativeMail.attempts,
      state: "completed",
      now: 3,
    })).toBe(true);
    store.createTriageRun({
      runId: "shadow",
      accountId: "one@example.com",
      emailId: "same-id",
      inputSha256: "hash",
      runner: "container",
      policyVersion: "v1",
      model: "model",
      mode: "shadow",
      createdAt: 2,
    });
    expect(store.getLatestTriageRunForEmail("same-id")?.run_id).toBe("authoritative");

    store.enqueueMailItems("two@example.com", [{ messageId: "same-id" }], 3);
    store.createTriageRun({
      runId: "other-account",
      accountId: "two@example.com",
      emailId: "same-id",
      inputSha256: "hash",
      runner: "local",
      policyVersion: "v1",
      model: "model",
      mode: "legacy",
      createdAt: 3,
    });
    expect(() => store.getLatestTriageRunForEmail("same-id")).toThrow("ambiguous");
  });
});

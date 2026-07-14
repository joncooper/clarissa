import { createHash } from "node:crypto";
import { Database } from "bun:sqlite";
import fs from "node:fs";
import path from "node:path";
import {
  TRIAGE_GATE_ATTESTATION_VERSION,
  verifyIssuedTriageGatePass,
  type IssuedTriageGatePass,
} from "./triage-gate";

export type ThreadRow = {
  thread_ts: string;
  email_id: string;
  session_id: string | null;
  triage_run_id: string | null;
  auto_approve: number;
  created_at: number;
};

export const MAIL_ITEM_STATES = ["pending", "processing", "completed", "passed", "quarantined", "failed"] as const;
export type MailItemState = (typeof MAIL_ITEM_STATES)[number];

export type MailItemRow = {
  account_id: string;
  message_id: string;
  thread_id: string | null;
  history_id: string | null;
  bootstrap_seed: number;
  state: MailItemState;
  attempts: number;
  lease_owner: string | null;
  lease_expires_at: number | null;
  last_error: string | null;
  discovered_at: number;
  updated_at: number;
  completed_at: number | null;
};

export type MailDiscovery = {
  messageId: string;
  threadId?: string | null;
  historyId?: string | null;
};

export type GmailCursorRow = {
  account_id: string;
  history_id: string;
  updated_at: number;
};

export const TRIAGE_RUN_STATUSES = ["created", "running", "completed", "passed", "quarantined", "failed"] as const;
export type TriageRunStatus = (typeof TRIAGE_RUN_STATUSES)[number];
export const TRIAGE_RUN_MODES = ["legacy", "shadow", "enforce"] as const;
export type TriageRunMode = (typeof TRIAGE_RUN_MODES)[number];

export type TriageRunRow = {
  run_id: string;
  account_id: string;
  email_id: string;
  input_sha256: string;
  taste_sha256: string | null;
  runner: string;
  policy_version: string;
  model: string;
  image_digest: string | null;
  mode: TriageRunMode;
  status: TriageRunStatus;
  claim_owner: string | null;
  mail_attempt: number | null;
  gate_attestation_version: string | null;
  verdict_json: string | null;
  evidence_json: string | null;
  trip_reason: string | null;
  failure_reason: string | null;
  telemetry_complete: number;
  security_event_count: number;
  event_chain_head: string | null;
  gateway_request_id: string | null;
  gateway_request_count: number;
  created_at: number;
  started_at: number | null;
  finished_at: number | null;
};

export type CreateTriageRun = {
  runId: string;
  accountId: string;
  emailId: string;
  inputSha256: string;
  tasteSha256?: string | null;
  runner: string;
  policyVersion: string;
  model: string;
  imageDigest?: string | null;
  mode: TriageRunMode;
  lease?: { owner: string; attempt: number; now?: number };
  createdAt?: number;
};

export type FinishTriageRun = {
  status: "completed" | "passed" | "quarantined" | "failed";
  verdict?: unknown;
  evidence?: unknown;
  tripReason?: string | null;
  failureReason?: string | null;
  telemetryComplete: boolean;
  gatewayRequestId?: string | null;
  gatewayRequestCount?: number;
  gateDecision?: IssuedTriageGatePass;
  lease?: { owner: string; attempt: number; now?: number };
  finishedAt?: number;
};

export type MailNotificationRow = {
  account_id: string;
  message_id: string;
  kind: string;
  channel: string;
  client_msg_id: string;
  triage_run_id: string | null;
  status: "reserved" | "sending" | "posted" | "failed";
  slack_ts: string | null;
  error: string | null;
  delivery_attempts: number;
  delivery_owner: string | null;
  delivery_lease_expires_at: number | null;
  next_attempt_at: number;
  created_at: number;
  updated_at: number;
};

export type SecurityEventRow = {
  run_id: string;
  event_id: string;
  seq: number;
  type: string;
  source: string;
  detail_json: string;
  observed_at: number;
  previous_hash: string | null;
  event_hash: string;
};

export type AppendSecurityEvent = {
  eventId: string;
  type: string;
  source: string;
  detail?: unknown;
  observedAt?: number;
};

export type MailLease = {
  accountId: string;
  messageId: string;
  owner: string;
  attempt: number;
};

export class CursorConflictError extends Error {
  constructor(accountId: string) {
    super(`Gmail cursor changed concurrently for account ${accountId}`);
    this.name = "CursorConflictError";
  }
}

export class Store {
  private db: Database;
  private readonly wallClock: () => number;
  private lastSecurityTime = Number.MIN_SAFE_INTEGER;

  constructor(dbPath: string, options: { now?: () => number } = {}) {
    this.wallClock = options.now ?? Date.now;
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new Database(dbPath);
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS seen (
        id TEXT PRIMARY KEY,
        seen_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS threads (
        thread_ts TEXT PRIMARY KEY,
        email_id TEXT NOT NULL,
        session_id TEXT,
        triage_run_id TEXT,
        auto_approve INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS kv (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS gmail_cursors (
        account_id TEXT PRIMARY KEY,
        history_id TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ingestion_bootstraps (
        account_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('pending', 'seeded')),
        created_at INTEGER NOT NULL,
        seeded_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS mail_items (
        account_id TEXT NOT NULL,
        message_id TEXT NOT NULL,
        thread_id TEXT,
        history_id TEXT,
        bootstrap_seed INTEGER NOT NULL DEFAULT 0 CHECK (bootstrap_seed IN (0, 1)),
        state TEXT NOT NULL DEFAULT 'pending'
          CHECK (state IN ('pending', 'processing', 'completed', 'passed', 'quarantined', 'failed')),
        attempts INTEGER NOT NULL DEFAULT 0,
        lease_owner TEXT,
        lease_expires_at INTEGER,
        last_error TEXT,
        discovered_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        completed_at INTEGER,
        PRIMARY KEY (account_id, message_id)
      );
      CREATE INDEX IF NOT EXISTS mail_items_claim_idx
        ON mail_items (state, lease_expires_at, discovered_at, message_id);
      CREATE TABLE IF NOT EXISTS triage_runs (
        run_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL,
        email_id TEXT NOT NULL,
        input_sha256 TEXT NOT NULL,
        taste_sha256 TEXT,
        runner TEXT NOT NULL,
        policy_version TEXT NOT NULL,
        model TEXT NOT NULL,
        image_digest TEXT,
        mode TEXT NOT NULL CHECK (mode IN ('legacy', 'shadow', 'enforce')),
        status TEXT NOT NULL DEFAULT 'created'
          CHECK (status IN ('created', 'running', 'completed', 'passed', 'quarantined', 'failed')),
        claim_owner TEXT,
        mail_attempt INTEGER CHECK (mail_attempt IS NULL OR mail_attempt > 0),
        gate_attestation_version TEXT,
        verdict_json TEXT,
        evidence_json TEXT,
        trip_reason TEXT,
        failure_reason TEXT,
        telemetry_complete INTEGER NOT NULL DEFAULT 0 CHECK (telemetry_complete IN (0, 1)),
        security_event_count INTEGER NOT NULL DEFAULT 0,
        event_chain_head TEXT,
        gateway_request_id TEXT,
        gateway_request_count INTEGER NOT NULL DEFAULT 0 CHECK (gateway_request_count >= 0),
        created_at INTEGER NOT NULL,
        started_at INTEGER,
        finished_at INTEGER,
        FOREIGN KEY (account_id, email_id) REFERENCES mail_items (account_id, message_id)
      );
      CREATE INDEX IF NOT EXISTS triage_runs_mail_idx
        ON triage_runs (account_id, email_id, created_at);
      CREATE TABLE IF NOT EXISTS security_events (
        run_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (seq > 0),
        type TEXT NOT NULL,
        source TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        observed_at INTEGER NOT NULL,
        previous_hash TEXT,
        event_hash TEXT NOT NULL,
        PRIMARY KEY (run_id, seq),
        UNIQUE (run_id, event_id),
        FOREIGN KEY (run_id) REFERENCES triage_runs (run_id)
      );
      CREATE TABLE IF NOT EXISTS mail_notifications (
        account_id TEXT NOT NULL,
        message_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        channel TEXT NOT NULL,
        client_msg_id TEXT NOT NULL UNIQUE,
        triage_run_id TEXT,
        status TEXT NOT NULL CHECK (status IN ('reserved', 'sending', 'posted', 'failed')),
        slack_ts TEXT,
        error TEXT,
        delivery_attempts INTEGER NOT NULL DEFAULT 0,
        delivery_owner TEXT,
        delivery_lease_expires_at INTEGER,
        next_attempt_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (account_id, message_id, kind),
        FOREIGN KEY (account_id, message_id) REFERENCES mail_items (account_id, message_id)
      );
    `);
    this.migrateThreadRunBinding();
    this.migrateLifecycleV2();
    this.migrateNotificationOutbox();
    this.migrateSilentlySeededBacklog();
    this.db.exec(`
      INSERT OR IGNORE INTO ingestion_bootstraps (account_id, status, created_at, seeded_at)
      SELECT account_id, 'seeded', updated_at, updated_at FROM gmail_cursors;
      CREATE TRIGGER IF NOT EXISTS security_events_require_active_run
      BEFORE INSERT ON security_events
      WHEN COALESCE((SELECT status FROM triage_runs WHERE run_id = NEW.run_id), '') NOT IN ('created', 'running')
      BEGIN
        SELECT RAISE(ABORT, 'security events require an active triage run');
      END;
      DROP TRIGGER IF EXISTS triage_runs_require_current_gate_attestation;
      CREATE TRIGGER triage_runs_require_current_gate_attestation
      BEFORE UPDATE OF status ON triage_runs
      WHEN NEW.status = 'passed' AND (
        NEW.mode != 'enforce'
        OR NEW.claim_owner IS NULL OR length(trim(NEW.claim_owner)) = 0
        OR NEW.mail_attempt IS NULL OR NEW.mail_attempt <= 0
        OR COALESCE(NEW.gate_attestation_version, '') != '${TRIAGE_GATE_ATTESTATION_VERSION}'
        OR NEW.verdict_json IS NULL OR NEW.evidence_json IS NULL
        OR NEW.telemetry_complete != 1 OR NEW.security_event_count <= 0
        OR NEW.event_chain_head IS NULL OR NEW.gateway_request_count != 1
        OR NEW.finished_at IS NULL
      )
      BEGIN
        SELECT RAISE(ABORT, 'passed triage runs require a current gate attestation');
      END;
      DROP TRIGGER IF EXISTS triage_runs_reject_unattested_pass_insert;
      CREATE TRIGGER triage_runs_reject_unattested_pass_insert
      BEFORE INSERT ON triage_runs
      WHEN NEW.status = 'passed'
      BEGIN
        SELECT RAISE(ABORT, 'passed triage runs must be issued by the gate transition');
      END;
    `);
  }

  private migrateThreadRunBinding(): void {
    const columns = this.db.query("PRAGMA table_info(threads)").all() as Array<{ name: string }>;
    if (!columns.some((column) => column.name === "triage_run_id")) {
      this.db.exec("ALTER TABLE threads ADD COLUMN triage_run_id TEXT;");
    }
  }

  /**
   * One-time compatibility repair for the earlier bootstrap behavior, which
   * marked an untouched initial snapshot completed. Those rows are uniquely
   * app-produced with zero attempts, no lease, no run, and a sealed account
   * marker. Requeue only that exact shape; real processed mail stays terminal.
   */
  private migrateSilentlySeededBacklog(): void {
    const migrationKey = "migration:requeue_silently_seeded_backlog:v1";
    const tx = this.db.transaction(() => {
      if (this.kvGet(migrationKey) !== null) return;
      const requeued = this.db
        .query(`
          UPDATE mail_items
          SET state = 'pending', completed_at = NULL, last_error = NULL
          WHERE state = 'completed' AND attempts = 0
            AND lease_owner IS NULL AND lease_expires_at IS NULL
            AND EXISTS (
              SELECT 1 FROM ingestion_bootstraps b
              WHERE b.account_id = mail_items.account_id AND b.status = 'seeded'
            )
            AND NOT EXISTS (
              SELECT 1 FROM triage_runs r
              WHERE r.account_id = mail_items.account_id AND r.email_id = mail_items.message_id
            )
        `)
        .run().changes;
      this.db
        .query("INSERT INTO kv (key, value) VALUES (?, ?)")
        .run(migrationKey, String(requeued));
    });
    tx.immediate();
  }

  /** Upgrade the short-lived initial ledger schema without dropping evidence. */
  private migrateLifecycleV2(): void {
    const tableSql = (name: string) =>
      (this.db.query("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?").get(name) as { sql: string } | null)?.sql ?? "";
    const mailColumns = this.db.query("PRAGMA table_info(mail_items)").all() as Array<{ name: string }>;
    const mailHasBootstrapSeed = mailColumns.some((column) => column.name === "bootstrap_seed");
    const mailNeedsRebuild = !tableSql("mail_items").includes("'completed'") || !mailHasBootstrapSeed;
    const runColumns = this.db.query("PRAGMA table_info(triage_runs)").all() as Array<{ name: string }>;
    const runHasMode = runColumns.some((column) => column.name === "mode");
    const runHasClaimOwner = runColumns.some((column) => column.name === "claim_owner");
    const runHasMailAttempt = runColumns.some((column) => column.name === "mail_attempt");
    const runHasAttestation = runColumns.some((column) => column.name === "gate_attestation_version");
    const runProofSchemaComplete = runHasMode && runHasClaimOwner && runHasMailAttempt && runHasAttestation;
    const runNeedsRebuild =
      !runHasMode ||
      !runHasClaimOwner ||
      !runHasMailAttempt ||
      !runHasAttestation ||
      !tableSql("triage_runs").includes("'completed'");
    if (!mailNeedsRebuild && !runNeedsRebuild) return;

    this.db.exec("PRAGMA foreign_keys = OFF;");
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      if (mailNeedsRebuild) {
        this.db.exec(`
          CREATE TABLE mail_items_v2 (
            account_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            thread_id TEXT,
            history_id TEXT,
            bootstrap_seed INTEGER NOT NULL DEFAULT 0 CHECK (bootstrap_seed IN (0, 1)),
            state TEXT NOT NULL DEFAULT 'pending'
              CHECK (state IN ('pending', 'processing', 'completed', 'passed', 'quarantined', 'failed')),
            attempts INTEGER NOT NULL DEFAULT 0,
            lease_owner TEXT,
            lease_expires_at INTEGER,
            last_error TEXT,
            discovered_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            completed_at INTEGER,
            PRIMARY KEY (account_id, message_id)
          );
          INSERT INTO mail_items_v2
            (account_id, message_id, thread_id, history_id, bootstrap_seed, state, attempts, lease_owner,
             lease_expires_at, last_error, discovered_at, updated_at, completed_at)
          SELECT account_id, message_id, thread_id, history_id,
                 ${mailHasBootstrapSeed
                   ? "bootstrap_seed"
                   // The old schema cannot distinguish the initial snapshot
                   // from mail discovered after a crash. Conservatively tag
                   // none: an old backlog may be triaged, but new mail cannot
                   // be silently consumed by bootstrap seeding.
                   : "0"},
                 CASE
                   ${!runProofSchemaComplete ? "WHEN state = 'passed' THEN 'completed'" : ""}
                   WHEN state = 'processing' AND (lease_owner IS NULL OR lease_expires_at IS NULL)
                     THEN 'pending'
                   ELSE state
                 END,
                 attempts,
                 CASE
                   WHEN state = 'processing' AND (lease_owner IS NULL OR lease_expires_at IS NULL)
                     THEN NULL
                   ELSE lease_owner
                 END,
                 CASE
                   WHEN state = 'processing' AND (lease_owner IS NULL OR lease_expires_at IS NULL)
                     THEN NULL
                   ELSE lease_expires_at
                 END,
                 last_error, discovered_at, updated_at,
                 CASE
                   WHEN state = 'processing' AND (lease_owner IS NULL OR lease_expires_at IS NULL)
                     THEN NULL
                   ELSE completed_at
                 END
          FROM mail_items;
          DROP TABLE mail_items;
          ALTER TABLE mail_items_v2 RENAME TO mail_items;
        `);
      }

      if (runNeedsRebuild) {
        this.db.exec(`
          CREATE TABLE triage_runs_v2 (
            run_id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            input_sha256 TEXT NOT NULL,
            taste_sha256 TEXT,
            runner TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            model TEXT NOT NULL,
            image_digest TEXT,
            mode TEXT NOT NULL CHECK (mode IN ('legacy', 'shadow', 'enforce')),
            status TEXT NOT NULL DEFAULT 'created'
              CHECK (status IN ('created', 'running', 'completed', 'passed', 'quarantined', 'failed')),
            claim_owner TEXT,
            mail_attempt INTEGER CHECK (mail_attempt IS NULL OR mail_attempt > 0),
            gate_attestation_version TEXT,
            verdict_json TEXT,
            evidence_json TEXT,
            trip_reason TEXT,
            failure_reason TEXT,
            telemetry_complete INTEGER NOT NULL DEFAULT 0 CHECK (telemetry_complete IN (0, 1)),
            security_event_count INTEGER NOT NULL DEFAULT 0,
            event_chain_head TEXT,
            gateway_request_id TEXT,
            gateway_request_count INTEGER NOT NULL DEFAULT 0 CHECK (gateway_request_count >= 0),
            created_at INTEGER NOT NULL,
            started_at INTEGER,
            finished_at INTEGER,
            FOREIGN KEY (account_id, email_id) REFERENCES mail_items (account_id, message_id)
          );
        `);
        const modeExpression = runHasMode ? "mode" : "'legacy'";
        const claimOwnerExpression = runHasClaimOwner ? "claim_owner" : "NULL";
        const mailAttemptExpression = runHasMailAttempt ? "mail_attempt" : "NULL";
        const attestationExpression = runHasAttestation ? "gate_attestation_version" : "NULL";
        const statusExpression = runProofSchemaComplete
          ? "status"
          : "CASE WHEN status = 'passed' THEN 'completed' ELSE status END";
        this.db.exec(`
          INSERT INTO triage_runs_v2
            (run_id, account_id, email_id, input_sha256, taste_sha256, runner, policy_version,
             model, image_digest, mode, status, claim_owner, mail_attempt, gate_attestation_version,
             verdict_json, evidence_json, trip_reason,
             failure_reason, telemetry_complete, security_event_count, event_chain_head,
             gateway_request_id, gateway_request_count, created_at, started_at, finished_at)
          SELECT run_id, account_id, email_id, input_sha256, taste_sha256, runner, policy_version,
                 model, image_digest, ${modeExpression}, ${statusExpression}, ${claimOwnerExpression},
                 ${mailAttemptExpression}, ${attestationExpression}, verdict_json, evidence_json, trip_reason,
                 failure_reason, telemetry_complete, security_event_count, event_chain_head,
                 gateway_request_id, gateway_request_count, created_at, started_at, finished_at
          FROM triage_runs;
          DROP TABLE triage_runs;
          ALTER TABLE triage_runs_v2 RENAME TO triage_runs;
        `);
      }

      if (!runProofSchemaComplete && !mailNeedsRebuild) {
        this.db.exec("UPDATE mail_items SET state = 'completed' WHERE state = 'passed';");
      }

      this.db.exec(`
        CREATE INDEX IF NOT EXISTS mail_items_claim_idx
          ON mail_items (state, lease_expires_at, discovered_at, message_id);
        CREATE INDEX IF NOT EXISTS triage_runs_mail_idx
          ON triage_runs (account_id, email_id, created_at);
        COMMIT;
      `);
    } catch (error) {
      this.db.exec("ROLLBACK;");
      throw error;
    } finally {
      this.db.exec("PRAGMA foreign_keys = ON;");
    }
  }

  private migrateNotificationOutbox(): void {
    const columns = this.db.query("PRAGMA table_info(mail_notifications)").all() as Array<{ name: string }>;
    if (
      columns.some((column) => column.name === "delivery_owner") &&
      columns.some((column) => column.name === "triage_run_id")
    ) return;
    const hasRunId = columns.some((column) => column.name === "triage_run_id");
    this.db.exec("PRAGMA foreign_keys = OFF;");
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      this.db.exec(`
        CREATE TABLE mail_notifications_v2 (
          account_id TEXT NOT NULL,
          message_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          channel TEXT NOT NULL,
          client_msg_id TEXT NOT NULL UNIQUE,
          triage_run_id TEXT,
          status TEXT NOT NULL CHECK (status IN ('reserved', 'sending', 'posted', 'failed')),
          slack_ts TEXT,
          error TEXT,
          delivery_attempts INTEGER NOT NULL DEFAULT 0,
          delivery_owner TEXT,
          delivery_lease_expires_at INTEGER,
          next_attempt_at INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          PRIMARY KEY (account_id, message_id, kind),
          FOREIGN KEY (account_id, message_id) REFERENCES mail_items (account_id, message_id)
        );
        INSERT INTO mail_notifications_v2
          (account_id, message_id, kind, channel, client_msg_id, triage_run_id, status, slack_ts, error,
           delivery_attempts, next_attempt_at, created_at, updated_at)
        SELECT account_id, message_id, kind, channel, client_msg_id, ${hasRunId ? "triage_run_id" : "NULL"},
               CASE WHEN status = 'posted' THEN 'posted' ELSE 'reserved' END,
               slack_ts, error, 0, updated_at, created_at, updated_at
        FROM mail_notifications;
        DROP TABLE mail_notifications;
        ALTER TABLE mail_notifications_v2 RENAME TO mail_notifications;
        COMMIT;
      `);
    } catch (error) {
      this.db.exec("ROLLBACK;");
      throw error;
    } finally {
      this.db.exec("PRAGMA foreign_keys = ON;");
    }
  }

  isSeen(id: string): boolean {
    return this.db.query("SELECT 1 FROM seen WHERE id = ?").get(id) !== null;
  }

  markSeen(ids: string[]): void {
    const now = Date.now();
    const insert = this.db.query("INSERT OR IGNORE INTO seen (id, seen_at) VALUES (?, ?)");
    const tx = this.db.transaction((batch: string[]) => {
      for (const id of batch) insert.run(id, now);
    });
    tx(ids);
  }

  createThread(threadTs: string, emailId: string, triageRunId: string | null = null): void {
    this.db
      .query("INSERT OR REPLACE INTO threads (thread_ts, email_id, session_id, triage_run_id, auto_approve, created_at) VALUES (?, ?, NULL, ?, 0, ?)")
      .run(threadTs, emailId, triageRunId, Date.now());
  }

  getThread(threadTs: string): ThreadRow | null {
    return this.db.query("SELECT * FROM threads WHERE thread_ts = ?").get(threadTs) as ThreadRow | null;
  }

  getBoundTriageRunForThread(threadTs: string): TriageRunRow | null {
    return this.db
      .query(`
        SELECT r.* FROM threads t
        JOIN triage_runs r ON r.run_id = t.triage_run_id
        JOIN mail_items m ON m.account_id = r.account_id AND m.message_id = r.email_id
        WHERE t.thread_ts = ? AND r.email_id = t.email_id
          AND (
            (r.mode = 'legacy' AND r.status = 'completed' AND m.state = 'completed')
            OR (
              r.mode = 'enforce' AND r.status = 'passed'
              AND r.gate_attestation_version = ?
              AND r.claim_owner IS NOT NULL AND r.mail_attempt IS NOT NULL
              AND m.state = 'passed' AND m.attempts = r.mail_attempt
            )
          )
      `)
      .get(threadTs, TRIAGE_GATE_ATTESTATION_VERSION) as TriageRunRow | null;
  }

  setSession(threadTs: string, sessionId: string): void {
    this.db.query("UPDATE threads SET session_id = ? WHERE thread_ts = ?").run(sessionId, threadTs);
  }

  setAutoApprove(threadTs: string, on: boolean): void {
    this.db.query("UPDATE threads SET auto_approve = ? WHERE thread_ts = ?").run(on ? 1 : 0, threadTs);
  }

  kvGet(key: string): string | null {
    const row = this.db.query("SELECT value FROM kv WHERE key = ?").get(key) as { value: string } | null;
    return row?.value ?? null;
  }

  kvSet(key: string, value: string): void {
    this.db.query("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)").run(key, value);
  }

  getGmailCursor(accountId: string): GmailCursorRow | null {
    return this.db.query("SELECT * FROM gmail_cursors WHERE account_id = ?").get(accountId) as GmailCursorRow | null;
  }

  /**
   * Enqueue discoveries and compare-and-swap the Gmail cursor in one transaction.
   * Replaying discoveries is harmless; advancing a stale cursor fails and rolls back.
   */
  commitMailDiscovery(input: {
    accountId: string;
    expectedHistoryId: string | null;
    nextHistoryId: string;
    messages: MailDiscovery[];
    now?: number;
  }): { inserted: number; cursor: GmailCursorRow } {
    const now = input.now ?? Date.now();
    const insertMail = this.db.query(`
      INSERT OR IGNORE INTO mail_items
        (account_id, message_id, thread_id, history_id, bootstrap_seed, state, attempts, discovered_at, updated_at)
      VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?)
    `);
    const tx = this.db.transaction(() => {
      let inserted = 0;
      for (const message of uniqueDiscoveries(input.messages)) {
        assertNonEmpty("messageId", message.messageId);
        const result = insertMail.run(
          input.accountId,
          message.messageId,
          message.threadId ?? null,
          message.historyId ?? input.nextHistoryId,
          input.expectedHistoryId === null ? 1 : 0,
          now,
          now,
        );
        inserted += result.changes;
      }

      let changed: number;
      if (input.expectedHistoryId === null) {
        changed = this.db
          .query("INSERT OR IGNORE INTO gmail_cursors (account_id, history_id, updated_at) VALUES (?, ?, ?)")
          .run(input.accountId, input.nextHistoryId, now).changes;
        if (changed === 1) {
          this.db
            .query("INSERT INTO ingestion_bootstraps (account_id, status, created_at) VALUES (?, 'pending', ?)")
            .run(input.accountId, now);
        }
      } else {
        changed = this.db
          .query("UPDATE gmail_cursors SET history_id = ?, updated_at = ? WHERE account_id = ? AND history_id = ?")
          .run(input.nextHistoryId, now, input.accountId, input.expectedHistoryId).changes;
      }
      if (changed !== 1) throw new CursorConflictError(input.accountId);
      return { inserted };
    });

    assertNonEmpty("accountId", input.accountId);
    assertNonEmpty("nextHistoryId", input.nextHistoryId);
    const result = tx();
    return { ...result, cursor: this.getGmailCursor(input.accountId)! };
  }

  enqueueMailItems(accountId: string, messages: MailDiscovery[], now = Date.now()): number {
    assertNonEmpty("accountId", accountId);
    const insert = this.db.query(`
      INSERT OR IGNORE INTO mail_items
        (account_id, message_id, thread_id, history_id, bootstrap_seed, state, attempts, discovered_at, updated_at)
      VALUES (?, ?, ?, ?, 0, 'pending', 0, ?, ?)
    `);
    const tx = this.db.transaction(() => {
      let inserted = 0;
      for (const message of uniqueDiscoveries(messages)) {
        assertNonEmpty("messageId", message.messageId);
        inserted += insert.run(
          accountId,
          message.messageId,
          message.threadId ?? null,
          message.historyId ?? null,
          now,
          now,
        ).changes;
      }
      return inserted;
    });
    return tx();
  }

  getMailItem(accountId: string, messageId: string): MailItemRow | null {
    return this.db
      .query("SELECT * FROM mail_items WHERE account_id = ? AND message_id = ?")
      .get(accountId, messageId) as MailItemRow | null;
  }

  updateMailItemMetadata(accountId: string, messageId: string, threadId: string | null, now = Date.now()): boolean {
    return this.db
      .query("UPDATE mail_items SET thread_id = ?, updated_at = ? WHERE account_id = ? AND message_id = ?")
      .run(threadId, now, accountId, messageId).changes === 1;
  }

  getBootstrapStatus(accountId: string): "pending" | "seeded" | null {
    const row = this.db
      .query("SELECT status FROM ingestion_bootstraps WHERE account_id = ?")
      .get(accountId) as { status: "pending" | "seeded" } | null;
    return row?.status ?? null;
  }

  /** Release initial-snapshot tags and seal discovery metadata atomically. */
  sealBootstrap(accountId: string, now = Date.now()): number {
    const tx = this.db.transaction(() => {
      const marker = this.getBootstrapStatus(accountId);
      if (marker !== "pending") return 0;
      const released = this.db
        .query(`
          UPDATE mail_items
          SET bootstrap_seed = 0, updated_at = ?
          WHERE account_id = ? AND bootstrap_seed = 1
        `)
        .run(now, accountId).changes;
      const sealed = this.db
        .query("UPDATE ingestion_bootstraps SET status = 'seeded', seeded_at = ? WHERE account_id = ? AND status = 'pending'")
        .run(now, accountId).changes;
      if (sealed !== 1) throw new Error(`Bootstrap marker changed for account ${accountId}`);
      this.db
        .query("INSERT OR REPLACE INTO kv (key, value) VALUES (?, '1')")
        .run(`durable_ingestion_seeded:${accountId}`);
      return released;
    });
    return tx.immediate();
  }

  listMailItems(state?: MailItemState, limit = 100): MailItemRow[] {
    const safeLimit = positiveInteger("limit", limit);
    if (state) {
      return this.db
        .query("SELECT * FROM mail_items WHERE state = ? ORDER BY discovered_at, message_id LIMIT ?")
        .all(state, safeLimit) as MailItemRow[];
    }
    return this.db
      .query("SELECT * FROM mail_items ORDER BY discovered_at, message_id LIMIT ?")
      .all(safeLimit) as MailItemRow[];
  }

  claimMailItems(input: {
    owner: string;
    limit?: number;
    leaseMs: number;
    accountId?: string;
    now?: number;
  }): MailItemRow[] {
    assertNonEmpty("owner", input.owner);
    const now = input.now ?? Date.now();
    const limit = positiveInteger("limit", input.limit ?? 1);
    const leaseMs = positiveInteger("leaseMs", input.leaseMs);
    const tx = this.db.transaction(() => {
      const rows = input.accountId
        ? (this.db
            .query(`
              SELECT account_id, message_id FROM mail_items
              WHERE account_id = ? AND (
                state = 'pending' OR
                (state = 'processing' AND (
                  lease_owner IS NULL OR lease_expires_at IS NULL OR lease_expires_at <= ?
                ))
              )
              ORDER BY discovered_at, message_id LIMIT ?
            `)
            .all(input.accountId, now, limit) as Pick<MailItemRow, "account_id" | "message_id">[])
        : (this.db
            .query(`
              SELECT account_id, message_id FROM mail_items
              WHERE state = 'pending' OR
                (state = 'processing' AND (
                  lease_owner IS NULL OR lease_expires_at IS NULL OR lease_expires_at <= ?
                ))
              ORDER BY discovered_at, account_id, message_id LIMIT ?
            `)
            .all(now, limit) as Pick<MailItemRow, "account_id" | "message_id">[]);

      for (const row of rows) {
        this.db
          .query(`
            UPDATE mail_items
            SET state = 'processing', attempts = attempts + 1, lease_owner = ?, lease_expires_at = ?,
                last_error = NULL, updated_at = ?, completed_at = NULL
            WHERE account_id = ? AND message_id = ?
          `)
          .run(input.owner, now + leaseMs, now, row.account_id, row.message_id);
      }
      return rows.map((row) => this.getMailItem(row.account_id, row.message_id)!);
    });
    return tx();
  }

  ownsMailLease(lease: MailLease, now = Date.now()): boolean {
    return this.db
      .query(`
        SELECT 1 FROM mail_items
        WHERE account_id = ? AND message_id = ? AND state = 'processing'
          AND lease_owner = ? AND attempts = ? AND lease_expires_at > ?
      `)
      .get(lease.accountId, lease.messageId, lease.owner, lease.attempt, now) !== null;
  }

  settleMailItem(input: {
    accountId: string;
    messageId: string;
    owner: string;
    attempt?: number;
    state: "completed" | "quarantined" | "failed";
    error?: string | null;
    now?: number;
  }): boolean {
    if ((input as { state: string }).state === "passed") {
      throw new Error("Mail can reach passed only through a persisted gate-authorized triage run");
    }
    const now = input.now ?? Date.now();
    return (
      this.db
        .query(`
          UPDATE mail_items
          SET state = ?, lease_owner = NULL, lease_expires_at = NULL, last_error = ?,
              updated_at = ?, completed_at = ?
          WHERE account_id = ? AND message_id = ? AND state = 'processing' AND lease_owner = ?
            AND lease_expires_at > ? AND (? IS NULL OR attempts = ?)
        `)
        .run(
          input.state,
          input.error ?? null,
          now,
          now,
          input.accountId,
          input.messageId,
          input.owner,
          now,
          input.attempt ?? null,
          input.attempt ?? null,
        ).changes === 1
    );
  }

  releaseMailItemForRetry(lease: MailLease, error: string, now = Date.now()): boolean {
    return this.db
      .query(`
        UPDATE mail_items
        SET state = 'pending', lease_owner = NULL, lease_expires_at = NULL,
            last_error = ?, updated_at = ?, completed_at = NULL
        WHERE account_id = ? AND message_id = ? AND state = 'processing'
          AND lease_owner = ? AND attempts = ? AND lease_expires_at > ?
      `)
      .run(error, now, lease.accountId, lease.messageId, lease.owner, lease.attempt, now).changes === 1;
  }

  /** Finalize a claimed mail item and reserve its outbox row in one write lock. */
  settleMailItemWithNotification(input: {
    lease: MailLease;
    state: "completed" | "passed" | "quarantined" | "failed";
    triageRunId?: string;
    error?: string | null;
    notification?: { kind: string; channel: string; clientMsgId: string; triageRunId?: string | null };
    now?: number;
  }): { settled: boolean; notification: MailNotificationRow | null } {
    const requestedNow = input.now ?? Date.now();
    const tx = this.db.transaction(() => {
      // A caller-supplied timestamp cannot revive an expired claim at the
      // authorization boundary. Non-passed compatibility outcomes retain
      // their existing deterministic/testable timestamp semantics.
      const now = input.state === "passed" ? this.securityTime() : requestedNow;
      if (input.state === "passed") {
        if (!input.triageRunId) {
          throw new Error("Passed mail requires its gate-authorized triage run");
        }
        const run = this.getTriageRun(input.triageRunId);
        if (
          !run ||
          run.account_id !== input.lease.accountId ||
          run.email_id !== input.lease.messageId ||
          run.mode !== "enforce" ||
          run.status !== "passed" ||
          run.gate_attestation_version !== TRIAGE_GATE_ATTESTATION_VERSION ||
          run.claim_owner !== input.lease.owner ||
          run.mail_attempt !== input.lease.attempt
        ) {
          throw new Error("Passed mail requires a matching persisted gate-authorized triage run");
        }
      }
      const settled = this.db
        .query(`
          UPDATE mail_items
          SET state = ?, lease_owner = NULL, lease_expires_at = NULL, last_error = ?,
              updated_at = ?, completed_at = ?
          WHERE account_id = ? AND message_id = ? AND state = 'processing'
            AND lease_owner = ? AND attempts = ? AND lease_expires_at > ?
        `)
        .run(
          input.state,
          input.error ?? null,
          now,
          now,
          input.lease.accountId,
          input.lease.messageId,
          input.lease.owner,
          input.lease.attempt,
          now,
        ).changes === 1;
      if (!settled) return { settled: false, notification: null };
      if (!input.notification) return { settled: true, notification: null };
      const notification = this.reserveMailNotificationInTransaction({
        accountId: input.lease.accountId,
        messageId: input.lease.messageId,
        kind: input.notification.kind,
        channel: input.notification.channel,
        clientMsgId: input.notification.clientMsgId,
        triageRunId: input.notification.triageRunId,
        now,
      }).notification;
      return { settled: true, notification };
    });
    return tx.immediate();
  }

  requeueMailItem(accountId: string, messageId: string, now = Date.now()): boolean {
    return (
      this.db
        .query(`
          UPDATE mail_items
          SET state = 'pending', lease_owner = NULL, lease_expires_at = NULL,
              last_error = NULL, updated_at = ?, completed_at = NULL
          WHERE account_id = ? AND message_id = ? AND state IN ('failed', 'quarantined')
        `)
        .run(now, accountId, messageId).changes === 1
    );
  }

  createTriageRun(input: CreateTriageRun): TriageRunRow {
    for (const [name, value] of [
      ["runId", input.runId],
      ["accountId", input.accountId],
      ["emailId", input.emailId],
      ["inputSha256", input.inputSha256],
      ["runner", input.runner],
      ["policyVersion", input.policyVersion],
      ["model", input.model],
      ["mode", input.mode],
    ] as const) {
      assertNonEmpty(name, value);
    }
    if (input.mode === "enforce" && !input.lease) {
      throw new Error("Enforce triage runs require an active fenced mail lease");
    }
    if (input.lease) {
      assertNonEmpty("lease.owner", input.lease.owner);
      if (!Number.isSafeInteger(input.lease.attempt) || input.lease.attempt <= 0) {
        throw new Error("lease.attempt must be a positive safe integer");
      }
    }
    const createdAt = input.createdAt ?? Date.now();
    const tx = this.db.transaction(() => {
      const leaseValidationTime = input.mode === "enforce"
        ? this.securityTime()
        : input.lease?.now ?? createdAt;
      if (input.lease && !this.ownsMailLease({
        accountId: input.accountId,
        messageId: input.emailId,
        owner: input.lease.owner,
        attempt: input.lease.attempt,
      }, leaseValidationTime)) {
        throw new Error("Cannot create a triage run without the active fenced mail lease");
      }
      this.db
        .query(`
          INSERT INTO triage_runs
            (run_id, account_id, email_id, input_sha256, taste_sha256, runner, policy_version, model,
             image_digest, mode, status, claim_owner, mail_attempt, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'created', ?, ?, ?)
        `)
        .run(
          input.runId,
          input.accountId,
          input.emailId,
          input.inputSha256,
          input.tasteSha256 ?? null,
          input.runner,
          input.policyVersion,
          input.model,
          input.imageDigest ?? null,
          input.mode,
          input.lease?.owner ?? null,
          input.lease?.attempt ?? null,
          createdAt,
        );
    });
    tx.immediate();
    return this.getTriageRun(input.runId)!;
  }

  getTriageRun(runId: string): TriageRunRow | null {
    return this.db.query("SELECT * FROM triage_runs WHERE run_id = ?").get(runId) as TriageRunRow | null;
  }

  listTriageRuns(accountId: string, emailId: string): TriageRunRow[] {
    return this.db
      .query("SELECT * FROM triage_runs WHERE account_id = ? AND email_id = ? ORDER BY created_at, run_id")
      .all(accountId, emailId) as TriageRunRow[];
  }

  /** Compatibility lookup for the single-account daemon; ambiguity fails closed. */
  getLatestTriageRunForEmail(emailId: string): TriageRunRow | null {
    const accounts = this.db
      .query("SELECT DISTINCT account_id FROM triage_runs WHERE email_id = ? AND mode != 'shadow' LIMIT 2")
      .all(emailId) as Array<{ account_id: string }>;
    if (accounts.length > 1) throw new Error(`Email id ${emailId} is ambiguous across Gmail accounts`);
    return this.db
      .query(`
        SELECT r.* FROM triage_runs r
        JOIN mail_items m ON m.account_id = r.account_id AND m.message_id = r.email_id
        WHERE r.email_id = ? AND r.mode != 'shadow'
          AND (
            (r.mode = 'legacy' AND r.status = 'completed' AND m.state = 'completed')
            OR (
              r.mode = 'enforce' AND r.status = 'passed'
              AND r.gate_attestation_version = ?
              AND r.claim_owner IS NOT NULL AND r.mail_attempt IS NOT NULL
              AND m.state = 'passed' AND m.attempts = r.mail_attempt
            )
          )
        ORDER BY r.created_at DESC, r.run_id DESC LIMIT 1
      `)
      .get(emailId, TRIAGE_GATE_ATTESTATION_VERSION) as TriageRunRow | null;
  }

  startTriageRun(
    runId: string,
    startedAt = Date.now(),
    lease?: { owner: string; attempt: number },
  ): boolean {
    const run = this.getTriageRun(runId);
    if (!run) return false;
    if (run.mode === "enforce" && !lease) {
      throw new Error("Enforce triage runs require their active fenced mail lease to start");
    }
    if (!lease) {
      return this.db
        .query("UPDATE triage_runs SET status = 'running', started_at = ? WHERE run_id = ? AND status = 'created'")
        .run(startedAt, runId).changes === 1;
    }
    const leaseValidationTime = run.mode === "enforce" ? this.securityTime() : startedAt;
    return this.db
      .query(`
        UPDATE triage_runs SET status = 'running', started_at = ?
        WHERE run_id = ? AND status = 'created' AND EXISTS (
          SELECT 1 FROM mail_items m
          WHERE m.account_id = triage_runs.account_id AND m.message_id = triage_runs.email_id
            AND m.state = 'processing' AND m.lease_owner = ? AND m.attempts = ?
            AND m.lease_expires_at > ?
        )
          AND (claim_owner IS NULL OR (claim_owner = ? AND mail_attempt = ?))
      `)
      .run(startedAt, runId, lease.owner, lease.attempt, leaseValidationTime, lease.owner, lease.attempt).changes === 1;
  }

  appendSecurityEvent(
    runId: string,
    event: AppendSecurityEvent,
    lease?: { owner: string; attempt: number; now?: number },
  ): SecurityEventRow {
    for (const [name, value] of [
      ["runId", runId],
      ["eventId", event.eventId],
      ["type", event.type],
      ["source", event.source],
    ] as const) {
      assertNonEmpty(name, value);
    }
    const detailJson = canonicalJson(event.detail ?? {});
    const observedAt = event.observedAt ?? Date.now();
    const tx = this.db.transaction(() => {
      const run = this.getTriageRun(runId);
      if (!run) throw new Error(`Unknown triage run ${runId}`);
      if (run.mode === "enforce" && !lease) {
        throw new Error("Enforce triage evidence requires the active fenced mail lease");
      }
      const leaseValidationTime = run.mode === "enforce"
        ? this.securityTime()
        : lease?.now ?? observedAt;
      if (lease && !this.ownsTriageRunLease(run, lease, leaseValidationTime)) {
        throw new Error("Cannot append security evidence after the mail lease was lost or reassigned");
      }
      const existing = this.db
        .query("SELECT * FROM security_events WHERE run_id = ? AND event_id = ?")
        .get(runId, event.eventId) as SecurityEventRow | null;
      if (existing) {
        if (
          existing.type !== event.type ||
          existing.source !== event.source ||
          existing.detail_json !== detailJson ||
          existing.observed_at !== observedAt
        ) {
          throw new Error(`Security event id ${event.eventId} was reused with different content`);
        }
        return existing;
      }

      if (run.status !== "created" && run.status !== "running") {
        throw new Error(`Cannot append security event to terminal run ${runId}`);
      }
      const previous = this.db
        .query("SELECT seq, event_hash FROM security_events WHERE run_id = ? ORDER BY seq DESC LIMIT 1")
        .get(runId) as { seq: number; event_hash: string } | null;
      const seq = (previous?.seq ?? 0) + 1;
      const previousHash = previous?.event_hash ?? null;
      const eventHash = hashSecurityEvent({
        runId,
        eventId: event.eventId,
        seq,
        type: event.type,
        source: event.source,
        detailJson,
        observedAt,
        previousHash,
      });
      this.db
        .query(`
          INSERT INTO security_events
            (run_id, event_id, seq, type, source, detail_json, observed_at, previous_hash, event_hash)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          runId,
          event.eventId,
          seq,
          event.type,
          event.source,
          detailJson,
          observedAt,
          previousHash,
          eventHash,
        );
      return this.db
        .query("SELECT * FROM security_events WHERE run_id = ? AND seq = ?")
        .get(runId, seq) as SecurityEventRow;
    });
    return tx.immediate();
  }

  getSecurityEvents(runId: string): SecurityEventRow[] {
    return this.db
      .query("SELECT * FROM security_events WHERE run_id = ? ORDER BY seq")
      .all(runId) as SecurityEventRow[];
  }

  verifySecurityEventChain(runId: string): { ok: true; count: number; head: string | null } | { ok: false; reason: string } {
    const events = this.getSecurityEvents(runId);
    let previousHash: string | null = null;
    for (let index = 0; index < events.length; index++) {
      const event = events[index]!;
      const expectedSeq = index + 1;
      if (event.seq !== expectedSeq) return { ok: false, reason: `expected sequence ${expectedSeq}, got ${event.seq}` };
      if (event.previous_hash !== previousHash) return { ok: false, reason: `previous hash mismatch at sequence ${event.seq}` };
      const expectedHash = hashSecurityEvent({
        runId: event.run_id,
        eventId: event.event_id,
        seq: event.seq,
        type: event.type,
        source: event.source,
        detailJson: event.detail_json,
        observedAt: event.observed_at,
        previousHash: event.previous_hash,
      });
      if (event.event_hash !== expectedHash) return { ok: false, reason: `event hash mismatch at sequence ${event.seq}` };
      previousHash = event.event_hash;
    }
    return { ok: true, count: events.length, head: previousHash };
  }

  finishTriageRun(runId: string, result: FinishTriageRun): boolean {
    if (result.gatewayRequestCount !== undefined && (!Number.isInteger(result.gatewayRequestCount) || result.gatewayRequestCount < 0)) {
      throw new Error("gatewayRequestCount must be a non-negative integer");
    }
    if ((result.status === "completed" || result.status === "passed") && result.verdict === undefined) {
      throw new Error(`A ${result.status} run requires a verdict`);
    }
    if (result.status === "passed" && !result.telemetryComplete) {
      throw new Error("A passed run requires complete telemetry");
    }
    if (result.status === "passed" && !result.lease) {
      throw new Error("A passed run requires an active fenced mail lease");
    }
    if (result.status === "passed" && result.gatewayRequestCount !== 1) {
      throw new Error("A passed run requires exactly one gateway request");
    }
    if (result.status === "passed" && result.evidence === undefined) {
      throw new Error("A passed run requires complete evidence");
    }
    if (result.status === "passed" && !result.gateDecision) {
      throw new Error("A passed run requires an issued triage gate decision");
    }
    if (result.status === "quarantined" && !result.tripReason) {
      throw new Error("A quarantined run requires a trip reason");
    }
    if (result.status === "failed" && !result.failureReason) {
      throw new Error("A failed run requires a failure reason");
    }
    const finishedAt = result.finishedAt ?? Date.now();
    const tx = this.db.transaction(() => {
      const current = this.getTriageRun(runId);
      if (!current || (current.status !== "created" && current.status !== "running")) return false;
      if (current.mode === "enforce" && !result.lease) {
        throw new Error("Enforce triage runs require their active fenced mail lease to finish");
      }
      const leaseValidationTime = current.mode === "enforce"
        ? this.securityTime()
        : result.lease?.now ?? finishedAt;
      if (result.lease && !this.ownsTriageRunLease(current, result.lease, leaseValidationTime)) return false;
      const chain = this.verifySecurityEventChain(runId);
      if (!chain.ok) throw new Error(`Invalid security event chain: ${chain.reason}`);
      if (result.status === "passed" && chain.count === 0) {
        throw new Error("A passed run requires security events");
      }
      if (result.status === "completed" && current.mode === "enforce") {
        throw new Error("An enforce-mode run cannot bypass the gate with completed status");
      }
      if (result.status === "passed" && current.mode !== "enforce") {
        throw new Error("Only an enforce-mode run can have passed status");
      }
      if (result.status === "passed" && current.status !== "running") return false;
      if (result.status === "passed" && !verifyIssuedTriageGatePass(result.gateDecision, {
        runId,
        emailId: current.email_id,
        accountId: current.account_id,
        inputSha256: current.input_sha256,
        tasteSha256: current.taste_sha256,
        policyVersion: current.policy_version,
        runner: current.runner,
        model: current.model,
        imageDigest: current.image_digest,
        claimOwner: current.claim_owner,
        mailAttempt: current.mail_attempt,
        verdict: result.verdict,
        evidence: result.evidence,
        gatewayRequestCount: result.gatewayRequestCount!,
        persistedEvents: this.getSecurityEvents(runId).map((event) => ({
          eventId: event.event_id,
          type: event.type,
          source: event.source,
          detailJson: event.detail_json,
        })),
      })) {
        throw new Error("A passed run requires an issued gate decision bound to complete persisted evidence");
      }
      return this.db
        .query(`
          UPDATE triage_runs
          SET status = ?, verdict_json = ?, evidence_json = ?, trip_reason = ?, failure_reason = ?,
              telemetry_complete = ?, security_event_count = ?, event_chain_head = ?,
              gateway_request_id = ?, gateway_request_count = ?, gate_attestation_version = ?, finished_at = ?
          WHERE run_id = ? AND status IN ('created', 'running')
        `)
        .run(
          result.status,
          result.verdict === undefined ? null : canonicalJson(result.verdict),
          result.evidence === undefined ? null : canonicalJson(result.evidence),
          result.tripReason ?? null,
          result.failureReason ?? null,
          result.telemetryComplete ? 1 : 0,
          chain.count,
          chain.head,
          result.gatewayRequestId ?? null,
          result.gatewayRequestCount ?? 0,
          result.status === "passed" ? TRIAGE_GATE_ATTESTATION_VERSION : null,
          finishedAt,
          runId,
        ).changes === 1;
    });
    return tx.immediate();
  }

  /** Store-owned, nondecreasing wall time for authorization decisions. */
  private securityTime(): number {
    const observed = this.wallClock();
    if (!Number.isSafeInteger(observed) || observed < 0) {
      throw new Error("Store security clock returned an invalid timestamp");
    }
    this.lastSecurityTime = Math.max(this.lastSecurityTime, observed);
    return this.lastSecurityTime;
  }

  private ownsTriageRunLease(
    run: TriageRunRow,
    lease: { owner: string; attempt: number },
    now: number,
  ): boolean {
    if (
      run.mode === "enforce" &&
      (run.claim_owner === null || run.mail_attempt === null)
    ) return false;
    if (
      (run.claim_owner !== null || run.mail_attempt !== null) &&
      (run.claim_owner !== lease.owner || run.mail_attempt !== lease.attempt)
    ) return false;
    return this.ownsMailLease({
      accountId: run.account_id,
      messageId: run.email_id,
      owner: lease.owner,
      attempt: lease.attempt,
    }, now);
  }

  reserveMailNotification(input: {
    accountId: string;
    messageId: string;
    kind: string;
    channel: string;
    clientMsgId: string;
    triageRunId?: string | null;
    now?: number;
  }): { created: boolean; notification: MailNotificationRow } {
    const now = input.now ?? Date.now();
    const tx = this.db.transaction(() => this.reserveMailNotificationInTransaction({ ...input, now }));
    return tx.immediate();
  }

  private reserveMailNotificationInTransaction(input: {
    accountId: string;
    messageId: string;
    kind: string;
    channel: string;
    clientMsgId: string;
    triageRunId?: string | null;
    now: number;
  }): { created: boolean; notification: MailNotificationRow } {
    for (const [name, value] of [
      ["accountId", input.accountId],
      ["messageId", input.messageId],
      ["kind", input.kind],
      ["channel", input.channel],
      ["clientMsgId", input.clientMsgId],
    ] as const) assertNonEmpty(name, value);
    if (input.triageRunId) {
      const run = this.getTriageRun(input.triageRunId);
      const mail = this.getMailItem(input.accountId, input.messageId);
      if (
        !run ||
        !mail ||
        run.account_id !== input.accountId ||
        run.email_id !== input.messageId ||
        run.mode === "shadow" ||
        (run.status !== "completed" && run.status !== "passed") ||
        (run.status === "completed" && (run.mode !== "legacy" || mail.state !== "completed")) ||
        (run.status === "passed" && (
          run.mode !== "enforce" ||
          run.gate_attestation_version !== TRIAGE_GATE_ATTESTATION_VERSION ||
          run.claim_owner === null ||
          run.mail_attempt === null ||
          mail.state !== "passed" ||
          mail.attempts !== run.mail_attempt
        ))
      ) {
        throw new Error("Notification cannot bind to a non-authoritative triage run");
      }
    }
    const created = this.db
      .query(`
        INSERT OR IGNORE INTO mail_notifications
          (account_id, message_id, kind, channel, client_msg_id, triage_run_id, status,
           delivery_attempts, next_attempt_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, 'reserved', 0, ?, ?, ?)
      `)
      .run(
        input.accountId,
        input.messageId,
        input.kind,
        input.channel,
        input.clientMsgId,
        input.triageRunId ?? null,
        input.now,
        input.now,
        input.now,
      ).changes === 1;
    const notification = this.db
      .query("SELECT * FROM mail_notifications WHERE account_id = ? AND message_id = ? AND kind = ?")
      .get(input.accountId, input.messageId, input.kind) as MailNotificationRow | null;
    if (!notification) throw new Error("Notification reservation conflicted with an existing client_msg_id");
    if (
      notification.client_msg_id !== input.clientMsgId ||
      notification.channel !== input.channel ||
      (notification.status !== "posted" && notification.triage_run_id !== (input.triageRunId ?? null))
    ) {
      throw new Error("Notification key was reused with a different destination or triage run");
    }
    return { created, notification };
  }

  claimMailNotifications(input: {
    owner: string;
    limit?: number;
    leaseMs: number;
    now?: number;
  }): MailNotificationRow[] {
    assertNonEmpty("owner", input.owner);
    const now = input.now ?? Date.now();
    const limit = positiveInteger("limit", input.limit ?? 25);
    const leaseMs = positiveInteger("leaseMs", input.leaseMs);
    const tx = this.db.transaction(() => {
      const keys = this.db
        .query(`
          SELECT account_id, message_id, kind FROM mail_notifications
          WHERE ((status IN ('reserved', 'failed') AND next_attempt_at <= ?)
             OR (status = 'sending' AND (
               delivery_owner IS NULL OR delivery_lease_expires_at IS NULL OR delivery_lease_expires_at <= ?
             )))
          ORDER BY created_at, account_id, message_id, kind LIMIT ?
        `)
        .all(now, now, limit) as Array<Pick<MailNotificationRow, "account_id" | "message_id" | "kind">>;
      for (const key of keys) {
        this.db
          .query(`
            UPDATE mail_notifications
            SET status = 'sending', delivery_attempts = delivery_attempts + 1,
                delivery_owner = ?, delivery_lease_expires_at = ?, updated_at = ?
            WHERE account_id = ? AND message_id = ? AND kind = ?
          `)
          .run(input.owner, now + leaseMs, now, key.account_id, key.message_id, key.kind);
      }
      return keys.map((key) => this.getMailNotification(key.account_id, key.message_id, key.kind)!);
    });
    return tx.immediate();
  }

  renewMailNotificationLease(input: {
    accountId: string;
    messageId: string;
    kind: string;
    owner: string;
    deliveryAttempt: number;
    leaseMs: number;
    now?: number;
  }): boolean {
    const now = input.now ?? Date.now();
    const leaseMs = positiveInteger("leaseMs", input.leaseMs);
    return this.db
      .query(`
        UPDATE mail_notifications
        SET delivery_lease_expires_at = ?, updated_at = ?
        WHERE account_id = ? AND message_id = ? AND kind = ? AND status = 'sending'
          AND delivery_owner = ? AND delivery_attempts = ? AND delivery_lease_expires_at > ?
      `)
      .run(
        now + leaseMs,
        now,
        input.accountId,
        input.messageId,
        input.kind,
        input.owner,
        input.deliveryAttempt,
        now,
      ).changes === 1;
  }

  markMailNotificationPosted(input: {
    accountId: string;
    messageId: string;
    kind: string;
    owner: string;
    deliveryAttempt: number;
    slackTs: string;
    now?: number;
  }): boolean {
    const now = input.now ?? Date.now();
    const tx = this.db.transaction(() => {
      const notification = this.getMailNotification(input.accountId, input.messageId, input.kind);
      if (
        !notification ||
        notification.status !== "sending" ||
        notification.delivery_owner !== input.owner ||
        notification.delivery_attempts !== input.deliveryAttempt
      ) return false;
      const posted = this.db
        .query(`
          UPDATE mail_notifications
          SET status = 'posted', slack_ts = ?, error = NULL, delivery_owner = NULL,
              delivery_lease_expires_at = NULL, updated_at = ?
          WHERE account_id = ? AND message_id = ? AND kind = ? AND status = 'sending'
            AND delivery_owner = ? AND delivery_attempts = ?
        `)
        .run(
          input.slackTs,
          now,
          input.accountId,
          input.messageId,
          input.kind,
          input.owner,
          input.deliveryAttempt,
        ).changes === 1;
      if (!posted) return false;
      if (notification.kind === "interesting") {
        if (!notification.triage_run_id) throw new Error("Interesting notification is missing its authoritative triage run");
        this.db
          .query(`
            INSERT OR REPLACE INTO threads
              (thread_ts, email_id, session_id, triage_run_id, auto_approve, created_at)
            VALUES (?, ?, NULL, ?, 0, ?)
          `)
          .run(input.slackTs, input.messageId, notification.triage_run_id, now);
      }
      return true;
    });
    return tx.immediate();
  }

  markMailNotificationFailed(input: {
    accountId: string;
    messageId: string;
    kind: string;
    owner: string;
    deliveryAttempt: number;
    error: string;
    retryAfterMs: number;
    now?: number;
  }): boolean {
    const now = input.now ?? Date.now();
    const retryAfterMs = positiveInteger("retryAfterMs", input.retryAfterMs);
    return this.db
      .query(`
        UPDATE mail_notifications
        SET status = 'failed', error = ?, delivery_owner = NULL, delivery_lease_expires_at = NULL,
            next_attempt_at = ?, updated_at = ?
        WHERE account_id = ? AND message_id = ? AND kind = ? AND status = 'sending'
          AND delivery_owner = ? AND delivery_attempts = ?
      `)
      .run(
        input.error,
        now + retryAfterMs,
        now,
        input.accountId,
        input.messageId,
        input.kind,
        input.owner,
        input.deliveryAttempt,
      ).changes === 1;
  }

  getMailNotification(accountId: string, messageId: string, kind: string): MailNotificationRow | null {
    return this.db
      .query("SELECT * FROM mail_notifications WHERE account_id = ? AND message_id = ? AND kind = ?")
      .get(accountId, messageId, kind) as MailNotificationRow | null;
  }

  close(): void {
    this.db.close();
  }
}

export function hashSecurityEvent(input: {
  runId: string;
  eventId: string;
  seq: number;
  type: string;
  source: string;
  detailJson: string;
  observedAt: number;
  previousHash: string | null;
}): string {
  return createHash("sha256")
    .update(
      canonicalJson({
        runId: input.runId,
        eventId: input.eventId,
        seq: input.seq,
        type: input.type,
        source: input.source,
        detail: JSON.parse(input.detailJson),
        observedAt: input.observedAt,
        previousHash: input.previousHash,
      }),
    )
    .digest("hex");
}

function uniqueDiscoveries(messages: MailDiscovery[]): MailDiscovery[] {
  const byId = new Map<string, MailDiscovery>();
  for (const message of messages) if (!byId.has(message.messageId)) byId.set(message.messageId, message);
  return [...byId.values()];
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(sortJson(value));
}

function sortJson(value: unknown): unknown {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("Security evidence must contain only finite JSON numbers");
    return value;
  }
  if (Array.isArray(value)) return value.map(sortJson);
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return Object.fromEntries(Object.keys(record).sort().map((key) => [key, sortJson(record[key])]));
  }
  throw new Error("Security evidence must be JSON-serializable");
}

function assertNonEmpty(name: string, value: string): void {
  if (!value.trim()) throw new Error(`${name} must not be empty`);
}

function positiveInteger(name: string, value: number): number {
  if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`);
  return value;
}

/** Append one JSON line to the decisions log (verdicts + feedback, for later eval). */
export function appendDecision(stateDir: string, record: Record<string, unknown>): void {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const directory = fs.lstatSync(stateDir);
  if (directory.isSymbolicLink() || !directory.isDirectory()) {
    throw new Error("Decision state path must be a real directory");
  }
  if (process.platform !== "win32") fs.chmodSync(stateDir, 0o700);

  const file = path.join(stateDir, "decisions.jsonl");
  if (fs.existsSync(file)) {
    const existing = fs.lstatSync(file);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new Error("Decision log must be a regular file");
    }
  }

  const flags = fs.constants.O_WRONLY |
    fs.constants.O_APPEND |
    fs.constants.O_CREAT |
    (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(file, flags, 0o600);
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile()) throw new Error("Decision log must be a regular file");
    if (process.platform !== "win32") fs.fchmodSync(fd, 0o600);
    fs.writeSync(fd, JSON.stringify({ at: new Date().toISOString(), ...record }) + "\n");
  } finally {
    fs.closeSync(fd);
  }
}

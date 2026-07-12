import { Database } from "bun:sqlite";
import fs from "node:fs";
import path from "node:path";

export type ThreadRow = {
  thread_ts: string;
  email_id: string;
  session_id: string | null;
  auto_approve: number;
  created_at: number;
};

export class Store {
  private db: Database;

  constructor(dbPath: string) {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new Database(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS seen (
        id TEXT PRIMARY KEY,
        seen_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS threads (
        thread_ts TEXT PRIMARY KEY,
        email_id TEXT NOT NULL,
        session_id TEXT,
        auto_approve INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS kv (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);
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

  createThread(threadTs: string, emailId: string): void {
    this.db
      .query("INSERT OR REPLACE INTO threads (thread_ts, email_id, session_id, auto_approve, created_at) VALUES (?, ?, NULL, 0, ?)")
      .run(threadTs, emailId, Date.now());
  }

  getThread(threadTs: string): ThreadRow | null {
    return this.db.query("SELECT * FROM threads WHERE thread_ts = ?").get(threadTs) as ThreadRow | null;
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

  close(): void {
    this.db.close();
  }
}

/** Append one JSON line to the decisions log (verdicts + feedback, for later eval). */
export function appendDecision(stateDir: string, record: Record<string, unknown>): void {
  const file = path.join(stateDir, "decisions.jsonl");
  fs.appendFileSync(file, JSON.stringify({ at: new Date().toISOString(), ...record }) + "\n");
}

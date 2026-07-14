import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { appendDecision } from "./db";

const PROPOSAL_ID = /^[0-9]{1,16}-[a-f0-9]{8}$/;

export type TasteValidation =
  | { valid: true; currentSha256: string; nextSha256: string }
  | { valid: false; reason: string };

export type TasteProposalRecord = {
  version: 1;
  proposalId: string;
  status: "pending" | "applied";
  createdAt: number;
  appliedAt?: number;
  appliedBy?: string;
  candidateFile: string;
  currentSha256: string;
  nextSha256: string;
  emailId: string;
  signal: "up" | "down" | "comment";
  actorUserId: string;
};

export type StageTasteProposalInput = {
  stateDir: string;
  current: string;
  next: string;
  emailId: string;
  signal: TasteProposalRecord["signal"];
  actorUserId: string;
  now?: number;
  randomId?: string;
};

/** Keep model-authored taste changes bounded and structurally stable. */
export function validateTasteRewrite(current: string, next: string): TasteValidation {
  if (next.includes("\0")) return { valid: false, reason: "contains a NUL byte" };
  if (Buffer.byteLength(next, "utf8") > 64 * 1024) return { valid: false, reason: "exceeds 64 KiB" };
  if (next.length <= 80) return { valid: false, reason: "is unexpectedly short" };
  if (next.split(/\r?\n/).length > 120) return { valid: false, reason: "exceeds 120 lines" };

  const headings = (text: string) => [...text.matchAll(/^##\s+(.+?)\s*$/gm)].map((match) => match[1]);
  const currentHeadings = headings(current);
  const nextHeadings = headings(next);
  if (currentHeadings.length === 0 || nextHeadings.length === 0) {
    return { valid: false, reason: "has no level-two section headings" };
  }
  if (currentHeadings.join("\0") !== nextHeadings.join("\0")) {
    return { valid: false, reason: "changes the section structure" };
  }
  const currentSha256 = sha256(current);
  const nextSha256 = sha256(next);
  if (currentSha256 === nextSha256) return { valid: false, reason: "does not change the profile" };
  return { valid: true, currentSha256, nextSha256 };
}

/**
 * Persist a candidate and hash-bound metadata, but never mutate taste.md.
 * Candidate prose is still untrusted until a human reviews and applies it.
 */
export function stageTasteProposal(input: StageTasteProposalInput): TasteProposalRecord {
  const candidate = `${input.next.trim()}\n`;
  const validation = validateTasteRewrite(input.current, candidate);
  if (!validation.valid) throw new Error(`Invalid taste proposal: ${validation.reason}`);
  const now = input.now ?? Date.now();
  if (!Number.isSafeInteger(now) || now < 0) throw new Error("Taste proposal timestamp is invalid");
  const randomId = input.randomId ?? randomUUID().replace(/-/g, "").slice(0, 8);
  if (!/^[a-f0-9]{8}$/.test(randomId)) throw new Error("Taste proposal random id is invalid");
  const proposalId = `${now}-${randomId}`;
  const proposalDir = safeDirectory(path.join(input.stateDir, "taste-proposals"));
  const candidateFile = `${proposalId}.md`;
  const record: TasteProposalRecord = {
    version: 1,
    proposalId,
    status: "pending",
    createdAt: now,
    candidateFile,
    currentSha256: validation.currentSha256,
    nextSha256: validation.nextSha256,
    emailId: boundedIdentity("emailId", input.emailId),
    signal: input.signal,
    actorUserId: boundedIdentity("actorUserId", input.actorUserId),
  };
  writeExclusive(path.join(proposalDir, candidateFile), candidate);
  try {
    writeExclusive(path.join(proposalDir, `${proposalId}.json`), `${JSON.stringify(record, null, 2)}\n`);
  } catch (error) {
    fs.rmSync(path.join(proposalDir, candidateFile), { force: true });
    throw error;
  }
  return record;
}

export type ApplyTasteProposalInput = {
  stateDir: string;
  proposalId: string;
  appliedBy: string;
  now?: number;
  randomId?: string;
};

/** Apply one explicitly reviewed proposal if neither it nor taste.md changed. */
export function applyTasteProposal(input: ApplyTasteProposalInput): TasteProposalRecord {
  if (!PROPOSAL_ID.test(input.proposalId)) throw new Error("Taste proposal id is invalid");
  const appliedBy = boundedIdentity("appliedBy", input.appliedBy);
  const stateDir = path.resolve(input.stateDir);
  const proposalDir = safeDirectory(path.join(stateDir, "taste-proposals"), false);
  const lockPath = path.join(stateDir, "taste-apply.lock");
  const lock = fs.openSync(lockPath, "wx", 0o600);
  try {
    const recordPath = path.join(proposalDir, `${input.proposalId}.json`);
    const record = readRecord(recordPath, input.proposalId);
    if (record.status !== "pending") throw new Error("Taste proposal is not pending");
    const candidatePath = path.join(proposalDir, record.candidateFile);
    assertRegularFile(candidatePath);
    const candidate = fs.readFileSync(candidatePath, "utf8");
    const tasteFile = path.join(stateDir, "taste.md");
    assertRegularFile(tasteFile);
    const current = fs.readFileSync(tasteFile, "utf8");
    if (sha256(current) !== record.currentSha256) throw new Error("taste.md changed after this proposal was created");
    if (sha256(candidate) !== record.nextSha256) throw new Error("Taste proposal candidate hash mismatch");
    const validation = validateTasteRewrite(current, candidate);
    if (!validation.valid) throw new Error(`Taste proposal is no longer valid: ${validation.reason}`);

    const now = input.now ?? Date.now();
    if (!Number.isSafeInteger(now) || now < 0) throw new Error("Taste apply timestamp is invalid");
    const randomId = input.randomId ?? randomUUID().replace(/-/g, "").slice(0, 8);
    if (!/^[a-f0-9]{8}$/.test(randomId)) throw new Error("Taste apply random id is invalid");
    const historyDir = safeDirectory(path.join(stateDir, "taste-history"));
    const backupFile = `${now}-${randomId}-${record.currentSha256.slice(0, 12)}.md`;
    writeExclusive(path.join(historyDir, backupFile), current);

    const replacement = path.join(stateDir, `.taste-${now}-${randomId}.tmp`);
    writeExclusive(replacement, candidate);
    fs.renameSync(replacement, tasteFile);
    fs.chmodSync(tasteFile, 0o600);

    const applied: TasteProposalRecord = {
      ...record,
      status: "applied",
      appliedAt: now,
      appliedBy,
    };
    replaceJson(recordPath, applied, `${recordPath}.${now}-${randomId}.tmp`);
    appendDecision(stateDir, {
      type: "taste_version",
      proposalId: record.proposalId,
      emailId: record.emailId,
      actorUserId: record.actorUserId,
      appliedBy,
      previousSha256: record.currentSha256,
      nextSha256: record.nextSha256,
      backupFile,
    });
    return applied;
  } finally {
    fs.closeSync(lock);
    fs.rmSync(lockPath, { force: true });
  }
}

function safeDirectory(directory: string, create = true): string {
  if (create) fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error(`Unsafe taste directory: ${directory}`);
  fs.chmodSync(directory, 0o700);
  return directory;
}

function writeExclusive(file: string, contents: string): void {
  fs.writeFileSync(file, contents, { encoding: "utf8", mode: 0o600, flag: "wx" });
}

function assertRegularFile(file: string): void {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`Unsafe taste file: ${file}`);
}

function readRecord(file: string, proposalId: string): TasteProposalRecord {
  assertRegularFile(file);
  const value = JSON.parse(fs.readFileSync(file, "utf8")) as Partial<TasteProposalRecord>;
  if (
    value.version !== 1 ||
    value.proposalId !== proposalId ||
    value.candidateFile !== `${proposalId}.md` ||
    (value.status !== "pending" && value.status !== "applied") ||
    typeof value.currentSha256 !== "string" ||
    typeof value.nextSha256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.currentSha256) ||
    !/^[a-f0-9]{64}$/.test(value.nextSha256) ||
    typeof value.emailId !== "string" ||
    typeof value.actorUserId !== "string" ||
    !["up", "down", "comment"].includes(value.signal ?? "")
  ) {
    throw new Error("Taste proposal metadata is invalid");
  }
  return value as TasteProposalRecord;
}

function replaceJson(file: string, record: TasteProposalRecord, temp: string): void {
  writeExclusive(temp, `${JSON.stringify(record, null, 2)}\n`);
  fs.renameSync(temp, file);
  fs.chmodSync(file, 0o600);
}

function boundedIdentity(name: string, value: string): string {
  if (!value || value.length > 256 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new Error(`${name} is invalid`);
  }
  return value;
}

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

import { afterEach, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { applyTasteProposal, stageTasteProposal } from "../src/taste-proposals";

const CURRENT = `# Taste\n\n## Important\n\nMessages from people I work with.\n\n## Ignore\n\nGeneric promotional newsletters and routine receipts.\n`;
const NEXT = CURRENT.replace(
  "Messages from people I work with.",
  "Messages from people I work with, especially when a decision or response is clearly required.",
);
const roots: string[] = [];

afterEach(() => {
  while (roots.length) fs.rmSync(roots.pop()!, { recursive: true, force: true });
});

function stateDir(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-taste-proposal-"));
  roots.push(root);
  fs.writeFileSync(path.join(root, "taste.md"), CURRENT, { mode: 0o600 });
  return root;
}

describe("human-reviewed taste proposals", () => {
  test("staging never changes taste.md and an exact reviewed proposal applies with backup", () => {
    const state = stateDir();
    const proposal = stageTasteProposal({
      stateDir: state,
      current: CURRENT,
      next: NEXT,
      emailId: "mail-1",
      signal: "up",
      actorUserId: "U1",
      now: 1000,
      randomId: "deadbeef",
    });

    expect(fs.readFileSync(path.join(state, "taste.md"), "utf8")).toBe(CURRENT);
    expect(proposal.status).toBe("pending");
    const applied = applyTasteProposal({
      stateDir: state,
      proposalId: proposal.proposalId,
      appliedBy: "local-reviewer",
      now: 2000,
      randomId: "cafebabe",
    });
    expect(applied.status).toBe("applied");
    expect(fs.readFileSync(path.join(state, "taste.md"), "utf8")).toBe(`${NEXT.trim()}\n`);
    expect(fs.readdirSync(path.join(state, "taste-history"))).toHaveLength(1);
  });

  test("tampered and stale proposals fail without changing taste.md", () => {
    const state = stateDir();
    const tampered = stageTasteProposal({
      stateDir: state,
      current: CURRENT,
      next: NEXT,
      emailId: "mail-2",
      signal: "down",
      actorUserId: "U1",
      now: 3000,
      randomId: "aaaabbbb",
    });
    fs.appendFileSync(path.join(state, "taste-proposals", tampered.candidateFile), "tampered\n");
    expect(() => applyTasteProposal({ stateDir: state, proposalId: tampered.proposalId, appliedBy: "reviewer" })).toThrow(
      "candidate hash mismatch",
    );
    expect(fs.readFileSync(path.join(state, "taste.md"), "utf8")).toBe(CURRENT);

    const stale = stageTasteProposal({
      stateDir: state,
      current: CURRENT,
      next: NEXT,
      emailId: "mail-3",
      signal: "up",
      actorUserId: "U1",
      now: 4000,
      randomId: "ccccdddd",
    });
    fs.writeFileSync(path.join(state, "taste.md"), `${CURRENT}\n`, { mode: 0o600 });
    expect(() => applyTasteProposal({ stateDir: state, proposalId: stale.proposalId, appliedBy: "reviewer" })).toThrow(
      "taste.md changed",
    );
  });
});

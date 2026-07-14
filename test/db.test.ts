import { afterAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { appendDecision, Store } from "../src/db";

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-test-"));
const store = new Store(path.join(dir, "test.db"));

afterAll(() => {
  store.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("Store", () => {
  test("seen dedupe", () => {
    expect(store.isSeen("m1")).toBe(false);
    store.markSeen(["m1", "m2"]);
    store.markSeen(["m2"]); // idempotent
    expect(store.isSeen("m1")).toBe(true);
    expect(store.isSeen("m3")).toBe(false);
  });

  test("thread lifecycle", () => {
    store.createThread("111.222", "email-1");
    const row = store.getThread("111.222");
    expect(row?.email_id).toBe("email-1");
    expect(row?.session_id).toBeNull();
    expect(row?.auto_approve).toBe(0);

    store.setSession("111.222", "sess-abc");
    store.setAutoApprove("111.222", true);
    const updated = store.getThread("111.222");
    expect(updated?.session_id).toBe("sess-abc");
    expect(updated?.auto_approve).toBe(1);

    expect(store.getThread("999.999")).toBeNull();
  });

  test("kv", () => {
    expect(store.kvGet("k")).toBeNull();
    store.kvSet("k", "v1");
    store.kvSet("k", "v2");
    expect(store.kvGet("k")).toBe("v2");
  });
});

describe("appendDecision", () => {
  test("appends valid JSONL", () => {
    appendDecision(dir, { type: "verdict", emailId: "e1", interesting: true });
    appendDecision(dir, { type: "feedback", emailId: "e1", signal: "down" });
    const lines = fs
      .readFileSync(path.join(dir, "decisions.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    expect(lines).toHaveLength(2);
    expect(lines[0].type).toBe("verdict");
    expect(lines[1].signal).toBe("down");
    expect(lines[0].at).toBeString();
    if (process.platform !== "win32") {
      expect(fs.statSync(dir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(path.join(dir, "decisions.jsonl")).mode & 0o777).toBe(0o600);
    }
  });

  test("refuses to append through a decisions log symlink", () => {
    const stateDir = path.join(dir, "symlink-log");
    fs.mkdirSync(stateDir);
    const target = path.join(dir, "unrelated.txt");
    fs.writeFileSync(target, "unchanged");
    fs.symlinkSync(target, path.join(stateDir, "decisions.jsonl"));

    expect(() => appendDecision(stateDir, { type: "feedback", secret: "must-not-write" })).toThrow(
      "regular file",
    );
    expect(fs.readFileSync(target, "utf8")).toBe("unchanged");
  });
});

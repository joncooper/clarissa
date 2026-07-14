import { afterEach, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Store } from "../src/db";
import type { GmailDiscoverySource } from "../src/ingest";
import { discoverGmailMail } from "../src/ingest";

const stores: Store[] = [];
const dirs: string[] = [];

function makeStore(): Store {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarissa-ingest-"));
  dirs.push(dir);
  const store = new Store(path.join(dir, "test.db"));
  stores.push(store);
  return store;
}

afterEach(() => {
  for (const store of stores.splice(0)) store.close();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe("discoverGmailMail", () => {
  test("bootstraps once, then advances by incremental history", async () => {
    const store = makeStore();
    let historyIds = ["13"];
    let incrementalIds = ["m3"];
    let bootstrapCalls = 0;
    const source: GmailDiscoverySource = {
      getAccountProfile: async () => ({
        emailAddress: "Me@Example.com",
        historyId: "12",
        messagesTotal: 2,
        threadsTotal: 2,
      }),
      bootstrapMailbox: async () => {
        bootstrapCalls++;
        return {
          accountEmail: "Me@Example.com",
          cursor: { accountEmail: "Me@Example.com", historyId: "12" },
          messageIds: ["m2", "m1"],
        };
      },
      readHistory: async (cursor) => ({
        kind: "incremental",
        cursor: { accountEmail: cursor.accountEmail, historyId: historyIds.shift()! },
        messageIds: incrementalIds,
      }),
    };

    const first = await discoverGmailMail(source, store, { now: 1_000 });
    expect(first).toEqual({
      accountId: "me@example.com",
      mode: "bootstrap",
      discovered: 2,
      inserted: 2,
      previousHistoryId: null,
      nextHistoryId: "12",
    });
    expect(bootstrapCalls).toBe(1);
    expect(store.listMailItems().map((row) => ({ id: row.message_id, state: row.state, seed: row.bootstrap_seed })))
      .toEqual([
        { id: "m1", state: "pending", seed: 1 },
        { id: "m2", state: "pending", seed: 1 },
      ]);

    const second = await discoverGmailMail(source, store, { now: 2_000 });
    expect(second.mode).toBe("incremental");
    expect(second.previousHistoryId).toBe("12");
    expect(second.nextHistoryId).toBe("13");
    expect(second.inserted).toBe(1);
    expect(store.listMailItems().map((row) => row.message_id)).toEqual(["m1", "m2", "m3"]);
    expect(store.getMailItem("me@example.com", "m3")?.bootstrap_seed).toBe(0);

    incrementalIds = ["m3"];
    historyIds = ["14"];
    const replay = await discoverGmailMail(source, store, { now: 3_000 });
    expect(replay.discovered).toBe(1);
    expect(replay.inserted).toBe(0);
    expect(replay.nextHistoryId).toBe("14");
  });

  test("uses a race-safe full snapshot after Gmail expires the cursor", async () => {
    const store = makeStore();
    store.commitMailDiscovery({
      accountId: "me@example.com",
      expectedHistoryId: null,
      nextHistoryId: "old",
      messages: [{ messageId: "existing" }],
      now: 100,
    });
    expect(store.sealBootstrap("me@example.com", 101)).toBe(1);
    expect(store.getMailItem("me@example.com", "existing")?.state).toBe("pending");
    const source: GmailDiscoverySource = {
      getAccountProfile: async () => ({
        emailAddress: "me@example.com",
        historyId: "new",
        messagesTotal: 2,
        threadsTotal: 2,
      }),
      readHistory: async () => ({
        kind: "full_resync_required",
        reason: "history_expired",
        accountEmail: "me@example.com",
        observedHistoryId: "new",
      }),
      bootstrapMailbox: async () => ({
        accountEmail: "me@example.com",
        cursor: { accountEmail: "me@example.com", historyId: "newer" },
        messageIds: ["existing", "recovered"],
      }),
    };

    const result = await discoverGmailMail(source, store, { now: 200 });
    expect(result.mode).toBe("recovery");
    expect(result.inserted).toBe(1);
    expect(result.previousHistoryId).toBe("old");
    expect(result.nextHistoryId).toBe("newer");
    expect(store.getMailItem("me@example.com", "existing")?.state).toBe("pending");
    expect(store.getMailItem("me@example.com", "recovered")?.state).toBe("pending");
    expect(store.getMailItem("me@example.com", "recovered")?.bootstrap_seed).toBe(0);
  });
});

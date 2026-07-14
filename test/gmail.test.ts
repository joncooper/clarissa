import { describe, expect, test } from "bun:test";
import type { Config } from "../src/config";
import {
  GmailBootstrapLimitError,
  GmailReader,
  isHistoryCursorExpired,
  type GmailApi,
} from "../src/gmail";

function config(): Config {
  return { gmailLabel: "watched" } as Config;
}

function fakeApi(overrides: Partial<GmailApi["users"]> = {}): GmailApi {
  return {
    users: {
      getProfile: async () => ({
        data: { emailAddress: "Me@Example.com", historyId: "100", messagesTotal: 3, threadsTotal: 2 },
      }),
      labels: {
        list: async () => ({ data: { labels: [{ id: "LABEL", name: "watched" }] } }),
      },
      messages: {
        list: async () => ({ data: { messages: [] } }),
        get: async ({ id }) => ({ data: { id, threadId: "thread" } }),
      },
      history: {
        list: async () => ({ data: { history: [], historyId: "100" } }),
      },
      ...overrides,
    },
  };
}

describe("GmailReader pagination", () => {
  test("account-wide mode does not resolve or send a label filter", async () => {
    let labelsListed = false;
    let listArgs: Parameters<GmailApi["users"]["messages"]["list"]>[0] | undefined;
    const api = fakeApi({
      labels: {
        list: async () => {
          labelsListed = true;
          return { data: { labels: [] } };
        },
      },
      messages: {
        list: async (args) => {
          listArgs = args;
          return { data: { messages: [{ id: "m1" }] } };
        },
        get: async ({ id }) => ({ data: { id } }),
      },
    });
    const reader = new GmailReader({ gmailLabel: "*" } as Config, api);

    expect(await reader.listAllMessageIds()).toEqual(["m1"]);
    expect(labelsListed).toBe(false);
    expect(listArgs).not.toHaveProperty("labelIds");
    expect(listArgs).toMatchObject({ includeSpamTrash: true });
  });

  test("walks every message page and deduplicates ids", async () => {
    const tokens: Array<string | undefined> = [];
    const api = fakeApi({
      messages: {
        list: async (args) => {
          tokens.push(args.pageToken);
          if (!args.pageToken) return { data: { messages: [{ id: "m3" }, { id: "m2" }], nextPageToken: "p2" } };
          return { data: { messages: [{ id: "m2" }, { id: "m1" }] } };
        },
        get: async ({ id }) => ({ data: { id } }),
      },
    });
    const reader = new GmailReader(config(), api);

    expect(await reader.listAllMessageIds({ pageSize: 2 })).toEqual(["m3", "m2", "m1"]);
    expect(tokens).toEqual([undefined, "p2"]);
  });

  test("legacy bounded listing still follows pagination up to its exact limit", async () => {
    const api = fakeApi({
      messages: {
        list: async (args) =>
          args.pageToken
            ? { data: { messages: [{ id: "m2" }, { id: "m1" }] } }
            : { data: { messages: [{ id: "m4" }, { id: "m3" }], nextPageToken: "next" } },
        get: async ({ id }) => ({ data: { id } }),
      },
    });
    const reader = new GmailReader(config(), api);
    expect(await reader.listMessageIds(3)).toEqual(["m4", "m3", "m2"]);
  });
});

describe("GmailReader history cursors", () => {
  test("collects message and watched-label additions across history pages", async () => {
    const requests: Array<Parameters<GmailApi["users"]["history"]["list"]>[0]> = [];
    const api = fakeApi({
      history: {
        list: async (args) => {
          requests.push(args);
          if (!args.pageToken) {
            return {
              data: {
                history: [{
                  messagesAdded: [{ message: { id: "m1" } }, { message: { id: "m2" } }],
                  labelsAdded: [
                    { message: { id: "m2" }, labelIds: ["LABEL"] },
                    { message: { id: "ignored" }, labelIds: ["OTHER"] },
                  ],
                }],
                historyId: "105",
                nextPageToken: "p2",
              },
            };
          }
          return {
            data: {
              history: [{
                messagesAdded: [{ message: { id: "m2" } }],
                labelsAdded: [
                  { message: { id: "m3" }, labelIds: ["OTHER", "LABEL"] },
                  { message: {}, labelIds: ["LABEL"] },
                ],
              }],
              historyId: "110",
            },
          };
        },
      },
    });
    const reader = new GmailReader(config(), api);
    const result = await reader.readHistory({ accountEmail: "me@example.com", historyId: "90" }, { pageSize: 25 });

    expect(result).toEqual({
      kind: "incremental",
      cursor: { accountEmail: "Me@Example.com", historyId: "110" },
      messageIds: ["m1", "m2", "m3"],
    });
    expect(requests).toHaveLength(2);
    expect(requests[0]).toMatchObject({
      labelId: "LABEL",
      historyTypes: ["messageAdded", "labelAdded"],
    });
  });

  test("keeps account-wide history on messageAdded without label resolution", async () => {
    let labelsListed = false;
    let request: Parameters<GmailApi["users"]["history"]["list"]>[0] | undefined;
    const api = fakeApi({
      labels: {
        list: async () => {
          labelsListed = true;
          return { data: { labels: [] } };
        },
      },
      history: {
        list: async (args) => {
          request = args;
          return {
            data: {
              history: [{
                messagesAdded: [{ message: { id: "m1" } }],
                labelsAdded: [{ message: { id: "ignored" }, labelIds: ["LABEL"] }],
              }],
              historyId: "101",
            },
          };
        },
      },
    });
    const reader = new GmailReader({ gmailLabel: "*" } as Config, api);

    expect(await reader.listHistoryPage("100")).toMatchObject({ messageIds: ["m1"] });
    expect(labelsListed).toBe(false);
    expect(request).toMatchObject({ historyTypes: ["messageAdded"] });
    expect(request).not.toHaveProperty("labelId");
  });

  test("turns stale Gmail history cursors into an explicit recovery signal", async () => {
    const stale = Object.assign(new Error("startHistoryId too old"), { response: { status: 404 } });
    const api = fakeApi({ history: { list: async () => { throw stale; } } });
    const reader = new GmailReader(config(), api);

    expect(await reader.readHistory({ accountEmail: "me@example.com", historyId: "1" })).toEqual({
      kind: "full_resync_required",
      reason: "history_expired",
      accountEmail: "Me@Example.com",
      observedHistoryId: "100",
    });
    expect(isHistoryCursorExpired(stale)).toBe(true);
    expect(isHistoryCursorExpired(new Error("network"))).toBe(false);
  });

  test("requires recovery instead of applying a cursor from another account", async () => {
    const reader = new GmailReader(config(), fakeApi());
    expect(await reader.readHistory({ accountEmail: "someone@example.com", historyId: "99" })).toEqual({
      kind: "full_resync_required",
      reason: "account_changed",
      accountEmail: "Me@Example.com",
      observedHistoryId: "100",
    });
  });
});

describe("GmailReader bootstrap bounds", () => {
  test("fails closed instead of accumulating more than the configured mailbox bound", async () => {
    let calls = 0;
    const api = fakeApi({
      messages: {
        list: async (args) => {
          calls++;
          return args.pageToken
            ? { data: { messages: [{ id: "m3" }] } }
            : { data: { messages: [{ id: "m1" }, { id: "m2" }], nextPageToken: "next" } };
        },
        get: async ({ id }) => ({ data: { id } }),
      },
    });
    const reader = new GmailReader(config(), api);

    const error = await reader.bootstrapMailbox({ pageSize: 2, maxMessages: 2 }).catch((caught) => caught);
    expect(error).toBeInstanceOf(GmailBootstrapLimitError);
    expect(String(error)).toContain("GMAIL_BOOTSTRAP_MAX_MESSAGES");
    expect(calls).toBe(2);
  });

  test("rechecks the bound after folding race-window history into the snapshot", async () => {
    const api = fakeApi({
      messages: {
        list: async () => ({ data: { messages: [{ id: "m1" }, { id: "m2" }] } }),
        get: async ({ id }) => ({ data: { id } }),
      },
      history: {
        list: async () => ({
          data: {
            history: [{ messagesAdded: [{ message: { id: "m3" } }] }],
            historyId: "100",
          },
        }),
      },
    });
    const reader = new GmailReader(config(), api);

    await expect(reader.bootstrapMailbox({ maxMessages: 2 })).rejects.toBeInstanceOf(GmailBootstrapLimitError);
  });
});

import type { GmailAccountProfile, GmailBootstrapResult, GmailHistoryCursor, GmailHistoryResult } from "./gmail";
import type { Store } from "./db";

export type GmailDiscoverySource = {
  getAccountProfile(): Promise<GmailAccountProfile>;
  readHistory(cursor: GmailHistoryCursor, options?: { pageSize?: number }): Promise<GmailHistoryResult>;
  bootstrapMailbox(options?: { pageSize?: number }): Promise<GmailBootstrapResult>;
};

export type DiscoveryResult = {
  accountId: string;
  mode: "bootstrap" | "incremental" | "recovery";
  discovered: number;
  inserted: number;
  previousHistoryId: string | null;
  nextHistoryId: string;
};

/**
 * Discover Gmail messages with an at-least-once read and an atomic durable
 * enqueue/cursor commit. A crash before commit repeats the read; a crash after
 * commit finds the advanced cursor and already-deduplicated mail items.
 */
export async function discoverGmailMail(
  source: GmailDiscoverySource,
  store: Store,
  options: { pageSize?: number; now?: number } = {},
): Promise<DiscoveryResult> {
  const profile = await source.getAccountProfile();
  const accountId = normalizeAccountId(profile.emailAddress);
  const storedCursor = store.getGmailCursor(accountId);

  if (!storedCursor) {
    const snapshot = await source.bootstrapMailbox({ pageSize: options.pageSize });
    const snapshotAccount = normalizeAccountId(snapshot.accountEmail);
    if (snapshotAccount !== accountId) {
      throw new Error(`Gmail account changed during bootstrap (${accountId} -> ${snapshotAccount})`);
    }
    const committed = store.commitMailDiscovery({
      accountId,
      expectedHistoryId: null,
      nextHistoryId: snapshot.cursor.historyId,
      messages: snapshot.messageIds.map((messageId) => ({ messageId, historyId: snapshot.cursor.historyId })),
      now: options.now,
    });
    return {
      accountId,
      mode: "bootstrap",
      discovered: snapshot.messageIds.length,
      inserted: committed.inserted,
      previousHistoryId: null,
      nextHistoryId: committed.cursor.history_id,
    };
  }

  const history = await source.readHistory(
    { accountEmail: profile.emailAddress, historyId: storedCursor.history_id },
    { pageSize: options.pageSize },
  );
  if (history.kind === "incremental") {
    const committed = store.commitMailDiscovery({
      accountId,
      expectedHistoryId: storedCursor.history_id,
      nextHistoryId: history.cursor.historyId,
      messages: history.messageIds.map((messageId) => ({ messageId, historyId: history.cursor.historyId })),
      now: options.now,
    });
    return {
      accountId,
      mode: "incremental",
      discovered: history.messageIds.length,
      inserted: committed.inserted,
      previousHistoryId: storedCursor.history_id,
      nextHistoryId: committed.cursor.history_id,
    };
  }

  const snapshot = await source.bootstrapMailbox({ pageSize: options.pageSize });
  const snapshotAccount = normalizeAccountId(snapshot.accountEmail);
  if (snapshotAccount !== accountId) {
    throw new Error(`Gmail account changed during recovery (${accountId} -> ${snapshotAccount})`);
  }
  const committed = store.commitMailDiscovery({
    accountId,
    expectedHistoryId: storedCursor.history_id,
    nextHistoryId: snapshot.cursor.historyId,
    messages: snapshot.messageIds.map((messageId) => ({ messageId, historyId: snapshot.cursor.historyId })),
    now: options.now,
  });
  return {
    accountId,
    mode: "recovery",
    discovered: snapshot.messageIds.length,
    inserted: committed.inserted,
    previousHistoryId: storedCursor.history_id,
    nextHistoryId: committed.cursor.history_id,
  };
}

export function normalizeAccountId(emailAddress: string): string {
  const normalized = emailAddress.trim().toLowerCase();
  if (!normalized) throw new Error("Gmail account email must not be empty");
  return normalized;
}

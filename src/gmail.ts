import fs from "node:fs";
import path from "node:path";
import { auth, gmail, type gmail_v1 } from "@googleapis/gmail";
import type { Config } from "./config";

type OAuth2Client = InstanceType<typeof auth.OAuth2>;

// Read-only is enforced by this OAuth scope, not by trusting any model.
export const GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly";
export const OAUTH_REDIRECT = "http://localhost:43110/oauth2callback";

export type Email = {
  id: string;
  threadId: string;
  from: string;
  subject: string;
  date: string;
  body: string;
};

export type GmailAccountProfile = {
  emailAddress: string;
  historyId: string;
  messagesTotal: number;
  threadsTotal: number;
};

export type GmailHistoryCursor = {
  accountEmail: string;
  historyId: string;
};

export type GmailMessagePage = {
  messageIds: string[];
  nextPageToken: string | null;
  resultSizeEstimate: number;
};

export type GmailHistoryPage = {
  messageIds: string[];
  historyId: string | null;
  nextPageToken: string | null;
};

export type GmailHistoryResult =
  | {
      kind: "incremental";
      cursor: GmailHistoryCursor;
      messageIds: string[];
    }
  | {
      kind: "full_resync_required";
      reason: "account_changed" | "history_expired";
      accountEmail: string;
      observedHistoryId: string;
    };

export type GmailBootstrapResult = {
  accountEmail: string;
  cursor: GmailHistoryCursor;
  messageIds: string[];
};

export class GmailBootstrapLimitError extends Error {
  constructor(limit: number) {
    super(
      `Gmail bootstrap exceeds the configured ${limit}-message safety bound; ` +
      "raise GMAIL_BOOTSTRAP_MAX_MESSAGES deliberately or narrow GMAIL_LABEL",
    );
    this.name = "GmailBootstrapLimitError";
  }
}

/** The small Gmail API surface used by GmailReader; injectable for deterministic tests. */
export type GmailApi = {
  users: {
    getProfile(args: { userId: string }): Promise<{ data: gmail_v1.Schema$Profile }>;
    labels: {
      list(args: { userId: string }): Promise<{ data: gmail_v1.Schema$ListLabelsResponse }>;
    };
    messages: {
      list(args: {
        userId: string;
        labelIds?: string[];
        includeSpamTrash?: boolean;
        maxResults: number;
        pageToken?: string;
      }): Promise<{ data: gmail_v1.Schema$ListMessagesResponse }>;
      get(args: {
        userId: string;
        id: string;
        format: string;
      }): Promise<{ data: gmail_v1.Schema$Message }>;
    };
    history: {
      list(args: {
        userId: string;
        startHistoryId: string;
        historyTypes: string[];
        labelId?: string;
        maxResults: number;
        pageToken?: string;
      }): Promise<{ data: gmail_v1.Schema$ListHistoryResponse }>;
    };
  };
};

export function tokenPath(cfg: Config): string {
  return path.join(cfg.stateDir, "gmail-token.json");
}

export function hasToken(cfg: Config): boolean {
  return fs.existsSync(tokenPath(cfg));
}

export function makeOAuthClient(cfg: Config): OAuth2Client {
  const client = new auth.OAuth2(cfg.gmailClientId, cfg.gmailClientSecret, OAUTH_REDIRECT);
  const p = tokenPath(cfg);
  if (fs.existsSync(p)) client.setCredentials(JSON.parse(fs.readFileSync(p, "utf8")));
  // Persist refreshed access tokens so the daemon survives restarts indefinitely.
  client.on("tokens", (tokens) => {
    const current = fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : {};
    fs.writeFileSync(p, JSON.stringify({ ...current, ...tokens }, null, 2), { mode: 0o600 });
  });
  return client;
}

export class GmailReader {
  private gmail: GmailApi;
  private labelId: string | null | undefined;

  constructor(private cfg: Config, gmailClient?: GmailApi) {
    this.gmail = gmailClient ?? (gmail({ version: "v1", auth: makeOAuthClient(cfg) }) as unknown as GmailApi);
  }

  private async resolveLabelId(): Promise<string | null> {
    if (this.labelId !== undefined) return this.labelId;
    if (this.cfg.gmailLabel === "*" || this.cfg.gmailLabel.toLowerCase() === "all") {
      this.labelId = null;
      return null;
    }
    const res = await this.gmail.users.labels.list({ userId: "me" });
    const label = (res.data.labels ?? []).find((l) => l.name === this.cfg.gmailLabel);
    if (!label?.id) {
      throw new Error(`Gmail label "${this.cfg.gmailLabel}" not found — create it in Gmail first.`);
    }
    this.labelId = label.id;
    return label.id;
  }

  async getAccountProfile(): Promise<GmailAccountProfile> {
    const res = await this.gmail.users.getProfile({ userId: "me" });
    const emailAddress = res.data.emailAddress?.trim();
    const historyId = res.data.historyId?.trim();
    if (!emailAddress || !historyId) throw new Error("Gmail profile omitted emailAddress or historyId");
    return {
      emailAddress,
      historyId,
      messagesTotal: res.data.messagesTotal ?? 0,
      threadsTotal: res.data.threadsTotal ?? 0,
    };
  }

  /** One newest-first page currently in the watched label. */
  async listMessagePage(options: { pageToken?: string; pageSize?: number } = {}): Promise<GmailMessagePage> {
    const labelId = await this.resolveLabelId();
    const pageSize = gmailPageSize(options.pageSize ?? 100);
    const res = await this.gmail.users.messages.list({
      userId: "me",
      ...(labelId ? { labelIds: [labelId] } : {}),
      // "All mail" is literal here: Gmail otherwise silently omits Spam and
      // Trash from users.messages.list even without a label filter.
      ...(!labelId ? { includeSpamTrash: true } : {}),
      maxResults: pageSize,
      ...(options.pageToken ? { pageToken: options.pageToken } : {}),
    });
    return {
      messageIds: uniqueIds((res.data.messages ?? []).flatMap((message) => (message.id ? [message.id] : []))),
      nextPageToken: res.data.nextPageToken ?? null,
      resultSizeEstimate: res.data.resultSizeEstimate ?? 0,
    };
  }

  /** Every current message id, following Gmail pagination until exhaustion. */
  async listAllMessageIds(options: { pageSize?: number; maxMessages?: number } = {}): Promise<string[]> {
    const maxMessages = options.maxMessages === undefined ? undefined : positiveInteger("maxMessages", options.maxMessages);
    const ids: string[] = [];
    const seenIds = new Set<string>();
    const seenTokens = new Set<string>();
    let pageToken: string | undefined;
    do {
      const remaining = maxMessages === undefined ? undefined : maxMessages - ids.length;
      if (remaining !== undefined && remaining <= 0) break;
      const page = await this.listMessagePage({
        ...(pageToken ? { pageToken } : {}),
        pageSize: Math.min(options.pageSize ?? 100, remaining ?? 500),
      });
      for (const id of page.messageIds) {
        if (!seenIds.has(id)) {
          ids.push(id);
          seenIds.add(id);
        }
        if (maxMessages !== undefined && ids.length >= maxMessages) break;
      }
      if (!page.nextPageToken) break;
      if (seenTokens.has(page.nextPageToken)) throw new Error("Gmail repeated a message page token");
      seenTokens.add(page.nextPageToken);
      pageToken = page.nextPageToken;
    } while (true);
    return ids;
  }

  /** Newest-first message ids currently in the watched label (legacy bounded API). */
  async listMessageIds(max = 50): Promise<string[]> {
    return this.listAllMessageIds({ pageSize: Math.min(max, 500), maxMessages: max });
  }

  async listHistoryPage(
    startHistoryId: string,
    options: { pageToken?: string; pageSize?: number } = {},
  ): Promise<GmailHistoryPage> {
    if (!startHistoryId.trim()) throw new Error("startHistoryId must not be empty");
    const labelId = await this.resolveLabelId();
    const res = await this.gmail.users.history.list({
      userId: "me",
      startHistoryId,
      // A message can enter a watched label either when it is created or when
      // the label is applied to an existing message. Account-wide mode only
      // needs messageAdded and deliberately preserves its old request shape.
      historyTypes: labelId ? ["messageAdded", "labelAdded"] : ["messageAdded"],
      ...(labelId ? { labelId } : {}),
      maxResults: gmailPageSize(options.pageSize ?? 100),
      ...(options.pageToken ? { pageToken: options.pageToken } : {}),
    });
    const history = res.data.history ?? [];
    return {
      messageIds: uniqueIds(
        history.flatMap((entry) => [
          ...(entry.messagesAdded ?? []).flatMap((added) =>
            added.message?.id ? [added.message.id] : [],
          ),
          ...(labelId
            ? (entry.labelsAdded ?? []).flatMap((added) =>
                added.message?.id && added.labelIds?.includes(labelId) ? [added.message.id] : [],
              )
            : []),
        ]),
      ),
      historyId: res.data.historyId ?? null,
      nextPageToken: res.data.nextPageToken ?? null,
    };
  }

  /** Read all changes after a cursor, returning a typed full-resync signal for stale cursors. */
  async readHistory(
    cursor: GmailHistoryCursor,
    options: { pageSize?: number } = {},
  ): Promise<GmailHistoryResult> {
    const profile = await this.getAccountProfile();
    if (profile.emailAddress.toLowerCase() !== cursor.accountEmail.toLowerCase()) {
      return {
        kind: "full_resync_required",
        reason: "account_changed",
        accountEmail: profile.emailAddress,
        observedHistoryId: profile.historyId,
      };
    }

    const ids: string[] = [];
    const seenIds = new Set<string>();
    const seenTokens = new Set<string>();
    let latestHistoryId = profile.historyId;
    let pageToken: string | undefined;
    try {
      do {
        const page = await this.listHistoryPage(cursor.historyId, {
          ...(pageToken ? { pageToken } : {}),
          pageSize: options.pageSize,
        });
        for (const id of page.messageIds) {
          if (!seenIds.has(id)) {
            ids.push(id);
            seenIds.add(id);
          }
        }
        latestHistoryId = page.historyId ?? latestHistoryId;
        if (!page.nextPageToken) break;
        if (seenTokens.has(page.nextPageToken)) throw new Error("Gmail repeated a history page token");
        seenTokens.add(page.nextPageToken);
        pageToken = page.nextPageToken;
      } while (true);
    } catch (error) {
      if (!isHistoryCursorExpired(error)) throw error;
      return {
        kind: "full_resync_required",
        reason: "history_expired",
        accountEmail: profile.emailAddress,
        observedHistoryId: profile.historyId,
      };
    }

    return {
      kind: "incremental",
      cursor: { accountEmail: profile.emailAddress, historyId: latestHistoryId },
      messageIds: ids,
    };
  }

  /**
   * Race-safe initial/recovery scan: snapshot all ids, then fold in changes
   * observed while pagination was in progress.
   */
  async bootstrapMailbox(options: {
    pageSize?: number;
    maxAttempts?: number;
    maxMessages?: number;
  } = {}): Promise<GmailBootstrapResult> {
    const maxAttempts = positiveInteger("maxAttempts", options.maxAttempts ?? 3);
    const maxMessages = positiveInteger(
      "maxMessages",
      options.maxMessages ?? this.cfg.gmailBootstrapMaxMessages ?? 10_000,
    );
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const before = await this.getAccountProfile();
      const snapshotIds = await this.listAllMessageIds({
        pageSize: options.pageSize,
        maxMessages: maxMessages + 1,
      });
      if (snapshotIds.length > maxMessages) throw new GmailBootstrapLimitError(maxMessages);
      const history = await this.readHistory({ accountEmail: before.emailAddress, historyId: before.historyId }, options);
      if (history.kind === "incremental") {
        const messageIds = uniqueIds([...snapshotIds, ...history.messageIds]);
        if (messageIds.length > maxMessages) throw new GmailBootstrapLimitError(maxMessages);
        return {
          accountEmail: history.cursor.accountEmail,
          cursor: history.cursor,
          messageIds,
        };
      }
    }
    throw new Error(`Unable to establish a stable Gmail history cursor after ${maxAttempts} attempts`);
  }

  async getEmail(id: string): Promise<Email> {
    const res = await this.gmail.users.messages.get({ userId: "me", id, format: "full" });
    const msg = res.data;
    const headers = msg.payload?.headers ?? [];
    const header = (name: string) =>
      headers.find((h) => h.name?.toLowerCase() === name)?.value ?? "";
    return {
      id,
      threadId: msg.threadId ?? "",
      from: header("from"),
      subject: header("subject") || "(no subject)",
      date: header("date"),
      body: extractBody(msg.payload),
    };
  }
}

export function extractBody(payload: gmail_v1.Schema$MessagePart | undefined): string {
  const parts = flattenParts(payload);
  const plain = parts.find((p) => p.mimeType === "text/plain" && p.body?.data);
  if (plain?.body?.data) return decodeB64Url(plain.body.data);
  const html = parts.find((p) => p.mimeType === "text/html" && p.body?.data);
  if (html?.body?.data) return htmlToText(decodeB64Url(html.body.data));
  return "";
}

function flattenParts(p: gmail_v1.Schema$MessagePart | undefined): gmail_v1.Schema$MessagePart[] {
  if (!p) return [];
  return [p, ...(p.parts ?? []).flatMap(flattenParts)];
}

export function decodeB64Url(s: string): string {
  return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
}

export function htmlToText(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|tr|li|h[1-6]|blockquote)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&#0?39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/[ \t]+/g, " ")
    .replace(/ ?\n ?/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function isHistoryCursorExpired(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  const candidate = error as {
    code?: unknown;
    status?: unknown;
    response?: { status?: unknown };
  };
  return candidate.code === 404 || candidate.status === 404 || candidate.response?.status === 404;
}

function uniqueIds(ids: string[]): string[] {
  return [...new Set(ids)];
}

function gmailPageSize(value: number): number {
  return Math.min(positiveInteger("pageSize", value), 500);
}

function positiveInteger(name: string, value: number): number {
  if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`);
  return value;
}

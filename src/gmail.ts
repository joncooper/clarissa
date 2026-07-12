import fs from "node:fs";
import path from "node:path";
import { google } from "googleapis";
import type { gmail_v1 } from "googleapis";
import type { OAuth2Client } from "googleapis-common";
import type { Config } from "./config";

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

export function tokenPath(cfg: Config): string {
  return path.join(cfg.stateDir, "gmail-token.json");
}

export function hasToken(cfg: Config): boolean {
  return fs.existsSync(tokenPath(cfg));
}

export function makeOAuthClient(cfg: Config): OAuth2Client {
  const client = new google.auth.OAuth2(cfg.gmailClientId, cfg.gmailClientSecret, OAUTH_REDIRECT);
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
  private gmail: gmail_v1.Gmail;
  private labelId: string | null = null;

  constructor(private cfg: Config) {
    this.gmail = google.gmail({ version: "v1", auth: makeOAuthClient(cfg) });
  }

  private async resolveLabelId(): Promise<string> {
    if (this.labelId) return this.labelId;
    const res = await this.gmail.users.labels.list({ userId: "me" });
    const label = (res.data.labels ?? []).find((l) => l.name === this.cfg.gmailLabel);
    if (!label?.id) {
      throw new Error(`Gmail label "${this.cfg.gmailLabel}" not found — create it in Gmail first.`);
    }
    this.labelId = label.id;
    return label.id;
  }

  /** Newest-first message ids currently in the watched label. */
  async listMessageIds(max = 50): Promise<string[]> {
    const labelId = await this.resolveLabelId();
    const res = await this.gmail.users.messages.list({
      userId: "me",
      labelIds: [labelId],
      maxResults: max,
    });
    return (res.data.messages ?? []).flatMap((m) => (m.id ? [m.id] : []));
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

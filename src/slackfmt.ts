/** Best-effort markdown → Slack mrkdwn. Covers what models actually emit. */
export function mdToMrkdwn(s: string): string {
  // Normalize invisible layout controls, make every Markdown link destination
  // explicit, then escape Slack's own <url|label>/mention syntax. Only the
  // small subset of formatting introduced below remains active.
  return escapeMrkdwn(renderVisibleMarkdownLinks(normalizeModelText(s)))
    .replace(/^#{1,6}\s+(.*)$/gm, "*$1*")
    .replace(/\*\*([^*\n]+)\*\*/g, "*$1*")
    .replace(/^(\s*)[-*]\s+/gm, "$1• ");
}

/** Split text into Slack-safe chunks, preferring paragraph then line boundaries. */
export function chunkText(s: string, max = 3800): string[] {
  const text = s.trim();
  if (text.length <= max) return text ? [text] : [];
  const chunks: string[] = [];
  let rest = text;
  while (rest.length > max) {
    let cut = rest.lastIndexOf("\n\n", max);
    if (cut < max * 0.5) cut = rest.lastIndexOf("\n", max);
    if (cut < max * 0.5) cut = rest.lastIndexOf(" ", max);
    if (cut <= 0) cut = max;
    chunks.push(rest.slice(0, cut).trim());
    rest = rest.slice(cut).trim();
  }
  if (rest) chunks.push(rest);
  return chunks;
}

export function truncate(s: string, n: number): string {
  return s.length <= n ? s : s.slice(0, n - 1) + "…";
}

/** Normalize untrusted content before placing it in a Slack plain_text object. */
export function normalizeSlackPlainText(value: string, maxChars: number, fallback = ""): string {
  const normalized = value
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/gu, " ")
    .replace(/\s+/gu, " ")
    .trim();
  return truncate(normalized || fallback, maxChars);
}

/** Escape untrusted text (subjects, senders) for mrkdwn blocks. */
export function escapeMrkdwn(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "&#124;");
}

/**
 * Parse Markdown links without emitting Slack's destination-hiding
 * <url|label> form. The canonical URL and its effective host stay visible.
 */
function renderVisibleMarkdownLinks(input: string): string {
  let out = "";
  let cursor = 0;
  while (cursor < input.length) {
    const openLabel = input.indexOf("[", cursor);
    if (openLabel < 0) return out + input.slice(cursor);
    out += input.slice(cursor, openLabel);

    const closeLabel = findBalanced(input, openLabel, "[", "]");
    if (closeLabel < 0 || input[closeLabel + 1] !== "(") {
      out += input[openLabel];
      cursor = openLabel + 1;
      continue;
    }
    const closeDestination = findBalanced(input, closeLabel + 1, "(", ")");
    if (closeDestination < 0) {
      out += input[openLabel];
      cursor = openLabel + 1;
      continue;
    }

    const label = input.slice(openLabel + 1, closeLabel).trim();
    const rawDestination = input.slice(closeLabel + 2, closeDestination).trim();
    const destination = visibleHttpDestination(rawDestination);
    if (!destination) {
      // Malformed/non-HTTP syntax stays literal, so its destination is still
      // visible and Slack cannot turn it into a hidden-label link.
      out += input.slice(openLabel, closeDestination + 1);
    } else {
      out += label
        ? `${label} — ${destination.url} (host: ${destination.host})`
        : `${destination.url} (host: ${destination.host})`;
    }
    cursor = closeDestination + 1;
  }
  return out;
}

function findBalanced(input: string, start: number, open: string, close: string): number {
  let depth = 0;
  for (let i = start; i < input.length; i++) {
    if (input[i] === "\\") {
      i++;
      continue;
    }
    if (input[i] === open) depth++;
    else if (input[i] === close && --depth === 0) return i;
  }
  return -1;
}

function visibleHttpDestination(raw: string): { url: string; host: string } | null {
  if (!raw || /[\s<>|]/u.test(raw)) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return { url: url.href, host: url.host };
  } catch {
    return null;
  }
}

function normalizeModelText(value: string): string {
  return value
    .replace(/\r\n?/gu, "\n")
    .replace(/\t/gu, " ")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/gu, "�");
}

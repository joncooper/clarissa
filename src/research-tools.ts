// The research tool façade: search / read_page / quick_answer as in-process
// SDK MCP tools. All policy is deterministic code in the handlers:
//   - search & quick_answer auto-run (a query can only reach the provider)
//     and record the URLs they return
//   - read_page only accepts a URL recorded from results or present verbatim
//     in the email (an injected URL can't carry appended secrets), and asks
//     Jon before fetching unless the thread is on approve-all
// Providers are backends behind this interface — swap without touching policy.
import { z } from "zod";
import { createSdkMcpServer, tool } from "@anthropic-ai/claude-agent-sdk";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { Config } from "./config";
import { type ApprovalContext, postActionLine, requestApproval } from "./approval";
import { truncate } from "./slackfmt";

export const RESEARCH_SERVER_NAME = "research";
export const RESEARCH_TOOL_PREFIX = `mcp__${RESEARCH_SERVER_NAME}__`;

const MAX_PAGE_CHARS = 20_000;

/** Research works with a direct Exa key OR keyless via an agentgateway base URL. */
export function exaConfigured(cfg: Config): boolean {
  return Boolean(cfg.exaApiKey || cfg.exaBaseUrl);
}

function perplexityConfigured(cfg: Config): boolean {
  return Boolean(cfg.perplexityApiKey || cfg.perplexityBaseUrl);
}

export type ResearchToolDeps = {
  cfg: Config;
  approval: ApprovalContext;
  emailUrls: Set<string>;
  getAutoApprove: () => boolean;
  setAutoApprove: () => void;
};

export function makeResearchServer(deps: ResearchToolDeps) {
  const { cfg, approval } = deps;
  // Session-scoped: URLs that may be read. Seeded from the email, grown by
  // search results. Resets per run — a resumed session re-earns its URLs.
  const allowedUrls = new Set<string>(deps.emailUrls);

  const search = tool(
    "search",
    "Search the web. Returns titles, URLs, published dates, and snippets. Only URLs returned by search (or links present in the email itself) can be read with read_page.",
    { query: z.string().describe("Web search query") },
    async ({ query }): Promise<CallToolResult> => {
      postActionLine(approval, `⚙️ *search*: \`${truncate(query, 300)}\``);
      try {
        const results = await exaSearch(cfg, query);
        for (const r of results) allowedUrls.add(normalizeUrl(r.url));
        return ok(formatResults(results));
      } catch (err) {
        return toolError(`search failed: ${message(err)}`);
      }
    },
  );

  const readPage = tool(
    "read_page",
    "Fetch the readable text of one page. The url must be copied exactly from a search result, quick_answer source, or a link in the email — arbitrary URLs are rejected.",
    { url: z.string().describe("Exact URL from a search result or the email") },
    async ({ url }): Promise<CallToolResult> => {
      if (!allowedUrls.has(normalizeUrl(url))) {
        postActionLine(approval, `⛔ *read_page*: ${truncate(url, 300)} — blocked (URL not from a search result or the email)`);
        return toolError(
          "Blocked: that URL didn't come from a search result, quick_answer source, or the email. Search first, then read the exact result URL.",
        );
      }
      if (deps.getAutoApprove()) {
        postActionLine(approval, `⚙️ *read_page*: ${truncate(url, 300)} — auto-approved`);
      } else {
        const decision = await requestApproval(approval, `*read_page*: ${truncate(url, 300)}`);
        if (decision === "allow_all") deps.setAutoApprove();
        else if (decision !== "allow") {
          return toolError(
            decision === "deny"
              ? "Jon denied reading this page. Adjust your approach or conclude with what you have."
              : "No approval arrived in time. Conclude with what you have.",
          );
        }
      }
      try {
        const text = await exaContents(cfg, url);
        return ok(truncate(text, MAX_PAGE_CHARS) || "(no extractable text on that page)");
      } catch (err) {
        return toolError(`read_page failed: ${message(err)}`);
      }
    },
  );

  const quickAnswer = perplexityConfigured(cfg)
    ? tool(
        "quick_answer",
        "Ask a focused factual question and get a short synthesized answer with source URLs (Perplexity). Good for side-facts; use search + read_page for anything you need to verify yourself.",
        { question: z.string().describe("A focused factual question") },
        async ({ question }): Promise<CallToolResult> => {
          postActionLine(approval, `⚙️ *quick_answer*: \`${truncate(question, 300)}\``);
          try {
            const { answer, sources } = await perplexityAsk(cfg, question);
            for (const s of sources) allowedUrls.add(normalizeUrl(s));
            const sourceLines = sources.length
              ? `\n\nSources:\n${sources.map((s) => `- ${s}`).join("\n")}`
              : "";
            return ok(answer + sourceLines);
          } catch (err) {
            return toolError(`quick_answer failed: ${message(err)}`);
          }
        },
      )
    : null;

  return createSdkMcpServer({
    name: RESEARCH_SERVER_NAME,
    version: "1.0.0",
    tools: quickAnswer ? [search, readPage, quickAnswer] : [search, readPage],
  });
}

// ---- providers ----

type ExaResult = { title?: string; url: string; publishedDate?: string; text?: string };

// Base URLs default to the providers; point them at agentgateway
// (EXA_BASE_URL / PERPLEXITY_BASE_URL) and the key headers are omitted —
// the gateway injects credentials at egress and the daemon never holds them.
function exaHeaders(cfg: Config): Record<string, string> {
  return {
    "content-type": "application/json",
    ...(cfg.exaApiKey ? { "x-api-key": cfg.exaApiKey } : {}),
  };
}

async function exaSearch(cfg: Config, query: string): Promise<ExaResult[]> {
  const res = await fetch(`${cfg.exaBaseUrl ?? "https://api.exa.ai"}/search`, {
    method: "POST",
    headers: exaHeaders(cfg),
    body: JSON.stringify({
      query,
      numResults: 8,
      type: "auto",
      contents: { text: { maxCharacters: 1200 } },
    }),
  });
  if (!res.ok) throw new Error(`Exa /search HTTP ${res.status}: ${truncate(await res.text(), 200)}`);
  const data = (await res.json()) as { results?: ExaResult[] };
  return data.results ?? [];
}

async function exaContents(cfg: Config, url: string): Promise<string> {
  const res = await fetch(`${cfg.exaBaseUrl ?? "https://api.exa.ai"}/contents`, {
    method: "POST",
    headers: exaHeaders(cfg),
    body: JSON.stringify({ urls: [url], text: true }),
  });
  if (!res.ok) throw new Error(`Exa /contents HTTP ${res.status}: ${truncate(await res.text(), 200)}`);
  const data = (await res.json()) as { results?: Array<{ text?: string }> };
  return data.results?.[0]?.text ?? "";
}

async function perplexityAsk(cfg: Config, question: string): Promise<{ answer: string; sources: string[] }> {
  const res = await fetch(`${cfg.perplexityBaseUrl ?? "https://api.perplexity.ai"}/chat/completions`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(cfg.perplexityApiKey ? { authorization: `Bearer ${cfg.perplexityApiKey}` } : {}),
    },
    body: JSON.stringify({ model: "sonar", messages: [{ role: "user", content: question }] }),
  });
  if (!res.ok) throw new Error(`Perplexity HTTP ${res.status}: ${truncate(await res.text(), 200)}`);
  const data = (await res.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
    citations?: string[];
    search_results?: Array<{ url?: string }>;
  };
  const answer = data.choices?.[0]?.message?.content ?? "(no answer)";
  const sources =
    data.citations ?? data.search_results?.flatMap((r) => (r.url ? [r.url] : [])) ?? [];
  return { answer, sources };
}

// ---- pure helpers (tested) ----

export function normalizeUrl(u: string): string {
  return u.trim().replace(/[.,;:!?'"]+$/, "").replace(/\/+$/, "");
}

export function extractUrls(text: string): Set<string> {
  const out = new Set<string>();
  for (const m of text.matchAll(/https?:\/\/[^\s<>"'()\[\]]+/g)) out.add(normalizeUrl(m[0]));
  return out;
}

export function formatResults(results: ExaResult[]): string {
  if (!results.length) return "No results.";
  return results
    .map((r, i) => {
      const date = r.publishedDate ? ` (${r.publishedDate.slice(0, 10)})` : "";
      const snippet = r.text ? `\n   ${truncate(r.text.replace(/\s+/g, " "), 300)}` : "";
      return `${i + 1}. ${r.title ?? "(untitled)"}${date}\n   ${r.url}${snippet}`;
    })
    .join("\n");
}

function ok(text: string): CallToolResult {
  return { content: [{ type: "text", text }] };
}
function toolError(text: string): CallToolResult {
  return { content: [{ type: "text", text }], isError: true };
}
function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

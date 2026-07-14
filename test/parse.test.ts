import { describe, expect, test } from "bun:test";
import { parseVerdicts } from "../src/triage";
import { splitReport } from "../src/research";
import { extractUrls, formatResults, normalizeUrl } from "../src/research-tools";
import { decodeB64Url, htmlToText } from "../src/gmail";
import { chunkText, escapeMrkdwn, mdToMrkdwn, truncate } from "../src/slackfmt";

describe("parseVerdicts", () => {
  test("plain JSON array", () => {
    const out = parseVerdicts(
      '[{"id":"a","interesting":true,"reason":"human","confidence":0.9}]',
      ["a"],
    );
    expect(out).toEqual([{ id: "a", interesting: true, reason: "human", confidence: 0.9 }]);
  });

  test("fenced output with prose around it", () => {
    const text = 'Here you go:\n```json\n[{"id":"a","interesting":false,"reason":"spam","confidence":1}]\n```\nDone.';
    const out = parseVerdicts(text, ["a"]);
    expect(out[0]?.interesting).toBe(false);
  });

  test("missing ids get a safe default", () => {
    const out = parseVerdicts('[{"id":"a","interesting":true,"reason":"x","confidence":0.5}]', ["a", "b"]);
    expect(out).toHaveLength(2);
    expect(out[1]).toMatchObject({ id: "b", interesting: false, confidence: 0 });
  });

  test("clamps confidence and coerces junk", () => {
    const out = parseVerdicts('[{"id":"a","interesting":true,"reason":7,"confidence":9}]', ["a"]);
    expect(out[0]?.confidence).toBe(1);
    expect(out[0]?.reason).toBe("(no reason given)");
  });

  test("throws when there is no array", () => {
    expect(() => parseVerdicts("sorry, I cannot", ["a"])).toThrow();
  });
});

describe("splitReport", () => {
  test("splits on HIGHLIGHTS / FULL REPORT markers", () => {
    const text = "HIGHLIGHTS\nThe takeaway.\n- a\n- b\n\nFULL REPORT\nLong detail here with sources.";
    const { highlights, full } = splitReport(text);
    expect(highlights).toBe("The takeaway.\n- a\n- b");
    expect(full).toBe(text);
  });

  test("tolerates markdown-styled markers", () => {
    const text = "## HIGHLIGHTS\nShort.\n\n## FULL REPORT\nDetail.";
    const { highlights } = splitReport(text);
    expect(highlights).toBe("Short.");
  });

  test("no markers: short text passes through, long text truncates highlights", () => {
    expect(splitReport("just an answer")).toEqual({ highlights: "just an answer", full: "just an answer" });
    const long = "x".repeat(3000);
    const { highlights, full } = splitReport(long);
    expect(full).toBe(long);
    expect(highlights.length).toBeLessThanOrEqual(1201);
    expect(highlights.endsWith("…")).toBe(true);
  });
});

describe("gmail body extraction", () => {
  test("decodeB64Url handles url-safe alphabet", () => {
    const encoded = Buffer.from("hello?>", "utf8").toString("base64url");
    expect(decodeB64Url(encoded)).toBe("hello?>");
  });

  test("htmlToText strips tags, styles, entities", () => {
    const html =
      "<html><style>.a{color:red}</style><body><h1>Hi&nbsp;Jon</h1><p>Line one</p><p>A &amp; B &lt;ok&gt;</p><script>evil()</script></body></html>";
    const text = htmlToText(html);
    expect(text).toContain("Hi Jon");
    expect(text).toContain("A & B <ok>");
    expect(text).not.toContain("evil");
    expect(text).not.toContain("color:red");
    expect(text).not.toContain("<p>");
  });
});

describe("research-tools helpers", () => {
  test("normalizeUrl strips trailing punctuation and slashes", () => {
    expect(normalizeUrl("https://a.test/x.")).toBe("https://a.test/x");
    expect(normalizeUrl("https://a.test/x/")).toBe("https://a.test/x");
    expect(normalizeUrl("https://a.test/x?q=1,")).toBe("https://a.test/x?q=1");
    expect(normalizeUrl("  https://a.test ")).toBe("https://a.test");
  });

  test("extractUrls pulls normalized links out of email text", () => {
    const urls = extractUrls(
      "See https://example.com/report. Also (https://foo.test/a/) and <https://bar.test/x?y=2>.",
    );
    expect(urls).toEqual(
      new Set(["https://example.com/report", "https://foo.test/a", "https://bar.test/x?y=2"]),
    );
  });

  test("extractUrls: allowlist membership matches re-normalized URLs", () => {
    const urls = extractUrls("link: https://site.test/page/");
    expect(urls.has(normalizeUrl("https://site.test/page"))).toBe(true);
    expect(urls.has(normalizeUrl("https://site.test/page?leak=secret"))).toBe(false);
  });

  test("formatResults renders numbered results and handles empty", () => {
    expect(formatResults([])).toBe("No results.");
    const out = formatResults([
      { title: "Acme raises B", url: "https://n.test/1", publishedDate: "2026-05-01T00:00:00Z", text: "Acme  raised   $40M" },
      { url: "https://n.test/2" },
    ]);
    expect(out).toContain("1. Acme raises B (2026-05-01)");
    expect(out).toContain("https://n.test/1");
    expect(out).toContain("Acme raised $40M");
    expect(out).toContain("2. (untitled)");
  });
});

describe("slackfmt", () => {
  test("mdToMrkdwn converts headers, bold, bullets, links", () => {
    const out = mdToMrkdwn("## Title\n**bold** and [link](https://x.test/a)\n- item");
    expect(out).toBe("*Title*\n*bold* and link — https://x.test/a (host: x.test)\n• item");
  });

  test("mdToMrkdwn neutralizes Slack mentions and model-authored link syntax", () => {
    const out = mdToMrkdwn("<!channel> <@U123> <https://evil.test|trusted> [source](https://safe.test)");
    expect(out).toBe(
      "&lt;!channel&gt; &lt;@U123&gt; &lt;https://evil.test&#124;trusted&gt; source — https://safe.test/ (host: safe.test)",
    );
  });

  test("keeps a phishing link's actual destination and host visible", () => {
    const out = mdToMrkdwn("[OpenAI account login](https://evil.example/phish)");
    expect(out).toBe("OpenAI account login — https://evil.example/phish (host: evil.example)");
    expect(out).not.toContain("<https://");
  });

  test("neutralizes Slack link delimiters, controls, and bidi overrides", () => {
    const out = mdToMrkdwn("<https://evil.test|trusted>\u0000\u202eend");
    expect(out).toBe("&lt;https://evil.test&#124;trusted&gt;��end");
    expect(out).not.toMatch(/[<>|\u0000\u202e]/u);
  });

  test("chunkText respects max and keeps content", () => {
    const para = "word ".repeat(300).trim();
    const text = [para, para, para].join("\n\n");
    const chunks = chunkText(text, 2000);
    expect(chunks.length).toBeGreaterThan(1);
    for (const c of chunks) expect(c.length).toBeLessThanOrEqual(2000);
    expect(chunks.join(" ").replace(/\s+/g, " ")).toBe(text.replace(/\s+/g, " "));
  });

  test("truncate and escapeMrkdwn", () => {
    expect(truncate("abcdef", 4)).toBe("abc…");
    expect(escapeMrkdwn("a<b>&c")).toBe("a&lt;b&gt;&amp;c");
    expect(escapeMrkdwn("<url|label>")).toBe("&lt;url&#124;label&gt;");
  });
});

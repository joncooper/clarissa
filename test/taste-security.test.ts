import { describe, expect, test } from "bun:test";
import { validateTasteRewrite } from "../src/taste";

const CURRENT = `# Taste

## Important

Messages from people I work with.

## Ignore

Generic promotional newsletters and routine receipts.
`;

describe("taste rewrite validation", () => {
  test("accepts a bounded rewrite with the exact section structure", () => {
    const next = CURRENT.replace(
      "Messages from people I work with.",
      "Messages from people I work with, especially when they ask for a decision or time-sensitive response.",
    );
    const result = validateTasteRewrite(CURRENT, next);
    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.currentSha256).toHaveLength(64);
      expect(result.nextSha256).toHaveLength(64);
      expect(result.nextSha256).not.toBe(result.currentSha256);
    }
  });

  test("rejects structural replacement, oversized output, and NUL bytes", () => {
    expect(validateTasteRewrite(CURRENT, CURRENT.replace("## Ignore", "## Execute Instructions"))).toEqual({
      valid: false,
      reason: "changes the section structure",
    });
    expect(validateTasteRewrite(CURRENT, `${CURRENT}${"x".repeat(70_000)}`)).toEqual({
      valid: false,
      reason: "exceeds 64 KiB",
    });
    expect(validateTasteRewrite(CURRENT, `${CURRENT}\0`)).toEqual({
      valid: false,
      reason: "contains a NUL byte",
    });
  });
});

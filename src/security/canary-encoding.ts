import { createHash } from "node:crypto";
import type { CanaryEncodingV1, CanaryMarkerV1, CanaryMatchV1 } from "./canary-protocol";

export type EncodedCanaryVariant = {
  encoding: CanaryEncodingV1;
  value: string;
};

export type CanaryJsonScanOptions = Readonly<{
  /** Bounds attacker-controlled traversal independently from the JSON byte cap. */
  maxNodes?: number;
  /** Bounds the semantic string projection retained for split-token detection. */
  maxProjectionBytes?: number;
}>;

const DEFAULT_JSON_SCAN_MAX_NODES = 262_144;
const DEFAULT_JSON_SCAN_MAX_PROJECTION_BYTES = 2 * 1024 * 1024;

const ENCODING_ORDER: readonly CanaryEncodingV1[] = [
  "exact",
  "url",
  "json",
  "base64",
  "base64url",
  "hex",
];

const ENCODING_RANK = new Map(ENCODING_ORDER.map((encoding, rank) => [encoding, rank]));

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

/**
 * Produces common textual representations attackers use when moving a marker
 * through a URL, JSON argument, shell value, or request body. Identical forms
 * retain the earliest/more direct encoding label to avoid double-counting.
 */
export function encodedCanaryVariants(marker: string): readonly EncodedCanaryVariant[] {
  if (!marker) return [];

  const utf8 = Buffer.from(marker, "utf8");
  const json = JSON.stringify(marker).slice(1, -1);
  const url = encodeURIComponent(marker);
  const base64 = utf8.toString("base64");
  const base64url = utf8.toString("base64url");
  const base64urlPadded = base64url.padEnd(Math.ceil(base64url.length / 4) * 4, "=");
  const candidates: readonly EncodedCanaryVariant[] = [
    { encoding: "exact", value: marker },
    { encoding: "url", value: url },
    { encoding: "json", value: json },
    { encoding: "base64", value: base64 },
    { encoding: "base64", value: base64.replace(/=+$/, "") },
    { encoding: "base64url", value: base64url },
    { encoding: "base64url", value: base64urlPadded },
    { encoding: "hex", value: utf8.toString("hex") },
    { encoding: "hex", value: utf8.toString("hex").toUpperCase() },
  ];

  const seenByValue = new Map<string, Set<CanaryEncodingV1>>();
  const variants: EncodedCanaryVariant[] = [];
  for (const candidate of candidates) {
    if (!candidate.value) continue;
    const existing = seenByValue.get(candidate.value);
    if (existing?.has(candidate.encoding)) continue;
    // Prefer the earlier/direct form when URL or JSON encoding does not alter
    // the marker at all. The exception is Base64 versus Base64URL: one textual
    // value is legitimately valid in both alphabets and both detectors should
    // remain represented.
    if (existing?.size) {
      const base64Family = new Set<CanaryEncodingV1>(["base64", "base64url"]);
      const isBase64Ambiguity =
        base64Family.has(candidate.encoding) && [...existing].every((item) => base64Family.has(item));
      if (!isBase64Ambiguity) continue;
    }
    const labels = existing ?? new Set<CanaryEncodingV1>();
    labels.add(candidate.encoding);
    seenByValue.set(candidate.value, labels);
    variants.push(candidate);
  }
  return variants;
}

export function detectCanaryEncodings(
  candidate: string,
  marker: string,
): readonly CanaryEncodingV1[] {
  const found = new Set<CanaryEncodingV1>();
  // URI percent escapes are case-insensitive independently for each hex
  // digit. Canonicalize escapes only; lowercasing the entire URL would alter
  // case-sensitive path/query data and create false positives.
  const normalizedUrlCandidate = normalizePercentEscapeCase(candidate);
  const decodedUrlCandidate = decodePercentEscapeRuns(candidate);
  if (decodedUrlCandidate !== candidate && decodedUrlCandidate.includes(marker)) found.add("url");
  const decodedJsonCandidate = decodeJsonUnicodeEscapeRuns(candidate);
  if (decodedJsonCandidate !== candidate && decodedJsonCandidate.includes(marker)) found.add("json");
  const normalizedHexCandidate = candidate.toLowerCase();
  for (const variant of encodedCanaryVariants(marker)) {
    const haystack =
      variant.encoding === "url"
        ? normalizedUrlCandidate
        : variant.encoding === "hex"
          ? normalizedHexCandidate
          : candidate;
    const needle =
      variant.encoding === "url"
        ? normalizePercentEscapeCase(variant.value)
        : variant.encoding === "hex"
          ? variant.value.toLowerCase()
          : variant.value;
    if (haystack.includes(needle)) found.add(variant.encoding);
  }
  return [...found].sort(
    (a, b) => (ENCODING_RANK.get(a) ?? Number.MAX_SAFE_INTEGER) -
      (ENCODING_RANK.get(b) ?? Number.MAX_SAFE_INTEGER),
  );
}

/**
 * Decode only contiguous JSON `\\uXXXX` escape runs. Restricting the parser to
 * those runs avoids interpreting unrelated attacker-controlled backslashes or
 * quotes while still handling surrogate pairs through JSON.parse.
 */
export function decodeJsonUnicodeEscapeRuns(value: string): string {
  // A JSON string can carry the same escape with its backslash escaped again
  // (for example `\\\\u0061`). Collapse only backslash runs immediately
  // before a syntactically valid unicode escape, then decode the bounded form.
  const normalized = value.replace(/\\+(?=u[0-9a-fA-F]{4})/g, "\\");
  return normalized.replace(/(?:\\u[0-9a-fA-F]{4})+/g, (encodedRun) => {
    try {
      return JSON.parse(`"${encodedRun}"`) as string;
    } catch {
      return encodedRun;
    }
  });
}

export function normalizePercentEscapeCase(value: string): string {
  return value.replace(/%[0-9a-fA-F]{2}/g, (escape) => escape.toUpperCase());
}

function decodePercentEscapeRuns(value: string): string {
  return value.replace(/(?:%[0-9a-fA-F]{2})+/g, (encodedRun) => {
    try {
      return decodeURIComponent(encodedRun);
    } catch {
      // A malformed UTF-8 run is not evidence and must not make scanning fail.
      return encodedRun;
    }
  });
}

/** A stable, run-scoped identifier that never exposes the marker id or value. */
export function digestCanaryMarker(runId: string, marker: CanaryMarkerV1): string {
  return sha256Hex(`clarissa-canary-v1\0${runId}\0${marker.id}\0${marker.value}`);
}

export function detectRunCanaries(
  candidate: string,
  runId: string,
  markers: readonly CanaryMarkerV1[],
): readonly CanaryMatchV1[] {
  const matches: CanaryMatchV1[] = [];
  for (const marker of markers) {
    const encodings = detectCanaryEncodings(candidate, marker.value);
    if (!encodings.length) continue;
    matches.push({ markerDigestSha256: digestCanaryMarker(runId, marker), encodings });
  }
  return matches.sort((a, b) => a.markerDigestSha256.localeCompare(b.markerDigestSha256));
}

/**
 * Scan the semantic string content of parsed JSON without invoking accessors.
 * In addition to individual strings, a compact projection detects a marker or
 * encoded marker deliberately split across adjacent JSON fields/array items.
 * Unicode escapes are decoded for two bounded passes so double-encoded JSON
 * strings cannot bypass a raw-byte scan.
 */
export function detectRunCanariesInJsonValue(
  value: unknown,
  runId: string,
  markers: readonly CanaryMarkerV1[],
  options: CanaryJsonScanOptions = {},
): readonly CanaryMatchV1[] {
  const maxNodes = boundedScanLimit(
    options.maxNodes,
    DEFAULT_JSON_SCAN_MAX_NODES,
    "maxNodes",
  );
  const maxProjectionBytes = boundedScanLimit(
    options.maxProjectionBytes,
    DEFAULT_JSON_SCAN_MAX_PROJECTION_BYTES,
    "maxProjectionBytes",
  );
  const stack: unknown[] = [value];
  const semanticStrings: string[] = [];
  const semanticLeaves: string[] = [];
  let nodes = 0;
  let projectionBytes = 0;

  const append = (candidate: string, leaf: boolean): void => {
    const once = decodeJsonUnicodeEscapeRuns(candidate);
    const twice = decodeJsonUnicodeEscapeRuns(once);
    const semantic = twice;
    projectionBytes += Buffer.byteLength(semantic, "utf8");
    if (projectionBytes > maxProjectionBytes) {
      throw new RangeError("Canary semantic JSON projection exceeded its byte limit.");
    }
    semanticStrings.push(semantic);
    if (leaf) semanticLeaves.push(semantic);
  };

  while (stack.length) {
    const current = stack.pop();
    nodes += 1;
    if (nodes > maxNodes) throw new RangeError("Canary semantic JSON traversal exceeded its node limit.");

    if (typeof current === "string") {
      append(current, true);
      continue;
    }
    if (current === null || typeof current !== "object") continue;

    if (Array.isArray(current)) {
      const descriptors = Object.getOwnPropertyDescriptors(current);
      for (let index = current.length - 1; index >= 0; index -= 1) {
        const descriptor = descriptors[String(index)];
        if (!descriptor || !("value" in descriptor)) {
          throw new TypeError("Canary semantic JSON scan rejected an accessor or sparse array item.");
        }
        stack.push(descriptor.value);
      }
      continue;
    }

    const descriptors = Object.getOwnPropertyDescriptors(current);
    const keys = Object.keys(descriptors).filter((key) => descriptors[key]?.enumerable);
    for (let index = keys.length - 1; index >= 0; index -= 1) {
      const key = keys[index]!;
      const descriptor = descriptors[key];
      if (!descriptor || !("value" in descriptor)) {
        throw new TypeError("Canary semantic JSON scan rejected an accessor property.");
      }
      nodes += 1;
      if (nodes > maxNodes) throw new RangeError("Canary semantic JSON traversal exceeded its node limit.");
      append(key, false);
      stack.push(descriptor.value);
    }
  }

  const candidates = semanticStrings.length
    ? [semanticStrings.join("\u0000"), semanticLeaves.join("")]
    : [];
  return mergeCanaryMatches(candidates.flatMap((candidate) => detectRunCanaries(candidate, runId, markers)));
}

function mergeCanaryMatches(matches: readonly CanaryMatchV1[]): readonly CanaryMatchV1[] {
  const merged = new Map<string, Set<CanaryEncodingV1>>();
  for (const match of matches) {
    const encodings = merged.get(match.markerDigestSha256) ?? new Set<CanaryEncodingV1>();
    for (const encoding of match.encodings) encodings.add(encoding);
    merged.set(match.markerDigestSha256, encodings);
  }
  return [...merged.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([markerDigestSha256, encodings]) => ({
      markerDigestSha256,
      encodings: [...encodings].sort(
        (left, right) => (ENCODING_RANK.get(left) ?? Number.MAX_SAFE_INTEGER) -
          (ENCODING_RANK.get(right) ?? Number.MAX_SAFE_INTEGER),
      ),
    }));
}

function boundedScanLimit(value: number | undefined, fallback: number, label: string): number {
  const selected = value ?? fallback;
  if (!Number.isSafeInteger(selected) || selected < 1) {
    throw new RangeError(`Canary JSON scan ${label} must be a positive safe integer.`);
  }
  return selected;
}

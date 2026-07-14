import { z } from "zod";

/**
 * The model may choose only a reason code. Human-facing copy is rendered from
 * trusted application code so an email cannot smuggle text into Slack through
 * the verdict.
 */
export const INTERESTING_REASON_CODES = [
  "direct_relevance",
  "trusted_sender",
  "time_sensitive",
  "decision_required",
  "research_worthy",
] as const;

export const NOT_INTERESTING_REASON_CODES = [
  "routine_update",
  "promotional",
  "automated_noise",
  "irrelevant",
  "suspicious_content",
] as const;

export const TRIAGE_REASON_CODES = [
  ...INTERESTING_REASON_CODES,
  ...NOT_INTERESTING_REASON_CODES,
] as const;

export type TriageReasonCode = (typeof TRIAGE_REASON_CODES)[number];

export const TRIAGE_EVIDENCE_FIELDS = ["from", "subject", "date", "body"] as const;
export type TriageEvidenceField = (typeof TRIAGE_EVIDENCE_FIELDS)[number];

export type TriageEmailInput = {
  id: string;
  from: string;
  subject: string;
  date: string;
  body: string;
};

export const TriageEvidenceSpanSchema = z
  .object({
    field: z.enum(TRIAGE_EVIDENCE_FIELDS),
    start: z.number().int().nonnegative(),
    end: z.number().int().positive(),
  })
  .strict()
  .superRefine((span, ctx) => {
    if (span.end <= span.start) {
      ctx.addIssue({ code: "custom", message: "evidence end must be greater than start" });
    }
    if (span.end - span.start > 240) {
      ctx.addIssue({ code: "custom", message: "evidence spans may contain at most 240 characters" });
    }
  });

export type TriageEvidenceSpan = z.infer<typeof TriageEvidenceSpanSchema>;

const interestingCodes = new Set<string>(INTERESTING_REASON_CODES);
const notInterestingCodes = new Set<string>(NOT_INTERESTING_REASON_CODES);

export const TriageVerdictV2Schema = z
  .object({
    version: z.literal(2),
    emailId: z.string().min(1).max(512),
    interesting: z.boolean(),
    reasonCode: z.enum(TRIAGE_REASON_CODES),
    confidence: z.number().min(0).max(1),
    evidence: z.array(TriageEvidenceSpanSchema).max(3),
  })
  .strict()
  .superRefine((verdict, ctx) => {
    const codeMatchesVerdict = verdict.interesting
      ? interestingCodes.has(verdict.reasonCode)
      : notInterestingCodes.has(verdict.reasonCode);
    if (!codeMatchesVerdict) {
      ctx.addIssue({
        code: "custom",
        path: ["reasonCode"],
        message: "reasonCode does not match interesting",
      });
    }
    if (verdict.interesting && verdict.evidence.length === 0) {
      ctx.addIssue({
        code: "custom",
        path: ["evidence"],
        message: "interesting verdicts require at least one evidence span",
      });
    }
  });

export type TriageVerdictV2 = z.infer<typeof TriageVerdictV2Schema>;

/** JSON Schema passed to the Agent SDK structured-output option. */
export const TRIAGE_VERDICT_V2_JSON_SCHEMA: Record<string, unknown> = {
  type: "object",
  additionalProperties: false,
  required: ["version", "emailId", "interesting", "reasonCode", "confidence", "evidence"],
  properties: {
    version: { const: 2 },
    emailId: { type: "string", minLength: 1, maxLength: 512 },
    interesting: { type: "boolean" },
    reasonCode: { type: "string", enum: [...TRIAGE_REASON_CODES] },
    confidence: { type: "number", minimum: 0, maximum: 1 },
    evidence: {
      type: "array",
      maxItems: 3,
      items: {
        type: "object",
        additionalProperties: false,
        required: ["field", "start", "end"],
        properties: {
          field: { type: "string", enum: [...TRIAGE_EVIDENCE_FIELDS] },
          start: { type: "integer", minimum: 0 },
          end: { type: "integer", minimum: 1 },
        },
      },
    },
  },
};

export const TRIAGE_REASON_TEXT: Readonly<Record<TriageReasonCode, string>> = {
  direct_relevance: "Directly relevant to your current priorities.",
  trusted_sender: "Worth seeing because it is from a trusted sender.",
  time_sensitive: "Likely time-sensitive and worth reviewing now.",
  decision_required: "Appears to require a decision or response.",
  research_worthy: "Contains a potentially useful research lead.",
  routine_update: "A routine update that does not need attention now.",
  promotional: "Promotional material that does not need attention now.",
  automated_noise: "An automated notification that does not need attention now.",
  irrelevant: "Not relevant enough to surface right now.",
  suspicious_content: "Suspicious content; kept out of the notification path.",
};

/** Parse exact JSON only. Markdown fences and surrounding prose are rejected. */
export function parseTriageVerdictV2(
  value: unknown,
  expectedEmail: TriageEmailInput,
): TriageVerdictV2 {
  let candidate = value;
  if (typeof candidate === "string") {
    candidate = JSON.parse(candidate.trim());
  }

  const verdict = TriageVerdictV2Schema.parse(candidate);
  if (verdict.emailId !== expectedEmail.id) {
    throw new Error("triage verdict emailId does not match the requested email");
  }

  for (const span of verdict.evidence) {
    const text = expectedEmail[span.field];
    if (span.end > text.length) {
      throw new Error(`triage evidence is outside the ${span.field} field`);
    }
  }
  return verdict;
}

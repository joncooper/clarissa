import type { JsonValue, RunnerJobFrame } from "./protocol";

export interface AdapterResult {
  status: "passed" | "quarantined" | "failed";
  reasonCode: string;
  result?: JsonValue;
}

export type EmitGuestEvent = (event: string, detail?: JsonValue) => Promise<void>;

export type RunnerAdapter = (
  job: RunnerJobFrame,
  emit: EmitGuestEvent,
) => Promise<AdapterResult>;

/**
 * Classifier integration point.
 *
 * This scaffold intentionally has no model client, API credential, shell,
 * filesystem reader, or network tool. A later classifier implementation must
 * preserve this function's fail-closed result contract.
 */
export async function runAdapter(
  _job: RunnerJobFrame,
  emit: EmitGuestEvent,
): Promise<AdapterResult> {
  // The await is part of the adapter contract: a trip must reach stdout before
  // the adapter does any more work or returns a result.
  await emit("trip.adapter_unconfigured", { disposition: "fail_closed" });
  return {
    status: "failed",
    reasonCode: "adapter_not_configured",
  };
}

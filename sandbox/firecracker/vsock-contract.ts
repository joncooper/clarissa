/**
 * Versioned guest/host transport contract for the Firecracker triage runner.
 *
 * Firecracker supplies the transport, not the policy. The host supervisor must
 * bind a unique guest CID to one run ID and expose only these three ports.
 */
export const VSOCK_CONTRACT_VERSION = "clarissa.firecracker.vsock.v1" as const;

export const VSOCK_CHANNELS = {
  control: {
    port: 5100,
    initiatedBy: "host",
    protocol: "clarissa.control.length-prefixed-json.v1",
    maxFrameBytes: 1_048_576,
    purpose: "Deliver one TriageJob and receive one terminal result.",
  },
  sampling: {
    port: 5101,
    initiatedBy: "guest",
    protocol: "clarissa.anthropic.http1.v1",
    maxFrameBytes: 2_097_152,
    purpose: "Forward Anthropic sampling requests to the host policy relay only.",
  },
  telemetry: {
    port: 5102,
    initiatedBy: "guest",
    protocol: "clarissa.telemetry.ndjson.v1",
    maxFrameBytes: 16_384,
    purpose: "Stream sequenced trip events and monitor heartbeats to the host.",
  },
} as const;

export type VsockChannelName = keyof typeof VSOCK_CHANNELS;

export const HOST_VSOCK_CID = 2;
export const MIN_GUEST_VSOCK_CID = 3;
export const MAX_GUEST_VSOCK_CID = 0xffff_fffe;

export function isValidGuestCid(cid: number): boolean {
  return Number.isSafeInteger(cid) && cid >= MIN_GUEST_VSOCK_CID && cid <= MAX_GUEST_VSOCK_CID;
}

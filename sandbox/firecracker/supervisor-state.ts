/** Host-authoritative lifecycle for one email in one disposable microVM. */
export type SupervisorState =
  | "created"
  | "starting"
  | "running"
  | "tripped"
  | "egress-revoked"
  | "frozen"
  | "killed"
  | "quarantined"
  | "clean";

export type SupervisorEvent =
  | "launch"
  | "guest-ready"
  | "accept-clean-result"
  | "trip"
  | "monitor-failure"
  | "telemetry-gap"
  | "timeout"
  | "runner-failure"
  | "policy-violation"
  | "revoke-egress"
  | "freeze"
  | "freeze-failed"
  | "kill"
  | "quarantine";

export class InvalidSupervisorTransition extends Error {
  constructor(state: SupervisorState, event: SupervisorEvent) {
    super(`invalid Firecracker supervisor transition: ${state} + ${event}`);
  }
}

const TRIP_EVENTS = new Set<SupervisorEvent>([
  "trip",
  "monitor-failure",
  "telemetry-gap",
  "timeout",
  "runner-failure",
  "policy-violation",
]);

/**
 * Pure transition function. Side effects (relay shutdown, VM pause, SIGKILL,
 * evidence persistence) are deliberately owned by the host implementation.
 */
export function transitionSupervisor(state: SupervisorState, event: SupervisorEvent): SupervisorState {
  if (state === "clean" || state === "quarantined") {
    throw new InvalidSupervisorTransition(state, event);
  }

  if (TRIP_EVENTS.has(event)) {
    if (["created", "starting", "running"].includes(state)) return "tripped";
    // More evidence must never interrupt an in-progress containment sequence.
    if (["tripped", "egress-revoked", "frozen", "killed"].includes(state)) return state;
  }

  switch (state) {
    case "created":
      if (event === "launch") return "starting";
      break;
    case "starting":
      if (event === "guest-ready") return "running";
      break;
    case "running":
      if (event === "accept-clean-result") return "clean";
      break;
    case "tripped":
      if (event === "revoke-egress") return "egress-revoked";
      break;
    case "egress-revoked":
      if (event === "freeze") return "frozen";
      if (event === "freeze-failed") return "egress-revoked";
      if (event === "kill") return "killed";
      break;
    case "frozen":
      if (event === "kill") return "killed";
      break;
    case "killed":
      if (event === "quarantine") return "quarantined";
      break;
  }

  throw new InvalidSupervisorTransition(state, event);
}

export const REQUIRED_TRIP_RESPONSE = ["revoke-egress", "freeze", "kill", "quarantine"] as const;

export const KILL_QUARANTINE_CONTRACT = {
  version: "clarissa.firecracker.kill.v1",
  hostAuthoritative: true,
  revokeSamplingBeforeVmKill: true,
  discardLateResults: true,
  failClosedOnMonitorLoss: true,
  freezeIsBestEffort: true,
  forceKillSignal: "SIGKILL",
  terminalState: "quarantined",
} as const;

export function isTerminalSupervisorState(state: SupervisorState): boolean {
  return state === "clean" || state === "quarantined";
}

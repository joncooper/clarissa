import { describe, expect, test } from "bun:test";
import {
  InvalidSupervisorTransition,
  KILL_QUARANTINE_CONTRACT,
  isTerminalSupervisorState,
  transitionSupervisor,
  type SupervisorEvent,
  type SupervisorState,
} from "../sandbox/firecracker/supervisor-state";

function apply(initial: SupervisorState, events: SupervisorEvent[]): SupervisorState {
  return events.reduce(transitionSupervisor, initial);
}

describe("Firecracker supervisor state machine", () => {
  test("accepts a clean result only from a running guest", () => {
    expect(apply("created", ["launch", "guest-ready", "accept-clean-result"])).toBe("clean");
    expect(() => transitionSupervisor("starting", "accept-clean-result")).toThrow(InvalidSupervisorTransition);
  });

  test("tripped runs revoke egress before kill and end quarantined", () => {
    const end = apply("running", ["trip", "revoke-egress", "freeze", "kill", "quarantine"]);
    expect(end).toBe("quarantined");
    expect(KILL_QUARANTINE_CONTRACT.revokeSamplingBeforeVmKill).toBe(true);
    expect(KILL_QUARANTINE_CONTRACT.discardLateResults).toBe(true);
  });

  test("cannot become clean after any fail-closed signal", () => {
    for (const event of [
      "trip",
      "monitor-failure",
      "telemetry-gap",
      "timeout",
      "runner-failure",
      "policy-violation",
    ] as const) {
      const state = transitionSupervisor("running", event);
      expect(state).toBe("tripped");
      expect(() => transitionSupervisor(state, "accept-clean-result")).toThrow(InvalidSupervisorTransition);
    }
  });

  test("repeated trip evidence does not interrupt containment", () => {
    expect(transitionSupervisor("tripped", "monitor-failure")).toBe("tripped");
    expect(transitionSupervisor("egress-revoked", "telemetry-gap")).toBe("egress-revoked");
    expect(transitionSupervisor("frozen", "policy-violation")).toBe("frozen");
    expect(transitionSupervisor("killed", "timeout")).toBe("killed");
  });

  test("freeze is best effort but force-kill still requires revoked egress", () => {
    expect(apply("tripped", ["revoke-egress", "freeze-failed", "kill", "quarantine"])).toBe("quarantined");
    expect(() => transitionSupervisor("tripped", "kill")).toThrow(InvalidSupervisorTransition);
  });

  test("terminal states reject late events", () => {
    expect(isTerminalSupervisorState("clean")).toBe(true);
    expect(isTerminalSupervisorState("quarantined")).toBe(true);
    expect(() => transitionSupervisor("clean", "trip")).toThrow(InvalidSupervisorTransition);
    expect(() => transitionSupervisor("quarantined", "accept-clean-result")).toThrow(InvalidSupervisorTransition);
  });
});

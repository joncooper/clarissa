import { describe, expect, test } from "bun:test";
import { checkHostPrerequisites, type HostProbe } from "../sandbox/firecracker/host-prereqs";

function probe(overrides: Partial<HostProbe> = {}): HostProbe {
  return {
    platform: "linux",
    euid: 0,
    exists: () => true,
    executable: () => true,
    readableWritable: () => true,
    ...overrides,
  };
}

describe("Firecracker host prerequisite checker", () => {
  test("reports ready only when every required Linux/KVM prerequisite passes", () => {
    const report = checkHostPrerequisites(probe());
    expect(report.ready).toBe(true);
    expect(report.checks.find((check) => check.id === "artifact-integrity")?.status).toBe("warning");
  });

  test("reports macOS as unsupported without pretending KVM readiness", () => {
    const report = checkHostPrerequisites(
      probe({ platform: "darwin", euid: 501, exists: () => false, executable: () => false, readableWritable: () => false }),
    );
    expect(report.ready).toBe(false);
    expect(report.checks.find((check) => check.id === "linux")?.status).toBe("fail");
    expect(report.checks.find((check) => check.id === "kvm")?.status).toBe("fail");
  });

  test("rejects Linux when KVM is absent", () => {
    const report = checkHostPrerequisites(
      probe({
        exists: (target) => target !== "/dev/kvm",
        readableWritable: (target) => target !== "/dev/kvm",
      }),
    );
    expect(report.ready).toBe(false);
    expect(report.checks.find((check) => check.id === "kvm")?.detail).toContain("no microVM can be launched");
  });

  test("rejects a non-privileged launcher under this scaffold's jailer model", () => {
    const report = checkHostPrerequisites(probe({ euid: 1000 }));
    expect(report.ready).toBe(false);
    expect(report.checks.find((check) => check.id === "privileged-launcher")?.status).toBe("fail");
  });
});

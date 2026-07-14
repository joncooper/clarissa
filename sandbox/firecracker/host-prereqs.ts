import fs from "node:fs";

export type PrerequisiteStatus = "pass" | "fail" | "warning";

export type PrerequisiteCheck = {
  id: string;
  status: PrerequisiteStatus;
  detail: string;
  required: boolean;
};

export type HostPrerequisiteReport = {
  ready: boolean;
  platform: NodeJS.Platform;
  checks: PrerequisiteCheck[];
};

export type HostProbe = {
  platform: NodeJS.Platform;
  euid: number | undefined;
  exists: (path: string) => boolean;
  executable: (path: string) => boolean;
  readableWritable: (path: string) => boolean;
};

export type HostPrerequisiteOptions = {
  firecrackerPath?: string;
  jailerPath?: string;
};

export function checkHostPrerequisites(
  probe: HostProbe = makeSystemHostProbe(),
  options: HostPrerequisiteOptions = {},
): HostPrerequisiteReport {
  const firecrackerPath = options.firecrackerPath ?? process.env.FIRECRACKER_BIN ?? "/usr/local/bin/firecracker";
  const jailerPath = options.jailerPath ?? process.env.JAILER_BIN ?? "/usr/local/bin/jailer";
  const checks: PrerequisiteCheck[] = [];

  checks.push({
    id: "linux",
    required: true,
    status: probe.platform === "linux" ? "pass" : "fail",
    detail:
      probe.platform === "linux"
        ? "Linux host detected."
        : `Unsupported host ${probe.platform}; Firecracker requires a Linux host with KVM.`,
  });

  checks.push(fileCheck(probe.exists("/dev/kvm") && probe.readableWritable("/dev/kvm"), "kvm", "/dev/kvm is present and readable/writable.", "/dev/kvm is missing or not readable/writable; no microVM can be launched."));
  checks.push(fileCheck(probe.exists("/sys/fs/cgroup/cgroup.controllers"), "cgroup-v2", "cgroup v2 controllers are available.", "cgroup v2 is unavailable at /sys/fs/cgroup/cgroup.controllers."));
  checks.push(fileCheck(probe.exists("/proc/sys/kernel/seccomp/actions_avail"), "seccomp", "Kernel seccomp actions are available.", "Kernel seccomp support could not be confirmed."));
  checks.push(fileCheck(probe.executable(firecrackerPath), "firecracker-binary", `Executable Firecracker found at ${firecrackerPath}.`, `Firecracker is missing or not executable at ${firecrackerPath}.`));
  checks.push(fileCheck(probe.executable(jailerPath), "jailer-binary", `Executable jailer found at ${jailerPath}.`, `Jailer is missing or not executable at ${jailerPath}.`));
  checks.push({
    id: "privileged-launcher",
    required: true,
    status: probe.euid === 0 ? "pass" : "fail",
    detail:
      probe.euid === 0
        ? "Prerequisite checker is running as root for jailer setup."
        : "The scaffold models a root-owned jailer launch service; this process is not root.",
  });

  checks.push({
    id: "artifact-integrity",
    required: false,
    status: "warning",
    detail: "This checker does not hash artifacts; the launch supervisor must verify every manifest digest immediately before launch.",
  });

  return {
    ready: checks.every((check) => !check.required || check.status === "pass"),
    platform: probe.platform,
    checks,
  };
}

export function makeSystemHostProbe(): HostProbe {
  return {
    platform: process.platform,
    euid: typeof process.geteuid === "function" ? process.geteuid() : undefined,
    exists: (target) => fs.existsSync(target),
    executable: (target) => access(target, fs.constants.X_OK),
    readableWritable: (target) => access(target, fs.constants.R_OK | fs.constants.W_OK),
  };
}

function access(target: string, mode: number): boolean {
  try {
    fs.accessSync(target, mode);
    return true;
  } catch {
    return false;
  }
}

function fileCheck(ok: boolean, id: string, passDetail: string, failDetail: string): PrerequisiteCheck {
  return { id, required: true, status: ok ? "pass" : "fail", detail: ok ? passDetail : failDetail };
}

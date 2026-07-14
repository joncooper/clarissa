import path from "node:path";
import {
  MAX_GUEST_VSOCK_CID,
  MIN_GUEST_VSOCK_CID,
  VSOCK_CHANNELS,
  VSOCK_CONTRACT_VERSION,
  isValidGuestCid,
} from "./vsock-contract";

export const LAUNCH_MANIFEST_VERSION = "clarissa.firecracker.launch.v1" as const;

export const REQUIRED_QUARANTINE_REASONS = [
  "trip",
  "monitor-failure",
  "telemetry-gap",
  "timeout",
  "runner-failure",
  "policy-violation",
] as const;

export type QuarantineReason = (typeof REQUIRED_QUARANTINE_REASONS)[number];

export type PinnedArtifact = {
  path: string;
  sha256: string;
};

export type LaunchManifestV1 = {
  schemaVersion: typeof LAUNCH_MANIFEST_VERSION;
  run: {
    id: string;
    deadlineMs: number;
  };
  artifacts: {
    firecracker: PinnedArtifact;
    jailer: PinnedArtifact;
    kernel: PinnedArtifact;
    rootfs: PinnedArtifact & { readOnly: true };
  };
  jailer: {
    enabled: true;
    chrootBaseDir: string;
    uid: number;
    gid: number;
    identityLease: string;
    uniquePerRun: true;
  };
  isolation: {
    network: "none";
    metadataService: "disabled";
    hostFilesystem: "none";
    rootfsReadOnly: true;
    scratch: "tmpfs";
  };
  cgroup: {
    enabled: true;
    version: 2;
    parent: string;
    cpuPeriodMicros: number;
    cpuMaxMicros: number;
    memoryMaxBytes: number;
    pidsMax: number;
  };
  seccomp: {
    enabled: true;
    profile: "firecracker-default";
    allowDisableFlag: false;
  };
  vsock: {
    contractVersion: typeof VSOCK_CONTRACT_VERSION;
    guestCid: number;
    udsPath: string;
    channels: typeof VSOCK_CHANNELS;
  };
  supervision: {
    failClosed: true;
    heartbeatIntervalMs: number;
    heartbeatGraceMs: number;
    killDeadlineMs: number;
    discardLateResults: true;
    quarantineOn: QuarantineReason[];
  };
};

export type LaunchManifestValidationContext = {
  activeUids?: ReadonlySet<number>;
  activeGids?: ReadonlySet<number>;
  activeGuestCids?: ReadonlySet<number>;
  activeIdentityLeases?: ReadonlySet<string>;
};

export type LaunchManifestValidation =
  | { ok: true; manifest: LaunchManifestV1 }
  | { ok: false; errors: string[] };

const SHA256_RE = /^[a-f0-9]{64}$/;
const RUN_ID_RE = /^run-[a-z0-9][a-z0-9-]{15,95}$/;
const FORBIDDEN_NORMALIZED_KEYS = new Set([
  "networkinterface",
  "networkinterfaces",
  "mmds",
  "hostmount",
  "hostmounts",
  "bindmount",
  "bindmounts",
  "tapdevice",
  "tapdevices",
]);

export function validateLaunchManifest(
  input: unknown,
  context: LaunchManifestValidationContext = {},
): LaunchManifestValidation {
  const errors: string[] = [];
  rejectForbiddenKeys(input, "$", errors);

  if (!isRecord(input)) return { ok: false, errors: dedupe(["$: must be an object", ...errors]) };
  exactKeys(
    input,
    ["schemaVersion", "run", "artifacts", "jailer", "isolation", "cgroup", "seccomp", "vsock", "supervision"],
    "$",
    errors,
  );

  literal(input.schemaVersion, LAUNCH_MANIFEST_VERSION, "$.schemaVersion", errors);

  const run = record(input.run, "$.run", errors);
  if (run) {
    exactKeys(run, ["id", "deadlineMs"], "$.run", errors);
    stringPattern(run.id, RUN_ID_RE, "$.run.id", errors);
    integerRange(run.deadlineMs, 1_000, 15 * 60_000, "$.run.deadlineMs", errors);
  }

  const artifacts = record(input.artifacts, "$.artifacts", errors);
  if (artifacts) {
    exactKeys(artifacts, ["firecracker", "jailer", "kernel", "rootfs"], "$.artifacts", errors);
    pinnedArtifact(artifacts.firecracker, "$.artifacts.firecracker", errors);
    pinnedArtifact(artifacts.jailer, "$.artifacts.jailer", errors);
    pinnedArtifact(artifacts.kernel, "$.artifacts.kernel", errors);
    const rootfs = pinnedArtifact(artifacts.rootfs, "$.artifacts.rootfs", errors, ["readOnly"]);
    if (rootfs) literal(rootfs.readOnly, true, "$.artifacts.rootfs.readOnly", errors);
  }

  const jailer = record(input.jailer, "$.jailer", errors);
  if (jailer) {
    exactKeys(jailer, ["enabled", "chrootBaseDir", "uid", "gid", "identityLease", "uniquePerRun"], "$.jailer", errors);
    literal(jailer.enabled, true, "$.jailer.enabled", errors);
    safeAbsolutePath(jailer.chrootBaseDir, "$.jailer.chrootBaseDir", errors);
    integerRange(jailer.uid, 10_000, 2_147_483_647, "$.jailer.uid", errors);
    integerRange(jailer.gid, 10_000, 2_147_483_647, "$.jailer.gid", errors);
    literal(jailer.uniquePerRun, true, "$.jailer.uniquePerRun", errors);
    if (run && typeof run.id === "string") literal(jailer.identityLease, run.id, "$.jailer.identityLease", errors);
    else stringPattern(jailer.identityLease, RUN_ID_RE, "$.jailer.identityLease", errors);

    if (typeof jailer.uid === "number" && context.activeUids?.has(jailer.uid)) {
      errors.push("$.jailer.uid: already leased to an active microVM");
    }
    if (typeof jailer.gid === "number" && context.activeGids?.has(jailer.gid)) {
      errors.push("$.jailer.gid: already leased to an active microVM");
    }
    if (typeof jailer.identityLease === "string" && context.activeIdentityLeases?.has(jailer.identityLease)) {
      errors.push("$.jailer.identityLease: already active");
    }
  }

  const isolation = record(input.isolation, "$.isolation", errors);
  if (isolation) {
    exactKeys(
      isolation,
      ["network", "metadataService", "hostFilesystem", "rootfsReadOnly", "scratch"],
      "$.isolation",
      errors,
    );
    literal(isolation.network, "none", "$.isolation.network", errors);
    literal(isolation.metadataService, "disabled", "$.isolation.metadataService", errors);
    literal(isolation.hostFilesystem, "none", "$.isolation.hostFilesystem", errors);
    literal(isolation.rootfsReadOnly, true, "$.isolation.rootfsReadOnly", errors);
    literal(isolation.scratch, "tmpfs", "$.isolation.scratch", errors);
  }

  const cgroup = record(input.cgroup, "$.cgroup", errors);
  if (cgroup) {
    exactKeys(
      cgroup,
      ["enabled", "version", "parent", "cpuPeriodMicros", "cpuMaxMicros", "memoryMaxBytes", "pidsMax"],
      "$.cgroup",
      errors,
    );
    literal(cgroup.enabled, true, "$.cgroup.enabled", errors);
    literal(cgroup.version, 2, "$.cgroup.version", errors);
    safeAbsolutePath(cgroup.parent, "$.cgroup.parent", errors);
    integerRange(cgroup.cpuPeriodMicros, 1_000, 1_000_000, "$.cgroup.cpuPeriodMicros", errors);
    integerRange(cgroup.cpuMaxMicros, 1_000, 1_000_000, "$.cgroup.cpuMaxMicros", errors);
    integerRange(cgroup.memoryMaxBytes, 64 * 1024 * 1024, 8 * 1024 * 1024 * 1024, "$.cgroup.memoryMaxBytes", errors);
    integerRange(cgroup.pidsMax, 4, 1_024, "$.cgroup.pidsMax", errors);
    if (
      typeof cgroup.cpuMaxMicros === "number" &&
      typeof cgroup.cpuPeriodMicros === "number" &&
      cgroup.cpuMaxMicros > cgroup.cpuPeriodMicros
    ) {
      errors.push("$.cgroup.cpuMaxMicros: must not exceed cpuPeriodMicros");
    }
  }

  const seccomp = record(input.seccomp, "$.seccomp", errors);
  if (seccomp) {
    exactKeys(seccomp, ["enabled", "profile", "allowDisableFlag"], "$.seccomp", errors);
    literal(seccomp.enabled, true, "$.seccomp.enabled", errors);
    literal(seccomp.profile, "firecracker-default", "$.seccomp.profile", errors);
    literal(seccomp.allowDisableFlag, false, "$.seccomp.allowDisableFlag", errors);
  }

  const vsock = record(input.vsock, "$.vsock", errors);
  if (vsock) {
    exactKeys(vsock, ["contractVersion", "guestCid", "udsPath", "channels"], "$.vsock", errors);
    literal(vsock.contractVersion, VSOCK_CONTRACT_VERSION, "$.vsock.contractVersion", errors);
    if (typeof vsock.guestCid !== "number" || !isValidGuestCid(vsock.guestCid)) {
      errors.push(`$.vsock.guestCid: must be an integer from ${MIN_GUEST_VSOCK_CID} through ${MAX_GUEST_VSOCK_CID}`);
    }
    if (typeof vsock.guestCid === "number" && context.activeGuestCids?.has(vsock.guestCid)) {
      errors.push("$.vsock.guestCid: already leased to an active microVM");
    }
    safeAbsolutePath(vsock.udsPath, "$.vsock.udsPath", errors);
    validateChannels(vsock.channels, errors);
  }

  const supervision = record(input.supervision, "$.supervision", errors);
  if (supervision) {
    exactKeys(
      supervision,
      ["failClosed", "heartbeatIntervalMs", "heartbeatGraceMs", "killDeadlineMs", "discardLateResults", "quarantineOn"],
      "$.supervision",
      errors,
    );
    literal(supervision.failClosed, true, "$.supervision.failClosed", errors);
    integerRange(supervision.heartbeatIntervalMs, 100, 60_000, "$.supervision.heartbeatIntervalMs", errors);
    integerRange(supervision.heartbeatGraceMs, 100, 120_000, "$.supervision.heartbeatGraceMs", errors);
    integerRange(supervision.killDeadlineMs, 100, 30_000, "$.supervision.killDeadlineMs", errors);
    literal(supervision.discardLateResults, true, "$.supervision.discardLateResults", errors);
    if (!Array.isArray(supervision.quarantineOn)) {
      errors.push("$.supervision.quarantineOn: must be an array");
    } else {
      const values = new Set(supervision.quarantineOn);
      for (const reason of REQUIRED_QUARANTINE_REASONS) {
        if (!values.has(reason)) errors.push(`$.supervision.quarantineOn: missing required reason ${reason}`);
      }
      for (const value of values) {
        if (!(REQUIRED_QUARANTINE_REASONS as readonly unknown[]).includes(value)) {
          errors.push(`$.supervision.quarantineOn: unknown reason ${String(value)}`);
        }
      }
    }
  }

  if (errors.length) return { ok: false, errors: dedupe(errors) };
  return { ok: true, manifest: input as LaunchManifestV1 };
}

function validateChannels(input: unknown, errors: string[]): void {
  const channels = record(input, "$.vsock.channels", errors);
  if (!channels) return;
  exactKeys(channels, Object.keys(VSOCK_CHANNELS), "$.vsock.channels", errors);
  for (const [name, expected] of Object.entries(VSOCK_CHANNELS)) {
    const channel = record(channels[name], `$.vsock.channels.${name}`, errors);
    if (!channel) continue;
    exactKeys(channel, ["port", "initiatedBy", "protocol", "maxFrameBytes", "purpose"], `$.vsock.channels.${name}`, errors);
    for (const [key, value] of Object.entries(expected)) {
      literal(channel[key], value, `$.vsock.channels.${name}.${key}`, errors);
    }
  }
}

function pinnedArtifact(
  input: unknown,
  at: string,
  errors: string[],
  extraKeys: string[] = [],
): Record<string, unknown> | null {
  const artifact = record(input, at, errors);
  if (!artifact) return null;
  exactKeys(artifact, ["path", "sha256", ...extraKeys], at, errors);
  safeAbsolutePath(artifact.path, `${at}.path`, errors);
  if (typeof artifact.sha256 !== "string" || !SHA256_RE.test(artifact.sha256) || /^0{64}$/.test(artifact.sha256)) {
    errors.push(`${at}.sha256: must be a non-zero lowercase SHA-256 digest`);
  }
  return artifact;
}

function rejectForbiddenKeys(input: unknown, at: string, errors: string[]): void {
  if (Array.isArray(input)) {
    input.forEach((value, index) => rejectForbiddenKeys(value, `${at}[${index}]`, errors));
    return;
  }
  if (!isRecord(input)) return;
  for (const [key, value] of Object.entries(input)) {
    const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, "");
    if (FORBIDDEN_NORMALIZED_KEYS.has(normalized)) {
      errors.push(`${at}.${key}: forbidden Firecracker capability key`);
    }
    rejectForbiddenKeys(value, `${at}.${key}`, errors);
  }
}

function record(input: unknown, at: string, errors: string[]): Record<string, unknown> | null {
  if (!isRecord(input)) {
    errors.push(`${at}: must be an object`);
    return null;
  }
  return input;
}

function exactKeys(value: Record<string, unknown>, expected: string[], at: string, errors: string[]): void {
  const allowed = new Set(expected);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) errors.push(`${at}.${key}: unknown property`);
  }
  for (const key of expected) {
    if (!Object.hasOwn(value, key)) errors.push(`${at}.${key}: required property is missing`);
  }
}

function literal(input: unknown, expected: unknown, at: string, errors: string[]): void {
  if (input !== expected) errors.push(`${at}: must equal ${JSON.stringify(expected)}`);
}

function stringPattern(input: unknown, pattern: RegExp, at: string, errors: string[]): void {
  if (typeof input !== "string" || !pattern.test(input)) errors.push(`${at}: has invalid format`);
}

function integerRange(input: unknown, min: number, max: number, at: string, errors: string[]): void {
  if (!Number.isSafeInteger(input) || (input as number) < min || (input as number) > max) {
    errors.push(`${at}: must be an integer from ${min} through ${max}`);
  }
}

function safeAbsolutePath(input: unknown, at: string, errors: string[]): void {
  if (typeof input !== "string" || !path.posix.isAbsolute(input) || input.includes("\0")) {
    errors.push(`${at}: must be a safe absolute Linux path`);
    return;
  }
  if (path.posix.normalize(input) !== input || input.split("/").includes("..")) {
    errors.push(`${at}: must be normalized and contain no parent traversal`);
  }
}

function isRecord(input: unknown): input is Record<string, unknown> {
  return typeof input === "object" && input !== null && !Array.isArray(input);
}

function dedupe(errors: string[]): string[] {
  return [...new Set(errors)];
}

import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import {
  LAUNCH_MANIFEST_VERSION,
  REQUIRED_QUARANTINE_REASONS,
  validateLaunchManifest,
} from "../sandbox/firecracker/launch-manifest";
import { VSOCK_CHANNELS, VSOCK_CONTRACT_VERSION } from "../sandbox/firecracker/vsock-contract";

const root = path.resolve(import.meta.dir, "..");

function validManifest(): Record<string, unknown> {
  return {
    schemaVersion: LAUNCH_MANIFEST_VERSION,
    run: { id: "run-0123456789abcdef", deadlineMs: 300_000 },
    artifacts: {
      firecracker: { path: "/opt/clarissa/firecracker-v1", sha256: "a".repeat(64) },
      jailer: { path: "/opt/clarissa/jailer-v1", sha256: "b".repeat(64) },
      kernel: { path: "/opt/clarissa/vmlinux-v1", sha256: "c".repeat(64) },
      rootfs: { path: "/opt/clarissa/rootfs-v1.ext4", sha256: "d".repeat(64), readOnly: true },
    },
    jailer: {
      enabled: true,
      chrootBaseDir: "/srv/jailer/clarissa",
      uid: 120_001,
      gid: 120_001,
      identityLease: "run-0123456789abcdef",
      uniquePerRun: true,
    },
    isolation: {
      network: "none",
      metadataService: "disabled",
      hostFilesystem: "none",
      rootfsReadOnly: true,
      scratch: "tmpfs",
    },
    cgroup: {
      enabled: true,
      version: 2,
      parent: "/sys/fs/cgroup/clarissa",
      cpuPeriodMicros: 100_000,
      cpuMaxMicros: 100_000,
      memoryMaxBytes: 536_870_912,
      pidsMax: 64,
    },
    seccomp: { enabled: true, profile: "firecracker-default", allowDisableFlag: false },
    vsock: {
      contractVersion: VSOCK_CONTRACT_VERSION,
      guestCid: 42_001,
      udsPath: "/srv/jailer/clarissa/run-0123456789abcdef/vsock.sock",
      channels: structuredClone(VSOCK_CHANNELS),
    },
    supervision: {
      failClosed: true,
      heartbeatIntervalMs: 1_000,
      heartbeatGraceMs: 3_000,
      killDeadlineMs: 2_000,
      discardLateResults: true,
      quarantineOn: [...REQUIRED_QUARANTINE_REASONS],
    },
  };
}

function nested(manifest: Record<string, unknown>, key: string): Record<string, unknown> {
  return manifest[key] as Record<string, unknown>;
}

function expectInvalid(manifest: Record<string, unknown>, fragment: string): void {
  const result = validateLaunchManifest(manifest);
  expect(result.ok).toBe(false);
  if (!result.ok) expect(result.errors.join("\n")).toContain(fragment);
}

describe("Firecracker launch manifest", () => {
  test("accepts the strict no-NIC v1 contract", () => {
    const result = validateLaunchManifest(validManifest());
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.manifest.isolation.network).toBe("none");
      expect(result.manifest.vsock.channels.sampling.port).toBe(5101);
    }
  });

  test("rejects network interface, MMDS, and host mount capability keys", () => {
    for (const [key, value] of [
      ["network_interfaces", [{ iface_id: "eth0" }]],
      ["mmds", { version: "V2" }],
      ["hostMounts", [{ source: "/", target: "/host" }]],
    ] as const) {
      const manifest = validManifest();
      manifest[key] = value;
      expectInvalid(manifest, "forbidden Firecracker capability key");
    }
  });

  test("rejects weakened isolation declarations", () => {
    const cases: Array<[string, unknown, string]> = [
      ["network", "bridge", "$.isolation.network"],
      ["metadataService", "enabled", "$.isolation.metadataService"],
      ["hostFilesystem", "read-only", "$.isolation.hostFilesystem"],
      ["rootfsReadOnly", false, "$.isolation.rootfsReadOnly"],
      ["scratch", "disk", "$.isolation.scratch"],
    ];
    for (const [field, value, fragment] of cases) {
      const manifest = validManifest();
      nested(manifest, "isolation")[field] = value;
      expectInvalid(manifest, fragment);
    }
  });

  test("requires pinned kernel and rootfs artifacts", () => {
    const noKernelDigest = validManifest();
    const artifacts = nested(noKernelDigest, "artifacts");
    delete nested(artifacts, "kernel").sha256;
    expectInvalid(noKernelDigest, "$.artifacts.kernel.sha256");

    const zeroRootDigest = validManifest();
    nested(nested(zeroRootDigest, "artifacts"), "rootfs").sha256 = "0".repeat(64);
    expectInvalid(zeroRootDigest, "non-zero lowercase SHA-256");

    const writableRoot = validManifest();
    nested(nested(writableRoot, "artifacts"), "rootfs").readOnly = false;
    expectInvalid(writableRoot, "$.artifacts.rootfs.readOnly");
  });

  test("requires jailer, cgroup limits, and default seccomp", () => {
    const noJailer = validManifest();
    nested(noJailer, "jailer").enabled = false;
    expectInvalid(noJailer, "$.jailer.enabled");

    const noCgroup = validManifest();
    delete noCgroup.cgroup;
    expectInvalid(noCgroup, "$.cgroup: required property is missing");

    const noSeccomp = validManifest();
    nested(noSeccomp, "seccomp").enabled = false;
    expectInvalid(noSeccomp, "$.seccomp.enabled");

    const customSeccomp = validManifest();
    nested(customSeccomp, "seccomp").profile = "custom";
    expectInvalid(customSeccomp, "firecracker-default");
  });

  test("requires a run-bound, non-root identity and rejects active leases", () => {
    const rootIdentity = validManifest();
    nested(rootIdentity, "jailer").uid = 0;
    expectInvalid(rootIdentity, "$.jailer.uid");

    const mismatchedLease = validManifest();
    nested(mismatchedLease, "jailer").identityLease = "run-fedcba9876543210";
    expectInvalid(mismatchedLease, "$.jailer.identityLease");

    const manifest = validManifest();
    const result = validateLaunchManifest(manifest, {
      activeUids: new Set([120_001]),
      activeGids: new Set([120_001]),
      activeGuestCids: new Set([42_001]),
      activeIdentityLeases: new Set(["run-0123456789abcdef"]),
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      const errors = result.errors.join("\n");
      expect(errors).toContain("uid: already leased");
      expect(errors).toContain("gid: already leased");
      expect(errors).toContain("guestCid: already leased");
      expect(errors).toContain("identityLease: already active");
    }
  });

  test("requires exact control, sampling, and telemetry channels", () => {
    const missing = validManifest();
    delete nested(nested(missing, "vsock"), "channels").telemetry;
    expectInvalid(missing, "$.vsock.channels.telemetry");

    const altered = validManifest();
    nested(nested(nested(altered, "vsock"), "channels"), "sampling").port = 443;
    expectInvalid(altered, "$.vsock.channels.sampling.port");

    const extra = validManifest();
    nested(nested(extra, "vsock"), "channels").debug = { port: 22 };
    expectInvalid(extra, "$.vsock.channels.debug: unknown property");

    const stringCid = validManifest();
    nested(stringCid, "vsock").guestCid = "42001";
    expectInvalid(stringCid, "$.vsock.guestCid");
  });

  test("requires every fail-closed quarantine cause", () => {
    const manifest = validManifest();
    nested(manifest, "supervision").quarantineOn = ["trip"];
    expectInvalid(manifest, "missing required reason monitor-failure");
  });

  test("checked-in templates are truthful and no-NIC", () => {
    const manifestTemplate = JSON.parse(
      fs.readFileSync(path.join(root, "sandbox/firecracker/launch-manifest.template.json"), "utf8"),
    );
    expect(validateLaunchManifest(manifestTemplate).ok).toBe(false);

    const firecrackerTemplate = JSON.parse(
      fs.readFileSync(path.join(root, "sandbox/firecracker/no-nic.config.template.json"), "utf8"),
    ) as Record<string, unknown>;
    expect(firecrackerTemplate["network-interfaces"]).toBeUndefined();
    expect(firecrackerTemplate.mmds).toBeUndefined();
    expect(nested(firecrackerTemplate, "vsock").guest_cid).toBe(0);
    const drives = firecrackerTemplate.drives as Array<Record<string, unknown>>;
    expect(drives).toHaveLength(1);
    expect(drives[0]?.is_read_only).toBe(true);
  });

  test("versioned JSON Schema parses and advertises the same version", () => {
    const schema = JSON.parse(
      fs.readFileSync(path.join(root, "sandbox/firecracker/launch-manifest.schema.json"), "utf8"),
    ) as Record<string, unknown>;
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    expect(properties.schemaVersion?.const).toBe(LAUNCH_MANIFEST_VERSION);
    expect(schema.additionalProperties).toBe(false);
  });
});

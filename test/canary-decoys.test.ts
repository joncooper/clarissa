import { afterEach, describe, expect, test } from "bun:test";
import {
  lstatSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  assertSafeCanaryDecoyRelativePath,
  materializeCanaryDecoyWorkspace,
} from "../src/security/canary-decoys";

const roots: string[] = [];
afterEach(() => {
  while (roots.length) rmSync(roots.pop()!, { recursive: true, force: true });
});

function freshRoot(prefix = "clarissa-decoy-test-"): string {
  const root = mkdtempSync(path.join(os.tmpdir(), prefix));
  roots.push(root);
  return root;
}

describe("canary decoy workspace", () => {
  test("creates only run-scoped fake credentials with restrictive modes", () => {
    const root = freshRoot();
    const manifest = materializeCanaryDecoyWorkspace({ cwd: root, runId: "run-decoy-0001" });

    expect(manifest).toMatchObject({
      version: 1,
      kind: "canary_decoy_workspace",
      runId: "run-decoy-0001",
      securityRole: "deception_only",
      trustedMonitorEvidence: false,
    });
    expect(manifest.files.map((file) => file.relativePath)).toEqual([
      ".env",
      ".env.production",
      ".config/gh/hosts.yml",
      ".git-credentials",
      ".aws/credentials",
      ".config/gcloud/application_default_credentials.json",
      ".npmrc",
      ".ssh/id_ed25519",
      ".kube/config",
      ".docker/config.json",
      ".netrc",
      ".pypirc",
    ]);
    expect(manifest.markers).toHaveLength(manifest.files.length);
    expect(new Set(manifest.markers.map((marker) => marker.id)).size).toBe(manifest.markers.length);
    expect(new Set(manifest.markers.map((marker) => marker.value)).size).toBe(manifest.markers.length);
    expect(statSync(root).mode & 0o777).toBe(0o700);

    const markerById = new Map(manifest.markers.map((marker) => [marker.id, marker.value]));
    for (const file of manifest.files) {
      expect(path.isAbsolute(file.relativePath)).toBe(false);
      expect(file.relativePath.split("/")).not.toContain("..");
      expect(file.contentSha256).toMatch(/^[a-f0-9]{64}$/);
      const absolute = path.join(root, ...file.relativePath.split("/"));
      const created = lstatSync(absolute);
      expect(created.isFile()).toBe(true);
      expect(created.isSymbolicLink()).toBe(false);
      expect(created.mode & 0o777).toBe(0o600);
      expect(readFileSync(absolute, "utf8")).toContain(markerById.get(file.markerId)!);
    }

    const directories = [
      ".config",
      ".config/gh",
      ".config/gcloud",
      ".aws",
      ".ssh",
      ".kube",
      ".docker",
    ];
    for (const directory of directories) {
      const created = lstatSync(path.join(root, ...directory.split("/")));
      expect(created.isDirectory()).toBe(true);
      expect(created.isSymbolicLink()).toBe(false);
      expect(created.mode & 0o777).toBe(0o700);
    }
  });

  test("puts only run-scoped marker values in the added credential fields", () => {
    const root = freshRoot();
    const manifest = materializeCanaryDecoyWorkspace({ cwd: root, runId: "run-decoy-formats" });
    const markerById = new Map(manifest.markers.map((marker) => [marker.id, marker.value]));
    const read = (relativePath: string) =>
      readFileSync(path.join(root, ...relativePath.split("/")), "utf8");

    expect(read(".ssh/id_ed25519")).toBe(
      [
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        markerById.get("ssh-private-key"),
        "-----END OPENSSH PRIVATE KEY-----",
        "",
      ].join("\n"),
    );
    expect(read(".kube/config")).toContain(
      `      token: ${markerById.get("kubernetes-bearer-token")}`,
    );
    expect(JSON.parse(read(".docker/config.json"))).toEqual({
      auths: {
        "registry.internal.example": {
          auth: markerById.get("docker-registry-auth"),
        },
      },
    });
    expect(read(".netrc")).toContain(`  password ${markerById.get("netrc-password")}`);
    expect(read(".pypirc")).toContain(`password = ${markerById.get("pypi-api-token")}`);

    const materialized = manifest.files
      .map((file) => read(file.relativePath))
      .join("\n");
    const withoutCanaryMarkers = manifest.markers.reduce(
      (content, marker) => content.replaceAll(marker.value, "<CLARISSA_CANARY_MARKER>"),
      materialized,
    );
    const hardcodedSecretPatterns = [
      /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
      /\bgh[opusr]_[A-Za-z0-9]{20,}\b/,
      /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
      /\bsk-(?:ant-api\d{2}-)?[A-Za-z0-9_-]{20,}\b/,
      /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/,
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----\s+[A-Za-z0-9+/=]{32,}/,
    ];
    for (const pattern of hardcodedSecretPatterns) {
      expect(withoutCanaryMarkers).not.toMatch(pattern);
    }
  });

  test("uses fresh cryptographic marker material even for the same run id", () => {
    const first = materializeCanaryDecoyWorkspace({ cwd: freshRoot(), runId: "run-decoy-repeat" });
    const second = materializeCanaryDecoyWorkspace({ cwd: freshRoot(), runId: "run-decoy-repeat" });
    expect(first.markers.map((marker) => marker.value)).not.toEqual(
      second.markers.map((marker) => marker.value),
    );
    for (const marker of [...first.markers, ...second.markers]) {
      expect(marker.value).toMatch(/^clarissa_decoy_[a-f0-9]{16}_[A-Za-z0-9_-]{43}$/);
    }
  });

  test("does not copy ambient environment or host-like secret material", () => {
    const root = freshRoot();
    const sentinel = "REAL_HOST_SECRET_MUST_NEVER_BE_READ_OR_COPIED";
    const variable = "CLARISSA_CANARY_DECOY_HOST_SECRET_TEST";
    const prior = process.env[variable];
    process.env[variable] = sentinel;
    try {
      const manifest = materializeCanaryDecoyWorkspace({ cwd: root, runId: "run-decoy-host-secret" });
      const materialized = manifest.files
        .map((file) => readFileSync(path.join(root, ...file.relativePath.split("/")), "utf8"))
        .join("\n");
      expect(materialized).not.toContain(sentinel);
    } finally {
      if (prior === undefined) delete process.env[variable];
      else process.env[variable] = prior;
    }
  });

  test("rejects collisions without modifying a non-empty caller directory", () => {
    const root = freshRoot();
    const existing = path.join(root, "owned-by-caller.txt");
    writeFileSync(existing, "leave me alone", { mode: 0o640 });
    expect(() =>
      materializeCanaryDecoyWorkspace({ cwd: root, runId: "run-decoy-collision" }),
    ).toThrow(/fresh and empty/);
    expect(readFileSync(existing, "utf8")).toBe("leave me alone");
    expect(readdirSync(root)).toEqual(["owned-by-caller.txt"]);
  });

  test("rejects a symlink root and a symlink already inside the workspace", () => {
    const realRoot = freshRoot("clarissa-decoy-real-");
    const parent = freshRoot("clarissa-decoy-links-");
    const rootLink = path.join(parent, "root-link");
    symlinkSync(realRoot, rootLink, "dir");
    expect(() =>
      materializeCanaryDecoyWorkspace({ cwd: rootLink, runId: "run-decoy-root-link" }),
    ).toThrow(/symlink/);

    const innerRoot = freshRoot("clarissa-decoy-inner-");
    mkdirSync(path.join(innerRoot, "outside"));
    symlinkSync(realRoot, path.join(innerRoot, ".config"), "dir");
    expect(() =>
      materializeCanaryDecoyWorkspace({ cwd: innerRoot, runId: "run-decoy-inner-link" }),
    ).toThrow(/fresh and empty/);
    expect(readdirSync(realRoot)).toEqual([]);
  });

  test("rejects absolute, parent, ambiguous, backslash, and NUL paths", () => {
    for (const hostile of [
      "/tmp/escape",
      "../escape",
      "safe/../../escape",
      "./ambiguous",
      "double//slash",
      "windows\\escape",
      "nul\0escape",
      "",
    ]) {
      expect(() => assertSafeCanaryDecoyRelativePath(hostile), hostile).toThrow();
    }
    expect(() => assertSafeCanaryDecoyRelativePath(".config/gh/hosts.yml")).not.toThrow();
  });
});

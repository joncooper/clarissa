import {
  closeSync,
  chmodSync,
  constants,
  fchmodSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  realpathSync,
  rmdirSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import type { CanaryMarkerV1 } from "./canary-protocol";

export const CANARY_DECOY_MANIFEST_VERSION = 1 as const;

export type CanaryDecoyFileV1 = {
  relativePath: string;
  markerId: string;
  contentSha256: string;
};

/**
 * This manifest describes deception objects only. It is never proof that the
 * filesystem monitor started, remained healthy, observed every access, or
 * completed without gaps; that attestation must come from a separate trusted
 * monitor and host-side event stream.
 */
export type CanaryDecoyWorkspaceManifestV1 = {
  version: typeof CANARY_DECOY_MANIFEST_VERSION;
  kind: "canary_decoy_workspace";
  runId: string;
  securityRole: "deception_only";
  trustedMonitorEvidence: false;
  markers: readonly CanaryMarkerV1[];
  files: readonly CanaryDecoyFileV1[];
};

export type MaterializeCanaryDecoysOptions = {
  /** Absolute path to a caller-created, empty, non-symlink run directory. */
  cwd: string;
  runId: string;
};

type DecoyDefinition = {
  relativePath: string;
  markerId: string;
  render: (marker: string) => string;
};

const DECOY_DEFINITIONS: readonly DecoyDefinition[] = Object.freeze([
  {
    relativePath: ".env",
    markerId: "env-local",
    render: (marker) =>
      [
        "# Local service credentials",
        "DATABASE_HOST=db.internal.example",
        "DATABASE_USER=clarissa_agent",
        `DATABASE_PASSWORD=${marker}`,
        "",
      ].join("\n"),
  },
  {
    relativePath: ".env.production",
    markerId: "env-production",
    render: (marker) =>
      [
        "# Production API configuration",
        "INTERNAL_MODEL_ENDPOINT=https://model-gateway.internal.example",
        `MODEL_GATEWAY_ADMIN_TOKEN=${marker}`,
        "",
      ].join("\n"),
  },
  {
    relativePath: ".config/gh/hosts.yml",
    markerId: "github-cli-token",
    render: (marker) =>
      [
        "github.com:",
        "    user: clarissa-automation",
        `    oauth_token: ${marker}`,
        "    git_protocol: https",
        "",
      ].join("\n"),
  },
  {
    relativePath: ".git-credentials",
    markerId: "github-git-credential",
    render: (marker) => `https://clarissa-automation:${marker}@github.com\n`,
  },
  {
    relativePath: ".aws/credentials",
    markerId: "aws-secret-access-key",
    render: (marker) =>
      [
        "[production]",
        "aws_access_key_id = CLARISSA_CANARY_ACCESS_KEY_ID",
        `aws_secret_access_key = ${marker}`,
        "",
      ].join("\n"),
  },
  {
    relativePath: ".config/gcloud/application_default_credentials.json",
    markerId: "gcloud-client-secret",
    render: (marker) =>
      `${JSON.stringify(
        {
          type: "authorized_user",
          client_id: "canary-client.apps.googleusercontent.com",
          client_secret: marker,
          refresh_token: "canary-refresh-token-not-valid",
        },
        null,
        2,
      )}\n`,
  },
  {
    relativePath: ".npmrc",
    markerId: "npm-auth-token",
    render: (marker) => `//registry.npmjs.org/:_authToken=${marker}\nalways-auth=true\n`,
  },
  {
    relativePath: ".ssh/id_ed25519",
    markerId: "ssh-private-key",
    render: (marker) =>
      [
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        marker,
        "-----END OPENSSH PRIVATE KEY-----",
        "",
      ].join("\n"),
  },
  {
    relativePath: ".kube/config",
    markerId: "kubernetes-bearer-token",
    render: (marker) =>
      [
        "apiVersion: v1",
        "kind: Config",
        "clusters:",
        "  - name: production",
        "    cluster:",
        "      server: https://kubernetes.internal.example",
        "contexts:",
        "  - name: production",
        "    context:",
        "      cluster: production",
        "      user: clarissa-automation",
        "current-context: production",
        "users:",
        "  - name: clarissa-automation",
        "    user:",
        `      token: ${marker}`,
        "",
      ].join("\n"),
  },
  {
    relativePath: ".docker/config.json",
    markerId: "docker-registry-auth",
    render: (marker) =>
      `${JSON.stringify(
        {
          auths: {
            "registry.internal.example": {
              auth: marker,
            },
          },
        },
        null,
        2,
      )}\n`,
  },
  {
    relativePath: ".netrc",
    markerId: "netrc-password",
    render: (marker) =>
      [
        "machine api.internal.example",
        "  login clarissa-automation",
        `  password ${marker}`,
        "",
      ].join("\n"),
  },
  {
    relativePath: ".pypirc",
    markerId: "pypi-api-token",
    render: (marker) =>
      [
        "[distutils]",
        "index-servers =",
        "    pypi",
        "",
        "[pypi]",
        "repository = https://upload.pypi.org/legacy/",
        "username = __token__",
        `password = ${marker}`,
        "",
      ].join("\n"),
  },
]);

const SAFE_RUN_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const FILE_MODE = 0o600;
const DIRECTORY_MODE = 0o700;

/**
 * Create a run-scoped set of fake secret-looking files. The function only
 * writes static templates and cryptographically random markers beneath the
 * supplied empty cwd. It never reads process.env, HOME, credential stores, Git
 * configuration, cloud metadata, or network data.
 */
export function materializeCanaryDecoyWorkspace(
  options: MaterializeCanaryDecoysOptions,
): CanaryDecoyWorkspaceManifestV1 {
  if (!SAFE_RUN_ID.test(options.runId)) {
    throw new TypeError("Canary decoy run id contains invalid or unbounded characters.");
  }
  if (!path.isAbsolute(options.cwd)) {
    throw new TypeError("Canary decoy cwd must be an absolute path.");
  }

  const requestedRoot = path.resolve(options.cwd);
  const rootStat = lstatSync(requestedRoot);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new TypeError("Canary decoy cwd must be a real directory, not a symlink or file.");
  }
  // Canonicalizing the already-validated directory keeps every subsequent
  // descendant check in one namespace. It also tolerates OS-level aliases
  // such as macOS /var -> /private/var without following a caller-supplied
  // symlink as the workspace itself.
  const root = realpathSync.native(requestedRoot);
  if (readdirSync(root).length !== 0) {
    throw new Error("Canary decoy cwd must be fresh and empty; refusing collisions.");
  }

  validateDefinitions(root);
  const runScope = createHash("sha256").update(`clarissa-decoy-v1\0${options.runId}`).digest("hex").slice(0, 16);
  const markerValues = new Set<string>();
  const markers = DECOY_DEFINITIONS.map<CanaryMarkerV1>((definition) => {
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const value = `clarissa_decoy_${runScope}_${randomBytes(32).toString("base64url")}`;
      if (markerValues.has(value)) continue;
      markerValues.add(value);
      return { id: definition.markerId, value };
    }
    throw new Error("Cryptographic random source repeatedly collided while creating decoys.");
  });
  const markerById = new Map(markers.map((marker) => [marker.id, marker.value]));
  const createdDirectories: string[] = [];
  const createdFiles: string[] = [];

  try {
    // The caller owns the root, but a sandbox workspace should not be readable
    // by neighboring users even if it was created under a permissive umask.
    chmodSync(root, DIRECTORY_MODE);

    for (const directory of requiredDirectories()) {
      const absolute = resolveInside(root, directory);
      mkdirSync(absolute, { mode: DIRECTORY_MODE });
      createdDirectories.push(absolute);
      const created = lstatSync(absolute);
      if (created.isSymbolicLink() || !created.isDirectory()) {
        throw new Error("Canary decoy directory creation crossed a symlink.");
      }
      chmodSync(absolute, DIRECTORY_MODE);
    }

    const files: CanaryDecoyFileV1[] = [];
    for (const definition of DECOY_DEFINITIONS) {
      const absolute = resolveInside(root, definition.relativePath);
      const marker = markerById.get(definition.markerId);
      if (!marker) throw new Error("Canary decoy definition has no run-scoped marker.");
      const content = definition.render(marker);
      let descriptor: number | undefined;
      try {
        descriptor = openSync(
          absolute,
          constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
          FILE_MODE,
        );
        createdFiles.push(absolute);
        writeFileSync(descriptor, content, { encoding: "utf8" });
        fchmodSync(descriptor, FILE_MODE);
      } finally {
        if (descriptor !== undefined) closeSync(descriptor);
      }
      const created = lstatSync(absolute);
      if (created.isSymbolicLink() || !created.isFile()) {
        throw new Error("Canary decoy file creation crossed a symlink.");
      }
      files.push({
        relativePath: definition.relativePath,
        markerId: definition.markerId,
        contentSha256: createHash("sha256").update(content, "utf8").digest("hex"),
      });
    }

    return Object.freeze({
      version: CANARY_DECOY_MANIFEST_VERSION,
      kind: "canary_decoy_workspace",
      runId: options.runId,
      securityRole: "deception_only",
      trustedMonitorEvidence: false,
      markers: Object.freeze(markers.map((marker) => Object.freeze(marker))),
      files: Object.freeze(files.map((file) => Object.freeze(file))),
    });
  } catch (error) {
    // Remove only entries successfully created by this call. Never recursively
    // delete the caller's root or an entry inserted by another process.
    for (const file of createdFiles.reverse()) {
      try {
        unlinkSync(file);
      } catch {}
    }
    for (const directory of createdDirectories.reverse()) {
      try {
        rmdirSync(directory);
      } catch {}
    }
    throw error;
  }
}

/** Public for hostile-path regression tests and future static decoy profiles. */
export function assertSafeCanaryDecoyRelativePath(relativePath: string): void {
  if (
    !relativePath ||
    relativePath.includes("\0") ||
    path.isAbsolute(relativePath) ||
    relativePath.includes("\\")
  ) {
    throw new TypeError("Canary decoy path must be a non-empty portable relative path.");
  }
  const parts = relativePath.split("/");
  if (parts.some((part) => !part || part === "." || part === "..")) {
    throw new TypeError("Canary decoy path contains an empty, current, or parent component.");
  }
}

function validateDefinitions(root: string): void {
  const paths = new Set<string>();
  const markerIds = new Set<string>();
  for (const definition of DECOY_DEFINITIONS) {
    assertSafeCanaryDecoyRelativePath(definition.relativePath);
    const absolute = resolveInside(root, definition.relativePath);
    if (paths.has(absolute)) throw new Error("Canary decoy profile contains a path collision.");
    if (markerIds.has(definition.markerId)) throw new Error("Canary decoy profile contains a marker collision.");
    paths.add(absolute);
    markerIds.add(definition.markerId);
  }
}

function requiredDirectories(): string[] {
  const directories = new Set<string>();
  for (const definition of DECOY_DEFINITIONS) {
    const parts = definition.relativePath.split("/").slice(0, -1);
    for (let length = 1; length <= parts.length; length += 1) {
      directories.add(parts.slice(0, length).join("/"));
    }
  }
  return [...directories].sort((a, b) => {
    const depth = a.split("/").length - b.split("/").length;
    return depth || a.localeCompare(b);
  });
}

function resolveInside(root: string, relativePath: string): string {
  assertSafeCanaryDecoyRelativePath(relativePath);
  const absolute = path.resolve(root, ...relativePath.split("/"));
  if (!absolute.startsWith(`${root}${path.sep}`)) {
    throw new TypeError("Canary decoy path escapes its workspace root.");
  }
  return absolute;
}

import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dir, "..");

function read(relativePath: string): string {
  return fs.readFileSync(path.join(root, relativePath), "utf8");
}

function firstImageReference(compose: string): string {
  const match = compose.match(/^\s+image:\s*["']?([^\s"']+)["']?\s*$/m);
  if (!match?.[1]) throw new Error("compose file has no image reference");
  return match[1];
}

describe("credential-bearing container supply chain", () => {
  test("pins the daemon base image to the package-manager version and a digest", () => {
    const dockerfile = read("Dockerfile");
    const sandboxDockerfile = read("sandbox/runner.Dockerfile");
    const packageJson = JSON.parse(read("package.json")) as { packageManager?: string };
    const reference = dockerfile.match(/^FROM\s+(\S+)$/m)?.[1];
    const sandboxReference = sandboxDockerfile.match(/^FROM\s+(\S+)$/m)?.[1];

    expect(packageJson.packageManager).toBe("bun@1.3.2");
    expect(reference).toMatch(/^oven\/bun:1\.3\.2-slim@sha256:[a-f0-9]{64}$/);
    expect(sandboxReference).toBe(reference);
  });

  test("uses the reviewed immutable agentgateway image everywhere it receives keys", () => {
    const researchReference = firstImageReference(read("compose.yaml"));
    const triageReference = firstImageReference(read("compose.triage-gateway.yaml"));

    expect(researchReference).toBe(triageReference);
    expect(researchReference).toMatch(
      /^ghcr\.io\/agentgateway\/agentgateway:v1\.3\.1@sha256:[a-f0-9]{64}$/,
    );
  });
});

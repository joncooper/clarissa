import fs from "node:fs";
import { validateLaunchManifest } from "../sandbox/firecracker/launch-manifest";

export function validateManifestFile(file: string): number {
  let input: unknown;
  try {
    input = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (error) {
    console.error(`INVALID ${file}`);
    console.error(`- could not read and parse JSON: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }

  const result = validateLaunchManifest(input);
  if (!result.ok) {
    console.error(`INVALID ${file}`);
    for (const error of result.errors) console.error(`- ${error}`);
    return 1;
  }

  console.log(`VALID ${file}`);
  console.log(`run=${result.manifest.run.id} cid=${result.manifest.vsock.guestCid}`);
  console.log("Validation checks the contract only; it does not verify file hashes or launch a VM.");
  return 0;
}

if (import.meta.main) {
  const file = process.argv[2];
  if (!file) {
    console.error("usage: bun scripts/firecracker-validate-manifest.ts <launch-manifest.json>");
    process.exit(2);
  }
  process.exit(validateManifestFile(file));
}

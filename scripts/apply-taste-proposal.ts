import path from "node:path";
import { applyTasteProposal } from "../src/taste-proposals";

const proposalId = process.argv[2];
if (!proposalId) {
  console.error("Usage: bun run taste:apply -- <proposal-id>");
  process.exit(2);
}

try {
  const result = applyTasteProposal({
    stateDir: process.env.STATE_DIR || path.resolve(import.meta.dir, "../state"),
    proposalId,
    appliedBy: process.env.USER || "local-operator",
  });
  console.log(`Applied ${result.proposalId}: ${result.currentSha256.slice(0, 12)} -> ${result.nextSha256.slice(0, 12)}`);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}

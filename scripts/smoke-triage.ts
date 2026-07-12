// End-to-end smoke test of the triage path through the real Agent SDK.
// Needs your `claude` login (uses the subscription), no Slack/Gmail creds.
//   bun run smoke:triage
import { loadConfig } from "../src/config";
import type { Email } from "../src/gmail";
import { runTriage } from "../src/triage";

const cfg = loadConfig([]);

const emails: Email[] = [
  {
    id: "smoke-urgent",
    threadId: "t1",
    from: "Dana Alvarez <dana@example-client.com>",
    subject: "Contract signature needed by Friday or the deal slips",
    date: new Date().toUTCString(),
    body: "Jon — legal cleared the MSA. I need your countersignature by Friday EOD or procurement pushes us to next quarter. Can you sign today? — Dana",
  },
  {
    id: "smoke-newsletter",
    threadId: "t2",
    from: "The Growth Digest <no-reply@growthdigest.example>",
    subject: "🚀 10 growth hacks you missed this week",
    date: new Date().toUTCString(),
    body: "Welcome to this week's roundup! Unsubscribe at any time. 1. Post more. 2. Engage authentically. Upgrade to premium for the full list...",
  },
];

console.log(`Running triage smoke test with model ${cfg.triageModel}...`);
const verdicts = await runTriage(cfg, emails);
console.log(JSON.stringify(verdicts, null, 2));

const byId = new Map(verdicts.map((v) => [v.id, v]));
if (verdicts.length !== 2 || !byId.get("smoke-urgent") || !byId.get("smoke-newsletter")) {
  console.error("FAIL: verdict shape wrong");
  process.exit(1);
}
if (!byId.get("smoke-urgent")!.interesting) {
  console.warn("WARN: expected the urgent contract email to be interesting");
}
if (byId.get("smoke-newsletter")!.interesting) {
  console.warn("WARN: expected the newsletter to be uninteresting");
}
console.log("OK: triage pipeline works end-to-end");

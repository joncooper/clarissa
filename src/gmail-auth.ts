// One-time interactive Gmail OAuth: `bun run auth:gmail`
// Opens a browser consent page, catches the redirect on localhost, saves the
// refresh token to state/gmail-token.json. Read-only scope only.
import fs from "node:fs";
import { loadConfig } from "./config";
import { GMAIL_SCOPE, makeOAuthClient, tokenPath } from "./gmail";
import { log } from "./log";

const cfg = loadConfig(["gmail"]);
const client = makeOAuthClient(cfg);

const url = client.generateAuthUrl({
  access_type: "offline",
  prompt: "consent", // force a refresh_token even on re-auth
  scope: [GMAIL_SCOPE],
});

Bun.serve({
  port: 43110,
  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname !== "/oauth2callback") return new Response("not found", { status: 404 });
    const code = u.searchParams.get("code");
    if (!code) return new Response("missing ?code", { status: 400 });
    const { tokens } = await client.getToken(code);
    fs.mkdirSync(cfg.stateDir, { recursive: true });
    fs.writeFileSync(tokenPath(cfg), JSON.stringify(tokens, null, 2), { mode: 0o600 });
    log("gmail-auth", `Token saved to ${tokenPath(cfg)}`);
    setTimeout(() => process.exit(0), 300);
    return new Response("clarissa: Gmail connected (read-only). You can close this tab.");
  },
});

log("gmail-auth", "Waiting for OAuth redirect on http://localhost:43110 ...");
log("gmail-auth", `If a browser didn't open, visit:\n${url}`);
Bun.spawn(["open", url]);

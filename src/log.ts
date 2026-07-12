export function log(scope: string, msg: string): void {
  console.log(`${new Date().toISOString()} [${scope}] ${msg}`);
}

export function logErr(scope: string, msg: string, err?: unknown): void {
  const detail = err instanceof Error ? err.stack ?? err.message : err ? String(err) : "";
  console.error(`${new Date().toISOString()} [${scope}] ${msg}${detail ? `\n${detail}` : ""}`);
}

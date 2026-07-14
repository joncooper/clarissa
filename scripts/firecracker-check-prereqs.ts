import { checkHostPrerequisites } from "../sandbox/firecracker/host-prereqs";

export function printPrerequisiteReport(json = false): number {
  const report = checkHostPrerequisites();
  if (json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Firecracker host prerequisite check (${report.platform})`);
    for (const check of report.checks) {
      const marker = check.status === "pass" ? "PASS" : check.status === "warning" ? "WARN" : "FAIL";
      console.log(`${marker} ${check.id}: ${check.detail}`);
    }
    console.log(report.ready ? "READY: required host prerequisites were found." : "NOT READY: no Firecracker launch should be attempted.");
  }
  return report.ready ? 0 : 1;
}

if (import.meta.main) process.exit(printPrerequisiteReport(process.argv.includes("--json")));

// Research output lands in a Slack canvas (falls back to a file upload in the
// thread if canvases aren't available on the workspace/plan).
import type { WebClient } from "@slack/web-api";
import { log, logErr } from "./log";

export type Artifact = { kind: "link"; url: string } | { kind: "file" };

export async function createArtifact(
  client: WebClient,
  channel: string,
  threadTs: string,
  title: string,
  markdown: string,
): Promise<Artifact | null> {
  try {
    const created = await client.canvases.create({
      title,
      document_content: { type: "markdown", markdown },
    });
    const canvasId = (created as { canvas_id?: string }).canvas_id;
    if (!canvasId) throw new Error("canvases.create returned no canvas_id");
    await client.canvases.access.set({
      canvas_id: canvasId,
      access_level: "read",
      channel_ids: [channel],
    });
    const info = await client.files.info({ file: canvasId });
    const url = info.file?.permalink;
    if (!url) throw new Error("no permalink for canvas");
    log("artifact", `canvas created: ${title}`);
    return { kind: "link", url };
  } catch (err) {
    logErr("artifact", "canvas failed, falling back to file upload", err);
  }

  try {
    await client.files.uploadV2({
      channel_id: channel,
      thread_ts: threadTs,
      filename: `${slug(title)}.md`,
      title,
      content: markdown,
      initial_comment: "📄 Full report",
    });
    log("artifact", `file upload created: ${title}`);
    return { kind: "file" };
  } catch (err) {
    logErr("artifact", "file upload failed too", err);
    return null;
  }
}

function slug(s: string): string {
  return (
    s
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 60) || "report"
  );
}

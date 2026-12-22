import { Upload } from "tus-js-client";
import { ApiError, type FileInfo } from "../api";

// The site's API with a token: Outlook frames the pane, where the session cookie is not sent.
export async function call<T>(token: string, method: string, url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method, credentials: "omit", body: body === undefined ? undefined : JSON.stringify(body),
    headers: { Authorization: `Bearer ${token}`, ...(body !== undefined && { "Content-Type": "application/json" }) },
  });
  if (!res.ok) {
    const j = await res.json().catch(() => ({}));
    throw new ApiError(res.status, j.error ?? "error", j.field, j.code, j.file_ids);
  }
  return res.json();
}

const upload = (token: string, file: File, onPct: (pct: number) => void) => new Promise<string>((resolve, reject) => {
  const u = new Upload(file, {
    endpoint: "/api/uploads/", chunkSize: 64 * 1024 * 1024, retryDelays: [0, 1000, 3000, 5000],
    headers: { Authorization: `Bearer ${token}` },
    metadata: { filename: file.name, filetype: file.type },
    storeFingerprintForResuming: false,
    onProgress: (sent, total) => onPct(total ? Math.floor((sent / total) * 100) : 0),
    onSuccess: () => resolve(u.url?.split("/").pop() ?? ""),
    onError: (e) => {
      const r = "originalResponse" in e ? e.originalResponse : null;
      reject(new ApiError(r?.getStatus() ?? 0, r?.getBody().trim() || "upload_failed"));
    },
  });
  u.start();
});

// wait polls until the virus scan, and for a view-only share the preview, of every file is finished.
async function wait(token: string, ids: string[], previews: boolean, every: number) {
  for (;;) {
    const files = (await call<FileInfo[]>(token, "GET", "/api/files")).filter((f) => ids.includes(f.id));
    if (files.some((f) => f.scan_status === "infected")) throw new ApiError(422, "infected");
    if (!files.some((f) => f.scan_status === "pending" || (previews && f.preview_status === "pending"))) return;
    await new Promise((r) => setTimeout(r, every));
  }
}

export interface Sent { url: string; viewOnly: boolean; expires: Date }

// send uploads the files and shares them with emails. Where the site's rules demand a watermark or forbid
// downloads, the share follows them.
export async function send(token: string, files: File[], emails: string[], days: number,
  progress: (step: "upload" | "scan", name: string, pct: number) => void, every = 2000): Promise<Sent> {
  const ids: string[] = [];
  for (const f of files) ids.push(await upload(token, f, (pct) => progress("upload", f.name, pct)));
  progress("scan", "", 0);
  await wait(token, ids, false, every);
  const expires = new Date(Date.now() + days * 86400_000);
  const req = { file_ids: ids, emails, allow_download: true, watermark: false, expires_at: expires.toISOString(), max_views: null, ip_allow: [], message: "", no_invitation: true };
  for (;;) {
    try {
      const s = await call<{ url: string }>(token, "POST", "/api/shares", req);
      return { url: s.url, viewOnly: !req.allow_download, expires };
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "locked") throw e;
      if (e.field === "allow_download" && req.allow_download) {
        req.allow_download = false;
        await wait(token, ids, true, every);
      } else if (e.field === "watermark" && !req.watermark) req.watermark = true;
      else throw e;
    }
  }
}

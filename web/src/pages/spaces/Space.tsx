import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, ApiError, fmtDate, fmtSize, headFile, nav, type FileInfo, type SpaceDetail, type SpaceFile } from "../../api";
import ScanBadge from "../../components/ScanBadge";
import Uploader, { UploadItem } from "../../components/Uploader";
import Versions from "../../components/Versions";
import Viewer from "../../components/Viewer";
import { errKey } from "../recipient/errKey";
import Members from "./Members";
import SpaceForm from "./SpaceForm";

const usable = (f: SpaceFile) => f.scan_status === "none" || f.scan_status === "clean" || f.scan_status === "skipped";
type Sort = "created_at" | "name" | "size";

// One shared space. Staff and vendors see the same page; what each may do comes from the server.
export default function Space({ staff }: { staff: boolean }) {
  const { id = "" } = useParams();
  const { t, i18n } = useTranslation();
  const go = useNavigate();
  const [d, setD] = useState<SpaceDetail | null>(null);
  const [files, setFiles] = useState<SpaceFile[]>([]);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [viewing, setViewing] = useState("");
  const [versionsOf, setVersionsOf] = useState<SpaceFile | null>(null);
  const [editing, setEditing] = useState(false);
  const [find, setFind] = useState("");
  const [sort, setSort] = useState<Sort>("created_at");
  const [own, setOwn] = useState<FileInfo[] | null>(null); // the picker for the person's own files
  const [copying, setCopying] = useState<File[]>([]);
  const base = `/api/workspaces/${encodeURIComponent(id)}`;
  const lng = i18n.language;

  const refresh = useCallback(async () => {
    try {
      const [detail, list] = await Promise.all([api.space(id), api.spaceFiles(id)]);
      setD(detail);
      setFiles(list);
      setErr("");
    } catch (e) {
      setD(null);
      const s = e instanceof ApiError ? e.status : 0;
      setErr(t(s === 404 ? "spaces.gone" : s === 410 ? "spaces.over" : s === 403 ? "spaces.blocked" : "app.error"));
    }
  }, [id, t]);
  useEffect(() => { void refresh(); }, [refresh]);
  const waiting = files.some((f) => f.scan_status === "pending" || (usable(f) && f.preview_status === "pending"));
  useEffect(() => {
    if (!waiting) return;
    const timer = setInterval(() => void refresh(), 5000);
    return () => clearInterval(timer);
  }, [waiting, refresh]);

  if (!d) return err ? <><p><Link to="/workspaces">{t("spaces.back")}</Link></p><p role="alert">{err}</p></> : <p>{t("app.loading")}</p>;
  const w = d.workspace;

  const act = async (p: Promise<unknown>) => {
    setNote("");
    try { await p; } catch (e) {
      const k = e instanceof ApiError ? `versions.error.${e.code ?? e.message}` : "";
      const key: string = k && i18n.exists(k) ? k : "app.error";
      setNote(t(key));
    }
    await refresh();
  };
  // ask first, so a refusal is a sentence on this page and not a downloaded error
  const download = async (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    const href = e.currentTarget.getAttribute("href") ?? "";
    setNote("");
    try { await headFile(href); } catch (x) {
      setNote(x instanceof ApiError && x.status === 409 ? t("share.markPending") : t(`recipient.error.${errKey(x)}`));
      return;
    }
    nav.go(href);
  };
  const tag = (f: SpaceFile) => {
    const s = prompt(t("spaces.tagsPrompt"), f.tags.join(", "));
    if (s !== null) void act(api.setSpaceTags(id, f.id, s.split(/[,，]/).map((x) => x.trim()).filter(Boolean)));
  };
  // ponytail: a copy goes through the browser, so it is encrypted, scanned and counted like any upload
  const copy = async (f: FileInfo) => {
    setNote(t("spaces.copying", { name: f.name }));
    try {
      const r = await fetch(`/api/files/${f.id}/content`, { credentials: "same-origin" });
      if (!r.ok) throw new Error();
      const blob = await r.blob();
      setCopying((c) => [...c, new File([blob], f.name, { type: f.content_type })]);
      setNote("");
    } catch { setNote(t("app.error")); }
  };
  // my new upload with the name of a file that is already there: probably meant to replace it
  const older = (f: SpaceFile) => f.mine && f.versions < 2 && usable(f)
    ? files.find((o) => o.id !== f.id && o.name === f.name && o.created_at < f.created_at && usable(o)) : undefined;

  const words = find.trim().toLowerCase();
  const shown = files.filter((f) => !words || [f.name, f.uploader, ...f.tags].some((x) => x.toLowerCase().includes(words)))
    .sort((a, b) => (sort === "name" ? a.name.localeCompare(b.name, lng) : sort === "size" ? b.size - a.size : b.created_at.localeCompare(a.created_at)));
  return (
    <>
      <p><Link to="/workspaces">{t("spaces.back")}</Link></p>
      <h1>{w.name}</h1>
      {w.description && <blockquote style={{ whiteSpace: "pre-wrap" }}>{w.description}</blockquote>}
      <p>{t(w.ended ? "spaces.endedOn" : "spaces.endsOn", { at: fmtDate(w.expires_at, lng) })}</p>
      {!d.can_download && <p>{t("share.viewOnlyNote")}</p>}
      {d.marked && <p>{t("spaces.markedNote")}</p>}
      {d.can_manage && <p>
        <button onClick={() => setEditing(!editing)}>{t("spaces.settings")}</button>{" "}
        {w.ended
          ? <button onClick={() => confirm(t("spaces.confirmDelete", { name: w.name })) && void api.deleteSpace(id).then(() => go("/workspaces"), () => setNote(t("app.error")))}>{t("spaces.delete")}</button>
          : <button onClick={() => confirm(t("spaces.confirmEnd")) && void act(api.endSpace(id))}>{t("spaces.end")}</button>}
      </p>}
      {!w.ended && <p><label className="check"><input type="checkbox" checked={w.notify} onChange={(e) => void act(api.setSpaceNotify(id, e.target.checked))} />{t("spaces.notify")}</label></p>}
      {editing && <SpaceForm value={w} submitLabel={t("spaces.save")} onSubmit={async (r) => { await api.updateSpace(id, r); setEditing(false); await refresh(); }} />}
      {note && <p role="alert">{note}</p>}
      {viewing && <Viewer base={`${base}/files/${viewing}/preview`} onClose={() => setViewing("")} />}
      {d.can_write && <>
        <Uploader endpoint={`${base}/uploads/`} onDone={() => void refresh()} />
        {copying.map((f, i) => <UploadItem key={i} file={f} endpoint={`${base}/uploads/`} onDone={() => void refresh()} />)}
        {staff && !own && <p><button onClick={() => void api.files().then(setOwn, () => setNote(t("app.error")))}>{t("spaces.fromMine")}</button></p>}
        {own && <label>{t("spaces.pickMine")}
          <select value="" onChange={(e) => { const f = own.find((x) => x.id === e.target.value); setOwn(null); if (f) void copy(f); }}>
            <option value="">—</option>
            {own.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
          </select>
        </label>}
      </>}
      {versionsOf && <Versions key={versionsOf.id} file={versionsOf} base={base} readOnly={!d.can_write} canDownload={d.can_download} onChange={() => void refresh()} onClose={() => setVersionsOf(null)} />}
      <h2>{t("spaces.files")}</h2>
      {files.length === 0 ? <p>{t("spaces.noFiles")}</p> : <>
        <p>
          <label>{t("spaces.find")} <input type="search" value={find} onChange={(e) => setFind(e.target.value)} /></label>{" "}
          <label>{t("spaces.sort")} <select value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
            {(["created_at", "name", "size"] as const).map((s) => <option key={s} value={s}>{t(`spaces.sortBy.${s}`)}</option>)}
          </select></label>
        </p>
        <table>
          <tbody>
            {shown.map((f) => {
              const o = d.can_write ? older(f) : undefined;
              return (
                <tr key={f.id}>
                  <td>
                    {f.name}
                    {f.versions > 1 && <div><small>{t("versions.number", { version: f.version })}</small></div>}
                    {f.tags.length > 0 && <div><small>{f.tags.map((x) => `#${x}`).join(" ")}</small></div>}
                    {o && <div><small>{t("spaces.sameName")}</small> <button onClick={() => void act(api.replaceFile(o.id, f.id, base))}>{t("spaces.makeVersion")}</button></div>}
                  </td>
                  <td>{fmtSize(f.size, lng)}</td>
                  <td>{fmtDate(f.created_at, lng)}<div><small>{f.uploader || t(f.mine ? "spaces.you" : "spaces.unnamed")}</small></div></td>
                  <td><ScanBadge status={f.scan_status} /></td>
                  <td>
                    {usable(f) && <>
                      {f.preview_status === "ready" && <><button onClick={() => setViewing(f.id)}>{t("viewer.open")}</button>{" "}</>}
                      {f.preview_status === "pending" && <><small>{t("files.preview.pending")}</small>{" "}</>}
                      {d.can_download && <><a href={`${base}/files/${f.id}/content`} download onClick={download}>{t("files.download")}</a>{" "}</>}
                      {w.role !== "viewer" && <><button onClick={() => setVersionsOf(f)}>{t("versions.open")}</button>{" "}</>}
                      {d.can_write && <><button onClick={() => tag(f)}>{t("spaces.tags")}</button>{" "}</>}
                    </>}
                    {d.can_write && (f.mine || d.can_manage) && <button onClick={() => confirm(t(f.versions > 1 ? "files.confirmDeleteAll" : "files.confirmDelete", { name: f.name })) && void act(api.deleteFile(f.id, base))}>{t("files.delete")}</button>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </>}
      <Members d={d} onChange={() => void refresh()} onLeft={() => go("/workspaces")} />
    </>
  );
}

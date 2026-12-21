import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, fmtSize, type FileInfo, type ShareDetailInfo } from "../api";
import { toLocalInput } from "../localInput";

const usable = (f: FileInfo) => f.scan_status === "none" || f.scan_status === "clean" || f.scan_status === "skipped";

// ShareEdit changes an existing share's expiry, view cap and files; link and recipients stay.
export default function ShareEdit({ share, onSaved, onCancel }: { share: ShareDetailInfo; onSaved: () => void; onCancel: () => void }) {
  const { t, i18n } = useTranslation();
  const [expires, setExpires] = useState<string | null>(null); // null = untouched: sent back exactly as it came
  const [maxViews, setMaxViews] = useState(share.max_views == null ? "" : String(share.max_views));
  const [picked, setPicked] = useState(() => new Set(share.files.map((f) => f.id)));
  const [mine, setMine] = useState<FileInfo[]>([]);
  const [maxDays, setMaxDays] = useState(0);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.files().then((f) => setMine(f ?? []), () => setErr(t("app.error")));
    api.rules().then((r) => { if (typeof r.share_max_days === "number") setMaxDays(r.share_max_days); }, () => {});
  }, [t]);

  const others = mine.filter((f) => usable(f) && !share.files.some((x) => x.id === f.id));
  const rows = [...share.files, ...others.map((f) => ({ id: f.id, name: f.name, size: f.size, deleted: false }))];
  const toggle = (id: string) => setPicked((s) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; });

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setErr("");
    setBusy(true);
    const d = expires === null ? null : new Date(expires);
    try {
      await api.updateShare(share.id, {
        file_ids: rows.filter((f) => picked.has(f.id)).map((f) => f.id),
        expires_at: d === null ? share.expires_at : isNaN(d.getTime()) ? "" : d.toISOString(),
        max_views: maxViews === "" ? null : Number(maxViews),
      });
      onSaved();
    } catch (e) {
      let key = "share.edit.failed";
      if (e instanceof ApiError) {
        if (e.message === "unmarkable") key = "share.edit.unmarkable";
        else if (e.message === "expired") key = "share.edit.expired";
        else if (e.status === 422 && i18n.exists(`share.error.${e.field}.${e.code}`)) key = `share.error.${e.field}.${e.code}`;
      }
      const msgKey: string = key;
      setErr(t(msgKey));
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} aria-label={t("share.edit.title")}>
      <h2>{t("share.edit.title")}</h2>
      <p>{t("share.edit.note")}</p>
      {err && <p className="error" role="alert">{err}</p>}
      <label>{t("share.expiresAt")}
        <input type="datetime-local" required value={expires ?? toLocalInput(new Date(share.expires_at))}
          max={maxDays > 0 && expires !== null ? toLocalInput(new Date(Date.now() + maxDays * 864e5)) : undefined}
          onChange={(e) => setExpires(e.target.value)} />
      </label>
      <label>{t("share.maxViews")}
        <input type="number" min={1} max={10000} value={maxViews} onChange={(e) => setMaxViews(e.target.value)} />
      </label>
      {maxViews !== "" && Number(maxViews) <= share.view_count && <p role="status">{t("share.edit.viewsSpent", { count: share.view_count })}</p>}
      <fieldset>
        <legend>{t("share.fileList")}</legend>
        {rows.map((f) => (
          <label className="check" key={f.id}>
            <input type="checkbox" checked={picked.has(f.id)} onChange={() => toggle(f.id)} />
            {f.name} ({fmtSize(f.size, i18n.language)}){f.deleted && <> {t("share.deleted")}</>}
          </label>
        ))}
      </fieldset>
      <button type="submit" disabled={busy || picked.size === 0}>{t("share.edit.save")}</button>{" "}
      <button type="button" onClick={onCancel}>{t("share.cancel")}</button>
    </form>
  );
}

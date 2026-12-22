import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, fmtDate, fmtSize, type FileVersion } from "../api";
import Uploader from "./Uploader";

// Upload a new version of one file, and see, fetch or bring back earlier ones.
export default function Versions({ file, base = "/api", readOnly, canDownload = true, onChange, onClose }: {
  file: { id: string; name: string }; base?: string; readOnly?: boolean; canDownload?: boolean; onChange: () => void; onClose: () => void;
}) {
  const space = base === "/api" ? "" : base.split("/").pop()!;
  const { t, i18n } = useTranslation();
  const [cur, setCur] = useState(file.id); // moves on with each replacement
  const [list, setList] = useState<FileVersion[]>([]);
  const [msg, setMsg] = useState<{ bad: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => { api.fileVersions(cur, base).then(setList, () => setMsg({ bad: true, text: t("app.error") })); }, [cur, base, t]);
  useEffect(load, [load]);

  const replace = async (id: string) => {
    setBusy(true);
    setMsg(null);
    try {
      if (space) { // everything new there is scanned first; until then it is a file of its own
        setMsg({ bad: false, text: t("versions.scanning") });
        while ((await api.spaceFiles(space)).some((f) => f.id === id && f.scan_status === "pending")) await new Promise((r) => setTimeout(r, 2000));
      }
      const r = await api.replaceFile(cur, id, base);
      setMsg({ bad: false, text: space ? t("versions.doneSpace", { version: r.version }) : t("versions.done", { version: r.version, shares: r.shares }) });
      setCur(id);
    } catch (e) {
      const code = e instanceof ApiError ? (e.code ?? e.message) : "";
      const key: string = i18n.exists(`versions.error.${code}`) ? `versions.error.${code}` : "versions.error.generic";
      setMsg({ bad: true, text: t(key) });
    }
    setBusy(false);
    onChange();
  };
  const remove = async (v: FileVersion) => {
    if (!confirm(t("versions.confirmDelete", { version: v.version }))) return;
    try { await api.deleteFile(v.id, base); } catch { setMsg({ bad: true, text: t("app.error") }); }
    load();
    onChange();
  };

  return (
    <section aria-label={t("versions.title", { name: file.name })}>
      <h2>{t("versions.title", { name: file.name })}</h2>
      <p>{t(space ? "versions.introSpace" : "versions.intro")}</p>
      {msg && <p className={msg.bad ? "error" : ""} role={msg.bad ? "alert" : "status"}>{msg.text}</p>}
      {!readOnly && <Uploader endpoint={`${base}/uploads/`} onDone={(id) => void replace(id)} />}
      <table>
        <tbody>
          {list.map((v) => (
            <tr key={v.id}>
              <td>{t("versions.number", { version: v.version })}{v.current && ` (${t("versions.current")})`}</td>
              <td>{v.name}</td><td>{fmtSize(v.size, i18n.language)}</td><td>{fmtDate(v.created_at, i18n.language)}</td>
              <td>
                {canDownload && <a href={`${base}/files/${v.id}/content`} download>{t("files.download")}</a>}{" "}
                {!v.current && !readOnly && <>
                  <button disabled={busy} onClick={() => confirm(t("versions.confirmRestore", { version: v.version })) && void replace(v.id)}>{t("versions.restore")}</button>{" "}
                  <button disabled={busy} onClick={() => void remove(v)}>{t("files.delete")}</button>
                </>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button onClick={onClose}>{t("versions.close")}</button>
    </section>
  );
}

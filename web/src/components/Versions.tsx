import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, fmtDate, fmtSize, type FileInfo, type FileVersion } from "../api";
import Uploader from "./Uploader";

// Upload a new version of one file, and see, fetch or bring back earlier ones.
export default function Versions({ file, onChange, onClose }: { file: FileInfo; onChange: () => void; onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const [cur, setCur] = useState(file.id); // moves on with each replacement
  const [list, setList] = useState<FileVersion[]>([]);
  const [msg, setMsg] = useState<{ bad: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => { api.fileVersions(cur).then(setList, () => setMsg({ bad: true, text: t("app.error") })); }, [cur, t]);
  useEffect(load, [load]);

  const replace = async (id: string) => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.replaceFile(cur, id);
      setMsg({ bad: false, text: t("versions.done", { version: r.version, shares: r.shares }) });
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
    try { await api.deleteFile(v.id); } catch { setMsg({ bad: true, text: t("app.error") }); }
    load();
    onChange();
  };

  return (
    <section aria-label={t("versions.title", { name: file.name })}>
      <h2>{t("versions.title", { name: file.name })}</h2>
      <p>{t("versions.intro")}</p>
      {msg && <p className={msg.bad ? "error" : ""} role={msg.bad ? "alert" : "status"}>{msg.text}</p>}
      <Uploader onDone={(id) => void replace(id)} />
      <table>
        <tbody>
          {list.map((v) => (
            <tr key={v.id}>
              <td>{t("versions.number", { version: v.version })}{v.current && ` (${t("versions.current")})`}</td>
              <td>{v.name}</td><td>{fmtSize(v.size, i18n.language)}</td><td>{fmtDate(v.created_at, i18n.language)}</td>
              <td>
                <a href={`/api/files/${v.id}/content`} download>{t("files.download")}</a>{" "}
                {!v.current && <>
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

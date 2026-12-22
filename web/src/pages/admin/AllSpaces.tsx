import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, fmtDate, fmtSize, type SpaceOverview } from "../../api";

// Every shared space, for the administrator: who owns it, how big it is, and a way to end it. Not its content.
export default function AllSpaces() {
  const { t, i18n } = useTranslation();
  const [list, setList] = useState<SpaceOverview[] | null>(null);
  const [err, setErr] = useState("");
  const load = () => api.adminSpaces().then(setList);
  useEffect(() => { load().catch(() => setErr(t("app.error"))); }, [t]);
  const end = async (w: SpaceOverview) => {
    if (!confirm(t("spaces.confirmEnd"))) return;
    setErr("");
    try { await api.adminEndSpace(w.id); await load(); } catch { setErr(t("app.error")); }
  };
  return (
    <>
      <h1>{t("spaces.allTitle")}</h1>
      {err && <p className="error" role="alert">{err}</p>}
      {list && (list.length === 0 ? <p>{t("spaces.none")}</p> : (
        <table>
          <thead><tr><th>{t("spaces.name")}</th><th>{t("spaces.owner")}</th><th>{t("spaces.staff")}</th><th>{t("spaces.vendors")}</th><th>{t("spaces.files")}</th><th>{t("spaces.until")}</th><th /></tr></thead>
          <tbody>
            {list.map((w) => (
              <tr key={w.id}>
                <td>{w.name}</td><td>{w.owner_email}</td><td>{w.staff}</td><td>{w.vendors}</td>
                <td>{w.files} ({fmtSize(w.bytes, i18n.language)})</td>
                <td>{fmtDate(w.expires_at, i18n.language)}{w.ended && ` (${t("spaces.ended")})`}</td>
                <td>{!w.ended && <button onClick={() => void end(w)}>{t("spaces.end")}</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
    </>
  );
}

import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, fmtDate, type SpaceList } from "../../api";
import SpaceForm from "./SpaceForm";

// The shared spaces the signed-in person, staff or vendor, is in.
export default function Spaces() {
  const { t, i18n } = useTranslation();
  const go = useNavigate();
  const [d, setD] = useState<SpaceList | null>(null);
  const [err, setErr] = useState("");
  const [creating, setCreating] = useState(false);
  useEffect(() => { api.spaces().then(setD, () => setErr(t("app.error"))); }, [t]);
  if (!d) return err ? <p className="error" role="alert">{err}</p> : <p>{t("app.loading")}</p>;
  return (
    <>
      <h1>{t("spaces.title")}</h1>
      <p>{t("spaces.intro")}</p>
      {d.can_create && !creating && <p><button onClick={() => setCreating(true)}>{t("spaces.new")}</button></p>}
      {creating && <SpaceForm submitLabel={t("spaces.create")} onSubmit={async (r) => { const { id } = await api.createSpace(r); go(`/workspaces/${id}`); }} />}
      {d.workspaces.length === 0 ? <p>{t("spaces.empty")}</p> : (
        <table>
          <thead><tr><th>{t("spaces.name")}</th><th>{t("spaces.role")}</th><th>{t("spaces.files")}</th><th>{t("spaces.until")}</th></tr></thead>
          <tbody>
            {d.workspaces.map((w) => (
              <tr key={w.id}>
                <td><Link to={`/workspaces/${w.id}`}>{w.name}</Link></td>
                <td>{t(`spaces.roles.${w.role}`)}</td>
                <td>{w.files}</td>
                <td>{fmtDate(w.expires_at, i18n.language)}{w.ended && ` (${t("spaces.ended")})`}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

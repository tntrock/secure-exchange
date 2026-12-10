import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, fmtDate, type FormSummary } from "../../api";
import { formStatus } from "../forms/Forms";

// Every staff member's forms, for admins; opening one is read-only and each response view is audited.
export default function AllForms() {
  const { t, i18n } = useTranslation();
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<FormSummary[] | null>(null);
  const [err, setErr] = useState("");
  const search = (query: string) => api.adminForms(query, 0).then((r) => { setRows(r ?? []); setErr(""); }, () => setErr(t("app.error")));
  useEffect(() => { void search(""); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <>
      <h1>{t("forms.allTitle")}</h1>
      <form onSubmit={(e) => { e.preventDefault(); void search(q); }}>
        <label>{t("forms.search")} <input value={q} onChange={(e) => setQ(e.target.value)} /></label>
        <button>{t("forms.searchBtn")}</button>
      </form>
      {err && <p className="error" role="alert">{err}</p>}
      {rows?.length === 0 && <p>{t("forms.empty")}</p>}
      {rows && rows.length > 0 && (
        <table>
          <thead><tr><th>{t("forms.col.title")}</th><th>{t("forms.col.owner")}</th><th>{t("forms.col.responses")}</th><th>{t("forms.col.expires")}</th><th>{t("forms.col.status")}</th></tr></thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id}>
                <td><Link to={`/admin/forms/${f.id}`}>{f.title}</Link></td>
                <td>{f.owner_email}</td>
                <td>{f.response_count} / {f.max_responses}</td>
                <td>{fmtDate(f.expires_at, i18n.language)}</td>
                <td>{t(`forms.status.${formStatus(f)}`)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

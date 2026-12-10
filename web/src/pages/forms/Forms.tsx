import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, fmtDate, type FormSummary } from "../../api";

export const formStatus = (f: FormSummary) => (f.closed ? "closed" : f.expired ? "expired" : "open");

// The staff member's forms. Every title is staff text and is rendered as a text node only.
export default function Forms() {
  const { t, i18n } = useTranslation();
  const [rows, setRows] = useState<FormSummary[] | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api.forms().then((r) => setRows(r ?? []), () => setErr(t("app.error")));
  }, [t]);

  return (
    <>
      <h1>{t("forms.title")}</h1>
      <p><Link to="/forms/new">{t("forms.new")}</Link></p>
      {err && <p className="error" role="alert">{err}</p>}
      {rows === null && !err && <p>{t("app.loading")}</p>}
      {rows?.length === 0 && <p>{t("forms.empty")}</p>}
      {rows && rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>{t("forms.col.title")}</th><th>{t("forms.col.mode")}</th><th>{t("forms.col.responses")}</th>
              <th>{t("forms.col.expires")}</th><th>{t("forms.col.status")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id}>
                <td><Link to={`/forms/${f.id}`}>{f.title}</Link></td>
                <td>{t(`forms.mode.${f.mode}`)}</td>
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

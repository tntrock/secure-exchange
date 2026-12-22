import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, fmtDate, type AlertInfo } from "../../api";

// Unusual activity found in the audit log. "Dealt with" only clears an entry here; it changes nothing else.
export default function Alerts() {
  const { t, i18n } = useTranslation();
  const [rows, setRows] = useState<AlertInfo[] | null>(null);
  const [all, setAll] = useState(false);
  const [err, setErr] = useState("");
  const refresh = useCallback(() => {
    api.alerts(all).then((r) => { setErr(""); setRows(r.alerts); }, () => setErr(t("app.error")));
  }, [t, all]);
  useEffect(refresh, [refresh]);

  const what = (a: AlertInfo) => {
    const key: string = `alerts.kind.${a.kind}`;
    return t(key, { n: a.count });
  };
  return (
    <>
      <h1>{t("alerts.title")}</h1>
      <p>{t("alerts.intro")} <Link to="/admin/rules">{t("nav.rules")}</Link></p>
      <label className="check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />{t("alerts.showAll")}</label>
      {err && <p className="error" role="alert">{err}</p>}
      {rows && rows.length === 0 && <p>{t("alerts.empty")}</p>}
      {rows && rows.length > 0 && (
        <table>
          <thead><tr><th>{t("alerts.when")}</th><th>{t("alerts.what")}</th><th>{t("alerts.who")}</th><th>IP</th><th /></tr></thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id}>
                <td>{fmtDate(a.last_at, i18n.language)}</td>
                <td>{what(a)}</td>
                <td>{a.kind === "audit_lost" ? `#${a.subject}` : a.kind === "logins_ip" ? a.subject : <Link to={`/admin/audit?${new URLSearchParams({ actor: a.label || a.subject })}`}>{a.label || a.subject}</Link>}</td>
                <td>{a.ip}</td>
                <td>{a.acked_at ? t("alerts.ackedBy", { who: a.acked_by }) : <button onClick={() => api.ackAlert(a.id).then(refresh, () => setErr(t("app.error")))}>{t("alerts.ack")}</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

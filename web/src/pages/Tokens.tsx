import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, ApiError, fmtDate, type TokenList } from "../api";

// Personal API tokens for scripts and sxcli. The secret is on screen once, right after it is made.
export default function Tokens() {
  const { t, i18n } = useTranslation();
  const [d, setD] = useState<TokenList | null>(null);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>([]);
  const [days, setDays] = useState("30");
  const [secret, setSecret] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => { api.tokens().then(setD, () => setErr(t("app.error"))); }, [t]);
  useEffect(refresh, [refresh]);

  if (!d) return err ? <p className="error" role="alert">{err}</p> : <p>{t("app.loading")}</p>;
  const date = (s: string | null) => (s ? fmtDate(s, i18n.language) : "—");
  const shownDays = Number(days) > d.max_days ? String(d.max_days) : days; // the default may be over a strict limit

  const create = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setErr("");
    setBusy(true);
    try {
      setSecret((await api.createToken({ name, scopes, days: Number(shownDays) })).token);
      setName("");
      setScopes([]);
      refresh();
    } catch (e) {
      const key = e instanceof ApiError ? (e.status === 422 ? `tokens.error.${e.field}.${e.code}` : `tokens.error.${e.message}`) : "";
      const msgKey: string = key && i18n.exists(key) ? key : "app.error";
      setErr(t(msgKey));
    } finally {
      setBusy(false);
    }
  };
  const remove = (id: string, label: string) => {
    if (confirm(t("tokens.confirmDelete", { name: label }))) api.deleteToken(id).then(refresh, () => setErr(t("app.error")));
  };

  return (
    <>
      <p><Link to="/settings">{t("tokens.back")}</Link></p>
      <h1>{t("tokens.title")}</h1>
      <p>{t("tokens.intro")}</p>
      {err && <p className="error" role="alert">{err}</p>}
      {secret && (
        <div role="status">
          <p>{t("tokens.once")}</p>
          <input readOnly size={60} value={secret} aria-label={t("tokens.secret")} onFocus={(e) => e.target.select()} />{" "}
          <button type="button" onClick={() => void navigator.clipboard.writeText(secret)}>{t("tokens.copy")}</button>{" "}
          <button type="button" onClick={() => setSecret("")}>{t("tokens.hide")}</button>
        </div>
      )}
      {d.max_days === 0 ? <p>{t("tokens.off")}</p> : (
        <form onSubmit={create}>
          <label>{t("tokens.name")}<input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder={t("tokens.nameHint")} /></label>
          <fieldset>
            <legend>{t("tokens.scopes")}</legend>
            {d.scopes.map((s) => {
              const label: string = `tokens.scope.${s.replace(":", "_")}`;
              return (
                <label className="check" key={s}>
                  <input type="checkbox" checked={scopes.includes(s)} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} />
                  {t(label)} <code>{s}</code>
                </label>
              );
            })}
          </fieldset>
          <label>{t("tokens.days", { max: d.max_days })}<input type="number" required min={1} max={d.max_days} value={shownDays} onChange={(e) => setDays(e.target.value)} /></label>
          <button type="submit" disabled={busy || scopes.length === 0}>{t("tokens.create")}</button>
        </form>
      )}
      {d.tokens.length > 0 && (
        <table>
          <thead><tr><th>{t("tokens.name")}</th><th>{t("tokens.scopes")}</th><th>{t("tokens.expires")}</th><th>{t("tokens.lastUsed")}</th><th /></tr></thead>
          <tbody>
            {d.tokens.map((k) => (
              <tr key={k.id}>
                <td>{k.name}</td>
                <td>{k.scopes.join(", ")}</td>
                <td>{date(k.expires_at)}{k.expired && <> {t("tokens.expired")}</>}</td>
                <td>{date(k.last_used_at)}{k.last_ip && ` (${k.last_ip})`}</td>
                <td><button onClick={() => remove(k.id, k.name)}>{t("tokens.delete")}</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

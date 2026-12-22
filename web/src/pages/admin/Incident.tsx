import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useLocation } from "react-router-dom";
import { api, ApiError, fmtDate, type IncidentKind, type IncidentQuery, type IncidentReport } from "../../api";

const toggle = (set: Set<string>, id: string) => {
  const n = new Set(set);
  if (!n.delete(id)) n.add(id);
  return n;
};

export default function Incident() {
  const { t, i18n } = useTranslation();
  // the leak-tracing page passes what it found as navigation state, so no address ends up in a URL
  const from = useLocation().state as IncidentQuery | null;
  const [kind, setKind] = useState<IncidentKind>(from?.kind ?? "person");
  const [value, setValue] = useState(from?.value ?? "");
  const [asked, setAsked] = useState<IncidentQuery | null>(null);
  const [res, setRes] = useState<IncidentReport | null>(null);
  const [shares, setShares] = useState(new Set<string>());
  const [accounts, setAccounts] = useState(new Set<string>());
  const [spaces, setSpaces] = useState(new Set<string>());
  const [msg, setMsg] = useState<{ bad: boolean; key: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const look = async (q: IncidentQuery) => {
    setRes(await api.incident(q));
    setAsked(q);
    setShares(new Set());
    setAccounts(new Set());
    setSpaces(new Set());
  };
  const run = async (f: () => Promise<void>, done?: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await f();
      if (done) setMsg({ bad: false, key: done });
    } catch (e) {
      setMsg({ bad: true, key: e instanceof ApiError && e.message === "bad_query" ? "badQuery" : "error" });
    }
    setBusy(false);
  };
  useEffect(() => {
    if (from) void run(() => look(from));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only what the page was opened with
  }, []);

  const contain = (what: { shares?: string[]; accounts?: string[]; workspaces?: string[]; email?: string }, ask: string) => {
    if (confirm(ask)) void run(async () => { await api.incidentContain(what); await look(asked!); }, "done");
  };
  const live = res?.shares.filter((s) => s.active) ?? [];
  const signedIn = res?.accounts.filter((a) => a.sessions + a.tokens > 0) ?? [];
  const open = res?.workspaces.filter((s) => s.active) ?? [];
  const all = live.length + signedIn.length + open.length;
  const picked = shares.size + accounts.size + spaces.size;
  const listed = asked?.kind === "person" ? live.filter((s) => s.recipients.some((r) => !r.revoked && r.email.toLowerCase() === asked.value.toLowerCase())).length : 0;
  const inside = asked?.kind === "person" ? open.filter((s) => s.owner_email.toLowerCase() !== asked.value.toLowerCase() && s.members.some((m) => m.toLowerCase() === asked.value.toLowerCase())).length : 0;
  const when = (s: string | null) => (s ? fmtDate(s, i18n.language) : "");

  return (
    <>
      <h1>{t("incident.title")}</h1>
      <p>{t("incident.intro")}</p>
      <form onSubmit={(e) => { e.preventDefault(); void run(() => look({ kind, value: value.trim() })); }}>
        <label>{t("incident.kind")}
          <select value={kind} onChange={(e) => setKind(e.target.value as IncidentKind)}>
            {(["person", "file", "ip"] as const).map((k) => <option key={k} value={k}>{t(`incident.by.${k}`)}</option>)}
          </select>
        </label>
        <label>{t("incident.value")}<input value={value} placeholder={t(`incident.hint.${kind}`)} onChange={(e) => setValue(e.target.value)} /></label>
        <button disabled={busy || !value.trim()}>{t("incident.search")}</button>
      </form>
      {msg && <p className={msg.bad ? "error" : ""} role={msg.bad ? "alert" : "status"}>{t(`incident.${msg.key}`)}</p>}
      {res && (
        <>
          {res.truncated && <p className="error">{t("incident.truncated")}</p>}
          <p>
            <button type="button" disabled={busy || !all} onClick={() => { setShares(new Set(live.map((s) => s.id))); setAccounts(new Set(signedIn.map((a) => a.id))); setSpaces(new Set(open.map((s) => s.id))); }}>{t("incident.selectAll", { n: all })}</button>{" "}
            <button type="button" disabled={busy || !picked} onClick={() => contain({ shares: [...shares], accounts: [...accounts], workspaces: [...spaces] }, t("incident.confirm", { shares: shares.size, accounts: accounts.size, spaces: spaces.size }))}>{t("incident.contain", { n: picked })}</button>{" "}
            {listed + inside > 0 && <button type="button" disabled={busy} onClick={() => contain({ email: asked!.value }, t("incident.confirmRemove", { email: asked!.value }))}>{t("incident.remove", { n: listed, spaces: inside })}</button>}
          </p>
          {res.files.length > 0 && <>
            <h2>{t("incident.files")}</h2>
            <ul>{res.files.map((f) => <li key={f.id}>{f.name} ({f.owner_email}){f.deleted && ` ${t("incident.deleted")}`}</li>)}</ul>
          </>}
          <h2>{t("incident.accounts")}</h2>
          {res.accounts.length === 0 ? <p>{t("incident.none")}</p> : <table>
            <thead><tr><th /><th>{t("incident.col.account")}</th><th>{t("incident.col.role")}</th><th>{t("incident.col.sessions")}</th><th>{t("incident.col.tokens")}</th></tr></thead>
            <tbody>{res.accounts.map((a) => <tr key={a.id}>
              <td><input type="checkbox" aria-label={a.email} disabled={!signedIn.includes(a)} checked={accounts.has(a.id)} onChange={() => setAccounts(toggle(accounts, a.id))} /></td>
              <td>{a.email}{a.disabled && ` (${t("users.status.disabled")})`}</td><td>{t(`users.roles.${a.role}`)}</td><td>{a.sessions}</td><td>{a.tokens}</td>
            </tr>)}</tbody>
          </table>}
          <h2>{t("incident.shares")}</h2>
          {res.shares.length === 0 ? <p>{t("incident.none")}</p> : <table>
            <thead><tr><th /><th>{t("incident.col.files")}</th><th>{t("incident.col.owner")}</th><th>{t("incident.col.recipients")}</th><th>{t("incident.col.state")}</th></tr></thead>
            <tbody>{res.shares.map((s) => <tr key={s.id}>
              <td><input type="checkbox" aria-label={s.files.join(", ")} disabled={!s.active} checked={shares.has(s.id)} onChange={() => setShares(toggle(shares, s.id))} /></td>
              <td><Link to={`/admin/shares/${s.id}`}>{s.files.join(", ") || s.id}</Link></td><td>{s.owner_email}</td>
              <td>{s.recipients.map((r) => <div key={r.email}>{r.email}{r.revoked && ` (${t("incident.revoked")})`}
                {r.viewed_at && ` · ${t("incident.viewed", { at: when(r.viewed_at) })}`}{r.downloaded_at && ` · ${t("incident.downloaded", { at: when(r.downloaded_at) })}`}</div>)}</td>
              <td>{t(s.active ? "incident.active" : "incident.inactive")}</td>
            </tr>)}</tbody>
          </table>}
          <h2>{t("incident.spaces")}</h2>
          {res.workspaces.length === 0 ? <p>{t("incident.none")}</p> : <table>
            <thead><tr><th /><th>{t("spaces.name")}</th><th>{t("incident.col.owner")}</th><th>{t("spaces.members")}</th><th>{t("incident.got")}</th><th>{t("incident.col.state")}</th></tr></thead>
            <tbody>{res.workspaces.map((s) => <tr key={s.id}>
              <td><input type="checkbox" aria-label={s.name} disabled={!s.active} checked={spaces.has(s.id)} onChange={() => setSpaces(toggle(spaces, s.id))} /></td>
              <td>{s.name}</td><td>{s.owner_email}</td><td>{s.members.map((m) => <div key={m}>{m}</div>)}</td><td>{s.got.map((m) => <div key={m}>{m}</div>)}</td>
              <td>{t(s.active ? "incident.active" : "incident.inactive")}</td>
            </tr>)}</tbody>
          </table>}
          <h2>{t("incident.events")}</h2>
          {res.events.length === 0 ? <p>{t("incident.none")}</p> : <table>
            <thead><tr><th>{t("audit.time")}</th><th>{t("audit.actor")}</th><th>{t("audit.action")}</th><th>{t("incident.col.file")}</th><th>{t("audit.ip")}</th><th>{t("audit.result")}</th></tr></thead>
            <tbody>{res.events.map((e, i) => <tr key={i}><td>{when(e.at)}</td><td>{e.actor}</td><td>{e.action}</td><td>{e.file}</td><td>{e.ip}</td><td>{e.result}</td></tr>)}</tbody>
          </table>}
        </>
      )}
    </>
  );
}

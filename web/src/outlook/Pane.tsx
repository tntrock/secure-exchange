import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, fmtDate, fmtSize } from "../api";
import type { Attachment, Message } from "./office";
import { call, send, type Sent } from "./send";

const escape = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const NEEDED = ["files:read", "files:write", "shares:write"];

function stored(key: string) {
  try { return localStorage.getItem(key) ?? ""; } catch { return ""; }
}
function store(key: string, v: string) {
  try { if (v) localStorage.setItem(key, v); else localStorage.removeItem(key); } catch { /* asked again next time */ }
}

// The pane next to a message in Outlook: it uploads the attachments, shares them with the message's recipients
// and puts the link in the text in their place.
export default function Pane({ message, pollMs }: { message: Message | null; pollMs?: number }) {
  const { t, i18n } = useTranslation();
  const [token, setToken] = useState(() => (message ? stored(message.storageKey) : ""));
  const [typed, setTyped] = useState("");
  const [attached, setAttached] = useState<Attachment[]>([]);
  const [skip, setSkip] = useState<Set<string>>(new Set());
  const [picked, setPicked] = useState<File[]>([]);
  const [emails, setEmails] = useState<string[]>([]);
  const [days, setDays] = useState(7);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [done, setDone] = useState<{ url: string; note: string } | null>(null);

  const refresh = useCallback(async () => {
    if (!message) return;
    try {
      const [to, files] = await Promise.all([message.recipients(), message.attachments()]);
      setEmails(to);
      setAttached(files);
    } catch { setErr(t("outlook.error.office")); }
  }, [message, t]);
  useEffect(() => { void refresh(); }, [refresh]);

  if (!message) return <main><p role="alert">{t("outlook.notOutlook")}</p></main>;

  const explain = (e: unknown) => {
    if (!(e instanceof ApiError)) return t("outlook.error.office");
    if (e.status === 401) {
      store(message.storageKey, "");
      setToken("");
    }
    for (const k of [`${e.field}.${e.code}`, e.code, e.message]) if (k && i18n.exists(`outlook.error.${k}`)) {
      const key: string = `outlook.error.${k}`;
      return t(key);
    }
    return t("app.error");
  };

  const connect = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setErr("");
    try {
      await call(typed.trim(), "GET", "/api/me");
      store(message.storageKey, typed.trim());
      setToken(typed.trim());
      setTyped("");
    } catch (e) { setErr(explain(e)); }
  };

  const insert = (s: Sent, files: File[]) => {
    const date = fmtDate(s.expires.toISOString(), i18n.language);
    const intro = t("outlook.mail.intro", { date });
    const how = t("outlook.mail.how");
    const list = files.map((f) => `${f.name} (${fmtSize(f.size, i18n.language)})`);
    return message.insert(
      `<p>${escape(intro)}</p><ul>${list.map((l) => `<li>${escape(l)}</li>`).join("")}</ul><p><a href="${escape(s.url)}">${escape(s.url)}</a></p><p>${escape(how)}</p>`,
      `${intro}\n${list.map((l) => `- ${l}`).join("\n")}\n${s.url}\n${how}\n`);
  };

  const go = async () => {
    setErr("");
    setDone(null);
    setBusy(t("outlook.reading"));
    try {
      const to = await message.recipients(); // as they are now, not when the pane opened
      setEmails(to);
      if (!to.length) { setErr(t("outlook.error.noRecipients")); return; }
      const chosen = attached.filter((a) => !skip.has(a.id));
      const files: File[] = [];
      for (const a of chosen) files.push(await message.read(a));
      files.push(...picked);
      const s = await send(token, files, to, days, (step, name, pct) => setBusy(step === "scan" ? t("outlook.scanning") : t("outlook.uploading", { name, pct })), pollMs);
      // the share exists now: whatever Outlook refuses from here on, the link must reach the user
      let note = s.viewOnly ? t("outlook.viewOnly") : "";
      try {
        await insert(s, files);
        try { for (const a of chosen) await message.remove(a.id); } catch { note = t("outlook.notRemoved"); }
      } catch { note = t("outlook.notInserted"); }
      setDone({ url: s.url, note });
      setPicked([]);
      await refresh();
    } catch (e) {
      setErr(explain(e));
    } finally {
      setBusy("");
    }
  };

  const error = err && <p className="error" role="alert">{err}</p>;
  if (!token) return (
    <main>
      <h1>{t("outlook.title")}</h1>
      <p>{t("outlook.connectIntro")}</p>
      <ul>{NEEDED.map((s) => <li key={s}><code>{s}</code></li>)}</ul>
      <p><a href="/settings/tokens" target="_blank" rel="noreferrer">{t("outlook.openTokens")}</a></p>
      <form onSubmit={connect}>
        <label>{t("outlook.token")}<input type="password" autoComplete="off" required value={typed} onChange={(e) => setTyped(e.target.value)} /></label>
        <button>{t("outlook.connect")}</button>
      </form>
      {error}
    </main>
  );

  const count = attached.filter((a) => !skip.has(a.id)).length + picked.length;
  return (
    <main>
      <h1>{t("outlook.title")}</h1>
      <p>{t("outlook.intro")}</p>
      {attached.map((a) => (
        <label className="check" key={a.id}>
          <input type="checkbox" disabled={!!busy} checked={!skip.has(a.id)} onChange={() => setSkip((s) => { const n = new Set(s); if (!n.delete(a.id)) n.add(a.id); return n; })} />
          {a.name} ({fmtSize(a.size, i18n.language)})
        </label>
      ))}
      {!attached.length && <p>{t(message.canReadAttachments ? "outlook.noAttachments" : "outlook.cannotRead")}</p>}
      <label>{t("outlook.pick")}<input type="file" multiple disabled={!!busy} onChange={(e) => setPicked([...(e.target.files ?? [])])} /></label>
      <p>{t("outlook.recipients", { list: emails.join(", ") || "—" })}</p>
      <label>{t("outlook.days")}
        <select value={days} disabled={!!busy} onChange={(e) => setDays(Number(e.target.value))}>
          {[1, 3, 7, 14, 30].map((d) => <option key={d}>{d}</option>)}
        </select>
      </label>
      <p>
        <button disabled={!!busy || !count} onClick={() => void go()}>{t("outlook.send")}</button>{" "}
        <button disabled={!!busy} onClick={() => void refresh()}>{t("outlook.refresh")}</button>
      </p>
      {busy && <p role="status">{busy}</p>}
      {error}
      {done && <div role="status"><p>{t("outlook.done")}</p>{done.note && <p>{done.note}</p>}<p><a href={done.url} target="_blank" rel="noreferrer">{done.url}</a></p></div>}
      <p><button disabled={!!busy} onClick={() => { store(message.storageKey, ""); setToken(""); }}>{t("outlook.disconnect")}</button></p>
    </main>
  );
}

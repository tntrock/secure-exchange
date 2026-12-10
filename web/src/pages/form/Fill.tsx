import { useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import LangSwitch from "../../components/LangSwitch";
import Uploader from "../../components/Uploader";
import { api, ApiError, fmtDate, fmtSize, type FormAttachment, type FormLanding, type PublicField } from "../../api";

type Step = "loading" | "email" | "code" | "fill" | "done" | "already" | "fatal";

function errKey(e: unknown) {
  if (e instanceof ApiError) {
    if (e.status === 403 && e.message === "ip_denied") return "ipDenied";
    if (e.status === 404) return "notFound";
    if (e.status === 410) return e.message === "form_full" ? "full" : "gone";
    if (e.status === 409) return "already";
    if (e.status === 429) return "rateLimited";
    if (e.status === 401) return e.message === "invalid_code" ? "invalidCode" : "sessionEnded";
    if (e.status === 422) return "invalid";
  }
  return "generic";
}

const extOf = (name: string) => (name.includes(".") ? name.split(".").pop()!.toLowerCase() : "");

// The page a respondent fills in. Every string from the server (title, description, labels, options) is staff
// text and is rendered as plain text; nothing the respondent types is echoed back after sending.
export default function Fill() {
  const { token = "" } = useParams();
  const { t, i18n } = useTranslation();
  const [step, setStep] = useState<Step>("loading");
  const [form, setForm] = useState<FormLanding | null>(null);
  const [files, setFiles] = useState<FormAttachment[]>([]);
  const [values, setValues] = useState<Record<string, string | string[]>>({});
  const [website, setWebsite] = useState(""); // honeypot
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const [bad, setBad] = useState("");
  const [info, setInfo] = useState("");
  const [busy, setBusy] = useState(false);
  const lng = i18n.language;

  const applySession = useCallback((s: { submitted: boolean; files: FormAttachment[] }) => {
    setFiles(s.files);
    setStep(s.submitted ? "already" : "fill");
  }, []);

  useEffect(() => {
    void (async () => {
      let f: FormLanding;
      try {
        f = await api.fillLanding(token);
        setForm(f);
      } catch (e) {
        setErr(errKey(e));
        setStep("fatal");
        return;
      }
      try {
        applySession(await api.fillSession(token)); // a session from before a refresh
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 401)) {
          setErr(errKey(e));
          setStep("fatal");
        } else if (f.mode === "public") {
          try {
            applySession(await api.fillOpen(token));
          } catch (e2) {
            setErr(errKey(e2));
            setStep("fatal");
          }
        } else setStep("email");
      }
    })();
  }, [token, applySession]);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setErr("");
    setBad("");
    setInfo("");
    try {
      await fn();
    } catch (e) {
      const k = errKey(e);
      if (k === "already") setStep("already");
      else if (k === "gone" || k === "full") {
        setErr(k);
        setStep("fatal");
      } else {
        setErr(k);
        if (e instanceof ApiError && e.field?.startsWith("answers.")) setBad(e.field.slice(8));
        if (k === "sessionEnded" && form?.mode === "listed") setStep("email");
      }
    } finally {
      setBusy(false);
    }
  };
  const sendCode = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await api.fillCode(token, email.trim());
      setCode("");
      setInfo("codeSent");
      setStep("code");
    });
  };
  const verify = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => applySession(await api.fillVerify(token, email.trim(), code.trim())));
  };
  const refreshFiles = () => void api.fillSession(token).then((s) => setFiles(s.files), () => {});
  const removeFile = (fid: string) => run(async () => {
    await api.fillRemoveFile(token, fid);
    setFiles(files.filter((x) => x.id !== fid));
  });
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!form) return;
    const answers: Record<string, string | string[]> = {};
    for (const f of form.fields) {
      if (f.type === "file") {
        if (!f.disabled) answers[f.id] = files.filter((x) => x.field === f.id).map((x) => x.id);
      } else if (values[f.id] !== undefined) answers[f.id] = values[f.id];
    }
    void run(async () => {
      await api.fillSubmit(token, answers, website);
      setValues({});
      setStep("done");
      await api.fillLogout(token).catch(() => {});
    });
  };

  const set = (id: string, v: string | string[]) => setValues({ ...values, [id]: v });
  const toggle = (id: string, opt: string, on: boolean) => {
    const cur = (values[id] as string[] | undefined) ?? [];
    set(id, on ? [...cur, opt] : cur.filter((x) => x !== opt));
  };

  const input = (f: PublicField) => {
    const v = values[f.id];
    const common = { id: `q-${f.id}`, "aria-invalid": bad === f.id || undefined };
    switch (f.type) {
      case "long_text":
        return <textarea {...common} rows={4} maxLength={f.max_len} required={f.required} value={(v as string) ?? ""} onChange={(e) => set(f.id, e.target.value)} />;
      case "single_choice":
        return (
          <span role="radiogroup">
            {f.options!.map((o) => (
              <label key={o} className="check">
                <input type="radio" name={f.id} required={f.required} checked={v === o} onChange={() => set(f.id, o)} />{o}
              </label>
            ))}
          </span>
        );
      case "multi_choice":
        return (
          <span role="group">
            {f.options!.map((o) => (
              <label key={o} className="check">
                <input type="checkbox" checked={((v as string[]) ?? []).includes(o)} onChange={(e) => toggle(f.id, o, e.target.checked)} />{o}
              </label>
            ))}
          </span>
        );
      case "number":
        return <input {...common} inputMode="decimal" pattern="-?[0-9]+(\.[0-9]+)?" required={f.required} value={(v as string) ?? ""} onChange={(e) => set(f.id, e.target.value)} />;
      case "date":
        return <input {...common} type="date" required={f.required} value={(v as string) ?? ""} onChange={(e) => set(f.id, e.target.value)} />;
      case "email":
        return <input {...common} type="email" required={f.required} value={(v as string) ?? ""} onChange={(e) => set(f.id, e.target.value)} />;
      case "file": {
        if (f.disabled) return <p role="note">{t("fill.filesOff")}</p>;
        const mine = files.filter((x) => x.field === f.id);
        const exts = f.exts ?? [];
        const check = (file: File) => {
          if (exts.length && !exts.includes(extOf(file.name))) return "fill.error.extNotAllowed";
          if (file.size > (f.max_bytes ?? Infinity)) return "fill.error.tooLarge";
          return null;
        };
        return (
          <>
            <small>{t("fill.fileLimits", { n: f.max_files, size: fmtSize(f.max_bytes ?? 0, lng), exts: exts.length ? exts.join(", ") : t("fill.anyExt") })}</small>
            <ul>{mine.map((x) => <li key={x.id}>{x.name} ({fmtSize(x.size, lng)}) <button type="button" onClick={() => removeFile(x.id)}>{t("fill.remove")}</button></li>)}</ul>
            {mine.length < (f.max_files ?? 1) && (
              <Uploader endpoint={`/api/f/${encodeURIComponent(token)}/uploads/`} metadata={{ field: f.id }}
                accept={exts.length ? exts.map((e) => `.${e}`).join(",") : undefined} check={check} onDone={refreshFiles} />
            )}
          </>
        );
      }
      default:
        return <input {...common} maxLength={f.max_len} required={f.required} value={(v as string) ?? ""} onChange={(e) => set(f.id, e.target.value)} />;
    }
  };

  const busyLabel = (s: string) => (busy ? t("app.loading") : s);
  return (
    <>
      <header>
        <strong>{t("app.title")}</strong>
        <span className="spacer" />
        <LangSwitch />
      </header>
      <main>
        {step === "loading" && <p>{t("app.loading")}</p>}
        {step === "fatal" && <p role="alert">{t(`fill.error.${err}`)}</p>}
        {form && step !== "fatal" && step !== "loading" && (
          <>
            <h1>{form.title}</h1>
            <p>{t("fill.from", { name: form.owner_name })} · {t("fill.closes", { at: fmtDate(form.expires_at, lng) })}</p>
            {form.description && <p style={{ whiteSpace: "pre-wrap" }}>{form.description}</p>}
          </>
        )}
        {step === "email" && (
          <form onSubmit={sendCode}>
            <label>{t("fill.email")} <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
            <button disabled={busy}>{busyLabel(t("fill.sendCode"))}</button>
          </form>
        )}
        {step === "code" && (
          <form onSubmit={verify}>
            <label>{t("fill.code")} <input inputMode="numeric" autoComplete="one-time-code" maxLength={6} required value={code} onChange={(e) => setCode(e.target.value)} /></label>
            <button disabled={busy}>{busyLabel(t("fill.verify"))}</button>
            <button type="button" disabled={busy} onClick={() => { setStep("email"); setErr(""); setInfo(""); }}>{t("fill.changeEmail")}</button>
          </form>
        )}
        {info && <p role="status">{t(`fill.${info}`)}</p>}
        {step !== "fatal" && err && <p role="alert">{t(`fill.error.${err}`)}{bad && form ? ` (${form.fields.find((f) => f.id === bad)?.label ?? ""})` : ""}</p>}
        {step === "fill" && form && (
          <form onSubmit={submit}>
            {form.fields.map((f) => (
              <div key={f.id} className="field">
                <label htmlFor={f.type === "single_choice" || f.type === "multi_choice" || f.type === "file" ? undefined : `q-${f.id}`}>
                  {f.label}{f.required && " *"}
                </label>
                {f.help && <small style={{ display: "block", whiteSpace: "pre-wrap" }}>{f.help}</small>}
                <div>{input(f)}</div>
              </div>
            ))}
            {/* honeypot: hidden from people and assistive tech; bots that fill every input are ignored */}
            <div aria-hidden="true" style={{ position: "absolute", left: "-10000px" }}>
              <label>Website <input tabIndex={-1} autoComplete="off" value={website} onChange={(e) => setWebsite(e.target.value)} /></label>
            </div>
            <button type="submit" disabled={busy}>{busyLabel(t("fill.submit"))}</button>
          </form>
        )}
        {step === "done" && <p role="status">{t("fill.thanks")}</p>}
        {step === "already" && <p role="status">{t("fill.already")}</p>}
      </main>
    </>
  );
}

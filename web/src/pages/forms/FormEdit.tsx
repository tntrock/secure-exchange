import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, ApiError, type FieldType, type FormField, type FormMode, type FormNotify, type Rules } from "../../api";

const TYPES: FieldType[] = ["short_text", "long_text", "single_choice", "multi_choice", "number", "date", "email", "file"];
const MiB = 1048576;
const MAX_DAYS = 30; // the server caps an expiry at SX_SHARE_MAX_DAYS (default 30)
const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const dayStr = (ms: number) => {
  const d = new Date(ms);
  d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
  return d.toISOString().slice(0, 10);
};

// Editor state per field: list-like settings are edited as text.
type Draft = { id?: string; type: FieldType; label: string; help: string; required: boolean; options: string; max_len: string; min: string; max: string; max_files: string; max_mb: string; exts: string };

const blank = (type: FieldType = "short_text"): Draft => ({ type, label: "", help: "", required: false, options: "", max_len: "", min: "", max: "", max_files: "", max_mb: "", exts: "" });

const toDraft = (f: FormField): Draft => ({
  id: f.id, type: f.type, label: f.label, help: f.help, required: f.required, options: (f.options ?? []).join("\n"),
  max_len: f.max_len ? String(f.max_len) : "", min: f.min ?? "", max: f.max ?? "", max_files: f.max_files ? String(f.max_files) : "",
  max_mb: f.max_bytes ? String(f.max_bytes / MiB) : "", exts: (f.exts ?? []).join(", "),
});

const toField = (d: Draft): FormField => {
  const f: FormField = { id: d.id, type: d.type, label: d.label, help: d.help, required: d.required };
  if (d.type === "single_choice" || d.type === "multi_choice") f.options = d.options.split("\n").map((x) => x.trim()).filter(Boolean);
  if ((d.type === "short_text" || d.type === "long_text") && d.max_len) f.max_len = Number(d.max_len);
  if (d.type === "number") {
    f.min = d.min.trim() || null;
    f.max = d.max.trim() || null;
  }
  if (d.type === "file") {
    if (d.max_files) f.max_files = Number(d.max_files);
    if (d.max_mb) f.max_bytes = Math.round(Number(d.max_mb) * MiB);
    f.exts = lines(d.exts).map((e) => e.replace(/^\./, ""));
  }
  return f;
};

// Create (no :id) or edit a form. The server validates everything again; this page only shapes the request.
export default function FormEdit() {
  const { id } = useParams();
  const { t, i18n } = useTranslation();
  const nav = useNavigate();
  const [rules, setRules] = useState<Rules | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [mode, setMode] = useState<FormMode>("listed");
  const [emails, setEmails] = useState("");
  const [existing, setExisting] = useState<string[]>([]);
  const [expires, setExpires] = useState(() => dayStr(Date.now() + 14 * 864e5));
  const [maxResponses, setMaxResponses] = useState("100");
  const [notify, setNotify] = useState<FormNotify | "">("");
  const [fields, setFields] = useState<Draft[]>([blank()]);
  const [locked, setLocked] = useState(false);
  const [err, setErr] = useState<{ field: string; msg: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [ready, setReady] = useState(!id);

  useEffect(() => {
    api.rules().then(setRules, () => setRules(null));
    if (!id) return;
    api.form(id).then((f) => {
      setTitle(f.title);
      setDescription(f.description);
      setMode(f.mode);
      setExisting(f.respondents.map((r) => r.email));
      setExpires(dayStr(new Date(f.expires_at).getTime()));
      setMaxResponses(String(f.max_responses));
      setNotify(f.notify);
      setFields(f.fields.map(toDraft));
      setLocked(f.response_count > 0);
      setReady(true);
    }, () => setErr({ field: "", msg: t("app.error") }));
  }, [id, t]);

  const publicOff = rules?.forms_public === "off";
  const filesOff = mode === "public" && rules !== null && rules.forms_public !== "on";
  const setField = (i: number, p: Partial<Draft>) => setFields(fields.map((f, j) => (j === i ? { ...f, ...p } : f)));
  const move = (i: number, d: number) => {
    const j = i + d;
    if (j < 0 || j >= fields.length) return;
    const next = [...fields];
    [next[i], next[j]] = [next[j], next[i]];
    setFields(next);
  };
  const fieldErr = (f: string) => err?.field === f && <span className="error" role="alert">{err.msg}</span>;

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setErr(null);
    setBusy(true);
    let ms = new Date(`${expires}T23:59:59`).getTime();
    ms = Math.max(Math.min(ms, Date.now() + MAX_DAYS * 864e5 - 6e4), Date.now() + 36e5);
    const body = {
      title, description, mode, emails: mode === "listed" ? lines(emails) : [], fields: fields.map(toField),
      expires_at: isNaN(ms) ? "" : new Date(ms).toISOString(), max_responses: Number(maxResponses), notify: notify || ("" as FormNotify),
    };
    try {
      const f = id ? await api.updateForm(id, body) : await api.createForm(body);
      nav(`/forms/${f.id}`);
    } catch (e) {
      let field = "", key = "forms.error.generic";
      if (e instanceof ApiError && e.status === 422 && e.field) {
        // fields.3.label -> forms.error.field.label.required, shown under that field
        const m = /^fields\.(\d+)\.(\w+)$/.exec(e.field);
        const k = m ? `forms.error.field.${m[2]}.${e.code}` : `forms.error.${e.field}.${e.code}`;
        if (i18n.exists(k)) {
          key = k;
          field = e.field;
        }
      } else if (e instanceof ApiError && (e.message === "fields_locked" || e.message === "public_forms_off")) {
        key = `forms.error.${e.message}`;
      }
      setErr({ field, msg: t(key) });
      setBusy(false);
    }
  };

  if (!ready) return err ? <p className="error" role="alert">{err.msg}</p> : <p>{t("app.loading")}</p>;
  return (
    <>
      <h1>{t(id ? "forms.edit" : "forms.new")}</h1>
      <form onSubmit={submit}>
        {err && !err.field && <p className="error" role="alert">{err.msg}</p>}
        <label>{t("forms.titleLabel")}<input value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} />{fieldErr("title")}</label>
        <label>{t("forms.description")}<textarea rows={3} maxLength={5000} value={description} onChange={(e) => setDescription(e.target.value)} />{fieldErr("description")}</label>
        <fieldset disabled={!!id}>
          <legend>{t("forms.modeLabel")}</legend>
          <label className="check"><input type="radio" name="mode" checked={mode === "listed"} onChange={() => setMode("listed")} />{t("forms.mode.listed")}</label>
          <label className="check">
            <input type="radio" name="mode" checked={mode === "public"} disabled={publicOff} onChange={() => setMode("public")} />
            {t("forms.mode.public")}{publicOff && ` (${t("forms.byAdmin")})`}
          </label>
          {mode === "public" && <p role="note">{t("forms.publicNote")}</p>}
        </fieldset>
        {mode === "listed" && (
          <>
            <label>{t(id ? "forms.addEmails" : "forms.emails")}
              <textarea rows={2} value={emails} onChange={(e) => setEmails(e.target.value)} />
            </label>
            {existing.length > 0 && <p><small>{t("forms.existing", { list: existing.join(", ") })}</small></p>}
            {fieldErr("emails")}
          </>
        )}
        <label>{t("forms.expiresOn")}<input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />{fieldErr("expires_at")}</label>
        <label>{t("forms.maxResponses")}
          <input type="number" min={1} max={rules?.forms_max_responses} value={maxResponses} onChange={(e) => setMaxResponses(e.target.value)} />
          {fieldErr("max_responses")}
        </label>
        <label>{t("forms.notifyLabel")}
          <select value={notify} onChange={(e) => setNotify(e.target.value as FormNotify | "")}>
            <option value="">{t("forms.notify.default")}</option>
            {(["each", "daily", "off"] as const).map((n) => <option key={n} value={n}>{t(`forms.notify.${n}`)}</option>)}
          </select>
        </label>
        <h2>{t("forms.fields")}</h2>
        {locked && <p role="note">{t("forms.lockedNote")}</p>}
        {fields.map((f, i) => (
          <fieldset key={i} disabled={locked}>
            <legend>{t("forms.fieldN", { n: i + 1 })}</legend>
            <label>{t("forms.fieldType")}
              <select value={f.type} onChange={(e) => setField(i, { type: e.target.value as FieldType })}>
                {TYPES.map((ty) => <option key={ty} value={ty} disabled={ty === "file" && filesOff}>{t(`forms.type.${ty}`)}</option>)}
              </select>
            </label>
            <label>{t("forms.fieldLabel")}<input value={f.label} maxLength={200} onChange={(e) => setField(i, { label: e.target.value })} />{fieldErr(`fields.${i}.label`)}</label>
            <label>{t("forms.fieldHelp")}<textarea rows={1} maxLength={1000} value={f.help} onChange={(e) => setField(i, { help: e.target.value })} /></label>
            <label className="check"><input type="checkbox" checked={f.required} onChange={(e) => setField(i, { required: e.target.checked })} />{t("forms.required")}</label>
            {(f.type === "single_choice" || f.type === "multi_choice") && (
              <label>{t("forms.options")}<textarea rows={3} value={f.options} onChange={(e) => setField(i, { options: e.target.value })} />{fieldErr(`fields.${i}.options`)}</label>
            )}
            {(f.type === "short_text" || f.type === "long_text") && (
              <label>{t("forms.maxLen")}<input type="number" min={1} value={f.max_len} onChange={(e) => setField(i, { max_len: e.target.value })} />{fieldErr(`fields.${i}.max_len`)}</label>
            )}
            {f.type === "number" && (
              <>
                <label>{t("forms.min")}<input value={f.min} onChange={(e) => setField(i, { min: e.target.value })} />{fieldErr(`fields.${i}.min`)}</label>
                <label>{t("forms.max")}<input value={f.max} onChange={(e) => setField(i, { max: e.target.value })} />{fieldErr(`fields.${i}.max`)}</label>
              </>
            )}
            {f.type === "file" && (
              <>
                <label>{t("forms.maxFiles")}<input type="number" min={1} max={10} value={f.max_files} onChange={(e) => setField(i, { max_files: e.target.value })} />{fieldErr(`fields.${i}.max_files`)}</label>
                <label>{t("forms.maxMb")}<input type="number" min={0} step="any" value={f.max_mb} onChange={(e) => setField(i, { max_mb: e.target.value })} />{fieldErr(`fields.${i}.max_bytes`)}</label>
                <label>{t("forms.exts")}<input value={f.exts} onChange={(e) => setField(i, { exts: e.target.value })} />{fieldErr(`fields.${i}.exts`)}</label>
              </>
            )}
            {fieldErr(`fields.${i}.type`)}
            <div>
              <button type="button" onClick={() => move(i, -1)} disabled={i === 0}>{t("forms.up")}</button>
              <button type="button" onClick={() => move(i, 1)} disabled={i === fields.length - 1}>{t("forms.down")}</button>
              <button type="button" onClick={() => setFields(fields.filter((_, j) => j !== i))} disabled={fields.length === 1}>{t("forms.removeField")}</button>
            </div>
          </fieldset>
        ))}
        {fieldErr("fields")}
        {!locked && <button type="button" onClick={() => setFields([...fields, blank()])}>{t("forms.addField")}</button>}
        <button type="submit" disabled={busy}>{t(id ? "forms.save" : "forms.create")}</button>
      </form>
    </>
  );
}

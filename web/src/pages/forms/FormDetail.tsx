import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import ScanBadge from "../../components/ScanBadge";
import {
  api, fmtDate, fmtSize, type FormAttachment, type FormDetailInfo, type FormFieldSummary, type FormResponseDetail, type FormResponseRow,
} from "../../api";
import { formStatus } from "./Forms";

// Owner (or admin, read-only) view of a form and its results.
// Answers are untrusted text from outside: they are only ever rendered as React text nodes, never as HTML,
// and links are not made clickable (spec §6.4).
export default function FormDetail({ admin = false }: { admin?: boolean }) {
  const { id = "" } = useParams();
  const { t, i18n } = useTranslation();
  const nav = useNavigate();
  const [form, setForm] = useState<FormDetailInfo | null>(null);
  const [rows, setRows] = useState<FormResponseRow[]>([]);
  const [summary, setSummary] = useState<{ responses: number; fields: FormFieldSummary[] } | null>(null);
  const [open, setOpen] = useState<FormResponseDetail | null>(null);
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");
  const lng = i18n.language;

  const load = useCallback(async () => {
    try {
      const [f, r, s] = await Promise.all([api.form(id, admin), api.formResponses(id, admin), api.formSummary(id, admin)]);
      setForm(f);
      setRows(r ?? []);
      setSummary(s);
    } catch {
      setErr(t("app.error"));
    }
  }, [id, admin, t]);
  useEffect(() => { void load(); }, [load]);

  const act = async (fn: () => Promise<unknown>, done?: string) => {
    setErr("");
    setInfo("");
    try {
      await fn();
      if (done) setInfo(t(done));
    } catch {
      setErr(t("app.error"));
    }
  };
  const close = () => act(async () => { await api.closeForm(id, admin); await load(); }, "forms.closedDone");
  const copy = () => act(async () => { const f = await api.copyForm(id, t("forms.copySuffix")); nav(`/forms/${f.id}/edit`); });
  const remove = () => {
    if (!window.confirm(t("forms.confirmDelete"))) return;
    void act(async () => { await api.deleteForm(id); nav("/forms"); });
  };
  const view = (rid: string) => act(async () => setOpen(await api.formResponse(id, rid, admin)));
  const delResponse = (rid: string) => {
    if (!window.confirm(t("forms.confirmDeleteResponse"))) return;
    void act(async () => { await api.deleteFormResponse(id, rid); setOpen(null); await load(); });
  };
  const save = (rid: string, fid: string) => act(async () => {
    await api.saveFormFile(id, rid, fid);
    const r = await api.formResponse(id, rid, admin);
    setOpen(r);
  }, "forms.savedFile");
  const copyLink = () => act(() => navigator.clipboard.writeText(form!.url), "forms.linkCopied");

  if (!form) return err ? <p className="error" role="alert">{err}</p> : <p>{t("app.loading")}</p>;
  const label = (fid: string) => form.fields.find((f) => f.id === fid)?.label ?? fid;
  const live = formStatus(form) === "open";

  const attachment = (rid: string, a: FormAttachment) => (
    <li key={a.id}>
      {a.name} ({fmtSize(a.size, lng)}) <ScanBadge status={a.scan_status} />{" "}
      {!admin && (a.scan_status === "clean" || a.scan_status === "skipped") && (
        <>
          <a href={`/api/files/${a.id}/content`} download>{t("forms.download")}</a>{" "}
          {a.saved ? t("forms.inMyFiles") : <button onClick={() => save(rid, a.id)}>{t("forms.saveToFiles")}</button>}
        </>
      )}
    </li>
  );

  return (
    <>
      <h1>{form.title}</h1>
      {admin && form.owner_email && <p>{t("forms.owner", { email: form.owner_email })}</p>}
      {form.description && <p style={{ whiteSpace: "pre-wrap" }}>{form.description}</p>}
      <ul>
        <li>{t(`forms.mode.${form.mode}`)} · {t(`forms.status.${formStatus(form)}`)}</li>
        <li>{t("forms.expiresAt", { at: fmtDate(form.expires_at, lng) })}</li>
        <li>{t("forms.responsesOf", { n: form.response_count, max: form.max_responses })}</li>
      </ul>
      {!admin && (
        <p>
          <input readOnly value={form.url} aria-label={t("forms.link")} size={60} />{" "}
          <button onClick={copyLink}>{t("forms.copyLink")}</button>
        </p>
      )}
      <p>
        {!admin && <Link to={`/forms/${id}/edit`}>{t("forms.edit")}</Link>}{" "}
        {!admin && <button onClick={copy}>{t("forms.copy")}</button>}{" "}
        {live && <button onClick={close}>{t("forms.close")}</button>}{" "}
        <a href={api.formExportURL(id, admin)} download>{t("forms.exportCsv")}</a>{" "}
        {!admin && <button onClick={remove}>{t("forms.delete")}</button>}
      </p>
      {info && <p role="status">{info}</p>}
      {err && <p className="error" role="alert">{err}</p>}

      {form.mode === "listed" && (
        <>
          <h2>{t("forms.respondents")}</h2>
          <table>
            <tbody>
              {form.respondents.map((r) => (
                <tr key={r.id}>
                  <td>{r.email}</td>
                  <td>{r.submitted_at ? t("forms.answeredAt", { at: fmtDate(r.submitted_at, lng) }) : r.first_opened_at ? t("forms.openedOnly") : t("forms.notOpened")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <h2>{t("forms.summary")}</h2>
      {summary && summary.responses === 0 ? <p>{t("forms.noResponses")}</p> : summary && (
        <dl>
          {summary.fields.map((s) => (
            <div key={s.id}>
              <dt>{label(s.id)}</dt>
              <dd>
                {t("forms.answered", { n: s.answered })}
                {s.counts && (
                  <ul>
                    {Object.entries(s.counts).map(([o, n]) => (
                      <li key={o}>{o}: {n} <meter min={0} max={summary.responses} value={n} /></li>
                    ))}
                  </ul>
                )}
                {s.mean !== undefined && <> · {t("forms.stats", { min: s.min, max: s.max, mean: s.mean })}</>}
              </dd>
            </div>
          ))}
        </dl>
      )}

      <h2>{t("forms.responses")}</h2>
      {rows.length > 0 && (
        <table>
          <thead><tr><th>{t("forms.col.submitted")}</th><th>{t("forms.col.respondent")}</th><th>{t("forms.col.files")}</th><th /></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>{fmtDate(r.submitted_at, lng)}</td>
                <td>{r.respondent || t("forms.anonymous")}</td>
                <td>{r.attachments.length}</td>
                <td>
                  <button onClick={() => view(r.id)}>{t("forms.view")}</button>
                  {!admin && <button onClick={() => delResponse(r.id)}>{t("forms.deleteResponse")}</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {open && (
        <section aria-label={t("forms.responseDetail")}>
          <h2>{t("forms.responseDetail")}</h2>
          <p>{fmtDate(open.submitted_at, lng)} · {open.respondent || t("forms.anonymous")} · {open.ip}</p>
          <dl>
            {form.fields.map((f) => {
              const a = open.answers[f.id];
              return (
                <div key={f.id}>
                  <dt>{f.label}</dt>
                  <dd style={{ whiteSpace: "pre-wrap" }}>
                    {f.type === "file" ? (
                      <ul>{open.attachments.filter((x) => x.field === f.id).map((x) => attachment(open.id, x))}</ul>
                    ) : a ? (a.c ? a.c.join(", ") : a.t) : <em>{t("forms.blank")}</em>}
                  </dd>
                </div>
              );
            })}
          </dl>
          <button onClick={() => setOpen(null)}>{t("forms.hide")}</button>
        </section>
      )}
    </>
  );
}

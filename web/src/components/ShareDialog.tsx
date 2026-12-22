import { useEffect, useId, useRef, useState } from "react";
import { useModal } from "../useModal";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, ApiError, type FileInfo } from "../api";
import { toLocalInput } from "../localInput";
import VendorPicker from "./VendorPicker";

const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

const localDefault = (days = 7) => toLocalInput(new Date(Date.now() + days * 864e5));

const OFFICE = /\.(docx?|odt|rtf|xlsx?|ods|pptx?|odp)$/i;

function NameList({ items }: { items: FileInfo[] }) {
  return <ul>{items.map((f) => <li key={f.id}>{f.name}</li>)}</ul>;
}

export default function ShareDialog({ fileIds, files = [], onClose, notReady = false }: { fileIds: string[]; files?: FileInfo[]; onClose: () => void; notReady?: boolean }) {
  const { t, i18n } = useTranslation();
  const nav = useNavigate();
  const dlg = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useModal(dlg, onClose);
  const [emails, setEmails] = useState("");
  const [vendorIds, setVendorIds] = useState<string[]>([]);
  const [allowDownload, setAllowDownload] = useState(false);
  const [watermark, setWatermark] = useState(true);
  const [expires, setExpires] = useState(() => localDefault());
  const [lock, setLock] = useState({ download: false, watermark: false });
  const [maxDays, setMaxDays] = useState(0);
  const edited = useRef(false);
  useEffect(() => {
    // admin rules are best effort here: the server enforces them anyway
    api.rules().then((r) => {
      setLock({ download: r.forbid_download === true, watermark: r.force_watermark === true });
      if (r.forbid_download === true) setAllowDownload(false);
      if (r.force_watermark === true) setWatermark(true);
      if (typeof r.share_max_days === "number") setMaxDays(r.share_max_days);
      if (!edited.current && typeof r.share_default_days === "number") setExpires(localDefault(r.share_default_days));
    }, () => {});
  }, []);
  const [maxViews, setMaxViews] = useState("");
  const [ips, setIps] = useState("");
  const [message, setMessage] = useState("");
  const [ack, setAck] = useState<string | null>(null); // null = no confirmation asked for
  const [err, setErr] = useState<{ field: string; msg: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [blocked, setBlocked] = useState<string[]>([]);

  const used = (f: FileInfo) => (watermark ? f.mark?.watermark : f.mark?.plain);
  const degraded = allowDownload && watermark ? files.filter((f) => f.mark?.degraded) : [];
  const unmarked = allowDownload ? files.filter((f) => used(f) === "none" && !degraded.includes(f)) : [];
  const asPdf = allowDownload && watermark ? files.filter((f) => OFFICE.test(f.name) && f.mark?.watermark === "pdf_pages") : [];

  const fail = (e: unknown) => {
    if (e instanceof ApiError && e.status === 422 && e.message === "unmarkable") {
      setBlocked(e.fileIds ?? []);
      setErr({ field: "", msg: t("share.markBlocked") });
      return;
    }
    const key = e instanceof ApiError && e.status === 422 ? `share.error.${e.field}.${e.code}` : "";
    const known = key !== "" && i18n.exists(key);
    const msgKey: string = known ? key : "share.error.generic";
    setErr({ field: known ? ((e as ApiError).field ?? "") : "", msg: t(msgKey) });
  };
  const fieldErr = (f: string) => err?.field === f && <span className="error" role="alert">{err.msg}</span>;

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setErr(null);
    setBlocked([]);
    setBusy(true);
    try {
      const d = new Date(expires);
      const r = await api.createShare({
        file_ids: fileIds,
        emails: lines(emails),
        vendor_ids: vendorIds,
        allow_download: allowDownload,
        watermark,
        expires_at: isNaN(d.getTime()) ? "" : d.toISOString(),
        max_views: maxViews === "" ? null : Number(maxViews),
        ip_allow: lines(ips),
        message,
        ...(ack?.trim() ? { ack_text: ack } : {}),
      });
      nav(`/shares/${r.id}`);
    } catch (e) {
      fail(e);
      setBusy(false);
    }
  };

  return (
    <div className="modal" role="dialog" aria-modal="true" aria-labelledby={titleId} ref={dlg}>
      <form onSubmit={submit}>
        <h2 id={titleId}>{t("share.title")}</h2>
        {err && !err.field && <p className="error" role="alert">{err.msg}</p>}
        {blocked.length > 0 && <NameList items={files.filter((f) => blocked.includes(f.id))} />}
        {fieldErr("file_ids")}
        <label>{t("share.recipients")}
          <textarea rows={3} value={emails} onChange={(e) => setEmails(e.target.value)} />
          {fieldErr("emails")}{fieldErr("recipients")}
        </label>
        <VendorPicker selected={vendorIds} onChange={setVendorIds} />
        {fieldErr("vendor_ids")}
        <label className="check"><input type="checkbox" checked={allowDownload} disabled={lock.download} onChange={(e) => setAllowDownload(e.target.checked)} />{t("share.allowDownload")}</label>
        {lock.download && <p>{t("share.lockedByAdmin")}</p>}
        {fieldErr("allow_download")}
        {!allowDownload && <p>{t("share.viewOnlyNote")}</p>}
        {!allowDownload && notReady && <p role="status">{t("share.previewHint")}</p>}
        {degraded.length > 0 && <div role="status"><p>{t("share.markDegraded")}</p><NameList items={degraded} /></div>}
        {unmarked.length > 0 && <div role="status"><p>{t("share.markNone")}</p><NameList items={unmarked} /></div>}
        {asPdf.length > 0 && <div role="status"><p>{t("share.officeAsPdf")}</p><NameList items={asPdf} /></div>}
        <label className="check"><input type="checkbox" checked={watermark} disabled={lock.watermark} onChange={(e) => setWatermark(e.target.checked)} />{t("share.watermark")}</label>
        {lock.watermark && <p>{t("share.lockedByAdmin")}</p>}
        {fieldErr("watermark")}
        <label>{t("share.expiresAt")}
          <input type="datetime-local" value={expires} max={maxDays > 0 ? localDefault(maxDays) : undefined} onChange={(e) => { edited.current = true; setExpires(e.target.value); }} />
          {fieldErr("expires_at")}
        </label>
        <label>{t("share.maxViews")}
          <input type="number" min={1} value={maxViews} onChange={(e) => setMaxViews(e.target.value)} />
          {fieldErr("max_views")}
        </label>
        <label>{t("share.ipAllow")}
          <textarea rows={2} value={ips} onChange={(e) => setIps(e.target.value)} />
          {fieldErr("ip_allow")}
        </label>
        <label>{t("share.message")}
          <textarea rows={3} maxLength={2000} value={message} onChange={(e) => setMessage(e.target.value)} />
          {fieldErr("message")}
        </label>
        <label className="check"><input type="checkbox" checked={ack !== null} onChange={(e) => setAck(e.target.checked ? t("share.ackDefault") : null)} />{t("share.ackAsk")}</label>
        {ack !== null && <label>{t("share.ackText")}
          <textarea rows={4} required maxLength={2000} value={ack} onChange={(e) => setAck(e.target.value)} />
          {fieldErr("ack_text")}
        </label>}
        <div>
          <button type="submit" disabled={busy}>{t("share.submit")}</button>{" "}
          <button type="button" onClick={onClose}>{t("share.cancel")}</button>
        </div>
      </form>
    </div>
  );
}

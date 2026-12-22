import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type SpaceReq } from "../../api";
import { toLocalInput } from "../../localInput";

const DAY = 86400_000;

// Settings of a shared space, for a new one or to change one.
export default function SpaceForm({ value, submitLabel, onSubmit }: { value?: SpaceReq; submitLabel: string; onSubmit: (r: SpaceReq) => Promise<void> }) {
  const { t, i18n } = useTranslation();
  const [v, setV] = useState<SpaceReq>(() => value ?? { name: "", description: "", allow_download: false, watermark: false, expires_at: new Date(Date.now() + 90 * DAY).toISOString() });
  const [until, setUntil] = useState(() => toLocalInput(new Date(v.expires_at)));
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<SpaceReq>) => setV({ ...v, ...p });
  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setErr("");
    setBusy(true);
    try {
      await onSubmit({ ...v, expires_at: new Date(until).toISOString() });
    } catch (e) {
      const k = e instanceof ApiError ? `spaces.error.${e.field}.${e.code}` : "";
      const key: string = k && i18n.exists(k) ? k : "app.error";
      setErr(t(key));
    }
    setBusy(false);
  };
  return (
    <form onSubmit={submit}>
      <label>{t("spaces.name")}<input required maxLength={120} value={v.name} onChange={(e) => set({ name: e.target.value })} /></label>
      <label>{t("spaces.description")}<textarea rows={3} maxLength={2000} value={v.description} onChange={(e) => set({ description: e.target.value })} /></label>
      <label>{t("spaces.until")}<input type="datetime-local" required value={until} onChange={(e) => setUntil(e.target.value)} /></label>
      <label className="check"><input type="checkbox" checked={v.allow_download} onChange={(e) => set({ allow_download: e.target.checked })} />{t("spaces.allowDownload")}</label>
      <label className="check"><input type="checkbox" checked={v.watermark} onChange={(e) => set({ watermark: e.target.checked })} />{t("spaces.watermark")}</label>
      {err && <p className="error" role="alert">{err}</p>}
      <button disabled={busy}>{submitLabel}</button>
    </form>
  );
}

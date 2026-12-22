import { useState } from "react";
import { useTranslation } from "react-i18next";

// What a recipient sees instead of the files until they agree to the owner's text.
export default function AckGate({ text, busy, onAgree }: { text: string; busy: boolean; onAgree: () => void }) {
  const { t } = useTranslation();
  const [read, setRead] = useState(false);
  return (
    <form onSubmit={(e) => { e.preventDefault(); onAgree(); }}>
      <h2>{t("ack.title")}</h2>
      <blockquote style={{ whiteSpace: "pre-wrap" }}>{text}</blockquote>
      <label className="check"><input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />{t("ack.check")}</label>
      <p>{t("ack.recorded")}</p>
      <button disabled={busy || !read}>{t("ack.continue")}</button>
    </form>
  );
}

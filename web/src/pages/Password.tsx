import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import { useExternal } from "../useExternal";

const MIN_PW = 12;

// Change the password of one's own local account.
export default function Password() {
  const { t } = useTranslation();
  const external = useExternal();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState("");
  const [done, setDone] = useState(false);

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setErr("");
    if (next.length < MIN_PW) return setErr("invite.tooShort");
    if (next !== confirm) return setErr("invite.mismatch");
    try {
      await api.changePassword(current, next);
      setDone(true);
    } catch (e) {
      const code = e instanceof ApiError ? e.code || e.message : "";
      setErr(({ wrong_password: "password.wrong", too_short: "invite.tooShort", invalid: "invite.badPassword", unchanged: "password.unchanged", rate_limited: "password.tooMany" } as Record<string, string>)[code] ?? "app.error");
    }
  };
  const field = (label: string, value: string, set: (v: string) => void, auto: string) => (
    <label>{t(label)} <input type="password" autoComplete={auto} required value={value} onChange={(e) => set(e.target.value)} /></label>
  );
  return (
    <>
      <h1>{t("password.title")}</h1>
      {external === null ? null : external ? <p>{t("password.external")}</p> : done ? <p role="status">{t("password.done")}</p> : (
        <form onSubmit={submit}>
          <p>{t("password.intro")}</p>
          {field("password.current", current, setCurrent, "current-password")}
          {field("password.new", next, setNext, "new-password")}
          {field("invite.confirm", confirm, setConfirm, "new-password")}
          {err && <p className="error" role="alert">{t(err)}</p>}
          <button type="submit">{t("password.title")}</button>
        </form>
      )}
    </>
  );
}

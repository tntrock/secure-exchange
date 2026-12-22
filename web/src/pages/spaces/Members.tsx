import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError, type SpaceDetail, type SpaceRole } from "../../api";

const ROLES: SpaceRole[] = ["manager", "member", "viewer"];

// Who is in the space; managers change that here.
export default function Members({ d, onChange, onLeft }: { d: SpaceDetail; onChange: () => void; onLeft: () => void }) {
  const { t, i18n } = useTranslation();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<SpaceRole>("member");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const id = d.workspace.id;
  const manage = d.can_manage && !d.workspace.ended;
  const act = async (p: Promise<void>, then: () => void) => {
    setErr("");
    setBusy(true);
    try { await p; then(); } catch (e) {
      const k = e instanceof ApiError ? `spaces.error.${e.field}.${e.code}` : "";
      const key: string = k && i18n.exists(k) ? k : "app.error";
      setErr(t(key));
    }
    setBusy(false);
  };
  return (
    <section aria-label={t("spaces.members")}>
      <h2>{t("spaces.members")}</h2>
      {err && <p className="error" role="alert">{err}</p>}
      <table>
        <tbody>
          {d.members.map((m) => (
            <tr key={m.id}>
              <td>{m.name || t(m.id === d.me ? "spaces.you" : "spaces.unnamed")}{m.vendor && ` (${t("spaces.vendor")})`}{!m.active && ` (${t("spaces.inactive")})`}</td>
              <td>{m.email}</td>
              <td>
                {manage && !m.owner ? (
                  <select aria-label={t("spaces.roleOf", { name: m.name })} disabled={busy} value={m.role} onChange={(e) => void act(api.setSpaceMember(id, m.email ?? "", e.target.value as SpaceRole), onChange)}>
                    {ROLES.filter((r) => !m.vendor || r !== "manager").map((r) => <option key={r} value={r}>{t(`spaces.roles.${r}`)}</option>)}
                  </select>
                ) : <>{t(`spaces.roles.${m.role}`)}{m.owner && ` (${t("spaces.owner")})`}</>}
              </td>
              <td>
                {!m.owner && m.id === d.me && <button disabled={busy} onClick={() => confirm(t("spaces.confirmLeave")) && void act(api.removeSpaceMember(id, m.id), onLeft)}>{t("spaces.leave")}</button>}
                {manage && !m.owner && m.id !== d.me && <button disabled={busy} onClick={() => confirm(t("spaces.confirmRemove", { name: m.name })) && void act(api.removeSpaceMember(id, m.id), onChange)}>{t("spaces.remove")}</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {manage && (
        <form onSubmit={(ev) => { ev.preventDefault(); void act(api.setSpaceMember(id, email, role), () => { setEmail(""); onChange(); }); }}>
          <label>{t("spaces.addEmail")}<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
          <label>{t("spaces.role")}
            <select value={role} onChange={(e) => setRole(e.target.value as SpaceRole)}>{ROLES.map((r) => <option key={r} value={r}>{t(`spaces.roles.${r}`)}</option>)}</select>
          </label>
          <p>{t(`spaces.roleHelp.${role}`)}</p>
          <button disabled={busy}>{t("spaces.add")}</button>
        </form>
      )}
    </section>
  );
}

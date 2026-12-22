import { Link, useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import LangSwitch from "./LangSwitch";
import { useEffect, useState } from "react";
import { api } from "../api";

export default function Shell({ role, version, spaces, children }: { role: string; version?: string; spaces?: boolean; children: React.ReactNode }) {
  const { t } = useTranslation();
  const nav = useNavigate();
  const [fwdAlert, setFwdAlert] = useState(false);
  const [openAlerts, setOpenAlerts] = useState(0);
  useEffect(() => {
    if (role !== "admin") return;
    api.auditForwarding().then((s) => setFwdAlert(!!s?.alert), () => {});
    api.alerts().then((r) => setOpenAlerts(r?.open ?? 0), () => {});
  }, [role]);
  return (
    <>
      <header>
        <strong>{t("app.title")}</strong>
        {role === "vendor" ? (
          <>
            <Link to="/vendor/shares">{t("nav.sharedWithMe")}</Link>
            <Link to="/vendor/upload">{t("nav.vendorUpload")}</Link>
            {spaces && <Link to="/workspaces">{t("nav.spaces")}</Link>}
            <Link to="/settings/password">{t("password.title")}</Link>
          </>
        ) : (
          <>
            <Link to="/files">{t("nav.files")}</Link>
            <Link to="/shares">{t("nav.shares")}</Link>
            {spaces && <Link to="/workspaces">{t("nav.spaces")}</Link>}
            <Link to="/requests">{t("nav.requests")}</Link>
            <Link to="/forms">{t("nav.forms")}</Link>
            <Link to="/vendors">{t("nav.vendors")}</Link>
            {role === "admin" && <Link to="/admin/users">{t("nav.users")}</Link>}
          </>
        )}
        {role === "admin" && <Link to="/admin/shares">{t("nav.allShares")}</Link>}
        {role === "admin" && <Link to="/admin/workspaces">{t("nav.allSpaces")}</Link>}
        {role === "admin" && <Link to="/admin/forms">{t("nav.allForms")}</Link>}
        {role === "admin" && <Link to="/admin/trace">{t("nav.trace")}</Link>}
        {role === "admin" && <Link to="/admin/incident">{t("nav.incident")}</Link>}
        {role === "admin" && <Link to="/admin/rules">{t("nav.rules")}</Link>}
        {role === "admin" && <Link to="/admin/alerts">{t("nav.alerts")}{openAlerts > 0 && ` (${openAlerts})`}</Link>}
        {role === "admin" && <Link to="/admin/audit">{t("nav.audit")}</Link>}
        {role !== "vendor" && <Link to="/settings">{t("nav.settings")}</Link>}
        <span className="spacer" />
        <LangSwitch />
        <button onClick={() => api.logout().finally(() => nav("/login"))}>{t("app.logout")}</button>
      </header>
      {fwdAlert && <p className="error" role="alert">{t("audit.fwdAlert")}</p>}
      <main>{children}</main>
      {role === "admin" && version && <footer>{t("nav.version", { version })}</footer>}
    </>
  );
}

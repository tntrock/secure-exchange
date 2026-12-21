import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import i18n from "../../i18n";
import Alerts from "./Alerts";

beforeEach(() => i18n.changeLanguage("en"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const a = { id: "a1", kind: "many_files", subject: "u1", label: "bob@x.com", ip: "10.0.0.2", count: 240, created_at: "2030-01-01T00:00:00Z", last_at: "2030-01-01T00:10:00Z", acked_at: null, acked_by: "" };

test("lists alerts, marks one as dealt with, and can show older ones", async () => {
  let open = [a];
  const f = vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") { open = []; return new Response(null, { status: 204 }); }
    const alerts = url.includes("all=1") ? [{ ...a, acked_at: "2030-01-02T00:00:00Z", acked_by: "boss@x.com" }] : open;
    return new Response(JSON.stringify({ open: open.length, alerts }));
  });
  vi.stubGlobal("fetch", f);
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  expect((await screen.findByRole("row", { name: /bob@x\.com/ })).textContent).toContain("240");
  expect(screen.getByRole("link", { name: "bob@x.com" }).getAttribute("href")).toBe("/admin/audit?actor=bob%40x.com");
  fireEvent.click(screen.getByRole("button", { name: "Dealt with" }));
  expect(await screen.findByText(i18n.t("alerts.empty"))).toBeTruthy();
  expect(f).toHaveBeenCalledWith("/api/admin/alerts/a1/ack", expect.objectContaining({ method: "POST" }));
  fireEvent.click(screen.getByLabelText(i18n.t("alerts.showAll")));
  expect(await screen.findByText(/boss@x\.com/)).toBeTruthy();
});

test("a load failure is shown", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 500 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
});

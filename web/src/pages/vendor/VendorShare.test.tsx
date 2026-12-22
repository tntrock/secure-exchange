import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import i18n from "../../i18n";
import { nav } from "../../api";
import VendorShare from "./VendorShare";

const body = (extra = {}) => ({
  message: "hi", expires_at: "2030-01-01T00:00:00Z", allow_download: true, watermark: false,
  files: [{ id: "f1", name: "a.pdf", size: 2048, available: true, ...extra }],
});
const json = (status: number, b: unknown) => new Response(JSON.stringify(b), { status });
const show = () => render(<MemoryRouter initialEntries={["/vendor/shares/s1"]}><Routes><Route path="/vendor/shares/:id" element={<VendorShare />} /></Routes></MemoryRouter>);

beforeEach(() => i18n.changeLanguage("en"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

test("download link and viewer use the vendor paths", async () => {
  const f = vi.fn(async (url: string) => (url.endsWith("/preview") ? json(200, { kind: "none", status: "failed", page_count: 0 }) : json(200, body())));
  vi.stubGlobal("fetch", f);
  const go = vi.spyOn(nav, "go").mockImplementation(() => {});
  show();
  const link = (await screen.findByRole("link", { name: "Download" })) as HTMLAnchorElement;
  expect(link.getAttribute("href")).toBe("/api/vendor/shares/s1/files/f1/content");
  fireEvent.click(link);
  await waitFor(() => expect(go).toHaveBeenCalledWith("/api/vendor/shares/s1/files/f1/content"));
  fireEvent.click(screen.getByRole("button", { name: "View" }));
  await waitFor(() => expect(f).toHaveBeenCalledWith("/api/vendor/shares/s1/files/f1/preview", expect.anything()));
});

test("mark_pending shows the note instead of downloading", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => json(200, body({ mark_pending: true }))));
  const go = vi.spyOn(nav, "go").mockImplementation(() => {});
  show();
  fireEvent.click(await screen.findByRole("link", { name: "Download" }));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(go).not.toHaveBeenCalled();
});

test("410 shows the expired message", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => json(410, { error: "gone" })));
  show();
  expect(await screen.findByText("This share has expired or been revoked")).toBeTruthy();
});

const LoginStub = () => <p>login page from {String((useLocation().state as { from?: string } | null)?.from)}</p>;

test("401 sends the vendor to the login page", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => json(401, { error: "unauthorized" })));
  render(<MemoryRouter initialEntries={["/vendor/shares/s1"]}><Routes><Route path="/vendor/shares/:id" element={<VendorShare />} /><Route path="/login" element={<LoginStub />} /></Routes></MemoryRouter>);
  expect(await screen.findByText("login page from /vendor/shares/s1")).toBeTruthy();
});

const content = (head: Response, get?: Response, extra = {}) => vi.fn(async (url: string, init?: RequestInit) =>
  url.endsWith("/content") ? (init?.method === "HEAD" ? head : (get ?? head)) : json(200, body(extra)));

test("download preflight: HEAD 403 + GET reason shows the message and does not navigate", async () => {
  vi.stubGlobal("fetch", content(new Response(null, { status: 403 }), json(403, { error: "unmarkable" })));
  const go = vi.spyOn(nav, "go").mockImplementation(() => {});
  show();
  fireEvent.click(await screen.findByRole("link", { name: "Download" }));
  expect(await screen.findByText(i18n.t("recipient.error.unmarkable"))).toBeTruthy();
  expect(go).not.toHaveBeenCalled();
});

test("download preflight: HEAD 200 navigates once", async () => {
  vi.stubGlobal("fetch", content(new Response(null, { status: 200 })));
  const go = vi.spyOn(nav, "go").mockImplementation(() => {});
  show();
  fireEvent.click(await screen.findByRole("link", { name: "Download" }));
  await waitFor(() => expect(go).toHaveBeenCalledTimes(1));
});

test.each([{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }])("modified click %o is left to the browser", async (mod) => {
  vi.stubGlobal("fetch", content(new Response(null, { status: 200 })));
  const go = vi.spyOn(nav, "go").mockImplementation(() => {});
  show();
  expect(fireEvent.click(await screen.findByRole("link", { name: "Download" }), mod)).toBe(true);
  expect(go).not.toHaveBeenCalled();
});

test("unpreviewable file: no View button, Download stays", async () => {
  vi.stubGlobal("fetch", content(new Response(null, { status: 200 }), undefined, { previewable: false }));
  show();
  expect(await screen.findByRole("link", { name: "Download" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "View" })).toBeNull();
});

test("a vendor agrees to the text, then sees the files", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => json(200, url.endsWith("/api/vendor/shares/s1/ack") ? body() : { ...body(), ack_text: "Keep it secret", files: [] })));
  show();
  fireEvent.click(await screen.findByLabelText("I have read this and agree"));
  fireEvent.click(screen.getByRole("button", { name: "Confirm and show the files" }));
  expect(await screen.findByText("a.pdf")).toBeTruthy();
});

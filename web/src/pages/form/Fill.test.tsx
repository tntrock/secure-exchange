import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "../../i18n";
import Fill from "./Fill";

vi.mock("tus-js-client", () => ({
  Upload: class {
    constructor(_f: File, public opts: { onSuccess: () => void }) {}
    findPreviousUploads() { return Promise.resolve([]); }
    start() { this.opts.onSuccess(); }
    abort() {}
  },
}));

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
const XSS = `<img src=x onerror="alert(1)">`;

const landing = (mode: "listed" | "public", extra: object[] = []) => ({
  title: XSS, description: "desc", mode, owner_name: "Olivia", expires_at: "2030-01-08T00:00:00Z",
  fields: [
    { id: "f_a", type: "short_text", label: "Name", help: "your name", required: true, max_len: 20 },
    { id: "f_b", type: "single_choice", label: "Size", help: "", required: false, options: ["S", "M"] },
    { id: "f_c", type: "multi_choice", label: "Tags", help: "", required: false, options: ["x", "y"] },
    { id: "f_d", type: "number", label: "Age", help: "", required: false },
    { id: "f_e", type: "date", label: "When", help: "", required: false },
    { id: "f_f", type: "email", label: "Mail", help: "", required: false },
    { id: "f_g", type: "long_text", label: "Notes", help: "", required: false },
    ...extra,
  ],
});
const session = (submitted = false, files: object[] = []) => ({ submitted, listed: true, files });

type Handler = (url: string, init?: RequestInit) => Response | undefined;
function mockApi(h: Handler) {
  const f = vi.fn(async (url: string, init?: RequestInit) => h(url, init) ?? json(404, { error: "not_found" }));
  vi.stubGlobal("fetch", f);
  return f;
}
const renderPage = () =>
  render(
    <MemoryRouter initialEntries={["/f/tok"]}>
      <Routes><Route path="/f/:token" element={<Fill />} /></Routes>
    </MemoryRouter>,
  );

beforeEach(() => i18n.changeLanguage("en"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

test("public form: opens a session, sends answers, never echoes them", async () => {
  const f = mockApi((url, init) => {
    if (url === "/api/f/tok") return json(200, landing("public"));
    if (url === "/api/f/tok/session") return json(401, { error: "unauthorized" });
    if (url === "/api/f/tok/open") return json(200, { submitted: false, listed: false, files: [] });
    if (url === "/api/f/tok/submit") return json(200, { ok: true });
    if (url === "/api/f/tok/logout" && init?.method === "POST") return new Response(null, { status: 204 });
    return undefined;
  });
  const { container } = renderPage();
  expect(await screen.findByText(XSS)).toBeTruthy(); // the title, as text
  expect(container.querySelector("img")).toBeNull();
  fireEvent.change(screen.getByLabelText(/Name/), { target: { value: "<b>Amy</b>" } });
  fireEvent.click(screen.getByLabelText("M"));
  fireEvent.click(screen.getByLabelText("x"));
  fireEvent.click(screen.getByLabelText("y"));
  fireEvent.click(screen.getByLabelText("x"));
  fireEvent.change(screen.getByLabelText(/Age/), { target: { value: "41" } });
  fireEvent.change(screen.getByLabelText(/When/), { target: { value: "2030-01-01" } });
  fireEvent.change(screen.getByLabelText(/Mail/), { target: { value: "a@b.co" } });
  fireEvent.change(screen.getByLabelText(/Notes/), { target: { value: "n" } });
  fireEvent.click(screen.getByText(i18n.t("fill.submit")));
  expect((await screen.findByRole("status")).textContent).toBe(i18n.t("fill.thanks"));
  expect(screen.queryByText("<b>Amy</b>")).toBeNull();
  const body = JSON.parse(f.mock.calls.find(([u]) => u === "/api/f/tok/submit")![1]!.body as string);
  expect(body).toEqual({ answers: { f_a: "<b>Amy</b>", f_b: "M", f_c: ["y"], f_d: "41", f_e: "2030-01-01", f_f: "a@b.co", f_g: "n" }, website: "" });
});

test("listed form: email, code, then the form; already answered", async () => {
  let verified = false;
  mockApi((url) => {
    if (url === "/api/f/tok") return json(200, landing("listed"));
    if (url === "/api/f/tok/session") return json(401, { error: "unauthorized" });
    if (url === "/api/f/tok/code") return json(200, { sent: true });
    if (url === "/api/f/tok/verify") {
      if (!verified) { verified = true; return json(401, { error: "invalid_code" }); }
      return json(200, session(true));
    }
    return undefined;
  });
  renderPage();
  fireEvent.change(await screen.findByLabelText(i18n.t("fill.email")), { target: { value: "bob@x.com" } });
  fireEvent.click(screen.getByText(i18n.t("fill.sendCode")));
  expect((await screen.findByRole("status")).textContent).toBe(i18n.t("fill.codeSent"));
  fireEvent.change(screen.getByLabelText(i18n.t("fill.code")), { target: { value: "123456" } });
  fireEvent.click(screen.getByText(i18n.t("fill.verify")));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.invalidCode"));
  fireEvent.click(screen.getByText(i18n.t("fill.verify")));
  expect((await screen.findByRole("status")).textContent).toBe(i18n.t("fill.already"));
  cleanup();
  mockApi((url) => (url === "/api/f/tok" ? json(200, landing("listed")) : url === "/api/f/tok/session" ? json(401, {}) : url === "/api/f/tok/code" ? json(200, {}) : undefined));
  renderPage();
  fireEvent.change(await screen.findByLabelText(i18n.t("fill.email")), { target: { value: "bob@x.com" } });
  fireEvent.click(screen.getByText(i18n.t("fill.sendCode")));
  fireEvent.click(await screen.findByText(i18n.t("fill.changeEmail")));
  expect(screen.getByLabelText(i18n.t("fill.email"))).toBeTruthy();
});

test("fatal states: gone, not found, session errors", async () => {
  mockApi((url) => (url === "/api/f/tok" ? json(410, { error: "gone" }) : undefined));
  renderPage();
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.gone"));
  cleanup();
  mockApi(() => undefined);
  renderPage();
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.notFound"));
  cleanup();
  mockApi((url) => (url === "/api/f/tok" ? json(200, landing("public")) : url === "/api/f/tok/session" ? json(403, { error: "ip_denied" }) : undefined));
  renderPage();
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.ipDenied"));
  cleanup();
  mockApi((url) => (url === "/api/f/tok" ? json(200, landing("public")) : url === "/api/f/tok/session" ? json(401, {}) : url === "/api/f/tok/open" ? json(429, {}) : undefined));
  renderPage();
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.rateLimited"));
});

test("submit errors: invalid answer names the question, full form is fatal, 409 is already", async () => {
  const answers = [json(422, { error: "validation", field: "answers.f_a", code: "too_long" }), json(410, { error: "form_full" })];
  mockApi((url) => {
    if (url === "/api/f/tok") return json(200, landing("public"));
    if (url === "/api/f/tok/session") return json(200, session());
    if (url === "/api/f/tok/submit") return answers.shift() ?? json(409, { error: "already_submitted" });
    return undefined;
  });
  renderPage();
  fireEvent.change(await screen.findByLabelText(/Name/), { target: { value: "x" } });
  fireEvent.click(screen.getByText(i18n.t("fill.submit")));
  expect((await screen.findByRole("alert")).textContent).toBe(`${i18n.t("fill.error.invalid")} (Name)`);
  expect(screen.getByLabelText(/Name/).getAttribute("aria-invalid")).toBe("true");
  fireEvent.click(screen.getByText(i18n.t("fill.submit")));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.full"));
});

test("already answered via 409 on submit", async () => {
  mockApi((url) => {
    if (url === "/api/f/tok") return json(200, landing("listed"));
    if (url === "/api/f/tok/session") return json(200, session());
    if (url === "/api/f/tok/submit") return json(409, { error: "already_submitted" });
    return undefined;
  });
  renderPage();
  fireEvent.change(await screen.findByLabelText(/Name/), { target: { value: "x" } });
  fireEvent.click(screen.getByText(i18n.t("fill.submit")));
  expect((await screen.findByRole("status")).textContent).toBe(i18n.t("fill.already"));
});

test("listed session ending sends back to the email step", async () => {
  mockApi((url) => {
    if (url === "/api/f/tok") return json(200, landing("listed"));
    if (url === "/api/f/tok/session") return json(200, session());
    if (url === "/api/f/tok/submit") return json(401, { error: "unauthorized" });
    return undefined;
  });
  renderPage();
  fireEvent.change(await screen.findByLabelText(/Name/), { target: { value: "x" } });
  fireEvent.click(screen.getByText(i18n.t("fill.submit")));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.sessionEnded"));
  expect(screen.getByLabelText(i18n.t("fill.email"))).toBeTruthy();
});

test("attachments: upload with the field id, list, remove, send ids; disabled field", async () => {
  const fileField = { id: "f_h", type: "file", label: "CV", help: "", required: false, max_files: 2, max_bytes: 100, exts: ["pdf"] };
  const offField = { id: "f_i", type: "file", label: "Photo", help: "", required: false, disabled: true };
  let files = [{ id: "file1", field: "f_h", name: "old.pdf", size: 5, scan_status: "pending", saved: false, deleted: false }];
  const f = mockApi((url, init) => {
    if (url === "/api/f/tok") return json(200, landing("public", [fileField, offField]));
    if (url === "/api/f/tok/session") return json(200, session(false, files));
    if (url === "/api/f/tok/files/file1" && init?.method === "DELETE") { files = []; return new Response(null, { status: 204 }); }
    if (url === "/api/f/tok/submit") return json(200, { ok: true });
    if (url === "/api/f/tok/logout") return new Response(null, { status: 204 });
    return undefined;
  });
  renderPage();
  expect(await screen.findByText(/old\.pdf/)).toBeTruthy();
  expect(screen.getByText(i18n.t("fill.filesOff"))).toBeTruthy();
  const input = document.querySelector('input[type="file"]') as HTMLInputElement;
  expect(input.accept).toBe(".pdf");
  fireEvent.change(input, { target: { files: [new File(["x"], "a.exe")] } });
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.extNotAllowed"));
  fireEvent.change(input, { target: { files: [new File([new Uint8Array(200)], "big.pdf")] } });
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("fill.error.tooLarge"));
  files = [...files, { id: "file2", field: "f_h", name: "new.pdf", size: 1, scan_status: "pending", saved: false, deleted: false }];
  fireEvent.change(input, { target: { files: [new File(["x"], "new.pdf")] } });
  expect(await screen.findByText(/new\.pdf \(/)).toBeTruthy(); // refreshed from the session after upload
  fireEvent.click(screen.getAllByText(i18n.t("fill.remove"))[0]);
  await waitFor(() => expect(screen.queryByText(/old\.pdf/)).toBeNull());
  fireEvent.change(screen.getByLabelText(/Name/), { target: { value: "x" } });
  fireEvent.click(screen.getByText(i18n.t("fill.submit")));
  await screen.findByText(i18n.t("fill.thanks"));
  const body = JSON.parse(f.mock.calls.find(([u]) => u === "/api/f/tok/submit")![1]!.body as string);
  expect(body.answers.f_h).toEqual(["file2"]);
  expect("f_i" in body.answers).toBe(false);
});

test("honeypot value is sent as is", async () => {
  const f = mockApi((url) => {
    if (url === "/api/f/tok") return json(200, landing("public"));
    if (url === "/api/f/tok/session") return json(200, session());
    if (url === "/api/f/tok/submit") return json(200, { ok: true });
    return new Response(null, { status: 204 });
  });
  renderPage();
  fireEvent.change(await screen.findByLabelText(/Name/), { target: { value: "x" } });
  fireEvent.change(screen.getByLabelText("Website"), { target: { value: "spam" } });
  fireEvent.click(screen.getByText(i18n.t("fill.submit")));
  await screen.findByText(i18n.t("fill.thanks"));
  expect(JSON.parse(f.mock.calls.find(([u]) => u === "/api/f/tok/submit")![1]!.body as string).website).toBe("spam");
});

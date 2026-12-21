import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import i18n from "../../i18n";
import { daysFromNow } from "../../expiry";
import Forms from "./Forms";
import FormEdit from "./FormEdit";
import FormDetail from "./FormDetail";
import AllForms from "../admin/AllForms";

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
const XSS = `<img src=x onerror="alert(1)"><script>alert(2)</script>`;

const summary = {
  id: "f1", title: XSS, mode: "listed", created_at: "2030-01-01T00:00:00Z", expires_at: "2030-01-08T00:00:00Z", closed: false, expired: false,
  response_count: 1, max_responses: 100, respondent_count: 2,
};
const detail = {
  ...summary, url: "https://sx.example/f/tok", description: "desc", notify: "each", updated_at: "2030-01-01T00:00:00Z",
  fields: [
    { id: "f_a", type: "short_text", label: "Name", help: "", required: true, max_len: 200 },
    { id: "f_b", type: "single_choice", label: "Size", help: "", required: false, options: ["S", "M"] },
    { id: "f_c", type: "number", label: "Age", help: "", required: false, min: "0", max: null },
    { id: "f_d", type: "file", label: "CV", help: "", required: false, max_files: 1, max_bytes: 1048576, exts: ["pdf"] },
    { id: "f_e", type: "multi_choice", label: "Tags", help: "", required: false, options: ["x", "y"] },
  ],
  respondents: [
    { id: "r1", email: "bob@x.com", first_opened_at: "2030-01-02T00:00:00Z", submitted_at: "2030-01-02T00:00:00Z" },
    { id: "r2", email: "amy@x.com", first_opened_at: null, submitted_at: null },
  ],
};
const attachment = { id: "file1", field: "f_d", name: "cv.pdf", size: 10, scan_status: "clean", saved: false, deleted: false };
const responseRow = { id: "resp1", submitted_at: "2030-01-02T00:00:00Z", respondent: "bob@x.com", ip: "1.2.3.4", attachments: [attachment] };

beforeEach(() => i18n.changeLanguage("en"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

test("lists forms with titles as text", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => json(200, [summary])));
  const { container } = render(<MemoryRouter><Forms /></MemoryRouter>);
  expect(await screen.findByText(XSS)).toBeTruthy();
  expect(container.querySelector("img, script")).toBeNull();
  expect(screen.getByText(i18n.t("forms.status.open"))).toBeTruthy();
});

test("list: empty and error", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => json(200, [])));
  render(<MemoryRouter><Forms /></MemoryRouter>);
  expect(await screen.findByText(i18n.t("forms.empty"))).toBeTruthy();
  cleanup();
  vi.stubGlobal("fetch", vi.fn(async () => json(500, {})));
  render(<MemoryRouter><Forms /></MemoryRouter>);
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("app.error"));
});

const rules = { forms_public: "no_files", forms_max_responses: 1000, share_max_days: 30 };

function renderEdit(path: string, fetchImpl: (url: string, init?: RequestInit) => Promise<Response>) {
  const f = vi.fn(fetchImpl);
  vi.stubGlobal("fetch", f);
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/forms/new" element={<FormEdit />} />
        <Route path="/forms/:id/edit" element={<FormEdit />} />
        <Route path="/forms/:id" element={<p>detail page</p>} />
      </Routes>
    </MemoryRouter>,
  );
  return f;
}

test("creates a listed form with questions", async () => {
  const f = renderEdit("/forms/new", async (url, init) => {
    if (url === "/api/rules") return json(200, rules);
    if (init?.method === "POST") return json(201, { ...detail, id: "new1" });
    return json(404, {});
  });
  fireEvent.change(await screen.findByLabelText(i18n.t("forms.titleLabel")), { target: { value: "Survey" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.emails")), { target: { value: "a@x.com, b@x.com" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.fieldLabel")), { target: { value: "Name" } });
  fireEvent.click(screen.getByLabelText(i18n.t("forms.required")));
  fireEvent.click(screen.getByText(i18n.t("forms.addField")));
  const types = screen.getAllByLabelText(i18n.t("forms.fieldType"));
  fireEvent.change(types[1], { target: { value: "multi_choice" } });
  fireEvent.change(screen.getAllByLabelText(i18n.t("forms.fieldLabel"))[1], { target: { value: "Tags" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.options")), { target: { value: "a\n b \n\n" } });
  fireEvent.click(screen.getByText(i18n.t("forms.addField")));
  fireEvent.change(screen.getAllByLabelText(i18n.t("forms.fieldType"))[2], { target: { value: "number" } });
  fireEvent.change(screen.getAllByLabelText(i18n.t("forms.fieldLabel"))[2], { target: { value: "Age" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.min")), { target: { value: "0" } });
  fireEvent.click(screen.getAllByText(i18n.t("forms.up"))[2]); // move Age above Tags
  fireEvent.click(screen.getByText(i18n.t("forms.create")));
  await screen.findByText("detail page");
  const call = f.mock.calls.find(([, i]) => i?.method === "POST")!;
  const body = JSON.parse(call[1]!.body as string);
  expect(body).toMatchObject({ title: "Survey", mode: "listed", emails: ["a@x.com", "b@x.com"], max_responses: 100, notify: "" });
  expect(body.fields).toEqual([
    { type: "short_text", label: "Name", help: "", required: true },
    { type: "number", label: "Age", help: "", required: false, min: "0", max: null },
    { type: "multi_choice", label: "Tags", help: "", required: false, options: ["a", "b"] },
  ]);
});

test("public mode hides emails and disables file questions under no_files", async () => {
  renderEdit("/forms/new", async (url) => (url === "/api/rules" ? json(200, rules) : json(404, {})));
  fireEvent.click(await screen.findByLabelText(i18n.t("forms.mode.public")));
  expect(screen.queryByLabelText(i18n.t("forms.emails"))).toBeNull();
  expect(screen.getByRole("note").textContent).toBe(i18n.t("forms.publicNote"));
  const opt = screen.getByRole("option", { name: i18n.t("forms.type.file") }) as HTMLOptionElement;
  await waitFor(() => expect(opt.disabled).toBe(true));
});

test("the closing date follows the site limit", async () => {
  const f = renderEdit("/forms/new", async (url, init) => {
    if (url === "/api/rules") return json(200, { ...rules, share_max_days: 90 });
    return init?.method === "POST" ? json(201, detail) : json(404, {});
  });
  const day = (await screen.findByLabelText(i18n.t("forms.expiresOn"))) as HTMLInputElement;
  await waitFor(() => expect(day.max).toBe(daysFromNow(90)));
  expect(day.value).toBe(daysFromNow(14));
  fireEvent.change(day, { target: { value: daysFromNow(60) } });
  fireEvent.click(screen.getByText(i18n.t("forms.create")));
  await screen.findByText("detail page");
  const body = JSON.parse(f.mock.calls.find(([, i]) => i?.method === "POST")![1]!.body as string);
  expect(new Date(body.expires_at).getTime()).toBeGreaterThan(Date.now() + 59 * 864e5);
});

test("field validation errors show under the question", async () => {
  renderEdit("/forms/new", async (url, init) => {
    if (url === "/api/rules") return json(200, { ...rules, forms_public: "off" });
    if (init?.method === "POST") return json(422, { error: "validation", field: "fields.0.label", code: "required" });
    return json(404, {});
  });
  const pub = (await screen.findByLabelText(new RegExp(i18n.t("forms.mode.public")))) as HTMLInputElement;
  await waitFor(() => expect(pub.disabled).toBe(true));
  fireEvent.click(screen.getByText(i18n.t("forms.create")));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("forms.error.field.label.required"));
});

test("locked and generic errors", async () => {
  let n = 0;
  renderEdit("/forms/new", async (url, init) => {
    if (url === "/api/rules") return json(200, rules);
    if (init?.method === "POST") return n++ === 0 ? json(409, { error: "fields_locked" }) : json(500, {});
    return json(404, {});
  });
  fireEvent.click(await screen.findByText(i18n.t("forms.create")));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("forms.error.fields_locked"));
  fireEvent.click(screen.getByText(i18n.t("forms.create")));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(i18n.t("forms.error.generic")));
});

test("edits an existing form; questions locked once answered", async () => {
  const f = renderEdit("/forms/f1/edit", async (url, init) => {
    if (url === "/api/rules") return json(200, { ...rules, forms_public: "on" });
    if (url === "/api/forms/f1" && init?.method === "PUT") return json(200, detail);
    if (url === "/api/forms/f1") return json(200, detail);
    return json(404, {});
  });
  expect(await screen.findByText(i18n.t("forms.lockedNote"))).toBeTruthy();
  expect((screen.getByLabelText(i18n.t("forms.titleLabel")) as HTMLInputElement).value).toBe(XSS);
  expect(screen.getByText(i18n.t("forms.existing", { list: "bob@x.com, amy@x.com" }))).toBeTruthy();
  expect(screen.queryByText(i18n.t("forms.addField"))).toBeNull();
  fireEvent.change(screen.getByLabelText(i18n.t("forms.expiresOn")), { target: { value: daysFromNow(5) } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.addEmails")), { target: { value: "new@x.com" } });
  fireEvent.click(screen.getByText(i18n.t("forms.save")));
  await screen.findByText("detail page");
  const body = JSON.parse(f.mock.calls.find(([, i]) => i?.method === "PUT")![1]!.body as string);
  expect(body.emails).toEqual(["new@x.com"]);
  expect(body.fields.map((x: { id: string }) => x.id)).toEqual(["f_a", "f_b", "f_c", "f_d", "f_e"]);
  expect(body.fields[3]).toMatchObject({ type: "file", max_files: 1, max_bytes: 1048576, exts: ["pdf"] });
});

test("edit: load failure", async () => {
  renderEdit("/forms/f1/edit", async (url) => (url === "/api/rules" ? json(500, {}) : json(500, {})));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("app.error"));
});

test("editor removes and reorders questions", async () => {
  renderEdit("/forms/new", async (url) => (url === "/api/rules" ? json(200, rules) : json(404, {})));
  fireEvent.click(await screen.findByText(i18n.t("forms.addField")));
  fireEvent.change(screen.getAllByLabelText(i18n.t("forms.fieldType"))[1], { target: { value: "file" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.maxFiles")), { target: { value: "2" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.maxMb")), { target: { value: "1" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.exts")), { target: { value: ".pdf" } });
  fireEvent.click(screen.getAllByText(i18n.t("forms.down"))[0]);
  expect((screen.getAllByLabelText(i18n.t("forms.fieldType"))[0] as HTMLSelectElement).value).toBe("file");
  fireEvent.click(screen.getAllByText(i18n.t("forms.removeField"))[0]);
  expect(screen.getAllByLabelText(i18n.t("forms.fieldType"))).toHaveLength(1);
  fireEvent.change(screen.getByLabelText(i18n.t("forms.fieldType")), { target: { value: "long_text" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.maxLen")), { target: { value: "50" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.fieldHelp")), { target: { value: "help" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.description")), { target: { value: "d" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.maxResponses")), { target: { value: "5" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.notifyLabel")), { target: { value: "off" } });
  fireEvent.change(screen.getByLabelText(i18n.t("forms.expiresOn")), { target: { value: "2030-01-01" } });
});

function detailFetch(extra?: (url: string, init?: RequestInit) => Response | undefined) {
  const f = vi.fn(async (url: string, init?: RequestInit) => {
    const r = extra?.(url, init);
    if (r) return r;
    if (url.endsWith("/responses/resp1")) {
      return json(200, { ...responseRow, answers: { f_a: { t: XSS + "\nline2" }, f_b: { t: "S" }, f_e: { c: ["x", "y"] }, f_d: { f: ["file1"] } } });
    }
    if (url.endsWith("/responses")) return json(200, [responseRow]);
    if (url.endsWith("/summary")) {
      return json(200, { responses: 1, fields: [{ id: "f_a", answered: 1 }, { id: "f_b", answered: 1, counts: { S: 1, M: 0 } }, { id: "f_c", answered: 1, min: "1", max: "1", mean: "1" }] });
    }
    return json(200, detail);
  });
  vi.stubGlobal("fetch", f);
  return f;
}

const renderDetail = (admin = false) =>
  render(
    <MemoryRouter initialEntries={[admin ? "/admin/forms/f1" : "/forms/f1"]}>
      <Routes>
        <Route path="/forms/:id" element={<FormDetail />} />
        <Route path="/admin/forms/:id" element={<FormDetail admin />} />
        <Route path="/forms/:id/edit" element={<p>edit page</p>} />
        <Route path="/forms" element={<p>list page</p>} />
      </Routes>
    </MemoryRouter>,
  );

test("detail renders answers as text only, never as HTML", async () => {
  detailFetch();
  const { container } = renderDetail();
  expect(await screen.findByText(i18n.t("forms.responsesOf", { n: 1, max: 100 }))).toBeTruthy();
  expect(screen.getByText(i18n.t("forms.answeredAt", { at: new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" }).format(new Date("2030-01-02T00:00:00Z")) }))).toBeTruthy();
  expect(screen.getByText(i18n.t("forms.notOpened"))).toBeTruthy();
  fireEvent.click(screen.getByText(i18n.t("forms.view")));
  const section = await screen.findByRole("region", { name: i18n.t("forms.responseDetail") });
  expect(within(section).getByText((_, el) => el?.tagName === "DD" && el.textContent === XSS + "\nline2")).toBeTruthy();
  expect(within(section).getByText("x, y")).toBeTruthy();
  expect(container.querySelector("img, script")).toBeNull();
  expect(container.innerHTML).toContain("&lt;img");
  // no element anywhere is built from raw HTML
  expect(container.querySelectorAll("[onerror]").length).toBe(0);
});

test("detail actions: save attachment, delete response, close, copy, delete, copy link", async () => {
  const f = detailFetch((url, init) => {
    if (init?.method === "POST" && url.endsWith("/save")) return new Response(null, { status: 204 });
    if (init?.method === "POST" && url.endsWith("/copy")) return json(201, { ...detail, id: "f2" });
    if (init?.method === "POST" && url.endsWith("/close")) return new Response(null, { status: 204 });
    if (init?.method === "DELETE") return new Response(null, { status: 204 });
    return undefined;
  });
  vi.spyOn(window, "confirm").mockReturnValue(true);
  const write = vi.fn(async () => {});
  Object.defineProperty(navigator, "clipboard", { value: { writeText: write }, configurable: true });
  renderDetail();
  fireEvent.click(await screen.findByText(i18n.t("forms.copyLink")));
  expect((await screen.findByRole("status")).textContent).toBe(i18n.t("forms.linkCopied"));
  expect(write).toHaveBeenCalledWith("https://sx.example/f/tok");
  fireEvent.click(screen.getByText(i18n.t("forms.view")));
  fireEvent.click(await screen.findByText(i18n.t("forms.saveToFiles")));
  await waitFor(() => expect(f.mock.calls.some(([u]) => u === "/api/forms/f1/responses/resp1/files/file1/save")).toBe(true));
  expect(screen.getByRole("link", { name: i18n.t("forms.download") }).getAttribute("href")).toBe("/api/files/file1/content");
  fireEvent.click(screen.getByText(i18n.t("forms.hide")));
  fireEvent.click(screen.getByText(i18n.t("forms.deleteResponse")));
  await waitFor(() => expect(f.mock.calls.some(([u, i]) => u === "/api/forms/f1/responses/resp1" && i?.method === "DELETE")).toBe(true));
  fireEvent.click(screen.getByText(i18n.t("forms.close")));
  expect(await screen.findByText(i18n.t("forms.closedDone"))).toBeTruthy();
  expect(screen.getByRole("link", { name: i18n.t("forms.exportCsv") }).getAttribute("href")).toBe("/api/forms/f1/export");
  fireEvent.click(screen.getByText(i18n.t("forms.copy")));
  expect(await screen.findByText("edit page")).toBeTruthy();
});

test("detail delete form goes back to the list", async () => {
  detailFetch((_url, init) => (init?.method === "DELETE" ? new Response(null, { status: 204 }) : undefined));
  const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValue(true);
  renderDetail();
  fireEvent.click(await screen.findByText(i18n.t("forms.delete")));
  fireEvent.click(screen.getByText(i18n.t("forms.delete")));
  expect(await screen.findByText("list page")).toBeTruthy();
  expect(confirm).toHaveBeenCalledTimes(2);
});

test("detail: admin view is read-only and uses admin routes", async () => {
  const f = detailFetch((url) => (url === "/api/admin/forms/f1" ? json(200, { ...detail, owner_email: "owner@x.com" }) : undefined));
  renderDetail(true);
  expect(await screen.findByText(i18n.t("forms.owner", { email: "owner@x.com" }))).toBeTruthy();
  expect(screen.queryByText(i18n.t("forms.delete"))).toBeNull();
  expect(screen.queryByText(i18n.t("forms.copyLink"))).toBeNull();
  fireEvent.click(screen.getByText(i18n.t("forms.view")));
  await screen.findByRole("region");
  expect(screen.queryByText(i18n.t("forms.saveToFiles"))).toBeNull();
  expect(f.mock.calls.every(([u]) => String(u).startsWith("/api/admin/forms/"))).toBe(true);
});

test("detail: error states", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => json(500, {})));
  renderDetail();
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("app.error"));
  cleanup();
  detailFetch((url, init) => (init?.method === "POST" ? json(500, {}) : url.endsWith("/summary") ? json(200, { responses: 0, fields: [] }) : url.endsWith("/responses") ? json(200, []) : undefined));
  renderDetail();
  expect(await screen.findByText(i18n.t("forms.noResponses"))).toBeTruthy();
  fireEvent.click(screen.getByText(i18n.t("forms.close")));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("app.error"));
});

test("admin list searches", async () => {
  const f = vi.fn(async () => json(200, [{ ...summary, title: "T", owner_email: "o@x.com" }]));
  vi.stubGlobal("fetch", f);
  render(<MemoryRouter><AllForms /></MemoryRouter>);
  expect(await screen.findByText("o@x.com")).toBeTruthy();
  fireEvent.change(screen.getByLabelText(i18n.t("forms.search")), { target: { value: "bob" } });
  fireEvent.click(screen.getByText(i18n.t("forms.searchBtn")));
  await waitFor(() => expect(f).toHaveBeenLastCalledWith("/api/admin/forms?q=bob&offset=0", expect.anything()));
  cleanup();
  vi.stubGlobal("fetch", vi.fn(async () => json(500, {})));
  render(<MemoryRouter><AllForms /></MemoryRouter>);
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("app.error"));
});

// Spec §6.4: no page under forms/ or form/ may inject raw HTML.
test("form pages never use dangerouslySetInnerHTML", () => {
  const roots = [join(__dirname), join(__dirname, "..", "form")];
  for (const dir of roots) {
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".tsx") && !n.includes(".test."))) {
      expect(readFileSync(join(dir, f), "utf8")).not.toMatch(/dangerouslySetInnerHTML|innerHTML\s*=/);
    }
  }
});

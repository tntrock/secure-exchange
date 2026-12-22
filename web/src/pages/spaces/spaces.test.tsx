import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "../../i18n";
import { nav, type SpaceDetail, type SpaceFile } from "../../api";
import Space from "./Space";
import Spaces from "./Spaces";

const json = (status: number, body: unknown) => (status === 204 ? new Response(null, { status }) : new Response(JSON.stringify(body), { status }));
const info = { id: "w1", name: "Bridge", description: "Plans", allow_download: true, watermark: false, expires_at: "2099-01-01T00:00:00Z", created_at: "2030-01-01T00:00:00Z", role: "manager" as const, ended: false, files: 1, notify: true };
const people = [
  { id: "u1", name: "Ann", email: "ann@x.com", vendor: false, role: "manager" as const, owner: true, active: true },
  { id: "u2", name: "Acme · Vic", email: "v@acme.com", vendor: true, role: "member" as const, owner: false, active: false },
];
const detail = (p: Partial<SpaceDetail> = {}): SpaceDetail => ({ workspace: info, members: people, me: "u1", can_write: true, can_manage: true, can_download: true, marked: false, ...p });
const file = (id: string, p: Partial<SpaceFile> = {}): SpaceFile => ({
  id, name: `${id}.pdf`, size: 10, created_at: "2030-01-01T00:00:00Z", tags: [], version: 1, versions: 1, scan_status: "clean", preview_kind: "pages", preview_status: "ready", uploader: "Vic", mine: false, current: true, ...p });

type Handler = (url: string, init?: RequestInit) => Response | undefined;
function site(d: SpaceDetail | Response, files: SpaceFile[], more: Handler = () => undefined) {
  const f = vi.fn(async (u: string, i?: RequestInit) => more(u, i)
    ?? (i?.method && i.method !== "GET" ? json(204, null) : u === "/api/workspaces/w1" ? (d instanceof Response ? d.clone() : json(200, d)) : json(200, files)));
  vi.stubGlobal("fetch", f);
  return f;
}
const show = (staff = true) => render(
  <MemoryRouter initialEntries={["/workspaces/w1"]}><Routes>
    <Route path="/workspaces/:id" element={<Space staff={staff} />} />
    <Route path="/workspaces" element={<p>the list</p>} />
  </Routes></MemoryRouter>);
const sent = (f: ReturnType<typeof site>, method: string) => f.mock.calls.filter(([, i]) => i?.method === method).map(([u, i]) => [u, i?.body ? JSON.parse(String(i.body)) : null]);

beforeEach(() => { void i18n.changeLanguage("en"); vi.stubGlobal("confirm", vi.fn(() => true)); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

test("the list shows spaces and creates one", async () => {
  const f = vi.fn(async (_u: string, i?: RequestInit) => i?.method === "POST"
    ? (String(i.body).includes("Bad") ? json(422, { error: "validation", field: "expires_at", code: "out_of_range" }) : json(201, { id: "w1" }))
    : json(200, { workspaces: [{ ...info, ended: true }], can_create: true, max_days: 365 }));
  vi.stubGlobal("fetch", f);
  render(<MemoryRouter initialEntries={["/workspaces"]}><Routes><Route path="/workspaces" element={<Spaces />} /><Route path="/workspaces/:id" element={<p>opened</p>} /></Routes></MemoryRouter>);
  expect(await screen.findByRole("link", { name: "Bridge" })).toBeTruthy();
  expect(screen.getByText(/\(ended\)/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "New space" }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Bad" } });
  fireEvent.click(screen.getByLabelText("Watermark for vendors and viewers"));
  fireEvent.click(screen.getByRole("button", { name: "Create" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/limit your administrator set/);
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Good" } });
  fireEvent.click(screen.getByRole("button", { name: "Create" }));
  expect(await screen.findByText("opened")).toBeTruthy();
  expect(JSON.parse(String(f.mock.calls.at(-1)![1]!.body))).toMatchObject({ name: "Good", watermark: true, allow_download: false });
});

test("a manager sees files, filters, tags, deletes and offers a same-named upload as a version", async () => {
  const f = site(detail(), [file("plan", { name: "plan.pdf", tags: ["final"], versions: 2, version: 2 }), file("new", { name: "plan.pdf", mine: true, created_at: "2031-01-01T00:00:00Z" }), file("photo", { size: 99, scan_status: "infected", mine: true })],
    (u, i) => (u.endsWith("/replace") && i?.method === "POST" ? json(200, { version: 3, shares: 0 }) : undefined));
  vi.stubGlobal("prompt", vi.fn(() => "a, b，c"));
  show();
  expect(await screen.findByRole("heading", { name: "Bridge" })).toBeTruthy();
  const row = (n: number) => screen.getAllByText("plan.pdf")[n].closest("tr")!;
  expect(within(screen.getByText("photo.pdf").closest("tr")!).queryByRole("link", { name: "Download" })).toBeNull(); // infected
  fireEvent.click(within(row(0)).getByRole("button", { name: "Make it a new version" }));
  await waitFor(() => expect(sent(f, "POST")).toEqual([["/api/workspaces/w1/files/plan/replace", { with: "new" }]]));
  fireEvent.click(within(row(1)).getByRole("button", { name: "Tags…" }));
  await waitFor(() => expect(sent(f, "PUT")).toEqual([["/api/workspaces/w1/files/plan/tags", { tags: ["a", "b", "c"] }]]));
  fireEvent.click(within(row(1)).getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(sent(f, "DELETE")).toEqual([["/api/workspaces/w1/files/plan", null]]));
  fireEvent.change(screen.getByLabelText("Sort by"), { target: { value: "size" } });
  expect(screen.getAllByText(/\.pdf$/)[0].textContent).toContain("photo.pdf");
  fireEvent.change(screen.getByLabelText("Sort by"), { target: { value: "name" } });
  fireEvent.change(screen.getByLabelText("Find"), { target: { value: "FINAL" } });
  expect(screen.queryByText("photo.pdf")).toBeNull();
});

test("downloads ask first and say why not", async () => {
  const go = vi.spyOn(nav, "go").mockImplementation(() => {});
  let status = 200;
  site(detail(), [file("a")], (_u, i) => (i?.method === "HEAD" ? new Response(null, { status }) : undefined));
  show();
  const link = await screen.findByRole("link", { name: "Download" });
  fireEvent.click(link);
  await waitFor(() => expect(go).toHaveBeenCalledWith("/api/workspaces/w1/files/a/content"));
  status = 409;
  fireEvent.click(link);
  expect((await screen.findByRole("alert")).textContent).toBeTruthy();
  expect(go).toHaveBeenCalledTimes(1);
});

test("people: roles, adding, removing", async () => {
  let refuse = false;
  const f = site(detail(), [], (u, i) => (refuse && i?.method === "POST" && u.endsWith("/members") ? json(422, { error: "validation", field: "email", code: "not_found" }) : undefined));
  show();
  const role = await screen.findByRole("combobox", { name: "Role of Acme · Vic" });
  expect(within(role).queryByText("Manager")).toBeNull(); // a vendor cannot be one
  expect(screen.getByText(/account not usable/)).toBeTruthy();
  fireEvent.change(role, { target: { value: "viewer" } });
  await waitFor(() => expect(sent(f, "POST")[0]).toEqual(["/api/workspaces/w1/members", { email: "v@acme.com", role: "viewer" }]));
  fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
  await waitFor(() => expect(sent(f, "DELETE")).toEqual([["/api/workspaces/w1/members/u2", null]]));
  refuse = true;
  fireEvent.change(screen.getByLabelText("Email of a colleague or vendor account"), { target: { value: "no@x.com" } });
  fireEvent.change(screen.getByLabelText("Role"), { target: { value: "viewer" } });
  await waitFor(() => expect(screen.getByRole("button", { name: "Add" }).hasAttribute("disabled")).toBe(false));
  fireEvent.click(screen.getByRole("button", { name: "Add" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/No usable account/);
});

test("settings and ending", async () => {
  const f = site(detail(), []);
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Settings" }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Tunnel" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(sent(f, "PUT")[0]).toEqual(["/api/workspaces/w1", { name: "Tunnel", description: "Plans", allow_download: true, watermark: false, expires_at: "2099-01-01T00:00:00.000Z" }]));
  fireEvent.click(await screen.findByRole("button", { name: "End now" }));
  await waitFor(() => expect(sent(f, "POST")[0][0]).toBe("/api/workspaces/w1/end"));
});

test("the digest can be turned off, and an ended space deleted", async () => {
  let f = site(detail(), []);
  show();
  fireEvent.click(await screen.findByLabelText(/Mail me once a day/));
  await waitFor(() => expect(sent(f, "PUT")).toEqual([["/api/workspaces/w1/notify", { on: false }]]));
  cleanup();
  f = site(detail({ workspace: { ...info, ended: true }, can_write: false }), []);
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Delete space" }));
  expect(await screen.findByText("the list")).toBeTruthy();
  expect(sent(f, "DELETE")).toEqual([["/api/workspaces/w1", null]]);
});

test("a vendor who may only view gets neither uploads nor downloads, and can leave", async () => {
  const f = site(detail({ workspace: { ...info, role: "viewer" }, me: "u2", members: people.map((p) => ({ ...p, email: undefined, name: p.vendor ? "" : p.name })), can_write: false, can_manage: false, can_download: false, marked: true }), [file("a", { uploader: "" }), file("b", { uploader: "", mine: true })]);
  show(false);
  expect(await screen.findAllByRole("button", { name: "View" })).toHaveLength(2);
  expect(screen.getByText("Name not shown")).toBeTruthy();
  expect(screen.getAllByText(/^You/)).toHaveLength(2); // the upload and the row among the people
  for (const n of ["Versions…", "Tags…", "Delete", "Settings", "Copy one of my files…", "Add"]) expect(screen.queryByRole("button", { name: n })).toBeNull();
  expect(screen.queryByRole("link", { name: "Download" })).toBeNull();
  expect(document.querySelector('input[type="file"]')).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Leave" }));
  expect(await screen.findByText("the list")).toBeTruthy();
  expect(sent(f, "DELETE")).toEqual([["/api/workspaces/w1/members/u2", null]]);
});

test("a space that is gone, over or blocked is explained", async () => {
  for (const [status, text] of [[404, /no longer in it/], [410, /has ended/], [403, /Ask the person/], [500, /went wrong|error/i]] as const) {
    site(json(status, { error: "x" }), []);
    show();
    expect((await screen.findByRole("alert")).textContent).toMatch(text);
    cleanup();
  }
});

test("a file of one's own is copied by uploading it", async () => {
  const f = site(detail(), [], (u) => (u === "/api/files" ? json(200, [{ id: "o1", name: "own.txt", content_type: "text/plain" }]) : u === "/api/files/o1/content" ? new Response("hi") : undefined));
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Copy one of my files…" }));
  fireEvent.change(await screen.findByLabelText("File to copy here"), { target: { value: "o1" } });
  expect(await screen.findByText(/own\.txt/)).toBeTruthy();
  expect(f).toHaveBeenCalledWith("/api/files/o1/content", expect.anything());
});

test("a new version waits for its scan", async () => {
  let looks = 0;
  const f = site(detail(), [file("a")], (u, i) => {
    if (u.endsWith("/versions")) return json(200, [{ id: "old", version: 1, name: "old.pdf", size: 1, created_at: "2030-01-01T00:00:00Z", current: false }]);
    if (u.endsWith("/replace") && i?.method === "POST") return json(200, { version: 1, shares: 0 });
    if (u.endsWith("/w1/files")) looks++;
    return undefined;
  });
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Versions…" }));
  const before = looks;
  fireEvent.click(await screen.findByRole("button", { name: "Make current" }));
  expect(await screen.findByText("Version 1 is now current.")).toBeTruthy();
  expect(looks).toBeGreaterThan(before);
  expect(sent(f, "POST")).toEqual([["/api/workspaces/w1/files/a/replace", { with: "old" }]]);
});

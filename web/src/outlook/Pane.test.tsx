import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import i18n from "../i18n";
import { openMessage } from "./office";
import Pane from "./Pane";

const up = vi.hoisted(() => ({ fail: null as null | { status: number; body: string }, headers: [] as unknown[] }));
vi.mock("tus-js-client", () => ({
  Upload: class {
    url = "";
    constructor(private f: File, private o: { headers: unknown; onProgress: (a: number, b: number) => void; onSuccess: () => void; onError: (e: unknown) => void }) {}
    start() {
      up.headers.push(this.o.headers);
      if (up.fail) return this.o.onError({ originalResponse: { getStatus: () => up.fail!.status, getBody: () => up.fail!.body } });
      this.url = `/api/uploads/id-${this.f.name}`;
      this.o.onProgress(1, 2);
      this.o.onSuccess();
    }
  },
}));

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
const ok = <T,>(value: T) => ({ status: "succeeded", value });
const bad = { status: "failed", error: { message: "no" } };

// a message in Outlook with one file, one picture in the text and one cloud link
function outlook(o: { version?: boolean; body?: string; insertFails?: boolean; removeFails?: boolean; to?: string[] } = {}) {
  let files = [
    { id: "a1", name: "<big>.zip", size: 3, isInline: false, attachmentType: "file" },
    { id: "a2", name: "logo.png", size: 3, isInline: true, attachmentType: "file" },
    { id: "a3", name: "cloud.docx", size: 3, isInline: false, attachmentType: "cloud" },
  ];
  type Cb = (r: unknown) => void;
  const people = (l: string[]) => ({ getAsync: (cb: Cb) => cb(ok(l.map((emailAddress) => ({ emailAddress })))) });
  const item = {
    to: people(o.to ?? ["Bob@y.com"]), cc: people(o.to ? [] : ["bob@y.com", "eve@y.com"]), bcc: people([]),
    body: {
      getTypeAsync: (cb: Cb) => cb(ok(o.body ?? "html")),
      setSelectedDataAsync: vi.fn((_d: string, _o: unknown, cb: Cb) => cb(o.insertFails ? bad : ok(undefined))),
    },
    getAttachmentsAsync: (cb: Cb) => cb(ok(files)),
    getAttachmentContentAsync: (_id: string, cb: Cb) => cb(ok({ content: btoa("abc"), format: "base64" })),
    removeAttachmentAsync: vi.fn((id: string, cb: Cb) => { if (!o.removeFails) files = files.filter((f) => f.id !== id); cb(o.removeFails ? bad : ok(undefined)); }),
  };
  vi.stubGlobal("Office", {
    AsyncResultStatus: { Failed: "failed" }, onReady: async () => {},
    context: { partitionKey: "p", mailbox: { item }, requirements: { isSetSupported: () => o.version ?? true } },
  });
  return item;
}

// the site: scan pending on the first look, then clean; share creation answers from `shares` in order
function site(shares: Response[], scan = ["pending", "clean"]) {
  let n = 0;
  const f = vi.fn(async (u: string, _i?: RequestInit) => {
    if (u === "/api/me") return json(200, {});
    if (u === "/api/files") return json(200, [{ id: "id-<big>.zip", scan_status: scan[Math.min(n++, scan.length - 1)], preview_status: "ready" }]);
    return shares.length > 1 ? shares.shift()! : shares[0].clone();
  });
  vi.stubGlobal("fetch", f);
  return f;
}
const created = () => json(201, { url: "https://x/s/T" });
const posted = (f: ReturnType<typeof site>) => f.mock.calls.filter(([u]) => u === "/api/shares").map(([, i]) => JSON.parse(String(i!.body)));

async function pane(connected = true) {
  if (connected) localStorage.setItem("psx_outlook_token", "sxp_1");
  render(<Pane message={await openMessage()} pollMs={1} />);
}
const go = async () => {
  await screen.findByText(/<big>\.zip/);
  fireEvent.click(screen.getByRole("button", { name: "Replace with link" }));
};

beforeEach(() => i18n.changeLanguage("en"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); localStorage.clear(); up.fail = null; up.headers = []; });

test("outside Outlook the pane says so", async () => {
  await pane(false);
  expect(screen.getByRole("alert").textContent).toMatch(/only works inside Outlook/);
  vi.stubGlobal("Office", { onReady: async () => {} }); // office.js in a plain browser
  expect(await openMessage()).toBeNull();
});

test("a token is checked, kept and can be forgotten", async () => {
  outlook();
  const f = site([created()]);
  await pane(false);
  fireEvent.change(screen.getByLabelText("API token"), { target: { value: " sxp_2 " } });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  fireEvent.click(await screen.findByRole("button", { name: "Disconnect" }));
  expect(new Headers(f.mock.calls[0][1]!.headers).get("Authorization")).toBe("Bearer sxp_2");
  expect(localStorage.length).toBe(0);
  f.mockResolvedValue(json(401, { error: "unauthorized" }));
  fireEvent.change(screen.getByLabelText("API token"), { target: { value: "x" } });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/not valid/);
});

test("attachments become a link for the message's recipients", async () => {
  const item = outlook();
  const f = site([created()]);
  await pane();
  await go();
  expect(await screen.findByText(/^Done\./)).toBeTruthy();
  expect(posted(f)).toEqual([expect.objectContaining({ file_ids: ["id-<big>.zip"], emails: ["bob@y.com", "eve@y.com"], allow_download: true, no_invitation: true })]);
  expect(up.headers).toEqual([{ Authorization: "Bearer sxp_1" }]);
  const [html, how] = item.body.setSelectedDataAsync.mock.calls[0];
  expect(html).toContain('<a href="https://x/s/T">');
  expect(html).toContain("&lt;big&gt;.zip"); // a file name is not markup
  expect(how).toEqual({ coercionType: "html" });
  expect(item.removeAttachmentAsync.mock.calls.map(([id]) => id)).toEqual(["a1"]); // the picture and the cloud link stay
});

test("the site's rules are followed", async () => {
  const item = outlook({ body: "text" });
  const locked = (field: string) => json(422, { error: "validation", field, code: "locked" });
  const f = site([locked("allow_download"), locked("watermark"), created()]);
  await pane();
  await go();
  expect(await screen.findByText(/recipients can only view/)).toBeTruthy();
  expect(posted(f).at(-1)).toMatchObject({ allow_download: false, watermark: true });
  expect(item.body.setSelectedDataAsync.mock.calls[0][0]).not.toContain("<p>");
});

test("when Outlook refuses, the link is still shown and attachments are not lost", async () => {
  const item = outlook({ insertFails: true });
  site([created()]);
  await pane();
  await go();
  expect(await screen.findByText(/could not be put in the message/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "https://x/s/T" })).toBeTruthy();
  expect(item.removeAttachmentAsync).not.toHaveBeenCalled();
  cleanup();
  outlook({ removeFails: true });
  await pane();
  await go();
  expect(await screen.findByText(/attachments could not be removed/)).toBeTruthy();
});

test("nothing is shared without recipients, with a virus, or after a failed upload", async () => {
  outlook({ to: [] });
  let f = site([created()]);
  await pane();
  await go();
  expect((await screen.findByRole("alert")).textContent).toMatch(/Add recipients/);
  cleanup();
  outlook();
  f = site([created()], ["infected"]);
  await pane();
  await go();
  expect((await screen.findByRole("alert")).textContent).toMatch(/virus/);
  cleanup();
  up.fail = { status: 403, body: "storage_full\n" };
  await pane();
  await go();
  expect((await screen.findByRole("alert")).textContent).toMatch(/storage is full/);
  expect(posted(f)).toEqual([]);
});

test("without attachment access files are chosen in the pane; an expired token asks again", async () => {
  const item = outlook({ version: false });
  site([json(401, { error: "unauthorized" })], ["clean"]);
  await pane();
  expect(await screen.findByText(/Choose the files here/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Add files that are not attached"), { target: { files: [new File(["x"], "p.txt")] } });
  fireEvent.click(screen.getByRole("button", { name: "Replace with link" }));
  await waitFor(() => expect(screen.getByLabelText("API token")).toBeTruthy());
  expect(screen.getByRole("alert").textContent).toMatch(/Connect again/);
  expect(item.body.setSelectedDataAsync).not.toHaveBeenCalled();
});

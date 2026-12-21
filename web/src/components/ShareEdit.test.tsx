import { afterEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import i18n from "../i18n";
import type { ShareDetailInfo } from "../api";
import ShareEdit from "./ShareEdit";
import { toLocalInput } from "../localInput";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const share: ShareDetailInfo = {
  id: "s1", message: "", allow_download: true, watermark: false, expires_at: "2030-01-01T00:00:42Z", max_views: 5, view_count: 3,
  ip_allow: [], revoked: false, expired: false, created_at: "2029-01-01T00:00:00Z", recipients: [],
  files: [{ id: "f1", name: "old.pdf", size: 1, deleted: false }],
};
const mine = [
  { id: "f1", name: "old.pdf", size: 1, scan_status: "clean" }, { id: "f2", name: "new.pdf", size: 2, scan_status: "clean" },
  { id: "f3", name: "virus.pdf", size: 2, scan_status: "infected" },
];

const setup = (put: () => Response) => {
  const f = vi.fn((url: string, init?: RequestInit) => Promise.resolve(
    init?.method === "PUT" ? put() : new Response(JSON.stringify(url === "/api/rules" ? { share_max_days: 30 } : mine))));
  vi.stubGlobal("fetch", f);
  const saved = vi.fn();
  render(<ShareEdit share={share} onSaved={saved} onCancel={() => {}} />);
  const sent = () => JSON.parse(String(f.mock.calls.find(([, i]) => i?.method === "PUT")?.[1]?.body));
  const save = () => fireEvent.click(screen.getByRole("button", { name: i18n.t("share.edit.save") }));
  return { saved, sent, save };
};

test("replacing a file sends the untouched expiry exactly as it came", async () => {
  const { saved, sent, save } = setup(() => new Response("{}"));
  fireEvent.click(await screen.findByLabelText(/new\.pdf/));
  expect(screen.queryByLabelText(/virus\.pdf/)).toBeNull();
  fireEvent.click(screen.getByLabelText(/old\.pdf/));
  save();
  await waitFor(() => expect(saved).toHaveBeenCalled());
  expect(sent()).toEqual({ file_ids: ["f2"], expires_at: share.expires_at, max_views: 5 });
});

test("a new expiry and no view cap are sent; a cap already used up is pointed out", async () => {
  const { saved, sent, save } = setup(() => new Response("{}"));
  const at = new Date(Date.now() + 5 * 864e5);
  at.setSeconds(0, 0);
  fireEvent.change(screen.getByLabelText(i18n.t("share.expiresAt")), { target: { value: toLocalInput(at) } });
  const views = screen.getByLabelText(i18n.t("share.maxViews"));
  fireEvent.change(views, { target: { value: "2" } });
  expect(screen.getByRole("status").textContent).toBe(i18n.t("share.edit.viewsSpent", { count: 3 }));
  fireEvent.change(views, { target: { value: "" } });
  save();
  await waitFor(() => expect(saved).toHaveBeenCalled());
  expect(sent()).toEqual({ file_ids: ["f1"], expires_at: at.toISOString(), max_views: null });
});

test.each([
  [409, { error: "expired" }, "share.edit.expired"],
  [422, { error: "unmarkable", file_ids: ["f2"] }, "share.edit.unmarkable"],
  [422, { error: "validation", field: "file_ids", code: "preview_pending" }, "share.error.file_ids.preview_pending"],
  [500, { error: "internal" }, "share.edit.failed"],
])("a refusal (%i) is explained and the form stays usable", async (status, body, key) => {
  const { saved, save } = setup(() => new Response(JSON.stringify(body), { status }));
  save();
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t(key));
  expect(saved).not.toHaveBeenCalled();
  expect((screen.getByRole("button", { name: i18n.t("share.edit.save") }) as HTMLButtonElement).disabled).toBe(false);
});

test("a share cannot be left without files", () => {
  setup(() => new Response("{}"));
  fireEvent.click(screen.getByLabelText(/old\.pdf/));
  expect((screen.getByRole("button", { name: i18n.t("share.edit.save") }) as HTMLButtonElement).disabled).toBe(true);
});

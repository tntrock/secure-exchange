import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import i18n from "../../i18n";
import Incident from "./Incident";

const share = (id: string, active: boolean) => ({
  id, owner_email: "own@x.com", active, created_at: "2030-01-01T00:00:00Z", files: [`${id}.pdf`],
  recipients: [{ email: "Leak@x.com", revoked: false, viewed_at: "2030-01-02T00:00:00Z", downloaded_at: null }],
});
const REPORT = {
  accounts: [{ id: "u1", email: "leak@x.com", role: "vendor", disabled: false, sessions: 1, tokens: 0 }, { id: "u2", email: "gone@x.com", role: "staff", disabled: true, sessions: 0, tokens: 0 }],
  files: [], shares: [share("s1", true), share("s2", false)], truncated: true,
  workspaces: [{ id: "w1", name: "Bridge", owner_email: "own@x.com", active: true, members: ["own@x.com", "leak@x.com"], got: ["leak@x.com"] }, { id: "w2", name: "Old", owner_email: "own@x.com", active: false, members: [], got: [] }],
  events: [{ at: "2030-01-02T00:00:00Z", actor: "leak@x.com", ip: "1.2.3.4", action: "file.view", result: "ok", file: "s1.pdf" }],
};
const setup = (state: object | null = null, look = () => new Response(JSON.stringify(REPORT))) => {
  const f = vi.fn(async (u: string, _i?: RequestInit) => (u.endsWith("/contain") ? new Response(null, { status: 204 }) : look()));
  vi.stubGlobal("fetch", f);
  render(<MemoryRouter initialEntries={[{ pathname: "/admin/incident", state }]}><Incident /></MemoryRouter>);
  return f;
};
const bodies = (f: ReturnType<typeof setup>, path: string) => f.mock.calls.filter((c) => c[0] === path).map((c) => JSON.parse(c[1]!.body as string));

beforeEach(() => { i18n.changeLanguage("en"); vi.spyOn(window, "confirm").mockReturnValue(true); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

test("looks up a file, then revokes only what is still active", async () => {
  const f = setup();
  fireEvent.change(screen.getByLabelText("Look up"), { target: { value: "file" } });
  fireEvent.change(screen.getByLabelText("Value"), { target: { value: " s1.pdf " } });
  fireEvent.click(screen.getByRole("button", { name: "Look up" }));
  expect(await screen.findByText(/Only the newest 200/)).toBeTruthy();
  expect(bodies(f, "/api/admin/incident")).toEqual([{ file: "s1.pdf" }]);
  expect((screen.getByRole("checkbox", { name: "s2.pdf" }) as HTMLInputElement).disabled).toBe(true);
  expect(screen.queryByRole("button", { name: /Remove only/ })).toBeNull(); // not a person
  fireEvent.click(screen.getByRole("button", { name: "Select all 3 still active" }));
  fireEvent.click(screen.getByRole("button", { name: /Revoke and sign out selected \(3\)/ }));
  await screen.findByRole("status");
  expect(bodies(f, "/api/admin/incident/contain")).toEqual([{ shares: ["s1"], accounts: ["u1"], workspaces: ["w1"] }]);
  expect(bodies(f, "/api/admin/incident")).toHaveLength(2); // looked up again
});

test("opened from tracing: looks up at once and can remove just that person", async () => {
  const f = setup({ kind: "person", value: "leak@x.com" });
  fireEvent.click(await screen.findByRole("button", { name: "Remove only this person (1 shares, 1 shared spaces)" }));
  await waitFor(() => expect(bodies(f, "/api/admin/incident/contain")).toEqual([{ email: "leak@x.com" }]));
});

test("a bad query is explained and nothing is sent without confirmation", async () => {
  setup({ kind: "ip", value: "nope" }, () => new Response(JSON.stringify({ error: "bad_query" }), { status: 400 }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/one IP address/);
  cleanup();
  const f = setup({ kind: "person", value: "leak@x.com" });
  vi.mocked(window.confirm).mockReturnValue(false);
  fireEvent.click(await screen.findByRole("checkbox", { name: "leak@x.com" }));
  fireEvent.click(screen.getByRole("button", { name: /selected \(1\)/ }));
  expect(bodies(f, "/api/admin/incident/contain")).toEqual([]);
});

import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import i18n from "../../i18n";
import AllSpaces from "./AllSpaces";

beforeEach(() => { void i18n.changeLanguage("en"); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

test("lists every space and ends one after asking", async () => {
  const row = { id: "w1", name: "Bridge", owner_email: "ann@x.com", staff: 2, vendors: 1, files: 3, bytes: 2048, expires_at: "2099-01-01T00:00:00Z", ended: false };
  let fail = false;
  const f = vi.fn(async (_u: string, i?: RequestInit) => fail ? new Response("{}", { status: 500 }) : i?.method === "POST" ? new Response(null, { status: 204 })
    : new Response(JSON.stringify([row, { ...row, id: "w2", name: "Old", ended: true }])));
  vi.stubGlobal("fetch", f);
  const ask = vi.fn(() => false);
  vi.stubGlobal("confirm", ask);
  render(<AllSpaces />);
  const end = await screen.findByRole("button", { name: "End now" }); // one: the other has ended
  fireEvent.click(end);
  expect(f).toHaveBeenCalledTimes(1);
  ask.mockReturnValue(true);
  fireEvent.click(end);
  await waitFor(() => expect(f.mock.calls.map((c) => c[0])).toEqual(["/api/admin/workspaces", "/api/admin/workspaces/w1/end", "/api/admin/workspaces"]));
  fail = true;
  fireEvent.click(end);
  expect(await screen.findByRole("alert")).toBeTruthy();
});

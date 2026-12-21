import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import i18n from "../i18n";
import Tokens from "./Tokens";

beforeEach(() => i18n.changeLanguage("en"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const token = { id: "t1", name: "backup", scopes: ["files:read"], created_at: "2030-01-01T00:00:00Z", expires_at: "2030-02-01T00:00:00Z", expired: false, last_used_at: null, last_ip: "" };

const setup = (list: object, answer: (method: string) => Response = () => new Response(null, { status: 204 })) => {
  const f = vi.fn((_u: string, init?: RequestInit) => Promise.resolve(!init?.method || init.method === "GET" ? new Response(JSON.stringify(list)) : answer(init.method)));
  vi.stubGlobal("fetch", f);
  render(<MemoryRouter><Tokens /></MemoryRouter>);
  return f;
};

test("creates a token within a strict day limit and shows the secret once", async () => {
  const f = setup({ max_days: 7, scopes: ["files:read", "files:write"], tokens: [] }, () => new Response(JSON.stringify({ ...token, token: "sxp_secret" }), { status: 201 }));
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "backup" } });
  const create = screen.getByRole("button", { name: "Create token" }) as HTMLButtonElement;
  expect(create.disabled).toBe(true); // nothing permitted yet
  fireEvent.click(screen.getByLabelText(/files:read/));
  fireEvent.click(create);
  expect(((await screen.findByLabelText("New token")) as HTMLInputElement).value).toBe("sxp_secret");
  const [, init] = f.mock.calls.find(([, i]) => i?.method === "POST")!;
  expect(JSON.parse(String(init!.body))).toEqual({ name: "backup", scopes: ["files:read"], days: 7 });
  fireEvent.click(screen.getByRole("button", { name: "Done" }));
  expect(screen.queryByLabelText("New token")).toBeNull();
});

test("lists tokens and deletes one after confirmation", async () => {
  const f = setup({ max_days: 30, scopes: ["files:read"], tokens: [{ ...token, expired: true, last_used_at: "2030-01-02T00:00:00Z", last_ip: "10.0.0.9" }] });
  vi.stubGlobal("confirm", () => true);
  expect((await screen.findByRole("row", { name: /backup/ })).textContent).toMatch(/10\.0\.0\.9/);
  fireEvent.click(screen.getByRole("button", { name: "Delete" }));
  await waitFor(() => expect(f).toHaveBeenCalledWith("/api/me/tokens/t1", expect.objectContaining({ method: "DELETE" })));
});

test("says so when the administrator has tokens off, and still lists old ones", async () => {
  setup({ max_days: 0, scopes: ["files:read"], tokens: [token] });
  expect(await screen.findByText(i18n.t("tokens.off"))).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Create token" })).toBeNull();
  expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy();
});

test("explains a refusal", async () => {
  setup({ max_days: 7, scopes: ["files:read"], tokens: [] }, () => new Response(JSON.stringify({ error: "too_many_tokens" }), { status: 409 }));
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "x" } });
  fireEvent.click(screen.getByLabelText(/files:read/));
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("tokens.error.too_many_tokens"));
});

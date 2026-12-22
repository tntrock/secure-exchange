import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import i18n from "../i18n";
import Password from "./Password";

const mock = (res: () => Response, source = "local") => {
  const f = vi.fn(async (url: string, _init?: RequestInit) => (url === "/api/me" ? new Response(JSON.stringify({ auth_source: source })) : res()));
  vi.stubGlobal("fetch", f);
  return f;
};
const submit = async (current: string, next: string, confirm = next) => {
  fireEvent.change(await screen.findByLabelText("Current password"), { target: { value: current } });
  fireEvent.change(screen.getByLabelText(/^New password/), { target: { value: next } });
  fireEvent.change(screen.getByLabelText("Confirm password"), { target: { value: confirm } });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
};

beforeEach(() => i18n.changeLanguage("en"));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

test("sends both passwords and confirms", async () => {
  const f = mock(() => new Response(null, { status: 204 }));
  render(<Password />);
  await submit("old password 123", "new password 123");
  expect((await screen.findByRole("status")).textContent).toBe("Your password was changed.");
  expect(f).toHaveBeenLastCalledWith("/api/me/password", expect.objectContaining({ method: "POST", body: JSON.stringify({ current: "old password 123", password: "new password 123" }) }));
});

test("short or mismatching passwords are not sent", async () => {
  const f = mock(() => new Response(null, { status: 204 }));
  render(<Password />);
  await submit("x", "short");
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("invite.tooShort"));
  await submit("x", "long enough 123", "something else 1");
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t("invite.mismatch"));
  expect(f.mock.calls.every(([u]) => u === "/api/me")).toBe(true);
});

test.each([
  [403, { error: "wrong_password" }, "password.wrong"],
  [422, { error: "validation", field: "password", code: "unchanged" }, "password.unchanged"],
  [429, { error: "rate_limited" }, "password.tooMany"],
  [500, {}, "app.error"],
])("%i shows its message", async (status, body, key) => {
  mock(() => new Response(JSON.stringify(body), { status: status as number }));
  render(<Password />);
  await submit("old password 123", "new password 123");
  expect((await screen.findByRole("alert")).textContent).toBe(i18n.t(key as string));
});

test("accounts managed elsewhere get a note instead of the form", async () => {
  mock(() => new Response(null, { status: 204 }), "ldap");
  render(<Password />);
  expect(await screen.findByText(i18n.t("password.external"))).toBeTruthy();
  expect(screen.queryByLabelText("Current password")).toBeNull();
});

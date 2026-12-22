import { expect, type BrowserContext, type Page } from "@playwright/test";
import { extractLink, waitForMail } from "./mail";
import { secretFromOtpauth, totp } from "./totp";

// enrolVendor takes an approved vendor from the invitation mailed since `invited` to a signed-in page.
export async function enrolVendor(context: BrowserContext, email: string, password: string, invited: Date): Promise<Page> {
  // the invite link, a password and TOTP (secret taken from the invite lookup the page makes)
  const invite = await waitForMail(email, { since: invited, subject: /invited|受邀/ });
  const vp = await context.newPage();
  const info = vp.waitForResponse((r) => r.url().includes("/api/invite/") && r.request().method() === "GET");
  await vp.goto(extractLink(invite.text, /^\/invite\//));
  const secret = secretFromOtpauth(((await (await info).json()) as { otpauth_url: string }).otpauth_url);
  expect(secret).not.toBe("");
  await vp.getByLabel("Password", { exact: true }).fill(password);
  await vp.getByLabel("Confirm password").fill(password);
  const success = vp.getByText(/Your account is active/);
  await expect(async () => {
    if (await success.isVisible()) return; // an earlier attempt went through
    await vp.getByLabel("Code (6 digits)").fill(totp(secret));
    await vp.getByRole("button", { name: "Activate account" }).click();
    await expect(success).toBeVisible({ timeout: 5_000 });
  }).toPass({ timeout: 30_000 });

  // sign in (next step's code: the activation code cannot be reused) and lands on /vendor/shares
  await vp.getByRole("link", { name: "Log in" }).click();
  await vp.getByLabel("Email").fill(email);
  await vp.getByLabel("Password").fill(password);
  await vp.getByRole("button", { name: "Log in" }).click();
  await expect(async () => {
    if (/\/vendor\/shares$/.test(vp.url())) return; // an earlier attempt navigated
    await vp.getByLabel("Code (6 digits)").fill(totp(secret, Date.now() + 30_000));
    await vp.getByRole("button", { name: "Verify" }).click();
    await expect(vp).toHaveURL(/\/vendor\/shares$/, { timeout: 5_000 });
  }).toPass({ timeout: 30_000 });
  return vp;
}

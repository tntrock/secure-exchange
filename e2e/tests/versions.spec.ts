import { expect, test } from "../helpers/fixtures";
import { extractCode, extractLink, waitForMail } from "../helpers/mail";

test("a new version takes over the existing link", async ({ staff, uniqueEmail, newContext }) => {
  const owner = await staff("versions");
  const recipient = uniqueEmail("versionsrcpt");
  const stamp = Date.now();
  const [v1, v2] = [`price-${stamp}-a.bin`, `price-${stamp}-b.bin`];
  const file = (name: string, text: string) => ({ name, mimeType: "application/octet-stream", buffer: Buffer.from(text) });
  await owner.page.locator('input[type="file"]').setInputFiles(file(v1, "old price"));
  await owner.page.getByRole("checkbox", { name: v1 }).check();
  await owner.page.getByRole("button", { name: /^Create share/ }).click();
  const dlg = owner.page.getByRole("dialog", { name: "Create share" });
  await dlg.getByLabel(/^Recipients \(/).fill(recipient);
  await dlg.getByLabel("Allow download").check();
  const since = new Date();
  await dlg.getByRole("button", { name: "Create", exact: true }).click();
  await expect(owner.page).toHaveURL(/\/shares\/[^/]+$/);

  const rp = await (await newContext()).newPage();
  await rp.goto(extractLink((await waitForMail(recipient, { since, subject: /securely shared|安全分享/ })).text, /^\/s\//));
  await rp.getByLabel("Your email").fill(recipient);
  const beforeCode = new Date();
  await rp.getByRole("button", { name: "Send code" }).click();
  await rp.getByLabel("6-digit code").fill(extractCode((await waitForMail(recipient, { since: beforeCode, subject: /verification code|驗證碼/ })).text));
  await rp.getByRole("button", { name: "Verify" }).click();
  await expect(rp.getByText(v1)).toBeVisible();

  await owner.page.goto("/files");
  await owner.page.getByRole("row").filter({ hasText: v1 }).getByRole("button", { name: "Versions…" }).click();
  const panel = owner.page.getByRole("region", { name: `Versions of ${v1}` });
  await panel.locator('input[type="file"]').setInputFiles(file(v2, "new price"));
  await expect(panel.getByRole("status")).toHaveText("Version 2 is now current, in 1 shares.");
  await expect(panel.getByRole("row").filter({ hasText: "Version 1" })).toContainText(v1);

  await rp.reload(); // the same link and session
  await expect(rp.getByText(v2)).toBeVisible();
  await expect(rp.getByText(v1)).toBeHidden();
});

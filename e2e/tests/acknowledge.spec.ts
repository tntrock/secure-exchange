import { expect, test } from "../helpers/fixtures";
import { extractCode, extractLink, waitForMail } from "../helpers/mail";

test("a recipient must agree before seeing the files, and the owner can export the record", async ({ staff, uniqueEmail, newContext }) => {
  const owner = await staff("ackowner");
  const recipient = uniqueEmail("ackrcpt");
  const name = `terms-${Date.now()}.bin`;
  await owner.page.locator('input[type="file"]').setInputFiles({ name, mimeType: "application/octet-stream", buffer: Buffer.from("secret") });
  await owner.page.getByRole("checkbox", { name }).check();
  await owner.page.getByRole("button", { name: /^Create share/ }).click();
  const dlg = owner.page.getByRole("dialog", { name: "Create share" });
  await dlg.getByLabel(/^Recipients \(/).fill(recipient);
  await dlg.getByLabel("Allow download").check();
  await dlg.getByLabel("Recipients must read and agree to a text first").check();
  await dlg.getByLabel("Text to agree to").fill("Do not pass this on.");
  const since = new Date();
  await dlg.getByRole("button", { name: "Create", exact: true }).click();
  await expect(owner.page).toHaveURL(/\/shares\/[^/]+$/);

  const invite = await waitForMail(recipient, { since, subject: /securely shared|安全分享/ });
  const rp = await (await newContext()).newPage();
  await rp.goto(extractLink(invite.text, /^\/s\//));
  await rp.getByLabel("Your email").fill(recipient);
  const beforeCode = new Date();
  await rp.getByRole("button", { name: "Send code" }).click();
  await rp.getByLabel("6-digit code").fill(extractCode((await waitForMail(recipient, { since: beforeCode, subject: /verification code|驗證碼/ })).text));
  await rp.getByRole("button", { name: "Verify" }).click();
  await expect(rp.getByText("Do not pass this on.")).toBeVisible();
  await expect(rp.getByText(name)).toBeHidden();
  await rp.getByLabel("I have read this and agree").check();
  await rp.getByRole("button", { name: "Confirm and show the files" }).click();
  await expect(rp.getByText(name)).toBeVisible();

  await owner.page.reload();
  const dl = owner.page.waitForEvent("download");
  await owner.page.getByRole("link", { name: "Export confirmations (CSV)" }).click();
  const stream = await (await dl).createReadStream();
  let csv = "";
  for await (const c of stream) csv += c;
  expect(csv).toContain(recipient);
  expect(csv).toContain("Do not pass this on.");
});

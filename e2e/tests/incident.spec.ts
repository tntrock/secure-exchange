import { expect, test } from "../helpers/fixtures";

test("a leaked file: see who got it and revoke in one step", async ({ staff, adminPage, uniqueEmail }) => {
  const owner = await staff("incident");
  const recipient = uniqueEmail("incidentrcpt");
  const name = `leaked-${Date.now()}.bin`;
  await owner.page.locator('input[type="file"]').setInputFiles({ name, mimeType: "application/octet-stream", buffer: Buffer.from("secret") });
  await owner.page.getByRole("checkbox", { name }).check();
  await owner.page.getByRole("button", { name: /^Create share/ }).click();
  const dlg = owner.page.getByRole("dialog", { name: "Create share" });
  await dlg.getByLabel(/^Recipients \(/).fill(recipient);
  await dlg.getByLabel("Allow download").check();
  await dlg.getByRole("button", { name: "Create", exact: true }).click();
  await expect(owner.page).toHaveURL(/\/shares\/[^/]+$/);

  await adminPage.goto("/admin/incident");
  adminPage.on("dialog", (d) => d.accept());
  await adminPage.getByRole("combobox", { name: /^Look up/ }).selectOption("file");
  await adminPage.getByLabel("Value").fill(name);
  await adminPage.getByRole("button", { name: "Look up" }).click();
  const share = adminPage.getByRole("row").filter({ hasText: recipient });
  await expect(share).toContainText("Active");
  await adminPage.getByRole("button", { name: /^Select all/ }).click();
  await adminPage.getByRole("button", { name: /^Revoke and sign out selected/ }).click();
  await expect(adminPage.getByRole("status")).toContainText("Done");
  await expect(share).toContainText("No longer active");
  await owner.page.goto("/files"); // signed out too
  await expect(owner.page).toHaveURL(/\/login/);
});

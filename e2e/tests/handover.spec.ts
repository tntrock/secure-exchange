import { expect, test } from "../helpers/fixtures";

test("someone leaves: disable, hand over, the colleague has the file", async ({ staff, adminPage }) => {
  const ann = await staff("leaver");
  const bob = await staff("successor");
  const name = `handover-${Date.now()}.txt`;
  await ann.page.locator('input[type="file"]').setInputFiles({ name, mimeType: "text/plain", buffer: Buffer.from("the plan") });
  await expect(ann.page.getByRole("row").filter({ hasText: name })).toBeVisible();

  await adminPage.goto("/admin/users");
  adminPage.on("dialog", (d) => d.accept());
  const row = adminPage.getByRole("row").filter({ hasText: ann.email });
  await row.getByRole("button", { name: "Disable" }).click();
  await row.getByRole("button", { name: "Hand over…" }).click();
  await expect(adminPage.getByText(/Owns 1 files/)).toBeVisible();
  const value = await adminPage.locator("option", { hasText: bob.email }).getAttribute("value");
  await adminPage.getByLabel("New owner").selectOption(value!);
  await adminPage.getByRole("button", { name: "Hand over", exact: true }).click();
  await expect(adminPage.getByLabel("New owner")).toBeHidden();

  await bob.page.reload();
  await expect(bob.page.getByRole("row").filter({ hasText: name })).toBeVisible();
});

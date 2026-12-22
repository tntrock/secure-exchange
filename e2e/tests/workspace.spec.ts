import { getRules, saveRules } from "../helpers/api";
import { expect, test } from "../helpers/fixtures";
import { enrolVendor } from "../helpers/vendor";

test("a shared space: staff and a vendor work on the same files until one is taken out", async ({ staff, adminPage, adminApi, uniqueEmail, newContext }) => {
  test.setTimeout(4 * 60_000);
  await saveRules(adminApi, { ...(await getRules(adminApi)), workspaces: "staff" });
  const owner = await staff("spaceowner");
  const vendor = uniqueEmail("spacevendor");
  const stamp = Date.now();
  const bin = (name: string, text: string) => ({ name, mimeType: "application/octet-stream", buffer: Buffer.from(text) });

  await owner.page.goto("/vendors");
  await owner.page.getByLabel("Email", { exact: true }).fill(vendor);
  await owner.page.getByLabel("Display name").fill("Space Vendor");
  const invited = new Date();
  await owner.page.getByRole("button", { name: "Create and invite" }).click();
  await adminPage.goto("/vendors");
  await adminPage.getByRole("region", { name: "Pending approval" }).getByRole("row").filter({ hasText: vendor }).getByRole("button", { name: "Approve" }).click();
  const vp = await enrolVendor(await newContext(), vendor, `E2e-${crypto.randomUUID()}`, invited);

  await owner.page.goto("/files");
  await owner.page.getByRole("link", { name: "Shared spaces" }).click();
  await owner.page.getByRole("button", { name: "New space" }).click();
  await owner.page.getByLabel("Name").fill(`Bridge ${stamp}`);
  await owner.page.getByRole("button", { name: "Create" }).click();
  await expect(owner.page.getByRole("heading", { name: `Bridge ${stamp}` })).toBeVisible();
  await owner.page.locator('input[type="file"]').setInputFiles(bin(`plan-${stamp}.bin`, "first"));
  await owner.page.getByLabel("Email of a colleague or vendor account").fill(vendor);
  await owner.page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(owner.page.getByRole("cell", { name: vendor })).toBeVisible();

  // the vendor finds the file once it is scanned, and uploads one with the same name
  await vp.goto("/vendor/shares");
  await vp.getByRole("link", { name: "Shared spaces" }).click();
  await vp.getByRole("link", { name: `Bridge ${stamp}` }).click();
  const files = (page: typeof vp) => page.getByRole("row").filter({ hasText: `plan-${stamp}.bin` });
  await expect(async () => { await vp.reload(); await expect(files(vp).getByRole("link", { name: "Download" })).toBeVisible({ timeout: 2_000 }); }).toPass({ timeout: 60_000 });
  await expect(vp.getByText(owner.email)).toHaveCount(0); // names only
  await vp.locator('input[type="file"]').setInputFiles(bin(`plan-${stamp}.bin`, "second"));
  await vp.getByRole("button", { name: "Make it a new version" }).click({ timeout: 60_000 });
  await expect(files(vp)).toHaveCount(1);
  await expect(files(vp)).toContainText("Version 2");

  await owner.page.reload();
  await expect(files(owner.page)).toContainText("Version 2");
  const dl = owner.page.waitForEvent("download");
  await files(owner.page).getByRole("link", { name: "Download" }).click();
  const stream = await (await dl).createReadStream();
  let got = "";
  for await (const c of stream) got += c;
  expect(got).toBe("second");
  await owner.page.goto("/files");
  await expect(files(owner.page)).toHaveCount(0); // not among the owner's own

  await owner.page.goBack();
  owner.page.on("dialog", (d) => void d.accept());
  await owner.page.getByRole("button", { name: "Remove" }).click();
  await expect(owner.page.getByRole("cell", { name: vendor })).toHaveCount(0);
  await vp.reload();
  await expect(vp.getByText("you are no longer in it")).toBeVisible();
});

import { readFileSync } from "node:fs";
import type { Page } from "@playwright/test";
import { expect, test } from "../helpers/fixtures";
import { extractCode, extractLink, waitForMail } from "../helpers/mail";

// question fills in the nth (0-based) question of the form editor, adding it if it is not there yet.
async function question(page: Page, n: number, type: string, label: string, more: Record<string, string> = {}) {
  if (n > 0) await page.getByRole("button", { name: "Add question" }).click();
  const q = page.getByRole("group", { name: `Question ${n + 1}`, exact: true });
  // a wrapping label's text includes the option texts, so no exact match
  await q.getByLabel(/^Type/).selectOption({ label: type });
  await q.getByLabel("Question", { exact: true }).fill(label);
  for (const [k, v] of Object.entries(more)) await q.getByLabel(k).fill(v);
  return q;
}

test("listed form → code by mail → answers and attachment → results → CSV", async ({ staff, uniqueEmail, newContext }, testInfo) => {
  test.setTimeout(8 * 60_000);
  const owner = await staff("surveyor");
  const respondent = uniqueEmail("respondent");
  const title = `Supplier survey ${testInfo.testId}`;
  const file = `cert-${testInfo.testId}.txt`;
  const content = Buffer.from(`e2e form attachment ${testInfo.testId} ${Date.now()}\n`);

  // 1. staff builds the form
  await owner.page.goto("/forms");
  await owner.page.getByRole("link", { name: "New form" }).click();
  await owner.page.getByLabel("Title", { exact: true }).fill(title);
  await owner.page.getByLabel(/^Respondents/).fill(respondent);
  const first = await question(owner.page, 0, "Short text", "Company");
  await first.getByLabel("Required").check();
  await question(owner.page, 1, "Single choice", "Size", { "Options (one per line)": "Small\nLarge" });
  await question(owner.page, 2, "File upload", "Certificate");
  const since = new Date();
  await owner.page.getByRole("button", { name: "Create form" }).click();
  await expect(owner.page).toHaveURL(/\/forms\/[0-9a-f-]{36}$/);
  const detailUrl = new URL(owner.page.url()).pathname;

  // 2. respondent: link and code from mail, answers, attachment
  const invite = await waitForMail(respondent, { since, subject: /fill in a form|填寫表單/ });
  const link = extractLink(invite.text, /^\/f\//);
  const fill = await (await newContext()).newPage();
  await fill.goto(link);
  await fill.getByLabel("Your email").fill(respondent);
  const beforeCode = new Date();
  await fill.getByRole("button", { name: "Send code" }).click();
  const codeMail = await waitForMail(respondent, { since: beforeCode, subject: /verification code|驗證碼/ });
  await fill.getByLabel("Verification code").fill(extractCode(codeMail.text));
  await fill.getByRole("button", { name: "Continue" }).click();
  await fill.getByLabel("Company *").fill("ACME Ltd");
  await fill.getByLabel("Large").check();
  await fill.locator('input[type="file"]').setInputFiles({ name: file, mimeType: "text/plain", buffer: content });
  await expect(fill.getByRole("listitem").filter({ hasText: file })).toBeVisible({ timeout: 60_000 });
  await fill.getByRole("button", { name: "Send", exact: true }).click();
  await expect(fill.getByText("Thank you, your answers were received.")).toBeVisible();

  // 3. results: summary, the answers, and the attachment once the scan finished (this page does not refresh itself)
  const detail = owner.page.getByRole("region", { name: "Response" });
  await expect(async () => {
    await owner.page.goto(detailUrl);
    await owner.page.getByRole("button", { name: "View" }).click();
    await expect(detail.getByText("No virus found")).toBeVisible({ timeout: 3000 });
  }, "ClamAV did not report the attachment clean within 5 minutes").toPass({ timeout: 5 * 60_000, intervals: [2000] });
  await expect(owner.page.getByText("Large: 1")).toBeVisible();
  await expect(detail.getByText("ACME Ltd")).toBeVisible();
  const dl = owner.page.waitForEvent("download");
  await detail.getByRole("link", { name: "Download" }).click();
  const path = testInfo.outputPath(file);
  await (await dl).saveAs(path);
  expect(readFileSync(path).equals(content)).toBe(true);

  // 4. the attachment is in My files only after "Save to my files"
  await owner.page.goto("/files");
  await expect(owner.page.locator('input[type="file"]')).toBeAttached();
  await expect(owner.page.getByRole("row").filter({ hasText: file })).toHaveCount(0);
  await owner.page.goto(detailUrl);
  await owner.page.getByRole("button", { name: "View" }).click();
  await detail.getByRole("button", { name: "Save to my files" }).click();
  await expect(detail.getByText("In my files")).toBeVisible();
  await owner.page.goto("/files");
  await expect(owner.page.getByRole("row").filter({ hasText: file })).toBeVisible();

  // 5. one response per listed person: signing in again shows it was already answered
  await fill.goto(link);
  await fill.getByLabel("Your email").fill(respondent);
  const beforeSecond = new Date(Date.now() + 5000); // waitForMail allows 5 s of clock skew: do not match the first code
  await fill.waitForTimeout(6000);
  await fill.getByRole("button", { name: "Send code" }).click();
  const second = await waitForMail(respondent, { since: beforeSecond, subject: /verification code|驗證碼/ });
  await fill.getByLabel("Verification code").fill(extractCode(second.text));
  await fill.getByRole("button", { name: "Continue" }).click();
  await expect(fill.getByText("You have already answered this form.")).toBeVisible();
});

test("public form: hostile answers stay text, CSV cells are defused, closing stops the link", async ({ staff, newContext }, testInfo) => {
  test.setTimeout(3 * 60_000);
  const owner = await staff("pollster");
  await owner.page.goto("/forms/new");
  await owner.page.getByLabel("Title", { exact: true }).fill(`Open poll ${testInfo.testId}`);
  await owner.page.getByLabel("Anyone with the link").check();
  await question(owner.page, 0, "Short text", "Name");
  await question(owner.page, 1, "Long text", "Comment");
  await owner.page.getByRole("button", { name: "Create form" }).click();
  await expect(owner.page).toHaveURL(/\/forms\/[0-9a-f-]{36}$/);
  const link = new URL(await owner.page.getByLabel("Form link").inputValue()).pathname;

  const formula = '=HYPERLINK("https://evil.test","x")';
  const html = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>';
  const visitor = await (await newContext()).newPage();
  await visitor.goto(link);
  await visitor.getByLabel("Name").fill(formula);
  await visitor.getByLabel("Comment").fill(html);
  await visitor.getByRole("button", { name: "Send", exact: true }).click();
  await expect(visitor.getByText("Thank you, your answers were received.")).toBeVisible();

  await owner.page.reload();
  await owner.page.getByRole("button", { name: "View" }).click();
  await expect(owner.page.getByRole("region", { name: "Response" }).getByText(html)).toBeVisible();
  expect(await owner.page.evaluate(() => (window as unknown as { pwned?: number }).pwned)).toBeUndefined();

  const dl = owner.page.waitForEvent("download");
  await owner.page.getByRole("link", { name: "Export CSV" }).click();
  const path = testInfo.outputPath("export.csv");
  await (await dl).saveAs(path);
  const csv = readFileSync(path, "utf8");
  expect(csv).toContain(`'=HYPERLINK(`);
  expect(csv).not.toMatch(/(^|,)"?=HYPERLINK/m);

  await owner.page.getByRole("button", { name: "Close form" }).click();
  await expect(owner.page.getByText("The form is closed")).toBeVisible();
  await visitor.goto(link);
  await expect(visitor.getByText("This form is closed")).toBeVisible();
});

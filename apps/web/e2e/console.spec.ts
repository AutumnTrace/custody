import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { attack, logins, openTab, postSignIns, signInAs, uniqueEmail } from './stack.ts';

const row = (page: Page, id: string) => page.locator(`tr[data-event="${id}"]`);

test('a wrong password is refused without saying which part was wrong', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Email').fill(logins()[0]!.email);
  await page.getByLabel('Password').fill('not-the-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('alert')).toHaveText('Wrong email or password.');
});

test('each role sees only its sections', async ({ page }) => {
  const expected: Record<string, string[]> = {
    analyst: ['Overview', 'Events', 'Detections', 'Quarantine'],
    investigator: ['Overview', 'Events', 'Detections', 'Quarantine', 'Audit'],
    'privacy-officer': ['Overview', 'Events', 'Detections', 'Audit'],
  };
  for (const [role, tabs] of Object.entries(expected)) {
    await signInAs(page, role);
    await expect(page.getByRole('navigation', { name: 'Sections' }).getByRole('link')).toHaveText(tabs);
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
  }
});

test('a sign-in shows up live, with its personal fields sealed', async ({ page }) => {
  await signInAs(page, 'analyst');
  await openTab(page, 'Events');
  await expect(page.locator('.live-state')).toHaveText('live');
  const [id] = await postSignIns('northwind', uniqueEmail('live'));
  await expect(row(page, id!)).toBeVisible();
  await expect(row(page, id!)).toContainText('sealed · email, IP, user agent');
  await expect(row(page, id!).getByRole('button', { name: /Reveal/ })).toHaveCount(0);
  await expect(page.getByText('playwright')).toHaveCount(0);
});

test('an investigator reveals with a reason, and the reveal is audited', async ({ page }) => {
  const email = uniqueEmail('reveal');
  const [id] = await postSignIns('northwind', email);
  await signInAs(page, 'investigator');
  await openTab(page, 'Events');
  await row(page, id!).getByRole('button', { name: /Reveal/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Reveal personal fields' });
  const submit = dialog.getByRole('button', { name: 'Reveal' });
  await expect(submit).toBeDisabled();
  await dialog.getByLabel(/Reason/).fill('E2E-17 account takeover check');
  await submit.click();
  await expect(dialog.locator('[data-pii="email"]')).toHaveText(email);
  await expect(dialog.locator('[data-pii="ip"]')).toHaveText('198.51.100.42');
  const auditId = (await dialog.locator('.notice .mono').textContent())!;
  await dialog.getByRole('button', { name: 'Close' }).click();

  await openTab(page, 'Audit');
  await expect(page.locator(`tr[data-audit="${auditId}"]`)).toContainText('E2E-17 account takeover check');
});

test('after a privacy officer erases a subject, nobody can open its events', async ({ page, browser }) => {
  const [id] = await postSignIns('northwind', uniqueEmail('erase'));
  await signInAs(page, 'privacy-officer');
  await openTab(page, 'Events');
  await expect(row(page, id!)).toBeVisible();
  await expect(row(page, id!).getByRole('button', { name: /Reveal/ })).toHaveCount(0);
  await row(page, id!).getByRole('button', { name: /Erase subject/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Erase subject' });
  await dialog.getByLabel(/ticket/i).fill('DSR-E2E');
  await dialog.getByRole('button', { name: 'Erase for good' }).click();
  await expect(row(page, id!)).toContainText('erased');

  const other = await browser.newPage();
  await signInAs(other, 'investigator');
  await openTab(other, 'Events');
  await expect(row(other, id!)).toContainText('erased');
  await expect(row(other, id!).getByRole('button', { name: /Reveal/ })).toBeDisabled();
  await other.close();
});

test("one tenant never sees another tenant's sign-ins", async ({ page }) => {
  const [id] = await postSignIns('northwind', uniqueEmail('isolation'));
  await signInAs(page, 'analyst');
  await openTab(page, 'Events');
  await expect(row(page, id!)).toBeVisible();
  await page.getByRole('button', { name: 'Sign out' }).click();

  await signInAs(page, 'investigator', 'contoso');
  await expect(page.locator('.tenant')).toContainText('contoso');
  await openTab(page, 'Events');
  await page.waitForTimeout(1500);
  await expect(row(page, id!)).toHaveCount(0);
});

test('five failed sign-ins for one account raise brute force', async ({ page }) => {
  const ids = await postSignIns('northwind', uniqueEmail('brute'), 5);
  await signInAs(page, 'analyst');
  await openTab(page, 'Events');
  const subject = await row(page, ids[0]!).getAttribute('data-subject');
  await openTab(page, 'Detections');
  await expect(page.locator(`tr[data-rule="brute-force"][data-subject="${subject}"]`)).toContainText('5 failed sign-ins');
});

test('the overview shows who owns each of the 12 partitions', async ({ page }) => {
  await signInAs(page, 'analyst');
  const strip = page.getByRole('list', { name: 'Partitions of signin.events' });
  await expect(strip.getByRole('listitem')).toHaveCount(12);
  await expect(strip.locator('li[data-owner^="detector-"]')).toHaveCount(12);
});

test('a record tampered with in transit lands in quarantine', async ({ page }) => {
  await signInAs(page, 'analyst');
  await openTab(page, 'Quarantine');
  await page.getByRole('button', { name: /^bad-signature/ }).click();
  const before = await page.locator('tr[data-reason="bad-signature"]').count();
  attack('tamper');
  await expect(page.locator('tr[data-reason="bad-signature"]')).toHaveCount(before + 1);
  await expect(page.locator('tr[data-reason="bad-signature"]').first()).toContainText('ingest');
});

for (const tab of ['Overview', 'Events', 'Quarantine', 'Detections']) {
  test(`${tab} has no serious accessibility violations`, async ({ page }) => {
    await postSignIns('northwind', uniqueEmail('axe'));
    await signInAs(page, 'investigator');
    await openTab(page, tab);
    await page.waitForTimeout(500);
    const results = await new AxeBuilder({ page }).analyze();
    const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
    expect(serious.map((v) => `${v.id}: ${v.nodes.length} nodes`)).toEqual([]);
  });
}

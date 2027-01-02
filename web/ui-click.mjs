// Click the stale/duplicate scope-proposal Approve button and capture what the UI does.
import {chromium} from '@playwright/test';
import {existsSync, readFileSync} from 'node:fs';
import {homedir} from 'node:os';

const EID = readFileSync('/tmp/current-engagement.txt', 'utf8').split('\n')[0];
const BASE = 'http://localhost:8787';
const CACHED_CHROME = `${homedir()}/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`;
const opts = {headless: false, slowMo: 60};
if (existsSync(CACHED_CHROME)) opts.executablePath = CACHED_CHROME;
const browser = await chromium.launch(opts);
const page = await (await browser.newContext({viewport: {width: 1440, height: 1200}})).newPage();

const net = [];
page.on('response', (r) => {
  if (r.url().includes('/api/')) net.push(`${r.status()} ${r.request().method()} ${r.url().replace(BASE, '')}`);
});
page.on('console', (m) => { if (m.type() === 'error') console.log('console error:', m.text().slice(0, 200)); });

await page.goto(`${BASE}/en/?engagement_id=${EID}`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(4000);

const buttons = page.getByRole('button', {name: /approve/i});
const n = await buttons.count();
console.log('approve buttons:', n);
// pick the scope proposal card (has "Attestation" text in the card)
let target = -1;
for (let i = 0; i < n; i++) {
  const card = buttons.nth(i).locator('xpath=ancestor::*[contains(@class,"border")][1]');
  const text = ((await card.innerText().catch(() => '')) || '');
  if (/Attestation/i.test(text)) { target = i; break; }
}
console.log('scope-proposal approve button index:', target);
if (target >= 0) {
  // a confirm reason textarea may be required
  const card = buttons.nth(target).locator('xpath=ancestor::*[contains(@class,"border")][1]');
  const textareas = await card.locator('textarea').count();
  console.log('textareas in card:', textareas);
  if (textareas > 0) {
    await card.locator('textarea').first().fill('Operator approves the scope rule for http://172.31.240.10:3000');
  }
  net.length = 0;
  await buttons.nth(target).click();
  await page.waitForTimeout(3000);
  const after = (await page.locator('body').innerText()).replace(/\s+/g, ' ');
  console.log('\nnetwork after click:\n ' + net.slice(0, 12).join('\n '));
  const errish = after.match(/[^.]*(conflict|error|failed|invalid)[^.]*/gi) || [];
  console.log('\nUI snippets mentioning conflict/error:', errish.slice(0, 5));
  console.log('\napprove buttons after:', await page.getByRole('button', {name: /approve/i}).count());
  await page.screenshot({path: '/tmp/ui-scope-approve-click.png', fullPage: true});
}
await browser.close();

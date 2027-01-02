// Dump every Approve button + its surrounding card text on the live workflow page.
import {chromium} from '@playwright/test';
import {existsSync, readFileSync} from 'node:fs';
import {homedir} from 'node:os';

const EID = readFileSync('/tmp/current-engagement.txt', 'utf8').split('\n')[0];
const BASE = 'http://localhost:8787';
const CACHED_CHROME = `${homedir()}/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`;
const opts = {headless: false, slowMo: 40};
if (existsSync(CACHED_CHROME)) opts.executablePath = CACHED_CHROME;
const browser = await chromium.launch(opts);
const page = await (await browser.newContext({viewport: {width: 1440, height: 1200}})).newPage();
await page.goto(`${BASE}/en/?engagement_id=${EID}`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(4000);

const buttons = page.getByRole('button', {name: /approve/i});
const n = await buttons.count();
console.log('approve buttons:', n);
for (let i = 0; i < n; i++) {
  const b = buttons.nth(i);
  const disabled = await b.isDisabled();
  const card = b.locator('xpath=ancestor::*[contains(@class,"border")][1]');
  const text = ((await card.innerText().catch(() => '')) || '').replace(/\s+/g, ' ').slice(0, 400);
  console.log(`\n#${i} disabled=${disabled}\n   card: ${text}`);
}
await page.screenshot({path: '/tmp/ui-approve-buttons.png', fullPage: true});
await browser.close();

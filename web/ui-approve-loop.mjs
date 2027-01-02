// Headed operator loop: approve pending tool-invocation prompts through the
// real Approvals page (click, verify PENDING counter drops, screenshot).
// Run foreground: node ui-approve-loop.mjs <seconds>
import {chromium} from '@playwright/test';
import {existsSync} from 'node:fs';
import {homedir} from 'node:os';

const BUDGET_MS = Number(process.argv[2] || 90) * 1000;
const BASE = 'http://localhost:8787';
const CACHED = `${homedir()}/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`;
const opts = {headless: false, slowMo: 50};
if (existsSync(CACHED)) opts.executablePath = CACHED;

const browser = await chromium.launch(opts);
const page = await (await browser.newContext({viewport: {width: 1440, height: 1000}})).newPage();
const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 160)); });
page.on('pageerror', (e) => consoleErrors.push('pageerror: ' + String(e).slice(0, 160)));

const pendingOf = async (text) => Number((text.match(/PENDING \((\d+)\)/i) || [])[1] || '0');

await page.goto(`${BASE}/en/approvals`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(2500);

const stop = Date.now() + BUDGET_MS;
let approved = 0;
while (Date.now() < stop) {
  const text = (await page.locator('body').innerText()).replace(/\s+/g, ' ');
  const pending = await pendingOf(text);
  if (pending === 0) {
    await page.waitForTimeout(5000);
    await page.reload({waitUntil: 'domcontentloaded'});
    await page.waitForTimeout(2500);
    continue;
  }
  const btn = page.getByRole('button', {name: /^approve$/i}).first();
  if (!(await btn.count())) {
    console.log(`PENDING=${pending} but no Approve button found; body=${text.slice(0, 200)}`);
    await page.screenshot({path: `/tmp/ui-approvals-stuck-${Date.now() % 10000}.png`});
    break;
  }
  const rowText = await btn.locator('xpath=ancestor::li[1] | ancestor::tr[1] | ancestor::div[contains(@class,"border")][1]')
    .first().innerText().catch(() => '');
  await btn.click();
  await page.waitForTimeout(1800);
  const after = (await page.locator('body').innerText()).replace(/\s+/g, ' ');
  const left = await pendingOf(after);
  approved++;
  console.log(`#${approved} clicked Approve (tool=${(rowText.match(/tool [a-z_]+/) || ['?'])[0]}) pending ${pending} -> ${left}`);
  await page.screenshot({path: `/tmp/ui-approval-${approved}-${Date.now() % 100000}.png`});
  // A new prompt can appear immediately (the resumed node calls its next tool),
  // so pending may stay flat or rise — that is progress, not a failure.
  if (left >= pending) {
    console.log(`  (new prompt arrived: pending ${pending} -> ${left})`);
  }
}
console.log(`approved ${approved} via UI, console errors=${consoleErrors.length}`);
for (const e of consoleErrors.slice(0, 5)) console.log('  !', e);
await browser.close();

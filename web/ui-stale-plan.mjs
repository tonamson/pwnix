// Headed UI check for the stale-plan gate (bug fixed this round): a plan whose
// brief_id is not the latest approved brief must show a DISABLED Approve button
// plus the needsCurrentBriefPlan hint instead of a button that 409s.
//
// The real campaign API is used for everything; only the campaign-detail
// response is rewritten in-flight to put the engagement in the stale-plan
// shape (latest_plan.brief_id != latest_brief.id, state planned).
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
const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 200)); });
page.on('pageerror', (e) => consoleErrors.push('pageerror: ' + String(e).slice(0, 200)));
page.on('response', (r) => { if (r.status() >= 400) console.log(`   [net ${r.status()}] ${r.request().method()} ${r.url().replace(BASE, '')}`); });

let patched = false;
await page.route(`**/api/v1/campaigns/${EID}`, async (route) => {
  const resp = await route.fetch();
  const json = await resp.json();
  if (json && json.latest_plan && json.latest_brief) {
    json.latest_plan = {...json.latest_plan, brief_id: 'stale-brief-0000', status: 'proposed', run_id: ''};
    json.latest_brief = {...json.latest_brief, status: 'approved'};
    json.state = 'planned';
    json.engagement_status = 'active';
    patched = true;
    console.log('patched campaign detail: latest_plan.brief_id=stale-brief-0000 status=proposed state=planned');
  }
  await route.fulfill({response: resp, json});
});

await page.goto(`${BASE}/en/?engagement_id=${EID}`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(4500);

const text = (await page.locator('body').innerText()).replace(/\s+/g, ' ');

// find the plan confirm block and its Approve button
const planBlock = page.locator('[data-testid="campaign-plan-confirm"]');
const planBlockCount = await planBlock.count();
console.log('patched=', patched, 'planConfirmBlocks=', planBlockCount);

let ok = true;
function report(cond, msg) {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`);
  if (!cond) ok = false;
}

report(planBlockCount > 0, 'plan confirm block rendered for the stale plan');
if (planBlockCount > 0) {
  const block = planBlock.first();
  const blockText = (await block.innerText()).replace(/\s+/g, ' ');
  console.log('plan block text:', blockText.slice(0, 300));
  const approve = block.getByRole('button', {name: /^Approve$/i});
  const disabled = await approve.isDisabled();
  report(disabled, `Approve button disabled (disabled=${disabled})`);
  report(/older brief/i.test(blockText), 'needsCurrentBriefPlan hint rendered in the plan card');
  await page.screenshot({path: '/tmp/ui-stale-plan.png', fullPage: false});
  console.log('   [shot] /tmp/ui-stale-plan.png url=' + page.url());
}

report(consoleErrors.length === 0, `no console errors (got ${consoleErrors.length})`);
for (const e of consoleErrors.slice(0, 5)) console.log('   !', e);
await browser.close();
process.exit(ok ? 0 : 1);

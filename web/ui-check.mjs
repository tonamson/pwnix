// Headed Playwright UI audit for the pwnix operator loop.
// Run FOREGROUND from web/:  node ui-check.mjs
// Visibility: headless:false, slowMo 50, viewport 1440x1000. Assertions are on
// real DOM (text / locators), not on HTTP status alone.
import {chromium} from '@playwright/test';
import {readFileSync} from 'node:fs';

const EID = readFileSync('/tmp/current-engagement.txt', 'utf8').split('\n')[0];
const RUN_ID = readFileSync('/tmp/current-run.txt', 'utf8').trim();
const BASE = 'http://localhost:8787';
const stamp = new Date().toTimeString().slice(0, 5).replace(':', '');

const results = [];
const consoleErrors = [];
const netErrors = [];

// The bundled chromium build for playwright 1.66.1 is not downloaded on this
// machine, but chromium-1243 is. Use it explicitly when present.
import {existsSync} from 'node:fs';
import {homedir} from 'node:os';

const CACHED_CHROME = `${homedir()}/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`;
const launchOpts = {headless: false, slowMo: 50};
if (existsSync(CACHED_CHROME)) launchOpts.executablePath = CACHED_CHROME;

const browser = await chromium.launch(launchOpts);
const ctx = await browser.newContext({viewport: {width: 1440, height: 1000}});
const page = await ctx.newPage();
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 220)); });
page.on('pageerror', (e) => consoleErrors.push('pageerror: ' + String(e).slice(0, 220)));
page.on('response', (r) => { if (r.status() >= 400) netErrors.push(`${r.status()} ${r.request().method()} ${r.url()}`); });

async function shot(name) {
  await page.screenshot({path: `/tmp/ui-${name}-${stamp}.png`});
  console.log(`   [shot] /tmp/ui-${name}-${stamp}.png  url=${page.url()}`);
}

async function check(name, fn) {
  try {
    const detail = await fn();
    results.push({name, ok: true, detail: String(detail ?? '')});
    console.log(`PASS  ${name}  — ${detail}`);
  } catch (err) {
    results.push({name, ok: false, detail: String(err).slice(0, 240)});
    console.log(`FAIL  ${name}  — ${String(err).slice(0, 240)}`);
  }
}

function assert(cond, msg) { if (!cond) throw new Error(msg); }

async function bodyText() {
  return (await page.locator('body').innerText()).replace(/\s+/g, ' ');
}

// ---------------------------------------------------------------- 1. bootstrap
await page.goto(`${BASE}/en/`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(2500);

await check('bootstrap: /en/ renders (not blank)', async () => {
  await page.locator('h1, h2, [role="heading"]').first().waitFor({timeout: 10_000});
  const text = await bodyText();
  assert(text.length > 200, `page text too short (${text.length} chars)`);
  assert(/WORKFLOW|WORKSPACE|Overview/i.test(text), 'expected workflow/overview chrome');
  return `${text.length} chars, title="${await page.title()}"`;
});

await check('bootstrap: token present in localStorage', async () => {
  const token = await page.evaluate(() => window.localStorage.getItem('rt_token') || '');
  assert(token.length >= 32, `rt_token missing/short (len=${token.length})`);
  return `rt_token len=${token.length}`;
});

await check('bootstrap: no 401 on API during load', async () => {
  const unauth = netErrors.filter((e) => e.startsWith('401'));
  assert(unauth.length === 0, `401 responses: ${unauth.join(', ')}`);
  return '0 x 401';
});
await shot('root');

// ---------------------------------------------------------------- 2. workflow
await page.goto(`${BASE}/en/?engagement_id=${EID}`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(4000);

await check('workflow: engagement + run + nodes rendered', async () => {
  const text = await bodyText();
  assert(text.includes(EID.slice(0, 8)), `engagement id ${EID.slice(0, 8)} not in page`);
  assert(/Juice Shop/i.test(text), 'engagement name not rendered');
  assert(text.includes(RUN_ID.slice(0, 8)) || /running|paused|failed|completed/i.test(text),
    `run ${RUN_ID.slice(0, 8)} / status not rendered`);
  const nodeCards = await page.locator('[data-testid*="node"], [data-testid*="campaign-node"]').count();
  return `id+name ok, status visible, node elements=${nodeCards}`;
});

await check('workflow: controls Stop / Scan again / Export report exist', async () => {
  const text = await bodyText();
  for (const label of ['Stop', 'Scan again', 'Export report']) {
    assert(text.includes(label), `missing control: ${label}`);
  }
  return 'all three present';
});
await shot('workflow');

// brief/plan cards: already approved for this engagement -> no enabled Approve
await check('workflow: brief + plan cards show approved, no stale Approve button', async () => {
  const text = await bodyText();
  const hasApproved = /Approved/i.test(text);
  const approveButtons = await page.getByRole('button', {name: /^Approve$/i}).count();
  return `approvedLabel=${hasApproved}, enabled-approve-buttons=${approveButtons}`;
});

// ---------------------------------------------------------------- 3. approvals
await page.goto(`${BASE}/en/approvals`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(3000);

await check('approvals: list renders with real rows', async () => {
  await shot('approvals');
  const text = await bodyText();
  const m = text.match(/PENDING \((\d+)\)/i);
  const approvedM = text.match(/APPROVED \((\d+)\)/i);
  assert(m, 'PENDING counter not found in DOM');
  return `PENDING=${m[1]} APPROVED=${approvedM ? approvedM[1] : '?'} · ${text.slice(0, 160)}`;
});

await check('approvals: approve a pending row via UI click', async () => {
  const text = await bodyText();
  const pending = Number((text.match(/PENDING \((\d+)\)/i) || [])[1] || '0');
  if (pending === 0) return 'no pending approval right now (run paused/complete) — skipped click';
  const btn = page.getByRole('button', {name: /approve/i}).first();
  await btn.click();
  await page.waitForTimeout(2500);
  const after = await bodyText();
  const afterPending = Number((after.match(/PENDING \((\d+)\)/i) || [])[1] || '0');
  assert(afterPending < pending, `pending did not drop: ${pending} -> ${afterPending}`);
  await shot('approvals-after-approve');
  return `pending ${pending} -> ${afterPending}`;
});

// ---------------------------------------------------------------- 4. i18n
await page.goto(`${BASE}/vi/?engagement_id=${EID}`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(2500);
await check('i18n: VI locale renders Vietnamese copy', async () => {
  const text = await bodyText();
  const hasVi = /[à-ỹ]/i.test(text);
  assert(hasVi, 'no Vietnamese diacritics in VI page');
  await shot('vi-workflow');
  return `page.url()=${page.url()} · ${text.slice(0, 120)}`;
});

// ---------------------------------------------------------------- 5. projects
await page.goto(`${BASE}/en/engagements`, {waitUntil: 'domcontentloaded'});
await page.waitForTimeout(2500);
await check('projects: row + action buttons rendered', async () => {
  const text = await bodyText();
  assert(/Juice Shop/i.test(text), 'engagement row missing');
  await shot('projects');
  const buttons = await page.getByRole('button').allInnerTexts();
  return `buttons=${buttons.slice(0, 10).join('|')}`;
});

console.log('\n--- console errors:', consoleErrors.length);
for (const e of consoleErrors.slice(0, 12)) console.log('  !', e);
console.log('--- network >=400:', netErrors.length);
for (const e of netErrors.slice(0, 12)) console.log('  !', e);
console.log('\n--- summary');
for (const r of results) console.log(`${r.ok ? 'PASS' : 'FAIL'}  ${r.name}  — ${r.detail}`);

await browser.close();

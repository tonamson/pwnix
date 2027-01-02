// Locate the React #418 hydration mismatch: log page url + the DOM node text around it.
import {chromium} from '@playwright/test';
import {existsSync, readFileSync} from 'node:fs';
import {homedir} from 'node:os';

const EID = readFileSync('/tmp/current-engagement.txt', 'utf8').split('\n')[0];
const BASE = 'http://localhost:8787';
const CACHED = `${homedir()}/Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`;
const opts = {headless: false, slowMo: 30};
if (existsSync(CACHED)) opts.executablePath = CACHED;
const browser = await chromium.launch(opts);
const page = await (await browser.newContext({viewport: {width: 1440, height: 1000}})).newPage();

let url = '';
page.on('console', (m) => {
  if (m.type() === 'error') console.log(`[console@${url}] ${m.text().slice(0, 300)}`);
});
page.on('pageerror', (e) => console.log(`[pageerror@${url}] ${String(e).slice(0, 400)}`));

for (const path of ['/en/approvals', '/en/approvals', `/en/?engagement_id=${EID}`, '/en/engagements', '/en/']) {
  url = path;
  await page.goto(`${BASE}${path}`, {waitUntil: 'domcontentloaded'});
  await page.waitForTimeout(2500);
  console.log(`done ${path} title=${await page.title()}`);
}
await browser.close();

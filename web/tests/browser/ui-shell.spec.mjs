import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const ENABLED = process.env.PWNIX_UI_SHELL_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';

if (!ENABLED) {
  console.log('SKIP: PWNIX_UI_SHELL_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; UI shell browser checks skipped.');
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

let server;
let baseURL = '';

function isFile(candidate) {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function resolveStaticFile(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\0')) return null;
  const segments = decoded.split('/').filter(Boolean);
  if (segments.some((segment) => segment === '..' || segment === '.')) return null;
  const rel = segments.join('/');
  const candidates = [];
  if (rel === '') candidates.push(join(OUT_DIR, 'index.html'));
  else {
    candidates.push(join(OUT_DIR, rel));
    if (!rel.endsWith('.html')) candidates.push(join(OUT_DIR, `${rel}.html`));
    candidates.push(join(OUT_DIR, rel, 'index.html'));
  }
  for (const candidate of candidates) {
    const normalized = normalize(candidate);
    if (!normalized.startsWith(OUT_DIR)) continue;
    if (isFile(normalized)) return normalized;
  }
  return null;
}

function mockBody(method, pathname) {
  if (pathname === '/api/v1/readyz' || pathname === '/api/v1/health') return {status: 'ok'};
  if (pathname === '/api/v1/version') return {version: 'test', commit: 'test', date: '2026-12-27T00:00:00Z'};
  if (method !== 'GET') return {ok: true};
  return {data: [], total: 0, limit: 20, offset: 0};
}

test.describe('UI shell navigation and settings', () => {
  test.skip(!ENABLED, 'PWNIX_UI_SHELL_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');

  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'engagements.html'))) {
      throw new Error(`Static export not found at ${OUT_DIR}; run npm run build first.`);
    }
    if (SCREEN_DIR) mkdirSync(SCREEN_DIR, {recursive: true});
    server = createServer((req, res) => {
      try {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (url.pathname === '/favicon.ico' && !resolveStaticFile('/favicon.ico')) {
          res.statusCode = 204;
          res.end();
          return;
        }
        const file = resolveStaticFile(url.pathname);
        if (!file) {
          res.statusCode = 404;
          res.end('not found');
          return;
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', MIME[extname(file)] ?? 'application/octet-stream');
        res.end(readFileSync(file));
      } catch {
        res.statusCode = 500;
        res.end('error');
      }
    });
    await new Promise((resolvePromise, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolvePromise);
    });
    baseURL = `http://127.0.0.1:${server.address().port}`;
  });

  test.afterAll(async () => {
    if (!server) return;
    await new Promise((resolvePromise) => server.close(resolvePromise));
    server = null;
  });

  async function seed(page) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'shell-ui-token');
        window.localStorage.setItem('rt_ui_mode', 'advanced');
        window.localStorage.setItem('rt_theme', 'dark');
      } catch {
        // ignore
      }
    });
    await page.route('**/api/v1/**', async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      if (req.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      return route.fulfill({status: 200, contentType: 'application/json', body: JSON.stringify(mockBody(req.method(), url.pathname))});
    });
  }

  test('seven nav groups, active group expansion, aria-current and keyboard focus return', async ({page}) => {
    test.setTimeout(60_000);
    await seed(page);
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/findings`, {waitUntil: 'networkidle'});
    await expect(page.locator('aside a[aria-current="page"]')).toHaveCount(1);
    await expect(page.locator('aside a[aria-current="page"]')).toContainText(/Findings/i);
    const trigger = page.locator('aside button[aria-haspopup="dialog"]').first();
    await trigger.click();
    const dialog = page.locator('[role="dialog"]');
    await expect(dialog).toBeVisible();
    const groups = dialog.locator('details[data-nav-group]');
    await expect(groups).toHaveCount(7);
    // Active group is expanded automatically.
    const activeGroup = dialog.locator('details[data-nav-group="evidence"]');
    await expect(activeGroup).toHaveAttribute('open', '');
    // Clicking a nav item closes the dialog and focuses/navigates.
    await dialog.locator('a[href="/en/reports"]').click();
    await expect(page).toHaveURL(/\/en\/reports/);
    await expect(page.locator('[role="dialog"]')).toHaveCount(0);
    // Escape closes the drawer and returns focus to the trigger.
    await trigger.click();
    await expect(page.locator('[role="dialog"]')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('[role="dialog"]')).toHaveCount(0);
    await expect(trigger).toBeFocused();
    if (SCREEN_DIR) {
      await page.screenshot({path: join(SCREEN_DIR, 'en-1440-shell.png'), fullPage: false});
    }
  });

  test('settings tabs are grouped on desktop and select-driven on mobile with EN/VI active state', async ({page}) => {
    test.setTimeout(60_000);
    await seed(page);
    for (const locale of ['en', 'vi']) {
      await page.setViewportSize({width: 1440, height: 900});
      await page.goto(`${baseURL}/${locale}/settings/cloud`, {waitUntil: 'networkidle'});
      const nav = page.locator('nav[aria-label]').filter({has: page.locator('section')});
      await expect(nav.locator('section')).toHaveCount(3);
      await expect(nav.locator('a[aria-current="page"]')).toHaveCount(1);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow).toBeLessThanOrEqual(1);
      await page.setViewportSize({width: 390, height: 844});
      await page.goto(`${baseURL}/${locale}/settings/cloud`, {waitUntil: 'networkidle'});
      const select = page.locator('#settings-section-select');
      await expect(select).toBeVisible();
      await expect(select).toHaveValue('cloud');
      const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(mobileOverflow).toBeLessThanOrEqual(1);
      if (SCREEN_DIR) {
        await page.screenshot({path: join(SCREEN_DIR, `${locale}-390-settings.png`), fullPage: false});
      }
    }
  });

  test('mobile navigation drawer opens, shows active item and does not overflow', async ({page}) => {
    test.setTimeout(60_000);
    await seed(page);
    await page.setViewportSize({width: 390, height: 844});
    await page.goto(`${baseURL}/en/approvals`, {waitUntil: 'networkidle'});
    const menu = page.locator('header button[aria-haspopup="dialog"]');
    await expect(menu).toBeVisible();
    await menu.click();
    const dialog = page.locator('[role="dialog"]');
    await expect(dialog).toBeVisible();
    await expect(dialog.locator('a[aria-current="page"]')).toContainText(/Approvals/i);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);
    if (SCREEN_DIR) {
      await page.screenshot({path: join(SCREEN_DIR, 'en-390-drawer.png'), fullPage: false});
    }
  });
});

import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const MESSAGES_DIR = existsSync(resolve(process.cwd(), 'messages', 'en.json'))
  ? resolve(process.cwd(), 'messages')
  : resolve(process.cwd(), 'web', 'messages');
const EN = JSON.parse(readFileSync(join(MESSAGES_DIR, 'en.json'), 'utf8'));
const VI = JSON.parse(readFileSync(join(MESSAGES_DIR, 'vi.json'), 'utf8'));
const ENABLED = process.env.PWNIX_UI_PRIMITIVES_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_PRIMITIVES_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; primitive browser checks skipped.');

const MIME = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.txt': 'text/plain'};
let server;
let baseURL = '';
function isFile(c) { try { return statSync(c).isFile(); } catch { return false; } }
function resolveStaticFile(pathname) {
  let decoded;
  try { decoded = decodeURIComponent(pathname); } catch { return null; }
  if (decoded.includes('\0')) return null;
  const segments = decoded.split('/').filter(Boolean);
  if (segments.some((s) => s === '..' || s === '.')) return null;
  const rel = segments.join('/');
  const candidates = rel === '' ? [join(OUT_DIR, 'index.html')] : [join(OUT_DIR, rel), ...(rel.endsWith('.html') ? [] : [join(OUT_DIR, `${rel}.html`)]), join(OUT_DIR, rel, 'index.html')];
  for (const c of candidates) {
    const n = normalize(c);
    if (!n.startsWith(OUT_DIR)) continue;
    if (isFile(n)) return n;
  }
  return null;
}
const NOW = '2026-12-27T00:00:00Z';
const ROUTES = [
  '/', '/approvals', '/attack-coverage', '/autonomous-apt', '/campaigns', '/campaigns/new', '/cloud',
  '/crypto', '/curator', '/cve-library', '/engagements', '/findings', '/impact', '/implants', '/logs',
  '/partner', '/playbooks', '/policy', '/providers', '/reports', '/research', '/runs', '/sessions',
  '/settings', '/settings/anonymity', '/settings/cloud', '/settings/crypto', '/settings/cve-research',
  '/settings/general', '/settings/lab', '/settings/notifications', '/settings/platforms',
  '/settings/rate-limits', '/settings/retention', '/settings/skills', '/settings/tools', '/stats',
  '/system', '/topology', '/vault',
];

async function seed(page, handler) {
  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('rt_token', 'primitives-token');
      window.localStorage.setItem('rt_ui_mode', 'advanced');
      window.localStorage.setItem('rt_theme', 'dark');
    } catch {}
  });
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    const json = (payload, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(payload)});
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/health') return json({status: 'ok'});
    if (url.pathname === '/api/v1/settings/notifications') return json({data: [], total: 0, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/settings/rate-limits') return json({updated_at: NOW, updated_by: 'operator'});
    if (url.pathname === '/api/v1/stats/usage') return json({group_by: 'agent_role', data: [{agent_role: 'recon', requests: 1, estimated_requests: 0, input_tokens: 10, output_tokens: 5, cache_read_tokens: 0, cache_write_tokens: 0, reasoning_tokens: 0, total_tokens: 15, latency_ms: 10, avg_latency_ms: 10}], totals: {requests: 1, estimated_requests: 0, input_tokens: 10, output_tokens: 5, cache_read_tokens: 0, cache_write_tokens: 0, reasoning_tokens: 0, total_tokens: 15, latency_ms: 10, avg_latency_ms: 10}, limit: 100, offset: 0});
    if (handler) {
      const handled = await handler({method, path: url.pathname, url, json, route});
      if (handled === true) return;
    }
    return json({data: [], total: 0, limit: 20, offset: 0, items: [], runs: [], findings: [], approvals: [], evidences: [], artifacts: [], files: [], entries: []});
  });
}

test.describe('Tactical Telemetry primitives', () => {
  test.skip(!ENABLED, 'PWNIX_UI_PRIMITIVES_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'settings', 'general.html'))) throw new Error('run npm run build first');
    if (SCREEN_DIR) mkdirSync(SCREEN_DIR, {recursive: true});
    server = createServer((req, res) => {
      try {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (url.pathname === '/favicon.ico' && !resolveStaticFile('/favicon.ico')) { res.statusCode = 204; res.end(); return; }
        const file = resolveStaticFile(url.pathname);
        if (!file) { res.statusCode = 404; res.end('not found'); return; }
        res.statusCode = 200; res.setHeader('Content-Type', MIME[extname(file)] ?? 'application/octet-stream'); res.end(readFileSync(file));
      } catch { res.statusCode = 500; res.end('error'); }
    });
    await new Promise((resolvePromise, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolvePromise); });
    baseURL = `http://127.0.0.1:${server.address().port}`;
  });
  test.afterAll(async () => {
    if (!server) return;
    await new Promise((resolvePromise) => server.close(resolvePromise));
    server = null;
  });

  test('dark and light Tactical Telemetry tokens apply square borders, mono headings and no shadows', async ({page}) => {
    await seed(page);
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/settings/general`, {waitUntil: 'networkidle'});
    const dark = await page.evaluate(() => {
      const body = getComputedStyle(document.body);
      const h1 = getComputedStyle(document.querySelector('h1'));
      const card = document.querySelector('main div.border');
      const cardStyle = card ? getComputedStyle(card) : null;
      return {
        bg: body.backgroundColor,
        color: body.color,
        h1Family: h1.fontFamily,
        h1Transform: h1.textTransform,
        cardRadius: cardStyle?.borderRadius ?? '0px',
        cardShadow: cardStyle?.boxShadow ?? 'none',
      };
    });
    expect(dark.bg).toBe('rgb(10, 10, 10)');
    expect(dark.color).toBe('rgb(234, 234, 234)');
    expect(dark.h1Family).toContain('IBM Plex Mono');
    expect(dark.h1Transform).toBe('uppercase');
    expect(dark.cardRadius).toBe('0px');
    expect(dark.cardShadow).toBe('none');
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-settings-general-dark.png'), fullPage: false});

    await page.evaluate(() => {
      window.localStorage.setItem('rt_theme', 'light');
      document.documentElement.setAttribute('data-theme', 'light');
    });
    const lightBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(lightBg).toBe('rgb(244, 244, 240)');
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-settings-general-light.png'), fullPage: false});

    await page.evaluate(() => {
      window.localStorage.setItem('rt_theme', 'dark');
      document.documentElement.setAttribute('data-theme', 'dark');
    });
    await page.setViewportSize({width: 390, height: 844});
    await page.goto(`${baseURL}/vi/settings/general`, {waitUntil: 'networkidle'});
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'vi-390-settings-general-dark.png'), fullPage: false});
  });

  test('modal traps focus, Escape returns focus and form errors link to controls', async ({page}) => {
    await seed(page);
    await page.goto(`${baseURL}/en/settings/notifications`, {waitUntil: 'networkidle'});
    const add = page.getByRole('button', {name: EN.Notifications.addChannel, exact: true}).first();
    await add.focus();
    await add.click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect.poll(() => page.evaluate(() => Boolean(document.activeElement && document.activeElement.closest('[role="dialog"]')))).toBe(true);
    for (let i = 0; i < 6; i += 1) {
      await page.keyboard.press('Tab');
      expect(await page.evaluate(() => Boolean(document.activeElement && document.activeElement.closest('[role="dialog"]')))).toBe(true);
    }
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect.poll(() => page.evaluate(() => document.activeElement?.textContent?.includes('Add channel') ?? false)).toBe(true);

    await add.click();
    const dialog2 = page.getByRole('dialog');
    await dialog2.getByLabel(EN.Notifications.name).fill('Alerts');
    await page.getByRole('button', {name: EN.Notifications.create, exact: true}).click();
    const tokenInput = dialog2.getByLabel(EN.Notifications.tokenLabel);
    await expect(tokenInput).toHaveAttribute('aria-invalid', 'true');
    const describedBy = await tokenInput.getAttribute('aria-describedby');
    expect(describedBy).toContain('bot_token-error');
    await expect(dialog2.locator('#\\:r0\\:-bot_token-error, [id$="bot_token-error"]')).toContainText(/required/i);
  });

  test('table captions, reduced motion and every route inherit the new harness', async ({page}) => {
    test.setTimeout(120_000);
    await seed(page);
    await page.goto(`${baseURL}/en/stats`, {waitUntil: 'networkidle'});
    await expect(page.locator('table caption')).toBeVisible();
    await expect(page.locator('table caption')).not.toHaveText('');
    await page.emulateMedia({reducedMotion: 'reduce'});
    const overlayDisplay = await page.evaluate(() => getComputedStyle(document.body, '::after').display);
    expect(overlayDisplay).toBe('none');
    await expect(page.locator('h1')).toHaveCSS('text-transform', 'uppercase');

    await page.setViewportSize({width: 1440, height: 900});
    for (const route of ROUTES) {
      await page.goto(`${baseURL}/en${route === '/' ? '' : route}`, {waitUntil: 'domcontentloaded'});
      const result = await page.evaluate(() => {
        const body = getComputedStyle(document.body);
        const oldClasses = [...document.querySelectorAll('[class]')].some((el) =>
          /(rounded-card|rounded-md|rounded-lg|rounded-full|shadow-sm|shadow-lg|shadow-xl)\b/.test(el.getAttribute('class') ?? ''),
        );
        const h1 = document.querySelector('#main-content h1');
        return {
          bg: body.backgroundColor,
          oldClasses,
          headingTransform: h1 ? getComputedStyle(h1).textTransform : null,
        };
      });
      expect(result.bg, `${route} background`).toBe('rgb(10, 10, 10)');
      expect(result.oldClasses, `${route} old theme classes`).toBe(false);
      if (result.headingTransform !== null) {
        expect(result.headingTransform, `${route} heading`).toBe('uppercase');
      }
      if (SCREEN_DIR && ['/', '/runs', '/approvals', '/stats', '/logs', '/providers', '/cve-library', '/curator', '/attack-coverage', '/partner', '/crypto', '/impact', '/settings/general', '/settings/rate-limits', '/settings/cve-research', '/settings/crypto'].includes(route)) {
        await page.screenshot({path: join(SCREEN_DIR, `smoke${route.replace(/\//g, '-')}-1440-dark.png`), fullPage: false});
      }
    }
  });
});

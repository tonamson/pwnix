import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const ENABLED = process.env.PWNIX_UI_A11Y_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
const AXE_INSTALLED = existsSync(join(process.cwd(), 'node_modules', '@axe-core', 'playwright')) ||
  existsSync(join(process.cwd(), '..', 'node_modules', '@axe-core', 'playwright'));
if (!AXE_INSTALLED) {
  console.log('SKIP: @axe-core/playwright is not installed (offline, pinned install not available); running scripted keyboard, label, heading, contrast and reduced-motion checks only.');
}
if (!ENABLED) console.log('SKIP: PWNIX_UI_A11Y_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; a11y browser checks skipped.');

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
const CORE_ROUTES = [
  '/en/settings/general',
  '/en/settings/rate-limits',
  '/en/settings/notifications',
  '/en/settings/retention',
  '/en/approvals',
  '/en/runs',
  '/en/findings',
  '/en/vault',
  '/en/stats',
  '/en/logs',
  '/en/providers',
  '/en/cve-library',
  '/en/curator',
  '/en/attack-coverage',
  '/en/partner',
  '/vi/settings/general',
  '/vi/approvals',
  '/vi/stats',
  '/vi/attack-coverage',
];

async function seed(page) {
  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('rt_token', 'a11y-token');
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
    if (url.pathname === '/api/v1/engagements') return json({data: [], total: 0, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/settings/rate-limits') return json({updated_at: NOW, updated_by: 'operator'});
    if (url.pathname === '/api/v1/settings/retention') return json({artifacts_orphan_days: 30, backup_keep_count: 5, backup_max_age_days: 90, logs_max_age_days: 30, kb_pending_days: 14, report_days: 90, schedule_enabled: true, updated_at: NOW, updated_by: 'operator', last_run: null});
    if (url.pathname === '/api/v1/attack-coverage/platform') return json({matrix: 'enterprise', attack_version: 'v20', tactics: [], techniques: [], sources: [], skips: []});
    if (url.pathname === '/api/v1/curator/status') return json({enabled: true, paused: false, settings: {enabled: true, interval_minutes: 360, initial_backfill_days: 30, pending_recheck_days: 30, max_items_per_run: 100, token_budget_per_run: 200000, enabled_sources: [], model_routing: {}, updated_at: NOW, updated_by: 'operator'}, last_run: null, active_run: null, paused_run: null, active_job: null, counts: {}, pending_no_poc: [], pending_no_poc_count: 0, tokens_total: 0, usage: {tokens_total: 0, last_run_tokens: 0}});
    if (url.pathname === '/api/v1/curator/runs') return json({data: [], total: 0, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/kb/search') return json({items: [], total: 0, limit: 20, offset: 0, sort: 'kev', has_more: false});
    if (url.pathname === '/api/v1/providers') return json({data: []});
    if (url.pathname === '/api/v1/logs/events') return json({data: [], verify: {ok: true}});
    return json({data: [], total: 0, limit: 20, offset: 0, items: [], runs: [], findings: [], approvals: [], evidences: [], artifacts: [], files: [], entries: []});
  });
}

test.describe('UI accessibility and content checks', () => {
  test.skip(!ENABLED, 'PWNIX_UI_A11Y_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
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

  test('axe critical and serious violations are zero on audited routes', async ({page}) => {
    test.skip(!AXE_INSTALLED, 'axe-core/playwright not installed; truthful SKIP recorded, scripted checks still run');
    // Reached only when the pinned axe package is available in this image.
    await seed(page);
    await page.goto(`${baseURL}/en/settings/general`, {waitUntil: 'networkidle'});
    const axe = await import('@axe-core/playwright');
    const results = await new axe.AxeBuilder({page}).analyze();
    const serious = results.violations.filter((v) => ['critical', 'serious'].includes(v.impact ?? ''));
    expect(serious).toEqual([]);
  });

  test('scripted a11y baseline: headings, names, labels, tabindex, contrast and keyboard', async ({page}) => {
    test.setTimeout(120_000);
    await seed(page);
    const errors = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => { if (msg.type() === 'error') errors.push(`console: ${msg.text()}`); });
    await page.setViewportSize({width: 1440, height: 900});
    for (const route of CORE_ROUTES) {
      await page.goto(`${baseURL}${route}`, {waitUntil: 'networkidle'});
      await expect(page.locator('h1').first(), `${route} heading`).toBeVisible();
      const findings = await page.evaluate(() => {
        const out = [];
        const headings = [...document.querySelectorAll('h1,h2,h3,h4,h5,h6')].map((h) => Number(h.tagName.slice(1)));
        let prev = 0;
        for (const level of headings) {
          if (prev && level > prev + 1) out.push(`heading skips ${prev}->${level}`);
          prev = level;
        }
        if (document.querySelectorAll('h1').length !== 1) out.push(`expected one h1, got ${document.querySelectorAll('h1').length}`);
        for (const el of document.querySelectorAll('button, a[href], [role="button"], [role="tab"]')) {
          const name = (el.getAttribute('aria-label') || el.getAttribute('title') || el.textContent || '').trim();
          if (!name) out.push(`unnamed control: ${el.tagName} ${el.getAttribute('data-testid') ?? ''}`);
        }
        for (const el of document.querySelectorAll('input, select, textarea')) {
          const type = (el.getAttribute('type') || '').toLowerCase();
          if (type === 'hidden') continue;
          const id = el.getAttribute('id');
          const labelled = el.getAttribute('aria-label') || el.getAttribute('aria-labelledby') ||
            (id && document.querySelector(`label[for="${CSS.escape(id)}"]`)) || el.closest('label');
          if (!labelled) out.push(`unlabelled input: ${el.tagName} id=${id ?? ''}`);
        }
        for (const img of document.querySelectorAll('img')) {
          if (!img.hasAttribute('alt')) out.push(`img missing alt: ${img.getAttribute('src')}`);
        }
        for (const el of document.querySelectorAll('[tabindex]')) {
          if (Number(el.getAttribute('tabindex')) > 0) out.push(`positive tabindex: ${el.tagName}`);
        }
        return out;
      });
      expect(findings, `${route}: ${findings.join('; ')}`).toEqual([]);
    }
    expect(errors, errors.join('\n')).toEqual([]);

    await page.goto(`${baseURL}/en/settings/general`, {waitUntil: 'networkidle'});
    await page.keyboard.press('Tab');
    const active = await page.evaluate(() => {
      const el = document.activeElement;
      return el ? {tag: el.tagName, role: el.getAttribute('role'), text: (el.getAttribute('aria-label') || el.textContent || '').trim()} : null;
    });
    expect(active?.tag).not.toBe('BODY');
    expect(active?.text?.length ?? 0).toBeGreaterThan(0);

    const contrast = await page.evaluate(() => {
      function rgb(raw) {
        const m = raw.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
        return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0, 0, 0];
      }
      function lum([r, g, b]) {
        const c = [r, g, b].map((v) => {
          const s = v / 255;
          return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
        });
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
      }
      const body = getComputedStyle(document.body);
      const fg = rgb(body.color);
      const bg = rgb(body.backgroundColor === 'rgba(0, 0, 0, 0)' ? getComputedStyle(document.documentElement).backgroundColor : body.backgroundColor);
      const a = lum(fg);
      const b = lum(bg);
      return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    });
    expect(contrast).toBeGreaterThanOrEqual(4.5);
  });

  test('reduced motion and 200% zoom/390px layouts stay within bounds', async ({page}) => {
    await seed(page);
    await page.emulateMedia({reducedMotion: 'reduce'});
    for (const [width, height] of [[1440, 900], [720, 450], [390, 844]]) {
      await page.setViewportSize({width, height});
      for (const route of ['/en/settings/general', '/vi/settings/general', '/en/stats', '/vi/attack-coverage']) {
        await page.goto(`${baseURL}${route}`, {waitUntil: 'networkidle'});
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect(overflow, `${route} at ${width}px`).toBeLessThanOrEqual(1);
      }
    }
    if (SCREEN_DIR) {
      await page.setViewportSize({width: 390, height: 844});
      await page.goto(`${baseURL}/vi/attack-coverage`, {waitUntil: 'networkidle'});
      await page.screenshot({path: join(SCREEN_DIR, 'vi-390-a11y.png'), fullPage: false});
    }
  });
});

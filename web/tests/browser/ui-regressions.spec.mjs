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
const ENABLED = process.env.PWNIX_UI_REGRESSIONS_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_REGRESSIONS_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; regression browser checks skipped.');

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

async function seed(page, handler) {
  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('rt_token', 'regression-token');
      window.localStorage.setItem('rt_ui_mode', 'advanced');
      window.localStorage.setItem('rt_theme', 'dark');
    } catch {}
  });
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    let body = null;
    try { body = req.postDataJSON(); } catch { body = req.postData(); }
    const json = (payload, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(payload)});
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/health') return json({status: 'ok'});
    if (handler) {
      const handled = await handler({method, path: url.pathname, url, body, json, route});
      if (handled === true) return;
    }
    return json({data: [], total: 0, limit: 20, offset: 0});
  });
}

test.describe('UI regressions', () => {
  test.skip(!ENABLED, 'PWNIX_UI_REGRESSIONS_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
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

  test('regression: settings have no fake defaults, dead links or placeholder copy', async ({page}) => {
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/settings/rate-limits') {
        await json({default_dns_queries_per_minute: 0, updated_at: NOW, updated_by: 'operator'});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/settings/rate-limits/rules') { await json({data: []}); return true; }
      return false;
    });
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/settings/general`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('settings-nav')).toBeVisible();
    expect(await page.locator('a[href="#"]').count()).toBe(0);
    const body = await page.locator('body').innerText();
    expect(body).not.toMatch(/TODO|FIXME|coming soon|placeholder data|mock data/i);
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-settings-regression.png'), fullPage: false});
    await page.goto(`${baseURL}/en/settings/rate-limits`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('rate-server-default_requests_per_minute')).toContainText(EN.RateLimits.notSet);
    await expect(page.getByTestId('rate-server-default_dns_queries_per_minute')).toContainText('0 queries/min (unlimited)');
    expect(await page.locator('a[href="#"]').count()).toBe(0);
    await page.setViewportSize({width: 390, height: 844});
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
  });

  test('regression: RunView approvals are read-only with link and disabled stop explains why', async ({page}) => {
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/engagements') { await json({data: [{id: 'eng-1', name: 'Regression Lab', client: 'lab', contract_ref: 'lab', authorized_by: 'operator', valid_from: NOW, valid_to: NOW, status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: NOW, updated_at: NOW}], total: 1, limit: 20, offset: 0}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/nodes') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/edges') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/events') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/case-items') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/findings') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/graph-snapshots') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/chains') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1/report') { await json({error: {code: 'not_found', message: 'not found'}}, 404); return true; }
      if (method === 'GET' && path === '/api/v1/runs') { await json({data: [{id: 'run-1', engagement_id: 'eng-1', goal: 'Regression run', origin: 'api', status: 'failed', error: 'scope check blocked', created_at: NOW, ended_at: NOW}], total: 1, limit: 20, offset: 0}); return true; }
      if (method === 'GET' && path === '/api/v1/runs/run-1') { await json({id: 'run-1', engagement_id: 'eng-1', goal: 'Regression run', origin: 'api', status: 'failed', error: 'scope check blocked', pause_requested: false, stop_requested: false, created_at: NOW, ended_at: NOW}); return true; }
      if (method === 'GET' && path === '/api/v1/approvals') { await json({data: [{id: 'apr-1', approval_id: 'apr-1', approval_kind: 'tool_invocation', engagement_id: 'eng-1', run_id: 'run-1', status: 'pending', risk: 'high', description: 'Approve tool', approval_hash: `sha256:${'a'.repeat(64)}`, requested_at: NOW, expires_at: NOW}], total: 1, limit: 20, offset: 0}); return true; }
      return false;
    });
    await page.goto(`${baseURL}/en/runs?engagement_id=eng-1&id=run-1`, {waitUntil: 'networkidle'});
    await expect(page.locator('[data-testid="run-tabs"] [role="tab"]')).toHaveCount(6);
    await expect(page.getByTestId('run-approvals-link')).toHaveAttribute('href', /\/en\/approvals\?engagement_id=eng-1/);
    await expect(page.locator('[data-testid="approval-approve"]')).toHaveCount(0);
    const stop = page.getByRole('button', {name: /^Stop$/i}).first();
    await expect(stop).toBeDisabled();
    await expect(stop).toHaveAttribute('title', /Stop is available only while the run is active/);
    expect(await page.locator('a[href="#"]').count()).toBe(0);
  });

  test('regression: VI 390 retention still requires typed confirmation and stays in bounds', async ({page}) => {
    let postCount = 0;
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/settings/retention') {
        await json({artifacts_orphan_days: 30, backup_keep_count: 5, backup_max_age_days: 90, logs_max_age_days: 30, kb_pending_days: 14, report_days: 90, schedule_enabled: true, updated_at: NOW, updated_by: 'operator', last_run: null});
        return true;
      }
      if (method === 'POST' && path === '/api/v1/retention/run') { postCount += 1; await json({job_id: 'j1', status: 'queued', dry_run: false}); return true; }
      return false;
    });
    await page.setViewportSize({width: 390, height: 844});
    await page.goto(`${baseURL}/vi/settings/retention`, {waitUntil: 'networkidle'});
    await page.getByRole('button', {name: new RegExp(VI.Retention.runCleanup, 'i')}).click();
    const confirm = page.getByTestId('retention-confirm-button');
    await expect(confirm).toBeDisabled();
    await page.getByTestId('retention-confirm-input').fill('PURGE');
    expect(postCount).toBe(0);
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'vi-390-retention-regression.png'), fullPage: false});
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
    await expect(confirm).toBeEnabled();
    expect(await page.locator('a[href="#"]').count()).toBe(0);
  });
});

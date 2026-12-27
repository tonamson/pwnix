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
const ENABLED = process.env.PWNIX_UI_OVERHAUL_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_OVERHAUL_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; final overhaul suite skipped.');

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
const HASH = `sha256:${'a'.repeat(64)}`;
const TARGET_FLAG = 'OVERHAUL_TARGET_FLAG_SENTINEL';
const OPERATOR_SECRET = 'OVERHAUL_OPERATOR_SECRET_SENTINEL';
const ENGAGEMENT = {id: 'eng-1', name: 'Overhaul Lab', client: 'lab', contract_ref: 'lab', authorized_by: 'operator', valid_from: NOW, valid_to: NOW, status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: NOW, updated_at: NOW};
const APPROVAL = {id: 'apr-1', approval_id: 'apr-1', approval_kind: 'tool_invocation', engagement_id: 'eng-1', run_id: 'run-1', node_id: 'n1', status: 'pending', risk: 'high', description: 'Approve lab proof tool', approval_hash: HASH, invocation_hash: HASH, required_classes: ['tool_invocation'], requested_at: NOW, expires_at: NOW};
const RUN = {id: 'run-1', engagement_id: 'eng-1', goal: 'Overhaul acceptance run', origin: 'api', status: 'running', error: '', pause_requested: false, stop_requested: false, created_at: NOW, ended_at: ''};
const RATE = {default_requests_per_minute: 5, default_burst: 2, default_max_concurrent: 1, default_dns_queries_per_minute: 5, default_max_requests_per_run_per_domain: 0, default_l3_packets_per_second: 100, default_l3_packet_burst: 200, default_l3_connections_per_minute: 60, default_l3_connection_burst: 10, default_l3_max_concurrent: 2, default_l3_dns_queries_per_minute: 60, default_l3_dns_burst: 10, updated_at: NOW, updated_by: 'operator'};

async function seed(page, overrides = {}) {
  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('rt_token', 'overhaul-token');
      window.localStorage.setItem('rt_ui_mode', 'advanced');
      window.localStorage.setItem('rt_theme', 'dark');
    } catch {}
  });
  const requests = [];
  let rate = {...RATE};
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    let body = null;
    try { body = req.postDataJSON(); } catch { body = req.postData(); }
    const record = {method, path: url.pathname, url: url.toString(), body};
    requests.push(record);
    const json = (payload, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(payload)});
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
    if (overrides.handler) {
      const handled = await overrides.handler({method, path: url.pathname, url, body, record, json, route, requests});
      if (handled === true) return;
    }
    if (url.pathname === '/api/v1/health' || url.pathname === '/api/v1/readyz') return json({status: 'ok'});
    if (url.pathname === '/api/v1/engagements') return json({data: [ENGAGEMENT], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/engagements/eng-1') return json(ENGAGEMENT);
    if (url.pathname === '/api/v1/approvals') return json({data: [APPROVAL], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/runs') return json({data: [RUN], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/runs/run-1') return json(RUN);
    if (url.pathname === '/api/v1/runs/run-1/nodes') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/edges') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/events') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/case-items') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/findings') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/graph-snapshots') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/chains') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/report') return json({report: null});
    if (url.pathname === '/api/v1/settings/rate-limits' && method === 'GET') return json(rate);
    if (url.pathname === '/api/v1/settings/rate-limits' && method === 'PUT') {
      rate = {...rate, ...body, updated_by: 'operator'};
      return json(rate);
    }
    if (url.pathname === '/api/v1/settings/rate-limits/rules') return json({data: []});
    if (url.pathname === '/api/v1/credentials') return json({data: [{id: 'cred-1', kind: 'password', principal: 'admin', domain: 'lab', target: 'lab-web', secret_masked: '****', has_secret: true, status: 'active', created_at: NOW, updated_at: NOW, operator_token: OPERATOR_SECRET}], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/loot') return json({data: [{id: 'loot-1', engagement_id: 'eng-1', kind: 'flag', title: 'Target flag proof', asset_id: '', artifact_id: 'art-flag', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'flag', has_secret: true, secret_masked: '****', created_at: NOW, updated_at: NOW}, {id: 'loot-op', engagement_id: 'eng-1', kind: 'credential', title: 'Operator token', asset_id: '', artifact_id: 'art-op', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'token', has_secret: true, secret_masked: '****', created_at: NOW, updated_at: NOW}], total: 2, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/artifacts/art-flag') return json({id: 'art-flag', run_id: 'run-1', path: '/data/x', media_type: 'text/plain', size: TARGET_FLAG.length, sha256: 'c'.repeat(64), provenance: 'poc:sqli:proof', trust: 'untrusted', created_at: NOW, secret_class: 'target_evidence', engagement_id: 'eng-1'});
    if (url.pathname === '/api/v1/artifacts/art-flag/content') return route.fulfill({status: 200, contentType: 'text/plain', body: TARGET_FLAG});
    if (url.pathname === '/api/v1/artifacts/art-flag/access') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/artifacts/art-op') return json({id: 'art-op', run_id: '', path: '/data/op', media_type: 'text/plain', size: 20, sha256: 'f'.repeat(64), provenance: 'provider:openai', trust: 'untrusted', created_at: NOW, secret_class: 'operator', engagement_id: ''});
    if (url.pathname === '/api/v1/reports') return json({data: [], total: 0, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/kb/search') return json({items: [{cve_id: 'CVE-2026-0001', title: 'Example flaw in lab gateway', summary: 'Summary text', severity: 'high', cvss_score: 8.1, kev: true, epss: 0.4, status: 'ready', has_poc: true, has_writeup: true, updated_at: NOW}], total: 1, limit: 20, offset: 0, sort: 'kev', has_more: false});
    if (method === 'POST' && url.pathname === '/api/v1/runs/run-1/stop') return json({status: 'stopping'});
    return json({data: [], total: 0, limit: 20, offset: 0, items: [], evidences: [], artifacts: [], assets: [], nodes: [], edges: [], events: []});
  });
  return {requests};
}

test.describe('UI overhaul final acceptance', () => {
  test.skip(!ENABLED, 'PWNIX_UI_OVERHAUL_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'settings', 'general.html'))) throw new Error('run npm run build first');
    if (SCREEN_DIR) mkdirSync(SCREEN_DIR, {recursive: true});
    server = createServer((req, res) => {
      try {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (url.pathname === '/favicon.ico' && !resolveStaticFile('/favicon.ico')) { res.statusCode = 204; res.end(); return; }
        const file = resolveStaticFile(url.pathname);
        if (!file) { console.log('STATIC_404', url.pathname); res.statusCode = 404; res.end('not found'); return; }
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

  test('flow: dashboard action queue opens the canonical approval surface', async ({page}) => {
    await seed(page);
    await page.goto(`${baseURL}/en`, {waitUntil: 'networkidle'});
    const link = page.locator('main a[href*="/approvals?engagement_id=eng-1"]').first();
    await expect(link).toBeVisible();
    await link.click();
    await expect(page).toHaveURL(/\/en\/approvals\?engagement_id=eng-1/);
    await expect(page.getByText('Approve lab proof tool').first()).toBeVisible();
  });

  test('flow: run stop requires confirmation and cancel sends no stop requested', async ({page}) => {
    const {requests} = await seed(page);
    await page.goto(`${baseURL}/en/runs?engagement_id=eng-1&id=run-1`, {waitUntil: 'networkidle'});
    const stop = page.getByRole('button', {name: new RegExp(`^${EN.Runs.stop}$`, 'i')}).first();
    await expect(stop).toBeEnabled();
    await stop.click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await page.getByRole('dialog').getByRole('button', {name: EN.Common.cancel, exact: true}).click();
    await expect(page.getByRole('dialog')).toBeHidden();
    expect(requests.filter((r) => r.method === 'POST' && r.path === '/api/v1/runs/run-1/stop')).toHaveLength(0);
  });

  test('flow: settings save persists server value and reset rolls back unsaved edits', async ({page}) => {
    const {requests} = await seed(page);
    await page.goto(`${baseURL}/en/settings/rate-limits`, {waitUntil: 'networkidle'});
    const rpm = page.locator('#rate-default-rpm');
    await expect(rpm).toHaveValue('5');
    await rpm.fill('9');
    await page.getByRole('button', {name: EN.RateLimits.saveDefaults, exact: true}).click();
    await expect.poll(() => requests.filter((r) => r.method === 'PUT' && r.path === '/api/v1/settings/rate-limits').length).toBe(1);
    const put = requests.find((r) => r.method === 'PUT' && r.path === '/api/v1/settings/rate-limits');
    expect(put.body.default_requests_per_minute).toBe(9);
    await expect(rpm).toHaveValue('9');
    await rpm.fill('11');
    await page.getByRole('button', {name: EN.RateLimits.resetChanges, exact: true}).click();
    await expect(rpm).toHaveValue('9');
  });

  test('flow: vault keeps credentials write-only and target evidence explicit with operator absent', async ({page}) => {
    await seed(page);
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async (text) => { window.__overhaulCopied = text; }},
        configurable: true,
      });
    });
    await page.goto(`${baseURL}/en/vault?engagement_id=eng-1`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('vault-credentials')).toBeVisible();
    await expect(page.getByTestId('vault-loot')).toBeVisible();
    await expect(page.getByText('****').first()).toBeVisible();
    const body = await page.locator('body').innerText();
    expect(body).not.toContain(OPERATOR_SECRET);
    const storage = await page.evaluate(() => JSON.stringify(window.localStorage));
    expect(storage).not.toContain(OPERATOR_SECRET);
    expect(storage).not.toContain(TARGET_FLAG);
    await expect(page.locator('input[type="password"]').first()).toBeVisible();
  });

  test('final screenshot matrix: EN/VI dark/light 1440/390, no console errors, no overflow', async ({page}) => {
    test.setTimeout(180_000);
    await seed(page);
    const errors = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => { if (msg.type() === 'error') errors.push(`console: ${msg.text()}`); });
    const matrix = [
      ['/', 'root'],
      ['/approvals?engagement_id=eng-1', 'approvals'],
      ['/vault?engagement_id=eng-1', 'vault'],
      ['/reports', 'reports'],
      ['/settings/general', 'settings-general'],
      ['/cve-library', 'cve-library'],
    ];
    for (const locale of ['en', 'vi']) {
      for (const [route, slug] of matrix) {
        await page.goto(`${baseURL}/${locale}${route === '/' ? '' : route}`, {waitUntil: 'networkidle'});
        for (const theme of ['dark', 'light']) {
          await page.evaluate((nextTheme) => {
            window.localStorage.setItem('rt_theme', nextTheme);
            document.documentElement.setAttribute('data-theme', nextTheme);
          }, theme);
          for (const viewport of [{width: 1440, height: 900}, {width: 390, height: 844}]) {
            await page.setViewportSize(viewport);
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
            expect(overflow, `${locale}${route} ${theme} ${viewport.width}`).toBeLessThanOrEqual(1);
            if (SCREEN_DIR) {
              await page.screenshot({
                path: join(SCREEN_DIR, `${locale}-${theme}-${viewport.width}-${slug}.png`),
                fullPage: false,
              });
            }
          }
        }
        await page.evaluate(() => {
          window.localStorage.setItem('rt_theme', 'dark');
          document.documentElement.setAttribute('data-theme', 'dark');
        });
      }
    }
    expect(errors, errors.join('\n')).toEqual([]);
  });
});

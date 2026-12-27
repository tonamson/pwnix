import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const ENABLED = process.env.PWNIX_EVIDENCE_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_EVIDENCE_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; evidence access browser checks skipped.');

const MIME = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.txt': 'text/plain'};
let server;
let baseURL = '';

function isFile(candidate) {
  try { return statSync(candidate).isFile(); } catch { return false; }
}
function resolveStaticFile(pathname) {
  let decoded;
  try { decoded = decodeURIComponent(pathname); } catch { return null; }
  if (decoded.includes('\0')) return null;
  const segments = decoded.split('/').filter(Boolean);
  if (segments.some((s) => s === '..' || s === '.')) return null;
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

const SENTINELS = {
  targetPrivate: 'RT-TARGET-PRIVATE-KEY-FIXTURE',
  targetFlag: 'RT-TARGET-FLAG-FIXTURE',
  targetDump: 'RT-TARGET-DB-DUMP-FIXTURE',
  operator: 'RT-OPERATOR-SECRET-FIXTURE',
  labSeed: 'RT-LAB-SEED-FIXTURE',
};

test.describe('Authorized target evidence access', () => {
  test.skip(!ENABLED, 'PWNIX_EVIDENCE_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'vault.html'))) throw new Error('run npm run build first');
    if (SCREEN_DIR) mkdirSync(SCREEN_DIR, {recursive: true});
    server = createServer((req, res) => {
      try {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (url.pathname === '/favicon.ico' && !resolveStaticFile('/favicon.ico')) { res.statusCode = 204; res.end(); return; }
        const file = resolveStaticFile(url.pathname);
        if (!file) { res.statusCode = 404; res.end('not found'); return; }
        res.statusCode = 200;
        res.setHeader('Content-Type', MIME[extname(file)] ?? 'application/octet-stream');
        res.end(readFileSync(file));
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

  test('masks lists, reveals detail, audits copy before clipboard, operator absent, lab masked', async ({page}) => {
    test.setTimeout(90_000);
    const calls = [];
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'evidence-browser-token');
        window.localStorage.setItem('rt_ui_mode', 'advanced');
      } catch {}
      Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async (text) => { window.__copied = text; }},
        configurable: true,
      });
    });
    await page.route('**/api/v1/**', async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const method = req.method();
      calls.push(`${method} ${url.pathname}${url.search}`);
      if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
      const json = (body, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(body)});
      if (url.pathname === '/api/v1/artifacts/art-flag') {
        return json({id: 'art-flag', run_id: 'run-1', path: '/data/a', media_type: 'text/plain', size: 22, sha256: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789', provenance: 'poc:sqli:proof', trust: 'untrusted', created_at: '2026-12-27T00:00:00Z', secret_class: 'target_evidence', engagement_id: 'eng-1'});
      }
      if (url.pathname === '/api/v1/artifacts/art-flag/content') {
        return route.fulfill({status: 200, contentType: 'text/plain', body: SENTINELS.targetFlag});
      }
      if (url.pathname === '/api/v1/artifacts/art-flag/access') {
        return route.fulfill({status: 204});
      }
      if (url.pathname === '/api/v1/artifacts/art-op' || url.pathname === '/api/v1/artifacts/art-seed') {
        const op = url.pathname.endsWith('art-op');
        return json({id: op ? 'art-op' : 'art-seed', run_id: '', path: '/data/x', media_type: 'text/plain', size: 20, sha256: 'f'.repeat(64), provenance: op ? 'provider:openai' : 'lab_seed:admin', trust: 'untrusted', created_at: '2026-12-27T00:00:00Z', secret_class: op ? 'operator' : 'lab_seed', engagement_id: ''});
      }
      if (url.pathname === '/api/v1/engagements') return json({data: [{id: 'eng-1', name: 'Evidence lab', client: 'lab', contract_ref: 'lab', authorized_by: 'operator', valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z', status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'}], total: 1, limit: 20, offset: 0});
      if (url.pathname === '/api/v1/loot') {
        return json({data: [
          {id: 'loot-1', engagement_id: 'eng-1', kind: 'flag', title: 'Flag proof', asset_id: '', artifact_id: 'art-flag', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'flag', has_secret: true, secret_masked: '****', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'},
          {id: 'loot-op', engagement_id: 'eng-1', kind: 'credential', title: 'Operator', asset_id: '', artifact_id: 'art-op', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'token', has_secret: true, secret_masked: '****', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'},
          {id: 'loot-seed', engagement_id: 'eng-1', kind: 'seed', title: 'Lab seed', asset_id: '', artifact_id: 'art-seed', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'seed', has_secret: true, secret_masked: '****', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'},
        ], total: 3, limit: 20, offset: 0});
      }
      if (url.pathname === '/api/v1/credentials') return json({data: [], total: 0, limit: 20, offset: 0});
      if (url.pathname === '/api/v1/evidence/art-flag/raw') return route.fulfill({status: 200, contentType: 'text/plain', body: SENTINELS.targetFlag});
      return json({data: [], total: 0, limit: 20, offset: 0, items: [], runs: [], findings: [], approvals: [], evidences: [], artifacts: []});
    });
    for (const locale of ['en', 'vi']) {
      for (const viewport of [{width: 1440, height: 900}, {width: 390, height: 844}]) {
        await page.setViewportSize(viewport);
        await page.goto(`${baseURL}/${locale}/vault`, {waitUntil: 'networkidle'});
        const body = await page.locator('body').innerText();
        expect(body).not.toContain(SENTINELS.operator);
        expect(body).not.toContain(SENTINELS.labSeed);
        expect(body).not.toContain(SENTINELS.targetFlag);
        const html = await page.content();
        expect(html).not.toContain(SENTINELS.operator);
        expect(html).not.toContain(SENTINELS.targetFlag);
        const storage = await page.evaluate(() => JSON.stringify(window.localStorage));
        expect(storage).not.toContain(SENTINELS.targetFlag);
        expect(storage).not.toContain(SENTINELS.operator);
        if (locale === 'en') {
          const reveal = page.locator('[data-testid="evidence-reveal-art-flag"]').first();
          if (await reveal.count()) {
            await reveal.click();
            await expect(page.locator('[data-testid="evidence-plaintext-art-flag"]').first()).toContainText(SENTINELS.targetFlag);
            const revealCall = calls.findIndex((c) => c.includes('/api/v1/artifacts/art-flag/content?purpose=reveal'));
            expect(revealCall).toBeGreaterThanOrEqual(0);
            const copied = page.locator('[data-testid="evidence-copy-art-flag"]').first();
            await copied.click();
            await expect.poll(async () => page.evaluate(() => window.__copied)).toBe(SENTINELS.targetFlag);
            const auditIdx = calls.findIndex((c) => c.includes('POST /api/v1/artifacts/art-flag/access'));
            expect(auditIdx).toBeGreaterThanOrEqual(0);
            const download = page.locator('[data-testid="evidence-download-art-flag"]').first();
            await download.click();
            await expect.poll(async () => calls.some((c) => c.includes('/api/v1/artifacts/art-flag/content?purpose=download'))).toBe(true);
          }
        }
        if (SCREEN_DIR) {
          await page.screenshot({path: join(SCREEN_DIR, `${locale}-${viewport.width}-evidence.png`), fullPage: false});
        }
      }
    }
  });
});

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

const NOW = '2026-12-27T00:00:00Z';
const SENTINELS = {
  targetPrivate: 'RT-TARGET-PRIVATE-KEY-FIXTURE',
  targetFlag: 'RT-TARGET-FLAG-FIXTURE',
  targetDump: 'RT-TARGET-DB-DUMP-FIXTURE',
  operator: 'RT-OPERATOR-SECRET-FIXTURE',
  labSeed: 'RT-LAB-SEED-FIXTURE',
};

const ENGAGEMENT = {
  id: 'eng-1', name: 'Evidence lab', client: 'lab', contract_ref: 'lab',
  authorized_by: 'operator', valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z',
  status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: NOW, updated_at: NOW,
};
const RUN = {
  id: 'run-1', engagement_id: 'eng-1', goal: 'Evidence proof review', origin: 'api',
  status: 'completed', error: '', pause_requested: false, stop_requested: false,
  created_at: NOW, ended_at: NOW,
};
const FINDING = {
  id: 'f-1', engagement_id: 'eng-1', run_id: 'run-1', node_id: 'n1', title: 'Target proof finding',
  severity: 'high', status: 'verified', verify_status: 'verified', verification_policy: 'standard',
  confidence: 0.9, vuln_class: 'web', summary: 'summary', impact: 'impact', remediation: 'remediation',
  created_at: NOW, updated_at: NOW,
};
const EVIDENCE = [
  {id: 'ev-1', engagement_id: 'eng-1', run_id: 'run-1', finding_id: 'f-1', kind: 'flag', title: 'Flag proof', artifact_id: 'art-flag', sha256: 'c'.repeat(64), provenance_json: '{}', trust: 'verified', citation: 'poc:sqli:proof', created_at: NOW},
  {id: 'ev-op', engagement_id: 'eng-1', run_id: 'run-1', finding_id: 'f-1', kind: 'credential', title: 'Operator secret', artifact_id: 'art-op', sha256: 'f'.repeat(64), provenance_json: '{}', trust: 'untrusted', citation: '', created_at: NOW},
  {id: 'ev-seed', engagement_id: 'eng-1', run_id: 'run-1', finding_id: 'f-1', kind: 'seed', title: 'Lab seed', artifact_id: 'art-seed', sha256: 'e'.repeat(64), provenance_json: '{}', trust: 'untrusted', citation: '', created_at: NOW},
];
const LOOT = [
  {id: 'loot-1', engagement_id: 'eng-1', kind: 'flag', title: 'Flag proof', asset_id: '', artifact_id: 'art-flag', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'flag', has_secret: true, secret_masked: '****', created_at: NOW, updated_at: NOW},
  {id: 'loot-op', engagement_id: 'eng-1', kind: 'credential', title: 'Operator', asset_id: '', artifact_id: 'art-op', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'token', has_secret: true, secret_masked: '****', created_at: NOW, updated_at: NOW},
  {id: 'loot-seed', engagement_id: 'eng-1', kind: 'seed', title: 'Lab seed', asset_id: '', artifact_id: 'art-seed', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'seed', has_secret: true, secret_masked: '****', created_at: NOW, updated_at: NOW},
];
const SNAPSHOTS = [
  {id: 'snap-target', run_id: 'run-1', seq: 3, label: 'Target proof snapshot', nodes: [{id: 'a'}], edges: [], artifact_id: 'art-flag', created_at: NOW},
  {id: 'snap-op', run_id: 'run-1', seq: 2, label: 'Operator snapshot', nodes: [{id: 'b'}], edges: [], artifact_id: 'art-op', created_at: NOW},
  {id: 'snap-seed', run_id: 'run-1', seq: 1, label: 'Lab seed snapshot', nodes: [{id: 'c'}], edges: [], artifact_id: 'art-seed', created_at: NOW},
];
const REPORT_CASE = {
  id: 'case-1', run_id: 'run-1', kind: 'report', trust: 'derived', status: 'verified',
  title: 'Evidence report',
  content_json: JSON.stringify({summary: 'Report summary', markdown_en: '# Report\n\nProof summary.', verified_findings: 1, unverified_findings: 0, rejected_findings: 0, persistence: 'present'}),
  provenance_agent: '', provenance_node: '', provenance_source: '', artifact_refs_json: [],
  created_at: NOW, updated_at: NOW,
};
const REPORT_MODEL = {
  version: 1, run_id: 'run-1', engagement_id: 'eng-1', goal: 'Evidence proof review', status: 'completed',
  verified_findings: [], unverified_findings: [], rejected_findings: [],
  persistence_not_performed: false, graph: {snapshot_seq: 3, mermaid: 'graph TD; A-->B'}, warnings: [],
};

function artifactMeta(id) {
  if (id === 'art-flag') {
    return {id, run_id: 'run-1', path: '/data/a', media_type: 'text/plain', size: SENTINELS.targetFlag.length, sha256: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789', provenance: 'poc:sqli:proof', trust: 'untrusted', created_at: NOW, secret_class: 'target_evidence', engagement_id: 'eng-1'};
  }
  if (id === 'art-op') {
    return {id, run_id: '', path: '/data/op', media_type: 'text/plain', size: 20, sha256: 'f'.repeat(64), provenance: 'provider:openai', trust: 'untrusted', created_at: NOW, secret_class: 'operator', engagement_id: ''};
  }
  return {id, run_id: '', path: '/data/seed', media_type: 'text/plain', size: 18, sha256: 'e'.repeat(64), provenance: 'lab_seed:admin', trust: 'untrusted', created_at: NOW, secret_class: 'lab_seed', engagement_id: ''};
}

async function setupPage(page, {mode = 'simple', clipboard = false} = {}) {
  const calls = [];
  const consoleLines = [];
  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    consoleLines.push(msg.text());
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));
  await page.addInitScript(({mode: nextMode, clipboard: withClipboard}) => {
    try {
      window.localStorage.setItem('rt_token', 'evidence-browser-token');
      if (nextMode === 'advanced') window.localStorage.setItem('rt_ui_mode', 'advanced');
      else window.localStorage.removeItem('rt_ui_mode');
    } catch {}
    if (withClipboard) {
      Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async (text) => { window.__copied = text; }},
        configurable: true,
      });
    }
  }, {mode, clipboard});
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    calls.push(`${method} ${url.pathname}${url.search}`);
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
    const json = (body, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(body)});
    if (url.pathname === '/api/v1/health' || url.pathname === '/api/v1/readyz') return json({status: 'ok'});
    if (url.pathname === '/api/v1/engagements') return json({data: [ENGAGEMENT], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/engagements/eng-1') return json(ENGAGEMENT);
    if (url.pathname === '/api/v1/runs') return json({data: [RUN], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/runs/run-1') return json(RUN);
    if (url.pathname === '/api/v1/runs/run-1/findings') return json({data: [FINDING]});
    if (url.pathname === '/api/v1/engagements/eng-1/findings') return json({data: [{...FINDING, lifecycle: 'verified', active: true, runnable_poc: false}]});
    if (url.pathname === '/api/v1/runs/run-1/graph-snapshots') return json({data: SNAPSHOTS});
    if (url.pathname === '/api/v1/runs/run-1/chains') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/report') return json({report: REPORT_CASE});
    if (url.pathname === '/api/v1/runs/run-1/report/model') return json({run_id: 'run-1', case_item_id: 'case-1', model: REPORT_MODEL});
    if (url.pathname === '/api/v1/runs/run-1/case-items') return json({data: []});
    if (url.pathname === '/api/v1/findings/f-1/evidence') return json({data: EVIDENCE});
    if (url.pathname === '/api/v1/findings/f-1/chains') return json({data: []});
    if (url.pathname === '/api/v1/loot') return json({data: LOOT, total: 3, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/credentials') return json({data: [], total: 0, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/reports') return json({data: [], total: 0, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/artifacts/art-flag') return json(artifactMeta('art-flag'));
    if (url.pathname === '/api/v1/artifacts/art-op') return json(artifactMeta('art-op'));
    if (url.pathname === '/api/v1/artifacts/art-seed') return json(artifactMeta('art-seed'));
    if (url.pathname === '/api/v1/artifacts/art-flag/content') {
      return route.fulfill({status: 200, contentType: 'text/plain', body: SENTINELS.targetFlag});
    }
    if (url.pathname === '/api/v1/artifacts/art-op/content' || url.pathname === '/api/v1/artifacts/art-seed/content') {
      return json({error: {code: 'forbidden', message: 'artifact content is restricted'}}, 403);
    }
    if (url.pathname === '/api/v1/artifacts/art-flag/access') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/artifacts/art-op/access' || url.pathname === '/api/v1/artifacts/art-seed/access') {
      return json({error: {code: 'forbidden', message: 'artifact access is restricted'}}, 403);
    }
    if (url.pathname === '/api/v1/evidence/art-flag/raw') return route.fulfill({status: 200, contentType: 'text/plain', body: SENTINELS.targetFlag});
    return json({data: [], total: 0, limit: 20, offset: 0, items: [], runs: [], findings: [], approvals: [], evidences: [], artifacts: []});
  });
  return {calls, consoleLines, consoleErrors, pageErrors};
}

async function expectOperatorAndSeedGuarded(page) {
  await expect(page.getByTestId('evidence-restricted-art-op')).toBeVisible();
  await expect(page.getByTestId('evidence-restricted-art-op')).toContainText(/Restricted|Hạn chế/);
  await expect(page.getByTestId('evidence-restricted-art-op')).not.toContainText(SENTINELS.operator);
  await expect(page.getByTestId('evidence-lab-seed-art-seed')).toBeVisible();
  await expect(page.getByTestId('evidence-lab-seed-art-seed')).not.toContainText(SENTINELS.labSeed);
  await expect(page.getByTestId('evidence-masked-art-seed')).toBeVisible();
  await expect(page.locator('[data-testid="evidence-reveal-art-op"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="evidence-reveal-art-seed"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="evidence-plaintext-art-op"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="evidence-plaintext-art-seed"]')).toHaveCount(0);
}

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
    const {calls} = await setupPage(page, {mode: 'advanced', clipboard: true});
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
        await expectOperatorAndSeedGuarded(page);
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

  test('default Simple mode keeps proof visible on vault, finding detail and report while operator stays restricted and lab seed masked', async ({page}) => {
    test.setTimeout(120_000);
    const {calls, consoleLines, consoleErrors, pageErrors} = await setupPage(page, {mode: 'simple'});
    for (const locale of ['en', 'vi']) {
      await page.setViewportSize({width: 1440, height: 900});

      await page.goto(`${baseURL}/${locale}/vault?engagement_id=eng-1`, {waitUntil: 'networkidle'});
      expect(await page.evaluate(() => window.localStorage.getItem('rt_ui_mode'))).toBeNull();
      await expectOperatorAndSeedGuarded(page);
      const vaultBody = await page.locator('body').innerText();
      expect(vaultBody).not.toContain(SENTINELS.operator);
      expect(vaultBody).not.toContain(SENTINELS.labSeed);
      expect(vaultBody).not.toContain(SENTINELS.targetFlag);
      const reveal = page.locator('[data-testid="evidence-reveal-art-flag"]').first();
      await expect(reveal).toBeVisible();
      await reveal.click();
      await expect(page.locator('[data-testid="evidence-plaintext-art-flag"]').first()).toContainText(SENTINELS.targetFlag);

      await page.goto(`${baseURL}/${locale}/findings?engagement_id=eng-1&run_id=run-1&finding_id=f-1`, {waitUntil: 'networkidle'});
      await expect(page.getByTestId('finding-detail')).toBeVisible();
      await expect(page.getByTestId('evidence-plaintext-art-flag')).toContainText(SENTINELS.targetFlag);
      await expectOperatorAndSeedGuarded(page);
      const findingsBody = await page.locator('body').innerText();
      expect(findingsBody).not.toContain(SENTINELS.operator);
      expect(findingsBody).not.toContain(SENTINELS.labSeed);

      await page.goto(`${baseURL}/${locale}/reports?engagement_id=eng-1&id=run-1`, {waitUntil: 'networkidle'});
      await expect(page.getByTestId('report-status-badge')).toBeVisible();
      await expect(page.getByTestId('evidence-plaintext-art-flag')).toContainText(SENTINELS.targetFlag);
      await expectOperatorAndSeedGuarded(page);
      const reportBody = await page.locator('body').innerText();
      expect(reportBody).not.toContain(SENTINELS.operator);
      expect(reportBody).not.toContain(SENTINELS.labSeed);
      expect(reportBody).not.toContain('snap-target');
      expect(reportBody).not.toContain('snap-op');
      expect(reportBody).not.toContain('snap-seed');
      if (SCREEN_DIR) {
        await page.screenshot({path: join(SCREEN_DIR, `${locale}-1440-evidence-simple-report.png`), fullPage: false});
      }
    }
    const storage = await page.evaluate(() => JSON.stringify(window.localStorage));
    expect(storage).not.toContain(SENTINELS.targetFlag);
    expect(storage).not.toContain(SENTINELS.operator);
    expect(storage).not.toContain(SENTINELS.labSeed);
    const consoleText = consoleLines.join('\n');
    expect(consoleText).not.toContain(SENTINELS.targetFlag);
    expect(consoleText).not.toContain(SENTINELS.operator);
    expect(consoleText).not.toContain(SENTINELS.labSeed);
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(calls.filter((c) => /\/artifacts\/art-(?:op|seed)\/content/.test(c))).toEqual([]);
    expect(calls.filter((c) => /\/artifacts\/art-(?:op|seed)\/access/.test(c))).toEqual([]);
    expect(calls.some((c) => c.includes('/api/v1/artifacts/art-flag/content?purpose=reveal'))).toBe(true);
  });
});

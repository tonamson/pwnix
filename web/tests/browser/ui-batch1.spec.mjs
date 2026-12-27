import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const ENABLED = process.env.PWNIX_UI_BATCH1_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_BATCH1_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; batch1 browser checks skipped.');
const MIME = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.txt': 'text/plain'};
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
const HASH_A = `sha256:${'a'.repeat(64)}`;
const HASH_B = `sha256:${'b'.repeat(64)}`;
const TARGET_FLAG = 'RT-TARGET-FLAG-FIXTURE';
const CRED_SENTINEL = 'OPERATOR_CREDENTIAL_SENTINEL';

async function seed(page) {
  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('rt_token', 'batch1-token');
      window.localStorage.setItem('rt_ui_mode', 'advanced');
      window.localStorage.setItem('rt_theme', 'dark');
    } catch {}
  });
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    const json = (body, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(body)});
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/health' || url.pathname === '/api/v1/readyz') return json({status: 'ok'});
    if (url.pathname === '/api/v1/engagements') {
      return json({data: [{id: 'eng-1', name: 'Batch1 Lab', client: 'lab', contract_ref: 'lab', authorized_by: 'operator', valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z', status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'}], total: 1, limit: 20, offset: 0});
    }
    if (url.pathname === '/api/v1/approvals') {
      return json({data: [{id: 'apr-1', approval_id: 'apr-1', approval_kind: 'tool_invocation', engagement_id: 'eng-1', run_id: 'run-1', status: 'pending', risk: 'high', description: 'Approve lab proof tool', requested_at: '2026-12-27T00:00:00Z', expires_at: '2026-12-27T01:00:00Z'}], total: 1, limit: 20, offset: 0});
    }
    if (url.pathname === '/api/v1/runs') {
      return json({data: [{id: 'run-1', engagement_id: 'eng-1', goal: 'Blocked lab run', origin: 'api', status: 'failed', error: 'scope check blocked', created_at: '2026-12-27T00:00:00Z', ended_at: '2026-12-27T00:01:00Z'}], total: 1, limit: 20, offset: 0});
    }
    if (url.pathname === '/api/v1/campaigns') {
      return json({data: [{engagement_id: 'eng-1', name: 'Batch1 campaign', state: 'planned', engagement_status: 'active', updated_at: '2026-12-27T00:00:00Z'}], total: 1, limit: 20, offset: 0});
    }
    if (url.pathname === '/api/v1/campaigns/eng-1') {
      return json({
        engagement_id: 'eng-1', name: 'Batch1 campaign', state: 'planned', engagement_status: 'active', authorized_by: 'operator', notes: '', updated_at: '2026-12-27T00:00:00Z',
        latest_brief: {id: 'brief-1', engagement_id: 'eng-1', version: 1, status: 'proposed', brief: {objective: 'prove lab impact', targets: [], scope: [], impact_goals: [], lab_spec: {}}, brief_json: '{}', scope: [], scope_json: '[]', impact_goals: [], target_snapshot_hash: HASH_B, content_hash: HASH_A, created_at: '2026-12-27T00:00:00Z'},
        approved_brief: null,
        latest_plan: {id: 'plan-1', engagement_id: 'eng-1', brief_id: 'brief-1', iteration: 1, run_id: '', kind: 'initial', status: 'proposed', plan: {}, plan_json: '{}', reason: {goal_summary: 'plan goal'}, reason_json: '{}', content_hash: HASH_A, created_at: '2026-12-27T00:00:00Z'},
        approved_plan: null,
        scope_proposals: [{id: 'prop-1', engagement_id: 'eng-1', status: 'proposed', delta: {add: ['extra.example']}, delta_json: '{}', attestation_text: 'I confirm adding extra.example', created_at: '2026-12-27T00:00:00Z'}],
        waiver_recorded: false, convergence: {passed: false, gaps: []}, briefs_count: 1, plans_count: 1,
      });
    }
    if (url.pathname === '/api/v1/campaigns/eng-1/briefs') return json({data: []});
    if (url.pathname === '/api/v1/campaigns/eng-1/plans') return json({data: []});
    if (url.pathname === '/api/v1/campaigns/eng-1/coverage') return json({data: [], summary: {total: 0, by_status: {}, by_kind: {}}});
    if (url.pathname === '/api/v1/campaigns/eng-1/labs') return json({data: []});
    if (url.pathname === '/api/v1/campaigns/eng-1/triggers') return json({data: []});
    if (url.pathname === '/api/v1/campaigns/eng-1/evidence') return json({data: []});
    if (url.pathname === '/api/v1/engagements/eng-1/threads') return json({data: []});
    if (url.pathname === '/api/v1/credentials') return json({data: [{id: 'cred-1', kind: 'password', principal: 'admin', domain: 'lab', target: 'lab-web', secret_masked: '****', has_secret: true, status: 'active', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'}], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/loot') return json({data: [{id: 'loot-1', engagement_id: 'eng-1', kind: 'flag', title: 'Lab flag', asset_id: '', artifact_id: 'art-flag', provenance_invocation_id: '', metadata_json: '{}', secret_kind: 'flag', has_secret: true, secret_masked: CRED_SENTINEL, created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'}], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/artifacts/art-flag') return json({id: 'art-flag', run_id: '', path: '/data/x', media_type: 'text/plain', size: TARGET_FLAG.length, sha256: 'c'.repeat(64), provenance: 'poc:sqli:proof', trust: 'untrusted', created_at: '2026-12-27T00:00:00Z', secret_class: 'target_evidence', engagement_id: 'eng-1'});
    if (url.pathname === '/api/v1/artifacts/art-flag/content') return route.fulfill({status: 200, contentType: 'text/plain', body: TARGET_FLAG});
    if (url.pathname === '/api/v1/artifacts/art-flag/access') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/engagements/eng-1/topology') {
      return json({engagement_id: 'eng-1', segments: [], assets: [{id: 'asset-1', engagement_id: 'eng-1', kind: 'host', name: 'web-01', ip: '10.10.0.5', hostname: 'web.lab', os: 'linux', segment_id: '', ports_services_json: '[]', tech_json: '[]', attributes_json: '{}', status: 'observed', source: 'recon', created_at: '2026-12-27T00:00:00Z'}, {id: 'asset-2', engagement_id: 'eng-1', kind: 'url', name: 'app', ip: '', hostname: 'app.lab', os: '', segment_id: '', ports_services_json: '[]', tech_json: '[]', attributes_json: '{}', status: 'observed', source: 'recon', created_at: '2026-12-27T00:00:00Z'}], services_by_asset: {}, edges: [], total: 2, limit: 50, offset: 0});
    }
    return json({data: [], total: 0, limit: 20, offset: 0, items: [], runs: [], findings: [], approvals: [], evidences: [], artifacts: []});
  });
}

test.describe('UI batch 1', () => {
  test.skip(!ENABLED, 'PWNIX_UI_BATCH1_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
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

  test('dashboard queue, campaign tabs/confirm, vault credential+evidence, topology keyboard', async ({page}) => {
    test.setTimeout(120_000);
    await seed(page);
    await page.setViewportSize({width: 1440, height: 900});
    for (const locale of ['en', 'vi']) {
      await page.goto(`${baseURL}/${locale}`, {waitUntil: 'networkidle'});
      const body = await page.locator('body').innerText();
      expect(body).toContain('Approve lab proof tool');
      expect(body).toContain('Blocked lab run');
      const queueY = await page.locator('[aria-labelledby="dashboard-queue-heading"]').boundingBox();
      const activeY = await page.locator('[data-section="active-campaigns"]').boundingBox();
      expect(queueY.y).toBeLessThan(activeY.y);
      if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, `${locale}-1440-dashboard.png`), fullPage: false});
    }

    await page.goto(`${baseURL}/en/campaigns?engagement_id=eng-1`, {waitUntil: 'networkidle'});
    const tabs = page.locator('[data-testid="campaign-tabs"] [role="tab"]');
    await expect(tabs).toHaveCount(5);
    await expect(page.locator('[data-testid="campaign-brief-confirm"]')).toContainText(HASH_A);
    await expect(page.locator('[data-testid="campaign-brief-confirm"]')).toContainText(HASH_B);
    await expect(page.locator('[data-testid="campaign-scope-confirm"]')).toContainText('extra.example');
    await expect(page.locator('[data-testid="campaign-brief-confirm"] button')).toHaveCount(1);
    await page.locator('[data-testid="campaign-tab-coverage"]').click();
    await expect(page.locator('[data-testid="campaign-tab-coverage"]')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('[data-campaign-panel="coverage"]')).toBeVisible();
    await page.goto(`${baseURL}/en/campaigns/new`, {waitUntil: 'networkidle'});
    const newBody = await page.locator('main').innerText();
    expect(newBody).not.toMatch(/contract_ref|authorized_by/i);

    await page.goto(`${baseURL}/en/vault`, {waitUntil: 'networkidle'});
    const vaultBody = await page.locator('body').innerText();
    expect(vaultBody).toContain('****');
    expect(vaultBody).not.toContain(CRED_SENTINEL);
    expect(vaultBody).not.toContain(TARGET_FLAG);
    await page.locator('[data-testid="evidence-reveal-art-flag"]').click();
    await expect(page.locator('[data-testid="evidence-plaintext-art-flag"]')).toContainText(TARGET_FLAG);

    await page.goto(`${baseURL}/en/topology?engagement_id=eng-1`, {waitUntil: 'networkidle'});
    const node1 = page.locator('[data-testid="topology-node-asset-1"]');
    await expect(node1).toBeVisible();
    await node1.focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('[data-testid="topology-node-asset-2"]')).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('[data-testid="topology-inspector"]')).toContainText('app');
    await page.locator('[data-testid="topology-fit-button"]').click();
    await expect(page.locator('[data-testid="topology-inspector"]')).toHaveCount(0);
    if (SCREEN_DIR) {
      await page.setViewportSize({width: 390, height: 844});
      await page.goto(`${baseURL}/en/campaigns?engagement_id=eng-1`, {waitUntil: 'networkidle'});
      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
      await page.screenshot({path: join(SCREEN_DIR, 'en-390-campaigns.png'), fullPage: false});
    }
  });
});

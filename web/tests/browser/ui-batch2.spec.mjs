import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const ENABLED = process.env.PWNIX_UI_BATCH2_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_BATCH2_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; batch2 browser checks skipped.');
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
const TARGET_FLAG = 'RT-TARGET-FLAG-FIXTURE';
const OPERATOR_SENTINEL = 'RT-OPERATOR-SECRET-FIXTURE';
const HASH = 'sha256:' + 'a'.repeat(64);

async function seed(page) {
  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('rt_token', 'batch2-token');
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
    if (url.pathname === '/api/v1/engagements') return json({data: [{id: 'eng-1', name: 'Batch2 Lab', client: 'lab', contract_ref: 'lab', authorized_by: 'operator', valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z', status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'}], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/engagements/eng-1') return json({id: 'eng-1', name: 'Batch2 Lab', client: 'lab', contract_ref: 'lab', authorized_by: 'operator', valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z', status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'});
    if (url.pathname === '/api/v1/runs') return json({data: [{id: 'run-1', engagement_id: 'eng-1', goal: 'Batch2 run', origin: 'api', status: 'failed', error: 'scope check blocked', created_at: '2026-12-27T00:00:00Z', ended_at: '2026-12-27T00:01:00Z'}], total: 1, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/runs/run-1') return json({id: 'run-1', engagement_id: 'eng-1', goal: 'Batch2 run', origin: 'api', status: 'failed', error: 'scope check blocked', pause_requested: false, stop_requested: false, created_at: '2026-12-27T00:00:00Z', ended_at: '2026-12-27T00:01:00Z'});
    if (url.pathname === '/api/v1/runs/run-1/nodes') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/edges') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/events') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/case-items') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/findings') return json({data: [{id: 'f-1', engagement_id: 'eng-1', run_id: 'run-1', node_id: 'n1', title: 'Target proof finding', severity: 'high', status: 'verified', verify_status: 'verified', verification_policy: 'standard', confidence: 0.9, vuln_class: 'web', summary: 'summary', impact: 'impact', remediation: 'remediation', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z'}]});
    if (url.pathname === '/api/v1/engagements/eng-1/findings') return json({data: [{id: 'f-1', engagement_id: 'eng-1', run_id: 'run-1', node_id: 'n1', title: 'Target proof finding', severity: 'high', status: 'verified', verify_status: 'verified', verification_policy: 'standard', confidence: 0.9, vuln_class: 'web', summary: 'summary', impact: 'impact', remediation: 'remediation', created_at: '2026-12-27T00:00:00Z', updated_at: '2026-12-27T00:00:00Z', lifecycle: 'verified', active: true, runnable_poc: false}]});
    if (url.pathname === '/api/v1/runs/run-1/report') return json({error: {code: 'not_found', message: 'not found'}}, 404);
    if (url.pathname === '/api/v1/runs/run-1/graph-snapshots') return json({data: []});
    if (url.pathname === '/api/v1/runs/run-1/chains') return json({data: []});
    if (url.pathname === '/api/v1/findings/f-1/evidence') return json({data: [{id: 'ev-1', engagement_id: 'eng-1', run_id: 'run-1', finding_id: 'f-1', kind: 'flag', title: 'Observed flag', artifact_id: 'art-flag', sha256: 'c'.repeat(64), provenance_json: '{}', trust: 'verified', citation: 'poc:sqli:proof', created_at: '2026-12-27T00:00:00Z'}]});
    if (url.pathname === '/api/v1/findings/f-1/chains') return json({data: []});
    if (url.pathname === '/api/v1/artifacts/art-flag') return json({id: 'art-flag', run_id: 'run-1', path: '/data/x', media_type: 'text/plain', size: TARGET_FLAG.length, sha256: 'c'.repeat(64), provenance: 'poc:sqli:proof', trust: 'untrusted', created_at: '2026-12-27T00:00:00Z', secret_class: 'target_evidence', engagement_id: 'eng-1'});
    if (url.pathname === '/api/v1/artifacts/art-flag/content') return route.fulfill({status: 200, contentType: 'text/plain', body: TARGET_FLAG});
    if (url.pathname === '/api/v1/approvals') {
      return json({data: [{id: 'apr-1', approval_id: 'apr-1', approval_kind: 'tool_invocation', engagement_id: 'eng-1', run_id: 'run-1', node_id: 'n1', status: 'pending', risk: 'high', description: 'Approve lab proof tool', proposed_action_json: JSON.stringify({tool: 'http_fetch', normalized_argv: ['http_fetch', '--url', 'http://lab/'], image_id: 'sha256:deadbeef', scope_rule_count: 2, matched_scope_rule_ids: ['scope-1'], network_mode: 'gateway', effective_l3_caps: {packets_per_second: 10, packet_burst: 20, connections_per_minute: 30, connection_burst: 5, max_concurrent: 2, dns_queries_per_minute: 10, dns_burst: 5}, l3_policy: {segment_name: 'lab', segment_cidr: '10.10.0.0/24', allow: [{target: '10.10.0.5', protocol: 'tcp', port: 8080}]}}), approval_hash: HASH, invocation_hash: HASH, required_classes: ['tool_invocation'], requested_at: '2026-12-27T00:00:00Z', expires_at: '2026-12-27T01:00:00Z'}], total: 1, limit: 20, offset: 0});
    }
    if (url.pathname.startsWith('/api/v1/approvals/') && url.pathname.endsWith('/approve')) return json({approval_id: 'apr-1', status: 'approved'});
    if (url.pathname.startsWith('/api/v1/approvals/') && url.pathname.endsWith('/deny')) return json({approval_id: 'apr-1', status: 'denied'});
    if (url.pathname === '/api/v1/reports') return json({data: [], total: 0, limit: 20, offset: 0});
    if (url.pathname === '/api/v1/reports/x') return json({error: {code: 'not_found', message: 'not found'}}, 404);
    return json({data: [], total: 0, limit: 20, offset: 0, items: [], runs: [], findings: [], approvals: [], evidences: [], artifacts: [], events: [], nodes: [], edges: []});
  });
}

test.describe('UI batch 2', () => {
  test.skip(!ENABLED, 'PWNIX_UI_BATCH2_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'runs.html'))) throw new Error('run npm run build first');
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

  test('RunView tabs/read-only approvals, approvals detail, findings evidence and report status', async ({page}) => {
    test.setTimeout(120_000);
    await seed(page);
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/runs?engagement_id=eng-1&id=run-1`, {waitUntil: 'networkidle'});
    await expect(page.locator('[data-testid="run-tabs"] [role="tab"]')).toHaveCount(6);
    await expect(page.getByTestId('run-approvals-link')).toHaveAttribute('href', /\/en\/approvals\?engagement_id=eng-1/);
    await expect(page.locator('[data-testid="approval-approve"]')).toHaveCount(0);
    await expect(page.locator('[data-testid="approval-deny"]')).toHaveCount(0);
    const stop = page.getByRole('button', {name: /^Stop$/i}).first();
    await expect(stop).toBeDisabled();
    await expect(stop).toHaveAttribute('title', /Stop is available only while the run is active/);
    await page.locator('[data-testid="run-tab-approvals"]').click();
    await expect(page.locator('[data-testid="run-tab-approvals"]')).toHaveAttribute('aria-selected', 'true');
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-runview.png'), fullPage: false});

    await page.goto(`${baseURL}/en/approvals?engagement_id=eng-1&id=apr-1`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('approval-argv')).toContainText('http_fetch');
    await expect(page.getByTestId('approval-detail-hash')).toContainText('sha256:');
    await expect(page.getByText(/sha256:deadbeef/).first()).toBeVisible();
    await expect(page.getByText(/Scope rules/).first()).toBeVisible();
    await expect(page.getByTestId('approval-detail-expiry')).toBeVisible();
    // Approve is now one-click; the deny control still opens a confirm dialog.
    await page.getByTestId('approval-deny').click();
    await expect(page.getByRole('dialog')).toBeVisible();

    await page.goto(`${baseURL}/en/findings?engagement_id=eng-1`, {waitUntil: 'networkidle'});
    const findingsBody = await page.locator('body').innerText();
    expect(findingsBody).toContain('Target proof finding');
    expect(findingsBody).not.toContain(OPERATOR_SENTINEL);
    await page.getByTestId('finding-evidence-button').first().click();
    const plain = page.locator('[data-testid="evidence-plaintext-art-flag"]');
    await expect(plain).toContainText(TARGET_FLAG);

    await page.goto(`${baseURL}/en/reports?engagement_id=eng-1&run_id=run-1`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('report-status-badge')).toContainText(/Final report/i);
    await expect(page.getByTestId('report-sections')).toContainText(/Summary/i);
    if (SCREEN_DIR) {
      await page.setViewportSize({width: 390, height: 844});
      await page.goto(`${baseURL}/en/approvals?engagement_id=eng-1&id=apr-1`, {waitUntil: 'networkidle'});
      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
      await page.screenshot({path: join(SCREEN_DIR, 'en-390-approvals.png'), fullPage: false});
    }
  });
});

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
const ENABLED = process.env.PWNIX_UI_LATE_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_LATE_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; late milestone browser checks skipped.');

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
      window.localStorage.setItem('rt_token', 'late-token');
      window.localStorage.setItem('rt_ui_mode', 'advanced');
      window.localStorage.setItem('rt_theme', 'dark');
    } catch {}
  });
  const requests = [];
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    let body = null;
    try { body = req.postDataJSON(); } catch { body = req.postData(); }
    const record = {method, path: url.pathname, url: url.toString(), body};
    requests.push(record);
    const json = (payload, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(payload)});
    const text = (payload, contentType = 'text/plain', headers = {}) => route.fulfill({status: 200, contentType, headers, body: payload});
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/health') return json({status: 'ok'});
    if (handler) {
      const handled = await handler({method, path: url.pathname, url, body, record, json, text, route});
      if (handled === true) return;
    }
    return json({data: [], total: 0, limit: 20, offset: 0});
  });
  return {requests};
}

test.describe('UI late milestone pages', () => {
  test.skip(!ENABLED, 'PWNIX_UI_LATE_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'attack-coverage.html'))) throw new Error('run npm run build first');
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

  test('attack coverage shows mapped legend, skip reason and downloads Navigator via API', async ({page}) => {
    const {requests} = await seed(page, async ({method, path, json, text}) => {
      if (method === 'GET' && path === '/api/v1/attack-coverage/techniques') {
        await json({data: [
          {ID: 'T1005', Tactic: 'TA0009', Name: 'Data from Local System', Status: 'implemented', Mechanism: 'session_collect', Note: 'implemented mechanism'},
          {ID: 'T1056', Tactic: 'TA0009', Name: 'Input Capture', Status: 'deferred', Mechanism: 'skip record', Note: 'invasive, no detection value'},
        ]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/attack-coverage/platform') {
        await json({
          matrix: 'enterprise', attack_version: 'v20', sources: ['linux_enum'],
          tactics: [{tactic_id: 'TA0009', tactic_name: 'Collection', total_techniques: 4, executable: 1, mapped: 2, skipped: 1, excluded: 0, unmapped: 0, executable_pct: 25, mapped_pct: 50, skipped_pct: 25}],
          techniques: [{technique_id: 'T1005', name: 'Data from Local System', tactic_id: 'TA0009', tactic_name: 'Collection', status: 'executable', refs: [{technique_id: 'T1005', source_kind: 'tool', source_name: 'linux_enum', executable: true, verified: true}]}],
          skips: [{name: 'Input Capture', kind: 'invasive', reason: 'No keylogging or GUI input capture', plan_origin: 'M10', technique_id: 'T1056', platform: 'enterprise'}],
        });
        return true;
      }
      if (method === 'GET' && path === '/api/v1/attack-coverage/platform/navigator') {
        await text(JSON.stringify({name: 'layer'}), 'application/json', {'Content-Disposition': 'attachment; filename="attack-navigator-layer.json"'});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/attack-coverage/reports') {
        await json({data: [{id: 'rep-1', run_id: 'run-1', size: 128, sha256: 'abc', created_at: NOW}]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/attack-coverage/reports/rep-1/navigator') {
        await text(JSON.stringify({name: 'report-layer'}), 'application/json', {'Content-Disposition': 'attachment; filename="attack-navigator-layer.json"'});
        return true;
      }
      return false;
    });
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/attack-coverage`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('coverage-status-legend')).toContainText(EN.AttackCoverage.legendMapped);
    await expect(page.getByTestId('coverage-techniques-table')).toContainText('T1005');
    await expect(page.getByTestId('coverage-techniques-table')).toContainText('invasive, no detection value');
    await expect(page.getByTestId('coverage-skip-reasons')).toContainText('No keylogging or GUI input capture');
    await expect(page.getByTestId('platform-coverage-table')).toContainText('25.00');
    await page.getByTestId('platform-navigator-export').click();
    await expect.poll(() => requests.filter((r) => r.path === '/api/v1/attack-coverage/platform/navigator').length).toBe(1);
    expect(requests.find((r) => r.path === '/api/v1/attack-coverage/platform/navigator').url).toContain('matrix=enterprise');
    await page.locator('#coverage-run-id').fill('run-1');
    await page.getByRole('button', {name: EN.AttackCoverage.load, exact: true}).click();
    await expect(page.getByTestId('coverage-reports-table')).toContainText('rep-1');
    await page.getByTestId('coverage-reports-table').getByRole('button', {name: EN.AttackCoverage.downloadNavigator}).click();
    await expect.poll(() => requests.filter((r) => r.path === '/api/v1/attack-coverage/reports/rep-1/navigator').length).toBe(1);
    await expect(page.getByTestId('platform-coverage-table')).toContainText('50.00');
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-attack-coverage.png'), fullPage: false});
    await page.goto(`${baseURL}/vi/attack-coverage`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('coverage-status-legend')).toContainText(VI.AttackCoverage.legendMapped);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
  });

  test('partner shows target evidence/flags, custody only when returned and keeps secrets absent', async ({page}) => {
    const TARGET_FLAG = 'PARTNER_TARGET_FLAG_SENTINEL';
    const TARGET_PROOF = 'PARTNER_TARGET_PROOF_SENTINEL';
    const OPERATOR_SECRET = 'PARTNER_OPERATOR_SECRET_SENTINEL';
    const {requests} = await seed(page, async ({method, path, json, text}) => {
      if (method === 'GET' && path === '/api/v1/engagements') {
        await json([{id: 'eng-1', name: 'Partner Lab', client: 'lab', contract_ref: 'lab', authorized_by: 'operator', valid_from: NOW, valid_to: NOW, status: 'active', notes: '', profile: 'web', environment: 'lab', created_at: NOW, updated_at: NOW}]);
        return true;
      }
      if (method === 'GET' && path === '/api/v1/settings/anonymity') {
        await json({enabled: true, socks_port: 9050, dns_port: 5353, control_port: 9051, control_enabled: true, has_control_password: true, bridge_transport: '', has_bridges: true, bootstrap_timeout_seconds: 120, max_retry_attempts: 5, retry_base_ms: 2000, retry_max_ms: 60000, rotation_strategy: 'socks_credentials', request_timeout_seconds: 60, oast_mode: 'disabled', updated_at: NOW, updated_by: 'operator', control_password: OPERATOR_SECRET});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/partner') {
        await json({partner: {engagement_id: 'eng-1', partner_name: 'Partner Lab', target_kind: 'web', authorization_record_artifact_id: 'art-auth', partner_contact: 'soc@example.test', blue_team_telemetry: 'available', egress_mode: 'tor_only', jump_host_endpoint: '', jump_host_credential_ref: '', source_max_total_bytes: 1024, source_chunk_bytes: 256, source_max_files: 10, retention_days: 30, created_at: NOW, updated_at: NOW}, targets: [{id: 't-1', engagement_id: 'eng-1', label: 'web', kind: 'url', endpoint: 'https://lab.example', port: 443, protocol: 'tcp', fingerprint_kind: 'tls', expected_fingerprint: 'sha256:aa', scope_rule_id: 's1', credential_ref: '', platform_target_id: '', created_at: NOW}], tor: {engagement_id: 'eng-1', enabled: true, socks_username: 'u', circuit_generation: 2, exit_fingerprint_hash: 'hash', last_bootstrap_percent: 100, created_at: NOW, updated_at: NOW, auth_secret: OPERATOR_SECRET}, source_summary: {files: 1, bytes: 1024, languages: ['js'], manifest_sha256: 'm', findings: 1}});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/partner/collections') {
        await json({collections: [
          {id: 'col-1', run_id: 'run-1', operation_id: 'op-1', category: 'flag', artifact_id: 'art-1', sha256: 'aa', size_bytes: 10, custody_status: 'operator_custody', retention_until: NOW, created_at: NOW},
          {id: 'col-2', run_id: 'run-1', operation_id: 'op-1', category: 'key', artifact_id: 'art-2', sha256: 'bb', size_bytes: 10, retention_until: NOW, created_at: NOW},
        ]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/partner/reports') {
        await json({reports: [{id: 'rep-1', run_id: 'run-1', size: 512, provenance: 'partner_dev_report:eng-1', created_at: NOW}]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/partner/operations') {
        await json({operations: [{id: 'op-1', engagement_id: 'eng-1', run_id: 'run-1', node_id: 'n1', kind: 'dev_report', plane: 'partner', status: 'completed', failure_reason: '', jump_session_id: '', anonymity_profile_hash: 'hash', auth_token: OPERATOR_SECRET}]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/partner/operations/op-1/anonymity') {
        await json({proofs: [{id: 'proof-1', operation_id: 'op-1', status: 'passed', exit_fingerprint_hash: 'hash'}]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/partner/operations/op-1/scorecard') {
        await json({total: 2, detected: 1, missed: 1, unknown: 0, detection_rate: 50, mttd_seconds: 30, high_impact_detected: 1, high_impact_missed: 0, status: 'partial'});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/partner/operations/op-1/flags') {
        await json({flags: [{id: 'f-1', label: 'flag', path: '/flag', filename: 'flag.txt', format: 'text', sha256: 'cc', chain: 'evm', key_type: 'flag', fingerprint: 'fp', raw_value: TARGET_FLAG, captured: true}]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/evidence') {
        await json({data: [
          {id: 'ev-target', engagement_id: 'eng-1', class: 'target_evidence', secret_class: 'target_evidence', kind: 'flag', format: 'text', chain: '', address: '', source: 'partner', artifact_id: 'art-flag', masked_preview: '****', raw_available: true, custody: 'operator_custody', exempt: false, retention_until: NOW, captured_at: NOW, provenance_json: {}},
          {id: 'ev-op', engagement_id: 'eng-1', class: 'operator', secret_class: 'operator', kind: 'token', format: 'text', chain: '', address: '', source: 'operator', artifact_id: 'art-op', masked_preview: '[MASKED:operator]', raw_available: false, exempt: false, retention_until: NOW, captured_at: NOW, provenance_json: {}},
        ]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/evidence/ev-target/raw') {
        await text(TARGET_PROOF);
        return true;
      }
      return false;
    });
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/partner?engagement_id=eng-1`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('partner-anonymity-limits')).toContainText('does not make activity invisible');
    await expect(page.getByTestId('partner-control-secret')).toBeVisible();
    await expect(page.getByTestId('partner-collections')).toContainText('operator_custody');
    await expect(page.getByTestId('partner-collections')).toContainText(EN.Partner.custodyNotReturned);
    await expect(page.getByTestId('partner-reports')).toContainText('rep-1');
    await expect(page.getByTestId('partner-flag-raw-f-1')).toContainText(TARGET_FLAG);
    await expect(page.getByTestId('partner-evidence')).toBeVisible();
    await page.getByTestId('evidence-reveal-ev-target').click();
    await expect(page.getByTestId('evidence-raw-ev-target')).toContainText(TARGET_PROOF);
    await expect(page.getByTestId('evidence-reveal-ev-op')).toBeDisabled();
    const body = await page.locator('body').innerText();
    expect(body).not.toContain(OPERATOR_SECRET);
    expect(requests.some((r) => r.method === 'POST' && r.path.endsWith('/partner/retention/purge'))).toBe(false);
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-partner.png'), fullPage: false});
  });

  test('all late-milestone static routes have page entries and render in EN/VI shells', async ({page}) => {
    const routes = ['attack-coverage', 'partner', 'sessions', 'cloud', 'research', 'system', 'crypto', 'impact', 'autonomous-apt', 'implants', 'playbooks', 'policy'];
    for (const route of routes) {
      for (const locale of ['en', 'vi']) {
        const response = await page.request.get(`${baseURL}/${locale}/${route}`);
        expect(response.status(), `${locale}/${route}`).toBe(200);
        const html = await response.text();
        expect(html, `${locale}/${route}`).toContain('__next');
      }
    }
  });
});

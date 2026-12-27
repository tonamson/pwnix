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
const ENABLED = process.env.PWNIX_UI_KNOWLEDGE_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_KNOWLEDGE_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; knowledge browser checks skipped.');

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
      window.localStorage.setItem('rt_token', 'knowledge-token');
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
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') return route.fulfill({status: 204});
    if (url.pathname === '/api/v1/health') return json({status: 'ok'});
    if (handler) {
      const handled = await handler({method, path: url.pathname, url, body, record, json, route});
      if (handled === true) return;
    }
    return json({data: [], total: 0, limit: 20, offset: 0});
  });
  return {requests};
}

test.describe('UI knowledge pages', () => {
  test.skip(!ENABLED, 'PWNIX_UI_KNOWLEDGE_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'stats.html'))) throw new Error('run npm run build first');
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

  test('stats is consolidated with unit chart, estimated flag, totals row and no duplicate overview cards', async ({page}) => {
    const totals = {requests: 3, estimated_requests: 1, input_tokens: 120, output_tokens: 45, cache_read_tokens: 10, cache_write_tokens: 0, reasoning_tokens: 0, total_tokens: 175, latency_ms: 250, avg_latency_ms: 83};
    const row = {agent_role: 'recon', requests: 2, estimated_requests: 1, input_tokens: 100, output_tokens: 40, cache_read_tokens: 10, cache_write_tokens: 0, reasoning_tokens: 0, total_tokens: 150, latency_ms: 200, avg_latency_ms: 100};
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/stats/usage') {
        await json({group_by: 'agent_role', data: [row], totals, limit: 100, offset: 0});
        return true;
      }
      return false;
    });
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/stats`, {waitUntil: 'networkidle'});
    await expect(page.locator('form')).toHaveCount(1);
    await expect(page.getByTestId('stats-chart-unit')).toContainText(EN.Stats.chartUnit);
    await expect(page.getByTestId('stats-estimated-badge')).toContainText(EN.Stats.estimatedFlag);
    const totalsRow = page.getByTestId('stats-totals-row');
    await expect(totalsRow).toContainText(EN.Stats.totalsRowLabel);
    await expect(totalsRow).toContainText('175');
    const text = await page.locator('body').innerText();
    expect(text).not.toContain(EN.Stats.overviewTitle);
    expect(text).not.toContain(EN.Stats.roleBreakdownTitle);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-stats.png'), fullPage: false});
    await page.goto(`${baseURL}/vi/stats`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('stats-chart-unit')).toContainText(VI.Stats.chartUnit);
  });

  test('logs show verification failure honestly and export JSONL; system tab loads', async ({page}) => {
    const {requests} = await seed(page, async ({method, path, json, route}) => {
      if (method === 'GET' && path === '/api/v1/logs/events') {
        await json({data: [{seq: 7, run_id: 'run-1', ts: NOW, kind: 'run_started', actor_type: 'operator', actor_id: 'op', node_id: 'n1', payload_json: {detail: 'started'}, prev_hash: 'aaa', hash: 'bbb'}], verify: {ok: false, error: 'hash chain mismatch at seq 7'}});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/logs/audit/export') {
        await route.fulfill({status: 200, contentType: 'application/x-ndjson', headers: {'X-Audit-Exported': '1', 'X-Audit-Verify-Ok': 'false'}, body: '{"seq":7}\n'});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/logs/system') {
        await json({files: ['rtd.jsonl'], file: 'rtd.jsonl', entries: [{time: NOW, level: 'info', msg: 'system healthy'}], truncated: false});
        return true;
      }
      return false;
    });
    await page.goto(`${baseURL}/en/logs`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('logs-verify-status')).toContainText(EN.Logs.verifyFailed);
    await expect(page.getByTestId('logs-verify-failed')).toContainText('hash chain mismatch at seq 7');
    expect(await page.locator('body').innerText()).not.toContain(EN.Logs.verifyOk);
    await page.getByRole('button', {name: EN.Logs.auditExportJsonl, exact: true}).click();
    await expect.poll(() => requests.filter((r) => r.path === '/api/v1/logs/audit/export').length).toBe(1);
    await expect(page.getByText(EN.Logs.auditExported).first()).toBeVisible();
    await page.getByRole('tab', {name: EN.Logs.tabSystem}).click();
    await expect(page.getByText('system healthy')).toBeVisible();
  });

  test('providers table never renders raw keys and shows probe/test results', async ({page}) => {
    const MASKED = 'sk****90';
    const PROVIDER = {id: 'prov-1', name: 'DeepSeek V4.1 Flash', protocol: 'openai_chat', base_url: 'https://api.deepseek.example/v1', auth_style: 'bearer', auth_header_name: '', default_model: 'deepseek-v4', models: ['deepseek-v4'], status: 'active', api_key_set: true, api_key_masked: MASKED, extra_header_names: [], created_at: NOW, updated_at: NOW};
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/providers') { await json({data: [PROVIDER]}); return true; }
      if (method === 'POST' && path === '/api/v1/providers/prov-1/probe') {
        await json({streaming_ok: true, reasoning_content: false, tool_calls: false, tool_arguments_json: false, usage_reported: true, finish_reason: 'length', strict_json_ok: false, latency_ms: 42, output_tokens: 256, reasoning_tokens: 0, warnings: ['tool_calls_missing']});
        return true;
      }
      if (method === 'POST' && path === '/api/v1/providers/prov-1/test') {
        await json({ok: true, usage: {input_tokens: 1, output_tokens: 2, cache_read_tokens: 0, cache_write_tokens: 0, reasoning_tokens: 0, total_tokens: 3, estimated: true}});
        return true;
      }
      return false;
    });
    await page.goto(`${baseURL}/en/providers`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('providers-table')).toBeVisible();
    const row = page.getByTestId('provider-row-prov-1');
    await expect(row).toContainText('DeepSeek V4.1 Flash');
    await expect(row).toContainText(MASKED);
    expect(await page.locator('body').innerText()).not.toContain('RAW_PROVIDER_KEY_SENTINEL');
    await row.getByRole('button', {name: EN.Providers.probe}).click();
    const result = page.getByTestId('provider-probe-result');
    await expect(result).toContainText(EN.Providers.probeReportTitle);
    await expect(page.getByTestId('provider-probe-warnings')).toContainText(EN.Providers.probeWarningToolCallsMissing);
    await row.getByRole('button', {name: EN.Providers.test}).click();
    await expect(page.getByTestId('provider-results-prov-1')).toContainText(EN.Providers.testOk);
    await expect(page.getByTestId('provider-results-prov-1')).toContainText(EN.Providers.estimated);
  });

  test('CVE detail shows provenance, license and read-only code with no execute control', async ({page}) => {
    const HIT = {cve_id: 'CVE-2026-0001', title: 'Example flaw', summary: 'Summary text', severity: 'high', cvss_score: 8.1, kev: true, epss: 0.4, status: 'ready', has_poc: true, has_writeup: false, updated_at: NOW};
    const ENTRY = {
      id: 'entry-1', cve_id: 'CVE-2026-0001', title: 'Example flaw', summary: 'Summary text', description: 'Description text', cvss_score: 8.1, cvss_vector: 'CVSS:3.1/AV:N', severity: 'high', cisa_kev: true, kev: true, epss_score: 0.4, epss: 0.4, published_at: NOW, updated_at: NOW, status: 'ready', confidence: 0.8, last_checked_at: NOW, created_at: NOW, vuln_class: 'sql_injection', poc_summary: 'PoC exists', detection: 'Check input', remediation: 'Patch', has_poc: true, has_writeup: false, source_primary: 'NVD', tags: [], prerequisites: [], exploitation_steps: [], references: [], products: [], sources: [{id: 's1', cve_id: 'CVE-2026-0001', kind: 'advisory', url: 'https://example.test/advisory', title: 'Advisory', fetched_at: NOW, license_note: 'CC-BY-4.0', trust: 'verified'}], writeups: [], pocs: [{id: 'poc-1', cve_id: 'CVE-2026-0001', summary: 'Read-only proof script', repo_url: '', file_url: '', language: 'python', license_note: 'MIT', sha256: 'abc123', trust: 'untrusted', source_url: ''}], citations: [{source: 'NVD', url: 'https://example.test/advisory', title: 'Advisory', license_note: 'CC-BY-4.0'}], freshness: {stale: false, last_checked_at: NOW}, freshness_note: '', stale: false, fallback_recommended: false, untrusted: true, trust: 'untrusted',
    };
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/kb/search') {
        await json({items: [HIT], total: 1, limit: 20, offset: 0, sort: 'kev', has_more: false});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/kb/CVE-2026-0001') { await json(ENTRY); return true; }
      if (method === 'GET' && path === '/api/v1/kb/pocs/poc-1') {
        await json({metadata: ENTRY.pocs[0], code_text: 'print("read only poc")', truncated: false, untrusted: true, trust: 'untrusted', text_only: true, sanitized: true, executed: false, size: 24, returned_bytes: 24, citation: ENTRY.citations[0], citations: ENTRY.citations});
        return true;
      }
      return false;
    });
    await page.goto(`${baseURL}/en/cve-library?id=CVE-2026-0001`, {waitUntil: 'networkidle'});
    const detail = page.getByTestId('cve-detail');
    await expect(detail).toBeVisible();
    await expect(detail).toContainText(EN.CveLibrary.detailProvenanceTitle);
    await expect(detail).toContainText('CC-BY-4.0');
    await expect(detail).toContainText('MIT');
    await expect(detail).toContainText(EN.CveLibrary.pocReadonlyNote);
    await page.getByRole('button', {name: EN.CveLibrary.pocPreview}).click();
    await expect(detail.locator('pre code').filter({hasText: 'print("read only poc")'})).toBeVisible();
    await expect(detail).toContainText(EN.CveLibrary.pocExecutedFalse);
    await expect(page.getByRole('button', {name: /execute|run poc/i})).toHaveCount(0);
  });

  test('curator settings are read-only with a link to CVE Research', async ({page}) => {
    const SETTINGS = {enabled: true, interval_minutes: 360, initial_backfill_days: 30, pending_recheck_days: 30, max_items_per_run: 100, token_budget_per_run: 200000, model_routing: {}, model_routing_json: {}, enabled_sources: ['nvd'], enabled_sources_json: ['nvd'], paused: false, last_run_at: null, updated_at: NOW, updated_by: 'operator'};
    const STATUS = {enabled: true, paused: false, settings: SETTINGS, last_run: null, active_run: null, paused_run: null, active_job: null, counts: {total: 0, ready: 0, pending: 0, needs_review: 0, pocs: 0, writeups: 0, stale: 0, kev: 0, has_poc: 0, has_writeup: 0, products: 0, sources: 0}, pending_no_poc: [], pending_no_poc_count: 0, tokens_total: 0, usage: {tokens_total: 0, last_run_tokens: 0}};
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/curator/status') { await json(STATUS); return true; }
      if (method === 'GET' && path === '/api/v1/curator/runs') { await json({data: [], total: 0, limit: 20, offset: 0}); return true; }
      return false;
    });
    await page.goto(`${baseURL}/en/curator`, {waitUntil: 'networkidle'});
    const settings = page.getByTestId('curator-settings-readonly');
    await expect(settings).toBeVisible();
    await expect(settings).toContainText(EN.Curator.readOnlySummary);
    await expect(settings).not.toContainText('Save');
    await expect(settings.locator('input, textarea, form')).toHaveCount(0);
    const link = page.getByTestId('curator-settings-link');
    await expect(link).toHaveAttribute('href', /\/en\/settings\/cve-research$/);
    const body = await page.locator('body').innerText();
    expect(body).toContain(EN.Curator.settingsHint);
  });
});

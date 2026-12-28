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
const ENABLED = process.env.PWNIX_UI_SETTINGS_BROWSER === '1' || Boolean(process.env.PWNIX_UI_SCREENSHOT_DIR);
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
if (!ENABLED) console.log('SKIP: PWNIX_UI_SETTINGS_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset; settings browser checks skipped.');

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
      window.localStorage.setItem('rt_token', 'settings-token');
      window.localStorage.setItem('rt_ui_mode', 'advanced');
      window.localStorage.setItem('rt_theme', 'dark');
    } catch {}
  });
  const requests = [];
  const responses = [];
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const method = req.method();
    let body = null;
    try { body = req.postDataJSON(); } catch { body = req.postData(); }
    const record = {method, path: url.pathname, url: url.toString(), body};
    requests.push(record);
    const json = async (payload, status = 200) => {
      const text = JSON.stringify(payload);
      responses.push({path: url.pathname, method, text});
      return route.fulfill({status, contentType: 'application/json', body: text});
    };
    if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
      return route.fulfill({status: 204});
    }
    if (url.pathname === '/api/v1/health' || url.pathname === '/api/v1/readyz') {
      return json({status: 'ok'});
    }
    if (handler) {
      const handled = await handler({method, path: url.pathname, url, body, record, json, route});
      if (handled === true) return;
    }
    if (url.pathname === '/api/v1/settings/llm-prompt') {
      const suffix = method === 'PUT' && typeof body?.suffix === 'string' ? body.suffix : '';
      return json({
        suffix,
        default_suffix: '',
        is_custom: method === 'PUT',
        max_bytes: 1048576,
      });
    }
    return json({data: [], total: 0, limit: 20, offset: 0, items: []});
  });
  return {requests, responses};
}

const TOOL = {
  name: 'nmap_scan', description: 'Bounded scan', pack: 'recon', class: 'scan', image: 'pwnix/nmap:1', risk: 'high', network_mode: 'gateway', input_schema: {type: 'object'}, requires_approval: true, allowed_roles: ['recon'], timeout_max_s: 60, max_output_bytes: 1048576, version: '1.0', license: 'NPSL', license_note: 'ok', uses_credentials: false, data_inputs: ['target'], gateway_protocols: ['tcp'], approval_class: 'scan', action_classes: {}, attack_technique_ids: ['T1046'],
};

const RATE_SETTINGS = {
  default_requests_per_minute: 0,
  default_dns_queries_per_minute: 0,
  updated_at: NOW,
  updated_by: 'operator',
};

const RETENTION = {
  artifacts_orphan_days: 30, backup_keep_count: 5, backup_max_age_days: 90,
  logs_max_age_days: 30, kb_pending_days: 14, report_days: 90,
  schedule_enabled: true, updated_at: NOW, updated_by: 'operator', last_run: null,
};

const REA = {
  providers: [], license_gated: [],
  pins: {rea_version: '1.0', node_version: '24', image_ref: 'img', image_digest: 'sha256:aa', npm_integrity: 'sha512-aa', base_image_ref: 'base', base_image_digest: 'sha256:bb'},
  capabilities: [],
  lab_limits: {max_concurrent_labs: 1, max_lab_seconds: 3600, max_evidence_item_bytes: 1024, max_evidence_campaign_bytes: 4096},
  acknowledged_commercial_providers: [], updated_at: NOW,
};

const CHANNEL = {
  id: 'ch-1', name: 'Ops Telegram', kind: 'telegram', token_set: true, token_masked: '****',
  chat_ids_json: '["111"]', enabled: true, min_severity: 'medium',
  notify_on_json: '["new_finding"]', engagement_filter_json: '[]', updated_at: NOW,
};

const ANON = {
  enabled: false, socks_port: 9050, dns_port: 5353, control_port: 9051, control_enabled: false,
  has_control_password: false, bridge_transport: '', has_bridges: false, bootstrap_timeout_seconds: 120,
  max_retry_attempts: 5, retry_base_ms: 2000, retry_max_ms: 60000, rotation_strategy: 'socks_credentials',
  request_timeout_seconds: 60, oast_mode: 'disabled', updated_at: NOW, updated_by: 'operator',
};

const CURATOR = {
  enabled: false, interval_minutes: 360, initial_backfill_days: 30, pending_recheck_days: 30,
  max_items_per_run: 100, token_budget_per_run: 200000, model_routing: {}, model_routing_json: {},
  enabled_sources: [], enabled_sources_json: [], paused: false, last_run_at: null, updated_at: NOW, updated_by: 'operator',
};
const CURATOR_STATUS = {
  enabled: false, paused: false, settings: CURATOR, last_run: null, active_run: null, paused_run: null, active_job: null,
  counts: {total: 0, ready: 0, pending: 0, needs_review: 0, pocs: 0, writeups: 0}, pending_no_poc: [], pending_no_poc_count: 0,
  tokens_total: 0, usage: {tokens_total: 0, last_run_tokens: 0},
};

test.describe('UI settings', () => {
  test.skip(!ENABLED, 'PWNIX_UI_SETTINGS_BROWSER/PWNIX_UI_SCREENSHOT_DIR unset');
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

  test('grouped settings shell exposes all 12 tabs, token guidance, EN/VI and 390px layout', async ({page}) => {
    await seed(page, null);
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/settings/general`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('settings-nav')).toBeVisible();
    const tabs = page.locator('[data-settings-tab]');
    await expect(tabs).toHaveCount(12);
    for (const key of ['general', 'rate-limits', 'anonymity', 'cve-research', 'tools', 'platforms', 'cloud', 'lab', 'skills', 'crypto', 'notifications', 'retention']) {
      await expect(page.locator(`[data-settings-tab="${key}"]`)).toHaveCount(1);
    }
    await expect(page.getByTestId('settings-token-guidance')).toContainText('write-only');
    await expect(page.locator('#settings-section-select option')).toHaveCount(12);
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'en-1440-settings.png'), fullPage: false});
    await page.setViewportSize({width: 390, height: 844});
    expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
    await expect(page.locator('#settings-section-select')).toBeVisible();
    await page.goto(`${baseURL}/vi/settings/general`, {waitUntil: 'networkidle'});
    await expect(page.locator('html')).toHaveAttribute('lang', 'vi');
    await expect(page.getByTestId('settings-token-guidance')).toContainText(VI.SettingsGeneral.tokenGuidanceTitle);
    if (SCREEN_DIR) await page.screenshot({path: join(SCREEN_DIR, 'vi-390-settings.png'), fullPage: false});
  });

  test('rate limits show exact server values, zero meaning and Not set instead of client defaults', async ({page}) => {
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/settings/rate-limits') {
        await json(RATE_SETTINGS);
        return true;
      }
      if (method === 'GET' && path === '/api/v1/settings/rate-limits/rules') {
        await json({data: []});
        return true;
      }
      return false;
    });
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/settings/rate-limits`, {waitUntil: 'networkidle'});
    const serverValues = page.getByTestId('rate-server-values');
    await expect(serverValues.getByTestId('rate-server-default_requests_per_minute')).toContainText('0 requests/min');
    await expect(serverValues.getByTestId('rate-server-default_dns_queries_per_minute')).toContainText('0 queries/min (unlimited)');
    await expect(serverValues.getByTestId('rate-server-default_l3_packets_per_second')).toContainText('Not set');
    await expect(page.locator('#rate-default-rpm')).toHaveValue('0');
    await expect(page.locator('#rate-default-burst')).toHaveValue('');
    const summary = await serverValues.innerText();
    expect(summary).not.toMatch(/\b(?:100|200|60|10|2)\b/);
    await page.locator('summary').filter({hasText: EN.RateLimits.advancedSummary}).first().click();
    await expect(page.getByTestId('effective-l3-preview')).toBeVisible();
    await page.goto(`${baseURL}/vi/settings/rate-limits`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('rate-server-default_l3_packets_per_second')).toContainText(VI.RateLimits.notSet);
  });

  test('tools manifest is separate from Callback (OAST) and has no execute control', async ({page}) => {
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/tools') { await json({data: [TOOL]}); return true; }
      if (method === 'GET' && path === '/api/v1/settings/oast') { await json({enabled: false, server_url: '', allow_private: false, token_set: false}); return true; }
      return false;
    });
    await page.goto(`${baseURL}/en/settings/tools`, {waitUntil: 'networkidle'});
    const manifest = page.getByTestId('tool-manifest');
    await expect(manifest).toContainText('nmap_scan');
    await expect(manifest.getByTestId('oast-settings-card')).toHaveCount(0);
    await expect(page.getByTestId('callback-oast-section').getByTestId('oast-settings-card')).toBeVisible();
    await expect(page.getByRole('button', {name: /execute|run tool/i})).toHaveCount(0);
  });

  test('retention cleanup requires typed PURGE confirmation before POST', async ({page}) => {
    const {requests} = await seed(page, async ({method, path, json, body}) => {
      if (method === 'GET' && path === '/api/v1/settings/retention') { await json(RETENTION); return true; }
      if (method === 'POST' && path === '/api/v1/retention/run') {
        await json({job_id: 'job-1', status: 'queued', dry_run: Boolean(body?.dry_run)});
        return true;
      }
      return false;
    });
    await page.goto(`${baseURL}/en/settings/retention`, {waitUntil: 'networkidle'});
    await page.getByRole('button', {name: new RegExp(EN.Retention.runCleanup, 'i')}).click();
    await expect(page.getByTestId('retention-confirm-summary')).toBeVisible();
    const confirm = page.getByTestId('retention-confirm-button');
    await expect(confirm).toBeDisabled();
    await page.getByTestId('retention-confirm-input').fill('purge');
    await expect(confirm).toBeDisabled();
    await page.getByTestId('retention-confirm-input').fill('PURGE');
    await expect(confirm).toBeEnabled();
    expect(requests.filter((r) => r.path === '/api/v1/retention/run')).toHaveLength(0);
    await confirm.click();
    await expect.poll(() => requests.filter((r) => r.path === '/api/v1/retention/run').length).toBe(1);
    const run = requests.find((r) => r.path === '/api/v1/retention/run');
    expect(run.body.dry_run).toBe(false);
  });

  test('platforms expose only assigned_sandbox target mode', async ({page}) => {
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/settings/rea') { await json(REA); return true; }
      if (method === 'GET' && path === '/api/v1/settings/capabilities') { await json({data: []}); return true; }
      if (method === 'GET' && path === '/api/v1/settings/tool-profiles') { await json({data: []}); return true; }
      return false;
    });
    await page.goto(`${baseURL}/en/settings/platforms`, {waitUntil: 'networkidle'});
    const mode = page.getByTestId('platform-target-mode');
    await expect(mode).toContainText('assigned_sandbox');
    const select = mode.locator('select');
    await expect(select).toBeDisabled();
    await expect(select.locator('option')).toHaveCount(1);
    await expect(select.locator('option')).toHaveText('assigned_sandbox');
    const pageText = await page.locator('body').innerText();
    expect(pageText).toContain('assigned_sandbox');
    expect(pageText).not.toMatch(/target mode:\s*(lab|production|partner)/i);
  });

  test('agent skills show read-only content, hash and version with no edit controls', async ({page}) => {
    await seed(page, async ({method, path, json}) => {
      if (method === 'GET' && path === '/api/v1/agents/skills') {
        await json({data: [{name: 'recon', role: 'recon', version: '1.2.3', hash: 'sha256:abc', content: 'read only skill body'}], prompt_schema_version: 'v1'});
        return true;
      }
      return false;
    });
    await page.goto(`${baseURL}/en/settings/skills`, {waitUntil: 'networkidle'});
    const text = await page.locator('body').innerText();
    expect(text).toContain('1.2.3');
    expect(text).toContain('sha256:abc');
    await page.getByRole('button', {name: /show content/i}).click();
    await expect(page.locator('pre')).toContainText('read only skill body');
    await expect(page.locator('textarea')).toHaveCount(0);
    await expect(page.locator('input')).toHaveCount(0);
    await expect(page.getByRole('button', {name: /edit|save|delete|create/i})).toHaveCount(0);
  });

  test('notifications keep Telegram token write-only, redact failures and report honest test results', async ({page}) => {
    const RAW_TOKEN = '123456:RAW_TELEGRAM_SECRET_SENTINEL';
    const rawError = 'send failed bot123456:RAW_TELEGRAM_SECRET_SENTINEL';
    let channels = [CHANNEL];
    const {requests, responses} = await seed(page, async ({method, path, json, body}) => {
      if (method === 'GET' && path === '/api/v1/settings/notifications') {
        await json({data: channels});
        return true;
      }
      if (method === 'POST' && path === '/api/v1/settings/notifications') {
        const created = {...CHANNEL, id: 'ch-2', name: body.name, token_set: true, token_masked: '****'};
        channels = [...channels, created];
        await json(created, 201);
        return true;
      }
      if (method === 'POST' && path === '/api/v1/settings/notifications/ch-1/test') {
        await json({results: [{chat_id: 111, ok: false, error: rawError}]});
        return true;
      }
      if (method === 'GET' && path === '/api/v1/settings/notifications/ch-1/deliveries') {
        await json({data: []});
        return true;
      }
      return false;
    });
    await page.goto(`${baseURL}/en/settings/notifications`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('notification-token-masked').first()).toHaveText('****');
    await expect(page.getByTestId('notification-redaction-preview')).toContainText('[REDACTED]');
    await page.getByRole('button', {name: new RegExp(`^${EN.Notifications.test}$`, 'i')}).click();
    await expect(page.getByTestId('notification-test-results')).toContainText(EN.Notifications.testResultFailed);
    await expect(page.getByTestId('notification-test-results')).toContainText('[REDACTED]');
    expect(await page.locator('body').innerText()).not.toContain('RAW_TELEGRAM_SECRET_SENTINEL');
    await page.getByRole('button', {name: new RegExp(`^${EN.Notifications.addChannel}$`, 'i')}).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel(EN.Notifications.name).fill('New alerts');
    await dialog.getByLabel(EN.Notifications.tokenLabel).fill(RAW_TOKEN);
    await dialog.getByLabel(EN.Notifications.chatIDs).fill('222');
    await page.getByRole('button', {name: EN.Notifications.create, exact: true}).click();
    await expect.poll(() => requests.filter((r) => r.method === 'POST' && r.path === '/api/v1/settings/notifications').length).toBe(1);
    const create = requests.find((r) => r.method === 'POST' && r.path === '/api/v1/settings/notifications');
    expect(create.body.bot_token).toBe(RAW_TOKEN);
    expect(await page.locator('body').innerText()).not.toContain('RAW_TELEGRAM_SECRET_SENTINEL');
    const savedResponses = responses.filter((r) => r.path === '/api/v1/settings/notifications');
    expect(savedResponses.every((r) => !r.text.includes('RAW_TELEGRAM_SECRET_SENTINEL'))).toBe(true);
  });

  test('anonymity secrets are write-only, limits are honest, rotate uses real API', async ({page}) => {
    const BRIDGE_SENTINEL = 'obfs4 192.0.2.1:443 BRIDGE_SECRET_SENTINEL cert=abc';
    let anon = ANON;
    const {requests, responses} = await seed(page, async ({method, path, json, body}) => {
      if (method === 'GET' && path === '/api/v1/settings/anonymity') { await json(anon); return true; }
      if (method === 'PUT' && path === '/api/v1/settings/anonymity') {
        anon = {...anon, has_bridges: Boolean(body.bridges), bridge_transport: body.bridge_transport, control_enabled: body.control_enabled, has_control_password: Boolean(body.control_enabled)};
        await json(anon);
        return true;
      }
      if (method === 'POST' && path === '/api/v1/engagements/eng-1/partner/anonymity/rotate') { await json({engagement_id: 'eng-1', circuit_generation: 2}); return true; }
      return false;
    });
    await page.goto(`${baseURL}/en/settings/anonymity`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('anonymity-honest-limits')).toContainText('does not');
    await expect(page.getByTestId('anonymity-control-secret')).toBeVisible();
    // The server does not wire a Tor health tester; no dead test button is shown.
    await expect(page.getByRole('button', {name: /test tor/i})).toHaveCount(0);
    await page.locator('#anonymity-bridges').fill(BRIDGE_SENTINEL);
    await page.getByRole('button', {name: new RegExp(EN.Anonymity.save, 'i')}).click();
    await expect.poll(() => requests.filter((r) => r.method === 'PUT' && r.path === '/api/v1/settings/anonymity').length).toBe(1);
    const put = requests.find((r) => r.method === 'PUT' && r.path === '/api/v1/settings/anonymity');
    expect(put.body.bridges).toBe(BRIDGE_SENTINEL);
    await expect(page.locator('#anonymity-bridges')).toHaveValue('');
    expect(await page.locator('body').innerText()).not.toContain('BRIDGE_SECRET_SENTINEL');
    expect(responses.every((r) => !r.text.includes('BRIDGE_SECRET_SENTINEL'))).toBe(true);
    await page.locator('#anonymity-rotate-engagement').fill('eng-1');
    await page.getByRole('button', {name: new RegExp(EN.Anonymity.rotateButton, 'i')}).click();
    await expect.poll(() => requests.filter((r) => r.path === '/api/v1/engagements/eng-1/partner/anonymity/rotate').length).toBe(1);
    await expect(page.getByText(/generation 2/i)).toBeVisible();
  });

  test('CVE provider API key stays write-only and the recommended preset saves exact defaults', async ({page}) => {
    const KEY_SENTINEL = 'CVE_PROVIDER_KEY_SENTINEL';
    const providers = [];
    const {requests, responses} = await seed(page, async ({method, path, json, body}) => {
      if (method === 'GET' && path === '/api/v1/settings/cve-research') {
        await json({enabled_sources: ['nvd'], cache_ttl_sec: 3600, fresh_since_days: 7, auto_web_research: false, watch_interval_hours: 24, research_allowlist: [], default_quota_per_minute: 30, updated_at: NOW, providers});
        return true;
      }
      if (method === 'POST' && path === '/api/v1/settings/cve-research/providers') {
        const created = {id: 'p-1', kind: body.kind ?? 'nvd', name: body.name ?? '', base_url: body.base_url ?? '', enabled: body.enabled !== false, api_key_set: Boolean(body.api_key), api_key_masked: '****', extra_headers: {}, extra_header_names: [], created_at: NOW, updated_at: NOW};
        providers.push(created);
        await json(created, 201);
        return true;
      }
      if (method === 'GET' && path === '/api/v1/settings/cve-research/curator') { await json(CURATOR); return true; }
      if (method === 'GET' && path === '/api/v1/curator/status') { await json(CURATOR_STATUS); return true; }
      if (method === 'PUT' && path === '/api/v1/settings/cve-research/curator') {
        await json({...CURATOR, ...body, updated_at: NOW});
        return true;
      }
      return false;
    });
    await page.goto(`${baseURL}/en/settings/cve-research`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('curator-recommended-preset')).toContainText(/optional/i);
    await page.getByRole('button', {name: EN.CveResearch.curatorEnableRecommended, exact: true}).click();
    await expect.poll(() => requests.filter((r) => r.method === 'PUT' && r.path === '/api/v1/settings/cve-research/curator').length).toBe(1);
    const preset = requests.find((r) => r.method === 'PUT' && r.path === '/api/v1/settings/cve-research/curator');
    expect(preset.body).toMatchObject({enabled: true, enabled_sources: [], interval_minutes: 360, initial_backfill_days: 30, max_items_per_run: 100, token_budget_per_run: 200000});
    await page.locator('summary').filter({hasText: EN.CveResearch.cveResearchAdvancedSummary}).first().click();
    await page.getByRole('button', {name: new RegExp(`^${EN.CveResearch.addProvider}$`, 'i')}).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('input[id$="-name"]').fill('NVD key');
    await dialog.locator('input[id$="-api-key"]').fill(KEY_SENTINEL);
    await dialog.getByRole('button', {name: EN.CveResearch.createProvider, exact: true}).click();
    await expect.poll(() => requests.filter((r) => r.method === 'POST' && r.path === '/api/v1/settings/cve-research/providers').length).toBe(1);
    const create = requests.find((r) => r.method === 'POST' && r.path === '/api/v1/settings/cve-research/providers');
    expect(create.body.api_key).toBe(KEY_SENTINEL);
    await expect(page.getByText('****')).toBeVisible();
    expect(await page.locator('body').innerText()).not.toContain(KEY_SENTINEL);
    expect(responses.every((r) => !r.text.includes(KEY_SENTINEL))).toBe(true);
  });

  test('global AI system prompt loads default, saves custom override and resets', async ({page}) => {
    const DEFAULT_PROMPT = '# Default AI system prompt\nBe direct and complete.';
    const CUSTOM_PROMPT = '# Custom AI system prompt\nAnswer in Vietnamese.';
    let custom = false;
    const {requests} = await seed(page, async ({method, path, json, body}) => {
      if (path !== '/api/v1/settings/llm-prompt') return false;
      if (method === 'GET') {
        await json({
          suffix: custom ? CUSTOM_PROMPT : DEFAULT_PROMPT,
          default_suffix: DEFAULT_PROMPT,
          is_custom: custom,
          max_bytes: 1048576,
        });
        return true;
      }
      if (method === 'PUT') {
        custom = true;
        await json({
          suffix: body.suffix,
          default_suffix: DEFAULT_PROMPT,
          is_custom: true,
          max_bytes: 1048576,
        });
        return true;
      }
      if (method === 'DELETE') {
        custom = false;
        await json({
          suffix: DEFAULT_PROMPT,
          default_suffix: DEFAULT_PROMPT,
          is_custom: false,
          max_bytes: 1048576,
        });
        return true;
      }
      return false;
    });
    await page.setViewportSize({width: 1440, height: 900});
    await page.goto(`${baseURL}/en/settings/general`, {waitUntil: 'networkidle'});
    const card = page.getByTestId('settings-global-system-prompt');
    await expect(card).toBeVisible();
    await expect(card).toContainText(EN.SettingsGeneral.globalPromptTitle);
    await expect(card).toContainText(EN.SettingsGeneral.globalPromptDefaultBadge);
    await expect(card.getByTestId('global-prompt-textarea')).toHaveValue(DEFAULT_PROMPT);
    await expect(card.getByTestId('global-prompt-save')).toBeDisabled();

    await card.getByTestId('global-prompt-textarea').fill(CUSTOM_PROMPT);
    await expect(card.getByTestId('global-prompt-save')).toBeEnabled();
    await card.getByTestId('global-prompt-save').click();
    await expect.poll(() => requests.filter((r) => r.method === 'PUT' && r.path === '/api/v1/settings/llm-prompt').length).toBe(1);
    const put = requests.find((r) => r.method === 'PUT' && r.path === '/api/v1/settings/llm-prompt');
    expect(put.body).toEqual({suffix: CUSTOM_PROMPT});
    await expect(card).toContainText(EN.SettingsGeneral.globalPromptCustomBadge);
    await expect(card.getByTestId('global-prompt-textarea')).toHaveValue(CUSTOM_PROMPT);

    await card.getByTestId('global-prompt-reset').click();
    await expect.poll(() => requests.filter((r) => r.method === 'DELETE' && r.path === '/api/v1/settings/llm-prompt').length).toBe(1);
    await expect(card.getByTestId('global-prompt-textarea')).toHaveValue(DEFAULT_PROMPT);
    await expect(card).toContainText(EN.SettingsGeneral.globalPromptDefaultBadge);

    await page.goto(`${baseURL}/vi/settings/general`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('settings-global-system-prompt')).toContainText(VI.SettingsGeneral.globalPromptTitle);
  });
});

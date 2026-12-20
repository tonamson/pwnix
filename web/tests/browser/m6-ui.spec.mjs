import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const SMOKE_ENABLED =
  typeof (process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE) === 'string' &&
  (process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE).trim() !== '';

if (!SMOKE_ENABLED) {
  console.log('SKIP: PWNIX_WEB_BROWSER_SMOKE is unset; skipping M6 UI browser smoke.');
}

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.webp': 'image/webp',
  '.map': 'application/json; charset=utf-8',
};

let server;
let baseURL = '';

function isFile(candidate) {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function resolveStaticFile(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\0')) return null;
  const segments = decoded.split('/').filter(Boolean);
  if (segments.some((segment) => segment === '..' || segment === '.')) return null;
  const rel = segments.join('/');
  const candidates = [];
  if (rel === '') {
    candidates.push(join(OUT_DIR, 'index.html'));
  } else {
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

test.describe('M6 UI browser smoke', () => {
  test.skip(!SMOKE_ENABLED, 'SKIP: PWNIX_WEB_BROWSER_SMOKE is unset; browser smoke skipped');

  test.beforeAll(async () => {
    if (!SMOKE_ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'settings', 'tools.html'))) {
      throw new Error(
        `Static export not found at ${OUT_DIR}; build the web app before running the browser smoke.`,
      );
    }
    server = createServer((req, res) => {
      try {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (url.pathname === '/favicon.ico' && !resolveStaticFile('/favicon.ico')) {
          res.statusCode = 204;
          res.end();
          return;
        }
        const file = resolveStaticFile(url.pathname);
        if (!file) {
          res.statusCode = 404;
          res.setHeader('Content-Type', 'text/plain');
          res.end('not found');
          return;
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', MIME[extname(file)] ?? 'application/octet-stream');
        res.end(readFileSync(file));
      } catch {
        res.statusCode = 500;
        res.end('error');
      }
    });
    await new Promise((resolvePromise, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolvePromise);
    });
    const address = server.address();
    baseURL = `http://127.0.0.1:${address.port}`;
  });

  test.afterAll(async () => {
    if (!server) return;
    await new Promise((resolvePromise) => server.close(resolvePromise));
    server = null;
  });

  function trackErrors(page) {
    const errors = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(`console: ${msg.text()}`);
    });
    return errors;
  }

  async function mockApi(page, handler) {
    const requests = [];
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        // Keep the session seeded by this test, including the disconnected case.
        return route.fulfill({status: 204});
      }
      const rawBody = request.postData();
      let body = null;
      if (rawBody) {
        try {
          body = JSON.parse(rawBody);
        } catch {
          body = rawBody;
        }
      }
      const ctx = {
        method: request.method(),
        path: url.pathname,
        search: url.search,
        params: url.searchParams,
        body,
        rawBody,
      };
      requests.push(ctx);
      let result;
      try {
        result = await handler(ctx);
      } catch (err) {
        result = {status: 500, body: {error: {code: 'mock_failed', message: String(err)}}};
      }
      if (!result) {
        await route.fulfill({
          status: 404,
          contentType: 'application/json',
          body: JSON.stringify({
            error: {code: 'not_found', message: `unmocked ${ctx.method} ${ctx.path}`},
          }),
        });
        return;
      }
      if (result.delayMs) {
        await new Promise((resolvePromise) => setTimeout(resolvePromise, result.delayMs));
      }
      await route.fulfill({
        status: result.status ?? 200,
        contentType: 'application/json',
        headers: {'Cache-Control': 'no-store'},
        body: JSON.stringify(result.body ?? null),
      });
    });
    return requests;
  }

  async function gotoOperator(page, path) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'browser-smoke-operator-token');
      } catch {
        // Ignore unavailable localStorage.
      }
    });
    await page.goto(`${baseURL}${path}`, {waitUntil: 'domcontentloaded'});
  }

  const NmapTool = {
    name: 'nmap_scan',
    description: 'Gateway-mode nmap connect scan',
    pack: 'apt-internal',
    class: 'apt',
    image: 'pwnix-tools-apt:local',
    risk: 'high',
    network_mode: 'gateway',
    input_schema: {
      type: 'object',
      additionalProperties: false,
      properties: {target: {type: 'string'}},
    },
    requires_approval: true,
    allowed_roles: ['recon', 'analyst'],
    timeout_max_s: 300,
    max_output_bytes: 262144,
    version: '7.94',
    license: 'NPSL 0.95',
    license_note: 'internal-only, not redistributed <b>not-html</b>',
    uses_credentials: false,
    data_inputs: ['wordlist_id'],
    gateway_protocols: ['tcp', 'udp'],
    approval_class: 'scan',
    action_classes: {_default: 'scan', discover: 'recon'},
    attack_technique_ids: ['T1046', 'T1595'],
  };

  const InteractshTool = {
    name: 'interactsh_poll',
    description: 'Register and poll OAST interactions',
    pack: 'web-phase2',
    class: 'web_research',
    image: '',
    risk: 'high',
    network_mode: 'local',
    input_schema: {
      type: 'object',
      additionalProperties: false,
      properties: {action: {type: 'string'}},
    },
    requires_approval: true,
    allowed_roles: ['analyst', 'exploit', 'verifier'],
    timeout_max_s: 30,
    max_output_bytes: 65536,
    version: '1',
    internal: true,
    license: 'MIT',
    license_note: 'Interactsh MIT; internal OAST control-plane tool',
    approval_class: 'web_scan',
    action_classes: {_default: 'web_scan'},
    attack_technique_ids: ['T1190'],
    uses_credentials: false,
  };

  const OastSettings = {
    enabled: true,
    server_url: 'https://oast.example.test',
    allow_private: false,
    token_set: true,
  };

  const L3Proposal = {
    tool: 'nmap_scan',
    args: {target: '172.31.240.10', ports: '3000'},
    normalized_argv: [
      '/usr/bin/nmap',
      '-n',
      '-Pn',
      '-sT',
      '-p',
      '3000',
      '--',
      '172.31.240.10',
    ],
    image: 'pwnix-tools-apt:local',
    image_id: 'sha256:' + 'a'.repeat(64),
    scope_rule_count: 4,
    network_mode: 'gateway',
    risk: 'high',
    class: 'apt',
    approval_class: 'recon',
    action_key: 'scan',
    requires_approval: true,
    gateway_protocols: ['tcp'],
    resolved_ips: ['172.31.240.10'],
    matched_scope_rule_ids: ['rule-1'],
    l3_policy: {
      gateway: true,
      network_mode: 'gateway',
      segment_name: 'rt-l3-eng-1',
      segment_id: 'seg-1',
      segment_cidr: '172.30.1.0/24',
      allow: [{ip: '172.31.240.10', port: '3000', protocol: 'tcp'}],
      exclude: ['172.31.240.99'],
      dns_allow: ['app.example.test'],
      rate: {
        packets_per_second: 100,
        packet_burst: 200,
        connections_per_minute: 60,
        connection_burst: 10,
        max_concurrent: 2,
        dns_queries_per_minute: 60,
        dns_burst: 10,
      },
    },
    effective_l3_caps: {
      packets_per_second: 100,
      packet_burst: 200,
      connections_per_minute: 60,
      connection_burst: 10,
      max_concurrent: 2,
      dns_queries_per_minute: 60,
      dns_burst: 10,
    },
  };

  const Engagement = {
    id: 'eng-1',
    name: 'Lab Engagement',
    client: 'Client',
    contract_ref: '',
    authorized_by: 'Tester',
    valid_from: '2026-01-01T00:00:00Z',
    valid_to: '2027-01-01T00:00:00Z',
    status: 'active',
    notes: '',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };

  const RateSettings = {
    default_requests_per_minute: 5,
    default_burst: 2,
    default_max_concurrent: 1,
    default_dns_queries_per_minute: 5,
    default_max_requests_per_run_per_domain: 0,
    default_l3_packets_per_second: 100,
    default_l3_packet_burst: 200,
    default_l3_connections_per_minute: 60,
    default_l3_connection_burst: 10,
    default_l3_max_concurrent: 2,
    default_l3_dns_queries_per_minute: 60,
    default_l3_dns_burst: 10,
    updated_at: '2026-12-18T10:00:00Z',
    updated_by: 'system',
  };

  test('Pwnix uses the available width and exposes searchable desktop and mobile navigation', async ({page}) => {
    const errors = trackErrors(page);
    await mockApi(page, async () => ({body: {data: []}}));
    await page.setViewportSize({width: 1920, height: 900});
    await gotoOperator(page, '/vi');
    await expect(page).toHaveTitle('Pwnix');
    await expect(page.getByRole('link', {name: 'Pwnix'})).toBeVisible();
    await expect(page.locator('link[rel=icon][type="image/svg+xml"]')).toHaveCount(1);
    const rail = page.locator('#app-sidebar-desktop');
    await expect(rail).toHaveCSS('width', '88px');
    await expect(page.locator('main')).toHaveCSS('width', '1832px');
    await page.keyboard.press('Control+k');
    const search = page.getByRole('searchbox');
    await expect(search).toBeFocused();
    await search.fill('thu vien');
    await expect(page.getByRole('dialog').getByRole('link')).toHaveCount(1);
    await expect(page.getByRole('dialog').getByRole('link')).toHaveText('Thư viện CVE');
    await page.keyboard.press('Escape');
    await expect(search).toBeHidden();
    await page.setViewportSize({width: 375, height: 812});
    await expect(rail).toBeHidden();
    await expect(page.locator('main')).toHaveCSS('width', '375px');
    const menu = page.getByRole('button', {name: 'Mở menu điều hướng'});
    await menu.click();
    await expect(search).toHaveValue('');
    await search.fill('khongkhop');
    await expect(page.getByRole('status')).toHaveText('Không có trang phù hợp.');
    await page.keyboard.press('Escape');
    await expect(menu).toBeFocused();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(375);
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('Pwnix chat expands, resumes a conversation, and sends the attached image with text', async ({page}) => {
    const errors = trackErrors(page);
    const threads = ['Notes', 'Old review'].map((title, i) => ({
      id: 't' + i, title, updated_at: '2026-01-12T09:00:00Z',
    }));
    const requests = await mockApi(page, async ({path, method, body}) => {
      if (path === '/api/v1/assistant/threads') return {body: {data: threads}};
      if (path.endsWith('/messages')) {
        const message = {
          id: 'm1', role: 'operator', thread_id: path.split('/')[5],
          content_json: body ?? {text: path.includes('/t1/') ? 'Previous question' : 'First question'},
          created_at: threads[0].updated_at,
        };
        return method === 'POST' ? {body: {message: {...message, id: 'm2'}}} : {body: {data: [message]}};
      }
      return {body: {data: []}};
    });
    await page.route('**/api/v1/assistant/threads/*/events*', (route) =>
      route.fulfill({contentType: 'text/event-stream', body: ': connected\n\n'}));
    await page.setViewportSize({width: 1440, height: 900});
    await gotoOperator(page, '/en');
    await page.getByRole('button', {name: 'Ask AI'}).click();
    const panel = page.locator('#global-assistant-panel');
    await expect(panel).toHaveCSS('height', '900px');
    await expect(panel).toContainText('First question');
    await expect(panel).not.toContainText('Current page');
    await panel.getByRole('button', {name: 'Full screen'}).click();
    await expect(panel).toHaveCSS('width', '1440px');
    await panel.getByRole('button', {name: 'History'}).click();
    await panel.getByRole('button', {name: /Old review/}).click();
    await expect(panel).toContainText('Previous question');
    await panel.locator('input[type=file]').setInputFiles(join(OUT_DIR, 'apple-icon.png'));
    await expect(panel.getByRole('button', {name: 'Remove image'})).toBeVisible();
    await panel.locator('textarea').fill('Describe the logo');
    await panel.getByRole('button', {name: 'Send', exact: true}).click();
    await expect(panel.locator('article img')).toBeVisible();
    await expect.poll(() => requests.filter((r) => r.method === 'POST' && r.path.endsWith('/messages')).length).toBe(1);
    const sent = requests.find((r) => r.method === 'POST' && r.path.endsWith('/messages'));
    expect(sent.path).toBe('/api/v1/assistant/threads/t1/messages');
    expect(sent.body.text).toBe('Describe the logo');
    expect(sent.body.images[0]).toMatch(/^data:image\/png;base64,/);
    await panel.getByRole('button', {name: 'Restore panel'}).click();
    await expect(panel).not.toHaveCSS('width', '1440px');
    await page.keyboard.press('Escape');
    await expect(panel).toBeHidden();
    expect(errors).toEqual([]);
  });

  test('Tools page shows all metadata, safe text, OAST settings form and no test button', async ({
    page,
  }) => {
    const errors = trackErrors(page);
    let oastState = {...OastSettings};
    const requests = await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/tools' && ctx.method === 'GET') {
        return {body: {data: [NmapTool, InteractshTool]}};
      }
      if (ctx.path === '/api/v1/settings/oast' && ctx.method === 'GET') {
        return {body: oastState};
      }
      if (ctx.path === '/api/v1/settings/oast' && ctx.method === 'PUT') {
        const tokenSet = oastState.token_set || Boolean(ctx.body.token);
        oastState = {
          enabled: ctx.body.enabled,
          server_url: ctx.body.server_url,
          allow_private: ctx.body.allow_private,
          token_set: tokenSet,
        };
        return {body: oastState};
      }
      return null;
    });

    await gotoOperator(page, '/en/settings/tools');
    await expect(page.getByRole('heading', {name: 'Tool catalog'})).toBeVisible();
    const nmapCard = page.locator('li').filter({hasText: 'nmap_scan'}).first();
    await expect(nmapCard).toBeVisible();
    await expect(nmapCard).toContainText('NPSL 0.95');
    await expect(nmapCard).toContainText('internal-only, not redistributed <b>not-html</b>');
    await expect(nmapCard.locator('b')).toHaveCount(0);
    await expect(nmapCard).toContainText('High');
    await expect(nmapCard).toContainText('apt');
    await expect(nmapCard).toContainText('Approval required');
    await expect(nmapCard).toContainText('Recon');
    await expect(nmapCard).toContainText('Analyst');
    await expect(nmapCard).toContainText('Approval class');
    await expect(nmapCard).toContainText('scan');
    await expect(nmapCard).toContainText('Action classes');
    await expect(nmapCard).toContainText('discover');
    await expect(nmapCard).toContainText('T1046');
    await expect(nmapCard).toContainText('T1595');
    await expect(nmapCard).toContainText('Gateway protocols');
    await expect(nmapCard).toContainText('tcp');
    await expect(nmapCard).toContainText('udp');
    await expect(nmapCard).toContainText('Uses credentials');
    await expect(nmapCard).toContainText('Data inputs');
    await expect(nmapCard).toContainText('wordlist_id');
    await expect(nmapCard.getByTestId('tool-network-mode')).toContainText('Gateway (L3)');
    await expect(nmapCard.getByTestId('tool-network-mode')).toHaveAttribute('title', 'gateway');
    const interactshCard = page.locator('li').filter({hasText: 'interactsh_poll'}).first();
    await expect(interactshCard).toContainText('Internal tool');
    await expect(interactshCard.getByTestId('tool-network-mode')).toContainText('Local');

    await expect(page.getByRole('heading', {name: 'OAST / Interactsh'})).toBeVisible();
    const oastCard = page.getByTestId('oast-settings-card');
    await expect(oastCard.getByText('Token stored (write-only)')).toBeVisible();
    await expect(oastCard.getByText('Saved token: •••••••• (hidden)')).toBeVisible();
    await expect(oastCard.getByText(/Only enable this for loopback/)).toBeVisible();
    await expect(page.getByRole('button', {name: /test/i})).toHaveCount(0);
    const tokenInput = page.locator('#oast-token');
    await expect(tokenInput).toHaveAttribute('type', 'password');
    await expect(tokenInput).toHaveAttribute('autocomplete', 'off');
    await expect(tokenInput).toHaveValue('');
    await expect(page.locator('#oast-enabled')).toBeChecked();
    await expect(page.locator('#oast-server-url')).toHaveValue('https://oast.example.test');

    await page.locator('#oast-server-url').fill('https://oast2.example.test');
    await page.getByRole('button', {name: 'Save OAST settings'}).click();
    await expect(oastCard.getByText('OAST settings saved.')).toBeVisible();
    const putsAfterFirst = requests.filter(
      (r) => r.method === 'PUT' && r.path === '/api/v1/settings/oast',
    );
    expect(putsAfterFirst).toHaveLength(1);
    expect(putsAfterFirst[0].body).toEqual({
      enabled: true,
      server_url: 'https://oast2.example.test',
      allow_private: false,
    });
    expect('token' in putsAfterFirst[0].body).toBe(false);
    await expect(tokenInput).toHaveValue('');

    const secretToken = 'browser-smoke-secret-token';
    await tokenInput.fill(secretToken);
    await page.getByRole('button', {name: 'Save OAST settings'}).click();
    await expect.poll(
      () => requests.filter((r) => r.method === 'PUT' && r.path === '/api/v1/settings/oast').length,
    ).toBe(2);
    const putsAfterSecond = requests.filter(
      (r) => r.method === 'PUT' && r.path === '/api/v1/settings/oast',
    );
    expect(putsAfterSecond[1].body.token).toBe(secretToken);
    await expect(tokenInput).toHaveValue('');
    await expect(page.locator('body')).not.toContainText(secretToken);
    await expect(oastCard.getByText('Token stored (write-only)')).toBeVisible();

    await page.locator('#oast-server-url').fill('http://127.0.0.1:8080');
    await page.getByRole('button', {name: 'Save OAST settings'}).click();
    await expect(
      page.getByRole('alert').filter({hasText: 'require allow private'}),
    ).toBeVisible();
    expect(
      requests.filter((r) => r.method === 'PUT' && r.path === '/api/v1/settings/oast'),
    ).toHaveLength(2);

    await page.locator('#oast-allow-private').check();
    await page.getByRole('button', {name: 'Save OAST settings'}).click();
    await expect.poll(
      () => requests.filter((r) => r.method === 'PUT' && r.path === '/api/v1/settings/oast').length,
    ).toBe(3);
    const putsAfterThird = requests.filter(
      (r) => r.method === 'PUT' && r.path === '/api/v1/settings/oast',
    );
    expect(putsAfterThird[2].body).toEqual({
      enabled: true,
      server_url: 'http://127.0.0.1:8080',
      allow_private: true,
    });
    expect('token' in putsAfterThird[2].body).toBe(false);
    await expect(page.locator('body')).not.toContainText(secretToken);
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('Tools page preserves API-unavailable, loading, error, retry and empty states', async ({
    page,
  }) => {
    const errors = trackErrors(page);
    const requests = await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/tools' && ctx.method === 'GET') {
        return {body: {data: [NmapTool]}};
      }
      if (ctx.path === '/api/v1/settings/oast' && ctx.method === 'GET') {
        return {body: OastSettings};
      }
      return null;
    });

    await page.goto(`${baseURL}/en/settings/tools`, {waitUntil: 'domcontentloaded'});
    await expect(page.getByText('Cannot reach the API').first()).toBeVisible();
    await page.waitForTimeout(150);
    expect(requests.filter((r) => r.path === '/api/v1/tools')).toHaveLength(0);
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('Tools loading, error/retry, empty and OAST loading/error/retry states', async ({page}) => {
    const errors = trackErrors(page);
    let toolsCalls = 0;
    let oastCalls = 0;
    const requests = await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/tools' && ctx.method === 'GET') {
        toolsCalls += 1;
        if (toolsCalls === 1) {
          return {
            delayMs: 250,
            status: 500,
            body: {error: {code: 'internal_error', message: 'tools boom'}},
          };
        }
        return {body: {data: []}};
      }
      if (ctx.path === '/api/v1/settings/oast' && ctx.method === 'GET') {
        oastCalls += 1;
        if (oastCalls === 1) {
          return {
            delayMs: 250,
            status: 500,
            body: {error: {code: 'internal_error', message: 'oast boom'}},
          };
        }
        return {body: OastSettings};
      }
      return null;
    });

    await gotoOperator(page, '/en/settings/tools');
    await expect(page.getByText('Loading tool catalog...')).toBeVisible();
    await expect(page.getByText('Loading OAST settings...')).toBeVisible();
    await expect(page.getByText('Could not load tools')).toBeVisible();
    await expect(page.getByText(/tools boom/)).toBeVisible();
    await expect(page.getByText('Could not load OAST settings')).toBeVisible();
    await expect(page.getByText(/oast boom/)).toBeVisible();
    expect(requests.length).toBeGreaterThanOrEqual(2);

    const oastCard = page.getByTestId('oast-settings-card');
    await oastCard.getByRole('button', {name: 'Retry'}).click();
    await expect(page.locator('#oast-server-url')).toHaveValue('https://oast.example.test');
    expect(oastCalls).toBe(2);

    const toolsError = page.getByRole('alert').filter({hasText: 'Could not load tools'});
    await toolsError.getByRole('button', {name: 'Retry'}).click();
    await expect(page.getByText('No tools available')).toBeVisible();
    expect(toolsCalls).toBe(2);
    const unexpected = errors.filter(
      (entry) => !/Failed to load resource: the server responded with a status of 500/.test(entry),
    );
    expect(unexpected, unexpected.join('\n')).toEqual([]);
  });

  test('Approval inbox renders L3 summary safely and handles malformed/missing JSON', async ({page}) => {
    const errors = trackErrors(page);
    const pendingApprovals = [
      {
        id: 'appr-l3',
        run_id: 'run-1',
        node_id: 'node-1',
        tool_invocation_id: 'inv-1',
        description: 'high tool nmap_scan: Gateway-mode nmap connect scan',
        risk: 'high',
        proposed_action_json: JSON.stringify(L3Proposal),
        invocation_hash: 'sha256:' + 'b'.repeat(64),
        status: 'pending',
        reason: '',
        requested_at: '2026-12-18T10:00:00Z',
        expires_at: '2099-01-01T00:00:00Z',
        decided_at: '0001-01-01T00:00:00Z',
      },
      {
        id: 'appr-malformed',
        run_id: 'run-1',
        node_id: 'node-1',
        tool_invocation_id: 'inv-2',
        description: 'legacy malformed approval',
        risk: 'medium',
        proposed_action_json: '{not-json',
        invocation_hash: '',
        status: 'pending',
        reason: '',
        requested_at: '2026-12-18T10:00:00Z',
        expires_at: '2099-01-01T00:00:00Z',
        decided_at: '0001-01-01T00:00:00Z',
      },
      {
        id: 'appr-hostile',
        run_id: 'run-1',
        node_id: 'node-1',
        tool_invocation_id: 'inv-3',
        description: 'hostile text approval',
        risk: 'high',
        proposed_action_json: JSON.stringify({
          tool: '<img src=x onerror="window.__m6Xss=1">',
          normalized_argv: ['/bin/echo', '<script>window.__m6Xss=2</script>'],
          image: 'legacy:local',
          image_id: 'sha256:legacy',
          network_mode: 'proxy',
          scope_rule_count: 1,
        }),
        invocation_hash: '',
        status: 'pending',
        reason: '',
        requested_at: '2026-12-18T10:00:00Z',
        expires_at: '2099-01-01T00:00:00Z',
        decided_at: '0001-01-01T00:00:00Z',
      },
    ];
    await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/approvals' && ctx.method === 'GET') {
        const status = ctx.params.get('status') ?? 'pending';
        return {body: {data: status === 'pending' ? pendingApprovals : []}};
      }
      return null;
    });

    await gotoOperator(page, '/en/approvals');
    await expect(page.getByRole('heading', {name: 'Approvals'})).toBeVisible();
    const l3Card = page.getByRole('button').filter({hasText: 'Gateway-mode nmap connect scan'});
    await l3Card.click();
    const aside = page.locator('aside[aria-label="Approval details"]');
    await expect(aside).toBeVisible();
    await expect(aside.getByTestId('approval-proposal-summary')).toBeVisible();
    await expect(aside).toContainText('nmap_scan');
    await expect(aside).toContainText('/usr/bin/nmap');
    await expect(aside).toContainText('-sT');
    await expect(aside).toContainText('172.31.240.10');
    await expect(aside).toContainText('pwnix-tools-apt:local');
    await expect(aside).toContainText('sha256:' + 'a'.repeat(64));
    await expect(aside).toContainText('Effective risk');
    await expect(aside).toContainText('Effective approval class');
    await expect(aside).toContainText('recon');
    await expect(aside.getByTestId('approval-network-mode')).toContainText('Gateway (L3)');
    await expect(aside).toContainText('Scope rules');
    await expect(aside).toContainText('Matched scope rules');
    await expect(aside).toContainText('rule-1');
    const l3Section = aside.getByTestId('approval-l3-summary');
    await expect(l3Section).toBeVisible();
    await expect(l3Section).toContainText('L3 gateway policy');
    await expect(l3Section.getByTestId('approval-l3-allow-rule')).toContainText('172.31.240.10');
    await expect(l3Section.getByTestId('approval-l3-allow-rule')).toContainText('tcp/3000');
    await expect(l3Section).toContainText('Effective L3 caps');
    const capPairs = [
      ['Packets/second', '100'],
      ['Packet burst', '200'],
      ['Connections/minute', '60'],
      ['Connection burst', '10'],
      ['Max concurrent', '2'],
      ['DNS queries/minute', '60'],
      ['DNS burst', '10'],
    ];
    for (const [label, value] of capPairs) {
      const capLabel = l3Section.locator('dt', {hasText: label}).first();
      await expect(capLabel).toBeVisible();
      await expect(
        capLabel.locator('xpath=following-sibling::dd[1]'),
      ).toHaveText(value);
    }

    await page.getByRole('button').filter({hasText: 'legacy malformed approval'}).click();
    await expect(aside).toContainText(
      'Proposed action JSON could not be parsed; showing raw text.',
    );
    await expect(aside).toContainText('{not-json');

    await page.getByRole('button').filter({hasText: 'hostile text approval'}).click();
    await expect(aside).toContainText('<img src=x onerror="window.__m6Xss=1">');
    await expect(aside).toContainText('<script>window.__m6Xss=2</script>');
    await expect(aside.locator('img')).toHaveCount(0);
    await expect(aside.locator('script')).toHaveCount(0);
    expect(await page.evaluate(() => window.__m6Xss)).toBeUndefined();
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('Rate limits page exposes L3 controls, validation, help and saves all caps', async ({page}) => {
    const errors = trackErrors(page);
    let settings = {...RateSettings};
    const requests = await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/settings/rate-limits' && ctx.method === 'GET') {
        return {body: settings};
      }
      if (ctx.path === '/api/v1/settings/rate-limits' && ctx.method === 'PUT') {
        settings = {...settings, ...ctx.body, updated_by: 'operator'};
        return {body: settings};
      }
      if (ctx.path === '/api/v1/settings/rate-limits/rules' && ctx.method === 'GET') {
        return {body: {data: []}};
      }
      return null;
    });

    await gotoOperator(page, '/en/settings/rate-limits');
    await expect(page.getByRole('heading', {name: 'L3 Gateway Rate Caps'})).toBeVisible();
    await expect(page.getByText(/Lowering these defaults clamps/)).toBeVisible();
    await expect(page.getByText(/invalidates pending gateway approvals/).first()).toBeVisible();
    await expect(page.getByText(/Effective cap = min\(global default, engagement override\)/)).toBeVisible();
    await expect(page.getByText(/Ranges: packets 1–100000/)).toBeVisible();
    for (const [id, min, max] of [
      ['rate-default_l3_packets_per_second', '1', '100000'],
      ['rate-default_l3_packet_burst', '1', '100000'],
      ['rate-default_l3_connections_per_minute', '1', '10000'],
      ['rate-default_l3_connection_burst', '1', '10000'],
      ['rate-default_l3_max_concurrent', '1', '256'],
      ['rate-default_l3_dns_queries_per_minute', '1', '10000'],
      ['rate-default_l3_dns_burst', '1', '10000'],
    ]) {
      const input = page.locator(`#${id}`);
      await expect(input).toBeVisible();
      await expect(input).toHaveAttribute('min', min);
      await expect(input).toHaveAttribute('max', max);
    }

    await page.locator('#rate-default_l3_packets_per_second').fill('50');
    await page.locator('#rate-default_l3_dns_burst').fill('8');
    await page.getByRole('button', {name: 'Save L3 caps'}).click();
    await expect.poll(
      () =>
        requests.filter(
          (r) => r.method === 'PUT' && r.path === '/api/v1/settings/rate-limits',
        ).length,
    ).toBe(1);
    const firstPut = requests.filter(
      (r) => r.method === 'PUT' && r.path === '/api/v1/settings/rate-limits',
    )[0];
    expect(firstPut.body).toEqual({
      default_requests_per_minute: 5,
      default_burst: 2,
      default_max_concurrent: 1,
      default_dns_queries_per_minute: 5,
      default_max_requests_per_run_per_domain: 0,
      default_l3_packets_per_second: 50,
      default_l3_packet_burst: 200,
      default_l3_connections_per_minute: 60,
      default_l3_connection_burst: 10,
      default_l3_max_concurrent: 2,
      default_l3_dns_queries_per_minute: 60,
      default_l3_dns_burst: 8,
    });

    const l3Form = page.locator('form').filter({
      has: page.getByRole('button', {name: 'Save L3 caps'}),
    });
    await l3Form.evaluate((form) => form.setAttribute('novalidate', ''));
    await page.locator('#rate-default_l3_packets_per_second').fill('100001');
    await page.getByRole('button', {name: 'Save L3 caps'}).click();
    await expect(
      page.getByRole('alert').filter({hasText: 'Enter each L3 cap within its allowed range'}).first(),
    ).toBeVisible();
    expect(
      requests.filter(
        (r) => r.method === 'PUT' && r.path === '/api/v1/settings/rate-limits',
      ),
    ).toHaveLength(1);
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('Rate limits page recovers from a load error via Retry', async ({page}) => {
    const errors = trackErrors(page);
    let rateCalls = 0;
    await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/settings/rate-limits' && ctx.method === 'GET') {
        rateCalls += 1;
        if (rateCalls === 1) {
          return {
            status: 500,
            body: {error: {code: 'internal_error', message: 'rate boom'}},
          };
        }
        return {body: RateSettings};
      }
      if (ctx.path === '/api/v1/settings/rate-limits/rules' && ctx.method === 'GET') {
        return {body: {data: []}};
      }
      return null;
    });
    await gotoOperator(page, '/en/settings/rate-limits');
    await expect(page.getByText('Could not load rate limits')).toBeVisible();
    await expect(page.getByText(/rate boom/)).toBeVisible();
    const errorBox = page.getByRole('alert').filter({hasText: 'Could not load rate limits'});
    await errorBox.getByRole('button', {name: 'Retry'}).click();
    await expect(page.getByRole('heading', {name: 'L3 Gateway Rate Caps'})).toBeVisible();
    expect(rateCalls).toBe(2);
    const unexpected = errors.filter(
      (entry) => !/Failed to load resource: the server responded with a status of 500/.test(entry),
    );
    expect(unexpected, unexpected.join('\n')).toEqual([]);
  });

  test('Engagement policy shows live effective L3 preview and preserves cloud fields', async ({
    page,
  }) => {
    const errors = trackErrors(page);
    const globalCaps = {
      packets_per_second: 100,
      packet_burst: 200,
      connections_per_minute: 60,
      connection_burst: 10,
      max_concurrent: 2,
      dns_queries_per_minute: 60,
      dns_burst: 10,
    };
    const policy = {
      engagement_id: 'eng-1',
      approval_mode: 'risk_based',
      passive_sources_enabled: [],
      allowed_packs_tools: [],
      max_rate_per_min: 0,
      auto_web_research: false,
      cve_watch_enabled: false,
      default_budget_tokens: 0,
      l3_gateway_enabled: true,
      l3_max_packets_per_second: 40,
      l3_max_packet_burst: 0,
      l3_max_connections_per_minute: 0,
      l3_max_connection_burst: 0,
      l3_max_concurrent: 0,
      l3_dns_queries_per_minute: 20,
      l3_dns_burst: 0,
      cloud_enabled: true,
      phase3_enabled: true,
      lab_profiles: ['lab-a'],
      updated_at: '2026-12-18T10:00:00Z',
    };
    const effective = {
      engagement_id: 'eng-1',
      l3_gateway_enabled: true,
      effective: {
        packets_per_second: 40,
        packet_burst: 200,
        connections_per_minute: 60,
        connection_burst: 10,
        max_concurrent: 2,
        dns_queries_per_minute: 20,
        dns_burst: 10,
      },
      global: globalCaps,
      override: {
        packets_per_second: 40,
        packet_burst: 0,
        connections_per_minute: 0,
        connection_burst: 0,
        max_concurrent: 0,
        dns_queries_per_minute: 20,
        dns_burst: 0,
      },
      source: {
        packets_per_second: 'override',
        packet_burst: 'global',
        connections_per_minute: 'global',
        connection_burst: 'global',
        max_concurrent: 'global',
        dns_queries_per_minute: 'override',
        dns_burst: 'global',
      },
      clamped: false,
    };
    let savedPolicy = policy;
    const requests = await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/engagements' && ctx.method === 'GET') {
        return {body: {data: [Engagement]}};
      }
      if (ctx.path === '/api/v1/engagements/eng-1' && ctx.method === 'GET') {
        return {body: Engagement};
      }
      if (ctx.path === '/api/v1/engagements/eng-1/scope-rules' && ctx.method === 'GET') {
        return {
          body: {
            data: [
              {
                id: 'rule-1',
                engagement_id: 'eng-1',
                type: 'ip',
                value: '172.31.240.10',
                ports: '3000',
                note: '',
                created_at: '2026-12-18T10:00:00Z',
              },
            ],
          },
        };
      }
      if (ctx.path === '/api/v1/engagements/eng-1/policy' && ctx.method === 'GET') {
        return {body: savedPolicy};
      }
      if (ctx.path === '/api/v1/engagements/eng-1/policy' && ctx.method === 'PUT') {
        savedPolicy = {
          ...savedPolicy,
          ...ctx.body,
          engagement_id: 'eng-1',
          updated_at: '2026-12-18T10:05:00Z',
        };
        return {body: savedPolicy};
      }
      if (
        ctx.path === '/api/v1/settings/rate-limits/effective-l3' &&
        ctx.method === 'GET'
      ) {
        return {body: effective};
      }
      return null;
    });

    await gotoOperator(page, '/en/engagements?id=eng-1');
    await expect(page.getByRole('heading', {name: 'Lab Engagement'})).toBeVisible();
    await page.getByRole('tab', {name: 'Scope & Policy'}).click();
    await expect(page.locator('legend').filter({hasText: 'L3 Gateway'})).toBeVisible();
    await expect(page.getByText(/invalidates pending gateway approvals/)).toBeVisible();
    await expect(page.getByText(/Effective caps preview updates as you edit/)).toBeVisible();
    const packetCell = page
      .getByTestId('l3-effective-packets_per_second')
      .locator('xpath=..');
    await expect(packetCell).toContainText('40');
    await expect(packetCell).toContainText('Engagement override');
    await expect(packetCell).toContainText('Global: 100');
    const burstCell = page.getByTestId('l3-effective-packet_burst').locator('xpath=..');
    await expect(burstCell).toContainText('200');
    await expect(burstCell).toContainText('Inherited (global)');
    await expect(burstCell).toContainText('Global: 200');

    const packetsInput = page.locator('input[id$="-l3_max_packets_per_second"]');
    await packetsInput.fill('150');
    await expect(page.getByTestId('l3-effective-packets_per_second')).toHaveText('100');
    await expect(packetCell).toContainText('Clamped to global');
    await packetsInput.fill('30');
    await expect(page.getByTestId('l3-effective-packets_per_second')).toHaveText('30');
    await expect(packetCell).toContainText('Engagement override');

    await page.getByRole('button', {name: 'Save policy'}).click();
    await expect.poll(
      () =>
        requests.filter(
          (r) => r.method === 'PUT' && r.path === '/api/v1/engagements/eng-1/policy',
        ).length,
    ).toBe(1);
    const put = requests.filter(
      (r) => r.method === 'PUT' && r.path === '/api/v1/engagements/eng-1/policy',
    )[0];
    expect(put.body.l3_gateway_enabled).toBe(true);
    expect(put.body.l3_max_packets_per_second).toBe(30);
    expect(put.body.l3_max_packet_burst).toBe(0);
    expect(put.body.l3_max_connections_per_minute).toBe(0);
    expect(put.body.l3_max_connection_burst).toBe(0);
    expect(put.body.l3_max_concurrent).toBe(0);
    expect(put.body.l3_dns_queries_per_minute).toBe(20);
    expect(put.body.l3_dns_burst).toBe(0);
    expect(put.body.cloud_enabled).toBe(true);
    expect(put.body.phase3_enabled).toBe(true);
    expect(put.body.lab_profiles).toEqual(['lab-a']);
    await expect(page.getByText('Policy saved')).toBeVisible();
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('EN and VI strings render for Tools and Rate Limits', async ({page}) => {
    const errors = trackErrors(page);
    await mockApi(page, async (ctx) => {
      if (ctx.path === '/api/v1/tools' && ctx.method === 'GET') {
        return {body: {data: [NmapTool]}};
      }
      if (ctx.path === '/api/v1/settings/oast' && ctx.method === 'GET') {
        return {body: OastSettings};
      }
      if (ctx.path === '/api/v1/settings/rate-limits' && ctx.method === 'GET') {
        return {body: RateSettings};
      }
      if (ctx.path === '/api/v1/settings/rate-limits/rules' && ctx.method === 'GET') {
        return {body: {data: []}};
      }
      return null;
    });

    await gotoOperator(page, '/vi/settings/tools');
    await expect(page.locator('html')).toHaveAttribute('lang', 'vi');
    await expect(page.getByRole('heading', {name: 'Danh mục công cụ'})).toBeVisible();
    const nmapCard = page.locator('li').filter({hasText: 'nmap_scan'}).first();
    await expect(nmapCard).toContainText('Giấy phép');
    await expect(nmapCard).toContainText('Cần phê duyệt');
    await expect(nmapCard).toContainText('Kỹ thuật ATT&CK');
    await expect(nmapCard).toContainText('Giao thức gateway');
    await expect(nmapCard).toContainText('Dữ liệu đầu vào');
    await expect(nmapCard).toContainText('NPSL 0.95');
    await expect(page.getByRole('heading', {name: 'OAST / Interactsh'})).toBeVisible();
    await expect(page.getByText('Đã lưu token (chỉ ghi)')).toBeVisible();
    await expect(page.getByRole('button', {name: 'Lưu cấu hình OAST'})).toBeVisible();

    await page.goto(`${baseURL}/vi/settings/rate-limits`, {waitUntil: 'domcontentloaded'});
    await expect(page.getByRole('heading', {name: 'Giới hạn tốc độ L3 Gateway'})).toBeVisible();
    await expect(page.getByRole('button', {name: 'Lưu giới hạn L3'})).toBeVisible();
    await expect(page.getByText(/Giới hạn hiệu lực = min/)).toBeVisible();
    expect(errors, errors.join('\n')).toEqual([]);
  });
});

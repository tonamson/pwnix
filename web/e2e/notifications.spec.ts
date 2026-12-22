import {test, expect, type Page, type Route} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const SMOKE_RAW = process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE;
const SMOKE_ENABLED = typeof SMOKE_RAW === 'string' && SMOKE_RAW.trim() !== '';

const OUT_DIR = resolve(process.cwd(), 'out');
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'settings', 'notifications.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'settings', 'notifications.html'));
const RUN_ENABLED = SMOKE_ENABLED || EXPORT_READY;

if (!RUN_ENABLED) {
  console.log(
    'SKIP: static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; skipping notification settings browser checks.',
  );
}

const MESSAGES_DIR = resolve(process.cwd(), 'messages');
const EN = JSON.parse(readFileSync(join(MESSAGES_DIR, 'en.json'), 'utf8')) as {
  Notifications: Record<string, string>;
};
const VI = JSON.parse(readFileSync(join(MESSAGES_DIR, 'vi.json'), 'utf8')) as {
  Notifications: Record<string, string>;
};

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

let server: Server | undefined;
let baseURL = '';

function isFile(candidate: string): boolean {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function resolveStaticFile(pathname: string): string | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\0')) return null;
  const segments = decoded.split('/').filter(Boolean);
  if (segments.some((segment) => segment === '..' || segment === '.')) return null;
  const rel = segments.join('/');
  const candidates: string[] = [];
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

const NOW = '2026-12-22T12:00:00Z';
const RAW_TOKEN = '123456:AAH_RAW_TOKEN_SENTINEL_abcdef';
const RAW_BOT_ERROR = `Telegram rejected request for bot${RAW_TOKEN}`;

type Channel = {
  id: string;
  name: string;
  kind: string;
  token_set: boolean;
  token_masked: string;
  chat_ids_json: string;
  enabled: boolean;
  min_severity: string;
  notify_on_json: string;
  engagement_filter_json: string;
  updated_at: string;
};

function seedChannels(): Channel[] {
  return [
    {
      id: 'ch-1',
      name: 'Ops Telegram',
      kind: 'telegram',
      token_set: true,
      // Deliberately hostile fixture: API contract returns "****"; the UI must
      // still render the literal mask and never trust a raw value here.
      token_masked: RAW_TOKEN,
      raw_token: RAW_TOKEN,
      chat_ids_json: '["111","222"]',
      enabled: true,
      min_severity: 'medium',
      notify_on_json: '["new_finding","finding_verified","chain_created","chain_upgraded"]',
      engagement_filter_json: '["eng-1"]',
      updated_at: NOW,
    } as Channel,
  ];
}

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    headers: {'Cache-Control': 'no-store'},
    body: JSON.stringify(body),
  });
}

test.describe('Settings notifications UI (EN/VI)', () => {
  test.skip(
    !RUN_ENABLED,
    'static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; notification settings browser checks skipped',
  );

  test.beforeAll(async () => {
    if (!RUN_ENABLED) return;
    if (!EXPORT_READY) {
      throw new Error(
        `Static export not found at ${OUT_DIR}; build the web app before running the notification browser check.`,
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
    await new Promise<void>((resolvePromise, reject) => {
      server?.once('error', reject);
      server?.listen(0, '127.0.0.1', resolvePromise);
    });
    const address = server.address();
    if (!address || typeof address === 'string') {
      throw new Error('static server did not bind a TCP address');
    }
    baseURL = `http://127.0.0.1:${address.port}`;
  });

  test.afterAll(async () => {
    if (!server) return;
    await new Promise<void>((resolvePromise) => server?.close(() => resolvePromise()));
    server = undefined;
  });

  function trackErrors(page: Page, allowed: RegExp[] = []): string[] {
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() !== 'error') return;
      const text = msg.text();
      if (allowed.some((pattern) => pattern.test(text))) return;
      errors.push(`console: ${text}`);
    });
    return errors;
  }

  async function gotoOperator(page: Page, path: string) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'browser-smoke-operator-token');
      } catch {
        // Ignore unavailable localStorage.
      }
    });
    await page.goto(`${baseURL}${path}`, {waitUntil: 'domcontentloaded'});
  }

  async function mockNotifications(
    page: Page,
    options: {failCreateName?: string} = {},
  ) {
    let channels = seedChannels();
    const requests: Array<{
      method: string;
      path: string;
      search: string;
      body: Record<string, unknown> | null;
    }> = [];
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const method = request.method();
      const path = url.pathname;
      if (method === 'POST' && path === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      let body: Record<string, unknown> | null = null;
      const raw = request.postData();
      if (raw) {
        try {
          body = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          body = {raw};
        }
      }
      requests.push({method, path, search: url.search, body});

      if (method === 'GET' && path === '/api/v1/settings/notifications') {
        return json(route, {data: channels});
      }
      if (method === 'POST' && path === '/api/v1/settings/notifications') {
        if (options.failCreateName && body?.name === options.failCreateName) {
          return json(
            route,
            {error: {code: 'bad_request', message: `invalid token ${RAW_BOT_ERROR}`}},
            400,
          );
        }
        const created: Channel = {
          id: 'ch-new',
          name: String(body?.name ?? ''),
          kind: 'telegram',
          token_set: true,
          token_masked: RAW_TOKEN,
          chat_ids_json: JSON.stringify(body?.chat_ids ?? []),
          enabled: Boolean(body?.enabled),
          min_severity: String(body?.min_severity ?? 'low'),
          notify_on_json: JSON.stringify(body?.notify_on ?? []),
          engagement_filter_json: JSON.stringify(body?.engagement_filter ?? []),
          updated_at: NOW,
        };
        channels = [...channels, created];
        return json(route, created, 201);
      }
      if (method === 'PUT' && path.startsWith('/api/v1/settings/notifications/')) {
        const id = path.split('/')[5] ?? '';
        const existing = channels.find((item) => item.id === id);
        if (!existing) return json(route, {error: {code: 'not_found', message: 'missing'}}, 404);
        const updated: Channel = {
          ...existing,
          name: String(body?.name ?? existing.name),
          enabled: Boolean(body?.enabled),
          min_severity: String(body?.min_severity ?? existing.min_severity),
          chat_ids_json: JSON.stringify(body?.chat_ids ?? []),
          notify_on_json: JSON.stringify(body?.notify_on ?? []),
          engagement_filter_json: JSON.stringify(body?.engagement_filter ?? []),
          token_masked: RAW_TOKEN,
          updated_at: NOW,
        };
        channels = channels.map((item) => (item.id === id ? updated : item));
        return json(route, updated);
      }
      if (method === 'DELETE' && path.startsWith('/api/v1/settings/notifications/')) {
        const id = path.split('/')[5] ?? '';
        channels = channels.filter((item) => item.id !== id);
        return route.fulfill({status: 204});
      }
      if (
        method === 'POST' &&
        path.startsWith('/api/v1/settings/notifications/') &&
        path.endsWith('/test')
      ) {
        return json(route, {
          results: [
            {chat_id: 111, ok: true, error: ''},
            {
              chat_id: 222,
              ok: false,
              error: `Telegram error bot123456:AAH_RAW_TOKEN_SENTINEL_abcdef rejected`,
            },
          ],
        });
      }
      if (
        method === 'GET' &&
        path.startsWith('/api/v1/settings/notifications/') &&
        path.endsWith('/deliveries')
      ) {
        return json(route, {
          data: [
            {
              id: 'del-1',
              channel_id: 'ch-1',
              dedupe_key: 'finding:f-1:new_finding:111',
              event_kind: 'new_finding',
              finding_id: 'f-1',
              chain_id: '',
              run_id: 'run-1',
              chat_id: '111',
              status: 'sent',
              attempts: 1,
              last_error: '',
              message_sha256: 'a'.repeat(64),
              sent_at: NOW,
              created_at: NOW,
              updated_at: NOW,
            },
            {
              id: 'del-2',
              channel_id: 'ch-1',
              dedupe_key: 'chain:ch-1:chain_upgraded:222',
              event_kind: 'chain_upgraded',
              finding_id: '',
              chain_id: 'ch-1',
              run_id: 'run-1',
              chat_id: '222',
              status: 'failed',
              attempts: 3,
              last_error: RAW_BOT_ERROR,
              message_sha256: 'b'.repeat(64),
              sent_at: '0001-01-01T00:00:00Z',
              created_at: NOW,
              updated_at: NOW,
            },
          ],
        });
      }
      return json(route, {error: {code: 'not_found', message: `unmocked ${method} ${path}`}}, 404);
    });
    return requests;
  }

  test('English settings: masked token, create/edit/delete, test results, deliveries and sanitized errors', async ({
    page,
  }) => {
    const errors = trackErrors(page, [/status of 400/]);
    const requests = await mockNotifications(page, {failCreateName: 'Trigger error'});
    await gotoOperator(page, '/en/settings/notifications');

    await expect(page.getByRole('heading', {name: EN.Notifications.title})).toBeVisible();
    const card = page.locator('[data-testid="notification-channel-card"][data-channel-id="ch-1"]');
    await expect(card).toBeVisible();
    await expect(card.getByText('Ops Telegram')).toBeVisible();
    await expect(card.getByTestId('notification-token-masked')).toHaveText('****');
    await expect(card.getByText(EN.Notifications.enabled)).toBeVisible();
    await expect(card.getByText(EN.Notifications.minSeverity)).toBeVisible();
    await expect(card.getByText(EN.Notifications.severityMedium)).toBeVisible();
    await expect(card).toContainText('2');
    let bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toContain(RAW_TOKEN);
    expect(bodyText).not.toContain('AAH_RAW_TOKEN_SENTINEL');

    // Delivery history is loaded for the selected channel via ?channel=.
    await card.getByRole('button', {name: EN.Notifications.viewDeliveries}).click();
    await expect(page).toHaveURL(/[?&]channel=ch-1/);
    const deliveries = page.getByTestId('notification-deliveries');
    await expect(deliveries).toBeVisible();
    await expect(deliveries.getByText(EN.Notifications.statusSent, {exact: true})).toBeVisible();
    await expect(deliveries.getByText(EN.Notifications.statusFailed, {exact: true})).toBeVisible();
    await expect(deliveries.getByText(EN.Notifications.eventNewFinding)).toBeVisible();
    await expect(deliveries.getByText(EN.Notifications.eventChainUpgraded)).toBeVisible();
    await expect(deliveries.getByText('f-1')).toBeVisible();
    await expect(deliveries.getByText('ch-1').first()).toBeVisible();
    await expect(deliveries).toContainText('[REDACTED]');
    await expect(deliveries).not.toContainText('AAH_RAW_TOKEN_SENTINEL');
    const deliveriesText = await deliveries.innerText();
    expect(deliveriesText).not.toContain('new_finding');
    expect(deliveriesText).not.toContain('chain_upgraded');

    // Edit keeps the token write-only and omits blank tokens from the PUT body.
    await card.getByRole('button', {name: EN.Notifications.edit}).click();
    const form = page.getByTestId('notification-channel-form');
    await expect(form).toBeVisible();
    const tokenInput = form.getByLabel(EN.Notifications.tokenLabel);
    await expect(tokenInput).toHaveAttribute('type', 'password');
    await expect(tokenInput).toHaveValue('');
    await expect(tokenInput).toHaveAttribute('placeholder', EN.Notifications.tokenPlaceholderEdit);
    await form.getByLabel(EN.Notifications.name).fill('Ops Telegram edited');
    await page.getByRole('button', {name: EN.Notifications.save}).click();
    await expect
      .poll(() =>
        requests.some(
          (req) => req.method === 'PUT' && req.path === '/api/v1/settings/notifications/ch-1',
        ),
      )
      .toBe(true);
    const putRequest = requests.find(
      (req) => req.method === 'PUT' && req.path === '/api/v1/settings/notifications/ch-1',
    );
    expect(putRequest?.body?.name).toBe('Ops Telegram edited');
    expect(putRequest?.body && 'bot_token' in putRequest.body).toBe(false);
    await expect(
      card.getByRole('heading', {name: 'Ops Telegram edited'}),
    ).toBeVisible();

    // Create a new channel with a write-only token; the raw token is sent once
    // and never rendered, even when the API response echoes it.
    await page.getByRole('button', {name: EN.Notifications.addChannel}).click();
    const createForm = page.getByTestId('notification-channel-form');
    await expect(createForm).toBeVisible();
    await createForm.getByLabel(EN.Notifications.name).fill('New alerts');
    await createForm.getByLabel(EN.Notifications.tokenLabel).fill(RAW_TOKEN);
    await createForm.getByLabel(EN.Notifications.chatIDs).fill('111\n222');
    await createForm.getByLabel(EN.Notifications.minSeverity).selectOption('high');
    await createForm.getByLabel(EN.Notifications.eventNewFinding).uncheck();
    await page.getByRole('button', {name: EN.Notifications.create}).click();
    await expect
      .poll(() =>
        requests.some(
          (req) => req.method === 'POST' && req.path === '/api/v1/settings/notifications',
        ),
      )
      .toBe(true);
    const postRequest = requests.find(
      (req) => req.method === 'POST' && req.path === '/api/v1/settings/notifications',
    );
    expect(postRequest?.body).toEqual(
      expect.objectContaining({
        name: 'New alerts',
        kind: 'telegram',
        bot_token: RAW_TOKEN,
        chat_ids: [111, 222],
        enabled: true,
        min_severity: 'high',
        engagement_filter: [],
      }),
    );
    expect(postRequest?.body?.notify_on).not.toContain('new_finding');
    const newCard = page.locator('[data-testid="notification-channel-card"][data-channel-id="ch-new"]');
    await expect(newCard).toBeVisible();
    await expect(newCard.getByTestId('notification-token-masked')).toHaveText('****');
    await expect(newCard).toContainText(EN.Notifications.severityHigh);
    bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toContain(RAW_TOKEN);
    expect(bodyText).not.toContain('AAH_RAW_TOKEN_SENTINEL');

    // Test button renders per-chat results and sanitizes raw token text.
    await card.getByRole('button', {name: EN.Notifications.test}).click();
    const testResults = card.getByTestId('notification-test-results');
    await expect(testResults).toBeVisible();
    await expect(testResults).toContainText('111');
    await expect(testResults).toContainText('222');
    await expect(testResults).toContainText(EN.Notifications.testResultOk);
    await expect(testResults).toContainText(EN.Notifications.testResultFailed);
    await expect(testResults).toContainText('[REDACTED]');
    await expect(testResults).not.toContainText('AAH_RAW_TOKEN_SENTINEL');
    expect(await page.locator('body').innerText()).not.toContain(RAW_TOKEN);

    // Delete requires confirmation and calls the DELETE endpoint.
    await newCard.getByRole('button', {name: EN.Notifications.delete}).click();
    await expect(page.getByRole('dialog')).toContainText(EN.Notifications.confirmDeleteTitle);
    await page.getByRole('button', {name: EN.Notifications.confirmDelete}).click();
    await expect
      .poll(() =>
        requests.some(
          (req) =>
            req.method === 'DELETE' && req.path === '/api/v1/settings/notifications/ch-new',
        ),
      )
      .toBe(true);
    await expect(newCard).toHaveCount(0);

    // Sanitized server error on failed create.
    await page.getByRole('button', {name: EN.Notifications.addChannel}).click();
    const failingForm = page.getByTestId('notification-channel-form');
    await failingForm.getByLabel(EN.Notifications.name).fill('Trigger error');
    await failingForm.getByLabel(EN.Notifications.tokenLabel).fill(RAW_TOKEN);
    await failingForm.getByLabel(EN.Notifications.chatIDs).fill('333');
    await page.getByRole('button', {name: EN.Notifications.create}).click();
    const formAlert = failingForm.getByRole('alert');
    await expect(formAlert).toBeVisible();
    await expect(formAlert).toContainText('[REDACTED]');
    await expect(formAlert).not.toContainText('AAH_RAW_TOKEN_SENTINEL');
    await expect(page.locator('body')).not.toContainText(RAW_TOKEN);

    expect(errors).toEqual([]);
  });

  test('Vietnamese settings shows translated channel labels, masked token and delivery statuses', async ({
    page,
  }) => {
    const errors = trackErrors(page);
    await mockNotifications(page);
    await gotoOperator(page, '/vi/settings/notifications');

    await expect(page.getByRole('heading', {name: VI.Notifications.title})).toBeVisible();
    const card = page.locator('[data-testid="notification-channel-card"][data-channel-id="ch-1"]');
    await expect(card).toBeVisible();
    await expect(card.getByTestId('notification-token-masked')).toHaveText('****');
    await expect(card.getByText(VI.Notifications.enabled)).toBeVisible();
    await expect(card.getByText(VI.Notifications.severityMedium)).toBeVisible();
    await card.getByRole('button', {name: VI.Notifications.viewDeliveries}).click();
    const deliveries = page.getByTestId('notification-deliveries');
    await expect(deliveries).toBeVisible();
    await expect(deliveries.getByText(VI.Notifications.statusSent, {exact: true})).toBeVisible();
    await expect(deliveries.getByText(VI.Notifications.statusFailed, {exact: true})).toBeVisible();
    await expect(deliveries.getByText(VI.Notifications.eventChainUpgraded)).toBeVisible();
    const text = await page.locator('body').innerText();
    expect(text).not.toContain(RAW_TOKEN);
    expect(text).not.toContain('AAH_RAW_TOKEN_SENTINEL');
    expect(text).not.toContain('new_finding');
    expect(errors).toEqual([]);
  });
});

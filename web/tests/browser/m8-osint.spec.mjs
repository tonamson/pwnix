import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

// Env-gated browser smoke for the M8 OSINT provider kinds in the CVE research
// settings page. Serves the static export (`web/out`) itself and mocks API
// routes with page.route(); no webServer required. Skips cleanly (never fails)
// when PWNIX_WEB_BROWSER_SMOKE is unset or the Playwright browser binary is
// unavailable. Screenshots, if taken, go under .superpowers/validation/ and are
// never committed.
const SMOKE_ENABLED =
  typeof (process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE) === 'string' &&
  (process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE).trim() !== '';

if (!SMOKE_ENABLED) {
  console.log('SKIP: PWNIX_WEB_BROWSER_SMOKE is unset; skipping M8 OSINT UI browser smoke.');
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
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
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

test.describe('M8 OSINT provider kinds UI browser smoke', () => {
  test.skip(!SMOKE_ENABLED, 'SKIP: PWNIX_WEB_BROWSER_SMOKE is unset; browser smoke skipped');

  test.beforeAll(async () => {
    if (!SMOKE_ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'settings', 'cve-research.html'))) {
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

  async function mockApi(page, providersRef) {
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const method = request.method();
      if (method === 'POST' && path === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      let result = null;
      if (method === 'GET' && path === '/api/v1/settings/cve-research') {
        result = {
          status: 200,
          body: {
            enabled_sources: [],
            cache_ttl_sec: 3600,
            fresh_since_days: 7,
            watch_interval_hours: 24,
            default_quota_per_minute: 60,
            auto_web_research: false,
            allowlist: [],
          },
        };
      } else if (method === 'GET' && path === '/api/v1/settings/cve-research/providers') {
        result = {status: 200, body: {providers: providersRef.list}};
      } else if (method === 'POST' && path === '/api/v1/settings/cve-research/providers') {
        let body = {};
        try {
          body = JSON.parse(request.postData() ?? '{}');
        } catch {
          body = {};
        }
        const created = {
          id: `prov-${providersRef.list.length + 1}`,
          kind: body.kind,
          name: body.name,
          base_url: body.base_url ?? '',
          enabled: body.enabled ?? true,
          api_key_set: Boolean(body.api_key),
          api_key_masked: body.api_key ? '****' : '',
        };
        providersRef.list = [...providersRef.list, created];
        result = {status: 200, body: created};
      }
      if (!result) {
        return route.fulfill({
          status: 404,
          contentType: 'application/json',
          body: JSON.stringify({error: {code: 'not_found', message: `unmocked ${method} ${path}`}}),
        });
      }
      await route.fulfill({
        status: result.status,
        contentType: 'application/json',
        headers: {'Cache-Control': 'no-store'},
        body: JSON.stringify(result.body),
      });
    });
  }

  async function gotoOperator(page, path, providersRef) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'browser-smoke-operator-token');
      } catch {
        // Ignore unavailable localStorage.
      }
    });
    await mockApi(page, providersRef);
    await page.goto(`${baseURL}${path}`, {waitUntil: 'domcontentloaded'});
  }

  const OSINT_KINDS = ['crtsh', 'urlscan', 'shodan', 'censys', 'securitytrails'];

  for (const locale of ['en', 'vi']) {
    test(`${locale}: OSINT kinds appear with labels and default base URLs`, async ({page}) => {
      const errors = trackErrors(page);
      const providersRef = {list: []};
      await gotoOperator(page, `/${locale}/settings/cve-research`, providersRef);

      // The kind <select> must offer every OSINT kind.
      const select = page.locator('select').first();
      await expect(select).toBeVisible();
      for (const kind of OSINT_KINDS) {
        await expect(select.locator(`option[value="${kind}"]`)).toHaveCount(1);
      }

      // Selecting censys reveals the api_id:api_secret hint and default base URL.
      await select.selectOption('censys');
      await expect(page.getByText(/api_id:api_secret/)).toBeVisible();
      const baseInput = page.locator('input[placeholder="https://search.censys.io"]');
      await expect(baseInput).toHaveCount(1);

      expect(errors, errors.join('\n')).toEqual([]);
    });
  }

  test('en: creating a securitytrails provider stores a write-only key, shown masked', async ({
    page,
  }) => {
    const errors = trackErrors(page);
    const providersRef = {list: []};
    await gotoOperator(page, '/en/settings/cve-research', providersRef);

    await page.locator('select').first().selectOption('securitytrails');
    // Name + write-only key, then submit the add-provider form.
    const nameInput = page.getByLabel(/name/i).first();
    await nameInput.fill('ST prod');
    const keyInput = page.locator('input[type="password"]').first();
    await keyInput.fill('super-secret-key-value');
    await page.getByRole('button', {name: /add|create|save/i}).first().click();

    // Masked key is shown; the raw key is never rendered in the DOM.
    await expect(page.getByText('****').first()).toBeVisible();
    const html = await page.content();
    expect(html.includes('super-secret-key-value')).toBe(false);

    expect(errors, errors.join('\n')).toEqual([]);
  });
});

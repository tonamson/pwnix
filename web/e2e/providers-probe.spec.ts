import {test, expect, type Page} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const SMOKE_RAW = process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE;
const SMOKE_ENABLED = typeof SMOKE_RAW === 'string' && SMOKE_RAW.trim() !== '';

const OUT_DIR = resolve(process.cwd(), 'out');
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'providers.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'providers.html'));
const RUN_ENABLED = SMOKE_ENABLED || EXPORT_READY;

if (!RUN_ENABLED) {
  console.log(
    'SKIP: static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; skipping providers probe browser check.',
  );
}
const SCREENSHOT_DIR = ((process.env.PWNIX_PROBE_SCREENSHOT_DIR ?? process.env.RT_PROBE_SCREENSHOT_DIR) ?? '').trim();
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

const PROVIDER = {
  id: 'prov-1',
  name: 'DeepSeek V4.1 Flash',
  protocol: 'openai_chat',
  base_url: 'https://api.deepseek.example/v1',
  auth_style: 'bearer',
  auth_header_name: '',
  default_model: 'cmd/deepseek/deepseek-v4.1-flash',
  models: ['cmd/deepseek/deepseek-v4.1-flash'],
  status: 'active',
  api_key_set: true,
  api_key_masked: 'sk****90',
  extra_header_names: [],
  created_at: '2026-12-18T00:00:00Z',
  updated_at: '2026-12-18T00:00:00Z',
};

const PROBE_REPORT = {
  streaming_ok: true,
  reasoning_content: true,
  tool_calls: false,
  tool_arguments_json: false,
  usage_reported: true,
  finish_reason: 'length',
  strict_json_ok: false,
  latency_ms: 42,
  output_tokens: 256,
  reasoning_tokens: 256,
  warnings: [
    'tool_calls_missing',
    'reasoning_uses_all_output_budget',
    'strict_json_failed',
  ],
};

test.describe('provider format probe UI', () => {
  test.skip(
    !RUN_ENABLED,
    'static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; provider probe browser check skipped',
  );

  test.beforeAll(async () => {
    if (!RUN_ENABLED) return;
    if (!EXPORT_READY) {
      throw new Error(
        `Static export not found at ${OUT_DIR}; build the web app before running the browser check.`,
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

  function trackErrors(page: Page): string[] {
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(`console: ${msg.text()}`);
    });
    return errors;
  }

  async function mockProviders(page: Page, delayMs = 0): Promise<{probes: number}> {
    const state = {probes: 0};
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        // Keep the session seeded by this test, including the disconnected case.
        return route.fulfill({status: 204});
      }
      if (request.method() === 'GET' && url.pathname === '/api/v1/providers') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({data: [PROVIDER]}),
        });
        return;
      }
      if (request.method() === 'POST' && url.pathname === '/api/v1/providers/prov-1/probe') {
        state.probes += 1;
        if (delayMs > 0) {
          await new Promise((resolvePromise) => setTimeout(resolvePromise, delayMs));
        }
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          headers: {'Cache-Control': 'no-store'},
          body: JSON.stringify(PROBE_REPORT),
        });
        return;
      }
      await route.fulfill({
        status: 404,
        contentType: 'application/json',
        body: JSON.stringify({
          error: {code: 'not_found', message: `unmocked ${request.method()} ${url.pathname}`},
        }),
      });
    });
    return state;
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

  async function captureScreenshot(page: Page, name: string) {
    if (!SCREENSHOT_DIR) return;
    mkdirSync(SCREENSHOT_DIR, {recursive: true});
    await page.screenshot({path: join(SCREENSHOT_DIR, name), fullPage: true});
  }

  test('English providers page probes and renders capability report and warnings', async ({page}) => {
    const errors = trackErrors(page);
    const state = await mockProviders(page, 150);
    await gotoOperator(page, '/en/providers');
    await expect(page.getByRole('heading', {name: 'AI Provider Profiles'})).toBeVisible();
    await expect(page.getByText('DeepSeek V4.1 Flash')).toBeVisible();
    const probeButton = page.getByRole('button', {name: 'Check capabilities'});
    await expect(probeButton).toBeVisible();
    await probeButton.click();
    await expect(page.getByRole('button', {name: 'Checking...'})).toBeVisible();
    const result = page.getByTestId('provider-probe-result');
    await expect(result).toBeVisible();
    await expect(result).toContainText('Capability check results');
    await expect(result).toContainText('Streams responses');
    await expect(result).toContainText('Reasoning content');
    await expect(result).toContainText('Tool calls');
    await expect(result).toContainText('Returns valid strict JSON');
    await expect(result).toContainText('length');
    await expect(result).toContainText('256');
    const warnings = page.getByTestId('provider-probe-warnings');
    await expect(warnings).toContainText('Warnings');
    await expect(warnings).toContainText('The model did not call a tool.');
    await expect(warnings).toContainText('Reasoning used up all allowed output tokens.');
    await expect(warnings).toContainText('Strict JSON response failed validation.');
    expect(state.probes).toBe(1);
    expect(errors).toEqual([]);
    await captureScreenshot(page, 'providers-probe-en.png');
  });

  test('Vietnamese providers page probes and renders translated capability report and warnings', async ({page}) => {
    const errors = trackErrors(page);
    const state = await mockProviders(page);
    await gotoOperator(page, '/vi/providers');
    await expect(page.getByRole('heading', {name: 'Hồ sơ nhà cung cấp AI'})).toBeVisible();
    const probeButton = page.getByRole('button', {name: 'Kiểm tra khả năng'});
    await expect(probeButton).toBeVisible();
    await probeButton.click();
    const result = page.getByTestId('provider-probe-result');
    await expect(result).toBeVisible();
    await expect(result).toContainText('Kết quả kiểm tra khả năng');
    await expect(result).toContainText('Trả lời dạng stream');
    await expect(result).toContainText('Gọi công cụ');
    await expect(result).toContainText('Trả về JSON đúng chuẩn');
    await expect(result).toContainText('length');
    const warnings = page.getByTestId('provider-probe-warnings');
    await expect(warnings).toContainText('Cảnh báo');
    await expect(warnings).toContainText('Model không gọi công cụ.');
    await expect(warnings).toContainText('Phần suy luận đã dùng hết số token đầu ra cho phép.');
    await expect(warnings).toContainText('JSON trả về không đúng chuẩn yêu cầu.');
    expect(state.probes).toBe(1);
    expect(errors).toEqual([]);
    await captureScreenshot(page, 'providers-probe-vi.png');
  });
});

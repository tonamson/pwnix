import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync, writeFileSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {REQUIRED_ROUTES} from '../../scripts/ui-inventory.mjs';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const SCREEN_DIR_RAW = (process.env.PWNIX_UI_SCREENSHOT_DIR ?? '').trim();
const SCREEN_DIR = SCREEN_DIR_RAW ? resolve(SCREEN_DIR_RAW) : '';
const ENABLED = SCREEN_DIR !== '';

if (!ENABLED) {
  console.log('SKIP: PWNIX_UI_SCREENSHOT_DIR is unset; baseline UI screenshots skipped.');
}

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

function slugFor(route) {
  return route === '/' ? 'root' : route.replace(/^\//, '').replace(/[^a-zA-Z0-9]+/g, '-');
}

function baselineApiBody(method, pathname) {
  if (pathname === '/api/v1/readyz' || pathname === '/api/v1/health') return {status: 'ok'};
  if (pathname === '/api/v1/version') return {version: 'baseline', commit: 'baseline', date: '2026-12-27T00:00:00Z'};
  if (pathname === '/api/v1/auth/status' || pathname === '/api/v1/auth/state') return {authenticated: true, configured: true, mode: 'token'};
  if (method !== 'GET') return {ok: true};
  return {data: [], total: 0, limit: 20, offset: 0, items: [], runs: [], findings: [], approvals: [], evidences: [], artifacts: []};
}

test.describe('UI baseline screenshots', () => {
  test.skip(!ENABLED, 'PWNIX_UI_SCREENSHOT_DIR is unset');

  test.beforeAll(async () => {
    if (!ENABLED) return;
    if (!existsSync(join(OUT_DIR, 'en', 'engagements.html'))) {
      throw new Error(`Static export not found at ${OUT_DIR}; run npm run build before baseline screenshots.`);
    }
    mkdirSync(SCREEN_DIR, {recursive: true});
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
    baseURL = `http://127.0.0.1:${server.address().port}`;
  });

  test.afterAll(async () => {
    if (!server) return;
    await new Promise((resolvePromise) => server.close(resolvePromise));
    server = null;
  });

  test('captures every route EN/VI dark/light 1440/390 with recorded skips', async ({page}) => {
    test.setTimeout(420_000);
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(baselineApiBody(request.method(), url.pathname)),
      });
    });
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'baseline-ui-token');
        window.localStorage.setItem('rt_ui_mode', 'advanced');
      } catch {
        // ignore storage availability
      }
    });
    const manifest = {generated_at: '2026-12-27', shots: [], skipped: []};
    const combos = [
      {locale: 'en', theme: 'dark', width: 1440, height: 900},
      {locale: 'en', theme: 'light', width: 1440, height: 900},
      {locale: 'vi', theme: 'dark', width: 1440, height: 900},
      {locale: 'vi', theme: 'light', width: 1440, height: 900},
      {locale: 'en', theme: 'dark', width: 390, height: 844},
      {locale: 'en', theme: 'light', width: 390, height: 844},
      {locale: 'vi', theme: 'dark', width: 390, height: 844},
      {locale: 'vi', theme: 'light', width: 390, height: 844},
    ];
    for (const route of REQUIRED_ROUTES) {
      for (const combo of combos) {
        await page.setViewportSize({width: combo.width, height: combo.height});
        await page.addInitScript((theme) => {
          try {
            window.localStorage.setItem('rt_theme', theme);
          } catch {
            // ignore
          }
        }, combo.theme);
        const path = `/${combo.locale}${route === '/' ? '' : route}`;
        let status = 0;
        try {
          const resp = await page.goto(`${baseURL}${path}`, {waitUntil: 'networkidle', timeout: 15_000});
          status = resp?.status() ?? 0;
        } catch (err) {
          manifest.skipped.push({route, ...combo, reason: `navigation failed: ${String(err).slice(0, 120)}`});
          continue;
        }
        const text = (await page.locator('body').innerText().catch(() => '')).trim();
        if (status !== 200 || text.length < 20 || /application error|internal server error/i.test(text)) {
          manifest.skipped.push({route, ...combo, reason: `status=${status} body_len=${text.length}`});
          continue;
        }
        const file = join(SCREEN_DIR, `${combo.locale}-${combo.theme}-${combo.width}-${slugFor(route)}.png`);
        await page.screenshot({path: file, fullPage: false});
        manifest.shots.push({route, locale: combo.locale, theme: combo.theme, width: combo.width, height: combo.height, path: file, bytes: statSync(file).size});
      }
    }
    writeFileSync(join(SCREEN_DIR, 'baseline-manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
    expect(manifest.shots.length + manifest.skipped.length).toBeGreaterThanOrEqual(REQUIRED_ROUTES.length);
    // Recorded skips are allowed, but every required route must have at least one real shot.
    for (const route of REQUIRED_ROUTES) {
      expect(manifest.shots.some((s) => s.route === route), `route ${route} has a baseline screenshot`).toBe(true);
    }
  });
});

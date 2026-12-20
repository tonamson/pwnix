import {test, expect, type Page} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const SMOKE_RAW = process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE;
const SMOKE_ENABLED = typeof SMOKE_RAW === 'string' && SMOKE_RAW.trim() !== '';

const OUT_DIR = resolve(process.cwd(), 'out');
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'settings', 'platforms.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'settings', 'platforms.html'));
const RUN_ENABLED = SMOKE_ENABLED || EXPORT_READY;

if (!RUN_ENABLED) {
  console.log(
    'SKIP: static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; skipping V4 platform browser checks.',
  );
}

const MESSAGES_DIR = existsSync(resolve(process.cwd(), 'messages', 'en.json'))
  ? resolve(process.cwd(), 'messages')
  : resolve(process.cwd(), 'web', 'messages');
const EN = JSON.parse(readFileSync(join(MESSAGES_DIR, 'en.json'), 'utf8')) as {
  Platforms: Record<string, string>;
  PlatformEvidence: Record<string, string>;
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
  '.map': 'application/json; charset=utf-8',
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

type MockContext = {
  method: string;
  path: string;
  search: string;
  params: URLSearchParams;
  body: unknown;
  rawBody: string | null;
};

type MockResult = {
  status?: number;
  body?: unknown;
  raw?: string | Buffer;
  contentType?: string;
  headers?: Record<string, string>;
  delayMs?: number;
};

const RAW_SENTINEL = [
  '-----BEGIN PRIVATE KEY-----',
  'TARGET-EVIDENCE-SENTINEL',
  '-----END PRIVATE KEY-----',
].join('\n');

test.describe('V4 platform settings, evidence and artifact UI', () => {
  test.skip(
    !RUN_ENABLED,
    'static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; V4 platform browser checks skipped',
  );

  test.beforeAll(async () => {
    if (!RUN_ENABLED) return;
    if (!EXPORT_READY) {
      throw new Error(
        `Static export not found at ${OUT_DIR}; build the web app before running the V4 platform browser check.`,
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
      if (msg.type() === 'error' && !/Failed to load resource/i.test(msg.text())) {
        errors.push(`console: ${msg.text()}`);
      }
    });
    return errors;
  }

  async function mockApi(
    page: Page,
    handler: (ctx: MockContext) => MockResult | undefined | Promise<MockResult | undefined>,
  ): Promise<MockContext[]> {
    const requests: MockContext[] = [];
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (
        request.method() === 'POST' &&
        url.pathname === '/api/v1/auth/bootstrap'
      ) {
        await route.fulfill({status: 204});
        return;
      }
      const rawBody = request.postData();
      const contentType = request.headers()['content-type'] ?? '';
      let body: unknown = null;
      if (rawBody && contentType.includes('application/json')) {
        try {
          body = JSON.parse(rawBody);
        } catch {
          body = rawBody;
        }
      }
      const ctx: MockContext = {
        method: request.method(),
        path: url.pathname,
        search: url.search,
        params: url.searchParams,
        body,
        rawBody,
      };
      requests.push(ctx);
      let result: MockResult | undefined;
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
      if (result.raw !== undefined) {
        await route.fulfill({
          status: result.status ?? 200,
          contentType: result.contentType ?? 'application/octet-stream',
          headers: result.headers ?? {},
          body: result.raw,
        });
        return;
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

  test('TestV4SettingsTabAndApi', async ({page}) => {
    const errors = trackErrors(page);
    const requests = await mockApi(page, (ctx) => {
      if (ctx.method === 'GET' && ctx.path === '/api/v1/settings/rea') {
        return {
          body: {
            providers: [
              {
                id: 'rea-1',
                name: 'rea',
                kind: 'bundled',
                version: '7.1.0',
                node_version: '24.22.1',
                image_ref: 'pwnix-tools-rea:local',
                image_digest: `sha256:${'a'.repeat(64)}`,
                npm_integrity: `sha512-${'A'.repeat(86)}==`,
                status: 'verified',
                reason: '',
                capabilities: ['apk_static'],
                license: {},
                commercial: false,
                bundled: true,
                license_acknowledged: false,
                verified_at: '2026-12-19T00:00:00Z',
              },
            ],
            license_gated: [
              {
                id: 'hopper',
                name: 'hopper',
                kind: 'commercial_disassembler',
                version: '',
                node_version: '',
                image_ref: '',
                image_digest: '',
                npm_integrity: '',
                status: 'license_gated',
                reason:
                  'commercial provider is license-gated and never bundled; explicit operator vendor license required',
                capabilities: [],
                license: {commercial: true},
                commercial: true,
                bundled: false,
                license_acknowledged: false,
              },
            ],
            pins: {
              rea_version: '7.1.0',
              node_version: '24.22.1',
              image_ref: 'pwnix-tools-rea:local',
              image_digest: `sha256:${'a'.repeat(64)}`,
              npm_integrity: `sha512-${'A'.repeat(86)}==`,
              base_image_ref: 'node:24.22.1-bookworm-slim',
              base_image_digest: `sha256:${'d'.repeat(64)}`,
            },
            capabilities: [],
            lab_limits: {
              max_concurrent_labs: 2,
              max_lab_seconds: 3600,
              max_evidence_item_bytes: 536870912,
              max_evidence_campaign_bytes: 8589934592,
            },
            acknowledged_commercial_providers: [],
            updated_at: '2026-12-19T00:00:00Z',
          },
        };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/settings/capabilities') {
        return {
          body: {
            data: [
              {
                name: 'rea_provider',
                status: 'available',
                reason: '',
                probe_hash: `sha256:${'b'.repeat(64)}`,
                verified_at: '2026-12-19T00:00:00Z',
                detail_json: {},
              },
              {
                name: 'mitm_proxy',
                status: 'unavailable',
                reason: 'lab proxy runtime is not installed on this host',
                detail_json: {},
              },
              {
                name: 'iap_fixture',
                status: 'license_gated',
                reason: 'commercial license unacknowledged',
                detail_json: {},
              },
              {
                name: 'frida_instrument',
                status: 'unverified',
                reason: 'no capability probe result has been recorded',
                detail_json: {},
              },
            ],
          },
        };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/settings/tool-profiles') {
        return {
          body: {
            data: [
              {
                name: 'adb_action',
                target_kind: 'mobile_android',
                kind: 'manifest',
                image_ref: 'pwnix-android-tools:local',
                image_digest: '',
                status: 'declared',
                requirements_json: {},
                capabilities_json: [],
              },
              {
                name: 'apk_static',
                target_kind: 'mobile_android',
                kind: 'manifest',
                image_ref: 'pwnix-tools-rea:local',
                image_digest: `sha256:${'b'.repeat(64)}`,
                status: 'available',
                requirements_json: {},
                capabilities_json: [],
                verified_at: '2026-12-19T00:00:00Z',
              },
            ],
          },
        };
      }
      if (ctx.method === 'POST' && ctx.path === '/api/v1/settings/rea/rea-1/probe') {
        return {
          status: 202,
          body: {
            provider_id: 'rea-1',
            status: 'available',
            probe_hash: `sha256:${'c'.repeat(64)}`,
            verified_at: '2026-12-19T00:00:00Z',
          },
        };
      }
      if (
        ctx.method === 'POST' &&
        ctx.path === '/api/v1/settings/tool-profiles/adb_action/verify'
      ) {
        return {
          body: {
            name: 'adb_action',
            target_kind: 'mobile_android',
            kind: 'manifest',
            image_ref: 'pwnix-android-tools:local',
            image_digest: `sha256:${'e'.repeat(64)}`,
            status: 'available',
            verified_at: '2026-12-19T00:00:00Z',
          },
        };
      }
      if (
        ctx.method === 'POST' &&
        ctx.path === '/api/v1/settings/capabilities/mitm_proxy/probe'
      ) {
        return {
          status: 202,
          body: {
            status: 'unavailable',
            capability: {
              name: 'mitm_proxy',
              status: 'unavailable',
              reason: 'lab proxy runtime is not installed on this host',
            },
          },
        };
      }
      return undefined;
    });

    await gotoOperator(page, '/en/settings/platforms');
    await expect(
      page.getByRole('heading', {name: 'Platforms and reverse engineering'}),
    ).toBeVisible();

    // Honest capability statuses and reasons come from the API rows only.
    const mitmRow = page.getByTestId('capability-row-mitm_proxy');
    await expect(mitmRow.getByText('Unavailable', {exact: true})).toBeVisible();
    await expect(mitmRow).toContainText('lab proxy runtime is not installed on this host');
    const iapRow = page.getByTestId('capability-row-iap_fixture');
    await expect(iapRow.getByText('License gated', {exact: true})).toBeVisible();
    await expect(iapRow).toContainText('commercial license unacknowledged');
    const fridaRow = page.getByTestId('capability-row-frida_instrument');
    await expect(fridaRow.getByText('Unverified', {exact: true})).toBeVisible();
    await expect(fridaRow).toContainText('no capability probe result has been recorded');
    const reaCapRow = page.getByTestId('capability-row-rea_provider');
    await expect(reaCapRow.getByText('Available', {exact: true})).toBeVisible();

    // REA provider pins, status, commercial gating and probe action.
    await expect(page.getByText('7.1.0').first()).toBeVisible();
    await expect(page.getByText('24.22.1').first()).toBeVisible();
    await expect(page.getByText(`sha256:${'a'.repeat(64)}`).first()).toBeVisible();
    await expect(
      page.getByText(
        'commercial provider is license-gated and never bundled; explicit operator vendor license required',
      ),
    ).toBeVisible();

    await page.getByRole('button', {name: 'Probe provider'}).click();
    await expect
      .poll(() =>
        requests.some(
          (req) =>
            req.method === 'POST' &&
            req.path === '/api/v1/settings/rea/rea-1/probe',
        ),
      )
      .toBe(true);

    const adbRow = page.getByTestId('tool-profile-row-adb_action');
    await expect(adbRow.getByText('Declared', {exact: true})).toBeVisible();
    await adbRow.getByRole('button', {name: 'Verify profile'}).click();
    await expect
      .poll(() =>
        requests.some(
          (req) =>
            req.method === 'POST' &&
            req.path === '/api/v1/settings/tool-profiles/adb_action/verify',
        ),
      )
      .toBe(true);

    await mitmRow.getByRole('button', {name: 'Probe capability'}).click();
    await expect
      .poll(() =>
        requests.some(
          (req) =>
            req.method === 'POST' &&
            req.path === '/api/v1/settings/capabilities/mitm_proxy/probe',
        ),
      )
      .toBe(true);

    expect(errors).toEqual([]);
  });

  test('TestV4WorkspaceEvidenceAndUpload', async ({page}) => {
    const errors = trackErrors(page);
    let rawCalls = 0;
    let uploadCalls = 0;
    let analyses = [
      {
        id: 'rea-1',
        engagement_id: 'eng-1',
        artifact_id: 'app-1',
        provider_id: 'rea-1',
        target_kind: 'mobile_android',
        status: 'completed',
        request_json: '{}',
        coverage_json: '{}',
        evidence_ids: ['ev-1'],
        limitations: ['static analysis only'],
        created_at: '2026-12-19T00:00:00Z',
        updated_at: '2026-12-19T00:00:00Z',
      },
    ];
    const requests = await mockApi(page, (ctx) => {
      if (ctx.method === 'GET' && ctx.path === '/api/v1/engagements/eng-1') {
        return {
          body: {
            id: 'eng-1',
            name: 'Platform workspace',
            client: 'Owner',
            contract_ref: 'contract-1',
            authorized_by: 'Owner',
            valid_from: '2026-01-01T00:00:00Z',
            valid_to: '2027-01-01T00:00:00Z',
            status: 'active',
            notes: '',
            profile: 'research',
            environment: 'lab',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/campaigns/eng-1/app-targets') {
        return {body: {data: []}};
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/campaigns/eng-1/labs') {
        return {body: {data: []}};
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/campaigns/eng-1/impact-proofs') {
        return {body: {data: []}};
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/campaigns/eng-1/mitm-sessions') {
        return {body: {data: []}};
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/campaigns/eng-1/rea-analyses') {
        return {body: {data: analyses}};
      }
      if (ctx.method === 'GET' && ctx.path.startsWith('/api/v1/rea-analyses/')) {
        const id = ctx.path.split('/').pop() ?? '';
        const found = analyses.find((item) => item.id === id);
        if (!found) {
          return {
            status: 404,
            body: {error: {code: 'not_found', message: 'analysis not found'}},
          };
        }
        return {body: found};
      }
      if (
        ctx.method === 'POST' &&
        ctx.path === '/api/v1/campaigns/eng-1/rea-analyses'
      ) {
        const body = (ctx.body ?? {}) as Record<string, unknown>;
        const created = {
          id: 'rea-2',
          engagement_id: 'eng-1',
          artifact_id: String(body.artifact_id ?? ''),
          provider_id: String(body.provider_id ?? ''),
          target_kind: String(body.target_kind ?? 'mobile_android'),
          status: 'queued',
          request_json: '{}',
          coverage_json: '{}',
          evidence_ids: [],
          limitations: [],
          created_at: '2026-12-19T00:00:00Z',
          updated_at: '2026-12-19T00:00:00Z',
        };
        analyses = [...analyses, created];
        return {
          status: 202,
          body: {
            analysis_id: 'rea-2',
            job_id: 'job-2',
            status: 'queued',
            engagement_id: 'eng-1',
            artifact_id: created.artifact_id,
            provider_id: created.provider_id,
            target_kind: created.target_kind,
          },
        };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/campaigns/eng-1/evidence') {
        return {
          body: {
            data: [
              {
                id: 'ev-1',
                engagement_id: 'eng-1',
                kind: 'private_key',
                secret_class: 'target_evidence',
                masked_preview: '[MASKED:private_key]',
                custody: 'captured',
                raw_available: true,
                size_bytes: 128,
                created_at: '2026-12-19T00:00:00Z',
              },
            ],
          },
        };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/evidence/ev-1/raw') {
        rawCalls += 1;
        return {
          raw: RAW_SENTINEL,
          contentType: 'application/octet-stream',
          headers: {
            'Cache-Control': 'no-store',
            'Content-Disposition': 'attachment; filename="evidence-ev-1.bin"',
          },
        };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/iap/fixtures') {
        return {
          body: {
            data: [
              {
                id: 'fix-1',
                engagement_id: 'eng-1',
                name: 'game-iap-lab',
                status: 'ready',
              },
            ],
          },
        };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/v1/iap/fixtures/fix-1/ledger') {
        return {
          body: {
            fixture: {
              id: 'fix-1',
              engagement_id: 'eng-1',
              name: 'game-iap-lab',
              status: 'ready',
            },
            account_id: '',
            catalog: [
              {
                id: 'sku-1',
                fixture_id: 'fix-1',
                sku: 'coins-100',
                kind: 'consumable',
                price_cents: 99,
                currency: 'USD',
              },
            ],
            ledger: [
              {
                id: 'ledger-1',
                fixture_id: 'fix-1',
                account_id: 'acct-1',
                currency: 'GEM',
                delta: 100,
                balance_after: 100,
                reason: 'grant:test',
                created_at: '2026-12-19T00:00:00Z',
              },
            ],
            orders: [],
            receipts: [],
          },
        };
      }
      if (ctx.method === 'POST' && ctx.path === '/api/v1/app-artifacts') {
        uploadCalls += 1;
        if (uploadCalls === 1) {
          return {
            status: 413,
            body: {
              error: {
                code: 'app_artifact_too_large',
                message: 'app artifact exceeds the upload size limit',
              },
            },
          };
        }
        return {
          status: 415,
          body: {
            error: {
              code: 'app_artifact_unsupported',
              message: 'app artifact type is not supported for the requested target kind',
            },
          },
        };
      }
      return undefined;
    });

    await gotoOperator(page, '/en/engagements?id=eng-1');
    await expect(page.getByRole('heading', {name: 'Platform workspace'})).toBeVisible();
    await page.getByRole('tab', {name: 'Platforms'}).click();

    // Workspace sections and IAP ledger load from the mocked API.
    await expect(page.getByRole('heading', {name: 'REA artifact analyses'})).toBeVisible();
    await expect(page.getByRole('heading', {name: 'Platform labs'})).toBeVisible();
    await expect(page.getByRole('heading', {name: 'MITM capture sessions'})).toBeVisible();
    await expect(page.getByRole('heading', {name: 'IAP ledger and proof'})).toBeVisible();
    await expect(page.getByRole('heading', {name: 'Target evidence'})).toBeVisible();
    await expect(page.getByRole('cell', {name: 'coins-100', exact: true})).toBeVisible();
    await expect(page.getByRole('cell', {name: 'GEM', exact: true})).toBeVisible();

    // REA analyses list, detail view and enqueue flow.
    const reaRow = page.getByTestId('rea-analysis-row-rea-1');
    await expect(reaRow).toContainText('Completed');
    await expect(reaRow).toContainText('ev-1');
    await expect(reaRow).toContainText('static analysis only');
    await reaRow.getByRole('button', {name: 'View details'}).click();
    await expect(page.getByTestId('rea-analysis-detail')).toContainText('app-1');
    await expect
      .poll(() =>
        requests.some(
          (req) =>
            req.method === 'GET' && req.path === '/api/v1/rea-analyses/rea-1',
        ),
      )
      .toBe(true);

    await page.locator('#rea-artifact-id').fill('app-1');
    await expect(page.locator('#rea-command')).toBeDisabled();
    await expect(page.locator('#rea-command option')).toHaveCount(1);
    await page.locator('#rea-target-kind').selectOption('mobile_android');
    await expect(page.locator('#rea-command')).toBeEnabled();
    await expect(page.locator('#rea-command option')).toHaveCount(2);
    await expect(page.locator('#rea-command')).toContainText('inspect-android-package');
    await page.locator('#rea-command').selectOption('inspect-android-package');
    await page.locator('#rea-target-kind').selectOption('desktop_electron');
    await expect(page.locator('#rea-command')).toHaveValue('');
    await expect(page.locator('#rea-command option')).toHaveCount(2);
    await expect(page.locator('#rea-command')).toContainText('analyze-javascript-application');
    await page.locator('#rea-target-kind').selectOption('mobile_android');
    await page.locator('#rea-command').selectOption('inspect-android-package');
    await page.locator('#rea-provider-id').fill('rea-1');
    await page.getByRole('button', {name: 'Queue analysis'}).click();
    await expect(page.getByTestId('rea-queued-result')).toContainText('rea-2');
    const queuedRequest = requests.find(
      (req) =>
        req.method === 'POST' &&
        req.path === '/api/v1/campaigns/eng-1/rea-analyses',
    );
    expect(queuedRequest?.body).toEqual(
      expect.objectContaining({
        artifact_id: 'app-1',
        target_kind: 'mobile_android',
        provider_id: 'rea-1',
        command: 'inspect-android-package',
      }),
    );
    await expect
      .poll(() =>
        requests.some(
          (req) =>
            req.method === 'GET' && req.path === '/api/v1/rea-analyses/rea-2',
        ),
      )
      .toBe(true);

    // Masked evidence by default: raw sentinel is absent from DOM and storage.
    const evidenceRow = page.getByTestId('evidence-row-ev-1');
    await expect(evidenceRow).toContainText('[MASKED:private_key]');
    expect(await page.locator('body').innerText()).not.toContain(RAW_SENTINEL);
    expect(await page.locator('body').innerText()).not.toContain('TARGET-EVIDENCE-SENTINEL');
    expect(await page.locator('body').innerText()).not.toContain('BEGIN PRIVATE KEY');
    expect(rawCalls).toBe(0);
    const storageBefore = await page.evaluate(() => {
      const out: Record<string, string | null> = {};
      for (let i = 0; i < window.localStorage.length; i += 1) {
        const key = window.localStorage.key(i);
        if (key) out[key] = window.localStorage.getItem(key);
      }
      return out;
    });
    expect(JSON.stringify(storageBefore)).not.toContain('TARGET-EVIDENCE-SENTINEL');
    expect(Object.prototype.hasOwnProperty.call(storageBefore, 'ev-1')).toBe(false);

    // Explicit reveal click calls the audited raw endpoint and shows the text.
    await evidenceRow.getByRole('button', {name: 'Reveal raw'}).click();
    await expect(page.getByTestId('evidence-raw-ev-1')).toContainText(
      'TARGET-EVIDENCE-SENTINEL',
    );
    await expect(page.getByTestId('evidence-raw-ev-1')).toBeFocused();
    await expect(page.getByTestId('evidence-announcement')).toHaveText(
      EN.PlatformEvidence.revealAnnouncement,
    );
    expect(rawCalls).toBe(1);
    expect(
      requests.filter(
        (req) =>
          req.method === 'GET' && req.path === '/api/v1/evidence/ev-1/raw',
      ).length,
    ).toBe(1);
    const storageAfter = await page.evaluate(() => {
      const out: Record<string, string | null> = {};
      for (let i = 0; i < window.localStorage.length; i += 1) {
        const key = window.localStorage.key(i);
        if (key) out[key] = window.localStorage.getItem(key);
      }
      return out;
    });
    expect(JSON.stringify(storageAfter)).not.toContain('TARGET-EVIDENCE-SENTINEL');
    expect(Object.prototype.hasOwnProperty.call(storageAfter, 'ev-1')).toBe(false);
    expect(page.url()).not.toContain('TARGET-EVIDENCE-SENTINEL');

    await evidenceRow.getByRole('button', {name: 'Hide raw'}).click();
    await expect(
      evidenceRow.getByRole('button', {name: 'Reveal raw'}),
    ).toBeFocused();
    await expect(page.getByTestId('evidence-announcement')).toHaveText(
      EN.PlatformEvidence.hideAnnouncement,
    );
    expect(await page.locator('body').innerText()).not.toContain(
      'TARGET-EVIDENCE-SENTINEL',
    );

    // Upload 413 and 415 map to localized messages, not raw server bodies.
    const uploadTooLarge = EN.Platforms.uploadErrorTooLarge;
    const uploadUnsupported = EN.Platforms.uploadErrorUnsupported;
    await page.locator('#app-artifact-target-kind').selectOption('mobile_android');
    await page.locator('#app-artifact-note').fill('Owner authorized upload');
    await page.locator('#app-artifact-file').setInputFiles({
      name: 'test.apk',
      mimeType: 'application/vnd.android.package-archive',
      buffer: Buffer.from('PK\x03\x04fixture-apk'),
    });
    await page.getByRole('button', {name: 'Upload artifact'}).click();
    await expect(page.getByText(uploadTooLarge)).toBeVisible();
    await page.getByRole('button', {name: 'Upload artifact'}).click();
    await expect(page.getByText(uploadUnsupported)).toBeVisible();
    expect(uploadCalls).toBe(2);
    expect(errors).toEqual([]);
  });
});

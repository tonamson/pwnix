import {test, expect, type Page, type Route} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const OUT_DIR = resolve(process.cwd(), 'out');
const REQUIRED_PAGES = ['en/reports', 'vi/reports'];
const EXPORT_READY = REQUIRED_PAGES.every((page) => existsSync(join(OUT_DIR, `${page}.html`)));

if (!EXPORT_READY) {
  console.log(
    'SKIP: static export pages (reports EN/VI) not found; run npm run build before the reports PoC browser check.',
  );
}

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

test.beforeAll(async () => {
  if (!EXPORT_READY) return;
  server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const file = resolveStaticFile(url.pathname);
    if (!file) {
      res.statusCode = 404;
      res.end('not found');
      return;
    }
    res.statusCode = 200;
    res.setHeader('Content-Type', MIME[extname(file)] ?? 'application/octet-stream');
    res.end(readFileSync(file));
  });
  await new Promise<void>((resolveListen) => {
    server?.listen(0, '127.0.0.1', () => resolveListen());
  });
  const address = server.address();
  if (address && typeof address !== 'string') {
    baseURL = `http://127.0.0.1:${address.port}`;
  }
});

test.afterAll(async () => {
  if (server) {
    await new Promise<void>((resolveClose) => server?.close(() => resolveClose()));
  }
});

const NOW = '2026-12-21T12:00:00Z';

const ENGAGEMENT = {
  id: 'eng-u4',
  name: 'U4 Lab Engagement',
  client: 'Acme',
  contract_ref: 'C-1',
  authorized_by: 'Operator',
  valid_from: '2026-12-21T00:00:00Z',
  valid_to: '2026-12-22T00:00:00Z',
  status: 'active',
  notes: '',
  profile: 'web',
  environment: 'lab',
  created_at: NOW,
  updated_at: NOW,
};

const REPORT_RUN = {
  id: 'rr-1',
  engagement_id: 'eng-u4',
  run_id: 'run-1',
  profile: 'bug_bounty',
  language: 'en',
  input_hash: 'hash-1',
  status: 'rendered',
  artifact_id: 'art-1',
  created_at: NOW,
  updated_at: NOW,
};

const PREVIEW = {
  report_run_id: 'rr-1',
  profile: 'bug_bounty',
  language: 'en',
  markdown: '## Title\n\nVerified finding summary.',
  headings: ['Title', 'Summary'],
  blocks: [
    {kind: 'heading', level: 2, text: 'Title'},
    {kind: 'paragraph', text: 'Verified finding summary.'},
  ],
  verified_findings: 1,
  unverified_findings: 0,
  summary: '1 verified finding.',
  input_hash: 'hash-1',
  narrative_status: 'deterministic_only',
};

const PACKAGE_PREVIEW = {
  finding_id: 'f-1',
  poc_id: 'poc-1',
  package_id: 'pkg-1',
  status: 'packaged',
  language: 'python',
  entrypoint: 'poc.py',
  interpreter: 'python3',
  manifest_sha256: 'a'.repeat(64),
  verification_hash: 'b'.repeat(64),
  license_note: 'MIT',
  files: [
    {
      path: 'poc.py',
      role: 'entrypoint',
      media_type: 'text/x-python',
      sha256: 'c'.repeat(64),
      size: 24,
      redacted: true,
      truncated: false,
      excerpt: "print('PWNED')",
    },
  ],
  redaction_count: 1,
  warnings: ['rewrote script secrets to placeholders'],
};

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    body: JSON.stringify(body),
  });
}

async function mockAPI(page: Page) {
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    if (path === '/api/v1/engagements') {
      return json(route, {data: [ENGAGEMENT]});
    }
    if (path === '/api/v1/runs' && url.searchParams.get('engagement_id')) {
      return json(route, {data: []});
    }
    if (path === '/api/v1/reports' && req.method() === 'GET') {
      if (url.searchParams.get('source') === 'profile') {
        return json(route, {data: [REPORT_RUN], total: 1, limit: 20, offset: 0});
      }
      return json(route, {data: [], total: 0, limit: 20, offset: 0});
    }
    if (path === '/api/v1/reports' && req.method() === 'POST') {
      return json(route, {report_run: REPORT_RUN, preview: PREVIEW, summary: PREVIEW.summary}, 201);
    }
    if (path === '/api/v1/reports/rr-1') {
      return json(route, {
        report_run: REPORT_RUN,
        preview: PREVIEW,
        exports: [],
        input_fresh: true,
        narrative_status: 'deterministic_only',
      });
    }
    if (path === '/api/v1/approvals' && req.method() === 'GET') {
      return json(route, {data: []});
    }
    if (path === '/api/v1/approvals' && req.method() === 'POST') {
      const body = req.postDataJSON() as Record<string, unknown>;
      return json(
        route,
        {
          id: 'appr-1',
          approval_id: 'appr-1',
          approval_hash: 'd'.repeat(64),
          invocation_hash: 'd'.repeat(64),
          approval_kind: body.approval_kind ?? 'report_export',
          status: 'pending',
          required_classes: [String(body.approval_kind ?? 'report_export')],
        },
        201,
      );
    }
    if (path === '/api/v1/pocs/poc-1/package' && req.method() === 'POST') {
      return json(
        route,
        {
          preview: PACKAGE_PREVIEW,
          manifest_metadata: {
            manifest_sha256: PACKAGE_PREVIEW.manifest_sha256,
            entrypoint: 'poc.py',
            language: 'python',
            verification_hash: PACKAGE_PREVIEW.verification_hash,
            created_at: NOW,
            files: [{path: 'poc.py', sha256: 'c'.repeat(64), size: 24, role: 'entrypoint'}],
          },
          package: {
            id: 'pkg-1',
            finding_id: 'f-1',
            poc_id: 'poc-1',
            package_artifact_id: 'art-pkg',
            manifest_sha256: PACKAGE_PREVIEW.manifest_sha256,
            entrypoint: 'poc.py',
            language: 'python',
            status: 'packaged',
            created_at: NOW,
            updated_at: NOW,
          },
        },
        201,
      );
    }
    if (path === '/api/v1/pocs/poc-1/package' && req.method() === 'GET') {
      return json(route, PACKAGE_PREVIEW);
    }
    if (path === '/api/v1/pocs/poc-1/replays') {
      return json(
        route,
        {job_id: 'job-poc-1', replay_request_id: 'replay-1', poc_run_pending: true},
        202,
      );
    }
    if (path === '/api/v1/poc-runs') {
      return json(route, {data: []});
    }
    return json(route, {});
  });
}

test.describe('Reports profile and PoC UI (EN/VI)', () => {
  test.skip(!EXPORT_READY, 'static report pages not built');

  test('reports profile panel previews, requests export approval, and PoC panel builds package', async ({
    page,
  }) => {
    const errors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(msg.text());
    });
    await page.addInitScript(() => {
      window.localStorage.setItem('rt_auth_token', 'test-token');
    });
    await mockAPI(page);
    await page.goto(`${baseURL}/en/reports`);
    await expect(page.getByTestId('report-profile-panel')).toBeVisible();
    await page.getByTestId('profile-preview-button').click();
    await expect(page.getByTestId('report-profile-preview')).toContainText('Verified finding summary');
    await page.getByRole('button', {name: 'Export ZIP'}).click();
    await expect(page.getByTestId('profile-export-approval')).toBeVisible();
    await expect(page.getByTestId('profile-export-approval')).toContainText('appr-1');
    await page.getByTestId('poc-id-input').fill('poc-1');
    await page.getByTestId('poc-build-button').click();
    await expect(page.getByTestId('poc-package-preview')).toContainText('poc.py');
    await expect(page.getByTestId('poc-package-preview')).toContainText('PWNED');
    await expect(page.getByTestId('poc-package-preview')).not.toContainText('Sup3rSecret!');
    expect(errors).toEqual([]);
  });
});

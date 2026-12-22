import {test, expect, type Page, type Route} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const OUT_DIR = resolve(process.cwd(), 'out');
const REQUIRED_PAGES = ['en/playbooks', 'vi/playbooks'];
const EXPORT_READY = REQUIRED_PAGES.every((page) => existsSync(join(OUT_DIR, `${page}.html`)));

if (!EXPORT_READY) {
  console.log(
    'SKIP: static export pages (playbooks EN/VI) not found; run npm run build before the playbooks browser check.',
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

const NOW = '2026-12-19T00:00:00Z';

const SUMMARY = {
  id: 'pb-1',
  name: 'ad-enumeration',
  version: '1',
  profile: 'apt',
  description: 'Enumerate an authorized lab AD domain.',
  enabled: true,
  license: 'Apache-2.0',
  license_note: 'Lab use only.',
  trust: 'derived',
  technique_count: 2,
};

const DETAIL = {
  ...SUMMARY,
  spec: {
    name: 'ad-enumeration',
    version: '1',
    profile: 'apt',
    description: 'Enumerate an authorized lab AD domain.',
    environment: 'lab',
    params: [
      {name: 'domain', type: 'string', required: true},
      {name: 'dc_ip', type: 'ip', required: true},
      {name: 'credential_ref', type: 'credential_ref', required: true},
    ],
    techniques: [
      {id: 'T1087.002', tactic: 'discovery', name: 'Domain Account Discovery'},
      {id: 'T1046', tactic: 'discovery', name: 'Network Service Discovery'},
    ],
    stop_conditions: ['Scope violation'],
    cleanup: ['Remove staged output'],
  },
  runs_count: 0,
  created_at: NOW,
  updated_at: NOW,
};

const ENGAGEMENTS = {
  data: [
    {
      id: 'eng-1',
      name: 'APT Lab Engagement',
      status: 'active',
      profile: 'apt_internal',
      environment: 'lab',
    },
  ],
};

const RUN = {
  id: 'run-pb-1',
  engagement_id: 'eng-1',
  goal: 'Compiled playbook ad-enumeration',
  origin: 'api',
  status: 'running',
  pause_requested: false,
  stop_requested: false,
  checkpoint_id: '',
  budget_tokens: 0,
  model_routing: {},
  error: '',
  created_at: NOW,
  started_at: NOW,
  ended_at: '',
};

const PLAYBOOK_RUN = {
  id: 'pbrun-1',
  playbook_id: 'pb-1',
  run_id: 'run-pb-1',
  engagement_id: 'eng-1',
  status: 'running',
  params: {domain: 'lab.rt', dc_ip: '10.10.0.5', credential_ref: 'cred-1'},
  error: '',
  started_at: NOW,
  ended_at: '',
  created_at: NOW,
  updated_at: NOW,
  playbook_name: 'ad-enumeration',
  playbook_version: '1',
  profile: 'apt',
};

const ATTACK_STEP = {
  id: 'step-1',
  engagement_id: 'eng-1',
  run_id: 'run-pb-1',
  playbook_run_id: 'pbrun-1',
  node_id: 'node-1',
  event_id: 'evt-1',
  invocation_id: 'inv-1',
  session_id: '',
  tactic: 'discovery',
  technique_id: 'T1046',
  technique_name: 'Network Service Discovery',
  platform: 'windows',
  target: '10.10.0.5',
  outcome: 'success',
  timestamp: NOW,
  evidence_refs: ['artifact-1'],
};

function trackErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(`console: ${msg.text()}`);
  });
  return errors;
}

async function mockApi(page: Page) {
  await page.addInitScript(() => {
    try {
      window.localStorage.setItem('rt_token', 'browser-smoke-operator-token');
    } catch {
      // Ignore unavailable localStorage.
    }
  });
  await page.route('**/api/v1/**', async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
      // Keep the session seeded by this test, including the disconnected case.
      return route.fulfill({status: 204});
    }
    const path = url.pathname;
    if (request.method() === 'POST' && path.endsWith('/playbook-runs')) {
      await route.fulfill({
        status: 202,
        contentType: 'application/json',
        body: JSON.stringify({
          run_id: 'run-pb-1',
          playbook_run_id: 'pbrun-1',
          status: 'pending',
        }),
      });
      return;
    }
    if (path === '/api/v1/playbooks/pb-1') {
      await route.fulfill({status: 200, contentType: 'application/json', body: JSON.stringify(DETAIL)});
      return;
    }
    if (path === '/api/v1/playbooks') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({data: [SUMMARY]}),
      });
      return;
    }
    if (path === '/api/v1/runs/run-pb-1') {
      await route.fulfill({status: 200, contentType: 'application/json', body: JSON.stringify(RUN)});
      return;
    }
    if (path === '/api/v1/runs/run-pb-1/events') {
      await route.fulfill({status: 200, contentType: 'text/event-stream', body: ''});
      return;
    }
    if (path === '/api/v1/runs/run-pb-1/playbook-runs') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({data: [PLAYBOOK_RUN]}),
      });
      return;
    }
    if (path.endsWith('/attack-steps')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({data: [ATTACK_STEP]}),
      });
      return;
    }
    if (path.endsWith('/persistence') || path.endsWith('/cleanup-actions')) {
      await route.fulfill({status: 200, contentType: 'application/json', body: '{"data":[]}'});
      return;
    }
    if (
      path.endsWith('/nodes') ||
      path.endsWith('/edges') ||
      path.endsWith('/case-items') ||
      path.endsWith('/graph-snapshots') ||
      path.endsWith('/chains') ||
      path.endsWith('/findings')
    ) {
      await route.fulfill({status: 200, contentType: 'application/json', body: '{"data":[]}'});
      return;
    }
    if (path === '/api/v1/runs') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({data: [RUN]}),
      });
      return;
    }
    if (path === '/api/v1/approvals') {
      await route.fulfill({status: 200, contentType: 'application/json', body: '{"data":[]}'});
      return;
    }
    if (path === '/api/v1/engagements') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(ENGAGEMENTS),
      });
      return;
    }
    if (path.endsWith('/enabled') && request.method() === 'PUT') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({id: 'pb-1', enabled: false}),
      });
      return;
    }
    await route.fulfill({status: 404, contentType: 'application/json', body: '{"error":"not found"}'});
  });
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
    res.setHeader('Content-Type', MIME[extname(file)] ?? 'application/octet-stream');
    res.end(readFileSync(file));
  });
  await new Promise<void>((resolveReady) => {
    server?.listen(0, '127.0.0.1', () => resolveReady());
  });
  const address = server?.address();
  if (address && typeof address === 'object') {
    baseURL = `http://127.0.0.1:${address.port}`;
  }
});

test.afterAll(async () => {
  await new Promise<void>((resolveClosed) => {
    if (!server) return resolveClosed();
    server.close(() => resolveClosed());
  });
});

test.skip(!EXPORT_READY, 'static export playbooks pages not found; run npm run build first');

test('playbooks page lists, opens detail, starts a run and navigates to the run timeline', async ({page}) => {
  const errors = trackErrors(page);
  await mockApi(page);
  await page.goto(`${baseURL}/en/playbooks`);
  await expect(page.getByRole('heading', {name: 'Playbooks'})).toBeVisible();
  await page.getByRole('button', {name: /ad-enumeration/}).click();
  await expect(page.getByRole('heading', {name: 'ad-enumeration'})).toBeVisible();
  await expect(page.getByText('Vault credential reference ID').first()).toBeVisible();
  await expect(page.getByText('Environment').locator('..')).toContainText('Lab');
  await page.getByLabel(/domain/).fill('lab.rt');
  await page.getByLabel(/dc_ip/).fill('10.10.0.5');
  await page.getByLabel(/credential_ref/).fill('cred-1');
  await page.getByLabel('Engagement').selectOption('eng-1');
  await page.getByRole('button', {name: 'Start playbook run'}).click();
  const openRun = page.getByRole('link', {name: 'Open run'});
  await expect(openRun).toHaveAttribute('href', /\/runs\?id=run-pb-1/);
  await openRun.click();
  await expect(page).toHaveURL(/\/runs\?id=run-pb-1/);
  await expect(page.getByRole('heading', {name: 'ATT&CK / Playbooks'})).toBeVisible();
  await expect(page.getByText('Network Service Discovery')).toBeVisible();
  await expect(page.getByText('pbrun-1')).toBeVisible();
  expect(errors).toEqual([]);
});

test('playbooks page renders VI copy', async ({page}) => {
  await mockApi(page);
  await page.goto(`${baseURL}/vi/playbooks`);
  await expect(page.getByRole('heading', {name: 'Kịch bản'})).toBeVisible();
});

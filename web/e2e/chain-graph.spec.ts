import {test, expect, type Page, type Route} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const SMOKE_RAW = process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE;
const SMOKE_ENABLED = typeof SMOKE_RAW === 'string' && SMOKE_RAW.trim() !== '';

const OUT_DIR = resolve(process.cwd(), 'out');
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'runs.html')) && existsSync(join(OUT_DIR, 'vi', 'runs.html'));
const RUN_ENABLED = SMOKE_ENABLED || EXPORT_READY;

if (!RUN_ENABLED) {
  console.log(
    'SKIP: static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; skipping chain graph browser checks.',
  );
}

const MESSAGES_DIR = resolve(process.cwd(), 'messages');
const EN = JSON.parse(readFileSync(join(MESSAGES_DIR, 'en.json'), 'utf8')) as {
  Chains: Record<string, string>;
};
const VI = JSON.parse(readFileSync(join(MESSAGES_DIR, 'vi.json'), 'utf8')) as {
  Chains: Record<string, string>;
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
const FOREIGN_TITLE = 'FOREIGN_ENGAGEMENT_CHAIN_SENTINEL';
const FOREIGN_FINDING_TITLE = 'FOREIGN_FINDING_SENTINEL';

const ENGAGEMENT = {
  id: 'eng-1',
  name: 'U8 Lab Engagement',
  client: 'Acme',
  contract_ref: 'C-1',
  authorized_by: 'Operator',
  valid_from: '2026-12-22T00:00:00Z',
  valid_to: '2026-12-23T00:00:00Z',
  status: 'active',
  notes: '',
  profile: 'apt_internal',
  environment: 'lab',
  created_at: NOW,
  updated_at: NOW,
};

const RUN = {
  id: 'run-1',
  engagement_id: 'eng-1',
  goal: 'Compose chains from lab findings',
  origin: 'api',
  status: 'completed',
  pause_requested: false,
  stop_requested: false,
  checkpoint_id: '',
  budget_tokens: 0,
  model_routing: {},
  error: '',
  created_at: NOW,
  started_at: NOW,
  ended_at: NOW,
};

const FINDING_LOW = {
  id: 'f-1',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  node_id: 'node-1',
  title: 'Open redirect on login',
  severity: 'low',
  vuln_class: 'open_redirect',
  status: 'verified',
  cwe_ids_json: '[]',
  cve_ids_json: '[]',
  attack_technique_ids_json: '[]',
  affected_asset_ids_json: '[]',
  summary: 'Redirect parameter accepts external hosts.',
  impact: 'Credential theft pivot.',
  remediation: 'Allowlist redirect targets.',
  confidence: 0.9,
  provenance_agent: 'analyst',
  provenance_node: 'node-1',
  verification_policy: 'standard',
  verification_record_json: '{}',
  metadata_json: '{}',
  created_at: NOW,
  updated_at: NOW,
};

const FINDING_MEDIUM = {
  ...FINDING_LOW,
  id: 'f-2',
  node_id: 'node-2',
  title: 'Stored XSS in dashboard',
  severity: 'medium',
  vuln_class: 'xss',
  summary: 'Unsanitized profile note renders in dashboard.',
  impact: 'Session theft.',
  provenance_node: 'node-2',
};

const FINDING_FOREIGN = {
  ...FINDING_LOW,
  id: 'f-foreign',
  engagement_id: 'eng-2',
  run_id: 'run-2',
  title: FOREIGN_FINDING_TITLE,
  severity: 'high',
};

const VERIFIED_RECORD = {
  member_finding_ids: ['f-1', 'f-2'],
  replay_poc_run_ids: ['pr-1', 'pr-2'],
  replay_artifact_ids: ['art-replay-1', 'art-replay-2'],
  evidence_ids: ['ev-1'],
  reproduction_artifact_ids: ['art-repro-1'],
  mode: 'lab_replica',
  demonstrated_impact: 'Account takeover via redirect and stored XSS',
  demonstrated_severity: 'critical',
  verified_by: 'verifier',
  approval_id: 'appr-chain-1',
  approval_hash: 'c'.repeat(64),
  consumed_ref: 'chain:ch-verified',
  verified_at: NOW,
  replay_passes: [
    {finding_id: 'f-1', poc_run_id: 'pr-1', artifact_id: 'art-replay-1', mode: 'lab_replica'},
    {finding_id: 'f-2', poc_run_id: 'pr-2', artifact_id: 'art-replay-2', mode: 'lab_replica'},
  ],
};

const CHAIN_VERIFIED = {
  id: 'ch-verified',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  title: 'Redirect to XSS account takeover',
  status: 'verified',
  chain_severity: 'critical',
  proposed_severity: 'critical',
  summary: 'Open redirect feeds the stored XSS sink.',
  prerequisites_json: '["Attacker can send a crafted link"]',
  steps_json: '[]',
  impact: 'Account takeover',
  remediation: 'Fix redirect allowlist and sanitize notes.',
  verification_record_json: JSON.stringify(VERIFIED_RECORD),
  verification_artifact_id: 'art-verify-1',
  approval_id: 'appr-chain-1',
  provenance_agent: 'worker',
  provenance_node: 'node-chain',
  created_at: NOW,
  updated_at: NOW,
  steps: [
    {
      id: 'st-1',
      chain_id: 'ch-verified',
      seq: 1,
      finding_id: 'f-1',
      step_role: 'step',
      description: 'Redirect victim to attacker controlled page.',
      evidence_ref_json: '[{"finding_id":"f-1","evidence":"ev-1","artifact_id":"art-ev-1"}]',
    },
    {
      id: 'st-2',
      chain_id: 'ch-verified',
      seq: 2,
      finding_id: 'f-2',
      step_role: 'step',
      description: 'Trigger stored XSS with victim session.',
      evidence_ref_json: '[{"finding_id":"f-2","evidence":"ev-2"}]',
    },
  ],
};

const CHAIN_CANDIDATE = {
  id: 'ch-candidate',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  title: 'Candidate redirect escalation',
  status: 'candidate',
  chain_severity: 'medium',
  proposed_severity: 'critical',
  summary: 'Proposed chain, not yet verified.',
  prerequisites_json: '[]',
  steps_json: '[]',
  impact: 'Potential account takeover',
  remediation: 'Verify replay in lab.',
  verification_record_json: '{}',
  verification_artifact_id: '',
  approval_id: '',
  provenance_agent: 'worker',
  provenance_node: 'node-chain',
  created_at: NOW,
  updated_at: NOW,
  steps: [
    {
      id: 'st-c1',
      chain_id: 'ch-candidate',
      seq: 1,
      finding_id: 'f-1',
      step_role: 'step',
      description: 'Open redirect step.',
      evidence_ref_json: '[{"finding_id":"f-1","evidence":"ev-1"}]',
    },
    {
      id: 'st-c2',
      chain_id: 'ch-candidate',
      seq: 2,
      finding_id: 'f-2',
      step_role: 'step',
      description: 'Stored XSS step.',
      evidence_ref_json: '[{"finding_id":"f-2","evidence":"ev-2"}]',
    },
  ],
};

const CHAIN_FOREIGN = {
  id: 'ch-foreign',
  engagement_id: 'eng-2',
  run_id: 'run-2',
  title: FOREIGN_TITLE,
  status: 'candidate',
  chain_severity: 'high',
  proposed_severity: 'critical',
  summary: 'Foreign chain should never render.',
  prerequisites_json: '[]',
  steps_json: '[]',
  impact: 'Foreign impact',
  remediation: 'Foreign remediation',
  verification_record_json: '{}',
  verification_artifact_id: '',
  approval_id: '',
  provenance_agent: 'worker',
  provenance_node: 'node-foreign',
  created_at: NOW,
  updated_at: NOW,
  steps: [
    {
      id: 'st-foreign',
      chain_id: 'ch-foreign',
      seq: 1,
      finding_id: 'f-foreign',
      step_role: 'step',
      description: 'Foreign step.',
      evidence_ref_json: '[]',
    },
  ],
};

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    headers: {'Cache-Control': 'no-store'},
    body: JSON.stringify(body),
  });
}

test.describe('Finding chain list and graph UI (EN/VI)', () => {
  test.skip(
    !RUN_ENABLED,
    'static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; chain graph browser checks skipped',
  );

  test.beforeAll(async () => {
    if (!RUN_ENABLED) return;
    if (!EXPORT_READY) {
      throw new Error(
        `Static export not found at ${OUT_DIR}; build the web app before running the chain graph browser check.`,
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

  async function mockRunPage(page: Page) {
    const requests: Array<{method: string; path: string; body: Record<string, unknown> | null}> = [];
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
      requests.push({method, path, body});
      if (method === 'GET' && path === '/api/v1/engagements') {
        return json(route, {data: [ENGAGEMENT]});
      }
      if (method === 'GET' && path === '/api/v1/runs') {
        return json(route, {data: [RUN]});
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1') {
        return json(route, RUN);
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/findings') {
        return json(route, {data: [FINDING_LOW, FINDING_MEDIUM, FINDING_FOREIGN]});
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/chains') {
        return json(route, {data: [CHAIN_VERIFIED, CHAIN_CANDIDATE, CHAIN_FOREIGN]});
      }
      if (method === 'GET' && path === '/api/v1/approvals') {
        return json(route, {data: []});
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/events') {
        return route.fulfill({
          status: 200,
          contentType: 'text/event-stream',
          body: ': heartbeat\n\n',
        });
      }
      if (
        method === 'GET' &&
        (path === '/api/v1/runs/run-1/nodes' ||
          path === '/api/v1/runs/run-1/edges' ||
          path === '/api/v1/runs/run-1/case-items' ||
          path === '/api/v1/runs/run-1/graph-snapshots' ||
          path === '/api/v1/runs/run-1/playbook-runs' ||
          path === '/api/v1/runs/run-1/attack-steps' ||
          path === '/api/v1/runs/run-1/persistence' ||
          path === '/api/v1/runs/run-1/cleanup-actions')
      ) {
        return json(route, {data: []});
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/cleanup') {
        return json(route, {
          run_id: 'run-1',
          engagement_id: 'eng-1',
          all_done: true,
          actions: [],
          attestation: {
            run_id: 'run-1',
            engagement_id: 'eng-1',
            all_done: true,
            total: 0,
            pending: 0,
            running: 0,
            done: 0,
            failed: 0,
            skipped: 0,
            actions: [],
            generated_at: NOW,
          },
        });
      }
      if (method === 'POST' && path === '/api/v1/chains/ch-candidate/verify') {
        return json(
          route,
          {
            error: 'step_up_required',
            approval_id: 'appr-chain-verify-1',
            approval_hash: 'd'.repeat(64),
            approval_kind: 'poc_replay',
            required_classes: ['poc_replay'],
            reason: 'chain verification requires shared approval',
          },
          409,
        );
      }
      return json(route, {error: {code: 'not_found', message: `unmocked ${method} ${path}`}}, 404);
    });
    return requests;
  }

  test('English run view: ?run&chain renders bounded graph, badges, evidence links, styling and 409 approval prompt', async ({
    page,
  }) => {
    const errors = trackErrors(page, [/status of 409/]);
    const requests = await mockRunPage(page);
    await gotoOperator(page, '/en/runs?run=run-1&chain=ch-verified');

    await expect(page.getByRole('heading', {name: EN.Chains.title})).toBeVisible();
    const list = page.getByTestId('chain-list');
    await expect(list).toBeVisible();
    await expect(list.locator('[data-testid="chain-card"]')).toHaveCount(2);
    await expect(list).not.toContainText(FOREIGN_TITLE);
    await expect(list).not.toContainText('ch-foreign');
    const bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toContain(FOREIGN_TITLE);
    expect(bodyText).not.toContain(FOREIGN_FINDING_TITLE);
    expect(bodyText).not.toContain('f-foreign');

    const verifiedCard = list.locator('[data-testid="chain-card"][data-chain-id="ch-verified"]');
    await expect(verifiedCard).toBeVisible();
    await expect(verifiedCard.getByTestId('chain-status-badge')).toHaveText(
      EN.Chains.statusVerified,
    );
    await expect(verifiedCard.getByTestId('chain-severity-badge')).toContainText(
      EN.Chains.severityCritical,
    );
    await expect(verifiedCard.getByTestId('chain-proposed-severity-badge')).toContainText(
      EN.Chains.severityCritical,
    );
    const verifiedSteps = verifiedCard.locator('[data-testid="chain-step"]');
    await expect(verifiedSteps).toHaveCount(2);
    await expect(verifiedSteps.nth(0)).toContainText('Open redirect on login');
    await expect(verifiedSteps.nth(1)).toContainText('Stored XSS in dashboard');
    await expect(verifiedSteps.nth(0)).toContainText('f-1');
    await expect(verifiedCard).toContainText(EN.Chains.verificationArtifact);
    await expect(
      verifiedCard.locator('[data-testid="chain-verification-artifact"]'),
    ).toHaveAttribute('href', /\/api\/v1\/artifacts\/art-verify-1/);

    const candidateCard = list.locator('[data-testid="chain-card"][data-chain-id="ch-candidate"]');
    await expect(candidateCard).toBeVisible();
    await expect(candidateCard.getByTestId('chain-status-badge')).toHaveText(
      EN.Chains.statusCandidate,
    );
    await expect(candidateCard.getByTestId('chain-severity-badge')).toContainText(
      EN.Chains.severityMedium,
    );
    await expect(candidateCard.getByTestId('chain-proposed-severity-badge')).toContainText(
      EN.Chains.severityCritical,
    );

    const graph = page.getByTestId('chain-graph');
    await expect(graph).toBeVisible();
    await expect(graph).toHaveAttribute('data-chain-status', 'verified');
    expect(await graph.getAttribute('class')).toContain('border-success');
    await expect(graph.getByTestId('chain-graph-status')).toHaveText(EN.Chains.statusVerified);
    await expect(graph.getByTestId('chain-graph-severity')).toContainText(
      EN.Chains.severityCritical,
    );
    await expect(graph.getByTestId('chain-graph-proposed-severity')).toContainText(
      EN.Chains.severityCritical,
    );
    const nodes = graph.getByTestId('chain-graph-node');
    await expect(nodes).toHaveCount(2);
    await expect(nodes.nth(0)).toContainText('Open redirect on login');
    await expect(nodes.nth(0)).toContainText('f-1');
    await expect(nodes.nth(0)).toContainText(EN.Chains.severityLow);
    await expect(nodes.nth(0)).toContainText(EN.Chains.findingStatusVerified);
    await expect(nodes.nth(1)).toContainText('Stored XSS in dashboard');
    await expect(nodes.nth(1)).toContainText('f-2');
    await expect(nodes.nth(1)).toContainText(EN.Chains.severityMedium);
    await expect(graph.locator('[data-testid="chain-edge"]')).toHaveCount(1);
    const findingLink = nodes.nth(0).getByTestId('chain-node-finding-link');
    await expect(findingLink).toHaveAttribute('href', /\/findings\?/);
    await expect(findingLink).toHaveAttribute('href', /finding_id=f-1/);
    await expect(findingLink).toHaveAttribute('href', /run_id=run-1/);
    const evidenceLink = graph.getByTestId('chain-evidence-link').first();
    await expect(evidenceLink).toHaveAttribute('href', /\/api\/v1\/artifacts\//);
    await expect(graph.getByTestId('chain-graph-verification-artifact')).toHaveAttribute(
      'href',
      /\/api\/v1\/artifacts\/art-verify-1/,
    );

    // Select the candidate chain via static query param; its styling differs.
    await candidateCard.getByTestId('chain-view-graph-button').click();
    await expect(page).toHaveURL(/[?&]chain=ch-candidate/);
    const candidateGraph = page.getByTestId('chain-graph');
    await expect(candidateGraph).toHaveAttribute('data-chain-status', 'candidate');
    expect(await candidateGraph.getAttribute('class')).toContain('border-warning');
    await expect(candidateGraph.getByTestId('chain-graph-status')).toHaveText(
      EN.Chains.statusCandidate,
    );

    // Verify flow surfaces the 409 step_up_required approval prompt.
    await candidateCard.getByTestId('chain-verify-button').click();
    const verifyForm = page.getByTestId('chain-verify-form');
    await expect(verifyForm).toBeVisible();
    await verifyForm.getByLabel(/PoC run ID 1/).fill('pr-cand-1');
    await verifyForm.getByLabel(/Artifact ID 1/).fill('art-cand-1');
    await verifyForm.getByLabel(/PoC run ID 2/).fill('pr-cand-2');
    await verifyForm.getByLabel(/Artifact ID 2/).fill('art-cand-2');
    await verifyForm.getByLabel(EN.Chains.demonstratedImpact).fill('Demonstrated account takeover');
    await verifyForm.getByLabel(EN.Chains.demonstratedSeverity).selectOption('critical');
    await page.getByRole('button', {name: EN.Chains.verifySubmit}).click();
    await expect
      .poll(() =>
        requests.some(
          (req) => req.method === 'POST' && req.path === '/api/v1/chains/ch-candidate/verify',
        ),
      )
      .toBe(true);
    const verifyRequest = requests.find(
      (req) => req.method === 'POST' && req.path === '/api/v1/chains/ch-candidate/verify',
    );
    expect(verifyRequest?.body?.member_finding_ids).toEqual(['f-1', 'f-2']);
    expect(verifyRequest?.body?.mode).toBe('lab_replica');
    expect(verifyRequest?.body?.demonstrated_severity).toBe('critical');
    const stepUp = page.getByTestId('chain-step-up-required');
    await expect(stepUp).toBeVisible();
    await expect(stepUp.getByTestId('chain-step-up-approval-id')).toHaveText('appr-chain-verify-1');
    await expect(stepUp.getByTestId('chain-step-up-approval-hash')).toHaveText('d'.repeat(64));
    await expect(stepUp.getByTestId('chain-step-up-approvals-link')).toHaveAttribute(
      'href',
      /\/en\/approvals\?.*approval_id=appr-chain-verify-1|id=appr-chain-verify-1/,
    );
    expect(await page.locator('body').innerText()).not.toContain(FOREIGN_TITLE);
    expect(errors).toEqual([]);
  });

  test('Vietnamese run view: ?run&chain renders translated graph, steps, badges and evidence links', async ({
    page,
  }) => {
    const errors = trackErrors(page);
    await mockRunPage(page);
    await gotoOperator(page, '/vi/runs?run=run-1&chain=ch-verified');

    await expect(page.getByRole('heading', {name: VI.Chains.title})).toBeVisible();
    const graph = page.getByTestId('chain-graph');
    await expect(graph).toBeVisible();
    await expect(graph).toHaveAttribute('data-chain-status', 'verified');
    await expect(graph.getByTestId('chain-graph-status')).toHaveText(VI.Chains.statusVerified);
    await expect(graph.getByTestId('chain-graph-severity')).toContainText(
      VI.Chains.severityCritical,
    );
    const nodes = graph.getByTestId('chain-graph-node');
    await expect(nodes).toHaveCount(2);
    await expect(nodes.nth(0)).toContainText(VI.Chains.findingStatusVerified);
    await expect(nodes.nth(0)).toContainText(VI.Chains.severityLow);
    await expect(nodes.nth(1)).toContainText(VI.Chains.severityMedium);
    await expect(graph.locator('[data-testid="chain-edge"]')).toHaveCount(1);
    await expect(graph.getByTestId('chain-evidence-link').first()).toHaveAttribute(
      'href',
      /\/api\/v1\/artifacts\//,
    );
    await expect(graph.getByTestId('chain-graph-verification-artifact')).toHaveAttribute(
      'href',
      /\/api\/v1\/artifacts\/art-verify-1/,
    );
    const text = await page.locator('body').innerText();
    expect(text).not.toContain(FOREIGN_TITLE);
    expect(text).not.toContain(FOREIGN_FINDING_TITLE);
    expect(text).not.toContain('candidate');
    expect(errors).toEqual([]);
  });
});

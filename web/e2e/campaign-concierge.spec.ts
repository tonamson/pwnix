import {test, expect, type Page} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

test.use({timezoneId: 'Asia/Ho_Chi_Minh'});

const SMOKE_RAW = process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE;
const SMOKE_ENABLED = typeof SMOKE_RAW === 'string' && SMOKE_RAW.trim() !== '';

const OUT_DIR = resolve(process.cwd(), 'out');
const REQUIRED_PAGES = ['en/campaigns', 'en/campaigns/new', 'vi/campaigns', 'vi/campaigns/new'];
const EXPORT_READY = REQUIRED_PAGES.every((page) => existsSync(join(OUT_DIR, `${page}.html`)));
const RUN_ENABLED = SMOKE_ENABLED || EXPORT_READY;

if (!RUN_ENABLED) {
  console.log(
    'SKIP: static export campaign pages not found and PWNIX_WEB_BROWSER_SMOKE is unset; skipping campaign concierge browser checks.',
  );
}

const SCREENSHOT_DIR = (
  process.env.PWNIX_V3_SCREENSHOT_DIR ??
  process.env.RT_V3_SCREENSHOT_DIR ??
  ''
).trim();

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
  '.webmanifest': 'application/manifest+json',
};

let server: Server | undefined;
let baseURL = '';

const MESSAGES_DIR = existsSync(resolve(process.cwd(), 'messages', 'en.json'))
  ? resolve(process.cwd(), 'messages')
  : resolve(process.cwd(), 'web', 'messages');
const EN = JSON.parse(readFileSync(join(MESSAGES_DIR, 'en.json'), 'utf8')) as {
  campaign: Record<string, string>;
};
const VI = JSON.parse(readFileSync(join(MESSAGES_DIR, 'vi.json'), 'utf8')) as {
  campaign: Record<string, string>;
};

const NOW = '2026-12-20T12:00:00Z';
const BRIEF_HASH = `sha256:${'a'.repeat(64)}`;
const SNAPSHOT_HASH = `sha256:${'b'.repeat(64)}`;
const PLAN_HASH = `sha256:${'c'.repeat(64)}`;
const AUDIT_HASH = `sha256:${'d'.repeat(64)}`;
const SEED_SENTINEL = 'CREDENTIAL_REF_MUST_STAY_MASKED_9f3a';
const OPERATOR_SENTINEL = 'OPERATOR_SECRET_MUST_NOT_APPEAR_7d2b';
const TARGET_PROOF = ['-----BEGIN PRIVATE KEY-----', 'TARGET_PROOF_BROWSER_SENTINEL', '-----END PRIVATE KEY-----'].join('\n');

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

type CampaignMockState = {
  name: string;
  campaignState: string;
  briefStatus: string;
  planStatus: string;
  planAdded: boolean;
  scopeStatus: string;
  waiverRecorded: boolean;
  requests: Array<{method: string; path: string; body: unknown}>;
  created: Array<{engagement_id: string; thread_id: string; state: string}>;
  createdLabs: Array<Record<string, unknown>>;
};

function makeState(name = 'XenForo audit'): CampaignMockState {
  return {
    name,
    campaignState: 'planned',
    briefStatus: 'proposed',
    planStatus: 'proposed',
    planAdded: false,
    scopeStatus: 'proposed',
    waiverRecorded: false,
    requests: [],
    created: [],
    createdLabs: [],
  };
}

function briefPayload(state: CampaignMockState, engagementId = 'eng-1') {
  return {
    id: 'brief-1',
    engagement_id: engagementId,
    version: 1,
    status: state.briefStatus,
    brief: {
      name: state.name,
      objective: 'Prove maximum impact against the approved target',
      targets: [{kind: 'url', value: 'http://172.33.10.20:8080'}],
      scope: [{type: 'url', value: 'http://172.33.10.20:8080'}],
      impact_goals: ['account_takeover_admin', 'rce_code_execution'],
      lab_spec: {kind: 'replica_service'},
      constraints: {},
    },
    brief_json: '{}',
    scope: [{type: 'url', value: 'http://172.33.10.20:8080'}],
    scope_json: '[]',
    impact_goals: ['account_takeover_admin', 'rce_code_execution'],
    target_snapshot_hash: SNAPSHOT_HASH,
    confirmation_text: state.briefStatus === 'approved' ? 'I confirm I am authorized to test these targets' : '',
    content_hash: BRIEF_HASH,
    created_by: 'supervisor',
    approved_by: state.briefStatus === 'approved' ? 'operator' : '',
    approved_at: state.briefStatus === 'approved' ? NOW : '',
    created_at: NOW,
  };
}

function planPayload(state: CampaignMockState, engagementId = 'eng-1') {
  return {
    id: 'plan-1',
    engagement_id: engagementId,
    brief_id: 'brief-1',
    iteration: 1,
    run_id: state.planStatus === 'approved' ? 'run-1' : '',
    kind: 'initial',
    status: state.planStatus,
    plan: {steps: ['recon', 'verify'], objective: 'prove impact'},
    plan_json: '{}',
    reason: {why: 'approved brief', goal_summary: 'Initial campaign plan'},
    reason_json: '{}',
    content_hash: PLAN_HASH,
    approved_by: state.planStatus === 'approved' ? 'operator' : '',
    approved_at: state.planStatus === 'approved' ? NOW : '',
    created_at: NOW,
  };
}

function coverageItems() {
  return [
    {
      id: 'cov-endpoint',
      engagement_id: 'eng-1',
      run_id: 'run-1',
      node_id: 'n1',
      kind: 'endpoint',
      dedupe_key: 'GET:/login',
      title: 'GET /login',
      status: 'untested',
      source: 'recon',
      reason: '',
      evidence_refs: [],
      finding_ids: [],
      metadata: {},
      created_at: NOW,
      updated_at: NOW,
    },
    {
      id: 'cov-goal',
      engagement_id: 'eng-1',
      kind: 'impact_goal',
      dedupe_key: 'account_takeover_admin',
      title: 'admin ATO',
      status: 'verified',
      source: 'verifier',
      reason: '',
      evidence_refs: ['ev-1'],
      finding_ids: ['finding-1'],
      metadata: {note: 'verified proof'},
      created_at: NOW,
      updated_at: NOW,
    },
    {
      id: 'cov-chain',
      engagement_id: 'eng-1',
      kind: 'chain_candidate',
      dedupe_key: 'chain:xss-admin-rce',
      title: 'XSS to admin ATO to RCE',
      status: 'in_progress',
      source: 'analyst',
      reason: '',
      evidence_refs: [],
      finding_ids: [],
      metadata: {},
      created_at: NOW,
      updated_at: NOW,
    },
  ];
}

function labsPayload(state?: CampaignMockState) {
  const spec = {
    source_artifact_id: 'artifact-src-1',
    kind: 'replica_service',
    service_name: 'web',
    port: 8080,
    seed_accounts: [
      {role: 'admin', username: 'admin', credential_ref: SEED_SENTINEL},
      {role: 'user', username: 'viewer', credential_ref: SEED_SENTINEL},
    ],
    notes: 'Lab source notes',
  };
  return [
    {
      id: 'lab-ready',
      engagement_id: 'eng-1',
      plan_id: 'plan-1',
      source_artifact_id: 'artifact-src-1',
      status: 'ready',
      spec,
      spec_json: JSON.stringify(spec),
      credentials_refs_masked: ['[MASKED:lab_seed]', '[MASKED:lab_seed]'],
      runtime_refs: {},
      evidence_refs: ['ev-1'],
      created_at: NOW,
      updated_at: NOW,
    },
    {
      id: 'lab-verified',
      engagement_id: 'eng-1',
      plan_id: 'plan-1',
      source_artifact_id: 'artifact-src-1',
      status: 'verified',
      spec,
      spec_json: JSON.stringify(spec),
      credentials_refs_masked: ['[MASKED:lab_seed]'],
      runtime_refs: {network: 'lab-net'},
      evidence_refs: ['ev-1'],
      created_at: NOW,
      updated_at: NOW,
    },
    ...(state?.createdLabs ?? []),
  ];
}

function triggersPayload() {
  return [
    {
      id: 'trig-lab',
      engagement_id: 'eng-1',
      phase: 'lab',
      kind: 'victim_trigger',
      lab_id: 'lab-verified',
      dedupe_key: 'lab:lab-verified:admin-visit',
      payload: {milestone: 'admin_visited_xss'},
      payload_redacted_json: '{"milestone":"admin_visited_xss"}',
      created_at: NOW,
      notified: true,
      notified_at: NOW,
      notify_error: '',
    },
    {
      id: 'trig-live',
      engagement_id: 'eng-1',
      phase: 'live',
      kind: 'chain_milestone',
      run_id: 'run-1',
      node_id: 'n1',
      dedupe_key: 'live:run-1:n1:milestone',
      payload: {milestone: 'chain_milestone'},
      payload_redacted_json: '{"milestone":"chain_milestone"}',
      created_at: NOW,
      notified: false,
      notified_at: '',
      notify_error: '',
    },
  ];
}

function skillsPayload() {
  return {
    read_only: true,
    prompt_schema_version: 'v3-campaign-concierge-1-abcdef123456',
    data: [
      {
        name: 'supervisor',
        role: 'supervisor',
        version: 'v3-campaign-concierge-1',
        hash: 'e'.repeat(64),
        content: '# SUPERVISOR ROLE SKILL\nOwner-facing concierge. Never approves on behalf of the operator.',
        read_only: true,
      },
      {
        name: 'lab_replay',
        role: 'lab_replay',
        version: 'v3-campaign-concierge-1',
        hash: 'f'.repeat(64),
        content: '# LAB_REPLAY ROLE SKILL\nReplay only inside isolated labs.',
        read_only: true,
      },
    ],
  };
}

function detailPayload(state: CampaignMockState, engagementId: string, name: string) {
  const brief = briefPayload(state, engagementId);
  const plan = state.planAdded || state.planStatus === 'approved' ? planPayload(state, engagementId) : null;
  const summaries = [
    ...state.created.map((item) => ({
      engagement_id: item.engagement_id,
      name: item.engagement_id === engagementId ? name : state.name,
      engagement_status: 'active',
      state: state.campaignState,
      current_brief_id: 'brief-1',
      current_plan_id: plan?.id ?? '',
      latest_brief: item.engagement_id === engagementId ? brief : null,
      approved_brief: state.briefStatus === 'approved' && item.engagement_id === engagementId ? brief : null,
      latest_plan: item.engagement_id === engagementId ? plan : null,
      approved_plan: state.planStatus === 'approved' && item.engagement_id === engagementId ? plan : null,
      waiver_recorded: state.waiverRecorded,
      incomplete: state.waiverRecorded,
      updated_at: NOW,
    })),
  ];
  if (!summaries.some((item) => item.engagement_id === engagementId)) {
    summaries.unshift({
      engagement_id: engagementId,
      name,
      engagement_status: 'active',
      state: state.campaignState,
      current_brief_id: 'brief-1',
      current_plan_id: plan?.id ?? '',
      latest_brief: brief,
      approved_brief: state.briefStatus === 'approved' ? brief : null,
      latest_plan: plan,
      approved_plan: state.planStatus === 'approved' ? plan : null,
      waiver_recorded: state.waiverRecorded,
      incomplete: state.waiverRecorded,
      updated_at: NOW,
    });
  }
  return {
    engagement_id: engagementId,
    name,
    engagement_status: 'active',
    state: state.campaignState,
    current_brief_id: 'brief-1',
    current_plan_id: plan?.id ?? '',
    latest_brief: brief,
    approved_brief: state.briefStatus === 'approved' ? brief : null,
    latest_plan: plan,
    approved_plan: state.planStatus === 'approved' ? plan : null,
    waiver_recorded: state.waiverRecorded,
    incomplete: state.waiverRecorded,
    updated_at: NOW,
    authorized_by: 'operator',
    notes: 'Owner context only. No wizard fields.',
    briefs_count: 1,
    plans_count: plan ? 1 : 0,
    scope_proposals: [
      {
        id: 'prop-1',
        engagement_id: engagementId,
        status: state.scopeStatus,
        delta: {add: [{type: 'domain', value: 'extra.example.com'}], remove_rule_ids: []},
        delta_json: '{}',
        attestation_text: 'I confirm adding extra.example.com to scope',
        created_at: NOW,
        approved_at: state.scopeStatus === 'approved' ? NOW : '',
        approved_by: state.scopeStatus === 'approved' ? 'operator' : '',
      },
    ],
    scope_rules: [{id: 'rule-1', type: 'url', value: 'http://172.33.10.20:8080'}],
    coverage_summary: {total: 3, by_status: {untested: 1, verified: 1, in_progress: 1}, by_kind: {endpoint: 1, impact_goal: 1, chain_candidate: 1}},
    convergence: {passed: false, gaps: [{kind: 'impact_goal_open', item_id: 'cov-endpoint', reason: 'open'}], audit_hash: AUDIT_HASH},
    waiver: {recorded: state.waiverRecorded, incomplete: state.waiverRecorded},
    labs: labsPayload(state),
    recent_triggers: triggersPayload(),
  };
}

test.describe('Campaign Concierge EN/VI browser verification', () => {
  test.skip(
    !RUN_ENABLED,
    'static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; campaign concierge browser checks skipped',
  );

  test.beforeAll(async () => {
    if (!RUN_ENABLED) return;
    if (!EXPORT_READY) {
      throw new Error(
        `Static export campaign pages not found at ${OUT_DIR}; build the web app before the campaign browser check.`,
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
    if (SCREENSHOT_DIR) mkdirSync(SCREENSHOT_DIR, {recursive: true});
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

  async function gotoOperator(page: Page, path: string) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'campaign-browser-operator-token');
      } catch {
        // Ignore unavailable localStorage.
      }
    });
    await page.goto(`${baseURL}${path}`, {waitUntil: 'domcontentloaded'});
  }

  async function installCampaignMock(page: Page, state: CampaignMockState) {
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const method = request.method();
      if (method === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      let body: unknown = null;
      const raw = request.postData();
      if (raw) {
        try {
          body = JSON.parse(raw);
        } catch {
          body = raw;
        }
      }
      state.requests.push({method, path: url.pathname, body});
      const json = (status: number, payload: unknown) =>
        route.fulfill({
          status,
          contentType: 'application/json',
          body: JSON.stringify(payload),
        });

      if (method === 'GET' && url.pathname === '/api/v1/campaigns') {
        const data = [
          {
            engagement_id: 'eng-1',
            name: state.name,
            engagement_status: 'active',
            state: state.campaignState,
            current_brief_id: 'brief-1',
            current_plan_id: state.planStatus === 'approved' ? 'plan-1' : '',
            waiver_recorded: state.waiverRecorded,
            incomplete: state.waiverRecorded,
            updated_at: NOW,
          },
          ...state.created,
        ];
        return json(200, {data});
      }
      if (method === 'POST' && url.pathname === '/api/v1/campaigns') {
        const payload = (body ?? {}) as {name?: string; notes?: string};
        const created = {
          engagement_id: 'eng-2',
          thread_id: 'thread-2',
          state: 'draft',
        };
        state.created.push(created);
        state.name = payload.name || 'Untitled campaign';
        return json(201, created);
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+$/.test(url.pathname)) {
        const id = decodeURIComponent(url.pathname.split('/').pop() ?? 'eng-1');
        return json(200, detailPayload(state, id, state.name));
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+\/briefs$/.test(url.pathname)) {
        const id = decodeURIComponent(url.pathname.split('/')[4] ?? 'eng-1');
        return json(200, {data: [briefPayload(state, id)]});
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/briefs\/1\/confirm$/.test(url.pathname)) {
        const payload = (body ?? {}) as {confirmation_text?: string; target_snapshot_hash?: string};
        if (payload.confirmation_text === 'conflict') {
          return json(409, {error: {code: 'campaign_conflict', message: 'brief is stale'}});
        }
        if (!payload.confirmation_text || payload.target_snapshot_hash !== SNAPSHOT_HASH) {
          return json(400, {error: {code: 'bad_request', message: 'invalid confirmation'}});
        }
        state.briefStatus = 'approved';
        state.planStatus = 'proposed';
        state.planAdded = true;
        return json(200, {
          engagement_id: 'eng-1',
          brief_id: 'brief-1',
          version: 1,
          status: 'approved',
          state: state.campaignState,
          target_snapshot_hash: SNAPSHOT_HASH,
          content_hash: BRIEF_HASH,
          approved_by: 'operator',
          approved_at: NOW,
        });
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+\/plans$/.test(url.pathname)) {
        const id = decodeURIComponent(url.pathname.split('/')[4] ?? 'eng-1');
        return json(200, {data: state.planAdded || state.planStatus === 'approved' ? [planPayload(state, id)] : []});
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/plans\/plan-1\/confirm$/.test(url.pathname)) {
        const payload = (body ?? {}) as {content_hash?: string};
        if (payload.content_hash !== PLAN_HASH) {
          return json(409, {error: {code: 'campaign_conflict', message: 'plan hash mismatch'}});
        }
        state.planStatus = 'approved';
        state.campaignState = 'iterating';
        return json(200, {
          engagement_id: 'eng-1',
          plan_id: 'plan-1',
          kind: 'initial',
          iteration: 1,
          status: 'approved',
          run_id: 'run-1',
          state: 'iterating',
          content_hash: PLAN_HASH,
          approved_by: 'operator',
          approved_at: NOW,
        });
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/scope-proposals\/prop-1\/confirm$/.test(url.pathname)) {
        const payload = (body ?? {}) as {attestation?: string};
        if (payload.attestation !== 'I confirm adding extra.example.com to scope') {
          return json(400, {error: {code: 'bad_request', message: 'attestation mismatch'}});
        }
        state.scopeStatus = 'approved';
        return json(200, {
          engagement_id: 'eng-1',
          proposal_id: 'prop-1',
          status: 'approved',
          approved_by: 'operator',
          approved_at: NOW,
        });
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/report-waiver$/.test(url.pathname)) {
        const payload = (body ?? {}) as {reason?: string};
        if (!payload.reason || payload.reason.trim().length < 10) {
          return json(400, {error: {code: 'bad_request', message: 'reason must be at least 10 characters'}});
        }
        state.waiverRecorded = true;
        return json(200, {
          engagement_id: 'eng-1',
          waived: true,
          waiver_recorded: true,
          incomplete: true,
          state: state.campaignState,
        });
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+\/coverage$/.test(url.pathname)) {
        const kind = url.searchParams.get('kind') ?? '';
        const status = url.searchParams.get('status') ?? '';
        const items = coverageItems().filter(
          (item) => (!kind || item.kind === kind) && (!status || item.status === status),
        );
        return json(200, {
          data: items,
          summary: {total: 3, by_status: {untested: 1, verified: 1, in_progress: 1}, by_kind: {endpoint: 1, impact_goal: 1, chain_candidate: 1}},
          filters: {kind, status, run_id: url.searchParams.get('run_id') ?? ''},
        });
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+\/iterations$/.test(url.pathname)) {
        return json(200, {
          data: [
            {
              iteration: 1,
              plan_id: 'plan-1',
              brief_id: 'brief-1',
              kind: 'initial',
              status: state.planStatus,
              run_id: 'run-1',
              run_status: 'queued',
              content_hash: PLAN_HASH,
            },
          ],
        });
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/labs\/source$/.test(url.pathname)) {
        return json(201, {
          artifact_id: 'artifact-upload-1',
          id: 'artifact-upload-1',
          engagement_id: 'eng-1',
          size: 128,
          sha256: 'a'.repeat(64),
          media_type: 'application/zip',
        });
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+\/labs$/.test(url.pathname)) {
        return json(200, {data: labsPayload(state)});
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/labs$/.test(url.pathname)) {
        const payload = (body ?? {}) as {source_artifact_id?: string; service_name?: string; port?: number; kind?: string};
        if (!payload.source_artifact_id || !payload.service_name || !payload.port) {
          return json(400, {error: {code: 'bad_request', message: 'invalid lab spec'}});
        }
        const labId = `lab-created-${state.createdLabs.length + 1}`;
        const createdLab = {
          id: labId,
          engagement_id: 'eng-1',
          plan_id: 'plan-1',
          source_artifact_id: payload.source_artifact_id,
          status: 'planned',
          spec: {
            kind: payload.kind ?? 'source_build',
            source_artifact_id: payload.source_artifact_id,
            service_name: payload.service_name,
            port: payload.port,
          },
          spec_json: '{}',
          credentials_refs_masked: [],
          runtime_refs: {},
          evidence_refs: [],
          created_at: NOW,
          updated_at: NOW,
        };
        state.createdLabs.push(createdLab);
        return json(201, {
          id: labId,
          lab_id: labId,
          engagement_id: 'eng-1',
          plan_id: 'plan-1',
          source_artifact_id: payload.source_artifact_id,
          status: 'planned',
          spec: createdLab.spec,
          credentials_refs_masked: [],
          created_at: NOW,
          updated_at: NOW,
        });
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/labs\/lab-verified\/promote$/.test(url.pathname)) {
        const payload = (body ?? {}) as {opsec_plan?: string};
        if (!payload.opsec_plan || !payload.opsec_plan.trim()) {
          return json(400, {error: {code: 'bad_request', message: 'opsec_plan is required'}});
        }
        return json(201, {
          engagement_id: 'eng-1',
          lab_id: 'lab-verified',
          plan_id: 'plan-live-1',
          brief_id: 'brief-1',
          kind: 'followup',
          iteration: 2,
          status: 'proposed',
          content_hash: PLAN_HASH,
          state: state.campaignState,
        });
      }
      if (method === 'POST' && /^\/api\/v1\/campaigns\/[^/]+\/labs\/[^/]+\/(start|stop|replay)$/.test(url.pathname)) {
        const parts = url.pathname.split('/');
        return json(202, {
          lab_id: parts[5],
          engagement_id: parts[4],
          action: parts[6],
          job_id: 'lab-job-1',
          status: 'queued',
        });
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+\/triggers$/.test(url.pathname)) {
        return json(200, {data: triggersPayload()});
      }
      if (method === 'GET' && url.pathname === '/api/v1/agents/skills') {
        return json(200, skillsPayload());
      }
      if (method === 'GET' && /^\/api\/v1\/campaigns\/[^/]+\/evidence$/.test(url.pathname)) {
        return json(200, {
          data: [
            {
              id: 'ev-1',
              engagement_id: 'eng-1',
              kind: 'private_key',
              secret_class: 'target_evidence',
              masked_preview: '[MASKED:private_key]',
              custody: 'captured',
              raw_available: true,
              created_at: NOW,
              updated_at: NOW,
            },
          ],
        });
      }
      if (method === 'GET' && url.pathname === '/api/v1/evidence/ev-1') {
        return json(200, {
          id: 'ev-1',
          engagement_id: 'eng-1',
          kind: 'private_key',
          secret_class: 'target_evidence',
          masked_preview: '[MASKED:private_key]',
          custody: 'captured',
          raw_available: true,
        });
      }
      if (method === 'GET' && url.pathname === '/api/v1/evidence/ev-1/raw') {
        return route.fulfill({
          status: 200,
          contentType: 'application/octet-stream',
          headers: {'Cache-Control': 'no-store'},
          body: TARGET_PROOF,
        });
      }
      if (method === 'GET' && /^\/api\/v1\/engagements\/[^/]+\/threads$/.test(url.pathname)) {
        const id = decodeURIComponent(url.pathname.split('/')[4] ?? 'eng-1');
        return json(200, {
          data: [
            {
              id: id === 'eng-2' ? 'thread-2' : 'thread-1',
              engagement_id: id,
              title: state.name,
              created_at: NOW,
              updated_at: NOW,
            },
          ],
        });
      }
      if (method === 'GET' && /^\/api\/v1\/supervisor\/threads\/[^/]+\/messages$/.test(url.pathname)) {
        return json(200, {data: []});
      }
      if (method === 'GET' && /^\/api\/v1\/supervisor\/threads\/[^/]+\/events$/.test(url.pathname)) {
        return route.fulfill({
          status: 200,
          contentType: 'text/event-stream',
          body: ': ping\n\n',
        });
      }
      if (method === 'GET' && url.pathname === '/api/v1/runs') {
        return json(200, {data: []});
      }
      // Engagement rollup report powers the compact "Results at a glance" card.
      if (method === 'GET' && /^\/api\/v1\/engagements\/[^/]+\/report$/.test(url.pathname)) {
        const id = decodeURIComponent(url.pathname.split('/')[4] ?? 'eng-1');
        return json(200, {
          engagement_id: id,
          generated_at: NOW,
          model: {
            verified_findings: [
              {title: 'Stored XSS to admin takeover', severity: 'critical', affected_asset: 'app.example'},
            ],
            unverified_findings: [],
            rejected_findings: [],
            persistence_not_performed: false,
          },
          markdown_en: '',
          markdown_vi: '',
        });
      }
      // Chat-first campaign creation posts the first Supervisor message.
      if (method === 'POST' && /^\/api\/v1\/supervisor\/threads\/[^/]+\/messages$/.test(url.pathname)) {
        return json(201, {
          id: 'msg-1',
          thread_id: decodeURIComponent(url.pathname.split('/')[4] ?? 'thread-2'),
          role: 'operator',
          text: (body as {text?: string})?.text ?? '',
          created_at: NOW,
        });
      }
      return json(404, {error: {code: 'not_found', message: `unmocked ${method} ${url.pathname}`}});
    });
  }

  async function screenshot(page: Page, name: string) {
    if (!SCREENSHOT_DIR) return;
    await page.screenshot({path: join(SCREENSHOT_DIR, name), fullPage: true});
  }

  test('EN flow: new campaign chat, brief/plan/scope confirm, coverage/lab/replay/triggers/skills, errors and secret masking', async ({page}) => {
    const errors = trackErrors(page);
    const state = makeState();
    await installCampaignMock(page, state);
    await gotoOperator(page, '/en/campaigns?engagement_id=eng-1');
    const browserTimeZone = await page.evaluate(() => Intl.DateTimeFormat().resolvedOptions().timeZone);
    expect(['Asia/Ho_Chi_Minh', 'Asia/Saigon']).toContain(browserTimeZone);

    await expect(page.getByRole('heading', {level: 1, name: EN.campaign.title})).toBeVisible();
    // Compact "Results at a glance" card is pinned at the top of the chat view.
    await expect(page.getByTestId('campaign-result-summary')).toBeVisible();
    await expect(page.getByTestId('campaign-view-report')).toBeVisible();
    await expect(page.getByRole('heading', {name: EN.campaign.briefTitle})).toBeVisible();
    await expect(page.locator('body')).not.toContainText(SEED_SENTINEL);
    await expect(page.locator('body')).not.toContainText(OPERATOR_SENTINEL);

    // Conflict error state is shown localized; then valid confirmation succeeds.
    const briefConfirmButton = page.getByRole('button', {name: EN.campaign.confirmBrief});
    await expect(briefConfirmButton).toBeDisabled();
    const confirmationInput = page.getByPlaceholder(EN.campaign.confirmationTextPlaceholder).first();
    await confirmationInput.fill('conflict');
    await expect(briefConfirmButton).toBeEnabled();
    await briefConfirmButton.click();
    await expect(page.getByRole('alert').filter({hasText: 'brief is stale'})).toBeVisible();
    await confirmationInput.fill('I confirm I am authorized to test these targets');
    await briefConfirmButton.click();
    await expect(page.getByRole('heading', {name: EN.campaign.planTitle})).toBeVisible();
    const briefReq = state.requests.find((r) => r.path === '/api/v1/campaigns/eng-1/briefs/1/confirm' && (r.body as {confirmation_text?: string})?.confirmation_text?.startsWith('I confirm'));
    expect(briefReq).toBeTruthy();
    expect((briefReq?.body as {target_snapshot_hash?: string})?.target_snapshot_hash).toBe(SNAPSHOT_HASH);

    // Plan confirmation requires typed text and sends only content_hash.
    const planConfirmButton = page.getByRole('button', {name: EN.campaign.confirmPlan});
    await expect(planConfirmButton).toBeDisabled();
    await page.getByPlaceholder(EN.campaign.planConfirmPlaceholder).fill('I approve this campaign plan');
    await planConfirmButton.click();
    await expect(page.locator('main dl').getByText('Iterating', {exact: true}).first()).toBeVisible();
    await expect(page.getByRole('button', {name: EN.campaign.confirmPlan})).toHaveCount(0);
    const planReq = state.requests.find((r) => r.path === '/api/v1/campaigns/eng-1/plans/plan-1/confirm');
    expect((planReq?.body as {content_hash?: string})?.content_hash).toBe(PLAN_HASH);
    expect(Object.keys(planReq?.body as Record<string, unknown>)).toEqual(['content_hash']);

    // Scope update card shows attestation and confirms with explicit operator text.
    await expect(page.getByRole('heading', {name: EN.campaign.scopeTitle})).toBeVisible();
    await expect(page.getByText('I confirm adding extra.example.com to scope')).toBeVisible();
    await page.getByPlaceholder(EN.campaign.scopeConfirmPlaceholder).fill('I confirm the wrong scope attestation');
    await page.getByRole('button', {name: EN.campaign.confirmScope}).click();
    await expect(page.getByText('attestation mismatch', {exact: false})).toBeVisible();
    await page.getByPlaceholder(EN.campaign.scopeConfirmPlaceholder).fill('I confirm adding extra.example.com to scope');
    await page.getByRole('button', {name: EN.campaign.confirmScope}).click();
    const scopeReq = state.requests.find((r) => r.path === '/api/v1/campaigns/eng-1/scope-proposals/prop-1/confirm' && (r.body as {attestation?: string})?.attestation === 'I confirm adding extra.example.com to scope');
    expect(scopeReq).toBeTruthy();
    await expect(page.getByRole('heading', {name: EN.campaign.scopeTitle})).toHaveCount(0);

    // Simple mode tucks the deep panels behind a closed "Advanced details"
    // disclosure; open it before asserting coverage/labs/triggers/skills/evidence.
    await page.locator('[data-testid="campaign-advanced-details"] > summary').click();

    // Coverage panel shows gaps, chain candidates and filters.
    await expect(page.getByRole('heading', {name: EN.campaign.coverageTitle})).toBeVisible();
    await expect(page.getByText('XSS to admin ATO to RCE')).toBeVisible();
    await expect(page.getByText('account_takeover_admin', {exact: true})).toBeVisible();

    // Lab panel masks seeded credential refs, creates a lab from source
    // artifact, gates promotion on verified labs and proposes a real live plan.
    await expect(page.getByRole('heading', {name: EN.campaign.labTitle})).toBeVisible();
    await expect(page.locator('body')).not.toContainText(SEED_SENTINEL);
    await expect(page.getByText('[MASKED:lab_seed]').first()).toBeVisible();
    await expect(page.getByRole('button', {name: EN.campaign.createLab})).toBeDisabled();
    await page.getByPlaceholder(EN.campaign.sourceArtifactPlaceholder).fill('artifact-src-1');
    await expect(page.getByRole('button', {name: EN.campaign.createLab})).toBeEnabled();
    await page.getByRole('button', {name: EN.campaign.createLab}).click();
    const createLabReq = state.requests.find((r) => r.method === 'POST' && r.path === '/api/v1/campaigns/eng-1/labs');
    expect((createLabReq?.body as {source_artifact_id?: string})?.source_artifact_id).toBe('artifact-src-1');
    expect((createLabReq?.body as {kind?: string})?.kind).toBe('source_build');
    await expect(page.locator('main li', {hasText: 'lab-created-1'}).first()).toBeVisible();
    const labCards = page.locator('main li', {hasText: 'lab-ready'});
    const readyCard = labCards.filter({hasText: 'lab-ready'}).first();
    await expect(readyCard.getByRole('button', {name: EN.campaign.labPromoteLive})).toBeDisabled();
    await expect(readyCard.getByRole('button', {name: EN.campaign.labPromoteLive})).toHaveAttribute('title', EN.campaign.labPromoteRequiresVerified);
    const verifiedCard = page.locator('main li', {hasText: 'lab-verified'}).first();
    await expect(verifiedCard.getByRole('button', {name: EN.campaign.labPromoteLive})).toBeEnabled();
    await page.getByPlaceholder(EN.campaign.labPromoteOpsecPlaceholder).fill('single low-noise request, stop on unexpected state');
    await verifiedCard.getByRole('button', {name: EN.campaign.labPromoteLive}).click();
    const promoteReq = state.requests.find((r) => r.path === '/api/v1/campaigns/eng-1/labs/lab-verified/promote');
    expect((promoteReq?.body as {opsec_plan?: string})?.opsec_plan).toBe('single low-noise request, stop on unexpected state');
    await expect(page.getByText(EN.campaign.labPromoteQueued).first()).toBeVisible();
    await readyCard.getByRole('button', {name: EN.campaign.labReplay}).click();
    const replayReq = state.requests.find((r) => r.path === '/api/v1/campaigns/eng-1/labs/lab-ready/replay');
    expect(replayReq).toBeTruthy();

    // Trigger history shows lab/live phases and Telegram delivery state.
    await expect(page.getByRole('heading', {name: EN.campaign.triggersTitle})).toBeVisible();
    await expect(page.getByText('admin_visited_xss', {exact: true})).toBeVisible();
    await expect(page.getByText(EN.campaign.triggerNotifiedYes).first()).toBeVisible();
    await expect(page.getByText(EN.campaign.triggerNotifiedNo).first()).toBeVisible();

    // Skills viewer is read-only and expands skill content.
    await expect(page.getByRole('heading', {name: EN.campaign.skillsTitle})).toBeVisible();
    await expect(page.getByText('supervisor', {exact: true})).toBeVisible();
    await page.getByRole('button', {name: EN.campaign.skillsShowContent}).first().click();
    await expect(page.getByText('Never approves on behalf of the operator', {exact: false})).toBeVisible();
    await expect(page.getByRole('button', {name: /edit/i})).toHaveCount(0);

    // Evidence viewer reveals authorized target proof only on explicit click.
    await expect(page.getByTestId('evidence-viewer')).toBeVisible();
    await expect(page.getByTestId('evidenceReveal').first()).toBeVisible();
    await page.getByRole('button', {name: /Reveal raw/}).first().click();
    await expect(page.getByText('TARGET_PROOF_BROWSER_SENTINEL', {exact: false})).toBeVisible();
    await expect(page.locator('body')).not.toContainText(OPERATOR_SENTINEL);

    // Waiver requires >=10 chars and records incomplete state.
    const waiverInput = page.getByPlaceholder(EN.campaign.waiverReasonPlaceholder);
    await waiverInput.fill('short');
    await expect(page.getByRole('button', {name: EN.campaign.waiverSubmit})).toBeDisabled();
    await waiverInput.fill('owner accepts partial report due to time cap');
    await page.getByRole('button', {name: EN.campaign.waiverSubmit}).click();
    await expect
      .poll(() =>
        (state.requests.find((r) => r.path === '/api/v1/campaigns/eng-1/report-waiver')?.body as {reason?: string})
          ?.reason,
      )
      .toBe('owner accepts partial report due to time cap');
    await expect(page.getByText(EN.campaign.waiverIncomplete).first()).toBeVisible();

    // No secret ever reaches localStorage or the console.
    const storage = await page.evaluate(() => JSON.stringify(window.localStorage));
    expect(storage).not.toContain(SEED_SENTINEL);
    expect(storage).not.toContain(OPERATOR_SENTINEL);
    expect(errors).toEqual([]);
    await screenshot(page, 'campaign-en.png');

    // New Campaign chat creates a draft without contract/scope/policy form.
    await gotoOperator(page, '/en/campaigns/new');
    await expect(page.getByRole('heading', {name: EN.campaign.newCampaignTitle})).toBeVisible();
    await expect(page.locator('main')).not.toContainText(/contract_ref|authorized_by/i);
    // The new-campaign screen is now chat-first: one prompt creates the draft
    // (its first line becomes the campaign name) and opens the Supervisor chat.
    await page
      .getByPlaceholder(EN.campaign.chatPromptPlaceholder)
      .fill('New XenForo campaign\nOwner notes for the new campaign');
    await page.getByRole('button', {name: EN.campaign.createAndChat}).click();
    const createReq = state.requests.find((r) => r.method === 'POST' && r.path === '/api/v1/campaigns');
    expect((createReq?.body as {name?: string})?.name).toBe('New XenForo campaign');
    await expect(page.getByRole('heading', {name: EN.campaign.briefTitle})).toBeVisible();
    await expect(page.getByRole('heading', {name: EN.campaign.chatTitle}).first()).toBeVisible();
    expect(errors).toEqual([]);

    // Read-only skills viewer is also mounted in Settings -> Skills.
    await gotoOperator(page, '/en/settings/skills');
    await expect(page.getByRole('heading', {name: EN.campaign.skillsTitle})).toBeVisible();
    await expect(page.getByText('supervisor', {exact: true})).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('VI locale renders localized campaign labels and controls', async ({page}) => {
    const errors = trackErrors(page);
    const state = makeState('Kiểm thử XenForo');
    await installCampaignMock(page, state);
    await gotoOperator(page, '/vi/campaigns?engagement_id=eng-1');
    await expect(page.getByRole('heading', {level: 1, name: VI.campaign.title})).toBeVisible();
    await expect(page.getByRole('heading', {name: VI.campaign.briefTitle})).toBeVisible();
    // Open the "Chi tiết nâng cao" disclosure to reveal the deep panels.
    await page.locator('[data-testid="campaign-advanced-details"] > summary').click();
    await expect(page.getByRole('heading', {name: VI.campaign.coverageTitle})).toBeVisible();
    await expect(page.getByRole('heading', {name: VI.campaign.labTitle})).toBeVisible();
    await expect(page.getByPlaceholder(VI.campaign.labPromoteOpsecPlaceholder)).toBeVisible();
    await expect(page.getByRole('button', {name: VI.campaign.createLab})).toBeVisible();
    await expect(page.getByRole('heading', {name: VI.campaign.triggersTitle})).toBeVisible();
    await expect(page.getByRole('heading', {name: VI.campaign.skillsTitle})).toBeVisible();
    await expect(page.getByPlaceholder(VI.campaign.confirmationTextPlaceholder).first()).toBeVisible();
    await expect(page.locator('body')).not.toContainText(SEED_SENTINEL);
    expect(errors).toEqual([]);
    await screenshot(page, 'campaign-vi.png');
  });
});

import {test, expect, type Page, type Route} from '@playwright/test';
import {createServer, type Server} from 'node:http';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const OUT_DIR = resolve(process.cwd(), 'out');
const REQUIRED_PAGES = [
  'en/topology',
  'en/vault',
  'en/findings',
  'en/policy',
  'vi/topology',
  'vi/vault',
  'vi/findings',
  'vi/policy',
];
const EXPORT_READY = REQUIRED_PAGES.every((page) => existsSync(join(OUT_DIR, `${page}.html`)));

if (!EXPORT_READY) {
  console.log(
    'SKIP: static export pages (topology/vault/findings/policy EN/VI) not found; run npm run build before the V2 pages browser check.',
  );
}

const SCREENSHOT_DIR = ((process.env.PWNIX_V2_SCREENSHOT_DIR ?? process.env.RT_V2_SCREENSHOT_DIR) ?? '').trim();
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

const ENGAGEMENTS = [
  {
    id: 'eng-1',
    name: 'APT Lab Engagement',
    client: 'Internal Lab',
    contract_ref: 'LAB-001',
    authorized_by: 'Operator',
    valid_from: '2026-01-01T00:00:00Z',
    valid_to: '2027-01-01T00:00:00Z',
    status: 'active',
    notes: '',
    profile: 'apt_internal',
    environment: 'lab',
    created_at: NOW,
    updated_at: NOW,
  },
];

const TOPOLOGY = {
  segments: [
    {
      id: 'seg-1',
      engagement_id: 'eng-1',
      name: 'internal',
      zone: 'internal',
      cidr: '10.10.0.0/24',
      profile: 'l3',
      pivot_via_session_id: '',
      attributes_json: '{}',
      created_at: NOW,
      updated_at: NOW,
    },
  ],
  assets: [
    {
      id: 'asset-1',
      engagement_id: 'eng-1',
      kind: 'host',
      name: 'dc01',
      ip: '10.10.0.5',
      hostname: 'dc01.lab.rt',
      ports_services_json: '[]',
      tech_json: '["Windows"]',
      os: 'Windows Server 2022',
      segment_id: 'seg-1',
      status: 'observed',
      source: 'lab',
      first_seen: NOW,
      last_seen: NOW,
      attributes_json: '{"os":"windows"}',
      created_at: NOW,
      updated_at: NOW,
    },
    {
      id: 'asset-2',
      engagement_id: 'eng-1',
      kind: 'domain',
      name: 'files.lab.rt',
      ip: '',
      hostname: '',
      ports_services_json: '[]',
      tech_json: '[]',
      os: '',
      segment_id: 'seg-1',
      status: 'observed',
      source: '',
      first_seen: NOW,
      last_seen: NOW,
      attributes_json: '{}',
      created_at: NOW,
      updated_at: NOW,
    },
  ],
  services_by_asset: {
    'asset-1': [
      {
        id: 'svc-1',
        asset_id: 'asset-1',
        port: 445,
        protocol: 'tcp',
        banner: 'SMB',
        tech: 'Windows',
        tls_json: '{}',
        created_at: NOW,
        updated_at: NOW,
      },
    ],
    'asset-2': [],
  },
  edges: [
    {
      id: 'edge-1',
      engagement_id: 'eng-1',
      from_asset_id: 'asset-1',
      to_asset_id: 'asset-2',
      kind: 'reachable',
      evidence_ref: 'ev-1',
      created_at: NOW,
    },
  ],
};

const CREDENTIAL = {
  id: 'cred-1',
  engagement_id: 'eng-1',
  kind: 'password',
  principal: 'Administrator',
  domain: 'LAB',
  target: 'dc01',
  metadata_json: '{"note":"redacted"}',
  status: 'active',
  has_secret: true,
  secret_masked: '****',
  created_at: NOW,
  updated_at: NOW,
};

const LOOT = {
  id: 'loot-1',
  engagement_id: 'eng-1',
  kind: 'file',
  title: 'SAM dump',
  asset_id: 'asset-1',
  artifact_id: 'art-1',
  provenance_invocation_id: '',
  metadata_json: '{"path":"/tmp/SAM"}',
  secret_kind: 'ntlm_hash',
  has_secret: true,
  secret_masked: '****',
  created_at: NOW,
  updated_at: NOW,
};

const POLICY = {
  engagement_id: 'eng-1',
  campaign_rules: [{id: 'allow-recon', action_class: 'recon', decision: 'auto_allow'}],
  caps: {max_hosts: 50, max_actions: 500},
  step_up_classes: [
    'c2_listener',
    'credential_dump',
    'persistence',
    'destructive',
    'cloud_write',
    'l2_poisoning',
    'pivot_tunnel',
  ],
  allowed_capabilities: ['NET_RAW'],
  updated_at: NOW,
};

const RUN = {
  id: 'run-1',
  engagement_id: 'eng-1',
  goal: 'Enumerate lab AD',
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

const FINDING_HIGH = {
  id: 'find-1',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  node_id: 'node-1',
  title: 'Kerberoastable service account',
  severity: 'high',
  vuln_class: 'credential_access',
  status: 'verified',
  cwe_ids_json: '["CWE-522"]',
  cve_ids_json: '[]',
  attack_technique_ids_json: '["T1558.003"]',
  affected_asset_ids_json: '["asset-1"]',
  summary: 'SPN account has a crackable RC4 ticket.',
  impact: 'Domain account takeover.',
  remediation: 'Rotate password and remove SPN.',
  confidence: 0.95,
  provenance_agent: 'recon',
  provenance_node: 'node-1',
  verification_policy: 'research_repro',
  verification_record_json: '{}',
  metadata_json: '{}',
  created_at: NOW,
  updated_at: NOW,
};

const FINDING_LOW = {
  id: 'find-2',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  node_id: 'node-2',
  title: 'SMB signing not required',
  severity: 'low',
  vuln_class: 'misconfiguration',
  status: 'candidate',
  cwe_ids_json: '[]',
  cve_ids_json: '[]',
  attack_technique_ids_json: '[]',
  affected_asset_ids_json: '[]',
  summary: 'SMB signing is optional on dc01.',
  impact: '',
  remediation: 'Require SMB signing.',
  confidence: 0.6,
  provenance_agent: 'recon',
  provenance_node: 'node-2',
  verification_policy: 'standard',
  verification_record_json: '{}',
  metadata_json: '{}',
  created_at: NOW,
  updated_at: NOW,
};

const EVIDENCE = [
  {
    id: 'ev-1',
    engagement_id: 'eng-1',
    run_id: 'run-1',
    finding_id: 'find-1',
    kind: 'http_response',
    title: 'HTTP response evidence',
    artifact_id: 'ev-art-1',
    sha256: 'abc123',
    provenance_json: '{}',
    trust: 'derived',
    citation: 'https://example.test/writeup',
    created_at: NOW,
  },
];

const APPROVAL_A = {
  id: 'appr-1',
  approval_id: 'appr-1',
  approval_kind: 'session_action',
  engagement_id: 'eng-1',
  run_id: '',
  node_id: '',
  tool_invocation_id: '',
  session_id: 'sess-1',
  session_action_id: 'act-1',
  plan_node_ids_json: '[]',
  blast_radius_json: '{}',
  cleanup_plan_json: '{}',
  description: 'Run session action on lab host',
  risk: 'high',
  proposed_action_json: '{"op":"exec","command":["whoami"]}',
  required_classes: ['credential_dump', 'session_action'],
  invocation_hash: 'hash-approval-1-abcdefghijklmnopqrstuvwxyz',
  approval_hash: 'hash-approval-1-abcdefghijklmnopqrstuvwxyz',
  status: 'pending',
  reason: '',
  requested_at: NOW,
  expires_at: '2026-12-19T01:00:00Z',
  decided_at: '0001-01-01T00:00:00Z',
  consumed_at: '0001-01-01T00:00:00Z',
  consumed_ref: '',
};

const APPROVAL_B = {
  ...APPROVAL_A,
  id: 'appr-2',
  approval_id: 'appr-2',
  approval_kind: 'cloud_action',
  description: 'Create cloud snapshot',
  risk: 'medium',
  required_classes: ['cloud_write', 'cloud_action'],
  invocation_hash: 'hash-approval-2-abcdefghijklmnopqrstuvwxyz',
  approval_hash: 'hash-approval-2-abcdefghijklmnopqrstuvwxyz',
  session_id: '',
  session_action_id: '',
  proposed_action_json: '{"op":"snapshot"}',
};

const APPROVAL_CONSUMED = {
  ...APPROVAL_A,
  id: 'appr-3',
  approval_id: 'appr-3',
  approval_kind: 'batch',
  description: 'Batch cleanup approval',
  risk: 'low',
  required_classes: ['batch'],
  status: 'approved',
  reason: 'approved by operator',
  decided_at: '2026-12-19T00:05:00Z',
  consumed_at: '2026-12-19T00:06:00Z',
  consumed_ref: 'batch:eng-1:1',
  invocation_hash: 'hash-approval-3-abcdefghijklmnopqrstuvwxyz',
  approval_hash: 'hash-approval-3-abcdefghijklmnopqrstuvwxyz',
  session_id: '',
  session_action_id: '',
  proposed_action_json: '{"op":"cleanup"}',
};

const ENGAGEMENT_2 = {
  ...ENGAGEMENTS[0],
  id: 'eng-2',
  name: 'Second Engagement',
  contract_ref: 'LAB-002',
};
const ENGAGEMENTS_TWO = [...ENGAGEMENTS, ENGAGEMENT_2];

const RUN_2 = {
  ...RUN,
  id: 'run-2',
  engagement_id: 'eng-2',
  goal: 'Second engagement run',
};

const FINDING_ENG2 = {
  ...FINDING_HIGH,
  id: 'find-3',
  engagement_id: 'eng-2',
  run_id: 'run-2',
  title: 'Second engagement finding',
  summary: 'Only visible for engagement two.',
};

const APPROVAL_ENG2 = {
  ...APPROVAL_A,
  id: 'appr-eng2',
  approval_id: 'appr-eng2',
  engagement_id: 'eng-2',
  description: 'Second engagement approval',
  invocation_hash: 'hash-approval-eng2-abcdefghijklmnopqrstuvwxyz',
  approval_hash: 'hash-approval-eng2-abcdefghijklmnopqrstuvwxyz',
  session_id: 'sess-2',
  session_action_id: 'act-2',
};

type MockOptions = {
  engagements?: unknown[];
  approvals?: Record<string, unknown>[];
  runs?: unknown[];
  findingsByRun?: Record<string, unknown[]>;
};

type MockState = {
  credentials: Record<string, unknown>[];
  loot: Record<string, unknown>[];
  approvals: Record<string, unknown>[];
  policy: Record<string, unknown>;
  topology: Record<string, unknown>;
  requests: Array<{method: string; path: string; body: Record<string, unknown> | null}>;
  decisions: Array<{id: string; action: string}>;
};

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function requestBody(route: Route): Record<string, unknown> | null {
  try {
    const parsed = route.request().postDataJSON();
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

async function fulfillJson(route: Route, status: number, body: unknown) {
  await route.fulfill({
    status,
    contentType: 'application/json',
    headers: {'Cache-Control': 'no-store'},
    body: JSON.stringify(body),
  });
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return {promise, resolve};
}

async function mockApi(page: Page, options: MockOptions = {}): Promise<MockState> {
  const engagements = options.engagements ?? ENGAGEMENTS;
  const state: MockState = {
    credentials: [clone(CREDENTIAL)],
    loot: [clone(LOOT)],
    approvals: options.approvals
      ? clone(options.approvals)
      : [clone(APPROVAL_A), clone(APPROVAL_B), clone(APPROVAL_CONSUMED)],
    policy: clone(POLICY),
    topology: clone(TOPOLOGY),
    requests: [],
    decisions: [],
  };

  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const method = request.method();
    const url = new URL(request.url());
    if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
      // Keep the session seeded by this test, including the disconnected case.
      return route.fulfill({status: 204});
    }
    const path = url.pathname;
    const body = method === 'GET' || method === 'DELETE' ? null : requestBody(route);
    state.requests.push({method, path: `${path}${url.search}`, body});

    if (method === 'GET' && path === '/api/v1/engagements') {
      await fulfillJson(route, 200, {data: engagements});
      return;
    }
    if (method === 'GET' && path === '/api/v1/engagements/eng-1/topology') {
      await fulfillJson(route, 200, state.topology);
      return;
    }
    if (method === 'GET' && path === '/api/v1/engagements/eng-1/assets') {
      await fulfillJson(route, 200, {data: state.topology.assets});
      return;
    }
    if (method === 'POST' && path === '/api/v1/engagements/eng-1/segments') {
      const payload = body ?? {};
      const segment = {
        id: `seg-new-${Date.now()}`,
        engagement_id: 'eng-1',
        name: payload.name,
        zone: payload.zone,
        cidr: payload.cidr,
        profile: payload.profile,
        pivot_via_session_id: payload.pivot_via_session_id ?? '',
        attributes_json: JSON.stringify(payload.attributes_json ?? {}),
        created_at: NOW,
        updated_at: NOW,
      };
      (state.topology.segments as Record<string, unknown>[]).push(segment);
      await fulfillJson(route, 201, segment);
      return;
    }
    if (method === 'POST' && path === '/api/v1/engagements/eng-1/assets') {
      const payload = body ?? {};
      if (payload.name === 'over-cap') {
        await fulfillJson(route, 409, {
          error: 'cap_reached',
          metric: 'hosts',
          limit: 50,
          value: 51,
          engagement_id: 'eng-1',
          run_id: '',
        });
        return;
      }
      const asset = {
        id: `asset-new-${Date.now()}`,
        engagement_id: 'eng-1',
        kind: payload.kind,
        name: payload.name,
        ip: payload.ip ?? '',
        hostname: payload.hostname ?? '',
        ports_services_json: JSON.stringify(payload.ports_services_json ?? []),
        tech_json: JSON.stringify(payload.tech_json ?? []),
        os: payload.os ?? '',
        segment_id: payload.segment_id ?? '',
        status: payload.status ?? 'observed',
        source: payload.source ?? '',
        first_seen: NOW,
        last_seen: NOW,
        attributes_json: JSON.stringify(payload.attributes_json ?? {}),
        created_at: NOW,
        updated_at: NOW,
      };
      (state.topology.assets as Record<string, unknown>[]).push(asset);
      await fulfillJson(route, 201, asset);
      return;
    }
    if (method === 'GET' && path === '/api/v1/engagements/eng-1/credentials') {
      await fulfillJson(route, 200, {data: state.credentials});
      return;
    }
    if (method === 'POST' && path === '/api/v1/engagements/eng-1/credentials') {
      const payload = body ?? {};
      if (payload.principal === 'stepup') {
        await fulfillJson(route, 409, {
          error: 'step_up_required',
          approval_id: 'appr-step-1',
          approval_hash: 'hash-step-1-abcdefghijklmnopqrstuvwxyz',
          approval_kind: 'session_action',
          required_classes: ['credential_dump', 'session_action'],
          reason: 'step-up required for credential storage',
        });
        return;
      }
      if (payload.principal === 'cap') {
        await fulfillJson(route, 409, {
          error: 'cap_reached',
          metric: 'accounts',
          limit: 1,
          value: 2,
          engagement_id: 'eng-1',
          run_id: '',
        });
        return;
      }
      const credential = {
        id: `cred-new-${Date.now()}`,
        engagement_id: 'eng-1',
        kind: payload.kind,
        principal: payload.principal,
        domain: payload.domain ?? '',
        target: payload.target ?? '',
        metadata_json: JSON.stringify(payload.metadata_json ?? {}),
        status: 'active',
        has_secret: true,
        secret_masked: '****',
        created_at: NOW,
        updated_at: NOW,
      };
      state.credentials.push(credential);
      await fulfillJson(route, 201, credential);
      return;
    }
    const revokeMatch = path.match(/^\/api\/v1\/credentials\/([^/]+)\/revoke$/);
    if (method === 'POST' && revokeMatch) {
      const id = decodeURIComponent(revokeMatch[1]);
      const target = state.credentials.find((item) => item.id === id);
      if (!target) {
        await fulfillJson(route, 404, {error: {code: 'not_found', message: 'credential not found'}});
        return;
      }
      target.status = 'revoked';
      await fulfillJson(route, 200, {
        id,
        credential_id: id,
        engagement_id: 'eng-1',
        status: 'revoked',
      });
      return;
    }
    if (method === 'GET' && path === '/api/v1/loot') {
      await fulfillJson(route, 200, {data: state.loot});
      return;
    }
    if (method === 'POST' && path === '/api/v1/loot') {
      const payload = body ?? {};
      const secret = typeof payload.secret === 'string' ? payload.secret : '';
      const item = {
        id: `loot-new-${Date.now()}`,
        engagement_id: 'eng-1',
        kind: payload.kind,
        title: payload.title,
        asset_id: payload.asset_id ?? '',
        artifact_id: payload.artifact_id ?? '',
        provenance_invocation_id: '',
        metadata_json: JSON.stringify(payload.metadata_json ?? {}),
        secret_kind: secret ? (payload.secret_kind ?? '') : '',
        has_secret: secret !== '',
        secret_masked: secret ? '****' : '',
        created_at: NOW,
        updated_at: NOW,
      };
      state.loot.push(item);
      await fulfillJson(route, 201, item);
      return;
    }
    const lootUpdateMatch = path.match(/^\/api\/v1\/loot\/([^/]+)$/);
    if (method === 'PUT' && lootUpdateMatch) {
      const id = decodeURIComponent(lootUpdateMatch[1]);
      const item = state.loot.find((entry) => entry.id === id);
      if (!item) {
        await fulfillJson(route, 404, {error: {code: 'not_found', message: 'loot item not found'}});
        return;
      }
      const payload = body ?? {};
      if (typeof payload.title === 'string') item.title = payload.title;
      if (payload.metadata_json !== undefined) {
        item.metadata_json = JSON.stringify(payload.metadata_json);
      }
      if (Object.prototype.hasOwnProperty.call(payload, 'secret')) {
        const secret = typeof payload.secret === 'string' ? payload.secret : '';
        if (secret === '') {
          item.has_secret = false;
          item.secret_masked = '';
          item.secret_kind = '';
        } else {
          item.has_secret = true;
          item.secret_masked = '****';
          item.secret_kind = payload.secret_kind ?? item.secret_kind;
        }
      } else if (typeof payload.secret_kind === 'string') {
        item.secret_kind = payload.secret_kind;
      }
      item.updated_at = NOW;
      await fulfillJson(route, 200, item);
      return;
    }
    const policyMatch = path.match(/^\/api\/v1\/engagements\/([^/]+)\/policy\/campaign$/);
    if (method === 'GET' && policyMatch) {
      const engagementId = decodeURIComponent(policyMatch[1]);
      await fulfillJson(route, 200, {...state.policy, engagement_id: engagementId});
      return;
    }
    if (method === 'PUT' && policyMatch) {
      const engagementId = decodeURIComponent(policyMatch[1]);
      const payload = body ?? {};
      state.policy = {
        ...state.policy,
        engagement_id: engagementId,
        campaign_rules: payload.campaign_rules,
        caps: payload.caps,
        step_up_classes: payload.step_up_classes,
        allowed_capabilities: payload.allowed_capabilities,
        updated_at: NOW,
      };
      await fulfillJson(route, 200, state.policy);
      return;
    }
    if (method === 'GET' && path === '/api/v1/runs') {
      const engagementId = url.searchParams.get('engagement_id');
      const runs = options.runs ?? [RUN];
      const filtered = engagementId
        ? runs.filter(
            (run) => (run as Record<string, unknown>).engagement_id === engagementId,
          )
        : runs;
      await fulfillJson(route, 200, {data: filtered});
      return;
    }
    const runFindingsMatch = path.match(/^\/api\/v1\/runs\/([^/]+)\/findings$/);
    if (method === 'GET' && runFindingsMatch) {
      const runId = decodeURIComponent(runFindingsMatch[1]);
      const findingsByRun = options.findingsByRun ?? {
        'run-1': [FINDING_HIGH, FINDING_LOW],
      };
      await fulfillJson(route, 200, {data: findingsByRun[runId] ?? []});
      return;
    }
    const evidenceMatch = path.match(/^\/api\/v1\/findings\/([^/]+)\/evidence$/);
    if (method === 'GET' && evidenceMatch) {
      const id = decodeURIComponent(evidenceMatch[1]);
      await fulfillJson(route, 200, {data: id === 'find-1' ? EVIDENCE : []});
      return;
    }
    if (method === 'GET' && path === '/api/v1/approvals') {
      const status = url.searchParams.get('status');
      const engagementId = url.searchParams.get('engagement_id');
      const items = state.approvals.filter((item) => {
        if (status && status !== 'all' && item.status !== status) return false;
        if (engagementId && item.engagement_id !== engagementId) return false;
        return true;
      });
      await fulfillJson(route, 200, {data: items});
      return;
    }
    const decideMatch = path.match(/^\/api\/v1\/approvals\/([^/]+)\/(approve|deny)$/);
    if (method === 'POST' && decideMatch) {
      const id = decodeURIComponent(decideMatch[1]);
      const action = decideMatch[2];
      const target = state.approvals.find((item) => item.id === id);
      if (!target) {
        await fulfillJson(route, 404, {error: {code: 'not_found', message: 'approval not found'}});
        return;
      }
      target.status = action === 'approve' ? 'approved' : 'denied';
      target.decided_at = NOW;
      target.reason = body && typeof body.reason === 'string' ? body.reason : '';
      state.decisions.push({id, action});
      await fulfillJson(route, 200, target);
      return;
    }

    await fulfillJson(route, 404, {
      error: {code: 'not_found', message: `unmocked ${method} ${path}`},
    });
  });

  return state;
}

test.describe('V2 U1 pages browser check', () => {
  test.skip(
    !EXPORT_READY,
    'static export pages not found; build the web app before running the V2 pages browser check',
  );

  test.beforeAll(async () => {
    if (!EXPORT_READY) return;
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

  async function gotoPath(page: Page, path: string) {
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

  test('English topology lists topology, creates segment/asset and shows cap/validation errors', async ({page}) => {
    const errors = trackErrors(page, [/Failed to load resource: the server responded with a status of 409/]);
    const state = await mockApi(page);
    await gotoPath(page, '/en/topology?engagement_id=eng-1');

    await expect(page.getByRole('heading', {name: 'Topology & assets'})).toBeVisible();
    await expect(page.getByTestId('topology-segments')).toContainText('internal');
    await expect(page.getByTestId('topology-segments')).toContainText('10.10.0.0/24');
    await expect(page.getByTestId('topology-assets')).toContainText('dc01');
    await expect(page.getByTestId('topology-assets')).toContainText('10.10.0.5');
    await expect(page.getByTestId('topology-services')).toContainText('445');
    await expect(page.getByTestId('topology-services')).toContainText('SMB');
    await expect(page.getByTestId('topology-edges')).toContainText('dc01');
    await expect(page.getByTestId('topology-edges')).toContainText('files.lab.rt');
    await expect(page.getByTestId('topology-edges')).toContainText('Reachable');

    // Client validation is localized.
    await page.locator('#segment-name').fill('bad-segment');
    await page.locator('#segment-cidr').fill('not-a-cidr');
    await page.getByTestId('segment-form').getByRole('button', {name: 'Create segment'}).click();
    await expect(page.getByTestId('segment-form')).toContainText(
      'Enter a valid CIDR, for example 10.0.0.0/24.',
    );

    await page.locator('#segment-name').fill('dmz');
    await page.locator('#segment-zone').selectOption('dmz');
    await page.locator('#segment-cidr').fill('10.20.0.0/24');
    await page.locator('#segment-profile').selectOption('l3');
    await page.getByTestId('segment-form').getByRole('button', {name: 'Create segment'}).click();
    await expect(page.getByTestId('topology-segments')).toContainText('dmz');
    await expect(page.getByTestId('topology-segments')).toContainText('10.20.0.0/24');
    const segmentReq = state.requests.find(
      (item) => item.method === 'POST' && item.path === '/api/v1/engagements/eng-1/segments',
    );
    expect(segmentReq?.body).toMatchObject({
      name: 'dmz',
      zone: 'dmz',
      cidr: '10.20.0.0/24',
      profile: 'l3',
    });

    await page.locator('#asset-name').fill('web01');
    await page.locator('#asset-ip').fill('10.10.0.7');
    await page.locator('#asset-segment').selectOption('seg-1');
    await page.locator('#asset-os').fill('Linux');
    await page.getByTestId('asset-form').getByRole('button', {name: 'Create asset'}).click();
    await expect(page.getByTestId('topology-assets')).toContainText('web01');
    const assetReq = state.requests.find(
      (item) => item.method === 'POST' && item.path === '/api/v1/engagements/eng-1/assets',
    );
    expect(assetReq?.body).toMatchObject({
      kind: 'host',
      name: 'web01',
      ip: '10.10.0.7',
      segment_id: 'seg-1',
      os: 'Linux',
    });

    await page.locator('#asset-name').fill('over-cap');
    await page.getByTestId('asset-form').getByRole('button', {name: 'Create asset'}).click();
    await expect(page.getByTestId('topology-cap-reached')).toContainText('hosts');
    await expect(page.getByTestId('topology-cap-reached')).toContainText('50');
    await expect(page.getByTestId('topology-assets')).not.toContainText('over-cap');

    expect(errors).toEqual([]);
    await captureScreenshot(page, 'topology-en.png');
  });

  test('English vault/loot masks write-only secrets, clears inputs and handles 409 step-up/cap', async ({page}) => {
    const errors = trackErrors(page, [/Failed to load resource: the server responded with a status of 409/]);
    const state = await mockApi(page);
    await gotoPath(page, '/en/vault?engagement_id=eng-1');

    await expect(page.getByRole('heading', {name: 'Credential vault & loot'})).toBeVisible();
    await expect(page.getByTestId('vault-credentials')).toContainText('Administrator');
    await expect(page.getByTestId('credential-secret-masked').first()).toHaveText('****');
    await expect(page.getByTestId('vault-loot')).toContainText('SAM dump');
    await expect(page.getByTestId('loot-secret-masked').first()).toHaveText('****');

    // Create credential: plaintext is sent once, cleared from input, never rendered.
    await page.locator('#credential-principal').fill('svc_sql');
    await page.locator('#credential-domain').fill('LAB');
    await page.locator('#credential-target').fill('sql01');
    await page.getByTestId('credential-secret-input').fill('SuperSecret!456');
    await page.getByTestId('credential-form').getByRole('button', {name: 'Add credential'}).click();
    await expect(page.getByTestId('vault-credentials')).toContainText('svc_sql');
    await expect(page.getByTestId('credential-secret-input')).toHaveValue('');
    await expect(page.locator('body')).not.toContainText('SuperSecret!456');
    const credentialReq = state.requests.find(
      (item) => item.method === 'POST' && item.path === '/api/v1/engagements/eng-1/credentials',
    );
    expect(credentialReq?.body).toMatchObject({
      kind: 'password',
      principal: 'svc_sql',
      secret: 'SuperSecret!456',
    });
    expect(await page.evaluate(() => JSON.stringify(window.localStorage))).not.toContain('SuperSecret!456');

    // 409 step_up_required shows server-created approval details + link to approvals.
    await page.locator('#credential-principal').fill('stepup');
    await page.getByTestId('credential-secret-input').fill('StepSecret!789');
    await page.getByTestId('credential-form').getByRole('button', {name: 'Add credential'}).click();
    await expect(page.getByTestId('step-up-required')).toBeVisible();
    await expect(page.getByTestId('step-up-approval-id')).toHaveText('appr-step-1');
    await expect(page.getByTestId('step-up-approval-hash')).toHaveText(
      'hash-step-1-abcdefghijklmnopqrstuvwxyz',
    );
    await expect(page.getByTestId('step-up-required-classes')).toContainText('credential_dump');
    await expect(page.getByTestId('step-up-required-classes')).toContainText('session_action');
    await expect(page.getByTestId('step-up-approvals-link')).toHaveAttribute(
      'href',
      /\/en\/approvals\?engagement_id=eng-1/,
    );

    // 409 cap_reached shows localized metric/limit.
    await page.locator('#credential-principal').fill('cap');
    await page.getByTestId('credential-secret-input').fill('CapSecret!111');
    await page.getByTestId('credential-form').getByRole('button', {name: 'Add credential'}).click();
    await expect(page.getByTestId('cap-reached')).toContainText('accounts');
    await expect(page.getByTestId('cap-reached')).toContainText('1');

    // Create loot with secret: response/list stays masked, input clears.
    await page.locator('#loot-kind').fill('file');
    await page.locator('#loot-name').fill('secrets.txt');
    await page.locator('#loot-secret-kind').fill('password');
    await page.getByTestId('loot-secret-input').fill('LootSecret!321');
    await page.getByTestId('loot-form').getByRole('button', {name: 'Add loot'}).click();
    await expect(page.getByTestId('vault-loot')).toContainText('secrets.txt');
    await expect(page.getByTestId('loot-secret-input')).toHaveValue('');
    await expect(page.locator('body')).not.toContainText('LootSecret!321');
    const lootReq = state.requests.find(
      (item) => item.method === 'POST' && item.path === '/api/v1/loot',
    );
    expect(lootReq?.body).toMatchObject({
      engagement_id: 'eng-1',
      kind: 'file',
      title: 'secrets.txt',
      secret: 'LootSecret!321',
      secret_kind: 'password',
    });
    expect(await page.evaluate(() => JSON.stringify(window.localStorage))).not.toContain('LootSecret!321');

    // Edit loot secret replacement stays masked.
    const samRow = page.locator('tr', {hasText: 'SAM dump'});
    await samRow.getByRole('button', {name: 'Edit'}).click();
    await expect(page.getByTestId('loot-edit-form')).toBeVisible();
    await page.locator('#loot-edit-title').fill('SAM dump updated');
    await page.getByTestId('loot-edit-secret-input').fill('NewLootSecret!654');
    await page.getByTestId('loot-edit-form').getByRole('button', {name: 'Save changes'}).click();
    await expect(page.getByTestId('vault-loot')).toContainText('SAM dump updated');
    await expect(page.locator('body')).not.toContainText('NewLootSecret!654');
    const updateReq = state.requests.find(
      (item) => item.method === 'PUT' && item.path.startsWith('/api/v1/loot/loot-1'),
    );
    expect(updateReq?.body).toMatchObject({
      engagement_id: 'eng-1',
      title: 'SAM dump updated',
      secret: 'NewLootSecret!654',
      secret_kind: 'ntlm_hash',
    });

    // Clear stored secret semantics: empty secret clears has_secret in response.
    const newRow = page.locator('tr', {hasText: 'secrets.txt'});
    await newRow.getByRole('button', {name: 'Edit'}).click();
    await page.getByTestId('loot-clear-secret').check();
    await page.getByTestId('loot-edit-form').getByRole('button', {name: 'Save changes'}).click();
    await expect(page.getByTestId('loot-edit-form')).toHaveCount(0);
    const clearedRow = page.locator('tr', {hasText: 'secrets.txt'});
    await expect(clearedRow.getByTestId('loot-secret-masked')).toHaveText('—');
    const clearReq = state.requests
      .filter((item) => item.method === 'PUT' && item.path.startsWith('/api/v1/loot/'))
      .at(-1);
    expect(clearReq?.body).toMatchObject({engagement_id: 'eng-1', secret: '', secret_kind: ''});

    // Revoke credential.
    const adminRow = page.locator('tr', {hasText: 'Administrator'});
    await adminRow.getByRole('button', {name: 'Revoke'}).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await page.getByRole('dialog').getByRole('button', {name: 'Revoke'}).click();
    await expect(page.locator('tr', {hasText: 'Administrator'})).toContainText('Revoked');

    expect(errors).toEqual([]);
    await captureScreenshot(page, 'vault-en.png');
  });

  test('English findings filters by query params, loads evidence counts and detail', async ({page}) => {
    const errors = trackErrors(page);
    await mockApi(page);
    await gotoPath(page, '/en/findings?engagement_id=eng-1');

    await expect(page.getByRole('heading', {name: 'Findings'})).toBeVisible();
    await expect(page.getByTestId('finding-card')).toHaveCount(2);
    await expect(page.getByTestId('findings-list')).toContainText('Kerberoastable service account');
    await expect(page.getByTestId('findings-list')).toContainText('SMB signing not required');
    await expect(page.getByTestId('findings-list')).toContainText('1 evidence items');
    await expect(page.getByTestId('findings-list')).toContainText('0 evidence items');

    // Evidence detail and link.
    const highCard = page.locator('[data-finding-id="find-1"]');
    await highCard.getByTestId('finding-evidence-button').click();
    await expect(highCard.getByTestId('finding-detail')).toBeVisible();
    await expect(highCard.getByTestId('finding-detail')).toContainText('HTTP response evidence');
    await expect(highCard.getByTestId('finding-detail')).toContainText('ev-art-1');
    await expect(highCard.getByTestId('finding-detail')).toContainText('https://example.test/writeup');
    await expect(page).toHaveURL(/finding_id=find-1/);

    // Severity quick-chips sync to query params; deeper filters live under the
    // "More filters" disclosure.
    await page.getByTestId('findings-severity-chips').getByRole('button', {name: 'High'}).click();
    await expect(page.getByTestId('finding-card')).toHaveCount(1);
    await expect(page).toHaveURL(/severity=high/);
    await page.getByText('More filters').click();
    await page.getByTestId('findings-status-filter').selectOption('verified');
    await expect(page.getByTestId('finding-card')).toHaveCount(1);
    await page.getByTestId('findings-status-filter').selectOption('rejected');
    await expect(page.getByTestId('finding-card')).toHaveCount(0);
    await expect(page.getByTestId('findings-list')).toContainText('No findings match the current filters.');
    await page.getByRole('button', {name: 'Reset filters'}).click();
    await expect(page.getByTestId('finding-card')).toHaveCount(2);
    await expect(page).not.toHaveURL(/severity=/);
    await page.getByTestId('findings-policy-filter').selectOption('research_repro');
    await expect(page.getByTestId('finding-card')).toHaveCount(1);
    await expect(page).toHaveURL(/verification_policy=research_repro/);
    await page.getByRole('button', {name: 'Reset filters'}).click();

    // Run selector filters to one run (same mocked findings) and syncs run_id.
    await page.getByTestId('findings-run-select').selectOption('run-1');
    await expect(page).toHaveURL(/run_id=run-1/);
    await expect(page.getByTestId('finding-card')).toHaveCount(2);

    expect(errors).toEqual([]);
    await captureScreenshot(page, 'findings-en.png');
  });

  test('English policy edits campaign policy and approvals tab approves/denies with refresh', async ({page}) => {
    const errors = trackErrors(page);
    const state = await mockApi(page);
    await gotoPath(page, '/en/policy?engagement_id=eng-1');

    await expect(page.getByRole('heading', {name: 'Policy v2 & approvals'})).toBeVisible();
    await expect(page.getByTestId('policy-campaign-rules')).toHaveValue(/allow-recon/);
    await expect(page.getByTestId('policy-caps')).toHaveValue(/"max_hosts": 50/);
    await expect(page.getByTestId('policy-step-up-classes')).toHaveValue(/c2_listener/);
    await expect(page.getByTestId('policy-capability-NET_RAW')).toBeChecked();
    await expect(page.getByTestId('policy-capability-NET_ADMIN')).not.toBeChecked();

    await page.getByTestId('policy-capability-NET_ADMIN').check();
    await page.getByTestId('policy-caps').fill('{"max_hosts": 25, "max_actions": 500}');
    await page.getByTestId('policy-save').click();
    await expect(page.getByText('Campaign policy saved')).toBeVisible();
    const putPolicy = state.requests.find(
      (item) => item.method === 'PUT' && item.path === '/api/v1/engagements/eng-1/policy/campaign',
    );
    expect(putPolicy?.body).toMatchObject({
      caps: {max_hosts: 25, max_actions: 500},
      allowed_capabilities: ['NET_RAW', 'NET_ADMIN'],
    });
    expect(Array.isArray(putPolicy?.body?.campaign_rules)).toBe(true);
    expect(Array.isArray(putPolicy?.body?.step_up_classes)).toBe(true);

    const putCountBefore = state.requests.filter(
      (item) => item.method === 'PUT' && item.path === '/api/v1/engagements/eng-1/policy/campaign',
    ).length;
    await page.getByTestId('policy-campaign-rules').fill('[not valid json');
    await page.getByTestId('policy-save').click();
    await expect(page.getByTestId('policy-error')).toContainText(
      'Campaign rules must be valid JSON.',
    );
    const putCountAfter = state.requests.filter(
      (item) => item.method === 'PUT' && item.path === '/api/v1/engagements/eng-1/policy/campaign',
    ).length;
    expect(putCountAfter).toBe(putCountBefore);
    await page.getByTestId('policy-campaign-rules').fill('[]');

    // Switch to approvals tab.
    await page.getByTestId('policy-tabs').getByRole('tab', {name: 'Approvals'}).click();
    await expect(page).toHaveURL(/tab=approvals/);
    await expect(page.getByText('Run session action on lab host')).toBeVisible();
    await expect(page.getByText('Create cloud snapshot')).toBeVisible();

    // Select approval A and inspect Task 14 fields.
    await page.getByRole('button', {name: /Run session action on lab host/}).click();
    await expect(page.getByTestId('approval-detail-id')).toHaveText('appr-1');
    await expect(page.getByTestId('approval-detail-kind')).toHaveText('Session action');
    await expect(page.getByTestId('approval-detail-required-classes')).toContainText('credential_dump');
    await expect(page.getByTestId('approval-detail-session')).toHaveText('sess-1');
    await expect(page.getByTestId('approval-detail-session-action')).toHaveText('act-1');
    await expect(page.getByTestId('approval-detail-hash')).toHaveAttribute(
      'title',
      'hash-approval-1-abcdefghijklmnopqrstuvwxyz',
    );
    await expect(page.getByTestId('approval-detail-hash')).toContainText('hash-approval-1-abcdefg');
    await expect(page.getByTestId('approval-detail-consumed-at')).toHaveText('Not consumed');

    // Approve A.
    await page.getByTestId('approval-approve').click();
    const dialogApprove = page.getByRole('dialog');
    await expect(dialogApprove).toBeVisible();
    await dialogApprove.getByRole('button', {name: 'Approve'}).click();
    await expect(dialogApprove).toHaveCount(0);
    await expect(page.getByText('Run session action on lab host')).toHaveCount(0);
    expect(state.decisions).toContainEqual({id: 'appr-1', action: 'approve'});
    expect(state.approvals.find((item) => item.id === 'appr-1')?.status).toBe('approved');

    // Deny B.
    await page.getByRole('button', {name: /Create cloud snapshot/}).click();
    await page.getByTestId('approval-deny').click();
    const dialogDeny = page.getByRole('dialog');
    await expect(dialogDeny).toBeVisible();
    await dialogDeny.getByRole('button', {name: 'Deny'}).click();
    await expect(dialogDeny).toHaveCount(0);
    await expect(page.getByText('Create cloud snapshot')).toHaveCount(0);
    expect(state.decisions).toContainEqual({id: 'appr-2', action: 'deny'});
    expect(state.approvals.find((item) => item.id === 'appr-2')?.status).toBe('denied');

    // Approved tab shows both the newly approved item and consumed approval fields.
    await page.getByRole('tab', {name: /Approved/}).click();
    await expect(page.getByText('Run session action on lab host')).toBeVisible();
    await expect(page.getByText('Batch cleanup approval')).toBeVisible();
    await page.getByRole('button', {name: /Batch cleanup approval/}).click();
    await expect(page.getByTestId('approval-detail-consumed-ref')).toHaveText('batch:eng-1:1');
    await expect(page.getByTestId('approval-detail-consumed-at')).not.toHaveText('Not consumed');
    await expect(page.getByTestId('approval-detail-kind')).toHaveText('Batch');

    expect(errors).toEqual([]);
    await captureScreenshot(page, 'policy-approvals-en.png');
  });

  test('Vietnamese pages render localized headings, masked secrets and content', async ({page}) => {
    const errors = trackErrors(page);
    await mockApi(page);

    await gotoPath(page, '/vi/topology?engagement_id=eng-1');
    await expect(page.getByRole('heading', {name: 'Sơ đồ mạng & tài sản'})).toBeVisible();
    await expect(page.getByTestId('topology-assets')).toContainText('dc01');
    await captureScreenshot(page, 'topology-vi.png');

    await gotoPath(page, '/vi/vault?engagement_id=eng-1');
    await expect(page.getByRole('heading', {name: 'Kho bí mật & chiến lợi phẩm'})).toBeVisible();
    await expect(page.getByTestId('vault-credentials')).toContainText('Administrator');
    await expect(page.getByTestId('credential-secret-masked').first()).toHaveText('****');
    await expect(page.locator('body')).not.toContainText('SuperSecret!456');
    await captureScreenshot(page, 'vault-vi.png');

    await gotoPath(page, '/vi/findings?engagement_id=eng-1');
    await expect(page.getByRole('heading', {name: 'Phát hiện'})).toBeVisible();
    await expect(page.getByTestId('finding-card')).toHaveCount(2);
    await expect(page.getByTestId('findings-list')).toContainText('Kerberoastable service account');
    await captureScreenshot(page, 'findings-vi.png');

    await gotoPath(page, '/vi/policy?engagement_id=eng-1');
    await expect(page.getByRole('heading', {name: 'Chính sách v2 & phê duyệt'})).toBeVisible();
    await expect(page.getByTestId('policy-form')).toBeVisible();
    await page.getByTestId('policy-tabs').getByRole('tab', {name: 'Phê duyệt'}).click();
    await expect(page.getByText('Run session action on lab host')).toBeVisible();
    await captureScreenshot(page, 'policy-vi.png');

    expect(errors).toEqual([]);
  });

  test('English pages render empty states without engagements', async ({page}) => {
    const errors = trackErrors(page);
    await mockApi(page, {engagements: []});

    for (const [path, heading] of [
      ['/en/topology', 'Topology & assets'],
      ['/en/vault', 'Credential vault & loot'],
      ['/en/findings', 'Findings'],
      ['/en/policy', 'Policy v2 & approvals'],
    ]) {
      await gotoPath(page, path);
      await expect(page.getByRole('heading', {name: heading})).toBeVisible();
      await expect(page.getByText('No engagements yet')).toBeVisible();
    }

    expect(errors).toEqual([]);
  });

  test('Policy approvals reset on engagement switch and never submit stale approvals', async ({page}) => {
    const errors = trackErrors(page, [
      /Failed to load resource: the server responded with a status of 500/,
    ]);
    const state = await mockApi(page, {
      engagements: ENGAGEMENTS_TWO,
      approvals: [clone(APPROVAL_A), clone(APPROVAL_ENG2)],
    });
    const gate = deferred();
    let gateResolved = false;
    let failEngagement = '';

    await page.route(/\/api\/v1\/approvals(?:\?.*)?$/, async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'GET') {
        const engagementId = url.searchParams.get('engagement_id');
        if (engagementId && engagementId === failEngagement) {
          await fulfillJson(route, 500, {
            error: {code: 'internal_error', message: 'approvals unavailable'},
          });
          return;
        }
        if (engagementId === 'eng-2' && !gateResolved) {
          await gate.promise;
        }
      }
      await route.fallback();
    });

    await gotoPath(page, '/en/policy?engagement_id=eng-1&tab=approvals');
    await expect(page.getByRole('heading', {name: 'Policy v2 & approvals'})).toBeVisible();
    await expect(page.getByText('Run session action on lab host')).toBeVisible();
    await page.getByRole('button', {name: /Run session action on lab host/}).click();
    await expect(page.getByTestId('approval-detail-id')).toHaveText('appr-1');

    // Open confirm dialog, then switch engagements while eng-2 fetch is pending.
    await page.getByTestId('approval-approve').click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await page.getByTestId('policy-engagement-select').evaluate((element) => {
      const select = element as HTMLSelectElement;
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
      setter?.call(select, 'eng-2');
      select.dispatchEvent(new Event('change', {bubbles: true}));
    });

    await expect(page.getByTestId('approval-detail-id')).toHaveCount(0);
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page.getByText('Run session action on lab host')).toHaveCount(0);
    await expect(page.getByTestId('approval-approve')).toHaveCount(0);
    expect(state.decisions).toEqual([]);

    gateResolved = true;
    gate.resolve();
    await expect(page.getByText('Second engagement approval')).toBeVisible();
    await expect(page.getByText('Run session action on lab host')).toHaveCount(0);

    // Selecting the new approval then switching to an engagement whose fetch
    // fails must show the error state instead of the stale approval list.
    await page.getByRole('button', {name: /Second engagement approval/}).click();
    await expect(page.getByTestId('approval-detail-id')).toHaveText('appr-eng2');
    failEngagement = 'eng-1';
    await page.getByTestId('policy-engagement-select').selectOption('eng-1');
    await expect(page.getByText('Could not load approvals')).toBeVisible();
    await expect(page.getByText('Second engagement approval')).toHaveCount(0);
    await expect(page.getByTestId('approval-detail-id')).toHaveCount(0);
    await expect(page.getByTestId('approval-approve')).toHaveCount(0);
    expect(state.decisions).toEqual([]);

    expect(errors).toEqual([]);
  });

  test('Standalone approvals reset selection and scope on engagement query change', async ({page}) => {
    const errors = trackErrors(page, [
      /Failed to load resource: the server responded with a status of 500/,
    ]);
    await mockApi(page, {
      engagements: ENGAGEMENTS_TWO,
      approvals: [clone(APPROVAL_A), clone(APPROVAL_ENG2)],
    });
    await page.route(/\/api\/v1\/approvals(?:\?.*)?$/, async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'GET' && url.searchParams.get('engagement_id') === 'eng-2') {
        await fulfillJson(route, 500, {
          error: {code: 'internal_error', message: 'approvals unavailable'},
        });
        return;
      }
      await route.fallback();
    });

    await gotoPath(page, '/en/approvals?engagement_id=eng-1&id=appr-1');
    await expect(page.getByTestId('approval-detail-id')).toHaveText('appr-1');
    await expect(
      page.getByRole('button', {name: /Run session action on lab host/}),
    ).toBeVisible();

    await page.evaluate(() => {
      window.history.pushState(null, '', '/en/approvals?engagement_id=eng-2');
      window.dispatchEvent(new PopStateEvent('popstate'));
    });

    await expect(page.getByText('Could not load approvals')).toBeVisible();
    await expect(page.getByText('Run session action on lab host')).toHaveCount(0);
    await expect(page.getByTestId('approval-detail-id')).toHaveCount(0);
    await expect(page.getByTestId('approval-approve')).toHaveCount(0);
    await expect(page).not.toHaveURL(/id=appr-1/);

    expect(errors).toEqual([]);
  });

  test('Findings ignores run_id outside the selected engagement and clears the URL', async ({page}) => {
    const errors = trackErrors(page);
    const state = await mockApi(page, {
      engagements: ENGAGEMENTS_TWO,
      runs: [RUN, RUN_2],
      findingsByRun: {
        'run-1': [FINDING_HIGH, FINDING_LOW],
        'run-2': [FINDING_ENG2],
      },
    });

    await gotoPath(page, '/en/findings?engagement_id=eng-2&run_id=run-1');
    await expect(page.getByRole('heading', {name: 'Findings'})).toBeVisible();
    await expect(page.getByTestId('finding-card')).toHaveCount(1);
    await expect(page.getByTestId('findings-list')).toContainText('Second engagement finding');
    await expect(page.getByTestId('findings-list')).not.toContainText(
      'Kerberoastable service account',
    );
    await expect(page).toHaveURL(/engagement_id=eng-2/);
    await expect(page).not.toHaveURL(/run_id=run-1/);
    await expect(page.getByTestId('findings-run-select')).toHaveValue('');
    await expect(
      page.getByTestId('findings-run-select').locator('option[value="run-1"]'),
    ).toHaveCount(0);

    const crossEngagementRequests = state.requests.filter(
      (item) => item.method === 'GET' && item.path.startsWith('/api/v1/runs/run-1/findings'),
    );
    expect(crossEngagementRequests).toEqual([]);
    expect(errors).toEqual([]);
  });

  test('Findings shows unavailable evidence counts and resets loading on engagement switch', async ({page}) => {
    const errors = trackErrors(page, [
      /Failed to load resource: the server responded with a status of 500/,
    ]);
    await mockApi(page, {
      engagements: ENGAGEMENTS_TWO,
      runs: [RUN, RUN_2],
      findingsByRun: {
        'run-1': [FINDING_HIGH, FINDING_LOW],
        'run-2': [FINDING_ENG2],
      },
    });
    await page.route(/\/api\/v1\/findings\/find-2\/evidence$/, async (route) => {
      await fulfillJson(route, 500, {
        error: {code: 'internal_error', message: 'evidence unavailable'},
      });
    });
    const gate = deferred();
    await page.route(/\/api\/v1\/runs(?:\?.*)?$/, async (route) => {
      const url = new URL(route.request().url());
      if (
        route.request().method() === 'GET' &&
        url.pathname === '/api/v1/runs' &&
        url.searchParams.get('engagement_id') === 'eng-2'
      ) {
        await gate.promise;
      }
      await route.fallback();
    });

    await gotoPath(page, '/en/findings?engagement_id=eng-1');
    await expect(page.getByTestId('finding-card')).toHaveCount(2);
    await expect(
      page.locator('[data-finding-id="find-1"]').getByTestId('finding-evidence-count'),
    ).toContainText('1 evidence items');
    await expect(
      page.locator('[data-finding-id="find-2"]').getByTestId('finding-evidence-count'),
    ).toHaveText('Evidence unavailable');

    await page.getByTestId('findings-engagement-select').selectOption('eng-2');
    await expect(page.getByTestId('finding-card')).toHaveCount(0);
    await expect(page.getByTestId('findings-list')).toHaveCount(0);
    await expect(page.getByText('No findings found.')).toHaveCount(0);
    await expect(
      page.getByTestId('findings-page').locator('div[aria-busy="true"]'),
    ).toBeVisible();

    gate.resolve();
    await expect(page.getByTestId('finding-card')).toHaveCount(1);
    await expect(page.getByTestId('findings-list')).toContainText('Second engagement finding');
    await expect(page.locator('[data-finding-id="find-1"]')).toHaveCount(0);

    expect(errors).toEqual([]);
  });

  test('Vietnamese server validation errors render localized messages', async ({page}) => {
    const errors = trackErrors(page, [
      /Failed to load resource: the server responded with a status of 400/,
    ]);
    await mockApi(page);
    await page.route(/\/api\/v1\/engagements\/eng-1\/credentials$/, async (route) => {
      if (route.request().method() === 'POST') {
        await fulfillJson(route, 400, {
          error: {code: 'bad_request', message: 'secret_kind is required when secret is provided'},
        });
        return;
      }
      await route.fallback();
    });
    await page.route(/\/api\/v1\/engagements\/eng-1\/assets$/, async (route) => {
      if (route.request().method() === 'POST') {
        await fulfillJson(route, 400, {
          error: {code: 'bad_request', message: 'segment_id references an unknown segment'},
        });
        return;
      }
      await route.fallback();
    });
    await page.route(/\/api\/v1\/engagements\/eng-1\/policy\/campaign$/, async (route) => {
      if (route.request().method() === 'PUT') {
        await fulfillJson(route, 400, {
          error: {code: 'bad_request', message: 'step_up_classes: duplicate step-up class "x"'},
        });
        return;
      }
      await route.fallback();
    });

    await gotoPath(page, '/vi/vault?engagement_id=eng-1');
    await expect(page.getByTestId('credential-form')).toBeVisible();
    await page.getByTestId('credential-secret-input').fill('TempSecret!123');
    await page.getByTestId('credential-form').locator('button[type="submit"]').click();
    await expect(page.getByTestId('credential-form')).toContainText(
      'Cần loại bí mật khi có cung cấp bí mật.',
    );
    await expect(page.getByTestId('credential-form')).not.toContainText(
      'secret_kind is required when secret is provided',
    );

    await gotoPath(page, '/vi/topology?engagement_id=eng-1');
    await expect(page.getByTestId('asset-form')).toBeVisible();
    await page.locator('#asset-name').fill('web02');
    await page.getByTestId('asset-form').locator('button[type="submit"]').click();
    await expect(page.getByTestId('asset-form')).toContainText(
      'Tham chiếu đã chọn không hợp lệ hoặc thuộc chiến dịch khác.',
    );
    await expect(page.getByTestId('asset-form')).not.toContainText(
      'segment_id references an unknown segment',
    );

    await gotoPath(page, '/vi/policy?engagement_id=eng-1');
    await expect(page.getByTestId('policy-form')).toBeVisible();
    await page.getByTestId('policy-save').click();
    await expect(page.getByTestId('policy-error')).toContainText(
      'Không thể lưu chính sách chiến dịch: Lớp tăng cấp phải là mảng JSON gồm các chuỗi duy nhất.',
    );
    await expect(page.getByTestId('policy-error')).not.toContainText(
      'duplicate step-up class',
    );

    expect(errors).toEqual([]);
  });
});

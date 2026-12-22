import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'sessions.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'sessions.html')) &&
  existsSync(join(OUT_DIR, 'en', 'cloud.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'cloud.html'));

if (!EXPORT_READY) {
  console.log(
    'SKIP: static export pages (sessions/cloud EN/VI) not found; run npm run build before the U3 browser check.',
  );
}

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

const NOW = '2026-12-21T12:00:00Z';

const ENGAGEMENT = {
  id: 'eng-1',
  name: 'U3 Lab Engagement',
  client: 'Acme',
  contract_ref: 'C-1',
  authorized_by: 'Operator',
  valid_from: '2026-12-21T00:00:00Z',
  valid_to: '2026-12-22T00:00:00Z',
  status: 'active',
  notes: '',
  profile: 'apt_internal',
  environment: 'lab',
  created_at: NOW,
  updated_at: NOW,
};

const SLIVER_PROFILE = {
  name: 'sliver',
  kind: 'c2',
  image_ref: 'pwnix-lab-sliver:local',
  lab_only: false,
  requires_lab_default: true,
  requires_capabilities: [],
  step_up_class: 'c2_listener',
  allowed_actions: ['listener', 'list_sessions', 'exec'],
  ttl_minutes: 60,
  license_note: 'Sliver GPL-3.0; internal-only',
};

const RESPONDER_PROFILE = {
  name: 'responder',
  kind: 'service',
  image_ref: 'pwnix-lab-tools:local',
  lab_only: true,
  requires_lab_default: true,
  requires_capabilities: ['NET_RAW', 'NET_ADMIN'],
  step_up_class: 'l2_poisoning',
  allowed_actions: ['start', 'stop', 'status'],
  ttl_minutes: 30,
  license_note: 'Responder GPL-3.0-only; internal-only',
};

const SEGMENT = {
  id: 'seg-1',
  engagement_id: 'eng-1',
  name: 'rt-lab-eng-1',
  zone: 'internal',
  cidr: '10.10.0.0/24',
  profile: 'l3',
  attributes_json: '{}',
  created_at: NOW,
  updated_at: NOW,
};

const RUN = {
  id: 'run-1',
  engagement_id: 'eng-1',
  goal: 'Lab cleanup regression',
  origin: 'api',
  status: 'paused',
  pause_requested: false,
  stop_requested: false,
  checkpoint_id: '',
  budget_tokens: 0,
  model_routing: {},
  error: '',
  created_at: NOW,
  started_at: NOW,
  ended_at: '0001-01-01T00:00:00Z',
};

function makeSession(id, status = 'creating') {
  return {
    id,
    engagement_id: 'eng-1',
    run_id: 'run-1',
    node_id: '',
    provider: 'dind',
    kind: 'c2',
    status,
    network_id: 'seg-1',
    segment_id: 'seg-1',
    image_ref: 'pwnix-lab-sliver:local',
    container_id: status === 'running' ? 'cid-1' : '',
    vm_id: '',
    expires_at: '2026-12-21T13:00:00Z',
    cleanup_spec_json: '{"remove":true}',
    metadata_json: JSON.stringify({
      service_profile: 'sliver',
      service_managed: true,
      health: {status: status === 'running' ? 'healthy' : 'starting', checked_at: NOW},
    }),
    logs_artifact_id: '',
    created_at: NOW,
    updated_at: NOW,
    stopped_at: '0001-01-01T00:00:00Z',
  };
}

function json(route, body, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    headers: {'Cache-Control': 'no-store'},
    body: JSON.stringify(body),
  });
}

test.describe('V2 U3 sessions/C2, cloud resources and cleanup UI', () => {
  test.skip(
    !EXPORT_READY,
    'static export pages (sessions/cloud EN/VI) not found; run npm run build before the U3 browser check',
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
      if (msg.type() !== 'error') return;
      // Step-up approvals are expected 409 responses from the API; the browser
      // logs failed network responses as console errors.
      if (msg.text().includes('status of 409 (Conflict)')) return;
      errors.push(`console: ${msg.text()}`);
    });
    return errors;
  }

  async function gotoOperator(page, path) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'browser-u3-operator-token');
      } catch {
        // ignore unavailable storage
      }
    });
    await page.goto(`${baseURL}${path}`, {waitUntil: 'domcontentloaded'});
  }

  async function mockSessionsAPI(page) {
    const sessions = [];
    let approved = false;
    const requests = [];
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const method = request.method();
      requests.push({method, path, search: url.search});
      if (method === 'POST' && path === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      if (method === 'GET' && path === '/api/v1/engagements') {
        return json(route, {data: [ENGAGEMENT]});
      }
      if (method === 'GET' && path === '/api/v1/service-profiles') {
        return json(route, {data: [SLIVER_PROFILE, RESPONDER_PROFILE]});
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/segments') {
        return json(route, {data: [SEGMENT]});
      }
      if (method === 'GET' && path === '/api/v1/sessions') {
        return json(route, {data: sessions});
      }
      if (method === 'POST' && path === '/api/v1/sessions') {
        const body = request.postDataJSON() || {};
        if (!body.approval_id) {
          return json(
            route,
            {
              error: 'step_up_required',
              approval_id: 'appr-sliver-1',
              approval_hash: 'a'.repeat(64),
              approval_kind: 'service_action',
              required_classes: ['c2_listener'],
              reason: 'step-up class c2_listener requires explicit approval',
            },
            409,
          );
        }
        if (!approved) {
          return json(route, {error: {code: 'conflict', message: 'approval is invalid'}}, 409);
        }
        const created = makeSession('sess-new', 'creating');
        sessions.push(created);
        return json(route, {session: created, job_id: 'job-1'}, 202);
      }
      if (method === 'POST' && path === '/api/v1/approvals/appr-sliver-1/approve') {
        approved = true;
        return json(route, {id: 'appr-sliver-1', status: 'approved'});
      }
      if (method === 'GET' && path === '/api/v1/sessions/sess-new/actions') {
        return json(route, {
          data: [
            {
              id: 'act-1',
              session_id: 'sess-new',
              run_id: 'run-1',
              node_id: '',
              approval_id: 'appr-act-1',
              action: 'list_sessions',
              input_json: '{"note":"[REDACTED]"}',
              output_artifact_id: 'art-1',
              status: 'done',
              error: '',
              started_at: NOW,
              ended_at: NOW,
              created_at: NOW,
            },
          ],
        });
      }
      if (method === 'GET' && path === '/api/v1/sessions/sess-new/logs') {
        return route.fulfill({
          status: 200,
          contentType: 'text/plain; charset=utf-8',
          body: 'session log line token=[REDACTED] ok\n',
        });
      }
      if (method === 'POST' && path === '/api/v1/sessions/sess-new/stop') {
        return json(route, {session: sessions[0] || makeSession('sess-new'), session_id: 'sess-new', job_id: 'job-stop'}, 202);
      }
      return json(route, {error: {code: 'not_found', message: `unmocked ${method} ${path}`}}, 404);
    });
    return requests;
  }

  test('Sessions/C2 page shows step-up approval display, retry flow, actions/logs and EN/VI switch', async ({page}) => {
    const errors = trackErrors(page);
    const requests = await mockSessionsAPI(page);
    await gotoOperator(page, '/en/sessions?engagement_id=eng-1');
    await expect(page.getByRole('heading', {level: 1, name: 'Sessions / C2'})).toBeVisible();
    await expect(page.getByText('Sliver', {exact: false}).first()).toBeVisible();
    await expect(page.getByText('Lab only').first()).toBeVisible();
    await page.getByRole('button', {name: 'Start session'}).click();
    await expect(page.getByText('Step-up approval required')).toBeVisible();
    await expect(page.getByText('appr-sliver-1')).toBeVisible();
    await expect(page.getByText('a'.repeat(64))).toBeVisible();
    await expect(page.getByText('c2_listener').first()).toBeVisible();
    await page.getByRole('button', {name: 'Approve and retry'}).click();
    await expect(page.getByText('Service session created')).toBeVisible();
    await expect(page.getByRole('cell', {name: 'sess-new'})).toBeVisible();
    await page.getByRole('button', {name: 'View session'}).click();
    await expect(page.getByText('list_sessions', {exact: false}).first()).toBeVisible();
    await expect(page.getByText('session log line token=[REDACTED] ok')).toBeVisible();
    expect(await page.locator('body').innerText()).not.toContain('browser-u3-operator-token');
    expect(requests.some((r) => r.path === '/api/v1/approvals/appr-sliver-1/approve')).toBe(true);

    // Toggle EN -> VI through the shell language switch.
    await page.getByRole('button', {name: /Current language: English/}).click();
    await page.waitForURL(/\/vi\/sessions/);
    await expect(page.getByRole('heading', {level: 1, name: 'Phiên / C2'})).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('Cloud page shows filtered resources, masked vault credentials and cleanup attestation', async ({page}) => {
    const errors = trackErrors(page);
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const method = request.method();
      if (method === 'POST' && path === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      if (method === 'GET' && path === '/api/v1/engagements') {
        return json(route, {data: [ENGAGEMENT]});
      }
      if (method === 'GET' && path === '/api/v1/runs') {
        return json(route, {data: [RUN]});
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/cloud-resources') {
        expect(url.searchParams.get('provider') || '').toMatch(/^(aws)?$/);
        return json(route, {
          data: [
            {
              id: 'res-1',
              engagement_id: 'eng-1',
              run_id: 'run-1',
              provider: 'aws',
              account: '123456789012',
              region: 'us-east-1',
              resource_id: 's3-bucket-1',
              arn: 'arn:aws:s3:::s3-bucket-1',
              kind: 'bucket',
              name: 's3-bucket-1',
              tags: {'rt-engagement': 'eng-1', note: '[REDACTED]'},
              status: 'created',
              cleanup_action_id: 'clean-1',
              cleanup_action_status: 'done',
              first_seen: NOW,
              last_seen: NOW,
              created_at: NOW,
              updated_at: NOW,
            },
          ],
        });
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/cloud-credentials') {
        return json(route, {
          data: [
            {
              id: 'cred-1',
              credential_ref: 'cred-1',
              engagement_id: 'eng-1',
              kind: 'cloud',
              principal: 'aws:123456789012',
              domain: '',
              target: '',
              metadata_json: '{"provider":"aws","account_id":"123456789012"}',
              status: 'active',
              has_secret: true,
              secret_masked: '****',
              created_at: NOW,
              updated_at: NOW,
            },
          ],
        });
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/cleanup') {
        return json(route, {
          run_id: 'run-1',
          engagement_id: 'eng-1',
          all_done: true,
          actions: [
            {
              id: 'clean-1',
              engagement_id: 'eng-1',
              run_id: 'run-1',
              kind: 'cloud_resource',
              target_ref: 'cloud:s3-bucket-1',
              command: {provider: 'aws', credential_ref: 'cred-1'},
              status: 'done',
              result_artifact_id: '',
              attestation: {verified: true, provider: 'aws'},
              created_at: NOW,
              updated_at: NOW,
            },
          ],
          attestation: {
            run_id: 'run-1',
            engagement_id: 'eng-1',
            all_done: true,
            total: 1,
            pending: 0,
            running: 0,
            done: 1,
            failed: 0,
            skipped: 0,
            actions: [{id: 'clean-1', kind: 'cloud_resource', status: 'done'}],
            generated_at: NOW,
          },
        });
      }
      if (method === 'POST' && path === '/api/v1/engagements/eng-1/cloud/credentials/cred-1/revoke') {
        return json(route, {id: 'cred-1', status: 'revoked'});
      }
      return json(route, {error: {code: 'not_found', message: `unmocked ${method} ${path}`}}, 404);
    });
    await gotoOperator(page, '/en/cloud?engagement_id=eng-1&run_id=run-1');
    await expect(page.getByRole('heading', {level: 1, name: 'Cloud resources'})).toBeVisible();
    await expect(page.getByRole('cell', {name: 's3-bucket-1', exact: false})).toBeVisible();
    await expect(page.getByRole('cell', {name: 'Done'}).first()).toBeVisible();
    await expect(page.getByText('cred-1').first()).toBeVisible();
    await expect(page.getByRole('cell', {name: '****'})).toBeVisible();
    await expect(page.getByText('All cleanup actions confirmed')).toBeVisible();
    await expect(page.getByText('cloud:s3-bucket-1')).toBeVisible();
    const text = await page.locator('body').innerText();
    expect(text).not.toContain('secret_access_key');
    expect(text).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(errors).toEqual([]);
  });

  test('Settings Cloud/Lab and RunView cleanup/persistence timeline render cleanly in EN and VI', async ({page}) => {
    const errors = trackErrors(page);
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const method = request.method();
      if (method === 'POST' && path === '/api/v1/auth/bootstrap') {
        return route.fulfill({status: 204});
      }
      if (method === 'GET' && path === '/api/v1/engagements') return json(route, {data: [ENGAGEMENT]});
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/policy') {
        return json(route, {
          engagement_id: 'eng-1',
          approval_mode: 'risk_based',
          phase3_enabled: true,
          cloud_enabled: true,
          lab_profiles: ['lab-isolated'],
          updated_at: NOW,
        });
      }
      if (method === 'GET' && path === '/api/v1/settings/cloud') {
        return json(route, {
          endpoint_allowlist: {},
          lab_cloud_enabled: false,
          allow_insecure_lab_endpoints: false,
          credential_ttl_seconds: 300,
          rate_limit: {requests_per_minute: 60, burst: 10, max_concurrent: 2},
          updated_at: NOW,
        });
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/cloud/accounts') {
        return json(route, {data: []});
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/cloud/credentials') {
        return json(route, {data: []});
      }
      if (method === 'GET' && path === '/api/v1/settings/lab') {
        return json(route, {
          allowed_lab_profiles: [],
          enabled_services: [],
          updated_at: NOW,
          descriptors: [],
          runner_availability: [],
          image_build_status: [],
          skipped_tools: [],
        });
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/lab/services') {
        return json(route, {
          data: [
            {
              id: 'sess-live',
              engagement_id: 'eng-1',
              run_id: 'run-1',
              node_id: '',
              service_name: 'sliver',
              image_ref: 'pwnix-lab-sliver:local',
              status: 'running',
              health: 'healthy',
              cleanup_state: 'none',
              last_error: '',
              lab_profile: 'lab-isolated',
              container_id: 'cid-1',
              expires_at: '2026-12-21T13:00:00Z',
              created_at: NOW,
              updated_at: NOW,
              stopped_at: '0001-01-01T00:00:00Z',
              labels: {service_id: 'sess-live', service_managed: 'true'},
              lab_only: false,
              requires_lab_default: true,
              capabilities: [],
            },
          ],
          limit: 100,
          offset: 0,
          truncated: false,
        });
      }
      if (method === 'GET' && path === '/api/v1/runs') return json(route, {data: [RUN]});
      if (method === 'GET' && path === '/api/v1/runs/run-1') return json(route, RUN);
      if (method === 'GET' && path === '/api/v1/runs/run-1/nodes') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/runs/run-1/edges') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/runs/run-1/case-items') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/runs/run-1/graph-snapshots') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/runs/run-1/chains') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/runs/run-1/findings') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/approvals') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/runs/run-1/events') {
        return route.fulfill({status: 200, contentType: 'text/event-stream', body: ': heartbeat\n\n'});
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/playbook-runs') return json(route, {data: []});
      if (method === 'GET' && path === '/api/v1/runs/run-1/attack-steps') {
        return json(route, {
          data: [
            {
              id: 'step-1',
              engagement_id: 'eng-1',
              run_id: 'run-1',
              playbook_run_id: '',
              node_id: '',
              event_id: '',
              invocation_id: '',
              session_id: '',
              tactic: 'defense-evasion',
              technique_id: 'T1027',
              technique_name: 'Obfuscated Files or Information',
              platform: 'linux',
              target: 'dc01',
              outcome: 'success',
              timestamp: NOW,
              evidence_refs: ['art-1'],
              defense_evasion: true,
            },
          ],
        });
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/persistence') {
        return json(route, {
          data: [
            {
              id: 'persist-1',
              engagement_id: 'eng-1',
              run_id: 'run-1',
              technique_id: 'T1053.005',
              technique_name: 'Scheduled Task',
              tactic: 'persistence',
              evasion: false,
              target: 'dc01',
              description: 'scheduled task',
              artifact_id: '',
              installed_at: NOW,
              cleanup_action_id: 'clean-persist',
              cleanup_action_status: 'done',
              rollback_status: 'pending',
              detection_guidance: 'monitor schtasks',
              detection_rules: [
                {id: 'r-1', source: 'sigma', name: 'Scheduled task created', description: 'detect schtasks', trust: 'derived'},
              ],
              created_at: NOW,
              updated_at: NOW,
            },
          ],
        });
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/cleanup-actions') {
        return json(route, {
          data: [
            {
              id: 'clean-persist',
              engagement_id: 'eng-1',
              run_id: 'run-1',
              kind: 'persistence',
              target_ref: 'file:/tmp/x',
              command: {kind: 'session_command'},
              status: 'done',
              result_artifact_id: '',
              attestation: {verified: true},
              created_at: NOW,
              updated_at: NOW,
            },
          ],
        });
      }
      if (method === 'GET' && path === '/api/v1/runs/run-1/cleanup') {
        return json(route, {
          run_id: 'run-1',
          engagement_id: 'eng-1',
          all_done: true,
          actions: [
            {
              id: 'clean-persist',
              engagement_id: 'eng-1',
              run_id: 'run-1',
              kind: 'persistence',
              target_ref: 'file:/tmp/x',
              command: {kind: 'session_command'},
              status: 'done',
              result_artifact_id: '',
              attestation: {verified: true},
              created_at: NOW,
              updated_at: NOW,
            },
          ],
          attestation: {
            run_id: 'run-1',
            engagement_id: 'eng-1',
            all_done: true,
            total: 1,
            pending: 0,
            running: 0,
            done: 1,
            failed: 0,
            skipped: 0,
            actions: [{id: 'clean-persist', kind: 'persistence', status: 'done'}],
            generated_at: NOW,
          },
        });
      }
      return json(route, {error: {code: 'not_found', message: `unmocked ${method} ${path}`}}, 404);
    });

    await gotoOperator(page, '/en/settings/cloud');
    await expect(page.getByText('Cloud settings and credentials')).toBeVisible();
    await expect(page.getByRole('link', {name: 'Open cloud resources'})).toBeVisible();

    await gotoOperator(page, '/en/settings/lab');
    await expect(page.getByText('Lab settings and services')).toBeVisible();
    await expect(page.getByText('sess-live').first()).toBeVisible();

    await gotoOperator(page, '/en/runs?engagement_id=eng-1&id=run-1');
    await expect(page.getByRole('heading', {name: 'ATT&CK / Playbooks'})).toBeVisible();
    await expect(page.getByText('Defense evasion').last()).toBeVisible();
    await expect(page.getByText('monitor schtasks')).toBeVisible();
    await expect(page.getByText('Scheduled task created')).toBeVisible();
    await expect(page.getByText('All cleanup actions confirmed')).toBeVisible();
    await expect(page.getByRole('link', {name: 'Sessions / C2'})).toBeVisible();
    await expect(page.getByRole('link', {name: 'Cloud resources and cleanup'})).toBeVisible();

    await gotoOperator(page, '/vi/cloud');
    await expect(page.getByRole('heading', {level: 1, name: 'Tài nguyên cloud'})).toBeVisible();
    expect(errors).toEqual([]);
  });
});

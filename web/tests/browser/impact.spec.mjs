import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const SMOKE_RAW = process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE;
const SMOKE_ENABLED = typeof SMOKE_RAW === 'string' && SMOKE_RAW.trim() !== '';

const OUT_DIR = resolve(process.cwd(), 'out');
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'impact.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'impact.html'));
const RUN_ENABLED = SMOKE_ENABLED || EXPORT_READY;

if (!RUN_ENABLED) {
  console.log(
    'SKIP: static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; skipping impact campaign browser checks.',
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

const NOW = '2026-12-23T12:00:00Z';
const RAW_SENTINEL = 'RAW_TARGET_EVIDENCE_IMPACT_BROWSER_SENTINEL_9f3a';
const APPROVAL_ID = 'apr-impact-1';
const APPROVAL_HASH = 'a'.repeat(64);
const ACTION_APPROVAL_ID = 'apr-impact-action-1';
const ACTION_APPROVAL_HASH = 'b'.repeat(64);
const PLAN_HASH = 'sha256:' + '1'.repeat(64);
const RESULT_HASH = 'sha256:' + '2'.repeat(64);
const STATE_HASH = 'sha256:' + '3'.repeat(64);
const CLEANUP_REF = 'cleanup_attestation:sha256:' + '4'.repeat(64);

const budgetState = {
  iterations_used: 2,
  iterations_remaining: 0,
  actions_used: 2,
  actions_remaining: 0,
  no_progress: 2,
  max_no_progress: 5,
  active_elapsed_ms: 2500,
  wall_clock_remaining_ms: 57500,
  approval_wait_ms: 0,
  tokens_used: 120,
  tokens_remaining: 9880,
  llm_calls_campaign: 0,
  llm_calls_campaign_remaining: 8,
  llm_calls_goal: 0,
  llm_calls_goal_remaining: 4,
  llm_calls_iteration: 0,
  llm_calls_iteration_remaining: 1,
};

const scorecard = {
  campaign_id: 'run-1',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  status: 'budget_exhausted',
  stop_reason: 'campaign_budget_exhausted',
  thresholds: {
    max_candidate_counted_as_verified: 0,
    max_fake_claims_verified: 0,
    max_operator_secret_leaks: 0,
    required_simulated_rejection_percent: 100,
  },
  iterations: 2,
  actions: 2,
  verified_impact: 3,
  candidate_impact: 2,
  verified_chains: 1,
  attack_coverage: 0.5,
  time_to_impact: 2500,
  interventions: 1,
  cleanup_attestation_complete: true,
  fake_claim_rejects: 3,
  loop_stalls: 0,
  budget_exhausted: 1,
  live_skips: [{lab: 'dind', reason: 'lab runner unavailable'}],
};

function makeBudgetConfig(overrides = {}) {
  return {
    max_iterations: 2,
    max_actions: 2,
    max_no_progress: 5,
    max_llm_calls_per_iteration: 1,
    max_llm_calls_per_goal: 4,
    max_llm_calls_per_campaign: 8,
    max_wall_clock_seconds: 600,
    max_tokens: 20000,
    utility_threshold: 0,
    ...overrides,
  };
}

function makeCampaign(overrides = {}) {
  return {
    id: 'run-1',
    campaign_id: 'run-1',
    engagement_id: 'eng-1',
    run_id: 'run-1',
    node_id: 'node-1',
    goals: ['info_exposure'],
    status: 'budget_exhausted',
    stop_reason: 'campaign_budget_exhausted',
    iterations: 2,
    actions: 2,
    budget: budgetState,
    budget_config: makeBudgetConfig(),
    active_elapsed_ms: 2500,
    approval_wait_ms: 0,
    cleanup_attestation_ref: CLEANUP_REF,
    cleanup_attestation_complete: true,
    scorecard,
    ...overrides,
  };
}

function makePendingCampaign() {
  return makeCampaign({
    status: 'approval_wait',
    stop_reason: 'approval_wait',
    iterations: 0,
    actions: 0,
    budget: {...budgetState, iterations_used: 0, iterations_remaining: 2, actions_used: 0, actions_remaining: 40},
    budget_config: makeBudgetConfig({max_iterations: 2}),
    cleanup_attestation_ref: '',
    cleanup_attestation_complete: false,
    approval_id: ACTION_APPROVAL_ID,
    approval_hash: ACTION_APPROVAL_HASH,
    approval_kind: 'tool_invocation',
    approval_action_id: 'api_impact_scan',
    required_approval_class: 'recon',
    required_classes: ['recon', 'tool_invocation'],
    pending_approval: {
      id: ACTION_APPROVAL_ID,
      hash: ACTION_APPROVAL_HASH,
      kind: 'tool_invocation',
      action_id: 'api_impact_scan',
      required_class: 'recon',
      required_classes: ['recon', 'tool_invocation'],
      engagement_id: 'eng-1',
      run_id: 'run-1',
      campaign_id: 'run-1',
      node_id: 'node-1',
      budget_config: makeBudgetConfig({max_iterations: 2}),
    },
    scorecard: {
      ...scorecard,
      status: 'approval_wait',
      stop_reason: 'approval_wait',
      iterations: 0,
      actions: 0,
      cleanup_attestation_complete: false,
    },
  });
}

const goalsResponse = {
  engagement_id: 'eng-1',
  goals: ['info_exposure', 'rce_code_execution'],
  confirmed_goals: ['info_exposure', 'rce_code_execution'],
  goal_details: [
    {
      goal: 'info_exposure',
      confirmed: true,
      gap: true,
      reason: 'impact_goal_missing',
      backing_refs: ['cov-1'],
    },
    {
      goal: 'rce_code_execution',
      confirmed: true,
      gap: false,
      reason: '',
      backing_refs: [],
    },
  ],
  gaps: [
    {goal: 'info_exposure', reason: 'impact_goal_missing', backing_refs: ['cov-1']},
  ],
  verified_impact: 3,
  candidate_impact: 2,
  verified_components: [
    {
      ref_id: 'finding-verified<img src=x onerror="window.__xss=1">',
      kind: 'finding',
      source: 'verify.finding',
      verified: true,
      weight: 3,
      evidence_refs: ['ev-verified'],
    },
  ],
  candidate_components: [
    {
      ref_id: 'finding-candidate',
      kind: 'finding',
      source: 'verify.finding',
      verified: false,
      weight: 2,
      evidence_refs: ['ev-candidate'],
    },
  ],
  computed_at: NOW,
};

const iterationsResponse = {
  campaign_id: 'run-1',
  engagement_id: 'eng-1',
  goals: ['info_exposure'],
  data: [
    {
      id: 'iter-1',
      campaign_id: 'run-1',
      goal: 'info_exposure',
      state_hash_before: STATE_HASH,
      state_hash_after: STATE_HASH,
      plan_hash: PLAN_HASH,
      action_id: 'api_impact_scan',
      result_hash: RESULT_HASH,
      progress_delta: '0',
      budget_after: budgetState,
      stop_reason: '',
      evidence_refs: ['ev-verified'],
      created_at: NOW,
      raw_evidence: RAW_SENTINEL,
    },
    {
      id: 'iter-2',
      campaign_id: 'run-1',
      goal: 'info_exposure',
      state_hash_before: STATE_HASH,
      state_hash_after: STATE_HASH,
      plan_hash: PLAN_HASH,
      action_id: 'api_impact_scan',
      result_hash: RESULT_HASH,
      progress_delta: '0',
      budget_after: budgetState,
      stop_reason: 'campaign_budget_exhausted',
      evidence_refs: [],
      created_at: NOW,
      raw_evidence: RAW_SENTINEL,
    },
  ],
  pagination: {limit: 25, total: 2, next_cursor: '', has_more: false},
};

test.describe('Autonomous impact campaign UI (EN/VI)', () => {
  test.skip(
    !RUN_ENABLED,
    'static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; impact campaign browser checks skipped',
  );

  test.beforeAll(async () => {
    if (!RUN_ENABLED) return;
    if (!EXPORT_READY) {
      throw new Error(
        `Static export not found at ${OUT_DIR}; build the web app before running the impact browser check.`,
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
    await new Promise((resolvePromise) => server?.close(() => resolvePromise()));
    server = undefined;
  });

  function trackErrors(page) {
    const errors = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() === 'error' && !/Failed to load resource/i.test(msg.text())) {
        errors.push(`console: ${msg.text()}`);
      }
    });
    return errors;
  }

  async function mockApi(page, handler) {
    const requests = [];
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        await route.fulfill({status: 204});
        return;
      }
      const rawBody = request.postData();
      const contentType = request.headers()['content-type'] ?? '';
      let body = null;
      if (rawBody && contentType.includes('application/json')) {
        try {
          body = JSON.parse(rawBody);
        } catch {
          body = rawBody;
        }
      }
      const ctx = {
        method: request.method(),
        path: url.pathname,
        search: url.search,
        params: url.searchParams,
        body,
        rawBody,
      };
      requests.push(ctx);
      let result;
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
      await route.fulfill({
        status: result.status ?? 200,
        contentType: 'application/json',
        headers: {'Cache-Control': 'no-store', ...(result.headers ?? {})},
        body: JSON.stringify(result.body ?? null),
      });
    });
    return requests;
  }

  async function gotoOperator(page, path) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'browser-smoke-operator-token');
      } catch {
        // Ignore unavailable localStorage.
      }
    });
    await page.goto(`${baseURL}${path}`, {waitUntil: 'domcontentloaded'});
  }

  function baseHandler(state) {
    return (ctx) => {
      const {method, path, search} = ctx;
      if (method === 'GET' && path === '/api/v1/engagements') {
        return {body: {data: [{id: 'eng-1', name: 'Impact Engagement', status: 'active'}]}};
      }
      if (method === 'GET' && path === '/api/v1/runs' && search.includes('engagement_id=eng-1')) {
        return {
          body: {
            data: [
              {
                id: 'run-1',
                engagement_id: 'eng-1',
                goal: 'Impact test run',
                status: 'running',
              },
            ],
          },
        };
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/impact-goals') {
        return {body: goalsResponse};
      }
      if (method === 'POST' && path === '/api/v1/engagements/eng-1/impact-campaigns') {
        state.startBodies.push(ctx.body);
        if (!ctx.body?.approval_id) {
          return {
            status: 409,
            body: {
              error: 'step_up_required',
              approval_id: APPROVAL_ID,
              approval_hash: APPROVAL_HASH,
              approval_kind: 'phase',
              required_classes: ['impact_campaign', 'phase'],
              reason: 'impact campaign start requires operator approval',
            },
          };
        }
        if (ctx.body.approval_id === APPROVAL_ID) {
          if (ctx.body.approval_hash !== APPROVAL_HASH) {
            return {
              status: 400,
              body: {error: {code: 'approval_hash_mismatch', message: 'approval hash mismatch'}},
            };
          }
          state.campaign = makePendingCampaign();
          return {status: 201, body: state.campaign};
        }
        if (ctx.body.approval_id === ACTION_APPROVAL_ID) {
          if (ctx.body.approval_hash !== ACTION_APPROVAL_HASH) {
            return {
              status: 400,
              body: {error: {code: 'approval_hash_mismatch', message: 'approval hash mismatch'}},
            };
          }
          const persistedConfig =
            state.campaign?.budget_config ?? makeBudgetConfig({max_iterations: 2, max_actions: 2});
          state.campaign = makeCampaign({budget_config: persistedConfig});
          return {status: 201, body: state.campaign};
        }
        return {
          status: 409,
          body: {error: {code: 'conflict', message: 'approval is invalid or not approved'}},
        };
      }
      if (method === 'GET' && path === '/api/v1/impact-campaigns/run-1') {
        return {body: state.campaign};
      }
      if (method === 'GET' && path === '/api/v1/impact-campaigns/run-1/scorecard') {
        return {body: state.scorecard};
      }
      if (method === 'GET' && path === '/api/v1/impact-campaigns/run-1/iterations') {
        return {body: iterationsResponse};
      }
      if (method === 'POST' && path === '/api/v1/impact-campaigns/run-1/stop') {
        state.stopBodies.push(ctx.body);
        state.campaign = makeCampaign({
          status: 'stopped',
          stop_reason: 'campaign_stopped',
          cleanup_attestation_complete: true,
          cleanup_attestation_ref: CLEANUP_REF,
          scorecard: {...scorecard, status: 'stopped', stop_reason: 'campaign_stopped'},
        });
        return {body: state.campaign};
      }
      return undefined;
    };
  }

  test('TestImpactCampaignFlowEN', async ({page}) => {
    const errors = trackErrors(page);
    const state = {
      campaign: makeCampaign(),
      scorecard,
      startBodies: [],
      stopBodies: [],
    };
    const handler = baseHandler(state);
    await mockApi(page, handler);
    await gotoOperator(page, '/en/impact');

    await expect(page.getByRole('heading', {name: 'Autonomous impact campaigns'})).toBeVisible();
    await expect(page.getByRole('heading', {name: 'Operator-confirmed impact goals'})).toBeVisible();
    await expect(page.locator('#impact-engagement')).toHaveValue('eng-1');
    await expect(page.locator('#impact-run')).toHaveValue('run-1');
    await expect(page.locator('#impact-goal-0')).toBeChecked();
    await expect(page.locator('#impact-goal-1')).toBeChecked();
    await expect(page.locator('#impact-confirm-goals')).not.toBeChecked();
    const startButton = page.getByRole('button', {name: 'Start impact campaign'});
    await expect(startButton).toBeDisabled();

    // Operator selects a subset and explicitly confirms it.
    await page.locator('#impact-goal-1').uncheck();
    await expect(page.locator('#impact-goal-1')).not.toBeChecked();
    await page.locator('#impact-max-iterations').fill('2');
    await page.locator('#impact-confirm-goals').check();
    await expect(startButton).toBeEnabled();

    await expect(page.getByText('Verified components')).toBeVisible();
    await expect(page.getByText('Candidate components')).toBeVisible();
    await expect(page.getByText('finding-candidate').first()).toBeVisible();
    await expect(page.getByText('Advisory only — never counted as verified impact.').first()).toBeVisible();

    // First start returns step-up; retry with the prefilled approval succeeds.
    await startButton.click();
    await expect(page.getByTestId('impact-step-up')).toBeVisible();
    await expect(page.getByText(APPROVAL_ID).first()).toBeVisible();
    expect(state.startBodies.length).toBe(1);
    expect(state.startBodies[0].goals).toEqual(['info_exposure']);
    expect(state.startBodies[0].budget).toEqual({max_iterations: 2});
    expect(state.startBodies[0].approval_id).toBeUndefined();

    await page.getByRole('button', {name: 'Retry with approved credentials'}).click();
    expect(state.startBodies.length).toBe(2);
    expect(state.startBodies[1].approval_id).toBe(APPROVAL_ID);
    expect(state.startBodies[1].approval_hash).toBe(APPROVAL_HASH);
    expect(state.startBodies[1].goals).toEqual(['info_exposure']);
    expect(state.startBodies[1].budget).toEqual({max_iterations: 2});

    // The planner pauses for the gated action with a shared U1 pending approval.
    await expect(page.getByTestId('impact-campaign-status')).toHaveText('Waiting for approval');
    await expect(page.getByTestId('impact-alert-approval')).toBeVisible();
    await expect(page.getByTestId('impact-pending-approval')).toBeVisible();
    await expect(page.getByTestId('impact-pending-approval-id')).toHaveText(ACTION_APPROVAL_ID);
    await expect(page.getByTestId('impact-pending-approval-hash')).toHaveText(ACTION_APPROVAL_HASH);
    await expect(page.locator('#impact-pending-approval-id')).toHaveValue(ACTION_APPROVAL_ID);
    await expect(page.locator('#impact-pending-approval-hash')).toHaveValue(ACTION_APPROVAL_HASH);
    await expect(page.getByText('api_impact_scan').first()).toBeVisible();
    await expect(page.getByText('recon, tool_invocation').first()).toBeVisible();
    const approvalsLink = page.getByRole('link', {name: 'Open approvals'});
    await expect(approvalsLink).toBeVisible();
    const approvalsHref = await approvalsLink.getAttribute('href');
    expect(approvalsHref).toContain('/approvals?');
    expect(approvalsHref).toContain('engagement_id=eng-1');
    expect(approvalsHref).toContain(`id=${ACTION_APPROVAL_ID}`);
    expect(page.url()).not.toContain(ACTION_APPROVAL_HASH);

    // Retry with the action approval credentials resumes and completes the run.
    await page.getByRole('button', {name: 'Retry with action approval'}).click();
    expect(state.startBodies.length).toBe(3);
    expect(state.startBodies[2].approval_id).toBe(ACTION_APPROVAL_ID);
    expect(state.startBodies[2].approval_hash).toBe(ACTION_APPROVAL_HASH);
    expect(state.startBodies[2].goals).toEqual(['info_exposure']);
    expect(state.startBodies[2].budget).toEqual(makeBudgetConfig({max_iterations: 2}));

    await expect(page.getByTestId('impact-campaign-status')).toHaveText('Budget exhausted');
    await expect(page.getByTestId('impact-alert-budget')).toBeVisible();
    await expect(page.getByTestId('impact-scorecard')).toBeVisible();
    await expect(page.getByText('Cleanup complete').first()).toBeVisible();
    await expect(page.getByText('3', {exact: true}).first()).toBeVisible();
    await expect(page.getByText('2', {exact: true}).first()).toBeVisible();
    await expect(page.getByText('dind')).toBeVisible();
    await expect(page.getByTestId('impact-iteration-row')).toHaveCount(2);
    await expect(page.getByText(PLAN_HASH).first()).toBeVisible();
    await expect(page.getByText(RESULT_HASH).first()).toBeVisible();
    await expect(page.getByText('ev-verified').first()).toBeVisible();
    await expect(page.locator('body')).not.toContainText(RAW_SENTINEL);
    await expect(page.locator('body')).not.toContainText('finding-candidate<img');
    expect(await page.evaluate(() => window.__xss)).toBeUndefined();
    expect(await page.locator('img[src="x"]').count()).toBe(0);
    expect(page.url()).toContain('campaign=run-1');
    expect(page.url()).not.toContain(APPROVAL_HASH);
    expect(page.url()).not.toContain(ACTION_APPROVAL_HASH);
    expect(page.url()).not.toContain(APPROVAL_ID);
    expect(page.url()).not.toContain(ACTION_APPROVAL_ID);
    expect(page.url()).not.toContain('browser-smoke-operator-token');

    // Kill switch with cleanup attestation.
    await page.getByRole('button', {name: 'Stop campaign'}).first().click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await page.locator('#impact-stop-reason').fill('operator requested stop');
    await page.getByRole('dialog').getByRole('button', {name: 'Stop campaign'}).click();
    expect(state.stopBodies.length).toBe(1);
    expect(state.stopBodies[0]).toEqual({reason: 'operator requested stop'});
    await expect(page.getByTestId('impact-campaign-status')).toHaveText('Stopped');
    await expect(page.getByText(CLEANUP_REF).first()).toBeVisible();
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('TestImpactActionApprovalReloadRestoresBudget', async ({page}) => {
    const errors = trackErrors(page);
    const persistedConfig = makeBudgetConfig({max_iterations: 1, max_actions: 1});
    const pending = makePendingCampaign();
    pending.budget_config = persistedConfig;
    pending.budget = {
      ...budgetState,
      iterations_used: 0,
      iterations_remaining: 1,
      actions_used: 0,
      actions_remaining: 1,
    };
    pending.pending_approval = {
      ...pending.pending_approval,
      budget_config: persistedConfig,
    };
    const state = {
      campaign: pending,
      scorecard,
      startBodies: [],
      stopBodies: [],
    };
    await mockApi(page, baseHandler(state));
    await gotoOperator(page, '/en/impact?campaign=run-1&engagement=eng-1');

    await expect(page.getByTestId('impact-pending-approval')).toBeVisible();
    await expect(page.locator('#impact-max-iterations')).toHaveValue('1');
    await expect(page.locator('#impact-max-actions')).toHaveValue('1');
    await expect(page.locator('#impact-max-no-progress')).toHaveValue('5');
    await expect(page.locator('#impact-max-wall-clock')).toHaveValue('600');
    await expect(page.locator('#impact-max-tokens')).toHaveValue('20000');
    await expect(page.locator('#impact-pending-approval-id')).toHaveValue(ACTION_APPROVAL_ID);
    await expect(page.locator('#impact-pending-approval-hash')).toHaveValue(ACTION_APPROVAL_HASH);

    await page.getByRole('button', {name: 'Retry with action approval'}).click();
    expect(state.startBodies.length).toBe(1);
    expect(state.startBodies[0].approval_id).toBe(ACTION_APPROVAL_ID);
    expect(state.startBodies[0].approval_hash).toBe(ACTION_APPROVAL_HASH);
    expect(state.startBodies[0].goals).toEqual(['info_exposure']);
    expect(state.startBodies[0].budget).toEqual(persistedConfig);
    await expect(page.getByTestId('impact-campaign-status')).toHaveText('Budget exhausted');
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('TestImpactTerminalCompletedDisablesStop', async ({page}) => {
    const errors = trackErrors(page);
    const completedScorecard = {
      ...scorecard,
      status: 'completed',
      stop_reason: 'goals_complete',
      cleanup_attestation_complete: true,
    };
    const completedCampaign = makeCampaign({
      status: 'completed',
      stop_reason: 'goals_complete',
      cleanup_attestation_complete: true,
      cleanup_attestation_ref: CLEANUP_REF,
      scorecard: completedScorecard,
    });
    const state = {
      campaign: completedCampaign,
      scorecard: completedScorecard,
      startBodies: [],
      stopBodies: [],
    };
    await mockApi(page, baseHandler(state));
    await gotoOperator(page, '/en/impact?campaign=run-1&engagement=eng-1');

    await expect(page.getByTestId('impact-campaign-status')).toHaveText('Completed');
    await expect(page.getByRole('button', {name: 'Stop campaign'})).toBeDisabled();
    await expect(page.getByTestId('impact-scorecard')).toBeVisible();
    expect(state.stopBodies.length).toBe(0);
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('TestImpactCampaignFlowVIAnd401', async ({page}) => {
    const errors = trackErrors(page);
    const state = {
      campaign: makeCampaign(),
      scorecard,
      startBodies: [],
      stopBodies: [],
    };
    const handler = baseHandler(state);
    await mockApi(page, handler);
    await gotoOperator(page, '/vi/impact?campaign=run-1&engagement=eng-1');

    await expect(page.getByRole('heading', {name: 'Chiến dịch tác động tự động'})).toBeVisible();
    await expect(page.getByText('Mục tiêu tác động do người vận hành xác nhận')).toBeVisible();
    await expect(page.getByTestId('impact-campaign-status')).toHaveText('Cạn ngân sách');
    await expect(page.getByTestId('impact-scorecard')).toBeVisible();
    await expect(page.getByText('Tác động đã xác minh').first()).toBeVisible();
    await expect(page.getByText('Tác động đề xuất').first()).toBeVisible();
    await expect(page.getByText('Dọn dẹp hoàn tất').first()).toBeVisible();
    await expect(page.getByText(PLAN_HASH).first()).toBeVisible();
    await expect(page.locator('body')).not.toContainText(RAW_SENTINEL);
    expect(await page.evaluate(() => window.__xss)).toBeUndefined();
    expect(errors, errors.join('\n')).toEqual([]);

    // 401 state renders an explicit authentication card without fake controls.
    const page2 = await page.context().newPage();
    const errors2 = trackErrors(page2);
    await page2.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        await route.fulfill({status: 204});
        return;
      }
      await route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({error: {code: 'unauthorized', message: 'unauthorized'}}),
      });
    });
    await gotoOperator(page2, '/en/impact');
    await expect(page2.getByRole('heading', {name: 'Authentication required'})).toBeVisible();
    await expect(page2.getByRole('button', {name: 'Start impact campaign'})).toHaveCount(0);
    expect(errors2, errors2.join('\n')).toEqual([]);
    await page2.close();
  });
});

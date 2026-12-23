import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  IMPACT_GOAL_KEYS,
  IMPACT_STATUS_KEYS,
  IMPACT_STOP_REASON_KEYS,
  formatImpactDurationMs,
  formatImpactPercent,
  impactAlertKind,
  impactBudgetPercent,
  impactGoalKey,
  impactStatusKey,
  impactStatusTone,
  impactStopReasonKey,
  impactStopReasonTone,
  normalizeImpactReasonInput,
} from '../lib/impactUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const page = read('../app/[locale]/impact/page.tsx');
const client = read('../components/ImpactCampaignClient.tsx');
const scorecard = read('../components/ImpactScorecard.tsx');
const sidebar = read('../components/Sidebar.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const pathsSource = read('../lib/apiPaths.mjs');
const pathsDts = read('../lib/apiPaths.d.mts');

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const next = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, next)
      : [next];
  });
}

test('impact API paths encode identifiers, query params and stop route', () => {
  assert.equal(
    apiPaths.engagementImpactGoals('eng/1'),
    '/api/v1/engagements/eng%2F1/impact-goals',
  );
  assert.equal(
    apiPaths.engagementImpactCampaigns('eng/1'),
    '/api/v1/engagements/eng%2F1/impact-campaigns',
  );
  assert.equal(apiPaths.impactCampaign('camp/1'), '/api/v1/impact-campaigns/camp%2F1');
  assert.equal(
    apiPaths.impactCampaign('camp/1', {engagement_id: 'eng 1'}),
    '/api/v1/impact-campaigns/camp%2F1?engagement_id=eng+1',
  );
  assert.equal(
    apiPaths.impactCampaignIterations('camp/1', {limit: 25, cursor: 'abc'}),
    '/api/v1/impact-campaigns/camp%2F1/iterations?limit=25&cursor=abc',
  );
  assert.equal(
    apiPaths.impactCampaignScorecard('camp/1', {engagement_id: 'eng-1'}),
    '/api/v1/impact-campaigns/camp%2F1/scorecard?engagement_id=eng-1',
  );
  assert.equal(
    apiPaths.impactCampaignStop('camp/1'),
    '/api/v1/impact-campaigns/camp%2F1/stop',
  );
  for (const key of [
    'engagementImpactGoals',
    'engagementImpactCampaigns',
    'impactCampaign',
    'impactCampaignIterations',
    'impactCampaignScorecard',
    'impactCampaignStop',
  ]) {
    assert.ok(pathsSource.includes(`${key}:`), `apiPaths.mjs defines ${key}`);
    assert.ok(pathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
  assert.ok(pathsDts.includes('ImpactCampaignQuery'));
  assert.ok(pathsDts.includes('ImpactIterationsQuery'));
});

test('impact API client and types mirror the A8 contract', () => {
  for (const fn of [
    'getEngagementImpactGoals',
    'startImpactCampaign',
    'getImpactCampaign',
    'listImpactCampaignIterations',
    'getImpactCampaignScorecard',
    'stopImpactCampaign',
  ]) {
    assert.ok(
      new RegExp(`export function ${fn}\\(`).test(api),
      `api exports ${fn}`,
    );
  }
  for (const endpoint of [
    'apiPaths.engagementImpactGoals(engagementId)',
    'apiPaths.engagementImpactCampaigns(engagementId)',
    'apiPaths.impactCampaign(campaignId',
    'apiPaths.impactCampaignIterations(campaignId',
    'apiPaths.impactCampaignScorecard(campaignId',
    'apiPaths.impactCampaignStop(campaignId)',
  ]) {
    assert.ok(api.includes(endpoint), `api uses ${endpoint}`);
  }
  for (const typeName of [
    'ImpactGoalsResponse',
    'ImpactCampaignStartInput',
    'ImpactCampaignStatus',
    'ImpactIterationsResponse',
    'ImpactScorecardResponse',
    'ImpactIteration',
    'ImpactBudgetState',
    'ImpactThresholds',
  ]) {
    assert.ok(types.includes(`export type ${typeName}`), `types declares ${typeName}`);
  }
  for (const field of [
    'confirmed_goals',
    'verified_components',
    'candidate_components',
    'verified_impact',
    'candidate_impact',
    'cleanup_attestation_complete',
    'live_skips',
    'next_cursor',
    'pending_approval',
    'approval_id',
    'approval_hash',
    'required_classes',
    'budget_config',
  ]) {
    assert.ok(types.includes(field), `types includes ${field}`);
  }
});

test('impact page, client, scorecard, nav and messages are complete and safe', () => {
  assert.ok(page.includes("setRequestLocale(locale)"));
  assert.ok(page.includes('<ImpactCampaignClient'));
  assert.ok(client.includes('StepUpNotice'));
  assert.ok(client.includes('ConfirmDialog'));
  assert.ok(client.includes('ImpactScorecard'));
  assert.ok(client.includes('startImpactCampaign'));
  assert.ok(client.includes('stopImpactCampaign'));
  assert.ok(client.includes('listImpactCampaignIterations'));
  assert.ok(client.includes('getEngagementImpactGoals'));
  assert.ok(client.includes('getImpactCampaignScorecard'));
  assert.ok(client.includes('impactAlertKind'));
  assert.ok(client.includes('candidateComponents'));
  assert.ok(client.includes('verifiedComponents'));
  assert.ok(client.includes('confirmGoalsLabel'));
  assert.ok(client.includes('impact-pending-approval'));
  assert.ok(client.includes('pending_approval'));
  assert.ok(client.includes('pendingActionApprovalRetry'));
  assert.ok(client.includes('budgetDraftFromConfig'));
  assert.ok(client.includes('restoredBudgetConfig'));
  assert.ok(client.includes("campaign.status === 'completed'"));
  assert.ok(client.includes('terminalCleanupComplete'));
  assert.ok(scorecard.includes('verifiedCardHint'));
  assert.ok(scorecard.includes('candidateCardHint'));
  assert.ok(scorecard.includes('thresholds'));
  assert.ok(scorecard.includes('liveSkips'));
  assert.ok(sidebar.includes("href: '/impact'"));
  assert.ok(sidebar.includes("labelKey: 'impact'"));
  assert.ok(sidebar.includes("icon: 'impact'"));
  assert.ok(en.Nav.impact && vi.Nav.impact && en.Nav.impact !== vi.Nav.impact);
  for (const localeMessages of [en, vi]) {
    for (const key of [
      'kindImpactPlannerIteration',
      'kindImpactCampaignApprovalRequested',
      'kindImpactCampaignStarted',
      'kindImpactCampaignStopped',
    ]) {
      assert.ok(localeMessages.Events[key], `Events.${key} exists`);
    }
  }
  // UI hygiene: no raw HTML, no console logging, no direct localStorage,
  // no raw evidence endpoint calls and no secrets in URLs.
  for (const [name, source] of [
    ['page', page],
    ['client', client],
    ['scorecard', scorecard],
  ]) {
    assert.ok(!source.includes('dangerouslySetInnerHTML'), `${name} has no raw HTML`);
    assert.ok(!source.includes('innerHTML'), `${name} has no innerHTML`);
    assert.ok(!source.includes('console.'), `${name} has no console logging`);
    assert.ok(!source.includes('localStorage'), `${name} has no direct localStorage`);
    assert.ok(!source.includes('evidenceRaw'), `${name} does not fetch raw evidence`);
    assert.ok(!source.includes('/raw'), `${name} does not call raw endpoints`);
  }
  assert.ok(client.includes("params.delete('approval_id')"));
  assert.ok(client.includes("params.delete('approval_hash')"));
  assert.ok(client.includes("params.delete('token')"));
});

test('impact UI helpers map enums to translation keys and bound values', () => {
  for (const status of ['running', 'approval_wait', 'completed', 'stalled', 'budget_exhausted', 'stopped']) {
    const key = impactStatusKey(status);
    assert.ok(key, `status ${status} maps to a key`);
    assert.ok(en.Impact[key] && vi.Impact[key], `status key ${key} exists in EN/VI`);
    assert.ok(impactStatusTone(status));
  }
  for (const reason of [
    'goals_complete',
    'no_available_actions',
    'campaign_stalled',
    'campaign_budget_exhausted',
    'approval_wait',
    'campaign_stopped',
    'planner_post_action_error',
  ]) {
    const key = impactStopReasonKey(reason);
    assert.ok(key, `stop reason ${reason} maps to a key`);
    assert.ok(en.Impact[key] && vi.Impact[key], `stop reason key ${key} exists in EN/VI`);
    assert.ok(impactStopReasonTone(reason));
  }
  for (const goal of [
    'info_exposure',
    'rce_code_execution',
    'crypto_wallet_compromise_sweep',
    'payment_or_entitlement_abuse',
    'ato_admin',
  ]) {
    const key = impactGoalKey(goal);
    assert.ok(key, `goal ${goal} maps to a key`);
    assert.ok(en.Impact[key] && vi.Impact[key], `goal key ${key} exists in EN/VI`);
  }
  assert.ok(Object.keys(IMPACT_STATUS_KEYS).length >= 6);
  assert.ok(Object.keys(IMPACT_STOP_REASON_KEYS).length >= 7);
  assert.ok(Object.keys(IMPACT_GOAL_KEYS).length >= 18);

  assert.equal(impactAlertKind('stalled', 'campaign_stalled', false), 'stalled');
  assert.equal(impactAlertKind('budget_exhausted', 'campaign_budget_exhausted', true), 'budget');
  assert.equal(impactAlertKind('approval_wait', 'approval_wait', false), 'approval');
  assert.equal(impactAlertKind('stopped', 'campaign_stopped', false), 'cleanup');
  assert.equal(impactAlertKind('completed', 'goals_complete', true), '');
  assert.equal(impactBudgetPercent(1, 4), 25);
  assert.equal(impactBudgetPercent(10, 4), 100);
  assert.equal(impactBudgetPercent(1, 0), 0);
  assert.equal(impactBudgetPercent(Number.NaN, 4), 0);
  assert.equal(formatImpactDurationMs(0), '0 ms');
  assert.equal(formatImpactDurationMs(2500), '2.5 s');
  assert.equal(formatImpactDurationMs(65000), '1m 5s');
  assert.equal(formatImpactDurationMs(-1), '0 ms');
  assert.equal(formatImpactPercent(0.5), '50%');
  assert.equal(formatImpactPercent(2), '100%');
  assert.equal(formatImpactPercent(Number.NaN), '0%');
  assert.equal(normalizeImpactReasonInput('  stop\u0001 now  '), 'stop now');
  assert.equal(normalizeImpactReasonInput('x'.repeat(200)).length, 128);
});

test('impact messages have EN/VI parity and independent copy', () => {
  assert.ok(en.Impact && vi.Impact);
  assert.deepEqual(flatten(vi.Impact).sort(), flatten(en.Impact).sort());
  for (const key of [
    'title',
    'subtitle',
    'goalsTitle',
    'candidateImpact',
    'verifiedImpact',
    'stopCampaign',
    'scorecardTitle',
    'cleanupPending',
    'iterationsHint',
    'pendingActionApprovalTitle',
    'pendingActionApprovalDescription',
    'pendingActionApprovalRetry',
  ]) {
    assert.ok(typeof en.Impact[key] === 'string' && en.Impact[key].trim() !== '', `EN Impact.${key}`);
    assert.ok(typeof vi.Impact[key] === 'string' && vi.Impact[key].trim() !== '', `VI Impact.${key}`);
    assert.notEqual(en.Impact[key], vi.Impact[key], `Impact.${key} has independent VI copy`);
  }
  for (const labelKey of Object.values(IMPACT_GOAL_KEYS)) {
    assert.ok(en.Impact[labelKey] && vi.Impact[labelKey], `${labelKey} exists in both locales`);
  }
});

test('impact static export pages exist when the export is built', () => {
  const outDir = new URL('../out/', import.meta.url);
  if (!existsSync(outDir)) return;
  assert.ok(existsSync(new URL('en/impact.html', outDir)), 'en/impact.html exported');
  assert.ok(existsSync(new URL('vi/impact.html', outDir)), 'vi/impact.html exported');
});

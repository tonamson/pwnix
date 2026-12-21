import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  ATTACK_TACTICS,
  SESSION_OPS,
  buildSessionActionBody,
  capFromError,
  cleanupReportSummary,
  cleanupStatusKey,
  cloudResourceStatusKey,
  isAllowedQueryId,
  maskedSecretText,
  metricKey,
  parseJsonObjectInput,
  providerKey,
  serviceKindKey,
  sessionActionStatusKey,
  sessionHealthKey,
  sessionOpKey,
  sessionStatusKey,
  stepUpFromError,
  tacticKey,
} from '../lib/servicesCloudUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const sessionsPage = read('../app/[locale]/sessions/page.tsx');
const cloudPage = read('../app/[locale]/cloud/page.tsx');
const sessionsClient = read('../components/SessionsClient.tsx');
const cloudClient = read('../components/CloudClient.tsx');
const cleanupPanel = read('../components/CleanupPanel.tsx');
const sidebar = read('../components/Sidebar.tsx');
const runView = read('../components/RunView.tsx');
const timeline = read('../components/AttackTimeline.tsx');
const cloudLab = read('../components/CloudLabClient.tsx');
const lab = read('../components/LabClient.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const apiPathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, key) : [key];
  });
}

test('apiPaths builds encoded service profile, session, cloud resource and cleanup routes', () => {
  assert.equal(apiPaths.serviceProfiles(), '/api/v1/service-profiles');
  assert.equal(apiPaths.sessions(), '/api/v1/sessions');
  assert.equal(apiPaths.sessions({engagement_id: 'eng/1'}), '/api/v1/sessions?engagement_id=eng%2F1');
  assert.equal(apiPaths.sessionStop('sess/1'), '/api/v1/sessions/sess%2F1/stop');
  assert.equal(apiPaths.sessionRotate('sess/1'), '/api/v1/sessions/sess%2F1/rotate');
  assert.equal(apiPaths.sessionActions('sess/1'), '/api/v1/sessions/sess%2F1/actions');
  assert.equal(apiPaths.sessionLogs('sess 1'), '/api/v1/sessions/sess%201/logs');
  assert.equal(
    apiPaths.cloudResources('eng/1', {status: 'created', provider: 'aws'}),
    '/api/v1/engagements/eng%2F1/cloud-resources?status=created&provider=aws',
  );
  assert.equal(
    apiPaths.cloudCredentialsVault('eng 1'),
    '/api/v1/engagements/eng%201/cloud-credentials',
  );
  assert.equal(apiPaths.runCleanup('run/1'), '/api/v1/runs/run%2F1/cleanup');
  assert.equal(
    apiPaths.runAttackSteps('run/1', {tactic: 'defense-evasion', outcome: 'success', limit: 5}),
    '/api/v1/runs/run%2F1/attack-steps?tactic=defense-evasion&outcome=success&limit=5',
  );
  for (const key of [
    'serviceProfiles',
    'sessions',
    'session',
    'sessionStop',
    'sessionRotate',
    'sessionActions',
    'sessionLogs',
    'cloudResources',
    'cloudCredentialsVault',
    'runCleanup',
  ]) {
    assert.ok(apiPathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
  for (const name of ['CloudResourcesQuery', 'SessionsQuery']) {
    assert.ok(apiPathsDts.includes(`export type ${name}`), `apiPaths.d.mts declares ${name}`);
  }
  assert.ok(apiPathsDts.includes('tactic?: string'));
  assert.ok(apiPathsDts.includes('outcome?: string'));
});

test('API client exports typed sessions, cloud resources and cleanup clients', () => {
  for (const fn of [
    'listServiceProfiles',
    'listSessions',
    'createServiceSession',
    'createSessionAction',
    'stopSession',
    'rotateSession',
    'listSessionActions',
    'getSessionLogs',
    'listCloudResources',
    'listCloudCredentialsVault',
    'getRunCleanup',
  ]) {
    assert.ok(api.includes(`export function ${fn}(`), `api exports ${fn}`);
  }
  assert.ok(api.includes('apiPaths.serviceProfiles()'));
  assert.ok(api.includes('apiPaths.sessions()'));
  assert.ok(api.includes('apiPaths.sessionStop(sessionId)'));
  assert.ok(api.includes('apiPaths.sessionRotate(sessionId)'));
  assert.ok(api.includes('apiPaths.sessionLogs(sessionId)'));
  assert.ok(api.includes('apiPaths.cloudResources(engagementId, params)'));
  assert.ok(api.includes('apiPaths.cloudCredentialsVault(engagementId)'));
  assert.ok(api.includes('apiPaths.runCleanup(runId)'));
  assert.ok(api.includes('Authorization'));
  assert.ok(!api.includes('dangerouslySetInnerHTML'));
  for (const name of [
    'ServiceProfile',
    'ServiceSession',
    'ServiceSessionAction',
    'CloudResource',
    'CloudCredentialVaultView',
    'RunCleanupReport',
  ]) {
    assert.ok(types.includes(`export type ${name}`), `types declares ${name}`);
  }
});

test('service/cloud UI pure helpers normalize labels, bodies and errors', () => {
  assert.equal(sessionStatusKey('running'), 'statusRunning');
  assert.equal(sessionStatusKey('CLEANED'), 'statusCleaned');
  assert.equal(sessionHealthKey('unhealthy'), 'healthUnhealthy');
  assert.equal(sessionHealthKey('other'), 'healthUnknown');
  assert.equal(serviceKindKey('c2'), 'kindC2');
  assert.equal(sessionOpKey('service_action'), 'opServiceAction');
  assert.equal(sessionOpKey('listener'), 'opListener');
  assert.equal(sessionActionStatusKey('done'), 'actionStatusDone');
  assert.equal(cleanupStatusKey('failed'), 'statusFailed');
  assert.equal(cloudResourceStatusKey('orphaned'), 'statusOrphaned');
  assert.equal(tacticKey('defense-evasion'), 'tacticDefenseEvasion');
  assert.equal(providerKey('aws'), 'providerAWS');
  assert.equal(metricKey('sessions'), 'capMetricSessions');
  assert.equal(metricKey('cloud_resources'), 'capMetricCloudResources');
  assert.ok(ATTACK_TACTICS.includes('defense-evasion'));
  assert.ok(SESSION_OPS.includes('service_action'));
  assert.ok(SESSION_OPS.includes('file_download'));

  assert.deepEqual(parseJsonObjectInput(''), {ok: true, value: {}});
  assert.deepEqual(parseJsonObjectInput('{"a":1}'), {ok: true, value: {a: 1}});
  assert.deepEqual(parseJsonObjectInput('[1]'), {ok: false, error: 'object'});
  assert.deepEqual(parseJsonObjectInput('{bad'), {ok: false, error: 'invalid'});

  assert.deepEqual(
    buildSessionActionBody({
      op: 'service_action',
      action: 'list_sessions',
      input: {},
      credentialRef: 'cred-1',
      approvalId: 'appr-1',
      approvalHash: 'hash-1',
    }),
    {
      op: 'service_action',
      action: 'list_sessions',
      input: {},
      credential_ref: 'cred-1',
      approval_id: 'appr-1',
      approval_hash: 'hash-1',
    },
  );
  assert.deepEqual(buildSessionActionBody({op: 'listener', input: {op: 'start'}}), {
    op: 'listener',
    input: {op: 'start'},
  });
  assert.deepEqual(
    stepUpFromError({
      code: 'step_up_required',
      message: 'step up',
      details: {
        approvalId: 'appr-1',
        approvalHash: 'hash-1',
        requiredClasses: ['c2_listener'],
        reason: 'needs approval',
      },
    }),
    {
      approvalId: 'appr-1',
      approvalHash: 'hash-1',
      requiredClasses: ['c2_listener'],
      reason: 'needs approval',
    },
  );
  assert.equal(stepUpFromError({code: 'bad_request'}), null);
  assert.deepEqual(
    capFromError({
      code: 'cap_reached',
      details: {metric: 'sessions', limit: 2, value: 2},
    }),
    {metric: 'sessions', limit: 2, value: 2},
  );
  assert.equal(capFromError({code: 'conflict'}), null);
  assert.equal(maskedSecretText({secret_set: true, secret_masked: '****'}), '****');
  assert.equal(maskedSecretText({has_secret: true}), '****');
  assert.equal(maskedSecretText({has_secret: false}), '—');

  const summary = cleanupReportSummary({
    all_done: false,
    actions: [
      {id: 'a', status: 'done'},
      {id: 'b', status: 'failed'},
      {id: 'c', status: 'pending'},
    ],
    attestation: {total: 3, done: 1, failed: 1, pending: 1, running: 0, skipped: 0},
  });
  assert.equal(summary.allDone, false);
  assert.equal(summary.total, 3);
  assert.equal(summary.done, 1);
  assert.equal(summary.failed, 1);
  assert.equal(summary.pending, 1);
  assert.equal(summary.actions.length, 3);
  assert.equal(isAllowedQueryId('eng-1'), true);
  assert.equal(isAllowedQueryId('bad id?'), false);
});

test('Sessions/C2 and Cloud pages are static-export safe and wired into navigation', () => {
  for (const [page, component] of [
    [sessionsPage, 'SessionsClient'],
    [cloudPage, 'CloudClient'],
  ]) {
    assert.ok(page.includes("from 'next-intl/server'"), 'uses next-intl/server');
    assert.ok(page.includes('setRequestLocale(locale)'), 'sets request locale');
    assert.ok(page.includes(`from '@/components/${component}'`), `renders ${component}`);
    assert.ok(!page.includes('useSearchParams'), 'static export forbids useSearchParams');
    assert.ok(!page.includes('next/headers'), 'no dynamic headers');
    assert.ok(!page.includes('export const dynamic'), 'no dynamic route config');
    assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')), 'no nested dynamic route');
  }
  assert.ok(sidebar.includes("{href: '/sessions', labelKey: 'sessionsC2', icon: 'sessions'}"));
  assert.ok(sidebar.includes("{href: '/cloud', labelKey: 'cloud', icon: 'cloud'}"));
  assert.ok(sidebar.includes("case 'sessions':"));
  assert.ok(sidebar.includes("case 'cloud':"));
  assert.equal(en.Nav.sessionsC2, 'Sessions / C2');
  assert.notEqual(vi.Nav.sessionsC2, en.Nav.sessionsC2);
  assert.ok(en.Nav.cloud && vi.Nav.cloud);
  assert.ok(en.Sessions && vi.Sessions);
  assert.ok(en.Cloud && vi.Cloud);
  assert.ok(en.Cleanup && vi.Cleanup);
  for (const ns of ['Sessions', 'Cloud', 'Cleanup', 'AttackTimeline']) {
    assert.deepEqual(flatten(vi[ns]).sort(), flatten(en[ns]).sort(), `${ns} EN/VI key parity`);
  }
  for (const key of ['title', 'subtitle', 'loading', 'retry', 'securityWarning']) {
    assert.ok(en.Sessions[key] && vi.Sessions[key], `Sessions.${key} exists`);
    assert.notEqual(en.Sessions[key], vi.Sessions[key], `Sessions.${key} translated`);
  }
  for (const key of ['title', 'subtitle', 'loading', 'retry', 'resourcesTitle']) {
    assert.ok(en.Cloud[key] && vi.Cloud[key], `Cloud.${key} exists`);
    assert.notEqual(en.Cloud[key], vi.Cloud[key], `Cloud.${key} translated`);
  }
  for (const key of ['title', 'loading', 'retry', 'allDone', 'incomplete']) {
    assert.ok(en.Cleanup[key] && vi.Cleanup[key], `Cleanup.${key} exists`);
    assert.notEqual(en.Cleanup[key], vi.Cleanup[key], `Cleanup.${key} translated`);
  }
});

test('SessionsClient covers profiles, sessions, actions, approvals and redacted logs', () => {
  assert.ok(sessionsClient.includes("'use client'"));
  assert.ok(sessionsClient.includes("useTranslations('Sessions')"));
  for (const fn of [
    'listServiceProfiles',
    'listEngagements',
    'listSegments',
    'listSessions',
    'createServiceSession',
    'createSessionAction',
    'stopSession',
    'rotateSession',
    'listSessionActions',
    'getSessionLogs',
    'approveApproval',
  ]) {
    assert.ok(sessionsClient.includes(fn), `SessionsClient uses ${fn}`);
  }
  for (const helper of [
    'sessionStatusKey',
    'sessionHealthKey',
    'serviceKindKey',
    'sessionOpKey',
    'sessionActionStatusKey',
    'parseJsonObjectInput',
    'buildSessionActionBody',
    'stepUpFromError',
    'capFromError',
  ]) {
    assert.ok(sessionsClient.includes(helper), `SessionsClient uses ${helper}`);
  }
  assert.ok(sessionsClient.includes("useTranslations('Sessions')"));
  assert.ok(sessionsClient.includes('ApiUnavailable'));
  assert.ok(sessionsClient.includes('EmptyState'));
  assert.ok(sessionsClient.includes('ErrorState'));
  assert.ok(sessionsClient.includes('Skeleton'));
  assert.ok(sessionsClient.includes('ConfirmDialog'));
  assert.ok(sessionsClient.includes('approval_id') || sessionsClient.includes('approvalId'));
  assert.ok(sessionsClient.includes('stepUp.approvalId'));
  assert.ok(sessionsClient.includes('stepUp.approvalHash'));
  assert.ok(sessionsClient.includes('stepUp.requiredClasses'));
  assert.ok(sessionsClient.includes('stepUp.reason'));
  assert.ok(sessionsClient.includes("t('approveAndRetry')"));
  assert.ok(sessionsClient.includes('capReachedTitle'));
  assert.ok(sessionsClient.includes('labOnlyDenied'));
  assert.ok(sessionsClient.includes('labDefaultDenied'));
  assert.ok(sessionsClient.includes('window.history.replaceState'));
  assert.ok(sessionsClient.includes("queryParam('session')"));
  assert.ok(!sessionsClient.includes('dangerouslySetInnerHTML'));
  assert.ok(!sessionsClient.includes('localStorage'));
  assert.ok(!sessionsClient.includes('console.log'));
  assert.ok(!sessionsClient.includes('type="password"'));
  assert.ok(sessionsClient.includes('{logsText}'));
  assert.ok(!sessionsClient.includes('<h4'));
  assert.ok(!sessionsClient.includes('marked('));
});

test('CloudClient and CleanupPanel render masked resources, credentials and attestation', () => {
  assert.ok(cloudClient.includes("'use client'"));
  assert.ok(cloudClient.includes("useTranslations('Cloud')"));
  for (const fn of [
    'listCloudResources',
    'listCloudCredentialsVault',
    'listRunsByEngagement',
    'revokeCloudCredential',
    'listEngagements',
  ]) {
    assert.ok(cloudClient.includes(fn), `CloudClient uses ${fn}`);
  }
  for (const helper of [
    'cloudResourceStatusKey',
    'cleanupStatusKey',
    'providerKey',
    'maskedSecretText',
  ]) {
    assert.ok(cloudClient.includes(helper), `CloudClient uses ${helper}`);
  }
  assert.ok(cloudClient.includes('CleanupPanel'));
  assert.ok(cloudClient.includes("queryParam('engagement_id')"));
  assert.ok(cloudClient.includes("queryParam('resource')"));
  assert.ok(cloudClient.includes("queryParam('run_id')"));
  assert.ok(cloudClient.includes('filterStatus'));
  assert.ok(cloudClient.includes('filterProvider'));
  assert.ok(cloudClient.includes("t('tags')"));
  assert.ok(cloudClient.includes('cleanup_action_status'));
  assert.ok(cloudClient.includes('cleanup_action_id'));
  assert.ok(cloudClient.includes('credential_ref'));
  assert.ok(cloudClient.includes("t('secretMasked')") || cloudClient.includes('maskedSecretText'));
  assert.ok(cloudClient.includes("pathname: '/settings/cloud'"));
  assert.ok(cloudClient.includes("pathname: '/vault'"));
  assert.ok(cloudClient.includes('ConfirmDialog'));
  assert.ok(cloudClient.includes('ApiUnavailable'));
  assert.ok(cloudClient.includes('EmptyState'));
  assert.ok(cloudClient.includes('ErrorState'));
  assert.ok(cloudClient.includes('Skeleton'));
  assert.ok(!cloudClient.includes('dangerouslySetInnerHTML'));
  assert.ok(!cloudClient.includes('localStorage'));
  assert.ok(!cloudClient.includes('console.log'));
  assert.ok(!cloudClient.includes('<h4'));

  assert.ok(cleanupPanel.includes("'use client'"));
  assert.ok(cleanupPanel.includes("useTranslations('Cleanup')"));
  assert.ok(cleanupPanel.includes('getRunCleanup('));
  assert.ok(cleanupPanel.includes('cleanupReportSummary('));
  assert.ok(cleanupPanel.includes('cleanupStatusKey'));
  assert.ok(cleanupPanel.includes("t('allDone')"));
  assert.ok(cleanupPanel.includes("t('incomplete')"));
  assert.ok(cleanupPanel.includes('action.attestation'));
  assert.ok(cleanupPanel.includes('action.command'));
  assert.ok(cleanupPanel.includes('ApiUnavailable'));
  assert.ok(cleanupPanel.includes('EmptyState'));
  assert.ok(cleanupPanel.includes('ErrorState'));
  assert.ok(cleanupPanel.includes('Skeleton'));
  assert.ok(!cleanupPanel.includes('dangerouslySetInnerHTML'));
  assert.ok(!cleanupPanel.includes('<h4'));
});

test('M7 settings pages, Sidebar and RunView/AttackTimeline are extended without duplicates', () => {
  assert.ok(cloudLab.includes("from '@/lib/api'"));
  assert.ok(cloudLab.includes("t('openCloudPage')"));
  assert.ok(cloudLab.includes("t('vaultHint')"));
  assert.ok(cloudLab.includes("t('credentialRef')"));
  assert.ok(cloudLab.includes('credential.credential_ref'));
  assert.ok(lab.includes("t('openSessionsC2')"));
  assert.ok(lab.includes("t('badgeLabOnly')"));
  assert.ok(lab.includes("t('badgeLabDefault')"));
  assert.ok(lab.includes('service.capabilities'));

  assert.ok(timeline.includes('getRunCleanup('));
  assert.ok(timeline.includes('tacticKey'));
  assert.ok(timeline.includes('ATTACK_TACTICS'));
  assert.ok(timeline.includes("t('filterTactic')"));
  assert.ok(timeline.includes("t('evasion')"));
  assert.ok(timeline.includes("t('detectionRules')"));
  assert.ok(timeline.includes("t('cleanupAllDone')"));
  assert.ok(timeline.includes('item.detection_rules'));
  assert.ok(timeline.includes('item.cleanup_action_status'));
  assert.ok(timeline.includes('listRunCleanupActions('));
  assert.ok(timeline.includes('action.attestation'));
  assert.ok(timeline.includes('action.command'));
  assert.ok(!timeline.includes('dangerouslySetInnerHTML'));
  assert.ok(!timeline.includes('<h4'));

  assert.ok(runView.includes("import AttackTimeline from '@/components/AttackTimeline'"));
  assert.ok(runView.includes('<AttackTimeline runId={runId} />'));
  assert.ok(runView.includes("t('openSessionsC2')"));
  assert.ok(runView.includes("t('openCloudResources')"));
  assert.ok(runView.includes("pathname: '/sessions'"));
  assert.ok(runView.includes("pathname: '/cloud'"));
  assert.ok(!runView.includes('<h4'));
});

test('static export includes EN/VI sessions and cloud pages after build', () => {
  if (!exists('../out')) return;
  for (const [locale, sessionsMarker, cloudMarker] of [
    ['en', 'Sessions / C2', 'Cloud resources'],
    ['vi', 'Phiên / C2', 'Tài nguyên cloud'],
  ]) {
    assert.ok(exists(`../out/${locale}/sessions.html`), `${locale}/sessions.html exported`);
    assert.ok(exists(`../out/${locale}/cloud.html`), `${locale}/cloud.html exported`);
    const sessionsHtml = read(`../out/${locale}/sessions.html`);
    const cloudHtml = read(`../out/${locale}/cloud.html`);
    assert.ok(sessionsHtml.includes('/_next/static'), `${locale} sessions has a Next shell`);
    assert.ok(cloudHtml.includes('/_next/static'), `${locale} cloud has a Next shell`);
    assert.ok(sessionsHtml.includes(sessionsMarker), `${locale} sessions has localized content`);
    assert.ok(cloudHtml.includes(cloudMarker), `${locale} cloud has localized content`);
  }
});

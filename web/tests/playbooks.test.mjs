import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {ApiError, parseErrorEnvelope} from '../lib/apiErrors.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const page = read('../app/[locale]/playbooks/page.tsx');
const client = read('../components/PlaybooksClient.tsx');
const timeline = read('../components/AttackTimeline.tsx');
const runView = read('../components/RunView.tsx');
const sidebar = read('../components/Sidebar.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const pathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const spec = read('../e2e/playbooks.spec.ts');

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, key) : [key];
  });
}

test('apiPaths builds encoded playbook and ATT&CK timeline routes', () => {
  assert.equal(apiPaths.playbooks(), '/api/v1/playbooks');
  assert.equal(
    apiPaths.playbooks({profile: 'apt', enabled: false}),
    '/api/v1/playbooks?profile=apt&enabled=false',
  );
  assert.equal(apiPaths.playbook('pb/1'), '/api/v1/playbooks/pb%2F1');
  assert.equal(apiPaths.playbookEnabled('pb/1'), '/api/v1/playbooks/pb%2F1/enabled');
  assert.equal(
    apiPaths.engagementPlaybookRuns('eng/1'),
    '/api/v1/engagements/eng%2F1/playbook-runs',
  );
  assert.equal(
    apiPaths.engagementAttackSteps('eng 1', {technique: 'T1046', limit: 5}),
    '/api/v1/engagements/eng%201/attack-steps?technique=T1046&limit=5',
  );
  assert.equal(apiPaths.runPlaybookRuns('run/1'), '/api/v1/runs/run%2F1/playbook-runs');
  assert.equal(
    apiPaths.runAttackSteps('run/1', {technique: 'T1046', limit: 10}),
    '/api/v1/runs/run%2F1/attack-steps?technique=T1046&limit=10',
  );
  assert.equal(apiPaths.runPersistence('run/1'), '/api/v1/runs/run%2F1/persistence');
  assert.equal(apiPaths.runCleanupActions('run/1'), '/api/v1/runs/run%2F1/cleanup-actions');
  for (const key of [
    'playbooks',
    'playbook',
    'playbookEnabled',
    'engagementPlaybookRuns',
    'engagementAttackSteps',
    'runPlaybookRuns',
    'runAttackSteps',
    'runPersistence',
    'runCleanupActions',
  ]) {
    assert.ok(pathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
  for (const name of ['PlaybooksQuery', 'AttackStepsQuery']) {
    assert.ok(pathsDts.includes(`export type ${name}`), `apiPaths.d.mts declares ${name}`);
  }
});

test('API client exports typed playbook and timeline clients', () => {
  for (const fn of [
    'listPlaybooks',
    'getPlaybook',
    'setPlaybookEnabled',
    'startPlaybookRun',
    'listRunPlaybookRuns',
    'listRunAttackSteps',
    'listEngagementAttackSteps',
    'listRunPersistence',
    'listRunCleanupActions',
  ]) {
    assert.ok(api.includes(`export function ${fn}(`), `api exports ${fn}`);
  }
  assert.ok(api.includes('apiPaths.playbooks(params)'));
  assert.ok(api.includes('apiPaths.playbookEnabled(id)'));
  assert.ok(api.includes('apiPaths.engagementPlaybookRuns(engagementId)'));
  assert.ok(api.includes('apiPaths.runAttackSteps(runId, params)'));
  assert.ok(api.includes('apiPaths.runPersistence(runId)'));
  for (const name of [
    'PlaybookDetail',
    'PlaybookSummary',
    'PlaybookRun',
    'PlaybookSpec',
    'AttackStep',
    'PersistenceItem',
    'CleanupActionView',
  ]) {
    assert.ok(types.includes(`export type ${name}`), `types declares ${name}`);
  }
});

test('playbook page is static-export compatible and linked from navigation', () => {
  assert.ok(page.includes("from 'next-intl/server'"));
  assert.ok(page.includes('setRequestLocale(locale)'));
  assert.ok(page.includes('PlaybooksClient'));
  assert.ok(!page.includes('next/headers'));
  assert.ok(!page.includes('export const dynamic'));
  assert.ok(sidebar.includes("{href: '/playbooks', labelKey: 'playbooks', icon: 'playbooks'}"));
  assert.ok(sidebar.includes("case 'playbooks':"));
  assert.equal(en.Nav.playbooks, 'Playbooks');
  assert.notEqual(vi.Nav.playbooks, en.Nav.playbooks);
});

test('PlaybooksClient uses safe controls, no secrets and explicit states', () => {
  assert.ok(client.includes("'use client'"));
  assert.ok(client.includes("useTranslations('Playbooks')"));
  assert.ok(client.includes('listPlaybooks('));
  assert.ok(client.includes('getPlaybook('));
  assert.ok(client.includes('startPlaybookRun('));
  assert.ok(client.includes('setPlaybookEnabled('));
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes('type="password"'));
  assert.ok(!client.toLowerCase().includes('password input'));
  assert.ok(client.includes('credentialRefHint'));
  assert.ok(client.includes('aria-pressed={active}'));
  assert.ok(client.includes('playbookEnvironmentLabel'));
  for (const key of ['environmentLab', 'environmentProduction', 'environmentAny']) {
    assert.ok(client.includes(`t('${key}')`), `environment label uses ${key}`);
  }
  assert.ok(client.includes("trustTone(item.trust)"));
  assert.ok(client.includes("item.license || '—'"));
  assert.ok(client.includes("options.length > 0"));
  assert.ok(client.includes("starting ? t('starting') : t('startRun')"));
  assert.ok(client.includes("t('emptyTitle')"));
  assert.ok(client.includes("t('loadError')"));
  assert.ok(client.includes('role="alert"'));
  assert.ok(
    client.includes("href={{pathname: '/runs', query: {id: started.run_id}}}"),
  );
  assert.ok(!client.includes('color-only'));
});

test('AttackTimeline renders read-only ATT&CK, persistence and cleanup attestation', () => {
  assert.ok(timeline.includes("useTranslations('AttackTimeline')"));
  assert.ok(timeline.includes('listRunPlaybookRuns('));
  assert.ok(timeline.includes('listRunAttackSteps('));
  assert.ok(timeline.includes('listRunPersistence('));
  assert.ok(timeline.includes('listRunCleanupActions('));
  assert.ok(!timeline.includes('dangerouslySetInnerHTML'));
  assert.ok(timeline.includes('playbook_run_id'));
  assert.ok(timeline.includes('const attackGroups'));
  assert.ok(timeline.includes('runsByID.get(key)'));
  assert.ok(timeline.includes("t('unlinkedSteps')"));
  assert.ok(timeline.includes('step.evidence_refs'));
  assert.ok(!timeline.includes('evidence_ref_json'));
  assert.ok(timeline.includes('action.attestation'));
  assert.ok(timeline.includes('action.command'));
  assert.ok(timeline.includes("href={{pathname: '/runs', query: {id: runId}}}"));
  assert.ok(timeline.includes("t('openGraph')"));
  assert.ok(timeline.includes("t('emptyTitle')"));
  assert.ok(timeline.includes("t('loadError')"));
  assert.ok(runView.includes("import AttackTimeline from '@/components/AttackTimeline'"));
  assert.ok(runView.includes('<AttackTimeline runId={runId} />'));
  assert.ok(runView.includes("t('attackTitle')"));
});

test('EN/VI playbook and timeline messages have parity and independent copy', () => {
  assert.deepEqual(flatten(vi.Playbooks).sort(), flatten(en.Playbooks).sort());
  assert.deepEqual(flatten(vi.AttackTimeline).sort(), flatten(en.AttackTimeline).sort());
  for (const key of ['title', 'subtitle', 'loadError', 'emptyTitle', 'startRun', 'runError']) {
    assert.ok(en.Playbooks[key] && vi.Playbooks[key], `Playbooks.${key} exists`);
    assert.notEqual(en.Playbooks[key], vi.Playbooks[key], `Playbooks.${key} translated`);
  }
  for (const key of ['title', 'subtitle', 'loadError', 'emptyTitle', 'attestation', 'cleanup']) {
    assert.ok(en.AttackTimeline[key] && vi.AttackTimeline[key], `AttackTimeline.${key} exists`);
    assert.notEqual(en.AttackTimeline[key], vi.AttackTimeline[key], `AttackTimeline.${key} translated`);
  }
  for (const key of ['attackTitle', 'attackSubtitle']) {
    assert.ok(en.Runs[key] && vi.Runs[key], `Runs.${key} exists`);
    assert.notEqual(en.Runs[key], vi.Runs[key], `Runs.${key} translated`);
  }
  const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const key of ['techniqueCount', 'runsCount', 'paramPlaceholder']) {
    assert.deepEqual(placeholders(vi.Playbooks[key]), placeholders(en.Playbooks[key]));
  }
});

test('Playwright playbooks spec follows the static-export mocked-API pattern', () => {
  assert.ok(spec.includes("const OUT_DIR = resolve(process.cwd(), 'out')"));
  assert.ok(spec.includes('SKIP: static export pages'));
  assert.ok(spec.includes("'en/playbooks'"));
  assert.ok(spec.includes("'vi/playbooks'"));
  assert.ok(spec.includes('page.route'));
  assert.ok(spec.includes('/api/v1/playbooks'));
  assert.ok(spec.includes('/playbook-runs'));
  assert.ok(spec.includes('attack-steps'));
  assert.ok(spec.includes('cleanup-actions'));
  assert.ok(spec.includes('trackErrors'));
  assert.ok(spec.includes('id=run-pb-1'));
  assert.ok(spec.includes("getByRole('heading', {name: 'ATT&CK / Playbooks'})"));
});

test('static export includes EN/VI playbooks pages after build', () => {
  if (!exists('../out')) return;
  for (const [locale, marker] of [
    ['en', 'Playbooks'],
    ['vi', 'Kịch bản'],
  ]) {
    assert.ok(exists(`../out/${locale}/playbooks.html`), `${locale}/playbooks.html exported`);
    const html = read(`../out/${locale}/playbooks.html`);
    assert.ok(html.includes('/_next/static'), `${locale} playbooks has a Next shell`);
    assert.ok(html.includes(marker), `${locale} playbooks has localized content`);
  }
});

test('parseErrorEnvelope still surfaces structured run rejection codes', () => {
  const disabled = parseErrorEnvelope(
    409,
    JSON.stringify({error: {code: 'playbook_disabled', message: 'playbook is disabled'}}),
  );
  assert.ok(disabled instanceof ApiError);
  assert.equal(disabled.status, 409);
  assert.equal(disabled.code, 'playbook_disabled');
  assert.equal(disabled.message, 'playbook is disabled');
});

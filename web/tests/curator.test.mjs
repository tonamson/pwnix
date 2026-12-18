import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {parseCuratorRoutingText} from '../lib/curator.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('apiPaths exposes curator settings, status, runs and control routes', () => {
  assert.equal(
    apiPaths.cveResearchCuratorSettings(),
    '/api/v1/settings/cve-research/curator',
  );
  assert.equal(apiPaths.curatorStatus(), '/api/v1/curator/status');
  assert.equal(apiPaths.curatorRunTrigger(), '/api/v1/curator/run');
  assert.equal(apiPaths.curatorPause(), '/api/v1/curator/pause');
  assert.equal(apiPaths.curatorResume(), '/api/v1/curator/resume');
  assert.equal(apiPaths.curatorStop(), '/api/v1/curator/stop');
  assert.equal(apiPaths.curatorRun('run/1 ?x'), '/api/v1/curator/runs/run%2F1%20%3Fx');
  assert.equal(apiPaths.curatorRuns(), '/api/v1/curator/runs');
  assert.equal(
    apiPaths.curatorRuns({limit: 20, offset: 40, status: 'paused'}),
    '/api/v1/curator/runs?limit=20&offset=40&status=paused',
  );
  assert.equal(
    apiPaths.curatorRuns({limit: '', offset: null, status: undefined}),
    '/api/v1/curator/runs',
  );
});

test('Curator page, dashboard controls and run detail query param', () => {
  const page = read('../app/[locale]/curator/page.tsx');
  assert.ok(page.includes('CuratorClient'));
  assert.ok(page.includes('setRequestLocale(locale)'));

  const component = read('../components/CuratorClient.tsx');
  assert.ok(component.includes('<h1'), 'Curator renders a page h1');
  assert.ok(component.includes('getCuratorStatus') && component.includes('listCuratorRuns'));
  assert.ok(component.includes('getCuratorRun'), 'run detail is fetched on demand');
  assert.ok(component.includes("queryParam('run')"), 'run detail supports ?run= query param');
  assert.ok(component.includes('runCurator') && component.includes('pauseCurator'));
  assert.ok(component.includes('resumeCurator') && component.includes('stopCurator'));
  assert.ok(component.includes('<ConfirmDialog'), 'controls use confirmation dialogs');
  assert.ok(component.includes('pending_no_poc'), 'pending no-PoC list is rendered');
  assert.ok(
    component.includes("pathname: '/cve-library', query: {id: item.cve_id}"),
    'pending list links to CVE Library detail',
  );
  assert.ok(component.includes('paginationShowing'), 'recent runs paginate');
  assert.ok(!component.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(component));
});

test('CVE Research settings includes curator settings section without sending paused', () => {
  const component = read('../components/CveResearchClient.tsx');
  assert.ok(component.includes('getCuratorSettings'));
  assert.ok(component.includes('updateCuratorSettings'));
  assert.ok(component.includes('parseCuratorRoutingText'));
  assert.ok(component.includes('curatorTitle'));
  assert.ok(component.includes('curatorModelRouting'));
  assert.ok(component.includes('curatorSourcesLabel'));
  assert.ok(component.includes('interval_minutes'));
  assert.ok(component.includes('token_budget_per_run'));
  // The settings payload must not include paused (server rejects it).
  const payloadStart = component.indexOf('const payload: CuratorSettingsInput = {');
  const payloadEnd = component.indexOf('};', payloadStart);
  assert.ok(payloadStart >= 0 && payloadEnd > payloadStart);
  assert.ok(!component.slice(payloadStart, payloadEnd).includes('paused'));
});

test('parseCuratorRoutingText mirrors curator model routing validation', () => {
  assert.deepEqual(parseCuratorRoutingText(''), {ok: true, routing: {}});
  assert.deepEqual(parseCuratorRoutingText('  {}  '), {ok: true, routing: {}});
  assert.deepEqual(
    parseCuratorRoutingText(
      '{"curator":{"provider_profile_id":"p1","model":" m1 ","profile_id":"p1"}}',
    ),
    {
      ok: true,
      routing: {curator: {provider_profile_id: 'p1', model: 'm1', profile_id: 'p1'}},
    },
  );
  const invalid = [
    'not-json',
    '[]',
    'null',
    '"text"',
    '{"":{"model":"m"}}',
    '{"bad role":{"model":"m"}}',
    '{"curator":{}}',
    '{"curator":{"api_key":"sk-secret"}}',
    '{"curator":{"model":123}}',
    '{"curator":"model"}',
    '{"curator":{"provider_profile_id":"p1","profile_id":"p2"}}',
    '{"curator":{"model":"m"}," curator":{"model":"n"}}',
    JSON.stringify(
      Object.fromEntries(
        Array.from({length: 33}, (_, index) => [`role${index}`, {model: 'm'}]),
      ),
    ),
  ];
  for (const value of invalid) {
    assert.deepEqual(parseCuratorRoutingText(value), {ok: false, routing: null}, value);
  }
});

test('Curator and curator settings EN/VI keys exist', () => {
  for (const key of [
    'title',
    'controlsTitle',
    'updateNow',
    'pause',
    'resume',
    'stop',
    'confirmPauseTitle',
    'confirmStopDescription',
    'settingsTitle',
    'modelRouting',
    'statsTitle',
    'lastRunTitle',
    'pendingTitle',
    'runsTitle',
    'runDetailTitle',
  ]) {
    assert.ok(en.Curator[key], `en Curator.${key} missing`);
    assert.ok(vi.Curator[key], `vi Curator.${key} missing`);
  }
  for (const key of [
    'curatorTitle',
    'curatorEnabled',
    'curatorInterval',
    'curatorInitialBackfillDays',
    'curatorPendingRecheckDays',
    'curatorMaxItemsPerRun',
    'curatorTokenBudgetPerRun',
    'curatorSourcesLabel',
    'curatorModelRouting',
    'curatorSave',
  ]) {
    assert.ok(en.CveResearch[key], `en CveResearch.${key} missing`);
    assert.ok(vi.CveResearch[key], `vi CveResearch.${key} missing`);
  }
});

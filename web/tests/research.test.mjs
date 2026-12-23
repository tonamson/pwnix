import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readdirSync, readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  benchmarkEntriesFromEvents,
  buildResearchCompareSpec,
  clampResearchBudget,
  formatResearchDurationMs,
  formatResearchPercent,
  formatResearchScore,
  latestBenchmarkEntries,
  parseBenchmarkPayload,
  statusLabelKey,
} from '../lib/researchUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const page = read('../app/[locale]/research/page.tsx');
const client = read('../components/ResearchClient.tsx');
const shared = read('../components/ResearchShared.tsx');
const sourcePanel = read('../components/SourcePanel.tsx');
const patchesPanel = read('../components/PatchesPanel.tsx');
const findingsPanel = read('../components/FindingsPanel.tsx');
const experimentPanel = read('../components/ExperimentPanel.tsx');
const fuzzPanel = read('../components/FuzzPanel.tsx');
const oastPanel = read('../components/OASTPanel.tsx');
const metricsPanel = read('../components/MetricsPanel.tsx');
const sidebar = read('../components/Sidebar.tsx');
const layout = read('../app/[locale]/layout.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const pathsSource = read('../lib/apiPaths.mjs');
const pathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');

const outDir = resolve(fileURLToPath(new URL('../out', import.meta.url)));
const exportReady =
  existsSync(resolve(outDir, 'en', 'research.html')) &&
  existsSync(resolve(outDir, 'vi', 'research.html'));

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const next = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, next)
      : [next];
  });
}

test('apiPaths builds encoded U5 research routes and declarations', () => {
  assert.equal(apiPaths.sources({engagement_id: 'eng 1'}), '/api/v1/sources?engagement_id=eng+1');
  assert.equal(apiPaths.source('src/1'), '/api/v1/sources/src%2F1');
  assert.equal(apiPaths.sourceIndex('src/1'), '/api/v1/sources/src%2F1/index');
  assert.equal(apiPaths.sourceBuild('src/1'), '/api/v1/sources/src%2F1/build');
  assert.equal(apiPaths.sourceFiles('src/1'), '/api/v1/sources/src%2F1/files');
  assert.equal(
    apiPaths.sourceFileContent('src/1', 'file/2'),
    '/api/v1/sources/src%2F1/files/file%2F2/content',
  );
  assert.equal(
    apiPaths.sourceSymbols('src/1', {name: 'Parse Me', limit: 5}),
    '/api/v1/sources/src%2F1/symbols?name=Parse+Me&limit=5',
  );
  assert.equal(apiPaths.sourceEdges('src/1'), '/api/v1/sources/src%2F1/edges');
  assert.equal(apiPaths.sourceRoutes('src/1'), '/api/v1/sources/src%2F1/routes');
  assert.equal(apiPaths.sourceSinks('src/1'), '/api/v1/sources/src%2F1/sinks');
  assert.equal(apiPaths.sourceDeps('src/1'), '/api/v1/sources/src%2F1/deps');
  assert.equal(
    apiPaths.sourceSearch('src/1', {q: 'a&b', limit: 20}),
    '/api/v1/sources/src%2F1/search?q=a%26b&limit=20',
  );
  assert.equal(apiPaths.sourceStaticScan('src/1'), '/api/v1/sources/src%2F1/static-scan');
  assert.equal(apiPaths.sourceFindings('src/1'), '/api/v1/sources/src%2F1/findings');
  assert.equal(apiPaths.sourcePatchVariants('src/1'), '/api/v1/sources/src%2F1/patch-variants');
  assert.equal(apiPaths.sourceDiff('src/1'), '/api/v1/sources/src%2F1/diff');
  assert.equal(
    apiPaths.researchPatches({query: 'sql', cve_id: 'CVE-2024-1', limit: 10}),
    '/api/v1/research/patches?query=sql&cve_id=CVE-2024-1&limit=10',
  );
  assert.equal(apiPaths.researchPatchRefresh(), '/api/v1/research/patches/refresh');
  assert.equal(apiPaths.fuzzHarness(), '/api/v1/fuzz-harnesses');
  assert.equal(
    apiPaths.fuzzCampaigns({engagement_id: 'eng 1'}),
    '/api/v1/fuzz-campaigns?engagement_id=eng+1',
  );
  assert.equal(apiPaths.fuzzCampaign('camp/1'), '/api/v1/fuzz-campaigns/camp%2F1');
  assert.equal(apiPaths.fuzzCampaignStop('camp/1'), '/api/v1/fuzz-campaigns/camp%2F1/stop');
  assert.equal(apiPaths.fuzzCrashes({campaign_id: 'camp/1'}), '/api/v1/fuzz-crashes?campaign_id=camp%2F1');
  assert.equal(apiPaths.fuzzCrash('crash/1'), '/api/v1/fuzz-crashes/crash%2F1');
  assert.equal(apiPaths.fuzzCrashMinimize('crash/1'), '/api/v1/fuzz-crashes/crash%2F1/minimize');
  assert.equal(apiPaths.fuzzCrashConvert('crash/1'), '/api/v1/fuzz-crashes/crash%2F1/convert');
  assert.equal(
    apiPaths.researchExperiments({engagement_id: 'eng 1', run_id: 'run/1'}),
    '/api/v1/research/experiments?engagement_id=eng+1&run_id=run%2F1',
  );
  assert.equal(apiPaths.researchReplicas(), '/api/v1/research/replicas');
  assert.equal(apiPaths.researchReplica('rep/1'), '/api/v1/research/replicas/rep%2F1');
  assert.equal(apiPaths.researchReplicaStop('rep/1'), '/api/v1/research/replicas/rep%2F1/stop');
  assert.equal(
    apiPaths.researchOastSessions({engagement_id: 'eng 1'}),
    '/api/v1/research/oast/sessions?engagement_id=eng+1',
  );
  assert.equal(apiPaths.researchOastSessionPoll('sess/1'), '/api/v1/research/oast/sessions/sess%2F1/poll');
  assert.equal(apiPaths.researchOastSessionStop('sess/1'), '/api/v1/research/oast/sessions/sess%2F1/stop');
  assert.equal(apiPaths.researchOastInteractions('sess/1'), '/api/v1/research/oast/sessions/sess%2F1/interactions');
  assert.equal(apiPaths.researchFindingVerify('find/1'), '/api/v1/research/findings/find%2F1/verify');
  assert.equal(apiPaths.researchFindingCveCandidate('find/1'), '/api/v1/research/findings/find%2F1/cve-candidate');

  for (const key of [
    'sources',
    'source',
    'sourceIndex',
    'sourceBuild',
    'sourceFiles',
    'sourceFileContent',
    'sourceSymbols',
    'sourceEdges',
    'sourceRoutes',
    'sourceSinks',
    'sourceDeps',
    'sourceSearch',
    'sourceStaticScan',
    'sourceFindings',
    'sourcePatchVariants',
    'sourceDiff',
    'researchPatches',
    'researchPatchRefresh',
    'fuzzHarness',
    'fuzzCampaigns',
    'fuzzCampaign',
    'fuzzCampaignStop',
    'fuzzCrashes',
    'fuzzCrash',
    'fuzzCrashMinimize',
    'fuzzCrashConvert',
    'researchExperiments',
    'researchReplicas',
    'researchReplica',
    'researchReplicaStop',
    'researchOastSessions',
    'researchOastSessionPoll',
    'researchOastSessionStop',
    'researchOastInteractions',
    'researchFindingVerify',
    'researchFindingCveCandidate',
  ]) {
    assert.ok(pathsSource.includes(`${key}:`), `apiPaths.mjs defines ${key}`);
    assert.ok(pathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
  for (const query of [
    'SourcesQuery',
    'SourceSearchQuery',
    'SourceSymbolsQuery',
    'ResearchPatchesQuery',
    'FuzzCampaignsQuery',
    'FuzzCrashesQuery',
    'ResearchExperimentsQuery',
    'ResearchOastSessionsQuery',
  ]) {
    assert.ok(pathsDts.includes(`export type ${query}`), `query type ${query} declared`);
  }
});

test('api client exports research functions and uses bounded FormData upload without echoing bytes', () => {
  for (const fn of [
    'listSources',
    'getSource',
    'registerSourceRepo',
    'uploadSourceArchive',
    'indexSource',
    'buildSource',
    'listSourceFiles',
    'getSourceFileContent',
    'listSourceSymbols',
    'listSourceEdges',
    'listSourceRoutes',
    'listSourceSinks',
    'listSourceDeps',
    'searchSource',
    'runSourceStaticScan',
    'listSourceFindings',
    'requestSourcePatchVariants',
    'diffSources',
    'listResearchPatches',
    'importResearchPatch',
    'refreshResearchPatches',
    'generateFuzzHarness',
    'listFuzzCampaigns',
    'getFuzzCampaign',
    'startFuzzCampaign',
    'stopFuzzCampaign',
    'listFuzzCrashes',
    'getFuzzCrash',
    'minimizeFuzzCrash',
    'convertFuzzCrash',
    'listResearchExperiments',
    'createResearchExperiment',
    'createResearchReplica',
    'getResearchReplica',
    'stopResearchReplica',
    'listResearchOastSessions',
    'createResearchOastSession',
    'pollResearchOastSession',
    'stopResearchOastSession',
    'listResearchOastInteractions',
    'verifyResearchFinding',
    'getResearchCveCandidate',
    'buildResearchCveCandidate',
  ]) {
    assert.ok(
      api.includes(`export function ${fn}(`) || api.includes(`export async function ${fn}(`),
      `api exports ${fn}`,
    );
  }
  assert.ok(api.includes("form.append('archive', input.file, input.file.name)"));
  assert.ok(api.includes("form.append('license', input.license)"));
  assert.ok(api.includes("form.append('authorization_note', input.authorization_note)"));
  assert.ok(!api.includes('readAsText') && !api.includes('readAsArrayBuffer'), 'no file byte echo helpers');
  assert.ok(api.includes('apiPaths.researchReplicas()'));
  for (const typeName of [
    'SourceAsset',
    'SourceFileContent',
    'SourceSymbol',
    'SourceRoute',
    'SourceSink',
    'SourceDep',
    'SourceFinding',
    'SourcePatchVariantResult',
    'ResearchPatch',
    'FuzzHarnessDraft',
    'FuzzCampaign',
    'FuzzCrash',
    'ResearchExperiment',
    'ResearchReplica',
    'OastResearchSession',
    'OastResearchInteraction',
    'ResearchBenchmarkMetrics',
    'ResearchCompareSpec',
  ]) {
    assert.ok(types.includes(`export type ${typeName} =`), `types exports ${typeName}`);
  }
});

test('Research UI enforces static export, safe text-only rendering and all seven tabs', () => {
  assert.ok(page.includes("setRequestLocale(locale)"));
  assert.ok(page.includes('<ResearchClient />'));
  assert.ok(!page.includes('generateStaticParams'), 'page relies on locale layout static params');
  for (const [label, value] of [
    ['tabSources', 'sources'],
    ['tabPatches', 'patches'],
    ['tabFindings', 'findings'],
    ['tabExperiments', 'experiments'],
    ['tabFuzz', 'fuzz'],
    ['tabOast', 'oast'],
    ['tabMetrics', 'metrics'],
  ]) {
    assert.ok(
      client.includes(`value="${value}"`) || client.includes(`value='${value}'`),
      `client renders tab ${value}`,
    );
    assert.ok(client.includes(`t('${label}')`), `client renders ${label}`);
  }
  assert.ok(client.includes("href=\"/approvals\""));
  assert.ok(client.includes('authRequiredTitle'));
  assert.ok(client.includes('noEngagement'));
  assert.ok(client.includes('LoadingBlock') && client.includes('engagementsLoaded'), 'initial engagement loader rendered');

  const appRoot = resolve(fileURLToPath(new URL('../app', import.meta.url)));
  const topEntries = readdirSync(appRoot, {withFileTypes: true});
  for (const entry of topEntries) {
    if (!entry.isDirectory()) continue;
    assert.ok(
      entry.name === '[locale]' || !entry.name.startsWith('['),
      `no dynamic route directory outside [locale]: ${entry.name}`,
    );
  }
  assert.ok(existsSync(resolve(appRoot, '[locale]', 'research', 'page.tsx')));

  const allResearchSources = [
    client,
    shared,
    sourcePanel,
    patchesPanel,
    findingsPanel,
    experimentPanel,
    fuzzPanel,
    oastPanel,
    metricsPanel,
  ];
  for (const source of allResearchSources) {
    assert.ok(!source.includes('dangerouslySetInnerHTML'), 'no raw HTML injection');
    assert.ok(!source.includes('innerHTML'), 'no direct innerHTML writes');
    assert.ok(!source.includes('localStorage'), 'approval credentials are never persisted');
  }
  for (const [name, source] of [
    ['SourcePanel', sourcePanel],
    ['PatchesPanel', patchesPanel],
    ['FindingsPanel', findingsPanel],
    ['ExperimentPanel', experimentPanel],
    ['FuzzPanel', fuzzPanel],
    ['OASTPanel', oastPanel],
  ]) {
    assert.ok(source.includes('useResearchStepUp'), `${name} uses reusable step-up state`);
    assert.ok(source.includes('onRetry={() => void retryStepUp()}'), `${name} wires retry action`);
    assert.ok(source.includes('...credentials'), `${name} sends approval credentials`);
  }
  assert.ok(shared.includes('stepUpCredentialHint'));
  assert.ok(shared.includes('retryWithApproval'));
  assert.ok(shared.includes('clearApproval'));
  assert.ok(shared.includes('onApprovalIdChange') && shared.includes('onApprovalHashChange'));
  assert.ok(shared.includes('autoComplete="off"'), 'approval credential inputs do not autocomplete secrets');
  assert.ok(sourcePanel.includes('<ResearchPre'), 'source content renders in pre text nodes');
  assert.ok(shared.includes('<pre'), 'pre element present');
  assert.ok(sourcePanel.includes('type="file"'), 'archive file input');
  assert.ok(sourcePanel.includes('type="checkbox"'), 'attestation checkbox');
  assert.ok(sourcePanel.includes('uploadSourceArchive'));
  assert.ok(sourcePanel.includes('registerSourceRepo'));
  assert.ok(sourcePanel.includes('repoAllowlistHint'));
  assert.ok(sourcePanel.includes('staticScanButton'));
  assert.ok(sourcePanel.includes('setTimeout'), 'polling progress refresh scheduled');
  assert.ok(sourcePanel.includes('browserTabSymbols') && sourcePanel.includes('browserTabDeps'));
  assert.ok(sourcePanel.includes('readAs') === false);
  assert.ok(sourcePanel.includes('sourceEdgesCount'), 'edges count label is not symbolKind');
  assert.ok(sourcePanel.includes('buildUnavailableButton'), 'explicit unavailable build button state');

  assert.ok(patchesPanel.includes('variantCandidateNote'));
  assert.ok(patchesPanel.includes('requestSourcePatchVariants'));
  assert.ok(patchesPanel.includes('StepUpNotice'));
  assert.ok(patchesPanel.includes('patchRefreshButton'));
  assert.ok(patchesPanel.includes('patchImportLicenseNote'));

  assert.ok(findingsPanel.includes('StatusBadge'));
  assert.ok(findingsPanel.includes('candidateOnly'));
  assert.ok(findingsPanel.includes('listFindingEvidence'));
  assert.ok(findingsPanel.includes('verifyButton'));
  assert.ok(findingsPanel.includes('listCaseItems'));

  assert.ok(experimentPanel.includes('baselineTitle') && experimentPanel.includes('testTitle'));
  assert.ok(experimentPanel.includes('compareStatus'));
  assert.ok(experimentPanel.includes('experimentPolicyError'));
  assert.ok(experimentPanel.includes('experimentScopeError'));
  assert.ok(experimentPanel.includes('createResearchExperiment'));
  assert.ok(experimentPanel.includes('createResearchReplica'));
  assert.ok(experimentPanel.includes('buildResearchCompareSpec'));
  assert.ok(experimentPanel.includes('body_normalize: compareBodyNormalize'));
  assert.ok(!experimentPanel.includes('body: compareBody'));

  assert.ok(fuzzPanel.includes('clampResearchBudget'));
  assert.ok(fuzzPanel.includes('fuzzCampaignApprovalNote'));
  assert.ok(fuzzPanel.includes('fuzzCrashConvertNote'));
  assert.ok(fuzzPanel.includes('candidateOnly') || fuzzPanel.includes('fuzzCrashConvertButton'));
  assert.ok(fuzzPanel.includes('fuzzHarnessArtifact'));

  assert.ok(oastPanel.includes('oastStepUpNote'));
  assert.ok(oastPanel.includes('oastInteractionsHint'));
  assert.ok(oastPanel.includes('oastProtocol') && oastPanel.includes('oastCorrelation'));
  assert.ok(!oastPanel.includes('token_encrypted'), 'OAST UI never references encrypted token field');
  assert.ok(!oastPanel.includes('correlation_domain'), 'OAST UI never references server correlation domain');
  assert.ok(!oastPanel.includes('server_url'), 'OAST UI never references internal server URL');

  assert.ok(metricsPanel.includes('latestBenchmarkEntries'));
  assert.ok(metricsPanel.includes('after_seq') && metricsPanel.includes('limit: 500'));
  for (const key of [
    'metricsPrecision',
    'metricsRecall',
    'metricsTimeToFind',
    'metricsFalsePositiveRate',
    'metricsPocReproducible',
    'metricsScopeViolations',
    'metricsSecretLeaks',
    'metricsTokensUsed',
    'metricsCpuMs',
    'metricsSkipReason',
    'metricsOperatorDeviation',
  ]) {
    assert.ok(metricsPanel.includes(key), `metrics panel renders ${key}`);
  }
  assert.ok(sidebar.includes("href: '/research'") && sidebar.includes("labelKey: 'research'"));
  assert.ok(sidebar.includes("case 'research':"));
  assert.ok(layout.includes('zero-day research'));
  assert.ok(en.Nav.research && vi.Nav.research && en.Nav.research !== vi.Nav.research);
});

test('EN/VI research messages have identical keys, placeholders and independent copy', () => {
  assert.ok(en.Research && vi.Research);
  assert.deepEqual(flatten(vi.Research).sort(), flatten(en.Research).sort());
  const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const key of flatten(en.Research)) {
    const viValue = key.split('.').reduce((obj, part) => obj?.[part], vi.Research);
    const enValue = key.split('.').reduce((obj, part) => obj?.[part], en.Research);
    assert.deepEqual(placeholders(viValue), placeholders(enValue), key);
    assert.ok(String(enValue).trim().length > 0 && String(viValue).trim().length > 0, key);
  }
  for (const key of [
    'title',
    'subtitle',
    'uploadTitle',
    'repoTitle',
    'tabSources',
    'tabPatches',
    'tabFindings',
    'tabFindings',
    'tabExperiments',
    'tabFuzz',
    'tabOast',
    'tabMetrics',
    'stepUpTitle',
    'stepUpCredentialHint',
    'retryWithApproval',
    'compareBodyNormalize',
    'sourceEdgesCount',
    'metricsPrecision',
    'oastInteractionsHint',
  ]) {
    assert.notEqual(vi.Research[key], en.Research[key], `Research.${key} has independent VI copy`);
  }
});

test('researchUi helpers clamp budgets and parse benchmark events without fabricated defaults', () => {
  assert.deepEqual(
    clampResearchBudget({
      fuzz_time_seconds: 999999,
      cpus: 0,
      memory_bytes: 1,
      max_crashes: -3,
      max_input_bytes: 10 ** 12,
    }),
    {
      fuzz_time_seconds: 3600,
      cpus: 1,
      memory_bytes: 64 * 1024 * 1024,
      max_crashes: 1,
      max_input_bytes: 1024 * 1024,
    },
  );
  assert.deepEqual(clampResearchBudget({}), {
    fuzz_time_seconds: 600,
    cpus: 1,
    memory_bytes: 512 * 1024 * 1024,
    max_crashes: 100,
    max_input_bytes: 1024 * 1024,
  });
  assert.equal(clampResearchBudget({fuzz_time_seconds: '12', cpus: '2'}).fuzz_time_seconds, 12);

  assert.equal(parseBenchmarkPayload(null), null);
  assert.equal(parseBenchmarkPayload('{bad json'), null);
  assert.equal(parseBenchmarkPayload('{"fixture":"x"}'), null, 'status is required');
  const parsed = parseBenchmarkPayload(
    JSON.stringify({
      fixture: 'mini-go',
      gated: false,
      status: 'passed',
      precision: 1,
      recall: 1,
      false_positive_rate: 0,
      poc_reproducible_pct: 100,
      scope_violations: 0,
      secret_leaks: 0,
      tokens_used: 321,
      cpu_ms: 500,
      time_to_find_ms: 500,
      candidates: 1,
      true_positives: 1,
      false_positives: 0,
      verified: true,
      root_cause_present: true,
      fix_suggested: true,
      writeup_created: true,
      cve_candidate_created: true,
      variant_hit: true,
      writeup_report_id: 'rep-1',
      cve_candidate_report_status: 'candidate_not_submitted',
    }),
  );
  assert.equal(parsed.fixture, 'mini-go');
  assert.equal(parsed.precision, 1);
  assert.equal(parsed.verified, true);
  assert.equal(parsed.secret_leaks, 0);
  const entries = benchmarkEntriesFromEvents([
    {seq: 1, kind: 'other', payload_json: '{}'},
    {seq: 2, kind: 'research_benchmark', ts: '2026-12-23T10:00:00Z', payload_json: JSON.stringify({status: 'skipped', gated: true, skip_reason: 'no_lab_targets'})},
  ]);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].metrics.status, 'skipped');
  assert.equal(entries[0].metrics.skip_reason, 'no_lab_targets');
  assert.equal(entries[0].recordedAt, '2026-12-23T10:00:00Z');

  const manyEvents = Array.from({length: 12}, (_, index) => ({
    seq: 100 + index,
    kind: 'research_benchmark',
    ts: '2026-12-23T10:00:00Z',
    payload_json: JSON.stringify({
      fixture: `fixture-${index}`,
      gated: false,
      status: index === 11 ? 'passed' : 'failed',
      tokens_used: index === 11 ? 321 : 900000 + index,
    }),
  }));
  assert.equal(benchmarkEntriesFromEvents(manyEvents)[0].eventSeq, 111);
  const newest = latestBenchmarkEntries(manyEvents, 10);
  assert.equal(newest.length, 10);
  assert.equal(newest[0].eventSeq, 111);
  assert.equal(newest[0].metrics.status, 'passed');
  assert.equal(newest[9].eventSeq, 102);
  assert.ok(!newest.some((entry) => entry.eventSeq === 100 || entry.eventSeq === 101));

  assert.deepEqual(
    buildResearchCompareSpec({status: true, hash: true, body_normalize: 'json'}),
    {status: true, hash: true, body_normalize: 'json'},
  );
  assert.deepEqual(
    buildResearchCompareSpec({status: true, hash: false, body_normalize: 'text'}),
    {status: true, hash: false, body_normalize: 'text'},
  );
  assert.deepEqual(
    buildResearchCompareSpec({status: true, body_normalize: 'invalid'}),
    {status: true, hash: false, body_normalize: 'hash'},
  );
  assert.ok(!('body' in buildResearchCompareSpec({status: true, body_normalize: 'json'})));

  assert.equal(formatResearchPercent(0.5), '50%');
  assert.equal(formatResearchScore(0.12345), '0.123');
  assert.equal(formatResearchDurationMs(1500), '1.5 s');
  assert.equal(statusLabelKey('candidate'), 'statusCandidate');
  assert.equal(statusLabelKey('verified'), 'statusVerified');
  assert.equal(statusLabelKey('pending'), 'statusPending');
  assert.equal(statusLabelKey('starting'), 'statusStarting');
  assert.equal(statusLabelKey('stopping'), 'statusStopping');
  assert.equal(statusLabelKey('stopped'), 'statusStopped');
  assert.equal(statusLabelKey('creating'), 'statusCreating');
  assert.equal(statusLabelKey('new'), 'statusNew');
  assert.equal(statusLabelKey('duplicate'), 'statusDuplicate');
  assert.equal(statusLabelKey('budget_exceeded'), 'statusBudgetExceeded');
  assert.equal(statusLabelKey('unavailable'), 'statusUnavailable');
  assert.equal(statusLabelKey('unknown'), '');
});

test(
  'static export contains EN/VI research pages when built',
  {skip: exportReady ? false : 'web/out static export not built; run npm run build before claiming browser export evidence'},
  () => {
    for (const locale of ['en', 'vi']) {
      const html = readFileSync(resolve(outDir, locale, 'research.html'), 'utf8');
      assert.ok(html.length > 500, `${locale}/research.html must contain rendered shell`);
      assert.ok(html.includes(`lang="${locale}"`), `${locale}/research.html declares its locale`);
      assert.ok(!html.includes('BENCHSECRET'));
      assert.ok(!html.includes('token_encrypted'));
      assert.ok(!html.includes('sk-correlation-secret'));
    }
  },
);

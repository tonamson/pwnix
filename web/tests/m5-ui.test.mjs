import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, statSync} from 'node:fs';
import {join} from 'node:path';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  parseContentDispositionFilename,
  sanitizeDownloadFilename,
} from '../lib/download.mjs';
import {
  AUDIT_EXPORT_LIMIT,
  auditExportQuery,
  defaultSystemLogFilename,
} from '../lib/logs.mjs';
import {
  caseItemStatusPayload,
  reportFindingSections,
  reportSummaryFields,
  selectReportMarkdown,
} from '../lib/report.mjs';
import {paginateRows} from '../lib/stats.mjs';

const read = (relative) =>
  readFileSync(new URL(relative, import.meta.url), 'utf8');
const reports = read('../components/ReportsClient.tsx');
const stats = read('../components/StatsClient.tsx');
const logs = read('../components/LogsClient.tsx');
const apiSource = read('../lib/api.ts');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('apiPaths encodes report list, export, model, rebuild and case-item routes', () => {
  assert.equal(apiPaths.reportsList(), '/api/v1/reports');
  assert.equal(
    apiPaths.reportsList({engagement_id: 'e/1', limit: 20, offset: 40}),
    '/api/v1/reports?engagement_id=e%2F1&limit=20&offset=40',
  );
  assert.equal(apiPaths.runReportModel('r/1'), '/api/v1/runs/r%2F1/report/model');
  assert.equal(apiPaths.runReportRebuild('r 1'), '/api/v1/runs/r%201/report/rebuild');
  assert.equal(
    apiPaths.runReportExport('r/1', {lang: 'vi'}),
    '/api/v1/runs/r%2F1/report/export?lang=vi',
  );
  assert.equal(
    apiPaths.runCaseItem('r/1', 'item 2'),
    '/api/v1/runs/r%2F1/case-items/item%202',
  );
  assert.equal(apiPaths.engagementReport('e/1'), '/api/v1/engagements/e%2F1/report');
  assert.equal(
    apiPaths.engagementReportExport('e/1', {lang: 'en'}),
    '/api/v1/engagements/e%2F1/report/export?lang=en',
  );
});

test('apiPaths encodes stats breakdown and overview queries', () => {
  assert.equal(apiPaths.statsOverview(), '/api/v1/stats/overview');
  assert.equal(
    apiPaths.statsUsage({
      model: 'claude x',
      agent_role: 'recon/lead',
      provider_profile_id: 'p&1',
      since: '2026-01-01T00:00:00Z',
      until: '2026-01-02T00:00:00Z',
      run_id: 'run/1',
      group_by: 'day',
      limit: 100,
      offset: 200,
    }),
    '/api/v1/stats/usage?model=claude+x&agent_role=recon%2Flead&provider_profile_id=p%261&since=2026-01-01T00%3A00%3A00Z&until=2026-01-02T00%3A00%3A00Z&run_id=run%2F1&group_by=day&limit=100&offset=200',
  );
  assert.equal(apiPaths.statsUsage(), '/api/v1/stats/usage');
});

test('apiPaths encodes audit filters, audit export and system log routes', () => {
  const filters = {
    run_id: 'r/1',
    after_seq: 42,
    limit: 100,
    kind: 'report_rebuilt',
    actor_type: 'operator',
    actor_id: 'op 1',
    since: '2026-01-01T00:00:00Z',
    until: '2026-01-02T00:00:00Z',
  };
  const query =
    'run_id=r%2F1&after_seq=42&limit=100&kind=report_rebuilt&actor_type=operator&actor_id=op+1&since=2026-01-01T00%3A00%3A00Z&until=2026-01-02T00%3A00%3A00Z';
  assert.equal(apiPaths.logsEvents(filters), `/api/v1/logs/events?${query}`);
  assert.equal(apiPaths.logsAuditExport(filters), `/api/v1/logs/audit/export?${query}`);
  assert.equal(apiPaths.logsAuditExport(), '/api/v1/logs/audit/export');
  assert.equal(apiPaths.logsSystem(), '/api/v1/logs/system');
  assert.equal(
    apiPaths.logsSystem({file: 'rtd.jsonl.1', limit: 50, level: 'warn'}),
    '/api/v1/logs/system?file=rtd.jsonl.1&limit=50&level=warn',
  );
  assert.equal(
    apiPaths.logsSystemExport({file: 'rtw.jsonl'}),
    '/api/v1/logs/system/export?file=rtw.jsonl',
  );
});

test('stats pagination trims the lookahead row and derives hasNext from it', () => {
  const middle = Array.from({length: 101}, (_, index) => ({id: index}));
  const firstPage = paginateRows(middle, 100);
  assert.equal(firstPage.visible.length, 100);
  assert.equal(firstPage.visible[99].id, 99);
  assert.equal(firstPage.hasNext, true);

  const exact = Array.from({length: 100}, (_, index) => ({id: index}));
  const exactPage = paginateRows(exact, 100);
  assert.equal(exactPage.visible.length, 100);
  assert.equal(exactPage.hasNext, false);

  const short = paginateRows([{id: 1}, {id: 2}], 100);
  assert.equal(short.visible.length, 2);
  assert.equal(short.hasNext, false);

  const empty = paginateRows([], 100);
  assert.deepEqual(empty.visible, []);
  assert.equal(empty.hasNext, false);
  assert.equal(paginateRows(null, 100).hasNext, false);
  assert.equal(paginateRows([], 0).hasNext, false);
});

test('audit export query ignores page limit and keeps all other filters', () => {
  const applied = {
    run_id: 'run-1',
    after_seq: 42,
    limit: 100,
    kind: 'report_rebuilt',
    actor_type: 'operator',
    actor_id: 'op-1',
    since: '2026-01-01T00:00:00Z',
    until: '2026-01-02T00:00:00Z',
  };
  const exported = auditExportQuery(applied);
  assert.equal(exported.limit, AUDIT_EXPORT_LIMIT);
  assert.equal(exported.limit, 10000);
  assert.equal(exported.run_id, 'run-1');
  assert.equal(exported.after_seq, 42);
  assert.equal(exported.kind, 'report_rebuilt');
  assert.equal(exported.actor_type, 'operator');
  assert.equal(exported.actor_id, 'op-1');
  assert.equal(exported.since, '2026-01-01T00:00:00Z');
  assert.equal(exported.until, '2026-01-02T00:00:00Z');
  assert.equal(applied.limit, 100, 'input query is not mutated');
  assert.equal(auditExportQuery({run_id: 'r'}).limit, 10000);
  assert.equal(auditExportQuery().limit, 10000);
});

test('system log fallback filename avoids duplicate .jsonl extensions', () => {
  assert.equal(defaultSystemLogFilename(''), 'system-logs.jsonl');
  assert.equal(defaultSystemLogFilename('rtw.jsonl'), 'rtw.jsonl');
  assert.equal(defaultSystemLogFilename('rtd.jsonl.1'), 'rtd.jsonl.1');
  assert.equal(defaultSystemLogFilename('app.log'), 'app.log.jsonl');
  assert.equal(defaultSystemLogFilename('archive'), 'archive.jsonl');
});

test('download filename parsing handles headers, RFC 5987 and unsafe paths', () => {
  assert.equal(
    parseContentDispositionFilename('attachment; filename="report-run-1.zip"'),
    'report-run-1.zip',
  );
  assert.equal(
    parseContentDispositionFilename('attachment; filename=audit-events.jsonl'),
    'audit-events.jsonl',
  );
  assert.equal(
    parseContentDispositionFilename("attachment; filename*=UTF-8''report%20run.zip"),
    'report run.zip',
  );
  assert.equal(
    parseContentDispositionFilename('attachment; filename="../../etc/passwd"'),
    'passwd',
  );
  assert.equal(
    parseContentDispositionFilename('attachment; filename="evil\r\nSet-Cookie: x=1"'),
    'evilSet-Cookie: x=1',
  );
  assert.equal(parseContentDispositionFilename('attachment'), '');
  assert.equal(parseContentDispositionFilename(''), '');
  assert.equal(sanitizeDownloadFilename('', 'fallback.zip'), 'fallback.zip');
  assert.equal(sanitizeDownloadFilename('..', 'fallback'), 'fallback');
  assert.equal(sanitizeDownloadFilename('C:\\temp\\file.txt'), 'file.txt');
});

test('report helpers select report language independently and normalize findings', () => {
  const legacy = {markdown: 'legacy body', summary: 'Legacy summary'};
  assert.equal(selectReportMarkdown(legacy, 'en'), 'legacy body');
  assert.equal(selectReportMarkdown(legacy, 'vi'), 'legacy body');

  const report = {
    content_json: JSON.stringify({
      markdown: 'fallback',
      markdown_en: 'English body',
      markdown_vi: 'Vietnamese body',
      summary: 'Summary',
      verified_findings: 1,
      unverified_findings: 2,
      rejected_findings: 3,
      persistence: 'not_performed',
      graph_mmd: 'flowchart LR',
      model: {
        warnings: ['reporter narrative dropped on rebuild'],
        verified_findings: [{id: 'item-1', title: 'Finding A'}],
        unverified_findings: [],
        rejected_findings: [],
      },
    }),
  };
  assert.equal(selectReportMarkdown(report, 'en'), 'English body');
  assert.equal(selectReportMarkdown(report, 'vi'), 'Vietnamese body');
  assert.equal(selectReportMarkdown(report, 'fr'), 'English body');

  const fields = reportSummaryFields(report);
  assert.equal(fields.summary, 'Summary');
  assert.equal(fields.verified, 1);
  assert.equal(fields.unverified, 2);
  assert.equal(fields.rejected, 3);
  assert.equal(fields.persistence, 'not_performed');
  assert.equal(fields.graphMmd, 'flowchart LR');
  assert.deepEqual(fields.warnings, ['reporter narrative dropped on rebuild']);

  const fallback = reportSummaryFields({markdown_en: 'only en'});
  assert.equal(selectReportMarkdown({markdown_en: 'only en'}, 'vi'), 'only en');
  assert.equal(fallback.persistence, '');

  const sections = reportFindingSections({
    verified_findings: [
      {
        id: 'i1',
        title: 'SQLi',
        severity: 'high',
        affected_asset: 'app.example',
        confidence: 'high',
        cve_refs: [{id: 'ref1', cve_id: 'CVE-2026-0001', title: 'SQLi'}],
      },
    ],
    unverified_findings: [{id: 'i2', title: 'Candidate'}],
    rejected_findings: [],
  });
  assert.equal(sections.verified.length, 1);
  assert.equal(sections.verified[0].verification_status, 'verified');
  assert.equal(sections.verified[0].cve_refs[0].label, 'CVE-2026-0001');
  assert.equal(sections.unverified[0].verification_status, 'unverified');
  assert.equal(sections.rejected.length, 0);
  assert.deepEqual(reportFindingSections(null), {verified: [], unverified: [], rejected: []});
  assert.deepEqual(caseItemStatusPayload('verified'), {status: 'verified'});
  assert.throws(() => caseItemStatusPayload('bogus'));
});

test('Reports UI uses report list, language toggle, findings actions and exports', () => {
  assert.ok(reports.includes("useTranslations('Reports')"));
  assert.ok(reports.includes('listReports('));
  assert.ok(reports.includes('getRunReport(runId'));
  assert.ok(reports.includes('getRunReportModel('));
  assert.ok(reports.includes('rebuildRunReport('));
  assert.ok(reports.includes('updateCaseItemStatus('));
  assert.ok(reports.includes('downloadRunReportExport('));
  assert.ok(reports.includes('downloadEngagementReportExport('));
  assert.ok(reports.includes('getEngagementReport('));
  assert.ok(reports.includes('REPORT_LANG_STORAGE_KEY'));
  assert.ok(reports.includes('handleLanguageChange'));
  assert.ok(reports.includes('selectReportMarkdown(report, reportLang)'));
  assert.ok(reports.includes('ConfirmDialog'));
  assert.ok(reports.includes("t('confirmRejectTitle')"));
  assert.ok(reports.includes("t('findingActionVerify')"));
  assert.ok(reports.includes("t('findingActionReject')"));
  assert.ok(reports.includes("t('findingActionReopen')"));
  assert.ok(reports.includes("t('findingLegacyNote')"));
  assert.ok(reports.includes("t('findingUpdateError')"));
  assert.ok(reports.includes("t('rebuildWarningsTitle')"));
  assert.ok(reports.includes('NARRATIVE_DROPPED_WARNING'));
  assert.ok(reports.includes("t('persistenceNotPerformed')"));
  assert.ok(reports.includes("t('exportZip')"));
  assert.ok(reports.includes("t('rollupTitle')"));
  assert.ok(reports.includes('<SafeMarkdown markdown={reportContent.markdown} headingBase={3} />'));
  assert.ok(reports.includes('reportsTotal'));
  assert.ok(reports.includes('reportsOffset'));
  assert.ok(reports.includes('reportsReady'));
  assert.ok(reports.includes('actionRequestRef'));
  assert.ok(reports.includes('isCurrent()'));
  assert.ok(reports.includes("const nextId = id === '' ? null : id;"));
  assert.ok(reports.includes("t('rollupNotLoaded')"));
  assert.ok(reports.includes('reportContent.model.graph.snapshot_seq > 0'));
  assert.ok(!reports.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(reports));
});

test('Stats UI groups usage, paginates totals and renders one consolidated breakdown', () => {
  assert.ok(stats.includes("useTranslations('Stats')"));
  assert.ok(stats.includes('getStatsUsageBreakdown('));
  assert.ok(!stats.includes('getStatsOverview('), 'duplicate overview fetch removed');
  assert.ok(stats.includes('group_by: groupBy'));
  assert.ok(stats.includes("value: 'agent_role'"));
  assert.ok(stats.includes("value: 'provider'"));
  assert.ok(stats.includes("value: 'run'"));
  assert.ok(stats.includes("value: 'day'"));
  assert.ok(stats.includes('provider_profile_id'));
  assert.ok(stats.includes('run_id'));
  assert.ok(stats.includes('cache_read_tokens'));
  assert.ok(stats.includes('cache_write_tokens'));
  assert.ok(stats.includes('reasoning_tokens'));
  assert.ok(stats.includes('estimated_requests'));
  assert.ok(stats.includes('avg_latency_ms'));
  assert.ok(!stats.includes('overview.kb.ready'), 'duplicate KB overview cards removed');
  assert.ok(!stats.includes('overview.runs.total'), 'duplicate run overview cards removed');
  assert.ok(!stats.includes('overview.usage.by_role'), 'duplicate role table removed');
  assert.ok(!stats.includes("t('roleBreakdownTitle')"), 'duplicate role breakdown card removed');
  assert.ok(stats.includes('data-testid="stats-totals-row"'), 'breakdown totals row present');
  assert.ok(stats.includes('data-testid="stats-estimated-badge"'), 'estimated values flagged');
  assert.ok(stats.includes('data-testid="stats-chart-unit"'), 'chart unit labeled');
  assert.ok(stats.includes("t('chartUnit')") && stats.includes("t('totalsRowLabel')"));
  assert.ok(stats.includes("t('paginationPrev')"));
  assert.ok(stats.includes("t('paginationNext')"));
  assert.ok(stats.includes('limit: PAGE_LIMIT + 1'));
  assert.ok(stats.includes('paginateRows('));
  assert.ok(stats.includes('hasNextPage'));
  assert.ok(!stats.includes('limit: PAGE_LIMIT,'));
  assert.ok(!stats.includes('rows.length >= PAGE_LIMIT'));
  assert.ok(!stats.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(stats));
});

test('Logs UI has audit/system tabs, filters, chain verify and exports', () => {
  assert.ok(logs.includes("useTranslations('Logs')"));
  assert.ok(logs.includes('Tabs'));
  assert.ok(logs.includes('TabsContent'));
  assert.ok(logs.includes('exportAuditLogs('));
  assert.ok(logs.includes('getSystemLogs('));
  assert.ok(logs.includes('exportSystemLogs('));
  assert.ok(logs.includes('triggerBlobDownload('));
  assert.ok(logs.includes("t('tabAudit')"));
  assert.ok(logs.includes("t('tabSystem')"));
  assert.ok(logs.includes("t('kind')"));
  assert.ok(logs.includes("t('actorType')"));
  assert.ok(logs.includes("t('actorId')"));
  assert.ok(logs.includes("t('since')"));
  assert.ok(logs.includes("t('until')"));
  assert.ok(logs.includes('verify.error'));
  assert.ok(logs.includes('auditExportQuery(applied)'));
  assert.ok(!logs.includes('exportAuditLogs(applied)'));
  assert.ok(logs.includes("t('systemFile')"));
  assert.ok(logs.includes("t('systemLevel')"));
  assert.ok(logs.includes("t('systemLoadMore')"));
  assert.ok(logs.includes("t('systemExport')"));
  assert.ok(logs.includes('verify: verify ?? null'));
  assert.ok(logs.includes("t('exportCurrentPageHint')"));
  assert.ok(logs.includes('eventKindText(ev.kind)'));
  assert.ok(logs.includes('actorTypeText(ev.actor_type)'));
  assert.ok(!logs.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(logs));
});

test('API client adds authenticated typed downloads and new typed endpoints', () => {
  assert.ok(apiSource.includes('async function fetchDownload('));
  assert.ok(apiSource.includes('Authorization'));
  assert.ok(apiSource.includes('response.blob()'));
  assert.ok(apiSource.includes('parseContentDispositionFilename'));
  assert.ok(apiSource.includes('Content-Disposition'));
  assert.ok(apiSource.includes('X-Audit-Truncated'));
  assert.ok(apiSource.includes('X-Audit-Exported'));
  assert.ok(apiSource.includes('defaultSystemLogFilename(file)'));
  assert.ok(apiSource.includes('apiPaths.reportsList('));
  assert.ok(apiSource.includes('apiPaths.runReportExport('));
  assert.ok(apiSource.includes('apiPaths.engagementReportExport('));
  assert.ok(apiSource.includes('apiPaths.runCaseItem('));
  assert.ok(apiSource.includes('apiPaths.statsOverview('));
  assert.ok(apiSource.includes('apiPaths.logsAuditExport('));
  assert.ok(apiSource.includes('apiPaths.logsSystem('));
  assert.ok(apiSource.includes('apiPaths.logsSystemExport('));
  assert.ok(apiSource.includes('export function updateCaseItemStatus('));
  assert.ok(apiSource.includes('export function getStatsUsageBreakdown('));
  assert.ok(apiSource.includes('export async function exportAuditLogs('));
  assert.ok(apiSource.includes('export async function exportSystemLogs('));
  assert.ok(apiSource.includes('export function getSystemLogs('));
  const types = read('../lib/types.ts');
  for (const name of [
    'ReportListEntry',
    'ReportsListResponse',
    'ReportFinding',
    'ReportModel',
    'RunReportModelResponse',
    'EngagementReportResponse',
    'UsageBucket',
    'UsageBreakdownResponse',
    'StatsOverview',
    'SystemLogsResponse',
    'AuditExportResponse',
  ]) {
    assert.ok(types.includes(`export type ${name} =`), `missing type ${name}`);
  }
});

test('Reports, Stats and Logs pages stay compatible with static export', () => {
  for (const page of ['reports', 'stats', 'logs']) {
    const dir = new URL(`../app/[locale]/${page}/`, import.meta.url);
    const entries = readdirSync(dir);
    assert.deepEqual(entries, ['page.tsx'], `${page} has no dynamic child routes`);
    const source = readFileSync(join(dir.pathname, 'page.tsx'), 'utf8');
    assert.ok(source.includes('setRequestLocale(locale)'));
    assert.ok(source.includes('export default async function Page'));
    assert.ok(!source.includes('force-dynamic'));
  }
  for (const source of [reports, stats, logs]) {
    assert.ok(!source.includes('useSearchParams('), 'query params read via location, not useSearchParams');
    assert.ok(!source.includes('dangerouslySetInnerHTML'));
  }
  // No dynamic route segments were added under the three static pages.
  const roots = [
    new URL('../app/[locale]/reports/', import.meta.url).pathname,
    new URL('../app/[locale]/stats/', import.meta.url).pathname,
    new URL('../app/[locale]/logs/', import.meta.url).pathname,
  ];
  for (const root of roots) {
    for (const entry of readdirSync(root)) {
      const full = join(root, entry);
      if (statSync(full).isDirectory()) {
        assert.fail(`dynamic route directory ${full} is not allowed for static export`);
      }
    }
  }
});

test('M5 Reports, Stats, Logs and Events keys exist in both locales', () => {
  const required = {
    Reports: [
      'allEngagements',
      'reportsListTitle',
      'reportsLoadError',
      'pagePrev',
      'pageNext',
      'pageRange',
      'reportLanguage',
      'langEn',
      'langVi',
      'verifiedFindings',
      'unverifiedFindings',
      'rejectedFindings',
      'persistenceNotPerformed',
      'findingsTitle',
      'findingLegacyNote',
      'findingActionVerify',
      'findingActionReject',
      'findingActionReopen',
      'confirmRejectTitle',
      'rebuildWarningsTitle',
      'exportZip',
      'rollupTitle',
      'rollupNotLoaded',
      'rollupExportZip',
      'graphTitle',
    ],
    Stats: [
      'providerProfile',
      'runId',
      'groupByProvider',
      'groupByAgentRole',
      'groupByRun',
      'groupByDay',
      'paginationPrev',
      'paginationNext',
      'paginationRange',
      'statCacheReadTokens',
      'statCacheWriteTokens',
      'statReasoningTokens',
      'statEstimatedRequests',
      'statAvgLatency',
      'overviewTitle',
      'overviewRunsTotal',
      'overviewKBReady',
      'overviewKBHasPoc',
      'overviewKBHasWriteup',
      'roleBreakdownTitle',
      'colRunId',
      'colDay',
    ],
    Logs: [
      'tabsLabel',
      'tabAudit',
      'tabSystem',
      'actorType',
      'actorId',
      'since',
      'until',
      'auditExportJsonl',
      'auditExported',
      'nextPage',
      'prevPage',
      'systemTitle',
      'systemFile',
      'systemLevel',
      'systemLoadMore',
      'systemExport',
      'systemTruncated',
      'invalidSystemLimit',
    ],
    Events: [
      'kindCaseItemStatusUpdated',
      'kindReportRebuilt',
      'kindAuditLogExported',
      'kindSystemLogsExported',
    ],
  };
  for (const [namespace, keys] of Object.entries(required)) {
    for (const key of keys) {
      assert.ok(en[namespace]?.[key], `en.${namespace}.${key} missing`);
      assert.ok(vi[namespace]?.[key], `vi.${namespace}.${key} missing`);
    }
  }
});

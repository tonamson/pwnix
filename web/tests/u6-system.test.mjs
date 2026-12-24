import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync, readdirSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {formatBytes, formatCount, formatPercent} from '../lib/metrics.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const page = read('../app/[locale]/system/page.tsx');
const client = read('../components/SystemMetricsClient.tsx');
const sidebar = read('../components/Sidebar.tsx');
const settingsLayout = read('../app/[locale]/settings/layout.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const apiPathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');

const SECTION_KEYS = [
  'sectionRunsJobs',
  'sectionApprovals',
  'sectionUsage',
  'sectionKbCurator',
  'sectionReports',
  'sectionResearch',
  'sectionCapture',
  'sectionNotifications',
  'sectionL3CloudLab',
  'sectionEvents',
  'sectionStorage',
  'sectionSecurity',
];

const SECURITY_KEYS = [
  'tool_denials',
  'rate_limited',
  'cap_reached',
  'network_denied',
  'cleanup_failed',
  'report_events',
  'research_events',
  'capture_events',
  'notification_events',
  'l3_events',
  'cloud_events',
  'lab_events',
];

const L3_KEYS = [
  'l3_events',
  'network_flow',
  'l3_audit_read_failed',
  'l3_gateway_unavailable',
  'l3_gateway_policy_failed',
  'l3_gateway_disabled',
  'l3_policy_denied',
  'l3_scope_denied',
  'l3_rate_limited',
];

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, path)
      : [path];
  });
}

function flattenValues(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flattenValues(value, path)
      : [[path, value]];
  });
}

const placeholders = (value) =>
  [...value.matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();

function directMessageKeys(source) {
  return [...new Set([...source.matchAll(/\bt\('([^']+)'/g)].map((match) => match[1]))];
}

test('apiPaths exposes the operational metrics route and declarations', () => {
  assert.equal(apiPaths.metricsOperational(), '/api/v1/metrics/operational');
  assert.equal(apiPaths.retentionSettings(), '/api/v1/settings/retention');
  assert.equal(apiPaths.retentionRun(), '/api/v1/retention/run');
  for (const key of ['metricsOperational', 'retentionSettings', 'retentionRun']) {
    assert.ok(apiPathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
});

test('formatBytes formats binary units deterministically and rejects invalid values', () => {
  assert.equal(formatBytes(0, 'en'), '0 B');
  assert.equal(formatBytes(1, 'en'), '1 B');
  assert.equal(formatBytes(1023, 'en'), '1023 B');
  assert.equal(formatBytes(1024, 'en'), '1 KB');
  assert.equal(formatBytes(1536, 'en'), '1.5 KB');
  assert.equal(formatBytes(2048, 'en'), '2 KB');
  assert.equal(formatBytes(1024 * 1024, 'en'), '1 MB');
  assert.equal(formatBytes(1024 ** 3, 'en'), '1 GB');
  assert.equal(formatBytes(1024 ** 4, 'en'), '1 TB');
  assert.equal(formatBytes(1024 ** 5, 'en'), '1 PB');
  assert.equal(formatBytes(1024 ** 6, 'en'), '1,024 PB');
  assert.match(formatBytes(1536, 'vi'), /^1[.,]5 KB$/);
  for (const invalid of [null, undefined, NaN, Infinity, -Infinity, -1, -1024, '1024']) {
    assert.equal(formatBytes(invalid, 'en'), 'N/A', `invalid byte value ${String(invalid)}`);
  }
});

test('formatPercent computes used/total percentages and clamps invalid inputs', () => {
  assert.equal(formatPercent(0, 100), '0%');
  assert.equal(formatPercent(50, 100), '50%');
  assert.equal(formatPercent(1, 3), '33.3%');
  assert.equal(formatPercent(2, 3), '66.7%');
  assert.equal(formatPercent(0.8, 1), '80%');
  assert.equal(formatPercent(150, 100), '100%');
  assert.equal(formatPercent(1, 1), '100%');
  for (const [used, total] of [
    [0, 0],
    [10, 0],
    [10, -5],
    [-1, 100],
    [NaN, 100],
    [10, NaN],
    [10, undefined],
    [undefined, 10],
    [Infinity, 100],
  ]) {
    assert.equal(formatPercent(used, total), 'N/A', `${String(used)}/${String(total)}`);
  }
});

test('formatCount formats counts and rejects negative or unknown values', () => {
  assert.equal(formatCount(0, 'en'), '0');
  assert.equal(formatCount(42, 'en'), '42');
  assert.equal(formatCount(1234567, 'en'), '1,234,567');
  assert.equal(formatCount('42', 'en'), '42');
  assert.match(formatCount(1234567, 'vi'), /^1[.,\s]?234[.,\s]?567$/);
  for (const invalid of [
    -1,
    '-2',
    NaN,
    Infinity,
    -Infinity,
    null,
    undefined,
    '',
    '   ',
    'abc',
  ]) {
    assert.equal(formatCount(invalid, 'en'), 'N/A', `invalid count ${String(invalid)}`);
  }
});

test('system page and component stay static-export safe with token gating and read-only API use', () => {
  assert.ok(exists('../app/[locale]/system/page.tsx'), 'system page exists');
  assert.deepEqual(readdirSync(new URL('../app/[locale]/system/', import.meta.url)), ['page.tsx']);
  assert.ok(page.includes("import {setRequestLocale} from 'next-intl/server'"));
  assert.ok(page.includes("import SystemMetricsClient from '@/components/SystemMetricsClient'"));
  assert.ok(page.includes('setRequestLocale(locale)'));
  assert.ok(!page.includes('useSearchParams'));
  assert.ok(!page.includes('fetch('));
  assert.ok(!page.includes('export const dynamic'));
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')), 'no dynamic route param');

  assert.ok(client.startsWith("'use client';"));
  assert.ok(client.includes("useTranslations('SystemMetrics')"));
  assert.ok(client.includes('useToken()'));
  assert.ok(client.includes('getMetricsOperational'));
  assert.ok(client.includes('getMetricsOperational({signal: controller.signal})'));
  assert.ok(client.includes('useLocale()'));
  for (const forbidden of [
    'updateRetentionSettings',
    'runRetention',
    'apiFetch',
    'fetch(',
    'dangerouslySetInnerHTML',
    'useSearchParams',
    'URLSearchParams',
    'localStorage',
    'sessionStorage',
    'console.',
    'window.location',
    'tokenRequired',
  ]) {
    assert.ok(!client.includes(forbidden), `SystemMetricsClient avoids ${forbidden}`);
  }
  assert.ok(!/\bPOST\b/.test(client), 'read-only dashboard has no POST literal');
  assert.ok(!/\bPUT\b/.test(client), 'read-only dashboard has no PUT literal');
  assert.ok(!/<h4[\s>]/.test(client), 'no skipped h4 heading levels');
  assert.ok(!/(?<![=\-])>\s*[A-Za-z][^<>{}\n]*?\s*</.test(client), 'no hardcoded JSX text');
  // Accessible headings: h1 page -> h2 cards -> h3 subsections.
  assert.ok(client.includes('<h1'));
  assert.ok(client.includes('<CardTitle as="h2">'));
  assert.ok(client.includes('<h3'));
});

test('SystemMetricsClient implements token gate, loading/error/empty states and all sections', () => {
  for (const snippet of [
    'if (!ready)',
    'else if (!token)',
    'useToken()',
    'ApiUnavailable',
    "t('authRequiredTitle')",
    "t('authRequiredDescription')",
    'LoadingSkeleton',
    'aria-busy="true"',
    'role="status"',
    'ErrorState',
    'EmptyState',
    "t('emptyTitle')",
    "t('emptyDescription')",
    "t('loadErrorTitle')",
    "t('retry')",
    '<Button',
    'StatCard',
    'Badge',
    'Table',
    'Skeleton',
    'Card',
    "t('readOnlyNotice')",
    "t('generatedAt'",
    "t('usageCostNote')",
    "t('storageDiskUnsupported')",
    "t('storageTruncated')",
    "t('truncatedHint')",
    "t('eventsChainOkValue')",
    "t('eventsChainBrokenValue')",
    'formatBytes(',
    'formatCount(',
    'formatPercent(',
    'data-testid="system-metrics"',
    'tone={snap.events.chain_ok ? \'success\' : \'danger\'}',
  ]) {
    assert.ok(client.includes(snippet), `SystemMetricsClient includes ${snippet}`);
  }

  for (const key of SECTION_KEYS) {
    assert.ok(client.includes(`t('${key}')`), `SystemMetricsClient renders ${key}`);
    assert.equal(typeof en.SystemMetrics[key], 'string', `en.SystemMetrics.${key}`);
    assert.equal(typeof vi.SystemMetrics[key], 'string', `vi.SystemMetrics.${key}`);
    assert.notEqual(en.SystemMetrics[key], vi.SystemMetrics[key], `${key} translated`);
  }

  for (const field of [
    'snap.runs.total',
    'snap.runs.active',
    'snap.runs.created_since_24h',
    'snap.runs.by_status',
    'snap.jobs.total',
    'snap.jobs.queued',
    'snap.jobs.leased',
    'snap.jobs.expired_leases',
    'snap.jobs.oldest_queued_at',
    'snap.jobs.by_status',
    'snap.workers.active_lease_owners',
    'snap.workers.expired_leases',
    'snap.approvals.expired_pending',
    'snap.approvals.expiring_soon',
    'snap.usage.today',
    'snap.usage.last_7_days',
    'snap.usage.all_time',
    'snap.kb.pending_no_poc',
    'snap.kb.needs_review',
    'snap.kb.last_checked_at',
    'snap.research.kb_patches',
    'snap.curator.latest_run_status',
    'snap.curator.last_run_at',
    'snap.reports.runs.by_profile',
    'snap.reports.exports.by_format',
    'snap.reports.exports.size_bytes',
    'snap.reports.poc.by_status',
    'snap.research.sources.by_status',
    'snap.research.findings.by_status',
    'snap.research.fuzz.by_status',
    'snap.research.crashes.by_status',
    'snap.research.oast.sessions',
    'snap.research.oast.interactions',
    'snap.research.benchmark.experiments.total',
    'snap.research.benchmark.runs',
    'snap.research.benchmark.by_status',
    'snap.research.benchmark.metrics',
    'benchmarkMetrics.avg_precision',
    'benchmarkMetrics.avg_poc_reproducible_pct',
    'benchmarkMetrics.cve_candidate_created',
    'snap.capture.llm_calls.total',
    'snap.capture.llm_calls.by_kind',
    'snap.capture.trajectories',
    'snap.capture.steps',
    'snap.capture.knowledge.by_kind',
    'snap.capture.knowledge.by_trust',
    'snap.capture.dataset_exports.count',
    'snap.capture.dataset_exports.bytes',
    'snap.capture.dataset_blobs.files',
    'snap.capture.dataset_blobs.bytes',
    'snap.notifications.channels.enabled',
    'snap.notifications.deliveries.by_status',
    'snap.notifications.chains.by_status',
    'snap.notifications.chains.by_severity',
    'snap.l3.cursors',
    'snap.l3.max_last_seq',
    'snap.l3.counters',
    'snap.cloud_lab.accounts',
    'snap.cloud_lab.credentials.by_status',
    'snap.cloud_lab.lab_services.by_status',
    'snap.cloud_lab.lab_actions.by_status',
    'snap.events.total',
    'snap.events.last_seq',
    'snap.events.chain_ok',
    'snap.events.chain_error',
    'snap.security',
    'snap.storage.db_bytes',
    'snap.storage.wal_bytes',
    'snap.storage.shm_bytes',
    'snap.storage.logs_bytes',
    'snap.storage.artifacts_bytes',
    'snap.storage.backups_bytes',
    'snap.storage.dataset_blobs_bytes',
    'snap.storage.data_dir_bytes',
    'snap.storage.disk_supported',
    'snap.storage.disk_total_bytes',
    'snap.storage.disk_free_bytes',
    'snap.storage.truncated',
  ]) {
    assert.ok(client.includes(field), `SystemMetricsClient reads ${field}`);
  }

  for (const key of SECURITY_KEYS) {
    assert.ok(client.includes(key), `security counter ${key} rendered`);
  }
  for (const key of L3_KEYS) {
    assert.ok(client.includes(key), `L3 counter ${key} rendered`);
  }
});

test('SystemMetricsClient is abortable, stale-guarded, manual-first and cleans up 10s auto-refresh', () => {
  for (const snippet of [
    'const AUTO_REFRESH_MS = 10_000;',
    'const [autoRefresh, setAutoRefresh] = useState(false);',
    'const requestSeq = useRef(0);',
    'const inFlightRef = useRef(false);',
    'new AbortController()',
    'controller.abort()',
    'signal.aborted',
    'seq !== requestSeq.current',
    'if (inFlightRef.current) return;',
    'window.setInterval',
    'window.clearInterval(timer)',
    'return () => window.clearInterval(timer);',
    'return () => {\n      controller.abort();\n      inFlightRef.current = false;\n    };',
    'checked={autoRefresh}',
    'onChange={(event) => setAutoRefresh(event.target.checked)}',
    'aria-describedby="system-auto-refresh-hint"',
    'loading={loading}',
    'disabled={!ready || !token || loading}',
  ]) {
    assert.ok(client.includes(snippet), `SystemMetricsClient includes ${snippet}`);
  }
  assert.ok(
    client.indexOf('window.setInterval') < client.indexOf('window.clearInterval(timer)'),
    'interval is cleaned up',
  );
  assert.ok(
    !client.includes('setInterval(() => {\n      setTick'),
    'auto-refresh guard prevents overlapping requests',
  );
});

test('SystemMetrics EN/VI messages have parity, placeholders and independent translations', () => {
  assert.ok(en.SystemMetrics && typeof en.SystemMetrics === 'object');
  assert.ok(vi.SystemMetrics && typeof vi.SystemMetrics === 'object');
  assert.deepEqual(
    flatten(vi.SystemMetrics).sort(),
    flatten(en.SystemMetrics).sort(),
    'SystemMetrics EN/VI key parity',
  );
  const viValues = new Map(flattenValues(vi.SystemMetrics));
  for (const [key, value] of flattenValues(en.SystemMetrics)) {
    assert.equal(typeof value, 'string', `en SystemMetrics.${key} is string`);
    const vietnamese = viValues.get(key);
    assert.equal(typeof vietnamese, 'string', `vi SystemMetrics.${key} is string`);
    assert.ok(value.trim().length > 0, `en SystemMetrics.${key} non-empty`);
    assert.ok(vietnamese.trim().length > 0, `vi SystemMetrics.${key} non-empty`);
    assert.deepEqual(
      placeholders(vietnamese),
      placeholders(value),
      `SystemMetrics.${key} placeholder parity`,
    );
    assert.notEqual(value, vietnamese, `SystemMetrics.${key} translated`);
  }
  for (const key of [
    'title',
    'subtitle',
    'refresh',
    'autoRefresh',
    'autoRefreshHint',
    'readOnlyNotice',
    'loading',
    'authRequiredTitle',
    'loadErrorTitle',
    'emptyTitle',
    'usageCostNote',
    ...SECTION_KEYS,
    ...SECTION_KEYS.map((key) => `${key}Desc`),
    'securityToolDenials',
    'securityRateLimited',
    'securityCapReached',
    'securityNetworkDenied',
    'securityCleanupFailed',
  ]) {
    assert.ok(en.SystemMetrics[key] && vi.SystemMetrics[key], `SystemMetrics.${key} exists`);
  }
  assert.match(en.SystemMetrics.usageCostNote, /USD/i);
  assert.match(en.SystemMetrics.usageCostNote, /not tracked/i);

  const directKeys = directMessageKeys(client);
  assert.ok(directKeys.length > 100, 'component uses many translated keys');
  for (const key of directKeys) {
    assert.ok(en.SystemMetrics[key], `en.SystemMetrics.${key} exists for direct t() key`);
    assert.ok(vi.SystemMetrics[key], `vi.SystemMetrics.${key} exists for direct t() key`);
  }

  assert.ok(en.Nav.system && vi.Nav.system, 'Nav.system exists');
  assert.notEqual(en.Nav.system, vi.Nav.system, 'Nav.system translated');
  assert.ok(en.Settings.tabRetention && vi.Settings.tabRetention, 'Settings.tabRetention exists');
  assert.notEqual(en.Settings.tabRetention, vi.Settings.tabRetention);
});

test('Sidebar, API types and client wire operational metrics', () => {
  assert.ok(sidebar.includes("{href: '/system', labelKey: 'system', icon: 'system'}"));
  assert.ok(sidebar.includes("'system'"));
  assert.ok(sidebar.includes("case 'system':"));
  assert.ok(!/<h2[\s>]/.test(sidebar), 'sidebar never renders headings before page h1');

  assert.ok(api.includes('export function getMetricsOperational('));
  assert.ok(api.includes('apiFetch<OperationalMetrics>(apiPaths.metricsOperational()'));
  assert.ok(api.includes('signal: options.signal'));
  assert.ok(types.includes('export type OperationalMetrics ='));
  for (const name of [
    'OperationalStatusCounts',
    'OperationalRunCounts',
    'OperationalJobCounts',
    'OperationalWorkerCounts',
    'OperationalApprovalCounts',
    'OperationalUsageWindow',
    'OperationalUsageCounts',
    'OperationalKBCounts',
    'OperationalCuratorCounts',
    'OperationalReportsCounts',
    'OperationalResearchCounts',
    'OperationalBenchmarkMetrics',
    'OperationalCaptureCounts',
    'OperationalNotificationCounts',
    'OperationalL3Counts',
    'OperationalCloudLabCounts',
    'OperationalEventsCounts',
    'OperationalStorageCounts',
  ]) {
    assert.ok(types.includes(`export type ${name} =`), `types.ts declares ${name}`);
  }
  for (const field of [
    'created_since_24h',
    'oldest_queued_at',
    'expired_pending',
    'expiring_soon',
    'cache_write_tokens',
    'reasoning_tokens',
    'estimated_requests',
    'pending_no_poc',
    'last_checked_at',
    'latest_run_status',
    'by_profile',
    'by_format',
    'avg_poc_reproducible_pct',
    'cve_candidate_created',
    'kb_patches',
    'dataset_exports',
    'dataset_blobs',
    'by_severity',
    'max_last_seq',
    'lab_services',
    'lab_actions',
    'chain_ok',
    'disk_supported',
    'disk_free_bytes',
    'truncated',
  ]) {
    assert.ok(types.includes(field), `types.ts includes ${field}`);
  }
  assert.ok(!types.includes('fake_not_a_field'), 'types.ts is not fabricated');
});

test('settings layout exposes the retention tab without dynamic routes', () => {
  assert.ok(settingsLayout.includes("href: '/settings/retention'"));
  assert.ok(settingsLayout.includes("labelKey: 'tabRetention'"));
  assert.ok(
    settingsLayout.includes("pathname === '/settings/retention' || pathname.startsWith('/settings/retention/')"),
  );
  assert.ok(!settingsLayout.includes('useSearchParams'));
  assert.ok(exists('../app/[locale]/settings/retention/page.tsx'));
  assert.deepEqual(
    readdirSync(new URL('../app/[locale]/settings/retention/', import.meta.url)),
    ['page.tsx'],
  );
});

import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync, readdirSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  RETENTION_DAY_MAX,
  RETENTION_KEEP_MAX,
  validateRetentionDraft,
} from '../lib/metrics.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const page = read('../app/[locale]/settings/retention/page.tsx');
const settingsLayout = read('../app/[locale]/settings/layout.tsx');
const client = read('../components/RetentionClient.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const apiPathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');

const POLICY_FIELDS = [
  'artifacts_orphan_days',
  'backup_keep_count',
  'backup_max_age_days',
  'logs_max_age_days',
  'kb_pending_days',
  'report_days',
  'schedule_enabled',
];

const LAST_RUN_FIELDS = [
  'dry_run',
  'artifacts_rows_deleted',
  'artifact_files_deleted',
  'artifact_bytes_deleted',
  'orphan_files_deleted',
  'orphan_bytes_deleted',
  'dataset_blob_files_deleted',
  'dataset_blob_bytes_deleted',
  'backups_deleted',
  'backups_kept',
  'logs_deleted',
  'kb_entries_deleted',
  'report_items_deleted',
  'skipped_referenced',
  'errors',
  'started_at',
  'finished_at',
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

function validDraft(overrides = {}) {
  return {
    artifacts_orphan_days: '30',
    backup_keep_count: '7',
    backup_max_age_days: '30',
    logs_max_age_days: '30',
    kb_pending_days: '0',
    report_days: '0',
    schedule_enabled: true,
    ...overrides,
  };
}

test('validateRetentionDraft accepts defaults, zeros and bounds with an exact 7-field payload', () => {
  assert.equal(RETENTION_DAY_MAX, 3650);
  assert.equal(RETENTION_KEEP_MAX, 100);

  const result = validateRetentionDraft(validDraft());
  assert.equal(result.ok, true);
  assert.deepEqual(result.errors, {});
  assert.deepEqual(result.payload, {
    artifacts_orphan_days: 30,
    backup_keep_count: 7,
    backup_max_age_days: 30,
    logs_max_age_days: 30,
    kb_pending_days: 0,
    report_days: 0,
    schedule_enabled: true,
  });
  assert.deepEqual(Object.keys(result.payload), POLICY_FIELDS);

  const numeric = validateRetentionDraft({
    artifacts_orphan_days: 30,
    backup_keep_count: 7,
    backup_max_age_days: 30,
    logs_max_age_days: 30,
    kb_pending_days: 0,
    report_days: 0,
    schedule_enabled: false,
  });
  assert.equal(numeric.ok, true);
  assert.equal(numeric.payload.schedule_enabled, false);

  const zeros = validateRetentionDraft(validDraft({
    artifacts_orphan_days: '0',
    backup_keep_count: '0',
    backup_max_age_days: '0',
    logs_max_age_days: '0',
    kb_pending_days: '0',
    report_days: '0',
  }));
  assert.equal(zeros.ok, true);
  assert.equal(zeros.payload.artifacts_orphan_days, 0);
  assert.equal(zeros.payload.backup_keep_count, 0);
  assert.equal(zeros.payload.backup_max_age_days, 0);
  assert.equal(zeros.payload.logs_max_age_days, 0);
  assert.equal(zeros.payload.kb_pending_days, 0);
  assert.equal(zeros.payload.report_days, 0);

  const bounds = validateRetentionDraft(validDraft({
    artifacts_orphan_days: ' 3650 ',
    backup_keep_count: '100',
    backup_max_age_days: '3650',
    logs_max_age_days: '3650',
    kb_pending_days: '3650',
    report_days: '3650',
  }));
  assert.equal(bounds.ok, true);
  assert.equal(bounds.payload.artifacts_orphan_days, 3650);
  assert.equal(bounds.payload.backup_keep_count, 100);
});

test('validateRetentionDraft fails closed on out-of-range, negative, decimal, empty and unknown input', () => {
  for (const field of [
    'artifacts_orphan_days',
    'backup_max_age_days',
    'logs_max_age_days',
    'kb_pending_days',
    'report_days',
  ]) {
    const overMax = validateRetentionDraft(validDraft({[field]: '3651'}));
    assert.equal(overMax.ok, false, `${field} max enforcement`);
    assert.equal(overMax.payload, null);
    assert.equal(overMax.errors[field], 'fieldInvalidDays');

    for (const bad of ['-1', '1.5', '', '   ', 'abc', '1e3', '+2', '4_2', null, undefined]) {
      const result = validateRetentionDraft(validDraft({[field]: bad}));
      assert.equal(result.ok, false, `${field}=${String(bad)} invalid`);
      assert.equal(result.errors[field], 'fieldInvalidDays');
      assert.equal(result.payload, null);
    }
  }

  const keepOver = validateRetentionDraft(validDraft({backup_keep_count: '101'}));
  assert.equal(keepOver.ok, false);
  assert.equal(keepOver.errors.backup_keep_count, 'fieldInvalidKeep');
  assert.equal(keepOver.payload, null);
  for (const bad of ['-1', '1.5', '', 'abc', '1e2', '+3', null, undefined]) {
    const result = validateRetentionDraft(validDraft({backup_keep_count: bad}));
    assert.equal(result.ok, false, `backup_keep_count=${String(bad)} invalid`);
    assert.equal(result.errors.backup_keep_count, 'fieldInvalidKeep');
  }

  const multiple = validateRetentionDraft({
    artifacts_orphan_days: '-1',
    backup_keep_count: '101',
    backup_max_age_days: '3651',
    logs_max_age_days: 'abc',
    kb_pending_days: '',
    report_days: '1.2',
    schedule_enabled: true,
  });
  assert.equal(multiple.ok, false);
  assert.deepEqual(Object.keys(multiple.errors).sort(), [
    'artifacts_orphan_days',
    'backup_keep_count',
    'backup_max_age_days',
    'kb_pending_days',
    'logs_max_age_days',
    'report_days',
  ]);

  assert.equal(validateRetentionDraft(null).ok, false);
  assert.equal(validateRetentionDraft(undefined).ok, false);
});

test('retention page and client are static-export safe with token gate and required controls', () => {
  assert.ok(exists('../app/[locale]/settings/retention/page.tsx'));
  assert.deepEqual(
    readdirSync(new URL('../app/[locale]/settings/retention/', import.meta.url)),
    ['page.tsx'],
  );
  assert.ok(page.includes("import {setRequestLocale} from 'next-intl/server'"));
  assert.ok(page.includes("import RetentionClient from '@/components/RetentionClient'"));
  assert.ok(page.includes('setRequestLocale(locale)'));
  assert.ok(!page.includes('useSearchParams'));
  assert.ok(!page.includes('fetch('));
  assert.ok(!page.includes('export const dynamic'));
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')));

  assert.ok(client.startsWith("'use client';"));
  assert.ok(client.includes("useTranslations('Retention')"));
  assert.ok(client.includes('useToken()'));
  assert.ok(client.includes('useToast()'));
  assert.ok(client.includes('useLocale()'));
  assert.ok(!client.includes('useSearchParams'));
  assert.ok(!client.includes('URLSearchParams'));
  assert.ok(!client.includes('window.location'));
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes('localStorage'));
  assert.ok(!client.includes('sessionStorage'));
  assert.ok(!client.includes('console.'));
  assert.ok(!client.includes('tokenRequired'));
  assert.ok(!/<h4[\s>]/.test(client), 'no skipped h4 heading levels');
  assert.ok(!/<h1[\s>]/.test(client), 'settings layout owns the page h1');
  assert.ok(client.includes('<h2'));
  assert.ok(client.includes('<CardTitle as="h3">'));
  assert.ok(!/(?<![=\-])>\s*[A-Za-z][^<>{}\n]*?\s*</.test(client), 'no hardcoded JSX text');

  // Token gating, loading/error/empty states and abortable fetch.
  for (const snippet of [
    'const {token, ready} = useToken();',
    'if (!ready)',
    'else if (!token)',
    'ApiUnavailable',
    "t('authRequiredTitle')",
    "t('authRequiredDescription')",
    'RetentionLoading',
    'Skeleton',
    'aria-busy="true"',
    'role="status"',
    'ErrorState',
    'EmptyState',
    "t('emptyTitle')",
    "t('loadErrorTitle')",
    "t('retry')",
    'getRetentionSettings({signal: controller.signal})',
    'new AbortController()',
    'controller.abort()',
    'signal.aborted',
    'seq !== loadSeq.current',
    'data-testid="retention-settings"',
    'data-testid="retention-form"',
    'type="number"',
    'min={0}',
    'step={1}',
    'inputMode="numeric"',
    'type="checkbox"',
    'aria-invalid={error ? true : undefined}',
    'aria-describedby={error ? `${hintId} ${errorId}` : hintId}',
    'max={RETENTION_DAY_MAX}',
    'max={RETENTION_KEEP_MAX}',
  ]) {
    assert.ok(client.includes(snippet), `RetentionClient includes ${snippet}`);
  }

  // Six numeric fields and one schedule checkbox.
  const numberFields = (client.match(/<NumberField/g) || []).length;
  assert.equal(numberFields, 6, 'six numeric policy fields');
  assert.equal((client.match(/max=\{RETENTION_DAY_MAX\}/g) || []).length, 5);
  assert.equal((client.match(/max=\{RETENTION_KEEP_MAX\}/g) || []).length, 1);
  for (const field of POLICY_FIELDS) {
    assert.ok(client.includes(`name="${field}"`), `form control name ${field}`);
    assert.ok(client.includes(`'${field}'`), `form update references ${field}`);
  }
  assert.ok(!client.includes('name="secret"'));
  assert.ok(!client.includes('name="password"'));
  assert.ok(!/type=["']password["']/i.test(client), 'no password/secret input');
  assert.ok(!/passphrase/i.test(client), 'no passphrase field');
  assert.ok(!/autoComplete=["'](?:current-password|new-password)["']/i.test(client));
});

test('RetentionClient saves via PUT, previews dry run and runs cleanup with disabled states', () => {
  for (const snippet of [
    'import {\n  getRetentionSettings,\n  runRetention,\n  updateRetentionSettings,\n} from \'@/lib/api\';',
    'validateRetentionDraft(draft)',
    'if (!result.ok) {',
    'setFieldErrors(result.errors);',
    'updateRetentionSettings(result.payload)',
    "toast({title: t('saved'), tone: 'success'});",
    "t('saveError')",
    "t('validationError')",
    'setFieldErrors({});',
    "t('fieldInvalidDays')",
    "t('fieldInvalidKeep')",
    "t('validationSummary')",
    'const busy = saving || action !== \'\';',
    'const formDisabled = busy || loading || !ready || !token;',
    'loading={saving}',
    'disabled={formDisabled}',
    'loading={action === \'preview\'}',
    'loading={action === \'run\'}',
    'onClick={() => void handleRun(true)}',
    'onClick={() => void handleRun(false)}',
    'runRetention({dry_run: dryRun})',
    "tone: dryRun ? 'info' : 'warning'",
    'variant="danger"',
    "t('previewDryRun')",
    "t('previewHint')",
    "t('runCleanup')",
    "t('runCleanupHint')",
    "t('previewQueuedTitle')",
    "t('runQueuedTitle')",
    "t('queuedInline'",
    "t('runError')",
    'setActionError(message)',
    "t('save')",
    "t('saving')",
    "t('readOnlyNote')",
    "t('zeroDisablesNote')",
    "t('defaultsNote')",
    "t('updatedMeta'",
    "t('updatedNever')",
    'noValidate',
    'setReloadTick((value) => value + 1);',
    "t('refresh')",
  ]) {
    assert.ok(client.includes(snippet), `RetentionClient includes ${snippet}`);
  }

  // The only mutating API calls are the explicit save and the two run actions.
  assert.ok(!client.includes('apiFetch'));
  assert.ok(!client.includes('fetch('));
  assert.ok(client.includes('getRetentionSettings('));
  assert.ok(client.includes('updateRetentionSettings('));
  assert.ok(client.includes('runRetention('));
  assert.ok(client.includes('handleRun(true)'));
  assert.ok(client.includes('handleRun(false)'));

  for (const key of [
    'fieldArtifactsOrphanDays',
    'fieldArtifactsOrphanDaysHint',
    'fieldBackupKeepCount',
    'fieldBackupKeepCountHint',
    'fieldBackupMaxAgeDays',
    'fieldBackupMaxAgeDaysHint',
    'fieldLogsMaxAgeDays',
    'fieldLogsMaxAgeDaysHint',
    'fieldKbPendingDays',
    'fieldKbPendingDaysHint',
    'fieldReportDays',
    'fieldReportDaysHint',
    'fieldScheduleEnabled',
    'fieldScheduleEnabledHint',
    'lastRunTitle',
    'lastRunDescription',
    'noLastRun',
    'lastRunDryRun',
    'lastRunApply',
    'lastRunStarted',
    'lastRunFinished',
  ]) {
    assert.ok(client.includes(`t('${key}'`), `RetentionClient renders ${key}`);
  }
});

test('RetentionClient renders every last run summary field', () => {
  for (const field of LAST_RUN_FIELDS) {
    assert.ok(client.includes(`last.${field}`), `RetentionClient reads last_run.${field}`);
  }
  for (const key of [
    'artifactsRowsDeleted',
    'artifactFilesDeleted',
    'artifactBytesDeleted',
    'orphanFilesDeleted',
    'orphanBytesDeleted',
    'datasetBlobFilesDeleted',
    'datasetBlobBytesDeleted',
    'backupsDeleted',
    'backupsKept',
    'logsDeleted',
    'kbEntriesDeleted',
    'reportItemsDeleted',
    'skippedReferenced',
    'errors',
  ]) {
    assert.ok(client.includes(`t('${key}')`), `RetentionClient renders ${key}`);
  }
  assert.ok(client.includes('formatBytes(last.artifact_bytes_deleted'));
  assert.ok(client.includes('formatCount(last.artifacts_rows_deleted'));
  assert.ok(client.includes('formatDateTimeLocal(last.started_at'));
  assert.ok(client.includes('formatDateTimeLocal(last.finished_at'));
});

test('retention API client, paths and types mirror the backend contract', () => {
  assert.equal(apiPaths.retentionSettings(), '/api/v1/settings/retention');
  assert.equal(apiPaths.retentionRun(), '/api/v1/retention/run');
  for (const key of ['retentionSettings', 'retentionRun']) {
    assert.ok(apiPathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }

  assert.ok(api.includes('export function getRetentionSettings('));
  assert.ok(api.includes('Promise<RetentionSettings>'));
  assert.ok(api.includes('apiFetch<RetentionSettings>(apiPaths.retentionSettings()'));
  assert.ok(api.includes('export function updateRetentionSettings('));
  assert.ok(api.includes('input: RetentionPolicy'));
  assert.ok(api.includes("apiFetch<RetentionSettings>(apiPaths.retentionSettings(), jsonInit('PUT', input))"));
  assert.ok(api.includes('export function runRetention('));
  assert.ok(api.includes('input: {dry_run: boolean}'));
  assert.ok(api.includes('apiPaths.retentionRun()'));
  assert.ok(api.includes("jsonInit('POST', {dry_run: input.dry_run})"));
  assert.ok(api.includes('Promise<RetentionRunResponse>'));

  assert.ok(types.includes('export type RetentionPolicy = {'));
  assert.ok(types.includes('export type RetentionLastRun = {'));
  assert.ok(types.includes('export type RetentionRunResponse = {'));
  for (const field of POLICY_FIELDS) {
    assert.ok(types.includes(`${field}:`), `RetentionPolicy includes ${field}`);
  }
  for (const field of LAST_RUN_FIELDS) {
    assert.ok(types.includes(`${field}:`), `RetentionLastRun includes ${field}`);
  }
  for (const field of ['job_id', 'status', 'dry_run', 'updated_at', 'updated_by', 'last_run']) {
    assert.ok(types.includes(`${field}:`), `Retention API types include ${field}`);
  }
  assert.ok(types.includes('export type RetentionSettings = RetentionPolicy &'));
});

test('retention routes, layout and messages keep EN/VI parity with backend ranges', () => {
  assert.ok(settingsLayout.includes("href: '/settings/retention'"));
  assert.ok(settingsLayout.includes("labelKey: 'tabRetention'"));
  assert.ok(en.Settings.tabRetention && vi.Settings.tabRetention);
  assert.notEqual(en.Settings.tabRetention, vi.Settings.tabRetention);

  assert.ok(en.Retention && typeof en.Retention === 'object');
  assert.ok(vi.Retention && typeof vi.Retention === 'object');
  assert.deepEqual(
    flatten(vi.Retention).sort(),
    flatten(en.Retention).sort(),
    'Retention EN/VI key parity',
  );
  const viValues = new Map(flattenValues(vi.Retention));
  for (const [key, value] of flattenValues(en.Retention)) {
    assert.equal(typeof value, 'string', `en Retention.${key} is string`);
    const vietnamese = viValues.get(key);
    assert.equal(typeof vietnamese, 'string', `vi Retention.${key} is string`);
    assert.ok(value.trim().length > 0, `en Retention.${key} non-empty`);
    assert.ok(vietnamese.trim().length > 0, `vi Retention.${key} non-empty`);
    assert.deepEqual(
      placeholders(vietnamese),
      placeholders(value),
      `Retention.${key} placeholder parity`,
    );
    assert.notEqual(value, vietnamese, `Retention.${key} translated`);
  }

  const keys = [...new Set([...client.matchAll(/\bt\('([^']+)'/g)].map((match) => match[1]))];
  assert.ok(keys.length > 50);
  for (const key of keys) {
    assert.ok(en.Retention[key], `en.Retention.${key} used by client`);
    assert.ok(vi.Retention[key], `vi.Retention.${key} used by client`);
  }
  for (const key of ['fieldInvalidDays', 'fieldInvalidKeep']) {
    assert.ok(en.Retention[key] && vi.Retention[key], `validation key ${key} localized`);
  }

  // Validation hints match backend bounds and documented defaults.
  assert.match(en.Retention.fieldArtifactsOrphanDaysHint, /0-3650/);
  assert.match(en.Retention.fieldArtifactsOrphanDaysHint, /0 disables/i);
  assert.match(en.Retention.fieldBackupKeepCountHint, /0-100/);
  assert.match(en.Retention.fieldBackupKeepCountHint, /default 7/i);
  assert.match(en.Retention.fieldBackupMaxAgeDaysHint, /0-3650/);
  assert.match(en.Retention.fieldLogsMaxAgeDaysHint, /0-3650/);
  assert.match(en.Retention.fieldKbPendingDaysHint, /0-3650/);
  assert.match(en.Retention.fieldReportDaysHint, /0-3650/);
  assert.match(en.Retention.fieldInvalidDays, /3650/);
  assert.match(en.Retention.fieldInvalidKeep, /100/);
  assert.match(en.Retention.readOnlyNote, /audit events are immutable/i);
  assert.match(en.Retention.zeroDisablesNote, /0/);
  assert.match(en.Retention.defaultsNote, /30/);
  assert.match(en.Retention.defaultsNote, /7/);
  assert.match(en.Retention.defaultsNote, /scheduler enabled/i);
  assert.match(en.Retention.runCleanupHint, /real cleanup/i);
  assert.match(en.Retention.previewHint, /nothing is deleted/i);

  for (const hint of [
    'fieldArtifactsOrphanDaysHint',
    'fieldBackupKeepCountHint',
    'fieldBackupMaxAgeDaysHint',
    'fieldLogsMaxAgeDaysHint',
    'fieldKbPendingDaysHint',
    'fieldReportDaysHint',
    'fieldInvalidDays',
    'fieldInvalidKeep',
  ]) {
    assert.match(vi.Retention[hint], /0-3650|0-100|3650|100/, `vi ${hint} carries range`);
  }
});

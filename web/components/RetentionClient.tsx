'use client';

import {useEffect, useId, useRef, useState} from 'react';
import type {FormEvent, ReactNode} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Input,
  Modal,
  Skeleton,
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  getRetentionSettings,
  runRetention,
  updateRetentionSettings,
} from '@/lib/api';
import {formatDateTimeLocal} from '@/lib/format';
import {
  RETENTION_DAY_MAX,
  RETENTION_KEEP_MAX,
  formatBytes,
  formatCount,
  validateRetentionDraft,
} from '@/lib/metrics.mjs';
import type {RetentionDraft, RetentionFieldError} from '@/lib/metrics.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {RetentionSettings} from '@/lib/types';

type BusyAction = '' | 'preview' | 'run';

type QueuedRun = {
  job_id: string;
  status: string;
  dry_run: boolean;
};

type FieldErrors = Partial<Record<keyof RetentionDraft, RetentionFieldError>>;

const EMPTY_DRAFT: RetentionDraft = {
  artifacts_orphan_days: '',
  backup_keep_count: '',
  backup_max_age_days: '',
  logs_max_age_days: '',
  kb_pending_days: '',
  report_days: '',
  schedule_enabled: true,
};

function draftFromSettings(settings: RetentionSettings): RetentionDraft {
  return {
    artifacts_orphan_days: String(settings.artifacts_orphan_days),
    backup_keep_count: String(settings.backup_keep_count),
    backup_max_age_days: String(settings.backup_max_age_days),
    logs_max_age_days: String(settings.logs_max_age_days),
    kb_pending_days: String(settings.kb_pending_days),
    report_days: String(settings.report_days),
    schedule_enabled: settings.schedule_enabled === true,
  };
}

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as {name?: unknown}).name === 'AbortError'
  );
}

function RetentionLoading({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-28" />
      <Skeleton className="h-64" />
      <Skeleton className="h-44" />
    </div>
  );
}

function NumberField({
  id,
  name,
  label,
  hint,
  value,
  error,
  max,
  disabled,
  onChange,
}: {
  id: string;
  name: string;
  label: string;
  hint: string;
  value: string;
  error: string;
  max: number;
  disabled: boolean;
  onChange: (value: string) => void;
}) {
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm font-medium text-text">
        {label}
      </label>
      <Input
        id={id}
        name={name}
        type="number"
        min={0}
        max={max}
        step={1}
        inputMode="numeric"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        disabled={disabled}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${hintId} ${errorId}` : hintId}
      />
      <p id={hintId} className="text-xs text-muted">
        {hint}
      </p>
      {error ? (
        <p id={errorId} role="alert" className="text-xs text-danger">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export default function RetentionClient() {
  const t = useTranslations('Retention');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();
  const baseId = useId();

  const [settings, setSettings] = useState<RetentionSettings | null>(null);
  const [draft, setDraft] = useState<RetentionDraft>(EMPTY_DRAFT);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [reloadTick, setReloadTick] = useState(0);
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [saving, setSaving] = useState(false);
  const [action, setAction] = useState<BusyAction>('');
  const [actionError, setActionError] = useState('');
  const [queued, setQueued] = useState<QueuedRun | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmText, setConfirmText] = useState('');

  const loadSeq = useRef(0);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setSettings(null);
      setLoaded(false);
      setLoading(false);
      setLoadError('');
      return;
    }
    const controller = new AbortController();
    const seq = loadSeq.current + 1;
    loadSeq.current = seq;
    setLoading(true);
    getRetentionSettings({signal: controller.signal})
      .then((data) => {
        if (controller.signal.aborted || seq !== loadSeq.current) return;
        setSettings(data);
        setDraft(draftFromSettings(data));
        setFieldErrors({});
        setLoadError('');
        setLoaded(true);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || seq !== loadSeq.current) return;
        if (isAbortError(err)) return;
        setLoadError(errorMessage(err));
        setLoaded(true);
      })
      .finally(() => {
        if (controller.signal.aborted || seq !== loadSeq.current) return;
        setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, reloadTick]);

  const busy = saving || action !== '';
  const formDisabled = busy || loading || !ready || !token;

  function refresh() {
    if (formDisabled) return;
    setReloadTick((value) => value + 1);
  }

  function updateField<K extends keyof RetentionDraft>(
    field: K,
    value: RetentionDraft[K],
  ) {
    setDraft((current) => ({...current, [field]: value}));
    setFieldErrors((current) => {
      if (!current[field]) return current;
      const next = {...current};
      delete next[field];
      return next;
    });
  }

  function fieldErrorText(field: keyof RetentionDraft): string {
    const key = fieldErrors[field];
    if (key === 'fieldInvalidKeep') return t('fieldInvalidKeep');
    if (key === 'fieldInvalidDays') return t('fieldInvalidDays');
    return '';
  }

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (formDisabled) return;
    const result = validateRetentionDraft(draft);
    if (!result.ok) {
      setFieldErrors(result.errors);
      toast({
        title: t('validationError'),
        description: t('validationSummary'),
        tone: 'danger',
      });
      return;
    }
    setFieldErrors({});
    setSaving(true);
    try {
      const updated = await updateRetentionSettings(result.payload);
      setSettings(updated);
      setDraft(draftFromSettings(updated));
      setLoadError('');
      toast({title: t('saved'), tone: 'success'});
    } catch (err) {
      toast({
        title: t('saveError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      setSaving(false);
    }
  }

  async function executeRun(dryRun: boolean) {
    if (formDisabled) return;
    setAction(dryRun ? 'preview' : 'run');
    setActionError('');
    try {
      const response = await runRetention({dry_run: dryRun});
      setQueued(response);
      toast({
        title: dryRun ? t('previewQueuedTitle') : t('runQueuedTitle'),
        description: t('queuedInline', {
          mode: dryRun ? t('dryRunMode') : t('applyMode'),
          jobId: response.job_id,
        }),
        tone: dryRun ? 'info' : 'warning',
      });
    } catch (err) {
      const message = errorMessage(err);
      setActionError(message);
      toast({title: t('runError'), description: message, tone: 'danger'});
    } finally {
      setAction('');
    }
  }

  function handleRun(dryRun: boolean) {
    if (formDisabled) return;
    if (!dryRun) {
      setConfirmText('');
      setConfirmOpen(true);
      return;
    }
    void executeRun(true);
  }

  function confirmCleanup() {
    if (confirmText.trim() !== 'PURGE') return;
    setConfirmOpen(false);
    void executeRun(false);
  }

  let body: ReactNode;
  if (!ready) {
    body = <RetentionLoading label={t('loading')} />;
  } else if (!token) {
    body = (
      <div className="space-y-3">
        <ErrorState
          title={t('authRequiredTitle')}
          message={t('authRequiredDescription')}
        />
        <ApiUnavailable />
      </div>
    );
  } else if (!settings && loading) {
    body = <RetentionLoading label={t('loading')} />;
  } else if (!settings && loadError) {
    body = (
      <ErrorState
        title={t('loadErrorTitle')}
        message={loadError}
        onRetry={refresh}
        retryLabel={t('retry')}
      />
    );
  } else if (!settings && !loaded) {
    body = <RetentionLoading label={t('loading')} />;
  } else if (!settings) {
    body = <EmptyState title={t('emptyTitle')} description={t('emptyDescription')} />;
  } else {
    const last = settings.last_run;
    body = (
      <>
        {loadError ? (
          <ErrorState
            title={t('loadErrorTitle')}
            message={loadError}
            onRetry={refresh}
            retryLabel={t('retry')}
          />
        ) : null}

        <p className="rounded-none border border-border bg-surface-2 px-3 py-2 text-xs text-muted">
          {t('readOnlyNote')}
        </p>
        <p className="rounded-none border border-border bg-surface-2 px-3 py-2 text-xs text-muted">
          {t('zeroDisablesNote')}
        </p>
        <p className="text-xs text-muted">{t('defaultsNote')}</p>
        <p className="text-xs text-muted">
          {settings.updated_at
            ? t('updatedMeta', {
                time: formatDateTimeLocal(settings.updated_at, locale),
                actor: settings.updated_by || t('updatedNever'),
              })
            : t('updatedNever')}
        </p>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('policyTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('policyDescription')}</p>
          </CardHeader>
          <CardContent>
            <form
              onSubmit={handleSave}
              noValidate
              className="space-y-4"
              data-testid="retention-form"
            >
              <div className="grid gap-4 sm:grid-cols-2">
                <NumberField
                  id={`${baseId}-artifacts_orphan_days`}
                  name="artifacts_orphan_days"
                  label={t('fieldArtifactsOrphanDays')}
                  hint={t('fieldArtifactsOrphanDaysHint')}
                  value={String(draft.artifacts_orphan_days)}
                  error={fieldErrorText('artifacts_orphan_days')}
                  max={RETENTION_DAY_MAX}
                  disabled={formDisabled}
                  onChange={(value) => updateField('artifacts_orphan_days', value)}
                />
                <NumberField
                  id={`${baseId}-backup_keep_count`}
                  name="backup_keep_count"
                  label={t('fieldBackupKeepCount')}
                  hint={t('fieldBackupKeepCountHint')}
                  value={String(draft.backup_keep_count)}
                  error={fieldErrorText('backup_keep_count')}
                  max={RETENTION_KEEP_MAX}
                  disabled={formDisabled}
                  onChange={(value) => updateField('backup_keep_count', value)}
                />
                <NumberField
                  id={`${baseId}-backup_max_age_days`}
                  name="backup_max_age_days"
                  label={t('fieldBackupMaxAgeDays')}
                  hint={t('fieldBackupMaxAgeDaysHint')}
                  value={String(draft.backup_max_age_days)}
                  error={fieldErrorText('backup_max_age_days')}
                  max={RETENTION_DAY_MAX}
                  disabled={formDisabled}
                  onChange={(value) => updateField('backup_max_age_days', value)}
                />
                <NumberField
                  id={`${baseId}-logs_max_age_days`}
                  name="logs_max_age_days"
                  label={t('fieldLogsMaxAgeDays')}
                  hint={t('fieldLogsMaxAgeDaysHint')}
                  value={String(draft.logs_max_age_days)}
                  error={fieldErrorText('logs_max_age_days')}
                  max={RETENTION_DAY_MAX}
                  disabled={formDisabled}
                  onChange={(value) => updateField('logs_max_age_days', value)}
                />
                <NumberField
                  id={`${baseId}-kb_pending_days`}
                  name="kb_pending_days"
                  label={t('fieldKbPendingDays')}
                  hint={t('fieldKbPendingDaysHint')}
                  value={String(draft.kb_pending_days)}
                  error={fieldErrorText('kb_pending_days')}
                  max={RETENTION_DAY_MAX}
                  disabled={formDisabled}
                  onChange={(value) => updateField('kb_pending_days', value)}
                />
                <NumberField
                  id={`${baseId}-report_days`}
                  name="report_days"
                  label={t('fieldReportDays')}
                  hint={t('fieldReportDaysHint')}
                  value={String(draft.report_days)}
                  error={fieldErrorText('report_days')}
                  max={RETENTION_DAY_MAX}
                  disabled={formDisabled}
                  onChange={(value) => updateField('report_days', value)}
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor={`${baseId}-schedule_enabled`}
                  className="inline-flex items-center gap-2 text-sm text-text"
                >
                  <input
                    id={`${baseId}-schedule_enabled`}
                    name="schedule_enabled"
                    type="checkbox"
                    checked={draft.schedule_enabled}
                    onChange={(event) =>
                      updateField('schedule_enabled', event.target.checked)
                    }
                    disabled={formDisabled}
                    aria-describedby={`${baseId}-schedule_enabled-hint`}
                    className="h-4 w-4 rounded-none border-border"
                  />
                  {t('fieldScheduleEnabled')}
                </label>
                <p id={`${baseId}-schedule_enabled-hint`} className="text-xs text-muted">
                  {t('fieldScheduleEnabledHint')}
                </p>
              </div>
              {Object.keys(fieldErrors).length > 0 ? (
                <p role="alert" className="text-xs text-danger">
                  {t('validationSummary')}
                </p>
              ) : null}
              <Button type="submit" loading={saving} disabled={formDisabled}>
                {saving ? t('saving') : t('save')}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('actionsTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('actionsDescription')}</p>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2 rounded-none border border-border bg-surface-2/40 p-3">
                <Button
                  variant="secondary"
                  onClick={() => void handleRun(true)}
                  loading={action === 'preview'}
                  disabled={formDisabled}
                >
                  {t('previewDryRun')}
                </Button>
                <p className="text-xs text-muted">{t('previewHint')}</p>
              </div>
              <div className="space-y-2 rounded-none border border-danger/40 bg-danger/5 p-3">
                <Button
                  variant="danger"
                  onClick={() => void handleRun(false)}
                  loading={action === 'run'}
                  disabled={formDisabled}
                >
                  {t('runCleanup')}
                </Button>
                <p className="text-xs text-muted">{t('runCleanupHint')}</p>
              </div>
            </div>
            {queued ? (
              <p role="status" className="text-xs text-text">
                {t('queuedInline', {
                  mode: queued.dry_run ? t('dryRunMode') : t('applyMode'),
                  jobId: queued.job_id,
                })}
              </p>
            ) : null}
            {actionError ? (
              <p role="alert" className="text-xs text-danger">
                {actionError}
              </p>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row flex-wrap items-start justify-between gap-3">
            <div>
              <CardTitle as="h3">{t('lastRunTitle')}</CardTitle>
              <p className="mt-1 text-xs text-muted">{t('lastRunDescription')}</p>
            </div>
            <Button
              variant="secondary"
              size="sm"
              onClick={refresh}
              loading={loading}
              disabled={loading || busy || !ready || !token}
            >
              {t('refresh')}
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {last ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={last.dry_run ? 'info' : 'warning'}>
                    {last.dry_run ? t('lastRunDryRun') : t('lastRunApply')}
                  </Badge>
                  <span className="text-xs text-muted">
                    {t('lastRunStarted', {
                      time: formatDateTimeLocal(last.started_at, locale),
                    })}
                  </span>
                  <span className="text-xs text-muted">
                    {t('lastRunFinished', {
                      time: formatDateTimeLocal(last.finished_at, locale),
                    })}
                  </span>
                </div>
                <Table>
                  <TableCaption>{t('lastRunTitle')}</TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('lastRunMetricColumn')}</TableHead>
                      <TableHead className="text-right">
                        {t('lastRunValueColumn')}
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    <TableRow>
                      <TableCell>{t('artifactsRowsDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.artifacts_rows_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('artifactFilesDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.artifact_files_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('artifactBytesDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatBytes(last.artifact_bytes_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('orphanFilesDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.orphan_files_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('orphanBytesDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatBytes(last.orphan_bytes_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('datasetBlobFilesDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.dataset_blob_files_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('datasetBlobBytesDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatBytes(last.dataset_blob_bytes_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('backupsDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.backups_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('backupsKept')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.backups_kept, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('logsDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.logs_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('kbEntriesDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.kb_entries_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('reportItemsDeleted')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.report_items_deleted, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('skippedReferenced')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.skipped_referenced, locale)}
                      </TableCell>
                    </TableRow>
                    <TableRow>
                      <TableCell>{t('errors')}</TableCell>
                      <TableCell className="text-right tabular-nums">
                        {formatCount(last.errors, locale)}
                      </TableCell>
                    </TableRow>
                  </TableBody>
                </Table>
              </>
            ) : (
              <EmptyState
                title={t('noLastRun')}
                description={t('lastRunDescription')}
              />
            )}
          </CardContent>
        </Card>
      </>
    );
  }

  return (
    <div className="space-y-6" data-testid="retention-settings">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </div>
        <Button
          variant="secondary"
          size="sm"
          onClick={refresh}
          loading={loading}
          disabled={!ready || !token || loading || busy}
        >
          {t('refresh')}
        </Button>
      </header>
      {body}
      <Modal
        open={confirmOpen}
        onClose={() => {
          if (action === 'run') return;
          setConfirmOpen(false);
          setConfirmText('');
        }}
        title={t('confirmTitle')}
        description={t('confirmDescription')}
        closeLabel={t('confirmCancel')}
        footer={
          <>
            <Button
              type="button"
              variant="secondary"
              onClick={() => {
                setConfirmOpen(false);
                setConfirmText('');
              }}
              disabled={action === 'run'}
            >
              {t('confirmCancel')}
            </Button>
            <Button
              type="button"
              variant="danger"
              data-testid="retention-confirm-button"
              loading={action === 'run'}
              disabled={confirmText.trim() !== 'PURGE'}
              onClick={confirmCleanup}
            >
              {t('confirmPurge')}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-xs text-muted">{t('confirmPrompt')}</p>
          {settings ? (
            <p className="text-xs text-muted" data-testid="retention-confirm-summary">
              {t('confirmSummary', {
                artifacts: String(settings.artifacts_orphan_days),
                backups: String(settings.backup_keep_count),
                logs: String(settings.logs_max_age_days),
              })}
            </p>
          ) : null}
          <label htmlFor="retention-confirm-input" className="block text-xs font-medium text-muted">
            {t('confirmInputLabel', {word: 'PURGE'})}
          </label>
          <Input
            id="retention-confirm-input"
            data-testid="retention-confirm-input"
            value={confirmText}
            onChange={(event) => setConfirmText(event.target.value)}
            placeholder="PURGE"
            autoComplete="off"
          />
        </div>
      </Modal>
    </div>
  );
}

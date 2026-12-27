'use client';

import {useCallback, useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import SafeMarkdown from '@/components/SafeMarkdown';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Select,
  Skeleton,
  useToast,
} from '@/components/ui';
import {triggerBlobDownload} from '@/lib/download.mjs';
import {formatDateTimeLocal, humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {
  createProfileReport,
  downloadProfileReportExport,
  getProfileReport,
  listProfileReports,
  listRunsByEngagement,
  requestReportExportApproval,
} from '@/lib/api';
import {
  buildReportExportApprovalPayload,
  buildReportProfilePayload,
  isValidReportLanguage,
  isValidReportProfile,
  REPORT_PROFILE_LABEL_KEYS,
  REPORT_PROFILES,
  reportPreviewSummary,
} from '@/lib/reportProfile.mjs';
import type {ReportProfileBlock} from '@/lib/types';
import type {
  Approval,
  ProfileReportRun,
  ReportPreview,
  ReportProfileCreateResponse,
  ReportProfileDetailResponse,
  Run,
} from '@/lib/types';

type EngagementOption = {
  id: string;
  name: string;
  status: string;
};

type PendingExportApproval = {
  reportRunID: string;
  format: string;
  language: string;
  approvalID: string;
  approvalHash: string;
};

const APPROVAL_STORAGE_KEY = 'pwnix_report_export_approval';

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateReportQuery(values: Record<string, string>) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  for (const [key, value] of Object.entries(values)) {
    if (value) params.set(key, value);
    else params.delete(key);
  }
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function readStoredApproval(): PendingExportApproval | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem(APPROVAL_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingExportApproval>;
    if (
      typeof parsed.reportRunID === 'string' &&
      typeof parsed.format === 'string' &&
      typeof parsed.language === 'string' &&
      typeof parsed.approvalID === 'string' &&
      typeof parsed.approvalHash === 'string'
    ) {
      return parsed as PendingExportApproval;
    }
  } catch {
    // Ignore malformed storage.
  }
  return null;
}

function storeApproval(value: PendingExportApproval | null) {
  if (typeof window === 'undefined') return;
  try {
    if (value) window.localStorage.setItem(APPROVAL_STORAGE_KEY, JSON.stringify(value));
    else window.localStorage.removeItem(APPROVAL_STORAGE_KEY);
  } catch {
    // localStorage may be unavailable; in-memory state still works.
  }
}

function isSafeHttpLink(href: string): boolean {
  return /^https?:\/\//i.test(href.trim());
}

function SafeBlocks({blocks}: {blocks: ReportProfileBlock[]}) {
  if (!Array.isArray(blocks) || blocks.length === 0) return null;
  return (
    <div className="space-y-2 text-sm text-text" data-testid="report-profile-blocks">
      {blocks.map((block, index) => {
        switch (block.kind) {
          case 'heading': {
            const level = Math.min(4, Math.max(2, Number(block.level) || 2));
            const Tag = (`h${level}` as unknown) as 'h2' | 'h3' | 'h4';
            return (
              <Tag key={index} className="font-semibold text-text">
                {block.text ?? ''}
              </Tag>
            );
          }
          case 'paragraph':
            return (
              <p key={index} className="whitespace-pre-wrap break-words">
                {block.text ?? ''}
              </p>
            );
          case 'list':
            return (
              <ol key={index} className="list-decimal space-y-1 pl-5">
                {(block.items ?? []).map((item, itemIndex) => (
                  <li key={itemIndex} className="break-words">
                    {item}
                  </li>
                ))}
              </ol>
            );
          case 'code':
            return (
              <pre
                key={index}
                className="overflow-x-auto rounded-none border border-border bg-surface-2 p-2 font-mono text-xs"
              >
                <code>{block.text ?? ''}</code>
              </pre>
            );
          case 'table':
            return (
              <div key={index} className="overflow-x-auto">
                <table className="w-full border-collapse text-xs">
                  <tbody>
                    {(block.rows ?? []).map((row, rowIndex) => (
                      <tr key={rowIndex}>
                        {row.map((cell, cellIndex) => (
                          <td
                            key={cellIndex}
                            className="border border-border px-2 py-1 align-top"
                          >
                            {cell}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          case 'link': {
            const href = block.href ?? '';
            if (!isSafeHttpLink(href)) {
              return (
                <p key={index} className="break-words">
                  {block.link_text ?? ''}
                </p>
              );
            }
            return (
              <p key={index}>
                <a
                  href={href}
                  target="_blank"
                  rel="noopener noreferrer nofollow"
                  className="text-primary underline underline-offset-2"
                >
                  {block.link_text || href}
                </a>
              </p>
            );
          }
          default:
            return (
              <p key={index} className="break-words text-xs text-muted">
                {block.text ?? ''}
              </p>
            );
        }
      })}
    </div>
  );
}

export default function ReportProfilePanel({
  engagements = [],
  onChanged,
}: {
  engagements?: EngagementOption[];
  onChanged?: () => void;
}) {
  const t = useTranslations('Reports');
  const locale = useLocale();
  const {toast} = useToast();
  const [engagementId, setEngagementId] = useState('');
  const [runId, setRunId] = useState('');
  const [profile, setProfile] = useState('bug_bounty');
  const [language, setLanguage] = useState<'en' | 'vi'>('en');
  const [runs, setRuns] = useState<Run[]>([]);
  const [reportRuns, setReportRuns] = useState<ProfileReportRun[]>([]);
  const [listLoading, setListLoading] = useState(false);
  const [preview, setPreview] = useState<ReportPreview | null>(null);
  const [activeRunID, setActiveRunID] = useState('');
  const [detailFresh, setDetailFresh] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [exportError, setExportError] = useState('');
  const [exportBusy, setExportBusy] = useState('');
  const [pendingApproval, setPendingApproval] = useState<PendingExportApproval | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  useEffect(() => {
    const queryEngagement = queryParam('engagement_id');
    const queryRun = queryParam('run_id');
    const queryReportRun = queryParam('report_run_id');
    const queryProfile = queryParam('profile');
    const queryLanguage = queryParam('language');
    if (queryEngagement) setEngagementId(queryEngagement);
    else if (engagements.length > 0) setEngagementId(engagements[0].id);
    if (queryRun) setRunId(queryRun);
    if (isValidReportProfile(queryProfile)) setProfile(queryProfile);
    if (isValidReportLanguage(queryLanguage)) setLanguage(queryLanguage);
    const stored = readStoredApproval();
    if (stored) setPendingApproval(stored);
    if (queryReportRun) {
      void loadProfileRun(queryReportRun);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!engagementId && engagements.length > 0) {
      setEngagementId(engagements[0].id);
    }
  }, [engagements, engagementId]);

  const loadProfileRun = useCallback(
    async (id: string) => {
      setLoading(true);
      setError('');
      try {
        const data: ReportProfileDetailResponse = await getProfileReport(id);
        setPreview(data.preview);
        setActiveRunID(data.report_run.id);
        setDetailFresh(data.input_fresh);
        setEngagementId(data.report_run.engagement_id);
        setRunId(data.report_run.run_id || '');
        setProfile(data.report_run.profile);
        if (isValidReportLanguage(data.report_run.language)) {
          setLanguage(data.report_run.language);
        }
        updateReportQuery({
          engagement_id: data.report_run.engagement_id,
          run_id: data.report_run.run_id || '',
          report_run_id: data.report_run.id,
          profile: data.report_run.profile,
          language: String(data.report_run.language),
        });
      } catch (err) {
        setError(errorMessage(err));
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (!engagementId) {
      setRuns([]);
      return;
    }
    let cancelled = false;
    async function loadRuns() {
      try {
        const list = await listRunsByEngagement(engagementId);
        if (!cancelled) setRuns(Array.isArray(list) ? list : []);
      } catch {
        if (!cancelled) setRuns([]);
      }
    }
    void loadRuns();
    return () => {
      cancelled = true;
    };
  }, [engagementId]);

  useEffect(() => {
    const controller = new AbortController();
    async function loadList() {
      setListLoading(true);
      try {
        const body = await listProfileReports(
          {
            engagement_id: engagementId || undefined,
            profile: profile || undefined,
            language: language || undefined,
            limit: 20,
            offset: 0,
          },
          {signal: controller.signal},
        );
        if (controller.signal.aborted) return;
        setReportRuns(Array.isArray(body?.data) ? body.data : []);
      } catch (err) {
        if (controller.signal.aborted) return;
        setExportError('');
        void err;
      } finally {
        if (!controller.signal.aborted) setListLoading(false);
      }
    }
    void loadList();
    return () => controller.abort();
  }, [engagementId, profile, language, refreshTick]);

  const summary = useMemo(
    () => reportPreviewSummary(preview),
    [preview],
  );

  async function handlePreview() {
    if (!engagementId) {
      setError(t('profile.engagementRequired'));
      return;
    }
    setLoading(true);
    setError('');
    setExportError('');
    try {
      const payload = buildReportProfilePayload({
        engagement_id: engagementId,
        run_id: runId,
        profile,
        language,
        require_narrative: false,
      });
      const data: ReportProfileCreateResponse = await createProfileReport(payload as {
        engagement_id: string;
        run_id?: string;
        profile: string;
        language: string;
        require_narrative?: boolean;
      });
      setPreview(data.preview);
      setActiveRunID(data.report_run.id);
      setDetailFresh(true);
      updateReportQuery({
        engagement_id: data.report_run.engagement_id,
        run_id: data.report_run.run_id || '',
        report_run_id: data.report_run.id,
        profile: data.report_run.profile,
        language: String(data.report_run.language),
      });
      setRefreshTick((value) => value + 1);
      onChanged?.();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleRequestExport(format: string) {
    if (!activeRunID) {
      setExportError(t('profile.previewFirst'));
      return;
    }
    setExportBusy(`request:${format}`);
    setExportError('');
    try {
      const payload = buildReportExportApprovalPayload({
        report_run_id: activeRunID,
        format,
        language,
        include_evidence: true,
        redact_pii: true,
      });
      const appr: Approval = await requestReportExportApproval(payload as {
        report_run_id: string;
        format: string;
        language?: string;
        include_evidence?: boolean;
        redact_pii?: boolean;
      });
      const next: PendingExportApproval = {
        reportRunID: activeRunID,
        format,
        language,
        approvalID: appr.approval_id || appr.id,
        approvalHash: appr.approval_hash || appr.invocation_hash,
      };
      setPendingApproval(next);
      storeApproval(next);
      toast({title: t('profile.approvalRequested'), tone: 'info'});
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExportBusy('');
    }
  }

  async function handleRetryDownload(approval: PendingExportApproval) {
    setExportBusy(`download:${approval.format}`);
    setExportError('');
    try {
      const file = await downloadProfileReportExport(
        approval.reportRunID,
        {
          format: approval.format,
          lang: approval.language,
          include_evidence: true,
          redact_pii: true,
        },
        approval.approvalID,
        approval.approvalHash,
      );
      triggerBlobDownload(file.blob, file.filename);
      toast({title: t('profile.exportSuccess', {format: approval.format}), tone: 'success'});
      setPendingApproval(null);
      storeApproval(null);
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExportBusy('');
    }
  }

  async function handleReRender() {
    if (!engagementId) return;
    setLoading(true);
    setError('');
    try {
      const payload = buildReportProfilePayload({
        engagement_id: engagementId,
        run_id: runId,
        profile,
        language,
        require_narrative: false,
      });
      const data = await createProfileReport(payload as {
        engagement_id: string;
        run_id?: string;
        profile: string;
        language: string;
        require_narrative?: boolean;
      });
      setPreview(data.preview);
      setActiveRunID(data.report_run.id);
      setDetailFresh(true);
      updateReportQuery({
        engagement_id: data.report_run.engagement_id,
        run_id: data.report_run.run_id || '',
        report_run_id: data.report_run.id,
        profile: data.report_run.profile,
        language: String(data.report_run.language),
      });
      setRefreshTick((value) => value + 1);
      onChanged?.();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  const formatButtons: Array<{format: string; label: string}> = [
    {format: 'zip', label: t('profile.exportZip')},
    {format: 'md', label: t('profile.exportMarkdown')},
    {format: 'html', label: t('profile.exportHtml')},
    {format: 'json', label: t('profile.exportJson')},
  ];

  return (
    <Card data-testid="report-profile-panel">
      <CardHeader>
        <CardTitle>{t('profile.title')}</CardTitle>
        <p className="text-xs text-muted">{t('profile.subtitle')}</p>
      </CardHeader>
      <CardContent className="space-y-4">
        <div
          data-testid="report-sections"
          aria-label={t('profile.sectionsLabel')}
          className="flex flex-wrap gap-2 border-b border-border pb-2 text-xs text-muted"
        >
          {['summary', 'findings', 'evidence', 'graph', 'export'].map((section) => (
            <span key={section} className="rounded-none border border-border bg-surface-2/50 px-2 py-0.5">
              {t(`profile.section${section.charAt(0).toUpperCase()}${section.slice(1)}`)}
            </span>
          ))}
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1">
            <label
              htmlFor="profile-engagement"
              className="block text-xs font-medium text-muted"
            >
              {t('profile.engagementLabel')}
            </label>
            <Select
              id="profile-engagement"
              data-testid="profile-engagement"
              value={engagementId}
              onChange={(event) => {
                setEngagementId(event.target.value);
                setRunId('');
                setActiveRunID('');
                setDetailFresh(null);
                updateReportQuery({
                  engagement_id: event.target.value,
                  run_id: '',
                  report_run_id: '',
                });
              }}
            >
              <option value="">{t('profile.selectEngagement')}</option>
              {engagements.map((engagement) => (
                <option key={engagement.id} value={engagement.id}>
                  {engagement.name}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <label htmlFor="profile-run" className="block text-xs font-medium text-muted">
              {t('profile.runLabel')}
            </label>
            <Select
              id="profile-run"
              data-testid="profile-run"
              value={runId}
              onChange={(event) => {
                setRunId(event.target.value);
                updateReportQuery({run_id: event.target.value});
              }}
            >
              <option value="">{t('profile.runOptional')}</option>
              {runs.map((run) => (
                <option key={run.id} value={run.id}>
                  {run.goal || run.id} ({humanizeEnum(run.status)})
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <label htmlFor="profile-select" className="block text-xs font-medium text-muted">
              {t('profile.profileLabel')}
            </label>
            <Select
              id="profile-select"
              data-testid="profile-select"
              value={profile}
              onChange={(event) => {
                setProfile(event.target.value);
                updateReportQuery({profile: event.target.value});
              }}
            >
              {REPORT_PROFILES.map((item) => (
                <option key={item} value={item}>
                  {t(`profile.${REPORT_PROFILE_LABEL_KEYS[item]}`)}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <div
              role="group"
              aria-label={t('profile.languageLabel')}
              className="flex flex-wrap items-center gap-2 pt-5"
            >
              <span className="text-xs font-medium text-muted">
                {t('profile.languageLabel')}
              </span>
              <Button
                size="sm"
                variant={language === 'en' ? 'primary' : 'secondary'}
                aria-pressed={language === 'en'}
                onClick={() => {
                  setLanguage('en');
                  updateReportQuery({language: 'en'});
                }}
              >
                {t('profile.langEn')}
              </Button>
              <Button
                size="sm"
                variant={language === 'vi' ? 'primary' : 'secondary'}
                aria-pressed={language === 'vi'}
                onClick={() => {
                  setLanguage('vi');
                  updateReportQuery({language: 'vi'});
                }}
              >
                {t('profile.langVi')}
              </Button>
            </div>
            <p className="text-xs text-muted">{t('profile.languageHint')}</p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            data-testid="profile-preview-button"
            size="sm"
            loading={loading}
            onClick={() => void handlePreview()}
          >
            {loading ? t('profile.previewing') : t('profile.preview')}
          </Button>
          {activeRunID ? (
            <Button
              data-testid="profile-rerender-button"
              size="sm"
              variant="secondary"
              loading={loading}
              onClick={() => void handleReRender()}
            >
              {t('profile.reRender')}
            </Button>
          ) : null}
          {detailFresh === false ? (
            <Badge tone="warning" data-testid="profile-stale-badge">
              {t('profile.staleBadge')}
            </Badge>
          ) : detailFresh === true ? (
            <Badge tone="success" data-testid="profile-fresh-badge">
              {t('profile.freshBadge')}
            </Badge>
          ) : null}
        </div>
        {error ? (
          <p role="alert" className="text-xs text-danger">
            {error}
          </p>
        ) : null}
        {loading && !preview ? <Skeleton className="h-32" /> : null}
        {preview ? (
          <div className="space-y-3" data-testid="report-profile-preview">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="neutral">
                {t('profile.profileLabel')}: {preview.profile}
              </Badge>
              <Badge tone="neutral">
                {t('profile.languageLabel')}: {preview.language}
              </Badge>
              <Badge tone="success">
                {t('verifiedFindings')}: {summary.verified_findings}
              </Badge>
              <Badge tone="warning">
                {t('unverifiedFindings')}: {summary.unverified_findings}
              </Badge>
              <Badge tone="info">{summary.narrative_status || 'deterministic_only'}</Badge>
            </div>
            {summary.summary ? (
              <p className="whitespace-pre-wrap break-words text-sm text-text">
                {summary.summary}
              </p>
            ) : null}
            {summary.headings.length > 0 ? (
              <div className="space-y-1">
                <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                  {t('profile.headingsLabel')}
                </h3>
                <ul data-testid="profile-headings" className="list-disc space-y-0.5 pl-5 text-xs text-text">
                  {summary.headings.map((heading, index) => (
                    <li key={`${heading}-${index}`}>{heading}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {summary.markdown ? (
              <div className="rounded-none border border-border bg-surface-2/40 p-4">
                <SafeMarkdown markdown={preview.markdown} headingBase={3} />
              </div>
            ) : null}
            <details>
              <summary className="cursor-pointer text-xs font-medium text-muted">
                {t('profile.blocksLabel')}
              </summary>
              <div className="mt-2 rounded-none border border-border bg-surface p-3">
                <SafeBlocks blocks={summary.blocks as ReportProfileBlock[]} />
              </div>
            </details>
          </div>
        ) : null}

        {activeRunID ? (
          <div className="space-y-2 border-t border-border pt-3">
            <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
              {t('profile.exportsTitle')}
            </h3>
            <p className="text-[11px] text-muted" data-testid="report-sharing-note">
              {t('profile.sharingCopyNote')}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {formatButtons.map(({format, label}) => (
                <Button
                  key={format}
                  size="sm"
                  variant="secondary"
                  loading={exportBusy === `request:${format}`}
                  disabled={exportBusy !== '' || Boolean(pendingApproval)}
                  title={pendingApproval ? t('profile.approvalPending', {format: pendingApproval.format}) : undefined}
                  onClick={() => void handleRequestExport(format)}
                >
                  {label}
                </Button>
              ))}
            </div>
            {pendingApproval && pendingApproval.reportRunID === activeRunID ? (
              <div
                data-testid="profile-export-approval"
                className="space-y-2 rounded-none border border-warning/40 bg-warning/10 p-3 text-xs"
              >
                <p className="font-medium text-text">
                  {t('profile.approvalPending', {format: pendingApproval.format})}
                </p>
                <p className="break-all font-mono text-text">
                  {pendingApproval.approvalID}
                </p>
                <p className="break-all font-mono text-muted">
                  {pendingApproval.approvalHash}
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  <Link
                    href="/approvals"
                    className="font-medium text-primary underline underline-offset-2"
                  >
                    {t('profile.openApprovals')}
                  </Link>
                  <Button
                    data-testid="profile-retry-export"
                    size="sm"
                    loading={exportBusy === `download:${pendingApproval.format}`}
                    disabled={exportBusy !== ''}
                    onClick={() => void handleRetryDownload(pendingApproval)}
                  >
                    {t('profile.retryExport')}
                  </Button>
                </div>
              </div>
            ) : null}
            {exportError ? (
              <p role="alert" className="text-xs text-danger">
                {exportError}
              </p>
            ) : null}
          </div>
        ) : null}

        <div className="space-y-2 border-t border-border pt-3">
          <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
            {t('profile.renderedRuns')}
          </h3>
          {listLoading ? (
            <Skeleton className="h-16" />
          ) : reportRuns.length === 0 ? (
            <p className="text-xs text-muted">{t('profile.noRuns')}</p>
          ) : (
            <ul data-testid="profile-report-list" className="space-y-2">
              {reportRuns.map((item) => (
                <li
                  key={item.id}
                  className={`rounded-none border p-2.5 text-xs ${
                    item.id === activeRunID
                      ? 'border-primary/50 bg-primary/5'
                      : 'border-border bg-surface'
                  }`}
                >
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge tone="info">{item.profile}</Badge>
                        <Badge tone="neutral">{item.language}</Badge>
                        <Badge tone={item.status === 'rendered' ? 'success' : 'warning'}>
                          {humanizeEnum(item.status)}
                        </Badge>
                      </div>
                      <p className="break-all font-mono text-muted">{item.id}</p>
                      <p className="text-muted">
                        {formatDateTimeLocal(item.created_at, locale)}
                      </p>
                    </div>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void loadProfileRun(item.id)}
                    >
                      {t('profile.openReport')}
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

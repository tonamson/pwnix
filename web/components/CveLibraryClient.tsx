'use client';

import {useEffect, useId, useState, type FormEvent, type ReactNode} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Input,
  Select,
  Skeleton,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {useUiMode} from '@/components/use-ui-mode';
import {
  deleteKBEntry,
  getKBEntry,
  getKBPOC,
  getKBStats,
  rebuildKBFTS,
  searchKB,
} from '@/lib/api';
import type {KBSearchParams} from '@/lib/api';
import {
  formatDateTimeLocal,
  formatNumber,
  humanizeEnum,
  severityTone,
  statusTone,
} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {statusHelpKey, statusLabelKey, severityLabelKey} from '@/lib/cveUiSimple.mjs';
import {isSafeUrl} from '@/lib/safeMarkdown.mjs';
import {useToken} from '@/lib/token';
import harness from '@/lib/cveHarness';
import DistillerDossier from './DistillerDossier';
import type {
  KBEntry,
  KBHit,
  KBPOCResult,
  KBSearchResponse,
  KBStats,
} from '@/lib/types';

const PAGE_SIZE_DEFAULT = 20;

type FilterDraft = {
  query: string;
  vendor: string;
  product: string;
  cve_id: string;
  cpe: string;
  vuln_class: string;
  severity: string;
  status: string;
  cvss_min: string;
  epss_min: string;
  since_days: string;
  until: string;
  sort: string;
  kev: boolean;
  has_poc: boolean;
  has_writeup: boolean;
};

const EMPTY_FILTERS: FilterDraft = {
  query: '',
  vendor: '',
  product: '',
  cve_id: '',
  cpe: '',
  vuln_class: '',
  severity: '',
  status: '',
  cvss_min: '',
  epss_min: '',
  since_days: '',
  until: '',
  sort: 'relevance',
  kev: false,
  has_poc: false,
  has_writeup: false,
};

function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as {name?: unknown}).name === 'AbortError'
  );
}

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQueryId(id: string | null) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  if (id) params.set('id', id);
  else params.delete('id');
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function parseFloatRange(value: string, min: number, max: number): number | null | undefined {
  const trimmed = value.trim();
  if (trimmed === '') return undefined;
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

function parseIntRange(value: string, min: number, max: number): number | null | undefined {
  const trimmed = value.trim();
  if (trimmed === '') return undefined;
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

function statusLabel(status: string | undefined, t: (key: string) => string): string {
  const key = statusLabelKey(status);
  if (key) return t(key);
  return status ? humanizeEnum(status) : 'N/A';
}

function statusHelp(status: string | undefined, t: (key: string) => string): string {
  const key = statusHelpKey(status);
  return key ? t(key) : '';
}

function severityLabel(severity: string | undefined, t: (key: string) => string): string {
  const key = severityLabelKey(severity);
  if (key) return t(key);
  return severity ? humanizeEnum(severity) : 'N/A';
}

function ExternalLink({href, children}: {href?: string; children: ReactNode}) {
  if (!href || !isSafeUrl(href)) {
    return <span className="break-all text-muted">{children}</span>;
  }
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="break-all text-primary underline underline-offset-2 hover:opacity-80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      {children}
    </a>
  );
}

function LibrarySkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-32" />
      <Skeleton className="h-24" />
      <Skeleton className="h-24" />
      <Skeleton className="h-24" />
    </div>
  );
}

function HitCard({
  hit,
  locale,
  onOpen,
  openLabel,
}: {
  hit: KBHit;
  locale: string;
  onOpen: () => void;
  openLabel: string;
}) {
  const t = useTranslations('CveLibrary');
  const statusHelpId = useId();
  const vendors = Array.isArray(hit.vendors) ? hit.vendors : [];
  const products = Array.isArray(hit.products) ? hit.products : [];
  const context = [...vendors, ...products].filter(Boolean).slice(0, 4);
  const statusBadgeTone = statusTone(hit.status);
  return (
    <article className="space-y-3 rounded-none border border-border bg-surface p-4">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 space-y-1">
          <button
            type="button"
            onClick={onOpen}
            aria-label={`${openLabel}: ${hit.cve_id}`}
            className={`break-all text-sm font-semibold text-primary underline-offset-2 hover:underline ${harness.data}`}
          >
            {hit.cve_id}
          </button>
          <h2 className="break-words text-base font-semibold text-text">
            {hit.title || t('untitled')}
          </h2>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {hit.severity ? (
            <Badge tone={severityTone(hit.severity)}>
              {severityLabel(hit.severity, t)}
            </Badge>
          ) : null}
          <span className={`text-xs text-muted ${harness.data}`}>
            {t('cvssLabel', {score: formatNumber(hit.cvss_score, locale)})}
          </span>
        </div>
      </div>
      {hit.summary ? (
        <p className="line-clamp-3 break-words text-sm text-muted">{hit.summary}</p>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        {hit.status ? (
          <Badge
            tone={statusBadgeTone === 'success' ? 'neutral' : statusBadgeTone}
            title={statusHelp(hit.status, t)}
            tabIndex={0}
            aria-describedby={hit.status ? statusHelpId : undefined}
          >
            {statusLabel(hit.status, t)}
          </Badge>
        ) : null}
        {hit.status ? (
          <span id={statusHelpId} className="sr-only">
            {statusHelp(hit.status, t)}
          </span>
        ) : null}
        {hit.kev ? <Badge tone="danger">{t('kevBadge')}</Badge> : null}
        {hit.has_poc ? <Badge tone="info">{t('pocBadge')}</Badge> : null}
        {hit.has_writeup ? <Badge tone="info">{t('writeupBadge')}</Badge> : null}
        {hit.stale ? <Badge tone="warning">{t('staleBadge')}</Badge> : null}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
        <span className={harness.data}>
          {t('epssLabel', {score: formatNumber(hit.epss, locale)})}
        </span>
        {hit.vuln_class ? <span className="break-words">{hit.vuln_class}</span> : null}
        {hit.last_checked_at ? (
          <span className={harness.data}>
            {t('lastChecked', {time: formatDateTimeLocal(hit.last_checked_at, locale)})}
          </span>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
        <span className="break-words">{context.join(' / ')}</span>
        {hit.updated_at ? (
          <span className={harness.data}>
            {t('updatedAt', {time: formatDateTimeLocal(hit.updated_at, locale)})}
          </span>
        ) : null}
      </div>
    </article>
  );
}

function KbEntryDetail({
  cveId,
  refreshTick,
  onBack,
  onDeleted,
}: {
  cveId: string;
  refreshTick: number;
  onBack: () => void;
  onDeleted: () => void;
}) {
  const t = useTranslations('CveLibrary');
  const locale = useLocale();
  const [mode] = useUiMode();
  const {toast} = useToast();
  const statusHelpId = useId();

  const [entry, setEntry] = useState<KBEntry | null>(null);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const [pocViews, setPocViews] = useState<Record<string, KBPOCResult>>({});
  const [pocLoadingId, setPocLoadingId] = useState<string | null>(null);
  const [pocErrors, setPocErrors] = useState<Record<string, string>>({});

  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const result = await getKBEntry(cveId, {signal});
        if (signal.aborted) return;
        setEntry(result);
        setLoaded(true);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [cveId, refreshTick, retryTick]);

  async function loadPoc(pocId: string) {
    setPocLoadingId(pocId);
    setPocErrors((current) => {
      const next = {...current};
      delete next[pocId];
      return next;
    });
    try {
      const result = await getKBPOC(pocId);
      setPocViews((current) => ({...current, [pocId]: result}));
    } catch (err) {
      setPocErrors((current) => ({...current, [pocId]: errorMessage(err)}));
    } finally {
      setPocLoadingId((current) => (current === pocId ? null : current));
    }
  }

  async function confirmDelete() {
    if (!entry) return;
    setDeleting(true);
    try {
      await deleteKBEntry(entry.cve_id);
      toast({title: t('deleteSuccess'), tone: 'success'});
      setDeleteOpen(false);
      onDeleted();
    } catch (err) {
      const message = errorMessage(err);
      toast({title: t('deleteError'), description: message, tone: 'danger'});
    } finally {
      setDeleting(false);
    }
  }

  if (loading && !loaded) {
    return (
      <div className="space-y-4" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-40" />
        <Skeleton className="h-56" />
        <Skeleton className="h-40" />
      </div>
    );
  }

  if (error && !entry) {
    return (
      <ErrorState
        title={t('detailLoadErrorTitle')}
        message={error}
        onRetry={() => setRetryTick((value) => value + 1)}
        retryLabel={t('retry')}
      />
    );
  }

  if (!entry) {
    return (
      <EmptyState
        title={t('emptyTitle')}
        description={t('emptyDescription')}
        action={
          <Button variant="secondary" size="sm" onClick={onBack}>
            {t('backToList')}
          </Button>
        }
      />
    );
  }

  const products = Array.isArray(entry.products) ? entry.products : [];
  const sources = Array.isArray(entry.sources) ? entry.sources : [];
  const writeups = Array.isArray(entry.writeups) ? entry.writeups : [];
  const pocs = Array.isArray(entry.pocs) ? entry.pocs : [];
  const citations = Array.isArray(entry.citations) ? entry.citations : [];
  const references = Array.isArray(entry.references) ? entry.references : [];
  const prerequisites = Array.isArray(entry.prerequisites) ? entry.prerequisites : [];
  const exploitationSteps = Array.isArray(entry.exploitation_steps)
    ? entry.exploitation_steps
    : [];
  const tags = Array.isArray(entry.tags) ? entry.tags : [];
  const freshness = entry.freshness;
  const statusBadgeTone = statusTone(entry.status);

  return (
    <div className="space-y-6" data-testid="cve-detail">
      <Card>
        <CardHeader>
          <p className={harness.marker}>{t('detailMarker')}</p>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <Button variant="ghost" size="sm" onClick={onBack}>
                  {t('backToList')}
                </Button>
                <Badge tone="warning">{t('freshUntrusted')}</Badge>
                <Badge
                  tone={statusBadgeTone === 'success' ? 'neutral' : statusBadgeTone}
                  title={statusHelp(entry.status, t)}
                  tabIndex={0}
                  aria-describedby={entry.status ? statusHelpId : undefined}
                >
                  {statusLabel(entry.status, t)}
                </Badge>
                <span id={statusHelpId} className="sr-only">
                  {statusHelp(entry.status, t)}
                </span>
                {entry.stale ? <Badge tone="warning">{t('staleBadge')}</Badge> : null}
              </div>
              <h2 className="break-all font-mono text-lg font-semibold text-text">
                {entry.cve_id}
              </h2>
              <p className="break-words text-base font-semibold text-text">
                {entry.title || 'N/A'}
              </p>
              <div className="flex flex-wrap gap-1.5">
                {entry.severity ? (
                  <Badge tone={severityTone(entry.severity)}>
                    {severityLabel(entry.severity, t)}
                  </Badge>
                ) : null}
                {entry.kev || entry.cisa_kev ? <Badge tone="danger">{t('kevBadge')}</Badge> : null}
                {entry.has_poc ? <Badge tone="info">{t('pocBadge')}</Badge> : null}
                {entry.has_writeup ? <Badge tone="info">{t('writeupBadge')}</Badge> : null}
              </div>
            </div>
            <div className="flex shrink-0 flex-wrap gap-2">
              <Button
                variant="secondary"
                size="sm"
                loading={loading}
                onClick={() => setRetryTick((value) => value + 1)}
              >
                {t('refresh')}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="text-danger hover:bg-danger/10"
                onClick={() => setDeleteOpen(true)}
              >
                {t('deleteEntry')}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <p className={harness.notice}>{t('untrustedBanner')}</p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('detailSummaryTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-1">
            <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
              {t('detailSummaryLabel')}
            </h3>
            <p className="whitespace-pre-wrap break-words text-sm text-text">
              {entry.summary || 'N/A'}
            </p>
          </div>
          <div className="space-y-1">
            <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
              {t('detailDescription')}
            </h3>
            <p className="whitespace-pre-wrap break-words text-sm text-text">
              {entry.description || 'N/A'}
            </p>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('detailRiskTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className={harness.readoutGrid}>
            <div className={harness.readoutCell}>
              <dt className={harness.microLabel}>{t('metaSeverity')}</dt>
              <dd className="text-sm text-text">
                {entry.severity ? severityLabel(entry.severity, t) : 'N/A'}
              </dd>
            </div>
            <div className={harness.readoutCell}>
              <dt className={harness.microLabel}>{t('metaCvss')}</dt>
              <dd className={`text-sm text-text ${harness.data}`}>
                {formatNumber(entry.cvss_score, locale)}
              </dd>
            </div>
            <div className={harness.readoutCell}>
              <dt className={harness.microLabel}>{t('metaEpss')}</dt>
              <dd className={`text-sm text-text ${harness.data}`}>
                {formatNumber(entry.epss_score ?? entry.epss, locale)}
              </dd>
            </div>
            <div className={harness.readoutCell}>
              <dt className={harness.microLabel}>{t('metaKev')}</dt>
              <dd className="text-sm text-text">
                {entry.kev || entry.cisa_kev ? t('kevBadge') : t('detailNone')}
              </dd>
            </div>
            <div className={harness.readoutCell}>
              <dt className={harness.microLabel}>{t('metaStatus')}</dt>
              <dd
                className="text-sm text-text"
                tabIndex={0}
                aria-describedby={entry.status ? statusHelpId : undefined}
              >
                {statusLabel(entry.status, t)}
              </dd>
            </div>
          </dl>
          {entry.poc_summary ? (
            <div className="mt-4 space-y-1">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('detailPocSummary')}
              </h3>
              <p className="whitespace-pre-wrap break-words text-sm text-text">
                {entry.poc_summary}
              </p>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t('detailAffectedTitle')}</CardTitle>
          </CardHeader>
          <CardContent>
            {products.length === 0 ? (
              <p className="text-sm text-muted">{t('detailNoProducts')}</p>
            ) : (
              <ul className="space-y-3">
                {products.map((product, index) => (
                  <li
                    key={product.id || `${product.vendor}-${product.product}-${index}`}
                    className="space-y-2 rounded-none border border-border bg-surface-2/40 p-3"
                  >
                    <p className="break-words text-sm font-semibold text-text">
                      {[product.vendor, product.product].filter(Boolean).join(' / ') || 'N/A'}
                    </p>
                    {product.versions.length > 0 ? (
                      <div className="text-xs">
                        <span className="font-medium text-muted">{t('detailVersions')}: </span>
                        <span className="break-words text-text">
                          {product.versions.join(', ')}
                        </span>
                      </div>
                    ) : null}
                    {product.cpes.length > 0 ? (
                      <div className="space-y-1 text-xs">
                        <span className="font-medium text-muted">{t('detailCpe')}</span>
                        <ul className="space-y-1">
                          {product.cpes.map((cpe, cpeIndex) => (
                            <li
                              key={`${cpe}-${cpeIndex}`}
                              className="break-all rounded-none bg-surface px-2 py-1 font-mono text-[11px] text-text"
                            >
                              {cpe}
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('detailExploitationTitle')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('detailPrerequisites')}
              </h3>
              {prerequisites.length === 0 ? (
                <p className="text-sm text-muted">{t('detailNone')}</p>
              ) : (
                <ul className="list-disc space-y-1 pl-5 text-sm text-text">
                  {prerequisites.map((item, index) => (
                    <li key={index} className="break-words whitespace-pre-wrap">
                      {item}
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div className="space-y-1">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('detailSteps')}
              </h3>
              {exploitationSteps.length === 0 ? (
                <p className="text-sm text-muted">{t('detailNone')}</p>
              ) : (
                <ol className="list-decimal space-y-1 pl-5 text-sm text-text">
                  {exploitationSteps.map((item, index) => (
                    <li key={index} className="break-words whitespace-pre-wrap">
                      {item}
                    </li>
                  ))}
                </ol>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t('detailPocsTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('pocReadonlyNote')}</p>
        </CardHeader>
        <CardContent>
          {pocs.length === 0 ? (
            <p className="text-sm text-muted">{t('detailNoPocs')}</p>
          ) : (
            <ul className="space-y-4">
              {pocs.map((poc) => {
                const view = pocViews[poc.id];
                const pocError = pocErrors[poc.id];
                const fileName = poc.file_url || poc.repo_url || poc.id;
                return (
                  <li
                    key={poc.id}
                    className="space-y-3 rounded-none border border-border bg-surface-2/40 p-3"
                  >
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0 space-y-1">
                        <h3 className="break-all text-sm font-semibold text-text">
                          {poc.summary || fileName}
                        </h3>
                        <div className="flex flex-wrap gap-1.5">
                          <Badge tone="warning">{t('pocUntrusted')}</Badge>
                          <Badge tone="neutral">{t('pocTextOnly')}</Badge>
                          {poc.language ? (
                            <Badge tone="info">{poc.language}</Badge>
                          ) : null}
                          {poc.license_note ? (
                            <Badge tone="neutral">{poc.license_note}</Badge>
                          ) : null}
                        </div>
                      </div>
                      <Button
                        variant="secondary"
                        size="sm"
                        loading={pocLoadingId === poc.id}
                        disabled={pocLoadingId !== null && pocLoadingId !== poc.id}
                        onClick={() => void loadPoc(poc.id)}
                      >
                        {pocLoadingId === poc.id
                          ? t('pocLoading')
                          : view
                            ? t('pocReload')
                            : t('pocPreview')}
                      </Button>
                    </div>
                    <dl className="grid gap-2 text-xs sm:grid-cols-2">
                      {poc.language ? (
                        <div>
                          <dt className="font-medium text-muted">{t('pocLanguage')}</dt>
                          <dd className="break-words text-text">{poc.language}</dd>
                        </div>
                      ) : null}
                      {poc.repo_url ? (
                        <div>
                          <dt className="font-medium text-muted">{t('pocRepo')}</dt>
                          <dd>
                            <ExternalLink href={poc.repo_url}>{poc.repo_url}</ExternalLink>
                          </dd>
                        </div>
                      ) : null}
                      {poc.file_url ? (
                        <div>
                          <dt className="font-medium text-muted">{t('pocFile')}</dt>
                          <dd>
                            <ExternalLink href={poc.file_url}>{poc.file_url}</ExternalLink>
                          </dd>
                        </div>
                      ) : null}
                      {poc.license_note ? (
                        <div>
                          <dt className="font-medium text-muted">{t('pocLicense')}</dt>
                          <dd className="break-words text-text">{poc.license_note}</dd>
                        </div>
                      ) : null}
                      {poc.sha256 ? (
                        <div>
                          <dt className="font-medium text-muted">{t('pocSha')}</dt>
                          <dd className="break-all font-mono text-[11px] text-text">
                            {poc.sha256}
                          </dd>
                        </div>
                      ) : null}
                      <div>
                        <dt className="font-medium text-muted">{t('pocTrust')}</dt>
                        <dd className="break-words text-text">
                          {poc.source_url || poc.trust || 'N/A'}
                        </dd>
                      </div>
                    </dl>
                    {pocError ? (
                      <p role="alert" className="text-xs text-danger">
                        {pocError}
                      </p>
                    ) : null}
                    {view ? (
                      <div className="space-y-2">
                        <div className="flex flex-wrap gap-1.5">
                          <Badge tone="warning">{t('pocUntrusted')}</Badge>
                          <Badge tone={view.executed ? 'danger' : 'neutral'}>
                            {view.executed ? t('pocExecutedTrue') : t('pocExecutedFalse')}
                          </Badge>
                          {view.truncated ? <Badge tone="warning">{t('pocTruncated')}</Badge> : null}
                          {view.sanitized ? <Badge tone="neutral">{t('pocSanitized')}</Badge> : null}
                          {view.text_only ? <Badge tone="neutral">{t('pocTextOnly')}</Badge> : null}
                        </div>
                        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                          <span>
                            {t('pocSize')}: {formatNumber(view.size, locale)}
                          </span>
                          <span>
                            {t('pocReturned')}: {formatNumber(view.returned_bytes, locale)}
                          </span>
                        </div>
                        <pre className="max-h-96 overflow-auto rounded-none border border-border bg-surface p-3 font-mono text-xs leading-5 text-text">
                          <code>{view.code_text}</code>
                        </pre>
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('detailWriteupsTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          {writeups.length === 0 ? (
            <p className="text-sm text-muted">{t('detailNoWriteups')}</p>
          ) : (
            <ul className="space-y-3">
              {writeups.map((writeup) => (
                <li
                  key={writeup.id}
                  className="space-y-2 rounded-none border border-border bg-surface-2/40 p-3"
                >
                  <h3 className="break-words text-sm font-semibold text-text">
                    {writeup.title || writeup.id}
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    <Badge tone="warning">{t('freshUntrusted')}</Badge>
                    {writeup.language ? <Badge tone="neutral">{writeup.language}</Badge> : null}
                    {writeup.trust ? <Badge tone="neutral">{writeup.trust}</Badge> : null}
                  </div>
                  {writeup.summary ? (
                    <p className="whitespace-pre-wrap break-words text-sm text-muted">
                      {writeup.summary}
                    </p>
                  ) : null}
                  {writeup.extracted_steps.length > 0 ? (
                    <div className="space-y-1">
                      <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                        {t('writeupSteps')}
                      </h3>
                      <ol className="list-decimal space-y-1 pl-5 text-sm text-text">
                        {writeup.extracted_steps.map((step, index) => (
                          <li key={index} className="break-words whitespace-pre-wrap">
                            {step}
                          </li>
                        ))}
                      </ol>
                    </div>
                  ) : null}
                  <dl className="grid gap-2 text-xs sm:grid-cols-2">
                    {writeup.source_url ? (
                      <div>
                        <dt className="font-medium text-muted">{t('writeupSource')}</dt>
                        <dd>
                          <ExternalLink href={writeup.source_url}>
                            {writeup.source_url}
                          </ExternalLink>
                        </dd>
                      </div>
                    ) : null}
                    {writeup.license_note ? (
                      <div>
                        <dt className="font-medium text-muted">{t('writeupLicense')}</dt>
                        <dd className="break-words text-text">{writeup.license_note}</dd>
                      </div>
                    ) : null}
                    {writeup.sha256 ? (
                      <div>
                        <dt className="font-medium text-muted">{t('writeupSha')}</dt>
                        <dd className="break-all font-mono text-[11px] text-text">
                          {writeup.sha256}
                        </dd>
                      </div>
                    ) : null}
                    <div>
                      <dt className="font-medium text-muted">{t('writeupCreated')}</dt>
                      <dd className="text-text">
                        {formatDateTimeLocal(writeup.created_at, locale)}
                      </dd>
                    </div>
                  </dl>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('detailReferencesTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
              {t('citationsTitle')}
            </h3>
            {citations.length === 0 ? (
              <p className="text-sm text-muted">{t('noCitations')}</p>
            ) : (
              <ul className="space-y-2">
                {citations.map((citation, index) => (
                  <li
                    key={`${citation.ref_id || citation.url || 'citation'}-${index}`}
                    className="text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="neutral">{citation.kind || citation.source || 'N/A'}</Badge>
                      {citation.trust ? <Badge tone="neutral">{citation.trust}</Badge> : null}
                    </div>
                    {citation.title ? (
                      <p className="break-words text-text">{citation.title}</p>
                    ) : null}
                    {citation.url ? (
                      <ExternalLink href={citation.url}>{citation.url}</ExternalLink>
                    ) : null}
                    {citation.license_note ? (
                      <p className="break-words text-muted">
                        {t('sourceLicense')}: {citation.license_note}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>
          {references.length > 0 ? (
            <div className="space-y-1">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('referencesTitle')}
              </h3>
              <ul className="space-y-1 text-xs">
                {references.map((ref, index) => (
                  <li key={`${ref}-${index}`}>
                    <ExternalLink href={ref}>{ref}</ExternalLink>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t('detailDetection')}</CardTitle>
          </CardHeader>
          <CardContent>
            {entry.detection ? (
              <p className="whitespace-pre-wrap break-words text-sm text-text">
                {entry.detection}
              </p>
            ) : (
              <p className="text-sm text-muted">{t('detailNone')}</p>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t('detailRemediation')}</CardTitle>
          </CardHeader>
          <CardContent>
            {entry.remediation ? (
              <p className="whitespace-pre-wrap break-words text-sm text-text">
                {entry.remediation}
              </p>
            ) : (
              <p className="text-sm text-muted">{t('detailNone')}</p>
            )}
          </CardContent>
        </Card>
      </div>

      <DistillerDossier cveID={cveId} />

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t('detailFreshnessTitle')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex flex-wrap gap-1.5">
              {entry.stale || freshness?.stale ? (
                <Badge tone="warning">{t('freshStale')}</Badge>
              ) : null}
              {entry.fallback_recommended || freshness?.fallback_recommended ? (
                <Badge tone="warning">{t('freshFallback')}</Badge>
              ) : null}
              <Badge tone="warning">{t('freshUntrusted')}</Badge>
              {entry.trust ? <Badge tone="neutral">{entry.trust}</Badge> : null}
            </div>
            {freshness ? (
              <dl className="grid gap-2 text-xs sm:grid-cols-2">
                <div>
                  <dt className="font-medium text-muted">{t('freshAge')}</dt>
                  <dd className="text-text">
                    {t('freshAgeValue', {
                      days: formatNumber(freshness.age_days, locale),
                      after: formatNumber(freshness.stale_after_days, locale),
                    })}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('freshTrust')}</dt>
                  <dd className="break-words text-text">
                    {freshness.reason || freshness.note || 'N/A'}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('freshLastChecked')}</dt>
                  <dd className="text-text">
                    {formatDateTimeLocal(freshness.last_checked_at || entry.last_checked_at, locale)}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted">{t('freshStaleAfterDays')}</dt>
                  <dd className="text-text">{formatNumber(freshness.stale_after_days, locale)}</dd>
                </div>
              </dl>
            ) : (
              <p className="text-sm text-muted">{t('freshNone')}</p>
            )}
            {entry.freshness_note ? (
              <p className="break-words text-xs text-muted">{entry.freshness_note}</p>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('detailProvenanceTitle')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wide text-muted">
                {t('sourcesTitle')}
              </h3>
              {sources.length === 0 ? (
                <p className="text-sm text-muted">{t('noSources')}</p>
              ) : (
                <ul className="space-y-2">
                  {sources.map((source) => (
                    <li
                      key={source.id}
                      className="space-y-1 rounded-none border border-border bg-surface-2/40 p-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge tone="neutral">{source.kind || t('sourceKind')}</Badge>
                        {source.trust ? <Badge tone="neutral">{source.trust}</Badge> : null}
                      </div>
                      <p className="break-words text-text">{source.title || source.id}</p>
                      {source.url ? (
                        <ExternalLink href={source.url}>{source.url}</ExternalLink>
                      ) : null}
                      <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted">
                        {source.fetched_at ? (
                          <span>
                            {t('sourceFetched', {
                              time: formatDateTimeLocal(source.fetched_at, locale),
                            })}
                          </span>
                        ) : null}
                        {source.license_note ? (
                          <span>
                            {t('sourceLicense')}: {source.license_note}
                          </span>
                        ) : null}
                        {source.sha256 ? (
                          <span className="break-all font-mono">{source.sha256}</span>
                        ) : null}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {mode === 'advanced' ? (
      <details>
        <summary>{t('advancedRawSummary')}</summary>
        <div className="space-y-4 p-3 pt-0 text-xs text-muted">
          <dl className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
            <div>
              <dt className={harness.microLabel}>{t('metaSource')}</dt>
              <dd className="break-words text-text">{entry.source_primary || 'N/A'}</dd>
            </div>
            <div>
              <dt className={harness.microLabel}>{t('metaVulnClass')}</dt>
              <dd className="break-words text-text">{entry.vuln_class || 'N/A'}</dd>
            </div>
            <div>
              <dt className={harness.microLabel}>{t('metaPublished')}</dt>
              <dd className={`text-text ${harness.data}`}>
                {formatDateTimeLocal(entry.published_at, locale)}
              </dd>
            </div>
            <div>
              <dt className={harness.microLabel}>{t('metaUpdated')}</dt>
              <dd className={`text-text ${harness.data}`}>
                {formatDateTimeLocal(entry.updated_at, locale)}
              </dd>
            </div>
            <div>
              <dt className={harness.microLabel}>{t('metaLastChecked')}</dt>
              <dd className={`text-text ${harness.data}`}>
                {formatDateTimeLocal(entry.last_checked_at, locale)}
              </dd>
            </div>
            <div>
              <dt className={harness.microLabel}>{t('metaConfidence')}</dt>
              <dd className={`text-text ${harness.data}`}>
                {formatNumber(entry.confidence, locale)}
              </dd>
            </div>
            <div>
              <dt className={harness.microLabel}>{t('metaId')}</dt>
              <dd className={`break-all text-text ${harness.data}`}>{entry.id}</dd>
            </div>
          </dl>
          {tags.length > 0 ? (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className={harness.microLabel}>{t('detailTags')}</span>
              {tags.map((tag, index) => (
                <Badge key={`${tag}-${index}`} tone="neutral">
                  {tag}
                </Badge>
              ))}
            </div>
          ) : null}
          {entry.freshness_note ? (
            <p className="break-words">{entry.freshness_note}</p>
          ) : null}
          <pre className="max-h-80 overflow-auto rounded-none border border-border bg-surface p-3 font-mono text-[11px] leading-5 text-text">
            <code>{JSON.stringify(entry, null, 2)}</code>
          </pre>
        </div>
      </details>
      ) : null}

      <ConfirmDialog
        open={deleteOpen}
        title={t('confirmDeleteTitle')}
        description={t('confirmDeleteDescription', {cveId: entry.cve_id})}
        confirmLabel={deleting ? t('deleting') : t('deleteEntry')}
        cancelLabel={t('cancel')}
        loading={deleting}
        onConfirm={() => void confirmDelete()}
        onCancel={() => {
          if (!deleting) setDeleteOpen(false);
        }}
      />
    </div>
  );
}

export default function CveLibraryClient() {
  const t = useTranslations('CveLibrary');
  const locale = useLocale();
  const [mode] = useUiMode();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [draft, setDraft] = useState<FilterDraft>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<KBSearchParams>({});
  const [formError, setFormError] = useState('');
  const [pageSize, setPageSize] = useState(PAGE_SIZE_DEFAULT);
  const [offset, setOffset] = useState(0);

  const [result, setResult] = useState<KBSearchResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const [stats, setStats] = useState<KBStats | null>(null);
  const [statsTick, setStatsTick] = useState(0);
  const [rebuilding, setRebuilding] = useState(false);

  useEffect(() => {
    const id = queryParam('id').trim().toUpperCase();
    if (id) setSelectedId(id);
    function onPopState() {
      const next = queryParam('id').trim().toUpperCase();
      setSelectedId(next || null);
    }
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setResult(null);
      setLoading(false);
      setLoaded(false);
      setError('');
      setStats(null);
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const body = await searchKB({...applied, limit: pageSize, offset}, {signal});
        if (signal.aborted) return;
        setResult(body);
        setLoaded(true);
      } catch (err) {
        if (signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, applied, pageSize, offset, retryTick]);

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      try {
        const body = await getKBStats({signal});
        if (signal.aborted) return;
        setStats(body);
      } catch {
        if (signal.aborted) return;
        setStats(null);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, statsTick]);

  function openEntry(cveId: string) {
    const normalized = cveId.toUpperCase();
    setSelectedId(normalized);
    updateQueryId(normalized);
  }

  function closeDetail() {
    updateQueryId(null);
    setSelectedId(null);
  }

  function handleDeleted() {
    updateQueryId(null);
    setSelectedId(null);
    setRetryTick((value) => value + 1);
    setStatsTick((value) => value + 1);
  }

  function handleApply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cvss = parseFloatRange(draft.cvss_min, 0, 10);
    const epss = parseFloatRange(draft.epss_min, 0, 1);
    const sinceDays = parseIntRange(draft.since_days, 0, 3650);
    if (cvss === null || epss === null || sinceDays === null) {
      setFormError(t('validationFilters'));
      return;
    }
    const until = draft.until.trim();
    if (until !== '' && !/^\d{4}-\d{2}-\d{2}$/.test(until)) {
      setFormError(t('validationFilters'));
      return;
    }
    const next: KBSearchParams = {};
    const query = draft.query.trim();
    if (query !== '') next.query = query;
    const vendor = draft.vendor.trim();
    if (vendor !== '') next.vendor = vendor;
    const product = draft.product.trim();
    if (product !== '') next.product = product;
    const cveId = draft.cve_id.trim();
    if (cveId !== '') next.cve_id = cveId;
    const cpe = draft.cpe.trim();
    if (cpe !== '') next.cpe = cpe;
    const vulnClass = draft.vuln_class.trim();
    if (vulnClass !== '') next.vuln_class = vulnClass;
    if (draft.severity !== '') next.severity = draft.severity;
    if (draft.status !== '') next.status = draft.status;
    if (cvss !== undefined) next.cvss_min = cvss;
    if (epss !== undefined) next.epss_min = epss;
    if (sinceDays !== undefined && sinceDays > 0) next.since_days = sinceDays;
    if (until !== '') next.until = until;
    if (draft.kev) next.kev = true;
    if (draft.has_poc) next.has_poc = true;
    if (draft.has_writeup) next.has_writeup = true;
    next.sort = draft.sort;
    setFormError('');
    setOffset(0);
    setApplied(next);
  }

  function handleReset() {
    setDraft(EMPTY_FILTERS);
    setFormError('');
    setOffset(0);
    setPageSize(PAGE_SIZE_DEFAULT);
    setApplied({});
  }

  async function handleRebuildFTS() {
    setRebuilding(true);
    try {
      const response = await rebuildKBFTS();
      toast({
        title: t('ftsRebuilt'),
        description: t('ftsRebuiltDescription', {
          entries: formatNumber(response.entries, locale),
        }),
        tone: 'success',
      });
      setRetryTick((value) => value + 1);
      setStatsTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      toast({title: t('ftsRebuildError'), description: message, tone: 'danger'});
    } finally {
      setRebuilding(false);
    }
  }

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <div className="flex flex-wrap gap-2">
          {selectedId ? (
            <Button variant="secondary" size="sm" onClick={closeDetail}>
              {t('backToList')}
            </Button>
          ) : null}
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            onClick={() => setRetryTick((value) => value + 1)}
          >
            {t('refresh')}
          </Button>
        </div>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className={`space-y-6 ${harness.harness}`}>
        {header}
        <LibrarySkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className={`space-y-6 ${harness.harness}`}>
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (selectedId) {
    return (
      <div className={`space-y-6 ${harness.harness}`}>
        {header}
        <KbEntryDetail
          key={selectedId}
          cveId={selectedId}
          refreshTick={retryTick}
          onBack={closeDetail}
          onDeleted={handleDeleted}
        />
      </div>
    );
  }

  const items = result?.items ?? [];
  const total = result?.total ?? 0;
  const from = total === 0 ? 0 : offset + 1;
  const to = total === 0 ? 0 : Math.min(offset + items.length, total);
  const hasMore = Boolean(result?.has_more);
  const currentPage = Math.floor(offset / pageSize) + 1;
  const hasFilters = Object.keys(applied).some((key) => key !== 'sort');

  return (
    <div className={`space-y-6 ${harness.harness}`}>
      {header}

      <Card>
        <CardHeader>
          <p className={harness.marker}>{t('searchMarker')}</p>
          <CardTitle>{t('filtersTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('filtersHint')}</p>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={handleApply}>
            <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
              <div className="space-y-1">
                <label htmlFor="kb-query" className={`block ${harness.microLabel}`}>
                  {t('searchLabel')}
                </label>
                <Input
                  id="kb-query"
                  value={draft.query}
                  onChange={(event) =>
                    setDraft((current) => ({...current, query: event.target.value}))
                  }
                  placeholder={t('queryPlaceholder')}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="kb-status" className={`block ${harness.microLabel}`}>
                  {t('status')}
                </label>
                <Select
                  id="kb-status"
                  value={draft.status}
                  onChange={(event) =>
                    setDraft((current) => ({...current, status: event.target.value}))
                  }
                >
                  <option value="">{t('statusAll')}</option>
                  <option value="ready">{t('statusReady')}</option>
                  <option value="pending">{t('statusPending')}</option>
                  <option value="needs_review">{t('statusNeedsReview')}</option>
                  <option value="stale">{t('statusStale')}</option>
                </Select>
              </div>
            </div>

            <fieldset className="space-y-2">
              <legend className={harness.microLabel}>{t('togglesLabel')}</legend>
              <div className="grid gap-2 sm:grid-cols-3">
                <label
                  htmlFor="kb-kev"
                  className="flex items-center gap-2 rounded-none border border-border px-3 py-2 text-sm text-text"
                >
                  <input
                    id="kb-kev"
                    type="checkbox"
                    className="h-4 w-4 rounded-none border-border"
                    checked={draft.kev}
                    onChange={(event) =>
                      setDraft((current) => ({...current, kev: event.target.checked}))
                    }
                  />
                  {t('kevOnly')}
                </label>
                <label
                  htmlFor="kb-has-poc"
                  className="flex items-center gap-2 rounded-none border border-border px-3 py-2 text-sm text-text"
                >
                  <input
                    id="kb-has-poc"
                    type="checkbox"
                    className="h-4 w-4 rounded-none border-border"
                    checked={draft.has_poc}
                    onChange={(event) =>
                      setDraft((current) => ({...current, has_poc: event.target.checked}))
                    }
                  />
                  {t('hasPoc')}
                </label>
                <label
                  htmlFor="kb-has-writeup"
                  className="flex items-center gap-2 rounded-none border border-border px-3 py-2 text-sm text-text"
                >
                  <input
                    id="kb-has-writeup"
                    type="checkbox"
                    className="h-4 w-4 rounded-none border-border"
                    checked={draft.has_writeup}
                    onChange={(event) =>
                      setDraft((current) => ({...current, has_writeup: event.target.checked}))
                    }
                  />
                  {t('hasWriteup')}
                </label>
              </div>
            </fieldset>

            {formError ? (
              <p role="alert" className="text-sm text-danger">
                {formError}
              </p>
            ) : null}
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" size="sm" loading={loading && !loaded}>
                {t('apply')}
              </Button>
              <Button type="button" variant="secondary" size="sm" onClick={handleReset}>
                {t('reset')}
              </Button>
            </div>

            {mode === 'advanced' ? (
            <details>
              <summary>{t('advancedFiltersSummary')}</summary>
              <div className="space-y-4 p-3 pt-0">
                <p className="text-xs text-muted">{t('advancedFiltersHint')}</p>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  <div className="space-y-1">
                    <label htmlFor="kb-cve-id" className={`block ${harness.microLabel}`}>
                      {t('cveId')}
                    </label>
                    <Input
                      id="kb-cve-id"
                      value={draft.cve_id}
                      onChange={(event) =>
                        setDraft((current) => ({...current, cve_id: event.target.value}))
                      }
                      placeholder={t('cveIdPlaceholder')}
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-vendor" className={`block ${harness.microLabel}`}>
                      {t('vendor')}
                    </label>
                    <Input
                      id="kb-vendor"
                      value={draft.vendor}
                      onChange={(event) =>
                        setDraft((current) => ({...current, vendor: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-product" className={`block ${harness.microLabel}`}>
                      {t('product')}
                    </label>
                    <Input
                      id="kb-product"
                      value={draft.product}
                      onChange={(event) =>
                        setDraft((current) => ({...current, product: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-cpe" className={`block ${harness.microLabel}`}>
                      {t('cpe')}
                    </label>
                    <Input
                      id="kb-cpe"
                      value={draft.cpe}
                      onChange={(event) =>
                        setDraft((current) => ({...current, cpe: event.target.value}))
                      }
                      placeholder={t('cpePlaceholder')}
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-vuln-class" className={`block ${harness.microLabel}`}>
                      {t('vulnClass')}
                    </label>
                    <Input
                      id="kb-vuln-class"
                      value={draft.vuln_class}
                      onChange={(event) =>
                        setDraft((current) => ({...current, vuln_class: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-severity" className={`block ${harness.microLabel}`}>
                      {t('severity')}
                    </label>
                    <Select
                      id="kb-severity"
                      value={draft.severity}
                      onChange={(event) =>
                        setDraft((current) => ({...current, severity: event.target.value}))
                      }
                    >
                      <option value="">{t('severityAll')}</option>
                      <option value="CRITICAL">{t('severityCritical')}</option>
                      <option value="HIGH">{t('severityHigh')}</option>
                      <option value="MEDIUM">{t('severityMedium')}</option>
                      <option value="LOW">{t('severityLow')}</option>
                      <option value="NONE">{t('severityNone')}</option>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-cvss-min" className={`block ${harness.microLabel}`}>
                      {t('cvssMin')}
                    </label>
                    <Input
                      id="kb-cvss-min"
                      type="number"
                      min={0}
                      max={10}
                      step={0.1}
                      value={draft.cvss_min}
                      onChange={(event) =>
                        setDraft((current) => ({...current, cvss_min: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-epss-min" className={`block ${harness.microLabel}`}>
                      {t('epssMin')}
                    </label>
                    <Input
                      id="kb-epss-min"
                      type="number"
                      min={0}
                      max={1}
                      step={0.01}
                      value={draft.epss_min}
                      onChange={(event) =>
                        setDraft((current) => ({...current, epss_min: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-since-days" className={`block ${harness.microLabel}`}>
                      {t('sinceDays')}
                    </label>
                    <Input
                      id="kb-since-days"
                      type="number"
                      min={0}
                      max={3650}
                      step={1}
                      value={draft.since_days}
                      onChange={(event) =>
                        setDraft((current) => ({...current, since_days: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-until" className={`block ${harness.microLabel}`}>
                      {t('until')}
                    </label>
                    <Input
                      id="kb-until"
                      type="date"
                      value={draft.until}
                      onChange={(event) =>
                        setDraft((current) => ({...current, until: event.target.value}))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="kb-sort" className={`block ${harness.microLabel}`}>
                      {t('sort')}
                    </label>
                    <Select
                      id="kb-sort"
                      value={draft.sort}
                      onChange={(event) =>
                        setDraft((current) => ({...current, sort: event.target.value}))
                      }
                    >
                      <option value="relevance">{t('sortRelevance')}</option>
                      <option value="recent">{t('sortRecent')}</option>
                      <option value="cvss">{t('sortCvss')}</option>
                    </Select>
                  </div>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  loading={rebuilding}
                  onClick={() => void handleRebuildFTS()}
                >
                  {rebuilding ? t('rebuildingFts') : t('rebuildFts')}
                </Button>
              </div>
            </details>
            ) : null}
          </form>
        </CardContent>
      </Card>

      {stats ? (
        <div className={`${harness.readoutGrid} sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-8`}>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statTotal')}</p>
            <p className={`text-lg ${harness.data}`}>{formatNumber(stats.total, locale)}</p>
          </div>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statReady')}</p>
            <p className={`text-lg ${harness.data} ${harness.verified}`}>
              {formatNumber(stats.ready, locale)}
            </p>
          </div>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statPending')}</p>
            <p className={`text-lg ${harness.data}`}>{formatNumber(stats.pending, locale)}</p>
          </div>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statNeedsReview')}</p>
            <p className={`text-lg ${harness.data}`}>
              {formatNumber(stats.needs_review, locale)}
            </p>
          </div>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statStale')}</p>
            <p className={`text-lg ${harness.data}`}>{formatNumber(stats.stale, locale)}</p>
          </div>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statKev')}</p>
            <p className={`text-lg ${harness.data}`}>{formatNumber(stats.kev, locale)}</p>
          </div>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statHasPoc')}</p>
            <p className={`text-lg ${harness.data}`}>{formatNumber(stats.has_poc, locale)}</p>
          </div>
          <div className={harness.readoutCell}>
            <p className={harness.microLabel}>{t('statHasWriteup')}</p>
            <p className={`text-lg ${harness.data}`}>
              {formatNumber(stats.has_writeup, locale)}
            </p>
          </div>
        </div>
      ) : null}

      <div
        role="note"
        className="flex flex-wrap items-center gap-2 rounded-none border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-text"
      >
        <Badge tone="warning">{t('freshUntrusted')}</Badge>
        <span>{t('untrustedBanner')}</span>
      </div>

      {error ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded || (loading && items.length === 0) ? (
        <LibrarySkeleton label={t('loading')} />
      ) : (
        <>
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="space-y-1">
                  <p className={harness.marker}>{t('resultsMarker')}</p>
                  <CardTitle>{t('resultTitle')}</CardTitle>
                  <p aria-live="polite" className="text-xs text-muted">
                    {t('showingRange', {
                      from: formatNumber(from, locale),
                      to: formatNumber(to, locale),
                      total: formatNumber(total, locale),
                    })}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {result?.stale ? <Badge tone="warning">{t('staleBadge')}</Badge> : null}
                  {result?.last_checked_at ? (
                    <span className="text-xs text-muted">
                      {t('lastChecked', {
                        time: formatDateTimeLocal(result.last_checked_at, locale),
                      })}
                    </span>
                  ) : null}
                </div>
              </div>
              {result?.freshness_note ? (
                <p className="break-words text-xs text-muted">{result.freshness_note}</p>
              ) : null}
            </CardHeader>
            <CardContent className="space-y-4">
              {items.length === 0 ? (
                hasFilters ? (
                  <EmptyState
                    title={t('emptyFilteredTitle')}
                    description={t('emptyFilteredDescription')}
                    action={
                      <Button variant="secondary" size="sm" onClick={handleReset}>
                        {t('reset')}
                      </Button>
                    }
                    className="py-8"
                  />
                ) : (
                  <EmptyState
                    title={t('emptyTitle')}
                    description={t('emptySimpleDescription')}
                    action={
                      <Link
                        href="/curator"
                        className="inline-flex items-center border border-border bg-surface-2 px-3 py-2 text-xs uppercase tracking-wide text-text hover:bg-surface"
                      >
                        {t('emptySetupAction')}
                      </Link>
                    }
                    className="py-8"
                  />
                )
              ) : (
                <div className="space-y-3">
                  {items.map((hit) => (
                    <HitCard
                      key={hit.cve_id}
                      hit={hit}
                      locale={locale}
                      onOpen={() => openEntry(hit.cve_id)}
                      openLabel={t('openDetail')}
                    />
                  ))}
                </div>
              )}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs text-muted">
                  {t('pageLabel', {page: formatNumber(currentPage, locale)})}
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <label htmlFor="kb-page-size" className={harness.microLabel}>
                    {t('pageSize')}
                  </label>
                  <Select
                    id="kb-page-size"
                    className="h-8 w-20"
                    value={String(pageSize)}
                    onChange={(event) => {
                      const next = Number(event.target.value);
                      setPageSize(next === 10 ? 10 : 20);
                      setOffset(0);
                    }}
                  >
                    <option value="10">10</option>
                    <option value="20">20</option>
                  </Select>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={loading || offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - pageSize))}
                  >
                    {t('pagePrev')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={loading || !hasMore}
                    onClick={() => setOffset(offset + pageSize)}
                  >
                    {t('pageNext')}
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}

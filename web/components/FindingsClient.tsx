'use client';

import {useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import EvidenceValue from '@/components/EvidenceValue';
import {
  listEngagementFindings,
  listEngagements,
  listFindingEvidence,
  listRunsByEngagement,
  retestFinding,
} from '@/lib/api';
import {
  formatDateTimeLocal,
  humanizeEnum,
  severityDisplayTone,
  statusTone,
} from '@/lib/format';
import {isSafeUrl} from '@/lib/safeMarkdown.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {useUiMode} from '@/components/use-ui-mode';
import {
  compareFindings,
  confidenceBucket,
  cweUrl,
  cveUrl,
  attackUrl,
  trustLabelKey,
} from '@/lib/findingsUi.mjs';
import type {Engagement, EngagementFinding, Evidence, Run} from '@/lib/types';

const FINDING_STATUSES = ['candidate', 'unverified', 'verified', 'rejected'];
// Default number of findings rendered before a "show more" control; keeps a
// list of hundreds from forcing the user to scroll everything at once.
const FINDINGS_PAGE_SIZE = 25;
const VERIFICATION_POLICIES = ['standard', 'research_repro'];

// Severity palette for the at-a-glance distribution bar and count tiles. Built
// from the shared design tokens so it tracks light/dark, stepping
// red -> orange -> amber -> tan -> grey via color-mix. Kept local to the
// Findings visual summary rather than in format.ts.
const SEVERITY_COLOR: Record<string, string> = {
  critical: 'var(--danger)',
  high: 'color-mix(in srgb, var(--danger) 55%, var(--warning))',
  medium: 'var(--warning)',
  low: 'color-mix(in srgb, var(--warning) 35%, var(--muted))',
  info: 'var(--muted)',
};

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQuery(updates: Record<string, string | null>) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  for (const [key, value] of Object.entries(updates)) {
    if (value === null || value === '') params.delete(key);
    else params.set(key, value);
  }
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function parseStringArray(raw: string): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is string => typeof item === 'string' && item.trim() !== '');
  } catch {
    return [];
  }
}

function FindingsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-24" />
      <Skeleton className="h-40" />
      <Skeleton className="h-40" />
    </div>
  );
}

export default function FindingsClient() {
  const t = useTranslations('Findings');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [mode] = useUiMode();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [runs, setRuns] = useState<Run[]>([]);
  const [runsLoaded, setRunsLoaded] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [selectedRunId, setSelectedRunId] = useState('');

  const [findings, setFindings] = useState<EngagementFinding[]>([]);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [findingsLoaded, setFindingsLoaded] = useState(false);
  const [findingsError, setFindingsError] = useState('');

  const [severity, setSeverity] = useState('');
  const [findingStatus, setFindingStatus] = useState('');
  const [verificationPolicy, setVerificationPolicy] = useState('');
  const [moreFiltersOpen, setMoreFiltersOpen] = useState(false);
  // Reveal the extra filters when Advanced mode is on or a status/verification
  // filter is already set (e.g. arriving from a link) so an active filter and
  // its reset are never hidden. Only ever opens — a manual close still sticks.
  useEffect(() => {
    if (mode === 'advanced' || findingStatus || verificationPolicy) {
      setMoreFiltersOpen(true);
    }
  }, [mode, findingStatus, verificationPolicy]);

  const [evidenceCounts, setEvidenceCounts] = useState<Record<string, number | null>>({});
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  // Retest status per finding id: 'running' while in-flight, else a short
  // plain-language result/error line.
  const [retestState, setRetestState] = useState<Record<string, string>>({});

  async function handleRetest(id: string) {
    setRetestState((s) => ({...s, [id]: 'running'}));
    try {
      const res = await retestFinding(id);
      setRetestState((s) => ({...s, [id]: res.pending ? t('retestPending') : t('retestDone')}));
    } catch (err) {
      const msg = errorMessage(err);
      const text = /retest_no_poc/.test(msg)
        ? t('retestNoPoc')
        : /poc_not_http/.test(msg)
          ? t('retestNotHttp')
          : /retest_no_target/.test(msg)
            ? t('retestNoTarget')
            : msg;
      setRetestState((s) => ({...s, [id]: text}));
    }
  }
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState('');
  // PoC shows one representative request/response by default; the rest of the
  // raw artifacts collapse behind a toggle so the finding reads as a short report.
  const [showAllEvidence, setShowAllEvidence] = useState(false);

  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);
  const [page, setPage] = useState(0);

  useEffect(() => {
    const syncFromLocation = () => {
      setSeverity(queryParam('severity'));
      setFindingStatus(queryParam('status'));
      setVerificationPolicy(queryParam('verification_policy'));
      setSelectedRunId(queryParam('run_id'));
      const findingId = queryParam('finding_id');
      setSelectedFindingId(findingId.trim() === '' ? null : findingId);
    };
    syncFromLocation();
    window.addEventListener('popstate', syncFromLocation);
    return () => window.removeEventListener('popstate', syncFromLocation);
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoaded(false);
      setEngagementsError('');
      setSelectedEngagementId('');
      setRuns([]);
      setFindings([]);
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEngagementsError('');
    void listEngagements({signal})
      .then((list) => {
        if (signal.aborted) return;
        setEngagements(list);
        setEngagementsLoaded(true);
        const fromQuery = queryParam('engagement_id');
        const next = list.some((item) => item.id === fromQuery) ? fromQuery : (list[0]?.id ?? '');
        setSelectedEngagementId(next);
        if (next) updateQuery({engagement_id: next});
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setEngagementsError(errorMessage(err));
        setEngagementsLoaded(true);
      });
    return () => controller.abort();
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setRuns([]);
      setRunsLoaded(false);
      setRunsError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setRunsError('');
    setRunsLoaded(false);
    void listRunsByEngagement(selectedEngagementId, {signal})
      .then((list) => {
        if (signal.aborted) return;
        setRuns(list);
        setRunsLoaded(true);
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setRunsError(errorMessage(err));
        setRunsLoaded(true);
      });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick]);

  const selectedRunIsValid = useMemo(
    () =>
      Boolean(
        selectedRunId &&
          runsLoaded &&
          !runsError &&
          runs.some(
            (run) =>
              run.id === selectedRunId && run.engagement_id === selectedEngagementId,
          ),
      ),
    [selectedRunId, runsLoaded, runsError, runs, selectedEngagementId],
  );

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId || !runsLoaded || runsError) return;
    if (!selectedRunId) return;
    if (selectedRunIsValid) return;
    setSelectedRunId('');
    setSelectedFindingId(null);
    setFindings([]);
    setFindingsLoaded(false);
    setFindingsError('');
    setEvidence([]);
    setEvidenceCounts({});
    updateQuery({run_id: null, finding_id: null});
  }, [
    ready,
    token,
    selectedEngagementId,
    runsLoaded,
    runsError,
    selectedRunId,
    selectedRunIsValid,
  ]);

  useEffect(() => {
    if (!ready || !token) {
      setFindings([]);
      setFindingsLoaded(false);
      setLoadingFindings(false);
      setFindingsError('');
      return;
    }
    if (!selectedEngagementId) {
      setFindings([]);
      setFindingsLoaded(false);
      setLoadingFindings(false);
      setFindingsError('');
      return;
    }
    if (!runsLoaded) {
      setLoadingFindings(true);
      setFindingsError('');
      return;
    }
    // A failed runs list only costs the run filter: show all runs' findings.
    if (selectedRunId && !selectedRunIsValid && !runsError) {
      // Wait for the validation effect to drop the stale/invalid run_id.
      setLoadingFindings(true);
      setFindingsError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoadingFindings(true);
    setFindingsError('');
    setEvidenceCounts({});
    void (async () => {
      try {
        const all = await listEngagementFindings(selectedEngagementId, {signal});
        const collected = selectedRunId && !runsError
          ? all.filter((finding) => finding.run_id === selectedRunId)
          : all;
        if (signal.aborted) return;
        setFindings(collected);
        setFindingsLoaded(true);
        const evidenceEntries = collected.map((finding) => ({
          id: finding.id,
          request: listFindingEvidence(finding.id, {signal}),
        }));
        const evidenceResults = await Promise.allSettled(
          evidenceEntries.map((entry) => entry.request),
        );
        if (signal.aborted) return;
        const counts: Record<string, number | null> = {};
        evidenceEntries.forEach((entry, index) => {
          const result = evidenceResults[index];
          counts[entry.id] =
            result && result.status === 'fulfilled' ? result.value.length : null;
        });
        setEvidenceCounts(counts);
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setFindingsError(errorMessage(err));
        setFindingsLoaded(false);
      } finally {
        if (!signal.aborted) setLoadingFindings(false);
      }
    })();
    return () => controller.abort();
  }, [
    ready,
    token,
    selectedEngagementId,
    selectedRunId,
    selectedRunIsValid,
    runs,
    runsLoaded,
    runsError,
    reloadTick,
  ]);

  useEffect(() => {
    if (!ready || !token || !selectedFindingId || !findingsLoaded) {
      if (!selectedFindingId) {
        setEvidence([]);
        setEvidenceError('');
        setEvidenceLoading(false);
      }
      return;
    }
    if (!findings.some((finding) => finding.id === selectedFindingId)) {
      setSelectedFindingId(null);
      setEvidence([]);
      updateQuery({finding_id: null});
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEvidenceLoading(true);
    setEvidenceError('');
    setShowAllEvidence(false);
    void listFindingEvidence(selectedFindingId, {signal})
      .then((items) => {
        if (signal.aborted) return;
        setEvidence(items);
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setEvidenceError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setEvidenceLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, selectedFindingId, findingsLoaded, findings, reloadTick]);

  const filteredFindings = useMemo(
    () =>
      findings
        .filter((finding) => {
          if (severity && finding.severity !== severity) return false;
          if (findingStatus && finding.status !== findingStatus) return false;
          if (verificationPolicy && finding.verification_policy !== verificationPolicy) return false;
          return true;
        })
        .sort(compareFindings),
    [findings, severity, findingStatus, verificationPolicy],
  );

  // Severity distribution for the at-a-glance visual summary. Counts come from
  // the findings filtered by everything EXCEPT severity, so the breakdown stays
  // stable (and keeps every band visible) while the user filters by severity.
  const severityBase = useMemo(
    () =>
      findings.filter((finding) => {
        if (findingStatus && finding.status !== findingStatus) return false;
        if (verificationPolicy && finding.verification_policy !== verificationPolicy) return false;
        return true;
      }),
    [findings, findingStatus, verificationPolicy],
  );
  // Tallies count active findings only; fixed/absent/rejected stay listed.
  const activeBase = useMemo(() => severityBase.filter((finding) => finding.active), [severityBase]);
  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const finding of activeBase) {
      const key = (finding.severity ?? '').trim().toLowerCase();
      if (!key) continue;
      counts[key] = (counts[key] ?? 0) + 1;
    }
    return counts;
  }, [activeBase]);
  const severityTotal = activeBase.length;
  const activeFilteredCount = filteredFindings.filter((finding) => finding.active).length;

  const selectedEngagementName = useMemo(
    () => engagements.find((item) => item.id === selectedEngagementId)?.name ?? '',
    [engagements, selectedEngagementId],
  );

  // Jump back to the first page whenever the result set changes (new filter,
  // engagement, run, or reload) so the user never lands on an empty page.
  useEffect(() => {
    setPage(0);
  }, [filteredFindings]);

  const pageCount = Math.max(1, Math.ceil(filteredFindings.length / FINDINGS_PAGE_SIZE));
  const currentPage = Math.min(page, pageCount - 1);
  const visibleFindings = useMemo(
    () =>
      filteredFindings.slice(
        currentPage * FINDINGS_PAGE_SIZE,
        currentPage * FINDINGS_PAGE_SIZE + FINDINGS_PAGE_SIZE,
      ),
    [filteredFindings, currentPage],
  );

  const selectedFinding = selectedFindingId
    ? findings.find((finding) => finding.id === selectedFindingId) ?? null
    : null;

  function selectEngagement(nextId: string) {
    if (nextId === selectedEngagementId) return;
    setSelectedEngagementId(nextId);
    setSelectedRunId('');
    setSelectedFindingId(null);
    setFindings([]);
    setFindingsLoaded(false);
    setFindingsError('');
    setLoadingFindings(true);
    setEvidence([]);
    setEvidenceCounts({});
    setRuns([]);
    setRunsLoaded(false);
    setRunsError('');
    updateQuery({
      engagement_id: nextId || null,
      run_id: null,
      finding_id: null,
    });
  }

  function selectRun(nextRunId: string) {
    setSelectedRunId(nextRunId);
    setSelectedFindingId(null);
    setFindings([]);
    setFindingsLoaded(false);
    setFindingsError('');
    setEvidence([]);
    updateQuery({run_id: nextRunId || null, finding_id: null});
  }

  function setFilter(name: 'severity' | 'status' | 'verification_policy', value: string) {
    if (name === 'severity') setSeverity(value);
    else if (name === 'status') setFindingStatus(value);
    else setVerificationPolicy(value);
    updateQuery({[name]: value || null});
  }

  function resetFilters() {
    setSeverity('');
    setFindingStatus('');
    setVerificationPolicy('');
    updateQuery({severity: null, status: null, verification_policy: null});
  }

  function toggleFinding(findingId: string) {
    const next = selectedFindingId === findingId ? null : findingId;
    setSelectedFindingId(next);
    updateQuery({finding_id: next});
  }

  const severityText = (value: string) => {
    const map: Record<string, string> = {
      info: t('severityInfo'),
      low: t('severityLow'),
      medium: t('severityMedium'),
      high: t('severityHigh'),
      critical: t('severityCritical'),
    };
    return map[value] ?? humanizeEnum(value);
  };
  const statusText = (value: string) => {
    const map: Record<string, string> = {
      candidate: t('statusCandidate'),
      unverified: t('statusUnverified'),
      verified: t('statusVerified'),
      rejected: t('statusRejected'),
    };
    return map[value] ?? humanizeEnum(value);
  };
  const policyText = (value: string) => {
    if (value === 'standard') return t('policyStandard');
    if (value === 'research_repro') return t('policyResearchRepro');
    return humanizeEnum(value);
  };
  const confidenceText = (value: number) => {
    const bucket = confidenceBucket(value);
    if (bucket === 'high') return t('confidenceHigh');
    if (bucket === 'medium') return t('confidenceMedium');
    if (bucket === 'low') return t('confidenceLow');
    return null;
  };
  const confidenceToneMap: Record<string, 'success' | 'warning' | 'neutral'> = {
    high: 'success',
    medium: 'warning',
    low: 'neutral',
  };
  const trustText = (value: string) => {
    const key = trustLabelKey(value);
    return key ? t(key) : humanizeEnum(value);
  };

  // A technical reference (CWE / CVE / ATT&CK) rendered as a safe outbound link
  // when the id is recognised, otherwise plain text.
  const RefLink = ({id, href}: {id: string; href: string | null}) =>
    href ? (
      <a
        href={href}
        target="_blank"
        rel="noopener noreferrer"
        className="text-primary underline underline-offset-2 hover:opacity-80"
      >
        {id}
      </a>
    ) : (
      <span>{id}</span>
    );

  const SEVERITY_CHIPS = ['critical', 'high', 'medium', 'low', 'info'];

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={loadingFindings}
          onClick={() => setReloadTick((value) => value + 1)}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" data-testid="findings-page">
        {header}
        <FindingsSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6" data-testid="findings-page">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (engagementsError) {
    return (
      <div className="space-y-6" data-testid="findings-page">
        {header}
        <ErrorState
          title={t('loadError')}
          message={engagementsError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  if (!engagementsLoaded) {
    return (
      <div className="space-y-6" data-testid="findings-page">
        {header}
        <FindingsSkeleton label={t('loading')} />
      </div>
    );
  }

  if (engagements.length === 0) {
    return (
      <div className="space-y-6" data-testid="findings-page">
        {header}
        <EmptyState
          title={t('noEngagements')}
          description={t('noEngagementsHint')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-6" data-testid="findings-page">
      {header}

      <Card>
        <CardContent className="space-y-4 pt-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="findings-engagement" className="mb-1 block text-xs font-medium text-muted">
                {t('engagement')}
              </label>
              <Select
                id="findings-engagement"
                data-testid="findings-engagement-select"
                value={selectedEngagementId}
                onChange={(event) => selectEngagement(event.target.value)}
              >
                {engagements.map((engagement) => (
                  <option key={engagement.id} value={engagement.id}>
                    {engagement.name} ({humanizeEnum(engagement.status)})
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label htmlFor="findings-run" className="mb-1 block text-xs font-medium text-muted">
                {t('run')}
              </label>
              <Select
                id="findings-run"
                data-testid="findings-run-select"
                value={runsError ? '' : selectedRunId}
                onChange={(event) => selectRun(event.target.value)}
              >
                <option value="">{t('allRuns')}</option>
                {runs.map((run) => (
                  <option key={run.id} value={run.id}>
                    {run.goal || humanizeEnum(run.status)}
                  </option>
                ))}
              </Select>
            </div>
          </div>

          <div className="space-y-3">
            <div>
              <div className="mb-2 text-xs font-medium uppercase tracking-wide text-muted">
                {t('severity')}
              </div>
              {severityTotal > 0 ? (
                <div
                  className="mb-2 flex h-2 w-full overflow-hidden rounded-none border border-border"
                  role="img"
                  aria-label={t('severity')}
                >
                  {SEVERITY_CHIPS.map((sev) => {
                    const c = severityCounts[sev] ?? 0;
                    if (!c) return null;
                    return (
                      <span
                        key={sev}
                        style={{
                          width: `${(c / severityTotal) * 100}%`,
                          backgroundColor: SEVERITY_COLOR[sev],
                        }}
                        title={`${severityText(sev)}: ${c}`}
                      />
                    );
                  })}
                </div>
              ) : null}
              <div
                data-testid="findings-severity-chips"
                role="group"
                aria-label={t('severity')}
                className="grid grid-cols-3 gap-2 sm:grid-cols-6"
              >
                {['', ...SEVERITY_CHIPS].map((value) => {
                  const activeChip = severity === value;
                  const isAll = value === '';
                  const count = isAll ? severityTotal : severityCounts[value] ?? 0;
                  return (
                    <button
                      key={value || 'all'}
                      type="button"
                      aria-pressed={activeChip}
                      onClick={() => setFilter('severity', value)}
                      className={`flex flex-col items-start gap-1 rounded-none border px-2.5 py-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                        activeChip
                          ? 'border-primary bg-primary/10'
                          : 'border-border bg-surface-2 hover:border-muted'
                      } ${!isAll && count === 0 ? 'opacity-45' : ''}`}
                    >
                      <span className="flex w-full items-center gap-1.5">
                        {!isAll ? (
                          <span
                            aria-hidden="true"
                            className="h-2.5 w-2.5 shrink-0"
                            style={{backgroundColor: SEVERITY_COLOR[value]}}
                          />
                        ) : null}
                        <span
                          className={`text-lg font-semibold leading-none tabular-nums ${
                            activeChip ? 'text-primary' : 'text-text'
                          }`}
                        >
                          {count}
                        </span>
                      </span>
                      <span className="text-[11px] font-medium uppercase tracking-wide text-muted">
                        {isAll ? t('all') : severityText(value)}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <details
              open={moreFiltersOpen}
              onToggle={(event) => setMoreFiltersOpen(event.currentTarget.open)}
              className="rounded-none border border-border bg-surface-2/40"
            >
              <summary className="cursor-pointer select-none px-3 py-2 text-xs font-medium uppercase tracking-wide text-muted">
                {t('advancedFilters')}
              </summary>
              <div className="grid gap-3 px-3 pb-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="findings-status" className="mb-1 block text-xs text-muted">
                    {t('status')}
                  </label>
                  <Select
                    id="findings-status"
                    data-testid="findings-status-filter"
                    value={findingStatus}
                    onChange={(event) => setFilter('status', event.target.value)}
                  >
                    <option value="">{t('all')}</option>
                    {FINDING_STATUSES.map((value) => (
                      <option key={value} value={value}>
                        {statusText(value)}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <label htmlFor="findings-policy" className="mb-1 block text-xs text-muted">
                    {t('verificationPolicy')}
                  </label>
                  <Select
                    id="findings-policy"
                    data-testid="findings-policy-filter"
                    value={verificationPolicy}
                    onChange={(event) => setFilter('verification_policy', event.target.value)}
                  >
                    <option value="">{t('all')}</option>
                    {VERIFICATION_POLICIES.map((value) => (
                      <option key={value} value={value}>
                        {policyText(value)}
                      </option>
                    ))}
                  </Select>
                </div>
                {severity || findingStatus || verificationPolicy ? (
                  <div className="sm:col-span-2">
                    <Button variant="secondary" size="sm" onClick={resetFilters}>
                      {t('resetFilters')}
                    </Button>
                  </div>
                ) : null}
              </div>
            </details>
          </div>
        </CardContent>
      </Card>

      {runsError ? (
        <ErrorState
          title={t('loadError')}
          message={runsError}
          onRetry={() => setReloadTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : null}
      {findingsError ? (
        <ErrorState
          title={t('loadError')}
          message={findingsError}
          onRetry={() => setReloadTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : loadingFindings || !findingsLoaded ? (
        <FindingsSkeleton label={t('loading')} />
      ) : (
        <Card data-testid="findings-list">
          <CardHeader>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
              <div className="space-y-1">
                <CardTitle>{t('title')}</CardTitle>
                {selectedEngagementName ? (
                  <p className="text-sm text-muted" data-testid="findings-scope">
                    {t('engagement')}:{' '}
                    <span className="font-medium text-text">{selectedEngagementName}</span>
                  </p>
                ) : null}
              </div>
              {filteredFindings.length > 0 ? (
                <Badge tone="neutral">
                  {t('findingsTotal', {count: String(activeFilteredCount)})}
                </Badge>
              ) : null}
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {(!selectedRunId && runsLoaded && !runsError && runs.length === 0 && findings.length === 0) ? (
              <EmptyState
                title={t('noRuns')}
                description={t('noRunsHint')}
                className="py-6"
                action={
                  <Link
                    href="/campaigns"
                    className="inline-flex h-8 items-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {t('goToCampaigns')}
                  </Link>
                }
              />
            ) : filteredFindings.length === 0 ? (
              <EmptyState
                title={findings.length === 0 ? t('empty') : t('emptyFiltered')}
                description={findings.length === 0 ? t('emptyHint') : undefined}
                className="py-6"
              />
            ) : (
              visibleFindings.map((finding) => {
                const affected = parseStringArray(finding.affected_asset_ids_json);
                const cwes = parseStringArray(finding.cwe_ids_json);
                const cves = parseStringArray(finding.cve_ids_json);
                const techniques = parseStringArray(finding.attack_technique_ids_json);
                const selected = selectedFindingId === finding.id;
                const count = evidenceCounts[finding.id];
                return (
                  <article
                    key={finding.id}
                    data-testid="finding-card"
                    data-finding-id={finding.id}
                    data-inactive={finding.active ? undefined : 'true'}
                    className={`space-y-3 rounded-none border border-border p-3 shadow-none ${
                      finding.active ? 'bg-surface' : 'bg-surface-2/40 opacity-60'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <button
                        type="button"
                        data-testid="finding-evidence-button"
                        aria-expanded={selected}
                        onClick={() => toggleFinding(finding.id)}
                        className="flex min-w-0 flex-1 items-start gap-2 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <span className="mt-0.5 shrink-0">
                          <Badge tone={severityDisplayTone(finding.severity)}>
                            {severityText(finding.severity)}
                          </Badge>
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block break-words text-sm font-semibold text-text">
                            {finding.title}
                          </span>
                          {affected.length > 0 ? (
                            <span className="mt-0.5 block truncate text-xs text-muted">
                              {t('affectedAssets')}: {affected[0]}
                              {affected.length > 1 ? ` +${affected.length - 1}` : ''}
                            </span>
                          ) : null}
                        </span>
                      </button>
                      <div className="flex shrink-0 items-center gap-2">
                        {finding.lifecycle === 'fixed' || finding.lifecycle === 'absent' ? (
                          <Badge tone="neutral">
                            {finding.lifecycle === 'fixed' ? t('lifecycleFixed') : t('lifecycleAbsent')}
                          </Badge>
                        ) : null}
                        <Badge tone={statusTone(finding.status)}>
                          {statusText(finding.status)}
                        </Badge>
                        <span aria-hidden="true" className="text-xs text-muted">
                          {selected ? '▾' : '▸'}
                        </span>
                      </div>
                    </div>

                    {selected ? (
                      <div
                        data-testid="finding-detail"
                        className="space-y-3 border-t border-border pt-3 text-sm"
                      >
                        {/* Lead with the verification verdict — the first thing an
                            operator wants to know: is this confirmed or an assumption? */}
                        {(() => {
                          const isVerified = finding.status === 'verified';
                          const isRejected = finding.status === 'rejected';
                          const bannerTone = isVerified ? 'success' : isRejected ? 'danger' : 'warning';
                          const bannerHint = isVerified
                            ? t('verifiedHint')
                            : isRejected
                              ? t('rejectedHint')
                              : t('unverifiedHint');
                          const toneClass = isVerified
                            ? 'border-success/40 bg-success/5'
                            : isRejected
                              ? 'border-danger/40 bg-danger/5'
                              : 'border-warning/40 bg-warning/5';
                          return (
                            <div
                              data-testid="finding-verification"
                              className={`flex flex-wrap items-center gap-2 rounded-none border p-3 ${toneClass}`}
                            >
                              <Badge tone={bannerTone}>
                                {isVerified ? `${t('statusVerified')} ✓` : statusText(finding.status)}
                              </Badge>
                              <span className="min-w-0 flex-1 text-xs text-text">{bannerHint}</span>
                            </div>
                          );
                        })()}
                        {finding.summary || finding.impact || finding.remediation ? (
                          <div className="space-y-2 border-l-2 border-primary pl-3" data-testid="finding-writeup">
                            <div className="text-xs font-semibold uppercase tracking-wide text-primary">
                              {t('writeupTitle')}
                            </div>
                            {finding.summary ? (
                              <p className="whitespace-pre-wrap break-words text-sm text-text">
                                {finding.summary}
                              </p>
                            ) : null}
                            {finding.impact ? (
                              <div className="min-w-0 text-xs">
                                <div className="text-muted">{t('impact')}</div>
                                <p className="whitespace-pre-wrap break-words text-text">{finding.impact}</p>
                              </div>
                            ) : null}
                            {finding.remediation ? (
                              <div className="min-w-0 text-xs">
                                <div className="text-muted">{t('remediation')}</div>
                                <p className="whitespace-pre-wrap break-words text-text">
                                  {finding.remediation}
                                </p>
                              </div>
                            ) : null}
                          </div>
                        ) : null}
                        <div className="flex flex-wrap items-center gap-2" data-testid="finding-retest">
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={retestState[finding.id] === 'running'}
                            onClick={() => handleRetest(finding.id)}
                          >
                            {retestState[finding.id] === 'running' ? t('retestRunning') : `↻ ${t('retest')}`}
                          </Button>
                          {retestState[finding.id] && retestState[finding.id] !== 'running' ? (
                            <span className="text-xs text-muted">{retestState[finding.id]}</span>
                          ) : null}
                        </div>
                        <details open={mode === 'advanced'} data-testid="finding-technical">
                          <summary className="cursor-pointer select-none text-xs font-medium uppercase tracking-wide text-muted">
                            {t('technicalDetails')}
                          </summary>
                          <div className="mt-2 space-y-3">
                            <dl className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                              {finding.vuln_class ? (
                                <div>
                                  <dt className="inline">{t('vulnClass')}: </dt>
                                  <dd className="inline text-text">{finding.vuln_class}</dd>
                                </div>
                              ) : null}
                              {confidenceText(finding.confidence) ? (
                                <div className="flex items-center gap-1">
                                  <dt className="inline">{t('confidenceLabel')}: </dt>
                                  <dd className="inline">
                                    <Badge tone={confidenceToneMap[confidenceBucket(finding.confidence) ?? 'low']}>
                                      {confidenceText(finding.confidence)}
                                    </Badge>
                                  </dd>
                                </div>
                              ) : null}
                              {mode === 'advanced' ? (
                                <div>
                                  <dt className="inline">{t('run')}: </dt>
                                  <dd className="inline break-all font-mono text-text">{finding.run_id || '—'}</dd>
                                </div>
                              ) : null}
                              <div>
                                <dt className="inline">{t('createdAt')}: </dt>
                                <dd className="inline text-text">
                                  {formatDateTimeLocal(finding.created_at, locale)}
                                </dd>
                              </div>
                            </dl>
                            <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                              <span data-testid="finding-evidence-count">
                                {count === undefined
                                  ? t('loadingEvidence')
                                  : count === null
                                    ? t('evidenceUnavailable')
                                    : t('evidenceCount', {count: String(count)})}
                              </span>
                              {affected.length > 0 ? (
                                <span className="break-words">
                                  {t('affectedAssets')}: {affected.join(', ')}
                                </span>
                              ) : null}
                              <Link
                                href={{pathname: '/runs', query: {id: finding.run_id}}}
                                className="text-primary underline underline-offset-2 hover:opacity-80"
                              >
                                {t('runLink')}
                              </Link>
                            </div>
                            {cwes.length > 0 || cves.length > 0 || techniques.length > 0 ? (
                              <div className="space-y-1">
                                <div className="text-xs font-semibold uppercase tracking-wide text-muted">
                                  {t('technicalRefs')}
                                </div>
                                <div className="flex flex-col gap-1 text-xs text-text">
                                  {cwes.length > 0 ? (
                                    <div className="break-words">
                                      <span className="text-muted">{t('cwes')}: </span>
                                      {cwes.map((id, index) => (
                                        <span key={id}>
                                          {index > 0 ? ', ' : ''}
                                          <RefLink id={id} href={cweUrl(id)} />
                                        </span>
                                      ))}
                                    </div>
                                  ) : null}
                                  {cves.length > 0 ? (
                                    <div className="break-words">
                                      <span className="text-muted">{t('cves')}: </span>
                                      {cves.map((id, index) => (
                                        <span key={id}>
                                          {index > 0 ? ', ' : ''}
                                          <RefLink id={id} href={cveUrl(id)} />
                                        </span>
                                      ))}
                                    </div>
                                  ) : null}
                                  {techniques.length > 0 ? (
                                    <div className="break-words">
                                      <span className="text-muted">{t('attackTechniques')}: </span>
                                      {techniques.map((id, index) => (
                                        <span key={id}>
                                          {index > 0 ? ', ' : ''}
                                          <RefLink id={id} href={attackUrl(id)} />
                                        </span>
                                      ))}
                                    </div>
                                  ) : null}
                                </div>
                              </div>
                            ) : null}
                          </div>
                        </details>

                        <div className="space-y-2 border-l-2 border-success pl-3">
                          <div className="text-xs font-semibold uppercase tracking-wide text-success">
                            {t('pocTitle')}
                          </div>
                          <p className="text-xs text-muted">{t('evidencePocHint')}</p>
                          {evidenceLoading ? (
                            <p className="text-xs text-muted">{t('loadingEvidence')}</p>
                          ) : evidenceError ? (
                            <p role="alert" className="text-xs text-danger">
                              {t('evidenceLoadError')}: {evidenceError}
                            </p>
                          ) : evidence.length === 0 ? (
                            <p className="text-xs text-muted">{t('noEvidence')}</p>
                          ) : (
                            <>
                              <ul className="space-y-2" data-testid="finding-evidence-list">
                                {(showAllEvidence ? evidence : evidence.slice(0, 1)).map((item) => (
                                  <li
                                    key={item.id}
                                    className="space-y-2 rounded-none border border-border bg-surface-2/40 p-3"
                                  >
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="min-w-0 break-words text-sm font-medium text-text">
                                        {item.title || humanizeEnum(item.kind) || '—'}
                                      </span>
                                      <Badge tone={statusTone(item.trust)}>{trustText(item.trust)}</Badge>
                                      <Badge tone="neutral">{humanizeEnum(item.kind)}</Badge>
                                    </div>

                                    {item.citation && isSafeUrl(item.citation) ? (
                                      <div className="text-xs">
                                        <span className="text-muted">{t('evidenceCitation')}: </span>
                                        <a
                                          href={item.citation}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="break-all text-primary underline underline-offset-2 hover:opacity-80"
                                        >
                                          {item.citation}
                                        </a>
                                      </div>
                                    ) : null}

                                    {item.artifact_id ? (
                                      <div className="space-y-1">
                                        <div className="text-xs font-medium uppercase tracking-wide text-muted">
                                          {t('evidenceArtifact')}
                                        </div>
                                        <EvidenceValue
                                          artifactId={item.artifact_id}
                                          provenance={item.citation || `finding:evidence:${item.kind || 'evidence'}`}
                                          sha256={item.sha256}
                                          capturedAt={item.created_at}
                                          engagementId={item.engagement_id}
                                          surface="detail"
                                        />
                                      </div>
                                    ) : null}
                                  </li>
                                ))}
                              </ul>
                              {evidence.length > 1 ? (
                                <button
                                  type="button"
                                  onClick={() => setShowAllEvidence((v) => !v)}
                                  className="text-xs text-primary underline underline-offset-2 hover:opacity-80"
                                >
                                  {showAllEvidence
                                    ? t('evidenceShowLess')
                                    : t('evidenceShowMore', {count: String(evidence.length - 1)})}
                                </button>
                              ) : null}
                            </>
                          )}
                        </div>
                      </div>
                    ) : null}
                  </article>
                );
              })
            )}
            {pageCount > 1 ? (
              <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="findings-prev-page"
                  disabled={currentPage <= 0}
                  onClick={() => setPage((value) => Math.max(0, value - 1))}
                >
                  {t('findingsPrevPage')}
                </Button>
                <span className="text-xs text-muted">
                  {t('findingsPageOf', {
                    page: String(currentPage + 1),
                    pages: String(pageCount),
                    total: String(activeFilteredCount),
                  })}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="findings-next-page"
                  disabled={currentPage >= pageCount - 1}
                  onClick={() => setPage((value) => Math.min(pageCount - 1, value + 1))}
                >
                  {t('findingsNextPage')}
                </Button>
              </div>
            ) : null}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

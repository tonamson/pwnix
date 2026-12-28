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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import EvidenceValue from '@/components/EvidenceValue';
import {
  listEngagements,
  listFindingEvidence,
  listRunFindings,
  listRunsByEngagement,
} from '@/lib/api';
import {
  formatDateTimeLocal,
  humanizeEnum,
  severityDisplayTone,
  severityRank,
  statusTone,
} from '@/lib/format';
import {isSafeUrl} from '@/lib/safeMarkdown.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {useUiMode} from '@/components/use-ui-mode';
import {
  confidenceBucket,
  cweUrl,
  cveUrl,
  attackUrl,
  trustLabelKey,
} from '@/lib/findingsUi.mjs';
import type {Engagement, Evidence, Finding, Run} from '@/lib/types';

const FINDING_STATUSES = ['candidate', 'unverified', 'verified', 'rejected'];
// Default number of findings rendered before a "show more" control; keeps a
// list of hundreds from forcing the user to scroll everything at once.
const FINDINGS_PAGE_SIZE = 25;
const VERIFICATION_POLICIES = ['standard', 'research_repro'];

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

  const [findings, setFindings] = useState<Finding[]>([]);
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
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState('');

  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);
  const [visibleCount, setVisibleCount] = useState(FINDINGS_PAGE_SIZE);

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
    if (runsError) {
      setLoadingFindings(false);
      return;
    }
    if (selectedRunId && !selectedRunIsValid) {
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
        let collected: Finding[];
        if (selectedRunId) {
          collected = await listRunFindings(selectedRunId, {signal});
        } else {
          const batches = await Promise.all(
            runs.map((run) => listRunFindings(run.id, {signal})),
          );
          collected = batches.flat();
        }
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
        // Worst-first so the most serious findings are always at the top of the
        // list, regardless of the order the runs returned them in.
        .sort((a, b) => severityRank(a.severity) - severityRank(b.severity)),
    [findings, severity, findingStatus, verificationPolicy],
  );

  // Severity breakdown across the filtered findings, for the at-a-glance summary
  // row. Only severities actually present are shown.
  const severitySummary = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const finding of filteredFindings) {
      const key = (finding.severity ?? '').trim().toLowerCase();
      if (!key) continue;
      counts[key] = (counts[key] ?? 0) + 1;
    }
    return ['critical', 'high', 'medium', 'low', 'info']
      .filter((key) => counts[key] > 0)
      .map((key) => ({severity: key, count: counts[key]}));
  }, [filteredFindings]);

  const selectedEngagementName = useMemo(
    () => engagements.find((item) => item.id === selectedEngagementId)?.name ?? '',
    [engagements, selectedEngagementId],
  );

  // Reset the page size whenever the result set changes (new filter, engagement,
  // run, or reload) so "show more" always starts from the default again.
  useEffect(() => {
    setVisibleCount(FINDINGS_PAGE_SIZE);
  }, [filteredFindings]);

  const visibleFindings = useMemo(
    () => filteredFindings.slice(0, visibleCount),
    [filteredFindings, visibleCount],
  );
  const remainingCount = filteredFindings.length - visibleFindings.length;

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
                value={selectedRunId}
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
              <div
                data-testid="findings-severity-chips"
                role="group"
                aria-label={t('severity')}
                className="flex flex-wrap gap-2"
              >
                {['', ...SEVERITY_CHIPS].map((value) => {
                  const activeChip = severity === value;
                  return (
                    <button
                      key={value || 'all'}
                      type="button"
                      aria-pressed={activeChip}
                      onClick={() => setFilter('severity', value)}
                      className={`inline-flex h-8 items-center rounded-none border px-3 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                        activeChip
                          ? 'border-primary bg-primary/10 text-primary'
                          : 'border-border bg-surface-2 text-muted hover:text-text'
                      }`}
                    >
                      {value === '' ? t('all') : severityText(value)}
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
      ) : findingsError ? (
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
                  {t('findingsTotal', {count: String(filteredFindings.length)})}
                </Badge>
              ) : null}
            </div>
            {severitySummary.length > 0 ? (
              <div
                className="mt-3 flex flex-wrap gap-2"
                data-testid="findings-severity-summary"
              >
                {severitySummary.map(({severity: sev, count}) => (
                  <Badge key={sev} tone={severityDisplayTone(sev)}>
                    {severityText(sev)}: {count}
                  </Badge>
                ))}
              </div>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-3">
            {(!selectedRunId && runsLoaded && runs.length === 0) ? (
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
                    className="space-y-3 rounded-none border border-border bg-surface p-3 shadow-none"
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
                        {finding.summary ? (
                          <p className="break-words text-sm text-muted">{finding.summary}</p>
                        ) : null}
                        <dl className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                          {mode === 'advanced' ? (
                            <div>
                              <dt className="inline">{t('vulnClass')}: </dt>
                              <dd className="inline text-text">{finding.vuln_class || '—'}</dd>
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
                        {finding.impact ? (
                          <div className="min-w-0 text-xs">
                            <div className="text-muted">{t('impact')}</div>
                            <p className="whitespace-pre-wrap break-words text-text">{finding.impact}</p>
                          </div>
                        ) : null}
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

                        <div className="space-y-2">
                          <div className="text-xs font-semibold uppercase tracking-wide text-muted">
                            {t('evidenceTitle')}
                          </div>
                          {evidenceLoading ? (
                            <p className="text-xs text-muted">{t('loadingEvidence')}</p>
                          ) : evidenceError ? (
                            <p role="alert" className="text-xs text-danger">
                              {t('evidenceLoadError')}: {evidenceError}
                            </p>
                          ) : evidence.length === 0 ? (
                            <p className="text-xs text-muted">{t('noEvidence')}</p>
                          ) : (
                            <Table>
                              <TableHeader>
                                <TableRow>
                                  <TableHead>{t('evidenceTitle')}</TableHead>
                                  <TableHead>{t('evidenceKind')}</TableHead>
                                  <TableHead>{t('evidenceTrust')}</TableHead>
                                  {mode === 'advanced' ? (
                                    <TableHead>{t('evidenceArtifact')}</TableHead>
                                  ) : null}
                                  <TableHead>{t('evidenceCitation')}</TableHead>
                                </TableRow>
                              </TableHeader>
                              <TableBody>
                                {evidence.map((item) => (
                                  <TableRow key={item.id}>
                                    <TableCell className="break-words">{item.title || '—'}</TableCell>
                                    <TableCell>{humanizeEnum(item.kind)}</TableCell>
                                    <TableCell>
                                      <Badge tone={statusTone(item.trust)}>
                                        {trustText(item.trust)}
                                      </Badge>
                                    </TableCell>
                                    {mode === 'advanced' ? (
                                      <TableCell className="break-all font-mono text-xs">
                                        {item.artifact_id ? (
                                          <EvidenceValue
                                            artifactId={item.artifact_id}
                                            secretClass="target_evidence"
                                            provenance={item.citation || `finding:evidence:${item.kind || 'evidence'}`}
                                            sha256={item.sha256}
                                            capturedAt={item.created_at}
                                            engagementId={item.engagement_id}
                                            surface="detail"
                                          />
                                        ) : (
                                          '—'
                                        )}
                                      </TableCell>
                                    ) : null}
                                    <TableCell className="break-all text-xs">
                                      {item.citation ? (
                                        isSafeUrl(item.citation) ? (
                                          <a
                                            href={item.citation}
                                            target="_blank"
                                            rel="noopener noreferrer"
                                            className="text-primary underline underline-offset-2 hover:opacity-80"
                                          >
                                            {item.citation}
                                          </a>
                                        ) : (
                                          item.citation
                                        )
                                      ) : item.run_id ? (
                                        <Link
                                          href={{pathname: '/runs', query: {id: item.run_id}}}
                                          className="text-primary hover:underline"
                                        >
                                          {t('runLink')}
                                        </Link>
                                      ) : (
                                        '—'
                                      )}
                                    </TableCell>
                                  </TableRow>
                                ))}
                              </TableBody>
                            </Table>
                          )}
                        </div>
                      </div>
                    ) : null}
                  </article>
                );
              })
            )}
            {remainingCount > 0 ? (
              <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
                <span className="text-xs text-muted">
                  {t('findingsShowingOf', {
                    shown: String(visibleFindings.length),
                    total: String(filteredFindings.length),
                  })}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="findings-show-more"
                  onClick={() => setVisibleCount((value) => value + FINDINGS_PAGE_SIZE)}
                >
                  {t('findingsShowMore', {
                    count: String(Math.min(FINDINGS_PAGE_SIZE, remainingCount)),
                  })}
                </Button>
              </div>
            ) : null}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

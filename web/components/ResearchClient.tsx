'use client';

import {useCallback, useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Card,
  CardContent,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {LoadingBlock} from '@/components/ResearchShared';
import SourcePanel from '@/components/SourcePanel';
import PatchesPanel from '@/components/PatchesPanel';
import FindingsPanel from '@/components/FindingsPanel';
import ExperimentPanel from '@/components/ExperimentPanel';
import FuzzPanel from '@/components/FuzzPanel';
import OASTPanel from '@/components/OASTPanel';
import MetricsPanel from '@/components/MetricsPanel';
import {listEngagements, listRunsByEngagement} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Engagement, Run} from '@/lib/types';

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

export default function ResearchClient() {
  const t = useTranslations('Research');
  const {token, ready} = useToken();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');
  const [runs, setRuns] = useState<Run[]>([]);
  const [runsLoaded, setRunsLoaded] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [selectedRunId, setSelectedRunId] = useState('');
  const [tab, setTab] = useState('sources');
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    if (!ready || !token) {
      setEngagements([]);
      setEngagementsLoaded(false);
      setEngagementsError('');
      return;
    }
    const controller = new AbortController();
    void listEngagements({signal: controller.signal})
      .then((list) => {
        if (controller.signal.aborted) return;
        const items = Array.isArray(list) ? list : [];
        setEngagements(items);
        setEngagementsLoaded(true);
        const fromQuery = queryParam('engagement_id');
        const next = items.some((item) => item.id === fromQuery) ? fromQuery : (items[0]?.id ?? '');
        setSelectedEngagementId(next);
        if (next) updateQuery({engagement_id: next});
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setEngagementsLoaded(true);
        setEngagementsError(errorMessage(err));
      });
    return () => controller.abort();
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setRuns([]);
      setRunsLoaded(false);
      setRunsError('');
      setSelectedRunId('');
      return;
    }
    const controller = new AbortController();
    setRunsLoaded(false);
    setRunsError('');
    void listRunsByEngagement(selectedEngagementId, {signal: controller.signal})
      .then((list) => {
        if (controller.signal.aborted) return;
        const items = Array.isArray(list) ? list : [];
        setRuns(items);
        setRunsLoaded(true);
        const fromQuery = queryParam('run_id');
        const next = items.some((run) => run.id === fromQuery) ? fromQuery : (items[0]?.id ?? '');
        setSelectedRunId(next);
        updateQuery({run_id: next || null});
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setRunsLoaded(true);
        setRunsError(errorMessage(err));
      });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId]);

  const onEngagementChange = useCallback((value: string) => {
    setSelectedEngagementId(value);
    setSelectedRunId('');
    updateQuery({engagement_id: value || null, run_id: null});
  }, []);

  const onRunChange = useCallback((value: string) => {
    setSelectedRunId(value);
    updateQuery({run_id: value || null});
  }, []);

  if (!ready) {
    return (
      <div className="space-y-4" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-10 w-64" />
        <Skeleton className="h-24" />
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-4">
        <ErrorState title={t('authRequiredTitle')} message={t('authRequiredDescription')} />
        <ApiUnavailable />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-1">
          <p className="font-mono text-xs uppercase tracking-widest text-primary">PWNIX / U5 RESEARCH</p>
          <h1 className="font-display text-2xl font-bold tracking-tight text-text sm:text-3xl">{t('title')}</h1>
          <p className="max-w-3xl text-sm leading-relaxed text-muted">{t('subtitle')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone="warning">{t('candidateOnly')}</Badge>
          <Link
            href="/approvals"
            className="inline-flex h-9 items-center rounded-md border border-border bg-surface px-3 text-xs font-semibold text-text hover:bg-surface-2"
          >
            {t('approvalsLink')}
          </Link>
        </div>
      </header>

      <Card>
        <CardContent className="grid gap-3 p-4 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="research-engagement" className="text-xs font-medium text-muted">
              {t('engagementLabel')}
            </label>
            <Select
              id="research-engagement"
              value={selectedEngagementId}
              onChange={(event) => onEngagementChange(event.target.value)}
            >
              <option value="">{t('selectEngagement')}</option>
              {engagements.map((eng) => (
                <option key={eng.id} value={eng.id}>
                  {eng.name} ({eng.status})
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <label htmlFor="research-run" className="text-xs font-medium text-muted">
              {t('runLabel')}
            </label>
            <Select
              id="research-run"
              value={selectedRunId}
              onChange={(event) => onRunChange(event.target.value)}
              disabled={!selectedEngagementId || !runsLoaded}
            >
              <option value="">{t('allRuns')}</option>
              {runs.map((run) => (
                <option key={run.id} value={run.id}>
                  {run.id} ({run.status})
                </option>
              ))}
            </Select>
            {runsError ? <p className="text-xs text-danger">{runsError}</p> : null}
          </div>
        </CardContent>
      </Card>

      {engagementsError ? (
        <ErrorState
          title={t('requestFailed')}
          message={engagementsError}
          onRetry={() => setRetryTick((tick) => tick + 1)}
          retryLabel={t('retry')}
        />
      ) : engagementsLoaded && engagements.length === 0 ? (
        <EmptyState
          title={t('noEngagement')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center justify-center rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      ) : !engagementsLoaded ? (
        <LoadingBlock label={t('loading')} />
      ) : !selectedEngagementId ? (
        <EmptyState title={t('noEngagement')} />
      ) : (
        <Tabs value={tab} onValueChange={setTab}>
          <TabsList className="w-full justify-start overflow-x-auto">
            <TabsTrigger value="sources">{t('tabSources')}</TabsTrigger>
            <TabsTrigger value="patches">{t('tabPatches')}</TabsTrigger>
            <TabsTrigger value="findings">{t('tabFindings')}</TabsTrigger>
            <TabsTrigger value="experiments">{t('tabExperiments')}</TabsTrigger>
            <TabsTrigger value="fuzz">{t('tabFuzz')}</TabsTrigger>
            <TabsTrigger value="oast">{t('tabOast')}</TabsTrigger>
            <TabsTrigger value="metrics">{t('tabMetrics')}</TabsTrigger>
          </TabsList>
          <TabsContent value="sources">
            <SourcePanel engagementId={selectedEngagementId} />
          </TabsContent>
          <TabsContent value="patches">
            <PatchesPanel engagementId={selectedEngagementId} />
          </TabsContent>
          <TabsContent value="findings">
            <FindingsPanel engagementId={selectedEngagementId} runId={selectedRunId} />
          </TabsContent>
          <TabsContent value="experiments">
            <ExperimentPanel engagementId={selectedEngagementId} runId={selectedRunId} />
          </TabsContent>
          <TabsContent value="fuzz">
            <FuzzPanel engagementId={selectedEngagementId} runId={selectedRunId} />
          </TabsContent>
          <TabsContent value="oast">
            <OASTPanel engagementId={selectedEngagementId} runId={selectedRunId} />
          </TabsContent>
          <TabsContent value="metrics">
            <MetricsPanel />
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}

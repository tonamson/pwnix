'use client';

import {useEffect, useRef, useState} from 'react';
import type {CSSProperties} from 'react';
import {useTranslations} from 'next-intl';
import AppNav from '@/components/AppNav';
import RunView from '@/components/RunView';
import {apiFetch, apiPaths, listRunsByEngagement} from '@/lib/api';
import {useToken} from '@/lib/token';
import type {Engagement, ListResponse, Run} from '@/lib/types';

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQuery(engagementId: string, runId: string | null) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams();
  if (engagementId) params.set('engagement_id', engagementId);
  if (runId) params.set('id', runId);
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function truncate(value: string, maxLen: number): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen)}…`;
}

function displayDate(value: string): string {
  if (!value || value.startsWith('0001-01-01')) return '—';
  return value;
}

const STATUS_COLORS: Record<string, CSSProperties> = {
  queued: {borderColor: '#3a4560'},
  running: {borderColor: '#3b82f6'},
  pausing: {borderColor: '#d99a2b'},
  paused: {borderColor: '#8b5cf6'},
  stopping: {borderColor: '#d99a2b'},
  stopped: {borderColor: '#56617a'},
  completed: {borderColor: '#2f9e6b'},
  failed: {borderColor: '#dc4c4c'},
};

export default function RunsClient() {
  const t = useTranslations('Runs');
  const {token, ready} = useToken();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState<string | null>(null);
  const [runs, setRuns] = useState<Run[]>([]);
  const [runsLoading, setRunsLoading] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const desiredRunIdRef = useRef<string | null>(null);

  const statusLabels: Record<string, string> = {
    queued: t('statusQueued'),
    running: t('statusRunning'),
    pausing: t('statusPausing'),
    paused: t('statusPaused'),
    stopping: t('statusStopping'),
    stopped: t('statusStopped'),
    completed: t('statusCompleted'),
    failed: t('statusFailed'),
  };
  const statusText = (status: string) => statusLabels[status] ?? status;

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoading(false);
      setEngagementsError('');
      setSelectedEngagementId(null);
      setRuns([]);
      setRunsLoading(false);
      setRunsError('');
      setSelectedRunId(null);
      desiredRunIdRef.current = null;
      return;
    }
    let cancelled = false;
    async function init() {
      setEngagementsLoading(true);
      setEngagementsError('');
      setEngagements([]);
      setSelectedEngagementId(null);
      desiredRunIdRef.current = null;
      try {
        const body = await apiFetch<ListResponse<Engagement>>(apiPaths.engagements());
        if (cancelled) return;
        const list = body.data ?? [];
        setEngagements(list);
        const queryEngagement = queryParam('engagement_id');
        const queryRun = queryParam('id');
        let chosen: string | null = null;
        if (queryEngagement !== '' && list.some((engagement) => engagement.id === queryEngagement)) {
          chosen = queryEngagement;
        } else if (queryRun !== '') {
          try {
            const run = await apiFetch<Run>(apiPaths.run(queryRun));
            if (cancelled) return;
            if (run && run.engagement_id && list.some((engagement) => engagement.id === run.engagement_id)) {
              chosen = run.engagement_id;
            }
          } catch {
            // Unknown or inaccessible run id: fall back to the first engagement.
          }
        }
        if (cancelled) return;
        if (chosen === null && list.length > 0) {
          chosen = list[0].id;
        }
        desiredRunIdRef.current = queryRun !== '' ? queryRun : null;
        setSelectedEngagementId(chosen);
      } catch (err) {
        if (!cancelled) setEngagementsError((err as Error).message);
      } finally {
        if (!cancelled) setEngagementsLoading(false);
      }
    }
    void init();
    return () => {
      cancelled = true;
    };
  }, [ready, token]);

  useEffect(() => {
    if (!ready || !token) return;
    if (!selectedEngagementId) {
      setRuns([]);
      setRunsLoading(false);
      setRunsError('');
      setSelectedRunId(null);
      return;
    }
    const engagementId = selectedEngagementId;
    let cancelled = false;
    async function loadRuns() {
      setRunsLoading(true);
      setRunsError('');
      setRuns([]);
      setSelectedRunId(null);
      try {
        const list = await listRunsByEngagement(engagementId);
        if (cancelled) return;
        setRuns(list);
        const wanted = desiredRunIdRef.current;
        desiredRunIdRef.current = null;
        let pick: string | null = null;
        if (wanted && list.some((run) => run.id === wanted)) {
          pick = wanted;
        } else if (list.length > 0) {
          pick = list[0].id;
        }
        setSelectedRunId(pick);
      } catch (err) {
        if (!cancelled) setRunsError((err as Error).message);
      } finally {
        if (!cancelled) setRunsLoading(false);
      }
    }
    void loadRuns();
    return () => {
      cancelled = true;
    };
  }, [ready, token, selectedEngagementId]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) return;
    if (runsLoading || desiredRunIdRef.current) return;
    updateQuery(selectedEngagementId, selectedRunId);
  }, [ready, token, selectedEngagementId, selectedRunId, runsLoading]);

  function selectEngagement(value: string) {
    desiredRunIdRef.current = null;
    setSelectedRunId(null);
    setSelectedEngagementId(value === '' ? null : value);
  }

  function selectRun(id: string) {
    if (id !== selectedRunId) {
      desiredRunIdRef.current = null;
      setSelectedRunId(id);
    }
  }

  return (
    <main style={{maxWidth: 1200, margin: '0 auto', padding: 24}}>
      <header>
        <h1>{t('title')}</h1>
      </header>

      <AppNav />

      {engagementsError && (
        <p role="alert" style={{color: '#ff9c9c'}}>
          {engagementsError}
        </p>
      )}
      {ready && !token && <p>{t('tokenRequired')}</p>}
      {engagementsLoading && <p>{t('loading')}</p>}
      {!engagementsLoading && token && !engagementsError && engagements.length === 0 && (
        <p>{t('emptyEngagements')}</p>
      )}

      {engagements.length > 0 && (
        <section style={{marginBottom: 24}}>
          <label>
            {t('engagementLabel')}{' '}
            <select value={selectedEngagementId ?? ''} onChange={(event) => selectEngagement(event.target.value)}>
              <option value="">{t('selectEngagement')}</option>
              {engagements.map((engagement) => (
                <option key={engagement.id} value={engagement.id}>
                  {engagement.name} ({engagement.status})
                </option>
              ))}
            </select>
          </label>
        </section>
      )}

      {!selectedEngagementId ? (
        token && engagements.length > 0 ? (
          <p>{t('selectEngagement')}</p>
        ) : null
      ) : (
        <div style={{display: 'grid', gridTemplateColumns: 'minmax(220px, 300px) 1fr', gap: 24, alignItems: 'start'}}>
          <section>
            <h2>{t('listTitle')}</h2>
            {runsError && (
              <p role="alert" style={{color: '#ff9c9c'}}>
                {runsError}
              </p>
            )}
            {runsLoading && <p>{t('runsLoading')}</p>}
            {!runsLoading && !runsError && runs.length === 0 && <p>{t('runsEmpty')}</p>}
            {runs.length > 0 && (
              <ul style={{listStyle: 'none', padding: 0, margin: 0, display: 'grid', gap: 8}}>
                {runs.map((run) => {
                  const selected = selectedRunId === run.id;
                  return (
                    <li key={run.id}>
                      <button
                        type="button"
                        onClick={() => selectRun(run.id)}
                        aria-pressed={selected}
                        style={{
                          width: '100%',
                          textAlign: 'left',
                          padding: 8,
                          borderRadius: 8,
                          border: `1px solid ${selected ? '#5b8cff' : '#22304d'}`,
                          background: selected ? '#141c33' : '#0e1526',
                          color: '#e6ecff',
                          cursor: 'pointer',
                        }}
                      >
                        <div style={{display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap'}}>
                          <span
                            style={{
                              display: 'inline-block',
                              padding: '1px 6px',
                              borderRadius: 999,
                              border: '1px solid #3a4560',
                              fontSize: 12,
                              ...(STATUS_COLORS[run.status] ?? {}),
                            }}
                          >
                            {statusText(run.status)}
                          </span>
                        </div>
                        <div style={{marginTop: 4, wordBreak: 'break-word'}}>
                          {run.goal ? truncate(run.goal, 90) : '—'}
                        </div>
                        <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 2}}>
                          {run.id} · {displayDate(run.created_at)}
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          <section>
            {selectedRunId ? (
              <RunView key={selectedRunId} runId={selectedRunId} />
            ) : runsLoading ? (
              <p>{t('runsLoading')}</p>
            ) : (
              <p>{t('selectRun')}</p>
            )}
          </section>
        </div>
      )}
    </main>
  );
}

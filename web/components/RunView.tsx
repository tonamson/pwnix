'use client';

import {useCallback, useEffect, useState} from 'react';
import type {CSSProperties} from 'react';
import {useTranslations} from 'next-intl';
import ApprovalList from '@/components/ApprovalList';
import GraphView from '@/components/GraphView';
import {apiFetch, apiPaths, getRunReportOrNull, listApprovals} from '@/lib/api';
import {subscribeSSE} from '@/lib/sse';
import {useToken} from '@/lib/token';
import type {
  Approval,
  CaseItem,
  EventRecord,
  GraphSnapshot,
  ListResponse,
  Node,
  NodeEdge,
  Run,
} from '@/lib/types';

type RunViewProps = {
  runId: string;
};

type BadgeColors = {
  border: string;
  background: string;
  color: string;
};

const DEFAULT_BADGE: BadgeColors = {border: '#3a4560', background: '#12192b', color: '#a9b7d6'};

const BADGE_STYLES: Record<string, BadgeColors> = {
  // Run statuses.
  queued: DEFAULT_BADGE,
  running: {border: '#3b82f6', background: '#0f1f3d', color: '#bcd7ff'},
  pausing: {border: '#d99a2b', background: '#2a2110', color: '#ffd88a'},
  paused: {border: '#8b5cf6', background: '#1b1433', color: '#d9c8ff'},
  stopping: {border: '#d99a2b', background: '#2a2110', color: '#ffd88a'},
  stopped: {border: '#56617a', background: '#121722', color: '#98a3b8'},
  completed: {border: '#2f9e6b', background: '#10251c', color: '#9fe3b8'},
  failed: {border: '#dc4c4c', background: '#2a1212', color: '#ffadad'},
  // Node statuses.
  pending: DEFAULT_BADGE,
  ready: {border: '#4b6b9c', background: '#12203a', color: '#b7d1ff'},
  waiting_approval: {border: '#d99a2b', background: '#2a2110', color: '#ffd88a'},
  done: {border: '#2f9e6b', background: '#10251c', color: '#9fe3b8'},
  skipped: {border: '#56617a', background: '#121722', color: '#98a3b8'},
  cancelled: {border: '#56617a', background: '#121722', color: '#98a3b8'},
  // Trust levels.
  untrusted: {border: '#d99a2b', background: '#2a2110', color: '#ffd88a'},
  derived: {border: '#4b6b9c', background: '#12203a', color: '#b7d1ff'},
  verified: {border: '#2f9e6b', background: '#10251c', color: '#9fe3b8'},
  // Case kinds.
  observation: DEFAULT_BADGE,
  hypothesis: {border: '#8b5cf6', background: '#1b1433', color: '#d9c8ff'},
  finding: {border: '#c9a227', background: '#2a2410', color: '#ffe08a'},
  question: {border: '#4b6b9c', background: '#12203a', color: '#b7d1ff'},
  note: DEFAULT_BADGE,
};

const PRE_STYLE: CSSProperties = {
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-word',
  margin: '4px 0 0',
  padding: 8,
  background: '#0b1020',
  border: '1px solid #1c2944',
  borderRadius: 6,
  fontSize: 12,
};

const badgeStyle = (value: string): BadgeColors => BADGE_STYLES[value] ?? DEFAULT_BADGE;

function badgeCSS(value: string): CSSProperties {
  const colors = badgeStyle(value);
  return {
    display: 'inline-block',
    padding: '1px 6px',
    borderRadius: 999,
    border: `1px solid ${colors.border}`,
    background: colors.background,
    color: colors.color,
    fontSize: 12,
  };
}

function displayDate(value: string): string {
  if (!value || value.startsWith('0001-01-01')) return '—';
  return value;
}

function truncate(value: string, maxLen: number): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen)}\n…`;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function parseMaybeJSON(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return value;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

function prettyJSON(value: unknown): string {
  if (value === null || value === undefined) return '';
  let current: unknown = value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed === '') return '';
    try {
      current = JSON.parse(trimmed);
    } catch {
      return value;
    }
  }
  try {
    const text = JSON.stringify(current, null, 2);
    if (!text || text === '{}' || text === '[]' || text === 'null') return '';
    return text;
  } catch {
    return '';
  }
}

function textValue(value: unknown, maxLen = 600): string {
  const current = parseMaybeJSON(value);
  if (current === null || current === undefined) return '';
  if (typeof current === 'string') return truncate(current, maxLen);
  if (typeof current === 'number' || typeof current === 'boolean') return String(current);
  if (Array.isArray(current)) {
    return truncate(
      current
        .map((item) => textValue(item, maxLen))
        .filter((item) => item !== '')
        .join('\n'),
      maxLen,
    );
  }
  const record = asRecord(current);
  if (!record) return '';
  for (const key of ['text', 'summary', 'markdown', 'message', 'title', 'content', 'description']) {
    const candidate = record[key];
    if (typeof candidate === 'string' && candidate.trim() !== '') {
      return truncate(candidate, maxLen);
    }
  }
  return truncate(prettyJSON(record), maxLen);
}

function reportFields(report: CaseItem): {summary: string; markdown: string} {
  const content = parseMaybeJSON(report.content_json);
  const record = asRecord(content);
  const summary = record && typeof record.summary === 'string' ? record.summary : '';
  const markdown =
    record && typeof record.markdown === 'string' ? record.markdown : textValue(content, 200000);
  return {summary, markdown};
}

export default function RunView({runId}: RunViewProps) {
  const t = useTranslations('Runs');
  const {token, ready} = useToken();

  const [run, setRun] = useState<Run | null>(null);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [edges, setEdges] = useState<NodeEdge[]>([]);
  const [caseItems, setCaseItems] = useState<CaseItem[]>([]);
  const [snapshots, setSnapshots] = useState<GraphSnapshot[]>([]);
  const [report, setReport] = useState<CaseItem | null>(null);
  const [runApprovals, setRunApprovals] = useState<Approval[]>([]);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [liveError, setLiveError] = useState('');
  const [actionError, setActionError] = useState('');
  const [notice, setNotice] = useState('');
  const [controlAction, setControlAction] = useState<'pause' | 'resume' | 'stop' | null>(null);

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
  const nodeTypeLabels: Record<string, string> = {
    plan: t('nodeTypePlan'),
    agent: t('nodeTypeAgent'),
    tool: t('nodeTypeTool'),
    approval_gate: t('nodeTypeApprovalGate'),
    report: t('nodeTypeReport'),
  };
  const nodeStatusLabels: Record<string, string> = {
    pending: t('nodeStatusPending'),
    ready: t('nodeStatusReady'),
    running: t('nodeStatusRunning'),
    waiting_approval: t('nodeStatusWaitingApproval'),
    paused: t('nodeStatusPaused'),
    done: t('nodeStatusDone'),
    failed: t('nodeStatusFailed'),
    skipped: t('nodeStatusSkipped'),
    cancelled: t('nodeStatusCancelled'),
  };
  const trustLabels: Record<string, string> = {
    untrusted: t('trustUntrusted'),
    derived: t('trustDerived'),
    verified: t('trustVerified'),
  };
  const kindLabels: Record<string, string> = {
    observation: t('kindObservation'),
    hypothesis: t('kindHypothesis'),
    finding: t('kindFinding'),
    question: t('kindQuestion'),
    note: t('kindNote'),
  };
  const statusText = (value: string) => statusLabels[value] ?? value;
  const nodeTypeText = (value: string) => nodeTypeLabels[value] ?? value;
  const nodeStatusText = (value: string) => nodeStatusLabels[value] ?? value;
  const trustText = (value: string) => trustLabels[value] ?? value;
  const kindText = (value: string) => kindLabels[value] ?? value;

  const loadAll = useCallback(
    async (showLoading: boolean) => {
      if (!token) return;
      if (showLoading) setLoading(true);
      try {
        const [runData, nodesBody, edgesBody, caseBody, snapshotsBody, approvals] = await Promise.all([
          apiFetch<Run>(apiPaths.run(runId)),
          apiFetch<ListResponse<Node>>(apiPaths.runNodes(runId)),
          apiFetch<ListResponse<NodeEdge>>(apiPaths.runEdges(runId)),
          apiFetch<ListResponse<CaseItem>>(apiPaths.runCaseItems(runId)),
          apiFetch<ListResponse<GraphSnapshot>>(apiPaths.runGraphSnapshots(runId)),
          listApprovals('pending'),
        ]);
        const reportData = await getRunReportOrNull(runId);
        setRun(runData);
        setNodes(nodesBody.data ?? []);
        setEdges(edgesBody.data ?? []);
        setCaseItems(caseBody.data ?? []);
        setSnapshots(snapshotsBody.data ?? []);
        setRunApprovals(approvals.filter((approval) => approval.run_id === runId));
        setReport(reportData);
        setLoadError('');
      } catch (err) {
        setLoadError((err as Error).message);
      } finally {
        if (showLoading) setLoading(false);
      }
    },
    [runId, token],
  );

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setRun(null);
      setNodes([]);
      setEdges([]);
      setCaseItems([]);
      setSnapshots([]);
      setReport(null);
      setRunApprovals([]);
      setEvents([]);
      setLoading(false);
      setLoadError('');
      setLiveError('');
      setActionError('');
      setNotice('');
      return;
    }
    setEvents([]);
    setLiveError('');
    setActionError('');
    setNotice('');
    void loadAll(true);
  }, [ready, token, loadAll]);

  // Run events SSE: collect the latest events for the timeline and trigger a
  // debounced refresh of the run snapshot, nodes and case items.
  useEffect(() => {
    if (!ready || !token) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const subscription = subscribeSSE(apiPaths.runEvents(runId), {
      afterSeq: 0,
      onEvent: (data) => {
        if (cancelled) return;
        setLiveError('');
        let parsed: EventRecord | null = null;
        try {
          const candidate = JSON.parse(data) as EventRecord;
          if (candidate && typeof candidate.seq === 'number') {
            parsed = candidate;
          }
        } catch {
          // Ignore malformed event payloads.
        }
        if (parsed) {
          const record = parsed;
          setEvents((previous) => {
            const next = previous.filter((item) => item.seq !== record.seq);
            next.push(record);
            next.sort((a, b) => a.seq - b.seq);
            return next.slice(-50);
          });
        }
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          timer = null;
          if (!cancelled) {
            void loadAll(false);
          }
        }, 400);
      },
      onError: (err) => {
        if (!cancelled) setLiveError(err.message);
      },
    });
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      subscription.close();
    };
  }, [ready, token, runId, loadAll]);

  async function controlRun(action: 'pause' | 'resume' | 'stop') {
    if (action === 'stop' && typeof window !== 'undefined' && !window.confirm(t('confirmStop'))) {
      return;
    }
    setControlAction(action);
    setActionError('');
    setNotice('');
    try {
      const updated = await apiFetch<Run>(apiPaths.runAction(runId, action), {method: 'POST'});
      setRun(updated);
      setNotice(
        t(action === 'pause' ? 'pauseRequested' : action === 'resume' ? 'resumeRequested' : 'stopRequested'),
      );
      void loadAll(false);
    } catch (err) {
      setActionError((err as Error).message);
    } finally {
      setControlAction(null);
    }
  }

  const currentStatus = run?.status ?? '';
  const isTerminal =
    currentStatus === 'completed' || currentStatus === 'stopped' || currentStatus === 'failed';
  const canPause =
    !!run &&
    !isTerminal &&
    (currentStatus === 'queued' || currentStatus === 'running') &&
    !run.pause_requested &&
    !run.stop_requested;
  const canResume =
    !!run &&
    !isTerminal &&
    !run.stop_requested &&
    (currentStatus === 'paused' || currentStatus === 'pausing' || run.pause_requested);
  const canStop = !!run && !isTerminal && !run.stop_requested;
  const controlsBusy = controlAction !== null || loading;
  const reportContent = report ? reportFields(report) : null;

  return (
    <section>
      {ready && !token && <p>{t('tokenRequired')}</p>}
      {loading && !run && <p>{t('runLoading')}</p>}
      {loadError && (
        <p role="alert" style={{color: '#ff9c9c'}}>
          {loadError}{' '}
          <button type="button" onClick={() => void loadAll(true)}>
            {t('retry')}
          </button>
        </p>
      )}
      {!token ? null : !run ? (
        loading || loadError ? null : <p>{t('runEmpty')}</p>
      ) : (
        <div>
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: 12,
              justifyContent: 'space-between',
              alignItems: 'center',
            }}
          >
            <div>
              <h2 style={{margin: 0}}>{t('runHeading')}</h2>
              <div style={{fontSize: 12, color: '#8fa2c8'}}>
                {t('runId')}: {run.id}
              </div>
            </div>
            <div style={{display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap'}}>
              <span style={badgeCSS(run.status)}>{statusText(run.status)}</span>
              <button
                type="button"
                disabled={!canPause || controlsBusy}
                onClick={() => void controlRun('pause')}
              >
                {t('pause')}
              </button>
              <button
                type="button"
                disabled={!canResume || controlsBusy}
                onClick={() => void controlRun('resume')}
              >
                {t('resume')}
              </button>
              <button
                type="button"
                disabled={!canStop || controlsBusy}
                onClick={() => void controlRun('stop')}
              >
                {t('stop')}
              </button>
              {controlAction && <span style={{fontSize: 12}}>{t('working')}</span>}
            </div>
          </div>

          {actionError && (
            <p role="alert" style={{color: '#ff9c9c'}}>
              {actionError}
            </p>
          )}
          {notice && (
            <p role="status" style={{color: '#9fe3a8'}}>
              {notice}
            </p>
          )}
          {run.error && (
            <p role="alert" style={{color: '#ff9c9c'}}>
              {t('runErrorLabel')}: {run.error}
            </p>
          )}
          <div style={{display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 4}}>
            {run.pause_requested && <span style={badgeCSS('pausing')}>{t('pausePending')}</span>}
            {run.stop_requested && <span style={badgeCSS('stopping')}>{t('stopPending')}</span>}
          </div>

          <dl style={{display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '4px 12px', marginTop: 12}}>
            <dt>{t('goal')}</dt>
            <dd style={{whiteSpace: 'pre-wrap', wordBreak: 'break-word'}}>{run.goal || '—'}</dd>
            <dt>{t('engagementId')}</dt>
            <dd>{run.engagement_id || '—'}</dd>
            <dt>{t('origin')}</dt>
            <dd>{run.origin || '—'}</dd>
            <dt>{t('createdAt')}</dt>
            <dd>{displayDate(run.created_at)}</dd>
            <dt>{t('startedAt')}</dt>
            <dd>{displayDate(run.started_at)}</dd>
            <dt>{t('endedAt')}</dt>
            <dd>{displayDate(run.ended_at)}</dd>
            <dt>{t('budgetTokens')}</dt>
            <dd>{run.budget_tokens}</dd>
          </dl>

          <section style={{marginTop: 20}}>
            <h3>{t('graphTitle')}</h3>
            <GraphView nodes={nodes} edges={edges} />
          </section>

          <section style={{marginTop: 20}}>
            <h3>{t('nodesTitle')}</h3>
            {nodes.length === 0 ? (
              <p>{t('nodesEmpty')}</p>
            ) : (
              <div style={{display: 'grid', gap: 8}}>
                {nodes.map((node) => (
                  <article
                    key={node.id}
                    style={{border: '1px solid #22304d', borderRadius: 8, padding: 10, background: '#0e1526'}}
                  >
                    <div style={{display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center'}}>
                      <span style={badgeCSS(node.status)}>{nodeStatusText(node.status)}</span>
                      <strong>{node.title || t('nodeUntitled')}</strong>
                      <span style={{fontSize: 12, color: '#8fa2c8'}}>
                        {nodeTypeText(node.type)} · {node.agent_role || '—'} · {t('nodeAttempts')}:{' '}
                        {node.attempts}
                      </span>
                    </div>
                    <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 4}}>
                      {t('id')}: {node.id} · {t('nodeUpdated')}: {displayDate(node.updated_at)}
                    </div>
                    <details style={{marginTop: 4}}>
                      <summary style={{fontSize: 12}}>{t('nodeDetails')}</summary>
                      <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 4}}>{t('nodeInput')}</div>
                      <pre style={PRE_STYLE}>{prettyJSON(node.input_json) || '—'}</pre>
                      <div style={{fontSize: 12, color: '#8fa2c8'}}>{t('nodeOutput')}</div>
                      <pre style={PRE_STYLE}>{prettyJSON(node.output_json) || '—'}</pre>
                    </details>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section style={{marginTop: 20}}>
            <h3>{t('timelineTitle')}</h3>
            {liveError && (
              <p style={{color: '#e3b98f', fontSize: 13}}>
                {t('liveErrorPrefix')}: {liveError}
              </p>
            )}
            {events.length === 0 ? (
              <p>{t('timelineEmpty')}</p>
            ) : (
              <>
                <p style={{fontSize: 12, color: '#8fa2c8'}}>{t('timelineHint')}</p>
                <ul style={{listStyle: 'none', padding: 0, margin: 0, display: 'grid', gap: 6}}>
                  {[...events].reverse().map((event) => {
                    const payload = prettyJSON(event.payload_json);
                    return (
                      <li
                        key={event.seq}
                        style={{border: '1px solid #22304d', borderRadius: 6, padding: 8, background: '#0e1526'}}
                      >
                        <div style={{fontSize: 12, display: 'flex', gap: 8, flexWrap: 'wrap'}}>
                          <span>#{event.seq}</span>
                          <span>{event.kind}</span>
                          <span style={{color: '#8fa2c8'}}>
                            {event.actor_type}
                            {event.actor_id ? `:${event.actor_id}` : ''}
                          </span>
                          {event.node_id && <span style={{color: '#8fa2c8'}}>{event.node_id}</span>}
                          <span style={{color: '#8fa2c8'}}>{displayDate(event.ts)}</span>
                        </div>
                        {payload && (
                          <details style={{marginTop: 4}}>
                            <summary style={{fontSize: 12}}>{t('timelinePayload')}</summary>
                            <pre style={PRE_STYLE}>{truncate(payload, 4000)}</pre>
                          </details>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </>
            )}
          </section>

          <section style={{marginTop: 20}}>
            <h3>{t('caseTitle')}</h3>
            {caseItems.length === 0 ? (
              <p>{t('caseEmpty')}</p>
            ) : (
              <div style={{display: 'grid', gap: 8}}>
                {caseItems.map((item) => {
                  const isFinding = item.kind === 'finding';
                  return (
                    <article
                      key={item.id}
                      style={{
                        border: isFinding ? '1px solid #c9a227' : '1px solid #22304d',
                        borderRadius: 8,
                        padding: 10,
                        background: isFinding ? '#1b170a' : '#0e1526',
                      }}
                    >
                      <div style={{display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center'}}>
                        <span style={badgeCSS(item.trust)}>{trustText(item.trust)}</span>
                        <span style={badgeCSS(item.kind)}>{kindText(item.kind)}</span>
                        <strong>{item.title || '—'}</strong>
                        <span style={{fontSize: 12, color: '#8fa2c8'}}>
                          {t('caseStatus')}: {item.status || '—'}
                        </span>
                      </div>
                      <div style={{whiteSpace: 'pre-wrap', wordBreak: 'break-word', marginTop: 6}}>
                        {textValue(item.content_json, 600) || '—'}
                      </div>
                      <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 4}}>
                        {t('caseProvenance')}: {item.provenance_agent || '—'} ·{' '}
                        {item.provenance_node || '—'} · {item.provenance_source || '—'}
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>

          <section style={{marginTop: 20}}>
            <h3>{t('approvalsTitle')}</h3>
            <ApprovalList
              approvals={runApprovals}
              onDecided={() => loadAll(false)}
              emptyLabel={t('approvalsEmpty')}
            />
          </section>

          <section style={{marginTop: 20}}>
            <h3>{t('reportTitle')}</h3>
            {report && reportContent ? (
              <div>
                {reportContent.summary && (
                  <p style={{whiteSpace: 'pre-wrap', wordBreak: 'break-word'}}>{reportContent.summary}</p>
                )}
                <details>
                  <summary>{t('reportBody')}</summary>
                  <pre style={PRE_STYLE}>{reportContent.markdown || '—'}</pre>
                </details>
                <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 4}}>
                  {t('caseStatus')}: {report.status || '—'} · {t('caseTrust')}: {trustText(report.trust)} ·{' '}
                  {t('caseKind')}: {kindText(report.kind)}
                </div>
              </div>
            ) : (
              <p>{t('reportEmpty')}</p>
            )}
          </section>

          <section style={{marginTop: 20}}>
            <h3>{t('snapshotsTitle')}</h3>
            {snapshots.length === 0 ? (
              <p>{t('snapshotsEmpty')}</p>
            ) : (
              <div style={{display: 'grid', gap: 8}}>
                {[...snapshots]
                  .sort((a, b) => b.seq - a.seq)
                  .map((snapshot) => {
                    const snapshotJSON = prettyJSON({nodes: snapshot.nodes, edges: snapshot.edges});
                    return (
                      <details
                        key={snapshot.id}
                        style={{border: '1px solid #22304d', borderRadius: 6, padding: 8, background: '#0e1526'}}
                      >
                        <summary style={{fontSize: 13}}>
                          {snapshot.label || '—'} · #{snapshot.seq} · {displayDate(snapshot.created_at)}
                        </summary>
                        <div style={{fontSize: 12, color: '#8fa2c8', marginTop: 4}}>
                          {t('id')}: {snapshot.id}
                          {snapshot.artifact_id ? ` · ${snapshot.artifact_id}` : ''}
                        </div>
                        <pre style={PRE_STYLE}>{truncate(snapshotJSON || '—', 8000)}</pre>
                      </details>
                    );
                  })}
              </div>
            )}
          </section>
        </div>
      )}
    </section>
  );
}

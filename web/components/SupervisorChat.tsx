'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import type {FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {apiFetch, apiPaths, listRunsByEngagement} from '@/lib/api';
import {subscribeSSE} from '@/lib/sse';
import {useToken} from '@/lib/token';
import type {
  ListResponse,
  PostSupervisorMessageResponse,
  Run,
  SupervisorMessage,
  SupervisorThread,
} from '@/lib/types';

type SupervisorChatProps = {
  engagementId: string;
};

type ParsedContent = {
  text: string;
  cards: unknown[];
};

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function prettyJSON(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '';
  }
}

function parseContent(value: unknown): ParsedContent {
  let current: unknown = value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        current = JSON.parse(trimmed);
      } catch {
        return {text: value, cards: []};
      }
    } else {
      return {text: value, cards: []};
    }
  }
  if (Array.isArray(current)) {
    return {text: '', cards: current};
  }
  const record = asRecord(current);
  if (!record) {
    if (current === null || current === undefined) return {text: '', cards: []};
    return {text: String(current), cards: []};
  }
  let text = '';
  if (typeof record.text === 'string') text = record.text;
  else if (typeof record.message === 'string') text = record.message;
  else if (typeof record.content === 'string') text = record.content;
  const cards = Array.isArray(record.cards) ? record.cards : [];
  if (text === '' && cards.length === 0) {
    text = prettyJSON(record);
  }
  return {text, cards};
}

function displayDate(value: string): string {
  if (!value || value.startsWith('0001-01-01')) return '—';
  return value;
}

function SupervisorCard({card}: {card: unknown}) {
  const t = useTranslations('Supervisor');
  const locale = useLocale();
  const record = asRecord(card);
  const cardType = record && typeof record.type === 'string' ? record.type : '';
  const label =
    cardType === 'run'
      ? t('cardTypeRun')
      : cardType === 'plan'
        ? t('cardTypePlan')
        : cardType === 'approval'
          ? t('cardTypeApproval')
          : cardType === 'report'
            ? t('cardTypeReport')
            : t('cardTypeGeneric');
  const runId =
    record && typeof record.run_id === 'string' && record.run_id.trim() !== '' ? record.run_id.trim() : '';
  const approvalId =
    record && typeof record.approval_id === 'string' && record.approval_id.trim() !== ''
      ? record.approval_id.trim()
      : '';
  let text = '';
  if (record && typeof record.text === 'string') text = record.text;
  else if (record && typeof record.summary === 'string') text = record.summary;

  let extra = '';
  let hasUnhandledFields = false;
  if (record) {
    const rest: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(record)) {
      if (key === 'type' || key === 'text' || key === 'summary') continue;
      rest[key] = value;
      if (key !== 'run_id' && key !== 'approval_id') hasUnhandledFields = true;
    }
    if (Object.keys(rest).length > 0) {
      extra = prettyJSON(rest);
    }
  } else if (typeof card === 'string') {
    extra = card;
  } else if (card !== null && card !== undefined) {
    extra = prettyJSON(card);
  }
  const showDetails = extra !== '' && (text === '' || hasUnhandledFields);

  return (
    <div
      style={{
        marginTop: 8,
        border: '1px solid #2a3755',
        borderRadius: 6,
        padding: 8,
        background: '#0b1222',
      }}
    >
      <div style={{fontSize: 12, color: '#8fa2c8'}}>
        {label}
        {cardType && cardType !== '' ? ` · ${cardType}` : ''}
      </div>
      {text !== '' && (
        <div style={{whiteSpace: 'pre-wrap', wordBreak: 'break-word', marginTop: 4}}>{text}</div>
      )}
      <div style={{display: 'flex', flexWrap: 'wrap', gap: 12, marginTop: 4}}>
        {runId !== '' && (
          <a href={`/${locale}/runs?id=${encodeURIComponent(runId)}`} style={{color: '#9cc2ff'}}>
            {t('openRun')}: {runId}
          </a>
        )}
        {(approvalId !== '' || cardType === 'approval') && (
          <a href={`/${locale}/approvals`} style={{color: '#9cc2ff'}}>
            {t('openApprovals')}
          </a>
        )}
      </div>
      {showDetails && (
        <details style={{marginTop: 4}}>
          <summary style={{fontSize: 12, color: '#8fa2c8'}}>{t('cardDetails')}</summary>
          <pre
            style={{
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
              margin: '4px 0 0',
              padding: 8,
              background: '#0b1020',
              border: '1px solid #1c2944',
              borderRadius: 6,
              fontSize: 12,
            }}
          >
            {extra}
          </pre>
        </details>
      )}
    </div>
  );
}

export default function SupervisorChat({engagementId}: SupervisorChatProps) {
  const t = useTranslations('Supervisor');
  const tRuns = useTranslations('Runs');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [thread, setThread] = useState<SupervisorThread | null>(null);
  const [messages, setMessages] = useState<SupervisorMessage[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [liveError, setLiveError] = useState('');
  const [sendError, setSendError] = useState('');
  const [sending, setSending] = useState(false);
  const [input, setInput] = useState('');
  const [reloadKey, setReloadKey] = useState(0);
  const listRef = useRef<HTMLDivElement | null>(null);

  const statusLabels: Record<string, string> = {
    queued: tRuns('statusQueued'),
    running: tRuns('statusRunning'),
    pausing: tRuns('statusPausing'),
    paused: tRuns('statusPaused'),
    stopping: tRuns('statusStopping'),
    stopped: tRuns('statusStopped'),
    completed: tRuns('statusCompleted'),
    failed: tRuns('statusFailed'),
  };
  const statusText = (status: string) => statusLabels[status] ?? status;

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setThread(null);
      setMessages([]);
      setRuns([]);
      setLoading(false);
      setError('');
      setLiveError('');
      return;
    }
    let cancelled = false;
    async function init() {
      setLoading(true);
      setError('');
      setLiveError('');
      setSendError('');
      setThread(null);
      setMessages([]);
      setRuns([]);
      try {
        const threadsBody = await apiFetch<ListResponse<SupervisorThread>>(
          apiPaths.engagementThreads(engagementId),
        );
        if (cancelled) return;
        const existing = threadsBody.data ?? [];
        let current: SupervisorThread | undefined = existing[0];
        if (!current) {
          current = await apiFetch<SupervisorThread>(apiPaths.engagementThreads(engagementId), {
            method: 'POST',
            body: JSON.stringify({}),
          });
          if (cancelled) return;
        }
        if (!current) {
          setError(t('threadCreateError'));
          return;
        }
        setThread(current);
        const [messagesBody, runList] = await Promise.all([
          apiFetch<ListResponse<SupervisorMessage>>(apiPaths.supervisorThreadMessages(current.id)),
          listRunsByEngagement(engagementId),
        ]);
        if (cancelled) return;
        setMessages(messagesBody.data ?? []);
        setRuns(runList);
      } catch (err) {
        if (!cancelled) setError((err as Error).message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void init();
    return () => {
      cancelled = true;
    };
  }, [engagementId, token, ready, reloadKey]);

  // Subscribe to supervisor-thread SSE events once a thread exists. Incoming
  // events (operator message, supervisor reply, etc.) trigger a debounced
  // refresh of the conversation and the engagement run list.
  useEffect(() => {
    if (!ready || !token || !thread?.id) return;
    const threadId = thread.id;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const subscription = subscribeSSE(apiPaths.supervisorThreadEvents(threadId), {
      onEvent: () => {
        if (cancelled) return;
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          timer = null;
          void (async () => {
            try {
              const [messagesBody, runList] = await Promise.all([
                apiFetch<ListResponse<SupervisorMessage>>(apiPaths.supervisorThreadMessages(threadId)),
                listRunsByEngagement(engagementId),
              ]);
              if (cancelled) return;
              setMessages(messagesBody.data ?? []);
              setRuns(runList);
              setLiveError('');
            } catch (err) {
              if (!cancelled) setLiveError((err as Error).message);
            }
          })();
        }, 300);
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
  }, [thread?.id, engagementId, token, ready]);

  useEffect(() => {
    const element = listRef.current;
    if (element) {
      element.scrollTop = element.scrollHeight;
    }
  }, [messages.length, thread?.id]);

  async function sendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!thread || sending) return;
    const text = input.trim();
    if (text === '') return;
    setSending(true);
    setSendError('');
    try {
      const response = await apiFetch<PostSupervisorMessageResponse>(
        apiPaths.supervisorThreadMessages(thread.id),
        {
          method: 'POST',
          body: JSON.stringify({content: {text}}),
        },
      );
      if (response?.message) {
        const nextMessage = response.message;
        setMessages((current) =>
          current.some((message) => message.id === nextMessage.id)
            ? current
            : [...current, nextMessage],
        );
      }
      setInput('');
    } catch (err) {
      setSendError((err as Error).message);
    } finally {
      setSending(false);
    }
  }

  return (
    <section style={{marginTop: 24}}>
      <h2>{t('title')}</h2>
      {ready && !token && <p>{t('tokenRequired')}</p>}
      {loading && <p>{t('loading')}</p>}
      {error && (
        <div>
          <p role="alert" style={{color: '#ff9c9c'}}>
            {error}
          </p>
          <button type="button" onClick={() => setReloadKey((value) => value + 1)}>
            {t('retry')}
          </button>
        </div>
      )}

      {thread && !error && !loading && (
        <div>
          {liveError && (
            <p style={{color: '#e3b98f', fontSize: 13}}>
              {t('liveErrorPrefix')}: {liveError}
            </p>
          )}

          <div
            ref={listRef}
            style={{
              maxHeight: 380,
              overflowY: 'auto',
              display: 'grid',
              gap: 8,
              padding: 8,
              border: '1px solid #22304d',
              borderRadius: 8,
              background: '#0a0f1d',
            }}
          >
            {messages.length === 0 ? (
              <p style={{margin: 0}}>{t('noMessages')}</p>
            ) : (
              messages.map((message) => {
                const content = parseContent(message.content_json);
                const roleLabel =
                  message.role === 'operator'
                    ? t('roleOperator')
                    : message.role === 'supervisor'
                      ? t('roleSupervisor')
                      : message.role === 'system'
                        ? t('roleSystem')
                        : message.role;
                const isOperator = message.role === 'operator';
                return (
                  <article
                    key={message.id}
                    style={{
                      border: '1px solid #2a3755',
                      borderRadius: 8,
                      padding: 10,
                      background: isOperator ? '#101b33' : '#0e1526',
                    }}
                  >
                    <div style={{display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap'}}>
                      <strong>{roleLabel}</strong>
                      <span style={{fontSize: 12, color: '#8fa2c8'}}>{displayDate(message.created_at)}</span>
                    </div>
                    {content.text !== '' && (
                      <div style={{whiteSpace: 'pre-wrap', wordBreak: 'break-word', marginTop: 4}}>
                        {content.text}
                      </div>
                    )}
                    {content.cards.map((card, index) => (
                      <SupervisorCard key={`${message.id}-card-${index}`} card={card} />
                    ))}
                    {content.text === '' && content.cards.length === 0 && (
                      <div style={{color: '#8fa2c8', marginTop: 4}}>—</div>
                    )}
                  </article>
                );
              })
            )}
          </div>

          {sendError && (
            <p role="alert" style={{color: '#ff9c9c'}}>
              {sendError}
            </p>
          )}
          <form onSubmit={sendMessage} style={{display: 'flex', gap: 8, alignItems: 'flex-start', marginTop: 12}}>
            <textarea
              value={input}
              onChange={(event) => setInput(event.target.value)}
              placeholder={t('inputPlaceholder')}
              aria-label={t('inputLabel')}
              rows={2}
              disabled={sending}
              style={{flex: 1, minWidth: 200}}
            />
            <button type="submit" disabled={sending || input.trim() === ''}>
              {sending ? t('sending') : t('send')}
            </button>
          </form>

          <div style={{marginTop: 16}}>
            <h3>{t('runsTitle')}</h3>
            {runs.length === 0 ? (
              <p>{t('runsEmpty')}</p>
            ) : (
              <ul style={{listStyle: 'none', padding: 0, margin: 0, display: 'grid', gap: 6}}>
                {runs.map((run) => (
                  <li key={run.id} style={{display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center'}}>
                    <span
                      style={{
                        display: 'inline-block',
                        padding: '1px 6px',
                        borderRadius: 999,
                        border: '1px solid #3a4560',
                        fontSize: 12,
                      }}
                    >
                      {statusText(run.status)}
                    </span>
                    <span style={{wordBreak: 'break-word'}}>{run.goal || '—'}</span>
                    <a
                      href={`/${locale}/runs?id=${encodeURIComponent(run.id)}`}
                      style={{color: '#9cc2ff', fontSize: 13}}
                    >
                      {t('openRun')}: {run.id}
                    </a>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

'use client';

import {useEffect, useRef, useState} from 'react';
import type {FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  apiPaths,
  createEngagementThread,
  getEngagementAssistantThread,
  listApprovals,
  listAssistantMessages,
  listRunsByEngagement,
  listSupervisorMessages,
  listSupervisorThreads,
  postSupervisorMessage,
} from '@/lib/api';
import {parseAssistantContent} from '@/lib/assistantUi.mjs';
import ApprovalList from '@/components/ApprovalList';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage, isRunInFlight} from '@/lib/run';
import {debounceSignal, shouldPollMessages} from '@/lib/liveRefetch.mjs';
import {subscribeSSE} from '@/lib/sse';
import {closeSSESubscription} from '@/lib/campaign.mjs';
import {parseStreamProgress, formatToolName, streamPhaseKey} from '@/lib/assistantStream.mjs';
import type {StreamProgress} from '@/lib/assistantStream.mjs';
import {useToken} from '@/lib/token';
import type {Approval, Run, SupervisorMessage, SupervisorThread} from '@/lib/types';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorState,
  Skeleton,
  Textarea,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import MessageFeedback from '@/components/MessageFeedback';
import SafeMarkdown from '@/components/SafeMarkdown';

type SupervisorChatProps = {
  engagementId: string;
};

type ParsedContent = {
  text: string;
  cards: unknown[];
  reasoning?: string;
};

type LiveState = 'idle' | 'live' | 'reconnecting';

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

// coerceJSON parses a string that is wrapped JSON (an object/array) and returns
// the decoded value; otherwise it returns the original string. Supervisor
// replies are sometimes stored double-encoded (a JSON string whose value is
// itself a JSON object), so parseContent unwraps a few levels before rendering.
function coerceJSON(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return value;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

function parseContent(value: unknown): ParsedContent {
  let current = coerceJSON(value);
  // Unwrap double/triple-encoded payloads: a string that decodes to an object
  // with a text field, or an object whose text field is itself encoded JSON.
  for (let depth = 0; depth < 4; depth += 1) {
    if (typeof current === 'string') {
      const next = coerceJSON(current);
      if (next === current) break;
      current = next;
      continue;
    }
    const record = asRecord(current);
    if (record && typeof record.text === 'string') {
      const inner = record.text.trim();
      if (inner.startsWith('{') || inner.startsWith('[')) {
        const next = coerceJSON(record.text);
        const nextRecord = asRecord(next);
        if (nextRecord && typeof nextRecord.text === 'string') {
          current = next;
          continue;
        }
      }
    }
    break;
  }

  if (typeof current === 'string') {
    return {text: current, cards: []};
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
  const reasoning = typeof record.reasoning === 'string' ? record.reasoning : '';
  if (text === '' && cards.length === 0) {
    text = prettyJSON(record);
  }
  return {text, cards, reasoning};
}

function SupervisorCard({card, engagementId}: {card: unknown; engagementId: string}) {
  const t = useTranslations('Supervisor');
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
  const reportRunId =
    record && typeof record.report_run_id === 'string' && record.report_run_id.trim() !== ''
      ? record.report_run_id.trim()
      : '';
  const reportProfile =
    record && typeof record.profile === 'string' ? record.profile : '';
  const reportLanguage =
    record && typeof record.language === 'string' ? record.language : '';
  const reportStatus =
    record && typeof record.status === 'string' ? record.status : '';
  let text = '';
  if (record && typeof record.text === 'string') text = record.text;
  else if (record && typeof record.summary === 'string') text = record.summary;

  // Any unrecognized card fields stay behind a closed-by-default "Details"
  // disclosure — never rendered inline — so the chat shows a clean summary,
  // not raw JSON, while the structured payload remains reachable on demand.
  let extra = '';
  let hasUnhandledFields = false;
  if (record) {
    const rest: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(record)) {
      if (key === 'type' || key === 'text' || key === 'summary') continue;
      rest[key] = value;
      const recognizedReportField =
        cardType === 'report' &&
        (key === 'report_run_id' ||
          key === 'profile' ||
          key === 'language' ||
          key === 'status' ||
          key === 'link');
      if (
        key !== 'run_id' &&
        key !== 'approval_id' &&
        key !== 'report_run_id' &&
        !recognizedReportField
      ) {
        hasUnhandledFields = true;
      }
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
    <div className="mt-2 rounded-none border border-border bg-surface p-3">
      <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
        <Badge tone={cardType === 'approval' ? 'warning' : 'info'}>{label}</Badge>
      </div>
      {text !== '' ? (
        <div className="mt-2 whitespace-pre-wrap break-words text-sm text-text">{text}</div>
      ) : null}
      {cardType === 'report' ? (
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          {reportProfile ? <Badge tone="info">{reportProfile}</Badge> : null}
          {reportLanguage ? <Badge tone="neutral">{reportLanguage}</Badge> : null}
          {reportStatus ? <Badge tone="success">{reportStatus}</Badge> : null}
        </div>
      ) : null}
      <div className="mt-2 flex flex-wrap items-center gap-3 text-sm">
        {reportRunId !== '' ? (
          <Link
            href={{
              pathname: '/reports',
              query: {engagement_id: engagementId, report_run_id: reportRunId},
            }}
            className="break-all font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t('openReport')}
          </Link>
        ) : null}
        {runId !== '' ? (
          <Link
            href={{pathname: '/runs', query: {engagement_id: engagementId, id: runId}}}
            className="break-all font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t('openRun')}: {runId}
          </Link>
        ) : null}
        {approvalId !== '' || cardType === 'approval' ? (
          <Link
            href="/approvals"
            className="font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t('openApprovals')}
          </Link>
        ) : null}
      </div>
      {showDetails ? (
        <details className="mt-2">
          <summary className="cursor-pointer text-xs font-medium text-muted hover:text-text">
            {t('cardDetails')}
          </summary>
          <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-border bg-surface-2 p-2 font-mono text-xs text-text">
            {extra}
          </pre>
        </details>
      ) : null}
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
  // Pending approvals for this engagement, surfaced as Approve/Reject cards in
  // the chat so a paused run can be decided here without leaving for /approvals.
  const [pendingApprovals, setPendingApprovals] = useState<Approval[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [liveError, setLiveError] = useState('');
  const [liveState, setLiveState] = useState<LiveState>('idle');
  const [sendError, setSendError] = useState('');
  const [sending, setSending] = useState(false);
  const [awaitingReply, setAwaitingReply] = useState(false);
  const [replyTimedOut, setReplyTimedOut] = useState(false);
  const [streaming, setStreaming] = useState<StreamProgress | null>(null);
  const [input, setInput] = useState('');
  const [reloadKey, setReloadKey] = useState(0);
  // The global "Pwnix AI" assistant conversation that created this engagement,
  // surfaced read-only so Supervisor Chat is not empty when the engagement was
  // spun up from the assistant (whose messages live in a separate thread).
  const [originThread, setOriginThread] = useState<{
    title: string;
    messages: {id: string; role: string; text: string}[];
  } | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  // Standard chat scroll: only stick to the bottom when the operator is already
  // there; keep their position when they have scrolled up to read history.
  const atBottomRef = useRef(true);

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
  const statusText = (status: string) => statusLabels[status] ?? humanizeEnum(status);

  // Load the assistant conversation that created this engagement (if any) once,
  // read-only. null means the engagement was not created from an assistant
  // thread; any error leaves the panel absent rather than blocking the chat.
  useEffect(() => {
    if (!ready || !token) {
      setOriginThread(null);
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const bound = await getEngagementAssistantThread(engagementId);
        if (cancelled || !bound) {
          if (!cancelled) setOriginThread(null);
          return;
        }
        const msgs = await listAssistantMessages(bound.thread_id, {limit: 100});
        if (cancelled) return;
        const transcript = msgs
          .slice()
          .sort((a, b) => a.created_at.localeCompare(b.created_at))
          .map((m) => ({
            id: m.id,
            role: m.role,
            text: parseAssistantContent(m.content_json).text,
          }))
          .filter((m) => m.text.trim() !== '');
        setOriginThread({title: bound.title, messages: transcript});
      } catch {
        if (!cancelled) setOriginThread(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [engagementId, ready, token, reloadKey]);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setThread(null);
      setMessages([]);
      setRuns([]);
      setLoading(false);
      setError('');
      setLiveError('');
      setLiveState('idle');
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
      setLiveState('idle');
      setAwaitingReply(false);
      setReplyTimedOut(false);
      try {
        const existing = await listSupervisorThreads(engagementId);
        if (cancelled) return;
        let current: SupervisorThread | undefined = existing[0];
        if (!current) {
          current = await createEngagementThread(engagementId);
          if (cancelled) return;
        }
        if (!current) {
          setError(t('threadCreateError'));
          return;
        }
        setThread(current);
        const [messageList, runList, approvalList] = await Promise.all([
          listSupervisorMessages(current.id),
          listRunsByEngagement(engagementId),
          listApprovals('pending', {engagementId}).catch(() => [] as Approval[]),
        ]);
        if (cancelled) return;
        setMessages(messageList);
        setRuns(runList);
        setPendingApprovals(approvalList);
        // Restore the responding indicator if a reply was still in flight when
        // the page reloaded (newest message is a recent operator message).
        const last = messageList[messageList.length - 1];
        if (last && last.role === 'operator' && !last.id.startsWith('pending-')) {
          if (Date.now() - Date.parse(last.created_at) < 120000) setAwaitingReply(true);
          else setReplyTimedOut(true);
        }
      } catch (err) {
        if (!cancelled) setError(errorMessage(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void init();
    return () => {
      cancelled = true;
    };
  }, [engagementId, token, ready, reloadKey, t]);

  // Realtime = signal, not state: both thread SSE streams only trigger a
  // debounced REST refetch. The events stream carries operator/supervisor
  // messages; the token stream covers what emits no thread event (a failed turn,
  // or a tool call that started a run or requested an approval mid-turn).
  useEffect(() => {
    if (!ready || !token || !thread?.id) return;
    const threadId = thread.id;
    let cancelled = false;
    let streamPhase = '';
    setStreaming(null);
    const refetch = debounceSignal(() => {
      void (async () => {
        try {
          const [messageList, runList, approvalList] = await Promise.all([
            listSupervisorMessages(threadId),
            listRunsByEngagement(engagementId),
            listApprovals('pending', {engagementId}).catch(() => [] as Approval[]),
          ]);
          if (cancelled) return;
          setMessages(messageList);
          setRuns(runList);
          setPendingApprovals(approvalList);
          setLiveError('');
        } catch (err) {
          if (!cancelled) setLiveError(errorMessage(err));
        }
      })();
    }, 300);
    const events = subscribeSSE(apiPaths.supervisorThreadEvents(threadId), {
      onOpen: () => {
        if (cancelled) return;
        setLiveState('live');
        setLiveError('');
        refetch.trigger();
      },
      onReconnect: () => {
        if (!cancelled) setLiveState('reconnecting');
      },
      onEvent: () => {
        if (!cancelled) refetch.trigger();
      },
      onError: (err) => {
        if (!cancelled) {
          setLiveError(err.message);
          setLiveState('reconnecting');
        }
      },
    });
    // Progressive token stream for the current turn's answer + thinking.
    const stream = subscribeSSE(apiPaths.supervisorThreadStream(threadId), {
      onEvent: (data) => {
        if (cancelled) return;
        const progress = parseStreamProgress(data);
        if (!progress) return;
        if (progress.status === 'streaming') setAwaitingReply(true);
        setStreaming(progress);
        const phase = streamPhaseKey(progress);
        if (phase !== streamPhase) {
          streamPhase = phase;
          refetch.trigger();
        }
      },
    });
    return () => {
      cancelled = true;
      refetch.cancel();
      closeSSESubscription(events);
      closeSSESubscription(stream);
    };
  }, [thread?.id, engagementId, token, ready]);

  // Polling is a fallback only. Messages are polled while the events stream is
  // down or a reply is pending. Run status and approval requests carry no thread_id, so the thread
  // streams never announce them: runs and approvals are also polled while a run
  // is in flight.
  // ponytail: drop the run poll once the thread events stream includes run events.
  // The worker DOES emit a supervisor_reply thread event on turn completion
  // (engine/jobs.go -> api/events.go), so the SSE refetch should cover it. In
  // practice the terminal frame sometimes never reaches the client on a "live"
  // stream (hypothesis: next-dev SSE proxy buffering; likely dev-only, since the
  // production static export is served same-origin by rtd with no proxy). The
  // awaitingReply poll is the robust fallback; drop it once that delivery gap is
  // confirmed fixed.
  const disconnected = liveState === 'reconnecting';
  const pollMessages = shouldPollMessages(disconnected, awaitingReply);
  const runInFlight = runs.some(isRunInFlight);
  useEffect(() => {
    if (!ready || !token || !thread?.id || (!pollMessages && !runInFlight)) return;
    const threadId = thread.id;
    let cancelled = false;
    const timer = setInterval(() => {
      void (async () => {
        try {
          const [messageList, runList, approvalList] = await Promise.all([
            pollMessages ? listSupervisorMessages(threadId) : null,
            listRunsByEngagement(engagementId),
            listApprovals('pending', {engagementId}).catch(() => [] as Approval[]),
          ]);
          if (cancelled) return;
          if (messageList) setMessages(messageList);
          setRuns(runList);
          setPendingApprovals(approvalList);
        } catch {
          // SSE stays the primary channel; ignore transient poll errors.
        }
      })();
    }, 5000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [pollMessages, runInFlight, ready, token, thread?.id, engagementId]);

  // Jump to the bottom when the conversation switches.
  useEffect(() => {
    const element = listRef.current;
    if (element) {
      element.scrollTop = element.scrollHeight;
    }
    atBottomRef.current = true;
  }, [thread?.id]);

  // New content (a message or a streaming token) only pulls the view down when
  // the operator is already at the bottom.
  useEffect(() => {
    if (!atBottomRef.current) return;
    const element = listRef.current;
    if (element) {
      element.scrollTop = element.scrollHeight;
    }
  }, [messages.length, streaming?.answer, streaming?.thinking, streaming?.toolActivity.length, awaitingReply]);

  // Clear the "responding" indicator and the retry prompt once a
  // supervisor/system reply lands.
  useEffect(() => {
    const last = messages[messages.length - 1];
    if (
      last &&
      (last.role === 'supervisor' || last.role === 'system') &&
      !last.id.startsWith('pending-')
    ) {
      setAwaitingReply(false);
      setReplyTimedOut(false);
    }
  }, [messages, awaitingReply]);

  // Offer a resend after 90s without progress: every stream frame restarts the
  // clock. A queued job or a long silent tool call can still trip it, so the
  // notice says a resend queues another request.
  useEffect(() => {
    if (!awaitingReply) return;
    setReplyTimedOut(false);
    const timer = setTimeout(() => {
      setAwaitingReply(false);
      setReplyTimedOut(true);
    }, 90000);
    return () => clearTimeout(timer);
  }, [awaitingReply, thread?.id, streaming?.version]);

  function resendLast() {
    const last = [...messages].reverse().find((message) => message.role === 'operator');
    if (last) void submit(parseContent(last.content_json).text);
  }

  function sendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = input.trim();
    if (text !== '') void submit(text);
  }

  async function submit(text: string) {
    if (!thread || sending || text === '') return;

    const tempId = `pending-${Date.now()}`;
    const optimistic: SupervisorMessage = {
      id: tempId,
      thread_id: thread.id,
      role: 'operator',
      content_json: {text},
      agent_run_id: '',
      usage_record_id: '',
      created_at: new Date().toISOString(),
    };
    setSending(true);
    setStreaming(null);
    setSendError('');
    setReplyTimedOut(false);
    setInput((current) => (current.trim() === text ? '' : current));
    setMessages((current) => [...current, optimistic]);
    try {
      const response = await postSupervisorMessage(thread.id, {text});
      setMessages((current) => {
        const withoutTemp = current.filter((message) => message.id !== tempId);
        if (response?.message) {
          const next = response.message;
          return withoutTemp.some((message) => message.id === next.id)
            ? withoutTemp
            : [...withoutTemp, next];
        }
        return withoutTemp;
      });
      // The supervisor reply is generated asynchronously; show a "responding"
      // indicator until it arrives over SSE.
      setAwaitingReply(true);
    } catch (err) {
      setMessages((current) => current.filter((message) => message.id !== tempId));
      setInput((current) => current || text);
      setSendError(errorMessage(err));
    } finally {
      setSending(false);
    }
  }

  if (!ready || (loading && !thread)) {
    return (
      <Card aria-busy="true">
        <CardHeader>
          <CardTitle>{t('title')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-16" />
          <Skeleton className="h-16" />
          <Skeleton className="h-12" />
        </CardContent>
      </Card>
    );
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  if (error && !thread) {
    return (
      <ErrorState
        title={t('errorTitle')}
        message={error}
        onRetry={() => setReloadKey((value) => value + 1)}
        retryLabel={t('retry')}
      />
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="space-y-1">
            <CardTitle>{t('title')}</CardTitle>
            <p className="text-xs text-muted">{t('subtitle')}</p>
          </div>
          {thread ? (
            <div aria-live="polite">
              {liveState === 'live' ? (
                <Badge tone="success">{t('liveConnected')}</Badge>
              ) : liveState === 'reconnecting' ? (
                <Badge tone="warning">{t('liveReconnecting')}</Badge>
              ) : null}
            </div>
          ) : null}
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {originThread && originThread.messages.length > 0 ? (
          <details className="rounded-none border border-border bg-surface p-3">
            <summary className="cursor-pointer text-sm font-semibold text-text">
              {t('originConversationTitle')}
            </summary>
            <p className="mt-1 text-xs text-muted">{t('originConversationHint')}</p>
            <div className="mt-2 space-y-2">
              {originThread.messages.map((m) => (
                <div key={m.id} className="rounded-none border border-border/60 bg-bg p-2">
                  <Badge tone={m.role === 'operator' ? 'info' : 'neutral'}>
                    {m.role === 'operator'
                      ? t('originRoleOperator')
                      : t('originRoleAssistant')}
                  </Badge>
                  <SafeMarkdown markdown={m.text} headingBase={4} className="mt-1 text-sm" />
                </div>
              ))}
            </div>
          </details>
        ) : null}

        {error ? (
          <ErrorState
            title={t('errorTitle')}
            message={error}
            onRetry={() => setReloadKey((value) => value + 1)}
            retryLabel={t('retry')}
          />
        ) : null}

        {thread && !error ? (
          <>
            {liveError ? (
              <p role="status" className="text-xs text-warning">
                {t('liveErrorPrefix')}: {liveError}
              </p>
            ) : null}

            {pendingApprovals.length > 0 ? (
              <section
                aria-label={t('pendingApprovalsLabel')}
                className="space-y-2 rounded-none border border-warning/40 bg-warning/10 p-3"
              >
                <h3 className="text-sm font-semibold text-text">
                  {t('pendingApprovalsTitle', {count: pendingApprovals.length})}
                </h3>
                <ApprovalList
                  approvals={pendingApprovals}
                  showRunLink
                  onDecided={async () => {
                    // After an approve/reject, the run resumes on its own; refresh
                    // the pending list and runs so the card clears and status updates.
                    try {
                      const [approvalList, runList] = await Promise.all([
                        listApprovals('pending', {engagementId}).catch(
                          () => [] as Approval[],
                        ),
                        listRunsByEngagement(engagementId).catch(() => runs),
                      ]);
                      setPendingApprovals(approvalList);
                      setRuns(runList);
                    } catch {
                      // Best-effort refresh; SSE will reconcile.
                    }
                  }}
                />
              </section>
            ) : null}

            <div
              ref={listRef}
              onScroll={(event) => {
                const el = event.currentTarget;
                atBottomRef.current =
                  el.scrollHeight - el.scrollTop - el.clientHeight <= 80;
              }}
              role="log"
              aria-label={t('messageListLabel')}
              aria-live="polite"
              className="flex max-h-[28rem] flex-col gap-2 overflow-y-auto rounded-none border border-border bg-surface-2/40 p-3"
            >
              {messages.length === 0 ? (
                <p className="m-0 text-sm text-muted">{t('noMessages')}</p>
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
                          : humanizeEnum(message.role);
                  const isOperator = message.role === 'operator';
                  const isPending = message.id.startsWith('pending-');
                  return (
                    <article
                      key={message.id}
                      aria-busy={isPending || undefined}
                      className={[
                        'rounded-none border p-3',
                        isOperator
                          ? 'border-primary/30 bg-primary/10'
                          : 'border-border bg-surface',
                        isPending ? 'opacity-70' : '',
                      ].join(' ')}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <strong className="text-sm text-text">{roleLabel}</strong>
                          {isPending ? <Badge tone="neutral">{t('pending')}</Badge> : null}
                        </div>
                        <span className="text-xs text-muted">
                          {formatDateTimeLocal(message.created_at, locale)}
                        </span>
                      </div>
                      {content.text !== '' ? (
                        <SafeMarkdown
                          markdown={content.text}
                          headingBase={4}
                          className="mt-1.5 text-sm"
                        />
                      ) : null}
                      {content.cards.map((card, index) => (
                        <SupervisorCard
                          key={`${message.id}-card-${index}`}
                          card={card}
                          engagementId={engagementId}
                        />
                      ))}
                      {content.text === '' && content.cards.length === 0 ? (
                        <div className="mt-1.5 text-sm text-muted">—</div>
                      ) : null}
                      {message.role === 'supervisor' && !isPending ? (
                        <div className="mt-1.5 -ml-1">
                          <MessageFeedback
                            kind="supervisor"
                            threadId={message.thread_id}
                            messageId={message.id}
                            rating={message.feedback_rating}
                          />
                        </div>
                      ) : null}
                    </article>
                  );
                })
              )}
            </div>

            {awaitingReply ? (
              streaming &&
              (streaming.answer !== '' ||
                streaming.toolActivity.length > 0) ? (
                <div
                  role="status"
                  aria-live="polite"
                  className="rounded-none border border-border bg-surface p-3 text-sm"
                >
                  <span className="sr-only">{t('responding')}</span>
                  {streaming.toolActivity.length > 0 ? (
                    <div className="mb-2 flex flex-wrap items-center gap-1">
                      <span className="text-xs font-medium text-muted">
                        {t('toolActivityLabel')}
                      </span>
                      {streaming.toolActivity.map((name, idx) => (
                        <span
                          key={`${name}-${idx}`}
                          className="inline-flex items-center gap-1 rounded-none border border-border bg-surface-2/60 px-1.5 py-0.5 text-xs text-muted"
                        >
                          {idx === streaming.toolActivity.length - 1 &&
                          streaming.status === 'streaming' ? (
                            <span
                              aria-hidden="true"
                              className="size-1.5 animate-pulse rounded-none bg-primary"
                            />
                          ) : null}
                          {formatToolName(name)}
                        </span>
                      ))}
                    </div>
                  ) : null}
                  {streaming.answer !== '' ? (
                    <SafeMarkdown markdown={streaming.answer} headingBase={4} className="text-sm" />
                  ) : (
                    <span aria-hidden="true" className="inline-flex items-center gap-1">
                      {[0, 150, 300].map((delay) => (
                        <span
                          key={delay}
                          className="size-1.5 animate-bounce rounded-none bg-muted"
                          style={{animationDelay: `${delay}ms`}}
                        />
                      ))}
                    </span>
                  )}
                </div>
              ) : (
                <p
                  role="status"
                  className="m-0 inline-flex items-center gap-2 rounded-none border border-border bg-surface px-3 py-2 text-sm text-muted"
                >
                  <span className="sr-only">{t('responding')}</span>
                  <span aria-hidden="true" className="inline-flex items-center gap-1">
                    {[0, 150, 300].map((delay) => (
                      <span
                        key={delay}
                        className="size-1.5 animate-bounce rounded-none bg-muted"
                        style={{animationDelay: `${delay}ms`}}
                      />
                    ))}
                  </span>
                </p>
              )
            ) : null}

            {replyTimedOut ? (
              <div
                role="status"
                className="flex flex-wrap items-center justify-between gap-2 rounded-none border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-text"
              >
                <span>{t('responseTimeout')}</span>
                <Button type="button" variant="secondary" size="sm" onClick={resendLast} disabled={sending}>
                  {t('resend')}
                </Button>
              </div>
            ) : null}

            {sendError ? (
              <div
                role="alert"
                className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
              >
                <span className="font-medium">{t('sendError')}: </span>
                <span className="break-words">{sendError}</span>
              </div>
            ) : null}

            <form onSubmit={sendMessage} className="space-y-1.5">
              <label htmlFor={`supervisor-input-${engagementId}`} className="sr-only">
                {t('inputLabel')}
              </label>
              <Textarea
                id={`supervisor-input-${engagementId}`}
                value={input}
                onChange={(event) => setInput(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) {
                    event.preventDefault();
                    event.currentTarget.form?.requestSubmit();
                  }
                }}
                placeholder={t('inputPlaceholder')}
                rows={3}
                disabled={sending}
                className="min-h-20"
              />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs text-muted">{t('inputHint')}</p>
                <Button type="submit" loading={sending} disabled={input.trim() === ''}>
                  {sending ? t('sending') : t('send')}
                </Button>
              </div>
            </form>

            <div className="border-t border-border pt-4">
              <h3 className="text-sm font-semibold text-text">{t('runsTitle')}</h3>
              {runs.length === 0 ? (
                <p className="mt-2 text-sm text-muted">{t('runsEmpty')}</p>
              ) : (
                <ul className="mt-2 grid gap-2">
                  {runs.map((run) => (
                    <li
                      key={run.id}
                      className="flex flex-wrap items-center gap-2 rounded-none border border-border bg-surface-2/40 px-3 py-2 text-sm"
                    >
                      <Badge tone={statusTone(run.status)}>{statusText(run.status)}</Badge>
                      <span className="min-w-0 flex-1 break-words text-text">{run.goal || '—'}</span>
                      <Link
                        href={{pathname: '/runs', query: {engagement_id: engagementId, id: run.id}}}
                        className="break-all text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        {t('openRun')}: {run.id}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

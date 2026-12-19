'use client';

import {useEffect, useMemo, useRef, useState} from 'react';
import type {FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {
  apiFetch,
  apiPaths,
  createAssistantThread,
  getAssistantThread,
  listAssistantActions,
  listAssistantMessages,
  postAssistantMessage,
} from '@/lib/api';
import {
  assistantContextLabelKey,
  detectAssistantContext,
} from '@/lib/assistantContext.mjs';
import {
  optimisticAssistantMessage,
  orderAssistantActions,
  parseAssistantContent,
  parseAssistantEventKind,
  isAssistantEventKind,
  assistantPendingCount,
  assistantTextLength,
  isActiveAssistantThread,
  isCurrentAssistantRequest,
} from '@/lib/assistantUi.mjs';
import {formatDateTimeLocal, humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {subscribeSSE} from '@/lib/sse';
import {bootstrapToken, useToken} from '@/lib/token';
import type {
  AssistantMessage,
  AssistantThread,
  AssistantAction,
  ListResponse,
} from '@/lib/types';
import AssistantActionCard from '@/components/AssistantActionCard';
import SafeMarkdown from '@/components/SafeMarkdown';
import {Badge, Button, Skeleton, Textarea} from '@/components/ui';

type LiveState = 'idle' | 'live' | 'reconnecting';

const THREAD_STORAGE_KEY = 'rt.assistant.threadId';
const MAX_MESSAGE_LENGTH = 8000;

function readStoredThreadId(): string {
  if (typeof window === 'undefined') return '';
  try {
    return window.localStorage.getItem(THREAD_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

function writeStoredThreadId(threadId: string | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (threadId) window.localStorage.setItem(THREAD_STORAGE_KEY, threadId);
    else window.localStorage.removeItem(THREAD_STORAGE_KEY);
  } catch {
    // localStorage may be unavailable (private mode); selection still works.
  }
}

function threadTitle(thread: AssistantThread): string {
  const title = typeof thread.title === 'string' ? thread.title.trim() : '';
  return title || thread.id;
}

async function fetchAssistantThreads(): Promise<AssistantThread[]> {
  const body = await apiFetch<ListResponse<AssistantThread>>(
    apiPaths.assistantThreads({limit:30}),
  );
  return Array.isArray(body?.data) ? body.data : [];
}

export default function GlobalAssistant() {
  const t = useTranslations('Assistant');
  const locale = useLocale();
  const pathname = usePathname() ?? '/';
  const {token, ready} = useToken();

  const [open, setOpen] = useState(false);
  const [threads, setThreads] = useState<AssistantThread[]>([]);
  const [activeThread, setActiveThread] = useState<AssistantThread | null>(null);
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [actions, setActions] = useState<AssistantAction[]>([]);
  const [loadingThreads, setLoadingThreads] = useState(false);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [error, setError] = useState('');
  const [sendError, setSendError] = useState('');
  const [sending, setSending] = useState(false);
  const [input, setInput] = useState('');
  const [liveState, setLiveState] = useState<LiveState>('idle');
  const [liveError, setLiveError] = useState('');
  const [reloadKey, setReloadKey] = useState(0);
  const [context, setContext] = useState(() =>
    detectAssistantContext({pathname, search: '', locale}),
  );

  const launcherRef = useRef<HTMLButtonElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  const threadsLoadedRef = useRef(false);
  const conversationRequestRef = useRef(0);
  const activeThreadIdRef = useRef(activeThread?.id ?? '');
  activeThreadIdRef.current = activeThread?.id ?? '';

  const orderedActions = useMemo(() => orderAssistantActions(actions), [actions]);
  const pendingCount = useMemo(() => assistantPendingCount(actions), [actions]);
  const contextLabelKey = assistantContextLabelKey(context.pageKey);
  const contextText = contextLabelKey
    ? t(contextLabelKey)
    : context.pagePath || context.pageKey || t('contextLabel');

  function updateContext(): ReturnType<typeof detectAssistantContext> {
    const search = typeof window === 'undefined' ? '' : window.location.search;
    const currentPath =
      typeof window !== 'undefined' && window.location.pathname
        ? window.location.pathname
        : pathname;
    const detected = detectAssistantContext({pathname: currentPath, search, locale});
    setContext(detected);
    return detected;
  }

  function closePanel() {
    setOpen(false);
    window.setTimeout(() => launcherRef.current?.focus(), 0);
  }

  async function loadConversation(threadId: string, requestId: number) {
    const [messageList, actionList] = await Promise.all([
      listAssistantMessages(threadId, {limit: 100}),
      listAssistantActions(threadId, {limit: 20}),
    ]);
    if (
      !isCurrentAssistantRequest(
        requestId,
        conversationRequestRef.current,
        threadId,
        activeThreadIdRef.current,
      )
    ) {
      return;
    }
    setMessages(messageList);
    setActions(actionList);
    setLiveError('');
  }

  useEffect(() => {
    if (!open || !ready || !token) return;
    if (threadsLoadedRef.current) return;
    threadsLoadedRef.current = true;
    let cancelled = false;
    setLoadingThreads(true);
    setError('');
    void (async () => {
      try {
        const list = await fetchAssistantThreads();
        if (cancelled) return;
        const storedId = readStoredThreadId();
        let stored = storedId ? list.find((thread) => thread.id === storedId) : undefined;
        let threadList = list;
        if (storedId && !stored) {
          try {
            const fetched = await getAssistantThread(storedId);
            if (cancelled) return;
            if (fetched?.id === storedId) {
              stored = fetched;
              threadList = [fetched, ...list];
            }
          } catch {
            // Stored thread is gone; fall back to the newest thread.
          }
        }
        if (cancelled) return;
        setThreads(threadList);
        const selected = stored ?? threadList[0] ?? null;
        activeThreadIdRef.current = selected?.id ?? '';
        setActiveThread(selected);
        if (selected) writeStoredThreadId(selected.id);
        else {
          setMessages([]);
          setActions([]);
        }
      } catch (err) {
        if (!cancelled) setError(errorMessage(err));
      } finally {
        if (!cancelled) setLoadingThreads(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open, ready, token, reloadKey]);

  useEffect(() => {
    if (!ready || token) return;
    threadsLoadedRef.current = false;
    setThreads([]);
    setActiveThread(null);
    setMessages([]);
    setActions([]);
    setLoadingThreads(false);
    setLoadingMessages(false);
    setError('');
    setSendError('');
    setLiveState('idle');
  }, [ready, token]);

  useEffect(() => {
    const threadId = activeThread?.id ?? '';
    if (!open || !ready || !token || !threadId) {
      conversationRequestRef.current += 1;
      if (!threadId) {
        setMessages([]);
        setActions([]);
        setLoadingMessages(false);
      }
      return;
    }
    const requestId = conversationRequestRef.current + 1;
    conversationRequestRef.current = requestId;
    let cancelled = false;
    setLoadingMessages(true);
    setError('');
    void (async () => {
      try {
        await loadConversation(threadId, requestId);
      } catch (err) {
        if (
          !cancelled &&
          isCurrentAssistantRequest(
            requestId,
            conversationRequestRef.current,
            threadId,
            activeThreadIdRef.current,
          )
        ) {
          setError(errorMessage(err));
        }
      } finally {
        if (
          !cancelled &&
          isCurrentAssistantRequest(
            requestId,
            conversationRequestRef.current,
            threadId,
            activeThreadIdRef.current,
          )
        ) {
          setLoadingMessages(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeThread?.id, open, ready, token, reloadKey]);

  useEffect(() => {
    if (!open) return;
    updateContext();
    const onFocus = () => updateContext();
    const onPopState = () => updateContext();
    window.addEventListener('focus', onFocus);
    window.addEventListener('popstate', onPopState);
    return () => {
      window.removeEventListener('focus', onFocus);
      window.removeEventListener('popstate', onPopState);
    };
  }, [open, pathname, locale]);

  useEffect(() => {
    if (!open || !ready || !token || !activeThread?.id) return;
    const threadId = activeThread.id;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const subscription = subscribeSSE(apiPaths.assistantThreadEvents(threadId), {
      onOpen: () => {
        if (cancelled) return;
        setLiveState('live');
        setLiveError('');
      },
      onReconnect: () => {
        if (!cancelled) setLiveState('reconnecting');
      },
      onEvent: (data) => {
        if (cancelled) return;
        const kind = parseAssistantEventKind(data);
        if (!isAssistantEventKind(kind)) return;
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          timer = null;
          const requestId = conversationRequestRef.current + 1;
          conversationRequestRef.current = requestId;
          void (async () => {
            try {
              const [messageList, actionList, threadList] = await Promise.all([
                listAssistantMessages(threadId, {limit: 100}),
                listAssistantActions(threadId, {limit: 20}),
                fetchAssistantThreads(),
              ]);
              if (
                cancelled ||
                !isCurrentAssistantRequest(
                  requestId,
                  conversationRequestRef.current,
                  threadId,
                  activeThreadIdRef.current,
                )
              ) {
                return;
              }
              setMessages(messageList);
              setActions(actionList);
              setThreads(threadList);
              const refreshed = threadList.find((thread) => thread.id === threadId);
              if (refreshed) {
                activeThreadIdRef.current = refreshed.id;
                setActiveThread(refreshed);
              }
              if (kind === 'assistant_reply' || kind.startsWith('assistant_action')) {
                setSending(false);
              }
              setLiveError('');
            } catch (err) {
              if (!cancelled) setLiveError(errorMessage(err));
            }
          })();
        }, 300);
      },
      onError: (err) => {
        if (cancelled) return;
        setLiveError(err.message);
        setLiveState('reconnecting');
      },
    });
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      subscription.close();
    };
  }, [activeThread?.id, open, ready, token]);

  useEffect(() => {
    if (!sending) return;
    const timer = window.setTimeout(() => {
      setSending(false);
      setLiveError(t('liveOffline'));
    }, 90000);
    return () => window.clearTimeout(timer);
  }, [sending, t]);

  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => textareaRef.current?.focus(), 0);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      event.preventDefault();
      closePanel();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open]);

  useEffect(() => {
    const element = listRef.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [messages.length, orderedActions.length, open]);

  useEffect(() => {
    const element = textareaRef.current;
    if (!element) return;
    element.style.height = 'auto';
    element.style.height = `${Math.min(element.scrollHeight, 144)}px`;
  }, [input, open]);

  function handleNewChat() {
    conversationRequestRef.current += 1;
    activeThreadIdRef.current = '';
    writeStoredThreadId(null);
    setActiveThread(null);
    setMessages([]);
    setActions([]);
    setInput('');
    setSendError('');
    setSending(false);
    setLiveState('idle');
    setLiveError('');
    window.setTimeout(() => textareaRef.current?.focus(), 0);
  }

  function handleThreadChange(threadId: string) {
    if (!threadId) {
      handleNewChat();
      return;
    }
    const selected = threads.find((thread) => thread.id === threadId);
    if (!selected) return;
    conversationRequestRef.current += 1;
    activeThreadIdRef.current = selected.id;
    writeStoredThreadId(selected.id);
    setMessages([]);
    setActions([]);
    setActiveThread(selected);
    setSendError('');
    setSending(false);
  }

  async function refreshAfterAction() {
    const threadId = activeThread?.id;
    if (!threadId) return;
    const requestId = conversationRequestRef.current + 1;
    conversationRequestRef.current = requestId;
    try {
      const [messageList, actionList, threadList] = await Promise.all([
        listAssistantMessages(threadId, {limit: 100}),
        listAssistantActions(threadId, {limit: 20}),
        fetchAssistantThreads(),
      ]);
      if (
        !isCurrentAssistantRequest(
          requestId,
          conversationRequestRef.current,
          threadId,
          activeThreadIdRef.current,
        )
      ) {
        return;
      }
      setMessages(messageList);
      setActions(actionList);
      setThreads(threadList);
      const refreshed = threadList.find((thread) => thread.id === threadId);
      if (refreshed) {
        activeThreadIdRef.current = refreshed.id;
        setActiveThread(refreshed);
      }
    } catch (err) {
      if (threadId === activeThreadIdRef.current) setLiveError(errorMessage(err));
    }
  }

  async function sendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (sending) return;
    const text = input.trim();
    if (text === '') return;
    if (assistantTextLength(text) > MAX_MESSAGE_LENGTH) {
      setSendError(
        t('characterCount', {count: assistantTextLength(text), max: MAX_MESSAGE_LENGTH}),
      );
      return;
    }
    const detected = updateContext();
    setSending(true);
    setSendError('');
    setInput('');
    let thread = activeThread;
    if (!thread) {
      const sendEpoch = conversationRequestRef.current;
      try {
        thread = await createAssistantThread({context: detected.context});
        if (conversationRequestRef.current !== sendEpoch) {
          setSending(false);
          return;
        }
        activeThreadIdRef.current = thread.id;
        setActiveThread(thread);
        writeStoredThreadId(thread.id);
        setThreads((current) => [thread as AssistantThread, ...current]);
      } catch (err) {
        setInput(text);
        setSending(false);
        setSendError(errorMessage(err));
        return;
      }
    }
    const sendThreadId = thread.id;
    const optimistic = optimisticAssistantMessage({threadId: sendThreadId, text});
    setMessages((current) => [...current, optimistic]);
    try {
      const response = await postAssistantMessage(sendThreadId, {
        text,
        context: detected.context,
      });
      if (!isActiveAssistantThread(sendThreadId, activeThreadIdRef.current)) return;
      setMessages((current) => {
        const withoutOptimistic = current.filter((message) => message.id !== optimistic.id);
        if (response?.message && !withoutOptimistic.some((message) => message.id === response.message.id)) {
          return [...withoutOptimistic, response.message];
        }
        return withoutOptimistic;
      });
    } catch (err) {
      if (!isActiveAssistantThread(sendThreadId, activeThreadIdRef.current)) return;
      setMessages((current) => current.filter((message) => message.id !== optimistic.id));
      setInput(text);
      setSending(false);
      setSendError(errorMessage(err));
    }
  }

  function retryAll() {
    threadsLoadedRef.current = false;
    setReloadKey((value) => value + 1);
  }

  const showEmptyState = messages.length === 0 && !loadingMessages;

  return (
    <>
      <button
        ref={launcherRef}
        type="button"
        aria-expanded={open}
        aria-controls="global-assistant-panel"
        aria-haspopup="dialog"
        onClick={() => setOpen((value) => !value)}
        className="fixed bottom-[max(1rem,env(safe-area-inset-bottom))] right-4 z-50 inline-flex items-center gap-2 rounded-full border border-border bg-surface px-4 py-2 text-sm font-medium text-text shadow-lg transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <svg
          aria-hidden="true"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
          className="h-4 w-4"
        >
          <path d="M21 12a8 8 0 0 1-8 8H7l-4 3v-6a9 9 0 1 1 18-5z" />
          <path d="M8 10h.01M12 10h.01M16 10h.01" />
        </svg>
        {t('launcherLabel')}
      </button>

      {open ? (
        <section
          id="global-assistant-panel"
          role="dialog"
          aria-labelledby="global-assistant-title"
          aria-busy={loadingThreads || loadingMessages || undefined}
          className="fixed inset-x-2 bottom-2 z-50 flex max-h-[calc(100vh-1rem)] flex-col overflow-hidden rounded-card border border-border bg-surface shadow-xl supports-[height:100dvh]:max-h-[calc(100dvh-1rem)] sm:inset-x-auto sm:bottom-4 sm:right-4 sm:max-h-[min(40rem,calc(100vh-2rem))] sm:w-[min(28rem,calc(100vw-2rem))]"
        >
          <header className="space-y-2 border-b border-border p-3">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0 space-y-0.5">
                <h2 id="global-assistant-title" className="text-sm font-semibold text-text">
                  {t('panelTitle')}
                </h2>
                <p className="text-xs text-muted">{t('panelSubtitle')}</p>
              </div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                aria-label={t('close')}
                onClick={closePanel}
              >
                ✕
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className="inline-flex max-w-full items-center gap-1 rounded-full border border-border bg-surface-2 px-2 py-0.5 text-xs text-muted"
                title={`${t('contextHint')} ${t('untrustedContext')}`}
              >
                <span className="font-medium text-text">{t('contextLabel')}:</span>
                <span className="truncate">{contextText}</span>
              </span>
              {liveState === 'live' ? <Badge tone="success">{t('liveConnected')}</Badge> : null}
              {liveState === 'reconnecting' ? (
                <Badge tone="warning">{t('liveReconnecting')}</Badge>
              ) : null}
            </div>
            <p className="text-[11px] text-muted">{t('untrustedContext')}</p>

            <div className="flex flex-wrap items-center gap-1.5">
              <label htmlFor="global-assistant-thread" className="sr-only">
                {t('threadPickerLabel')}
              </label>
              <select
                id="global-assistant-thread"
                value={activeThread?.id ?? ''}
                onChange={(event) => handleThreadChange(event.target.value)}
                disabled={loadingThreads || sending}
                className="h-8 min-w-0 flex-1 rounded-card border border-border bg-surface px-2 text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="">{loadingThreads ? t('loadingThreads') : t('newChat')}</option>
                {threads.map((thread) => (
                  <option key={thread.id} value={thread.id}>
                    {threadTitle(thread)}
                  </option>
                ))}
              </select>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                disabled={loadingThreads || sending}
                onClick={handleNewChat}
              >
                {t('newChat')}
              </Button>
            </div>
          </header>

          <div ref={listRef} className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3">
            {error ? (
              <div
                role="alert"
                className="rounded-card border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
              >
                <p className="m-0 font-medium">{t('errorTitle')}</p>
                <p className="m-0 mt-1 break-words">{error}</p>
                <Button type="button" size="sm" className="mt-2" onClick={retryAll}>
                  {t('retry')}
                </Button>
              </div>
            ) : null}

            {!ready ? (
              <div className="space-y-2" aria-busy="true">
                <p role="status" className="sr-only">
                  {t('loading')}
                </p>
                <Skeleton className="h-12" />
                <Skeleton className="h-16" />
              </div>
            ) : !token ? (
              <div role="status" className="space-y-2 rounded-card border border-border p-3 text-sm">
                <p className="m-0 font-medium text-text">{t('noToken')}</p>
                <p className="m-0 text-muted">{t('apiUnavailable')}</p>
                <Button type="button" size="sm" onClick={() => void bootstrapToken()}>
                  {t('retry')}
                </Button>
              </div>
            ) : loadingThreads && threads.length === 0 ? (
              <div className="space-y-2" aria-busy="true">
                <p role="status" className="sr-only">
                  {t('loadingThreads')}
                </p>
                <Skeleton className="h-12" />
                <Skeleton className="h-16" />
              </div>
            ) : null}

            {liveError ? (
              <p role="status" className="m-0 text-xs text-warning">
                {liveError}
              </p>
            ) : null}

            {ready && token && showEmptyState ? (
              <div className="space-y-2 rounded-card border border-border bg-surface-2/40 p-3">
                <h3 className="m-0 text-sm font-semibold text-text">{t('emptyTitle')}</h3>
                <p className="m-0 text-sm text-muted">{t('emptyBody')}</p>
                {context.suggestionKeys.length > 0 ? (
                  <div className="space-y-1.5">
                    <p className="m-0 text-xs font-medium text-muted">{t('suggestionsLabel')}</p>
                    <div className="flex flex-wrap gap-1.5">
                      {context.suggestionKeys.map((key) => (
                        <Button
                          key={key}
                          type="button"
                          variant="secondary"
                          size="sm"
                          onClick={() => {
                            setInput(t(`suggestions.${key}`));
                            textareaRef.current?.focus();
                          }}
                        >
                          {t(`suggestions.${key}`)}
                        </Button>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}

            {loadingMessages && messages.length === 0 ? (
              <div className="space-y-2" aria-busy="true">
                <Skeleton className="h-14" />
                <Skeleton className="h-20" />
              </div>
            ) : null}

            {messages.length > 0 ? (
              <div
                role="log"
                aria-label={t('messageListLabel')}
                aria-live="polite"
                className="flex flex-col gap-2"
              >
                {messages.map((message) => {
                  const content = parseAssistantContent(message.content_json);
                  const isOperator = message.role === 'operator';
                  const isAssistant = message.role === 'assistant';
                  const isPending = message.id.startsWith('optimistic-');
                  const roleLabel = isOperator
                    ? t('roleOperator')
                    : isAssistant
                      ? t('roleAssistant')
                      : message.role === 'system'
                        ? t('roleSystem')
                        : humanizeEnum(message.role);
                  return (
                    <article
                      key={message.id}
                      aria-busy={isPending || undefined}
                      className={[
                        'rounded-card border p-3',
                        isOperator ? 'border-primary/30 bg-primary/10' : 'border-border bg-surface',
                        isPending ? 'opacity-70' : '',
                      ].join(' ')}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <strong className="text-xs text-text">{roleLabel}</strong>
                          {isAssistant ? <Badge tone="info">AI</Badge> : null}
                          {isPending ? <Badge tone="neutral">{t('sending')}</Badge> : null}
                        </div>
                        <span className="text-xs text-muted">
                          {formatDateTimeLocal(message.created_at, locale)}
                        </span>
                      </div>
                      {content.text !== '' ? (
                        <SafeMarkdown
                          markdown={content.text}
                          headingBase={3}
                          className="mt-1.5 text-sm"
                        />
                      ) : content.invalid ? (
                        <p className="m-0 mt-1.5 text-sm text-warning">{t('errorTitle')}</p>
                      ) : (
                        <p className="m-0 mt-1.5 text-sm text-muted">—</p>
                      )}
                      {isAssistant ? (
                        <p className="m-0 mt-1 text-[11px] text-muted">{t('assistantNote')}</p>
                      ) : null}
                      {content.citations.length > 0 ? (
                        <nav
                          aria-label={t('citationsLabel')}
                          className="mt-2 flex flex-wrap items-center gap-1.5"
                        >
                          <span className="text-xs font-medium text-muted">
                            {t('citationsLabel')}:
                          </span>
                          {content.citations.map((citation) => (
                            <Link
                              key={`${message.id}-${citation.href}`}
                              href={citation.href}
                              className="inline-flex max-w-full items-center break-all rounded-full border border-border bg-surface-2 px-2 py-0.5 text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {citation.label}
                            </Link>
                          ))}
                        </nav>
                      ) : null}
                    </article>
                  );
                })}
              </div>
            ) : null}

            {sending ? (
              <p role="status" className="m-0 text-xs text-muted">
                {t('sending')}
              </p>
            ) : null}

            {orderedActions.length > 0 ? (
              <section className="space-y-2 border-t border-border pt-2" aria-label={t('actionTrayLabel')}>
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="m-0 text-xs font-semibold text-text">{t('actionTrayLabel')}</h3>
                  {pendingCount > 0 ? (
                    <Badge tone="warning">{t('actionPendingCount', {count: pendingCount})}</Badge>
                  ) : null}
                </div>
                {orderedActions.map((action) => (
                  <AssistantActionCard
                    key={action.id}
                    action={action}
                    threadId={activeThread?.id ?? action.thread_id}
                    onChanged={() => void refreshAfterAction()}
                  />
                ))}
              </section>
            ) : null}
          </div>

          <form onSubmit={sendMessage} className="space-y-1.5 border-t border-border p-3">
            <label htmlFor="global-assistant-input" className="sr-only">
              {t('inputLabel')}
            </label>
            <Textarea
              ref={textareaRef}
              id="global-assistant-input"
              value={input}
              rows={1}
              placeholder={t('placeholder')}
              disabled={!ready || !token || sending}
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  event.currentTarget.form?.requestSubmit();
                }
              }}
              className="min-h-10 resize-none py-2"
            />
            <div className="flex flex-wrap items-center justify-between gap-1.5">
              <div className="space-y-0.5">
                <p className="m-0 text-[11px] text-muted">{t('inputHint')}</p>
                <p className="m-0 text-[11px] text-muted">
                  {t('characterCount', {count: assistantTextLength(input), max: MAX_MESSAGE_LENGTH})}
                </p>
              </div>
              <Button
                type="submit"
                size="sm"
                loading={sending}
                disabled={!ready || !token || sending || input.trim() === ''}
              >
                {sending ? t('sending') : t('send')}
              </Button>
            </div>
            {sendError ? (
              <div role="alert" className="rounded-card border border-danger/40 bg-danger/10 px-2 py-1.5 text-xs text-danger">
                <span className="font-medium">{t('sendError')}: </span>
                <span className="break-words">{sendError}</span>
                <button
                  type="button"
                  className="ml-2 font-medium underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onClick={() => textareaRef.current?.focus()}
                >
                  {t('retry')}
                </button>
              </div>
            ) : null}
          </form>
        </section>
      ) : null}
    </>
  );
}

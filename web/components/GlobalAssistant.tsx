'use client';

import {useEffect, useMemo, useRef, useState} from 'react';
import type {FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {
  apiFetch,
  apiPaths,
  createAssistantThread,
  deleteAssistantMessage,
  deleteAssistantThread,
  getAssistantThread,
  listAssistantActions,
  postAssistantMessage,
} from '@/lib/api';
import {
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
  ASSISTANT_PENDING_STATUSES,
} from '@/lib/assistantUi.mjs';
import {addChatImages, MAX_CHAT_IMAGES} from '@/lib/chatImages';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {subscribeSSE} from '@/lib/sse';
import {parseStreamProgress, formatToolName} from '@/lib/assistantStream.mjs';
import type {StreamProgress} from '@/lib/assistantStream.mjs';
import {bootstrapToken, useToken} from '@/lib/token';
import type {
  AssistantMessage,
  AssistantThread,
  AssistantAction,
  ListResponse,
} from '@/lib/types';
import AssistantActionCard from '@/components/AssistantActionCard';
import MessageFeedback from '@/components/MessageFeedback';
import SafeMarkdown from '@/components/SafeMarkdown';
import {Badge, Button, Skeleton, Textarea} from '@/components/ui';

type LiveState = 'idle' | 'live' | 'reconnecting';

const THREAD_STORAGE_KEY = 'rt.assistant.threadId';
const OPEN_STORAGE_KEY = 'rt.assistant.open';
const MAX_MESSAGE_LENGTH = 8000;
// A reply is still considered in flight for this long after the operator's
// message, so a page reload while the model is answering restores the "…"
// responding indicator instead of looking like the turn was lost.
const ASSISTANT_PENDING_REPLY_WINDOW_MS = 120000;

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

function readStoredOpen(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return window.localStorage.getItem(OPEN_STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function writeStoredOpen(open: boolean): void {
  if (typeof window === 'undefined') return;
  try {
    if (open) window.localStorage.setItem(OPEN_STORAGE_KEY, '1');
    else window.localStorage.removeItem(OPEN_STORAGE_KEY);
  } catch {
    // localStorage may be unavailable; the panel still opens for this session.
  }
}

// assistantReplyPending reports whether the newest message is a recent operator
// message with no reply yet, i.e. the model is (still) answering.
function assistantReplyPending(messages: AssistantMessage[], nowMs: number): boolean {
  const last = messages[messages.length - 1];
  if (!last || last.role !== 'operator' || last.id.startsWith('optimistic-')) return false;
  const createdMs = Date.parse(last.created_at);
  if (Number.isNaN(createdMs)) return false;
  return nowMs - createdMs < ASSISTANT_PENDING_REPLY_WINDOW_MS;
}

function threadTitle(thread: AssistantThread): string {
  const title = typeof thread.title === 'string' ? thread.title.trim() : '';
  return title || thread.id;
}

// Pwnix brand mark (public/brand/pwnix-*.svg) used as the assistant logo.
function AssistantLogo({className}: {className?: string}) {
  return (
    <svg aria-hidden="true" viewBox="0 0 128 116" fill="currentColor" className={className}>
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M0 0L57.2 11.6L76.8 2.8L97.6 8.8L111.2 29.2L108.8 34L128 42.4L116.8 66L113.6 53.6L103.2 51.6L87.2 76.8L54 84.4L43.2 115.2H14.4L32.4 63.6L4.8 69.6L28.8 43.6L3.6 46L36.8 28L16.8 25.2L0 0ZM70.8 22L99.2 32.4L82.8 36.4L70.8 22ZM64.8 48.8L58 68L76.4 62.4L86.8 48.8H64.8Z"
      />
    </svg>
  );
}

async function threadPage(before?: string) {
  return apiFetch<ListResponse<AssistantThread> & {next_before?: string | null}>(
    apiPaths.assistantThreads({limit: 30, before}),
  );
}

async function messagePage(threadId: string, before?: string) {
  return apiFetch<ListResponse<AssistantMessage> & {next_before?: string | null}>(
    apiPaths.assistantThreadMessages(threadId, {limit: 100, before}),
  );
}

// Merge a freshly fetched latest page into the current list while keeping any
// older messages the operator already loaded via "load older". Dedupes by id
// and drops optimistic placeholders the server now echoes back.
function mergeMessageHistory(
  prev: AssistantMessage[],
  latest: AssistantMessage[],
): AssistantMessage[] {
  if (latest.length === 0) return prev;
  const latestIds = new Set(latest.map((m) => m.id));
  const oldestLatest = latest[0]!.created_at;
  const older = prev.filter(
    (m) => !latestIds.has(m.id) && !m.id.startsWith('optimistic-') && m.created_at < oldestLatest,
  );
  return [...older, ...latest];
}

export default function GlobalAssistant() {
  const t = useTranslations('Assistant');
  const locale = useLocale();
  const pathname = usePathname() ?? '/';
  const {token, ready} = useToken();

  const [open, setOpen] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [cursor, setCursor] = useState<string | null>(null);
  const [messageCursor, setMessageCursor] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [images, setImages] = useState<string[]>([]);
  const [encoding, setEncoding] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [threads, setThreads] = useState<AssistantThread[]>([]);
  const [activeThread, setActiveThread] = useState<AssistantThread | null>(null);
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [actions, setActions] = useState<AssistantAction[]>([]);
  const [loadingThreads, setLoadingThreads] = useState(false);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [error, setError] = useState('');
  const [sendError, setSendError] = useState('');
  const [sending, setSending] = useState(false);
  const [streaming, setStreaming] = useState<StreamProgress | null>(null);
  const [input, setInput] = useState('');
  const [liveState, setLiveState] = useState<LiveState>('idle');
  const [liveError, setLiveError] = useState('');
  const [reloadKey, setReloadKey] = useState(0);
  // Per-message hard delete: deleteTarget holds the id awaiting inline confirm,
  // deletingId the id whose request is in flight.
  const [deleteTarget, setDeleteTarget] = useState('');
  const [deletingId, setDeletingId] = useState('');
  const [deleteError, setDeleteError] = useState('');
  // Full-conversation hard delete: confirm flag + in-flight flag.
  const [convDeleteConfirm, setConvDeleteConfirm] = useState(false);
  const [deletingConversation, setDeletingConversation] = useState(false);
  const launcherRef = useRef<HTMLButtonElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);
  // Standard chat scroll: only stick to the bottom when the operator is already
  // there (following the newest reply). If they scrolled up to read history,
  // keep their position instead of yanking them down on every update.
  const atBottomRef = useRef(true);
  const threadsLoadedRef = useRef(false);
  const conversationRequestRef = useRef(0);
  const activeThreadIdRef = useRef(activeThread?.id ?? '');
  activeThreadIdRef.current = activeThread?.id ?? '';

  const orderedActions = useMemo(() => orderAssistantActions(actions), [actions]);
  const pendingCount = useMemo(() => assistantPendingCount(actions), [actions]);
  // Keep active (pending/executing) cards prominent and tuck completed ones into
  // a collapsed group so a long history of succeeded actions does not clutter.
  const activeActions = useMemo(
    () => orderedActions.filter((action) => ASSISTANT_PENDING_STATUSES.includes(action.status)),
    [orderedActions],
  );
  const completedActions = useMemo(
    () => orderedActions.filter((action) => !ASSISTANT_PENDING_STATUSES.includes(action.status)),
    [orderedActions],
  );

  // Reopen the panel after a reload if it was open before, so a page refresh
  // does not look like the conversation vanished. Runs once on mount (client
  // only) to avoid an SSR hydration mismatch on the initial closed render.
  useEffect(() => {
    if (readStoredOpen()) setOpen(true);
  }, []);
  useEffect(() => {
    writeStoredOpen(open);
  }, [open]);

  async function attach(files: File[]) {
    if (!files.length || encoding || sending || !ready || !token || loadingThreads) return;
    setEncoding(true);
    setSendError('');
    try {
      setImages(await addChatImages(images, files));
    } catch (err) {
      setSendError(t(err instanceof Error && err.message === 'tooManyImages' ? 'tooManyImages' : 'invalidImage'));
    } finally {
      setEncoding(false);
      textareaRef.current?.focus();
    }
  }

  async function moreThreads() {
    if (!cursor || loadingThreads) return;
    setLoadingThreads(true);
    try {
      const page = await threadPage(cursor);
      setCursor(page.next_before ?? null);
      setThreads((current) => [
        ...current, ...page.data.filter((item) => !current.some(({id}) => id === item.id)),
      ]);
    } catch (err) {
      setHistoryOpen(false);
      setError(errorMessage(err));
    } finally {
      setLoadingThreads(false);
    }
  }

  function closePanel() {
    setHistoryOpen(false);
    setOpen(false);
    window.setTimeout(() => launcherRef.current?.focus(), 0);
  }

  async function loadConversation(threadId: string, requestId: number) {
    const [page, actionList] = await Promise.all([
      messagePage(threadId),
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
    const messageList = page.data;
    setMessages((current) => {
      const pending = current.filter((message) => message.id.startsWith('optimistic-'));
      return pending.length ? [...messageList, ...pending] : messageList;
    });
    setMessageCursor(page.next_before ?? null);
    if (messageList.at(-1)?.role === 'assistant') setSending(false);
    else if (assistantReplyPending(messageList, Date.now())) {
      // A reload mid-answer: restore the "…" indicator; SSE/the sending timeout
      // resolves it once the reply lands or the window elapses.
      setSending(true);
    }
    setActions(actionList);
    setLiveError('');
  }

  // Prepend the next older page of messages. The latest page loads first; each
  // click walks the before-cursor backwards until there is nothing older.
  async function loadOlderMessages() {
    const threadId = activeThread?.id;
    if (!threadId || !messageCursor || loadingOlder) return;
    setLoadingOlder(true);
    try {
      const page = await messagePage(threadId, messageCursor);
      if (threadId !== activeThreadIdRef.current) return;
      setMessages((current) => {
        const ids = new Set(current.map((message) => message.id));
        const older = page.data.filter((message) => !ids.has(message.id));
        return [...older, ...current];
      });
      setMessageCursor(page.next_before ?? null);
    } catch (err) {
      setLiveError(errorMessage(err));
    } finally {
      setLoadingOlder(false);
    }
  }

  useEffect(() => {
    if (!open || !ready || !token) return;
    if (threadsLoadedRef.current) return;
    let cancelled = false;
    setLoadingThreads(true);
    setError('');
    void (async () => {
      try {
        const page = await threadPage();
        const list = page.data ?? [];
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
        threadsLoadedRef.current = true;
        setCursor(page.next_before ?? null);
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
    setImages([]);
    setInput('');
    setCursor(null);
    setMessageCursor(null);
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
        setMessageCursor(null);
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
              const [msgPage, actionList, page] = await Promise.all([
                messagePage(threadId),
                listAssistantActions(threadId, {limit: 20}),
                threadPage(),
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
              // Keep already-loaded older messages; refresh only the tail.
              setMessages((prev) => mergeMessageHistory(prev, msgPage.data));
              setActions(actionList);
              setCursor(page.next_before ?? null);
              setThreads(page.data);
              const refreshed = page.data.find((thread) => thread.id === threadId);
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
      onError: () => {
        if (cancelled) return;
        setLiveState('reconnecting');
      },
    });
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      subscription.close();
    };
  }, [activeThread?.id, open, ready, token]);

  // Progressive token stream: subscribe to the per-thread stream endpoint and
  // surface the accumulating answer/thinking. The event-log subscription above
  // still delivers the final persisted message; this only drives the live
  // in-progress bubble.
  useEffect(() => {
    if (!open || !ready || !token || !activeThread?.id) return;
    const threadId = activeThread.id;
    let cancelled = false;
    setStreaming(null);
    const subscription = subscribeSSE(apiPaths.assistantThreadStream(threadId), {
      onEvent: (data) => {
        if (cancelled) return;
        const progress = parseStreamProgress(data);
        if (!progress) return;
        if (progress.status === 'streaming') setSending(true);
        setStreaming(progress);
      },
    });
    return () => {
      cancelled = true;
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
    const panel = dialogRef.current;
    if (!open || !panel) return;
    const mobile = window.matchMedia('(max-width: 639px)');
    function show() {
      if (!panel) return;
      panel.close();
      if (expanded || mobile.matches) panel.showModal();
      else panel.show();
      textareaRef.current?.focus({preventScroll: true});
    }
    show();
    mobile.addEventListener('change', show);
    return () => {
      mobile.removeEventListener('change', show);
      panel.close();
    };
  }, [open, expanded]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      event.preventDefault();
      if (historyOpen) setHistoryOpen(false);
      else closePanel();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, historyOpen]);

  // Jump to the bottom when the panel opens or the conversation switches.
  useEffect(() => {
    if (!open) return;
    const element = listRef.current;
    if (element) element.scrollTop = element.scrollHeight;
    atBottomRef.current = true;
  }, [open, activeThread?.id]);

  // New content (a message, an action card, or a streaming token) only pulls the
  // view down when the operator is already at the bottom.
  useEffect(() => {
    if (!atBottomRef.current) return;
    const element = listRef.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [messages.length, orderedActions.length, streaming?.answer, streaming?.thinking, streaming?.toolActivity.length, sending]);

  useEffect(() => {
    const element = textareaRef.current;
    if (!element) return;
    element.style.height = 'auto';
    element.style.height = `${Math.min(element.scrollHeight, 144)}px`;
  }, [input, open]);

  async function handleDeleteMessage(messageId: string) {
    const threadId = activeThread?.id;
    if (!threadId || deletingId) return;
    setDeletingId(messageId);
    setDeleteError('');
    try {
      await deleteAssistantMessage(threadId, messageId);
      setMessages((current) => current.filter((message) => message.id !== messageId));
      setDeleteTarget('');
    } catch (err) {
      setDeleteError(errorMessage(err));
    } finally {
      setDeletingId('');
    }
  }

  async function handleDeleteConversation() {
    const threadId = activeThread?.id;
    if (!threadId || deletingConversation) return;
    setDeletingConversation(true);
    setDeleteError('');
    try {
      await deleteAssistantThread(threadId);
      setThreads((current) => current.filter((thread) => thread.id !== threadId));
      setConvDeleteConfirm(false);
      handleNewChat();
    } catch (err) {
      setDeleteError(errorMessage(err));
    } finally {
      setDeletingConversation(false);
    }
  }

  function handleNewChat() {
    setConvDeleteConfirm(false);
    setHistoryOpen(false);
    setImages([]);
    setDeleteTarget('');
    setDeleteError('');
    conversationRequestRef.current += 1;
    activeThreadIdRef.current = '';
    writeStoredThreadId(null);
    setActiveThread(null);
    setMessages([]);
    setMessageCursor(null);
    setActions([]);
    setInput('');
    setSendError('');
    setSending(false);
    setLiveState('idle');
    setLiveError('');
    window.setTimeout(() => textareaRef.current?.focus(), 0);
  }

  function handleThreadChange(threadId: string) {
    setHistoryOpen(false);
    if (threadId === activeThread?.id) return;
    setImages([]);
    setInput('');
    setLiveError('');
    setLiveState('idle');
    setDeleteTarget('');
    setDeleteError('');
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
    setMessageCursor(null);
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
      const [msgPage, actionList, page] = await Promise.all([
        messagePage(threadId),
        listAssistantActions(threadId, {limit: 20}),
        threadPage(),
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
      // Keep already-loaded older messages; refresh only the tail.
      setMessages((prev) => mergeMessageHistory(prev, msgPage.data));
      setActions(actionList);
      setCursor(page.next_before ?? null);
      setThreads(page.data);
      const refreshed = page.data.find((thread) => thread.id === threadId);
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
    if (sending || encoding || loadingThreads || !ready || !token) return;
    const text = input.trim() || (images.length ? t('imageOnly') : '');
    if (text === '') return;
    if (assistantTextLength(text) > MAX_MESSAGE_LENGTH) {
      setSendError(
        t('characterCount', {count: assistantTextLength(text), max: MAX_MESSAGE_LENGTH}),
      );
      return;
    }
    const detected = detectAssistantContext({pathname: window.location.pathname || pathname, search: window.location.search, locale});
    setSending(true);
    setStreaming(null);
    setSendError('');
    setInput('');
    setImages([]);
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
        setImages(images);
        setInput(input);
        setSending(false);
        setSendError(errorMessage(err));
        return;
      }
    }
    const sendThreadId = thread.id;
    const optimistic = optimisticAssistantMessage({threadId: sendThreadId, text});
    optimistic.content_json = {text, images};
    setMessages((current) => [...current, optimistic]);
    try {
      const response = await postAssistantMessage(sendThreadId, {
        text,
        images: images.length ? images : undefined,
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
      setImages(images);
      setInput(input);
      setSending(false);
      setSendError(errorMessage(err));
    }
  }

  function retryAll() {
    threadsLoadedRef.current = false;
    setReloadKey((value) => value + 1);
  }

  const locked = loadingThreads || sending || encoding;
  const disabled = !ready || !token || locked;

  return (
    <>
      <button
        ref={launcherRef}
        type="button"
        aria-expanded={open}
        aria-controls="global-assistant-panel"
        aria-haspopup="dialog"
        aria-label={t('launcherLabel')}
        title={t('launcherLabel')}
        hidden={open}
        onClick={() => setOpen(true)}
        className="fixed bottom-[max(1rem,env(safe-area-inset-bottom))] right-4 z-40 inline-flex [&[hidden]]:hidden size-14 items-center justify-center rounded-none border border-border bg-surface text-primary shadow-none transition hover:-translate-y-0.5 hover:border-primary/60 hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <AssistantLogo className="size-7" />
      </button>

      {open ? (
        <dialog
          ref={dialogRef}
          id="global-assistant-panel"
          role="dialog"
          aria-labelledby="global-assistant-title"
          aria-busy={loadingThreads || loadingMessages || undefined}
          className="chat-panel"
          data-expanded={expanded}
          onCancel={(event) => { event.preventDefault(); closePanel(); }}
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault();
            void attach(Array.from(event.dataTransfer.files));
          }}
        >
          <header className="flex shrink-0 items-center gap-1 border-b border-border px-3 py-3 sm:px-5">
            <AssistantLogo className="mr-1.5 size-6 shrink-0 text-primary" />
            <h2 id="global-assistant-title" className="mr-auto truncate font-display text-lg font-bold">
              {t('panelTitle')}
            </h2>
            {liveState === 'reconnecting' && <span className="size-2 rounded-none bg-warning" title={t('liveReconnecting')} />}
            <Button variant="ghost" size="sm" aria-label={t('history')} title={t('history')}
              aria-expanded={historyOpen} onClick={() => setHistoryOpen(!historyOpen)}>
              <svg className="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                <path d="M3 4v6h6M3.5 10a9 9 0 1 1 1 7M12 7v6l3 2" />
              </svg>
              <span className="hidden sm:inline">{t('history')}</span>
            </Button>
            {activeThread && (
              convDeleteConfirm ? (
                <>
                  <Button variant="ghost" size="sm" disabled={deletingConversation}
                    onClick={() => void handleDeleteConversation()}
                    title={t('deleteConversationConfirm')} className="text-danger">
                    {t('deleteConversationConfirmShort')}
                  </Button>
                  <Button variant="ghost" size="sm" disabled={deletingConversation}
                    onClick={() => setConvDeleteConfirm(false)} title={t('cancel')} aria-label={t('cancel')}>
                    {t('cancel')}
                  </Button>
                </>
              ) : (
                <Button variant="ghost" size="sm" disabled={locked}
                  onClick={() => setConvDeleteConfirm(true)}
                  title={t('deleteConversation')} aria-label={t('deleteConversation')}>
                  <svg className="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                    <path d="M4 7h16M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2m-9 0 1 13a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-13M10 11v6M14 11v6" />
                  </svg>
                </Button>
              )
            )}
            <Button variant="ghost" size="sm" disabled={locked} onClick={handleNewChat} title={t('newChat')} aria-label={t('newChat')}>
              <svg className="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true"><path d="M12 4v16M4 12h16" /></svg>
            </Button>
            <Button variant="ghost" size="sm" className="hidden sm:inline-flex" aria-label={t(expanded ? 'restore' : 'expand')}
              title={t(expanded ? 'restore' : 'expand')} onClick={() => setExpanded(!expanded)}>
              <svg className="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                <path d={expanded ? 'M9 3v6H3m12-6v6h6M3 15h6v6m6 0v-6h6' : 'M3 9V3h6m6 0h6v6M3 15v6h6m6 0h6v-6'} />
              </svg>
            </Button>
            <Button variant="ghost" size="sm" aria-label={t('close')} onClick={closePanel}>
              <svg className="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="m5 5 14 14M5 19 19 5" /></svg>
            </Button>
          </header>

          <div className="flex min-h-0 flex-1">
            {historyOpen && (
              <nav aria-label={t('threads')} className="chat-history">
                <Button className="mb-4 w-full" variant="secondary" disabled={locked} onClick={handleNewChat}>
                  {t('newChat')}
                </Button>
                {!threads.length && <p className="text-sm text-muted">{t(loadingThreads ? 'loadingThreads' : 'noHistory')}</p>}
                {threads.map((thread) => (
                  <button key={thread.id} type="button" disabled={locked}
                    aria-current={activeThread?.id === thread.id ? 'true' : undefined}
                    onClick={() => handleThreadChange(thread.id)}
                    className="block w-full rounded-none p-3 text-left hover:bg-surface-2 aria-[current=true]:bg-primary/10">
                    <span className="block truncate text-sm font-medium">{threadTitle(thread)}</span>
                    <time className="font-mono text-xs text-muted">{formatDateTimeLocal(thread.updated_at, locale)}</time>
                  </button>
                ))}
                {cursor && <Button variant="ghost" disabled={locked} onClick={() => void moreThreads()}>{t('moreHistory')}</Button>}
              </nav>
            )}
            <div className="chat-body">
              <div
                ref={listRef}
                onScroll={(event) => {
                  const el = event.currentTarget;
                  atBottomRef.current =
                    el.scrollHeight - el.scrollTop - el.clientHeight <= 80;
                }}
                className="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-5 sm:px-6"
              >
                {error ? (
                  <div
                    role="alert"
                    className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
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
                  <div role="status" className="space-y-2 rounded-none border border-border p-3 text-sm">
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

                {loadingMessages && messages.length === 0 ? (
                  <div className="space-y-2" aria-busy="true">
                    <Skeleton className="h-14" />
                    <Skeleton className="h-20" />
                  </div>
                ) : null}

                {ready && token && !loadingThreads && !loadingMessages && !sending && !error && messages.length === 0 ? (
                  <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
                    <span className="grid size-14 place-items-center rounded-none bg-primary/10 text-primary">
                      <AssistantLogo className="size-7" />
                    </span>
                    <p className="m-0 font-display text-base font-semibold text-text">{t('emptyTitle')}</p>
                    <p className="m-0 max-w-xs text-sm text-muted">{t('emptyBody')}</p>
                  </div>
                ) : null}

                {messages.length > 0 ? (
                  <div
                    role="log"
                    aria-label={t('messageListLabel')}
                    aria-live="polite"
                    className="flex flex-col gap-4"
                  >
                    {messageCursor ? (
                      <div className="flex justify-center">
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          loading={loadingOlder}
                          onClick={() => void loadOlderMessages()}
                        >
                          {loadingOlder ? t('loadingOlder') : t('loadOlder')}
                        </Button>
                      </div>
                    ) : null}
                    {messages.map((message) => {
                      const content = parseAssistantContent(message.content_json);
                      const isOperator = message.role === 'operator';
                      const isPending = message.id.startsWith('optimistic-');
                      return (
                        <article
                          key={message.id}
                          aria-label={t(isOperator ? 'roleOperator' : 'roleAssistant')}
                          aria-busy={isPending || undefined}
                          className={`flex min-w-0 flex-col gap-1 ${isOperator ? 'items-end' : 'items-start'} ${isPending ? 'opacity-70' : ''}`}
                        >
                          <div
                            className={`min-w-0 max-w-[88%] wrap-anywhere rounded-none px-4 py-2.5 ${
                              isOperator
                                ? 'rounded-br-md bg-primary/10 text-text'
                                : 'rounded-bl-md border border-border bg-surface-2'
                            }`}
                          >
                            {content.images?.length ? (
                              <div className="mb-2 flex flex-wrap gap-2">
                                {content.images.map((src, i) => (
                                  <img key={i} src={src} alt={t('photo')} className="max-h-72 max-w-full rounded-none object-contain" />
                                ))}
                              </div>
                            ) : null}
                            {!isOperator && content.reasoning ? (
                              <details className="mb-2 rounded-none border border-border bg-surface/60">
                                <summary className="cursor-pointer select-none px-2 py-1 text-xs font-medium text-muted">
                                  {t('thinking')}
                                </summary>
                                <div className="max-h-48 overflow-y-auto whitespace-pre-wrap px-2 pb-2 text-xs text-muted">
                                  {content.reasoning}
                                </div>
                              </details>
                            ) : null}
                            {content.text !== '' ? (
                              <SafeMarkdown markdown={content.text} headingBase={3} className="text-sm" />
                            ) : (
                              <p className={`m-0 text-sm ${content.invalid ? 'text-warning' : 'text-muted'}`}>
                                {content.invalid ? t('errorTitle') : '—'}
                              </p>
                            )}
                            {content.citations.length > 0 ? (
                              <nav
                                aria-label={t('citationsLabel')}
                                className="mt-2 flex flex-wrap items-center gap-1.5 border-t border-border pt-2"
                              >
                                <span className="text-xs font-medium text-muted">{t('citationsLabel')}:</span>
                                {content.citations.map((citation) => (
                                  <Link
                                    key={`${message.id}-${citation.href}`}
                                    href={citation.href}
                                    className="inline-flex max-w-full items-center break-all rounded-none border border-border bg-surface px-2 py-0.5 text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                  >
                                    {citation.label}
                                  </Link>
                                ))}
                              </nav>
                            ) : null}
                          </div>
                          <div className={`flex items-center gap-2 px-1 ${isOperator ? 'flex-row-reverse' : ''}`}>
                            <time dateTime={message.created_at} className="text-[11px] text-muted">
                              {isPending ? t('sending') : formatDateTimeLocal(message.created_at, locale)}
                            </time>
                            {!isPending ? (
                              deleteTarget === message.id ? (
                                <span className="inline-flex items-center gap-2 text-[11px]">
                                  <span className="text-muted">{t('deleteMessageConfirmShort')}</span>
                                  <button
                                    type="button"
                                    disabled={deletingId === message.id}
                                    onClick={() => void handleDeleteMessage(message.id)}
                                    className="font-medium text-danger underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                  >
                                    {deletingId === message.id ? t('deleting') : t('deleteMessage')}
                                  </button>
                                  <button
                                    type="button"
                                    disabled={deletingId === message.id}
                                    onClick={() => {
                                      setDeleteTarget('');
                                      setDeleteError('');
                                    }}
                                    className="font-medium text-muted underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                  >
                                    {t('cancel')}
                                  </button>
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  aria-label={t('deleteMessage')}
                                  title={t('deleteMessage')}
                                  onClick={() => {
                                    setDeleteTarget(message.id);
                                    setDeleteError('');
                                  }}
                                  className="text-muted transition hover:text-danger focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  <svg className="size-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                                    <path d="M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3" />
                                  </svg>
                                </button>
                              )
                            ) : null}
                          </div>
                          {deleteTarget === message.id && deleteError ? (
                            <p role="alert" className="px-1 text-[11px] text-danger">
                              {deleteError}
                            </p>
                          ) : null}
                          {message.role === 'assistant' && !isPending ? (
                            <MessageFeedback
                              kind="assistant"
                              threadId={message.thread_id}
                              messageId={message.id}
                              rating={message.feedback_rating}
                            />
                          ) : null}
                        </article>
                      );
                    })}
                  </div>
                ) : null}

                {sending ? (
                  streaming &&
                  (streaming.answer !== '' ||
                    streaming.thinking !== '' ||
                    streaming.toolActivity.length > 0) ? (
                    <article
                      aria-label={t('roleAssistant')}
                      aria-busy="true"
                      className="flex min-w-0 flex-col gap-1 items-start"
                    >
                      <div
                        role="status"
                        aria-live="polite"
                        className="min-w-0 max-w-[88%] wrap-anywhere rounded-none rounded-bl-md border border-border bg-surface-2 px-4 py-2.5"
                      >
                        {streaming.toolActivity.length > 0 ? (
                          <div className="mb-2 flex flex-wrap items-center gap-1">
                            <span className="text-xs font-medium text-muted">
                              {t('toolActivityLabel')}
                            </span>
                            {streaming.toolActivity.map((name, idx) => (
                              <span
                                key={`${name}-${idx}`}
                                className="inline-flex items-center gap-1 rounded-none border border-border bg-surface/60 px-1.5 py-0.5 text-xs text-muted"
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
                        {streaming.thinking !== '' ? (
                          <details className="mb-2 rounded-none border border-border bg-surface/60">
                            <summary className="cursor-pointer select-none px-2 py-1 text-xs font-medium text-muted">
                              {t('thinking')}
                            </summary>
                            <div className="max-h-48 overflow-y-auto whitespace-pre-wrap px-2 pb-2 text-xs text-muted">
                              {streaming.thinking}
                            </div>
                          </details>
                        ) : null}
                        {streaming.answer !== '' ? (
                          <SafeMarkdown markdown={streaming.answer} headingBase={3} className="text-sm" />
                        ) : (
                          <span className="inline-flex items-center gap-1">
                            <span className="sr-only">{t('sending')}</span>
                            {[0, 150, 300].map((delay) => (
                              <span key={delay} aria-hidden="true" className="size-1.5 animate-bounce rounded-none bg-muted" style={{animationDelay: `${delay}ms`}} />
                            ))}
                          </span>
                        )}
                      </div>
                    </article>
                  ) : (
                    <p role="status" className="m-0 inline-flex items-center gap-1 rounded-none rounded-bl-md border border-border bg-surface-2 px-4 py-3">
                      <span className="sr-only">{t('sending')}</span>
                      {[0, 150, 300].map((delay) => (
                        <span key={delay} aria-hidden="true" className="size-1.5 animate-bounce rounded-none bg-muted" style={{animationDelay: `${delay}ms`}} />
                      ))}
                    </p>
                  )
                ) : null}

                {orderedActions.length > 0 ? (
                  <section className="space-y-2 border-t border-border pt-2" aria-label={t('actionTrayLabel')}>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="m-0 text-xs font-semibold text-text">{t('actionTrayLabel')}</h3>
                      {pendingCount > 0 ? (
                        <Badge tone="warning">{t('actionPendingCount', {count: pendingCount})}</Badge>
                      ) : null}
                    </div>
                    {activeActions.map((action) => (
                      <AssistantActionCard
                        key={action.id}
                        action={action}
                        threadId={activeThread?.id ?? action.thread_id}
                        onConfirmed={() => setSending(true)}
                        onChanged={() => void refreshAfterAction()}
                      />
                    ))}
                    {completedActions.length > 0 ? (
                      <details className="rounded-none border border-border bg-surface-2/40">
                        <summary className="cursor-pointer select-none px-3 py-2 text-xs font-medium text-muted">
                          {t('actionCompletedGroup', {count: completedActions.length})}
                        </summary>
                        <div className="space-y-2 px-2 pb-2">
                          {completedActions.map((action) => (
                            <AssistantActionCard
                              key={action.id}
                              action={action}
                              threadId={activeThread?.id ?? action.thread_id}
                              onConfirmed={() => setSending(true)}
                              onChanged={() => void refreshAfterAction()}
                            />
                          ))}
                        </div>
                      </details>
                    ) : null}
                  </section>
                ) : null}
              </div>

              <form onSubmit={sendMessage} className="chat-composer">
                {images.length > 0 && (
                  <div className="mb-2 flex flex-wrap gap-3">
                    {images.map((src, i) => (
                      <div className="relative" key={i}>
                        <img src={src} alt={t('photo')} className="size-16 rounded-none object-cover" />
                        <button type="button" aria-label={t('removeImage')} disabled={encoding}
                          className="absolute -top-1 -right-1 size-6 rounded-none border border-border bg-surface"
                          onClick={() => setImages(images.filter((_, index) => index !== i))}>×</button>
                      </div>
                    ))}
                  </div>
                )}
                <input type="file" ref={fileRef} accept="image/png,image/jpeg,image/webp" multiple hidden
                  onChange={(event) => {
                    void attach(Array.from(event.target.files ?? []));
                    event.target.value = '';
                  }} />
                <div className="flex items-end gap-2">
                  <Button type="button" variant="ghost" className="px-2" title={t('attach')} aria-label={t('attach')}
                    disabled={disabled || images.length >= MAX_CHAT_IMAGES} onClick={() => fileRef.current?.click()}>
                    <svg className="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                      <rect x="3" y="3" width="18" height="18" rx="3" /><circle cx="9" cy="9" r="1.5" />
                      <path d="m4 18 5-5 3 3 5-6 4 5" />
                    </svg>
                  </Button>
                  <Textarea ref={textareaRef} id="global-assistant-input" aria-label={t('inputLabel')}
                    value={input} rows={1} placeholder={t('placeholder')} disabled={disabled}
                    onChange={(event) => setInput(event.target.value)}
                    onPaste={(event) => {
                      const files = Array.from(event.clipboardData.files);
                      if (files.length) {
                        event.preventDefault();
                        void attach(files);
                      }
                    }}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                        event.preventDefault();
                        event.currentTarget.form?.requestSubmit();
                      }
                    }}
                    className="min-h-10 flex-1 resize-none border-0 bg-transparent px-1 py-2.5 text-base sm:text-sm"
                  />
                  <Button type="submit" loading={sending || encoding} aria-label={t('send')} title={t('send')}
                    disabled={disabled || (!input.trim() && !images.length)} className="size-10 shrink-0 px-0">
                    {!sending && !encoding && <svg className="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true"><path d="M12 21V4m-7 7 7-7 7 7" /></svg>}
                  </Button>
                </div>
                {sendError ? (
                  <div role="alert" className="rounded-none border border-danger/40 bg-danger/10 px-2 py-1.5 text-xs text-danger">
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
            </div>
          </div>
        </dialog>
      ) : null}
    </>
  );
}

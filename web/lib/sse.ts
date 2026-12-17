// Client-side SSE subscription over fetch streaming. The browser EventSource
// API cannot attach an Authorization header, so we read the text/event-stream
// body ourselves, parse SSE frames and reconnect with exponential backoff and
// a Last-Event-ID / after_seq resume cursor.

import {API_BASE, ApiError} from '@/lib/api';
import {getToken} from '@/lib/token';
import {
  ReconnectBackoff,
  buildSSEReconnectRequest,
  createSSEParser,
  updateSSECursor,
} from '@/lib/sse-core.mjs';
import type {SSEFrame, ReconnectBackoffOptions} from '@/lib/sse-core.mjs';

export type SSEEvent = {
  id?: string;
  event?: string;
  data: string;
};

export type SSEHandlers = {
  // onEvent receives the frame's data payload and its event id (when present).
  onEvent: (data: string, id?: string) => void;
  onOpen?: () => void;
  onError?: (error: Error) => void;
  // onReconnect is called right before a reconnect attempt with the 1-based
  // attempt number and the current resume cursor.
  onReconnect?: (attempt: number, cursor: string | undefined) => void;
  afterSeq?: number;
  lastEventId?: string;
  signal?: AbortSignal;
  baseUrl?: string;
  reconnectOptions?: ReconnectBackoffOptions;
};

export type SubscribeSSEOptions = SSEHandlers;

export type SSESubscription = {
  close: () => void;
} & (() => void);

// buildSSEURL appends after_seq to path when a non-negative sequence is given.
// Kept as a public helper for callers that need to construct SSE URLs.
export function buildSSEURL(path: string, afterSeq?: number): string {
  return buildSSEReconnectRequest(path, {base: API_BASE, afterSeq}).url;
}

function isRetryableStatus(status: number): boolean {
  // Retry network/server failures and explicit backpressure statuses; stop on
  // auth/validation/not-found and other 4xx client errors.
  return status >= 500 || status === 408 || status === 429;
}

async function responseError(response: Response): Promise<ApiError> {
  let code = '';
  let message =
    response.status === 401
      ? 'Unauthorized: invalid or missing token'
      : `Request failed with status ${response.status}`;
  try {
    const text = await response.text();
    if (text.trim() !== '') {
      const body = JSON.parse(text) as unknown;
      if (body !== null && typeof body === 'object') {
        const error = (body as {error?: unknown}).error;
        if (error !== null && typeof error === 'object') {
          const record = error as {code?: unknown; message?: unknown};
          if (typeof record.message === 'string' && record.message.trim() !== '') {
            message = record.message;
          }
          if (typeof record.code === 'string') {
            code = record.code;
          }
        }
      }
    }
  } catch {
    // Keep the status-based fallback when the body is missing or not JSON.
  }
  return new ApiError(response.status, code, message);
}

// subscribeSSE opens a fetch-based SSE stream with the operator bearer token,
// parses frames incrementally and reconnects with exponential backoff (1s, 2s,
// 4s, ... capped at 30s with jitter) until closed/aborted. Each reconnect sends
// Last-Event-ID when a cursor exists and appends after_seq as a query fallback
// for numeric sequence ids. Non-retryable 4xx responses (except 408/429) stop
// reconnecting after reporting the error. Returns an object with close().
export function subscribeSSE(path: string, handlers: SSEHandlers): SSESubscription {
  let closed = false;
  let controller: AbortController | null = null;
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let cursor: string | undefined = updateSSECursor(
    handlers.lastEventId,
    typeof handlers.afterSeq === 'number' && Number.isFinite(handlers.afterSeq)
      ? String(Math.trunc(handlers.afterSeq))
      : undefined,
  );
  const backoff = new ReconnectBackoff(handlers.reconnectOptions);
  const baseUrl = handlers.baseUrl ?? API_BASE;

  function safeError(error: Error) {
    try {
      handlers.onError?.(error);
    } catch {
      // Listener errors must not crash the stream loop.
    }
  }

  function close() {
    if (closed) return;
    closed = true;
    handlers.signal?.removeEventListener('abort', close);
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    const activeReader = reader;
    reader = null;
    if (activeReader) {
      void activeReader.cancel().catch(() => {});
    }
    controller?.abort();
    controller = null;
  }

  if (handlers.signal) {
    if (handlers.signal.aborted) {
      closed = true;
      return Object.assign(close, {close}) as SSESubscription;
    }
    handlers.signal.addEventListener('abort', close, {once: true});
  }

  function emitFrame(frame: SSEFrame) {
    if (closed) return;
    if (frame.id !== undefined) {
      cursor = updateSSECursor(cursor, frame.id);
    }
    try {
      handlers.onEvent(frame.data, frame.id);
    } catch {
      // Listener errors must not tear down the connection.
    }
  }

  function scheduleReconnect() {
    if (closed || reconnectTimer !== null) return;
    const attempt = backoff.attempt + 1;
    const delay = backoff.next();
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (closed) return;
      try {
        handlers.onReconnect?.(attempt, cursor);
      } catch {
        // Listener errors must not prevent the reconnect.
      }
      void connect();
    }, delay);
  }

  function releaseReader() {
    const current = reader;
    reader = null;
    if (current) {
      try {
        current.releaseLock();
      } catch {
        // Reader may already be released/cancelled during cleanup.
      }
    }
  }

  async function connect() {
    if (closed) return;
    const localController = new AbortController();
    controller = localController;
    const request = buildSSEReconnectRequest(path, {base: baseUrl, cursor});
    const headers = new Headers();
    headers.set('Accept', 'text/event-stream');
    headers.set('Cache-Control', 'no-cache');
    for (const [key, value] of Object.entries(request.headers)) {
      headers.set(key, value);
    }
    const token = getToken();
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }

    let response: Response;
    try {
      response = await fetch(request.url, {
        method: 'GET',
        headers,
        signal: localController.signal,
        cache: 'no-store',
        credentials: 'same-origin',
      });
    } catch (err) {
      if (closed || localController.signal.aborted) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      safeError(err instanceof Error ? err : new Error(String(err)));
      scheduleReconnect();
      return;
    }

    if (closed || localController.signal.aborted) {
      void response.body?.cancel().catch(() => {});
      return;
    }

    if (!response.ok) {
      const error = await responseError(response);
      if (closed || localController.signal.aborted) return;
      safeError(error);
      if (isRetryableStatus(response.status)) {
        scheduleReconnect();
      } else {
        close();
      }
      return;
    }

    if (!response.body) {
      safeError(new Error('Event stream is not available'));
      scheduleReconnect();
      return;
    }

    backoff.reset();
    try {
      handlers.onOpen?.();
    } catch {
      // Listener errors must not crash the stream.
    }

    reader = response.body.getReader();
    const decoder = new TextDecoder();
    const parser = createSSEParser();
    try {
      for (;;) {
        const {value, done} = await reader.read();
        if (closed) return;
        if (done) break;
        if (value) {
          const frames = parser.feed(decoder.decode(value, {stream: true}));
          for (const frame of frames) emitFrame(frame);
          if (parser.lastEventId !== undefined) {
            cursor = updateSSECursor(cursor, parser.lastEventId);
          }
        }
      }
      if (closed) return;
      const tailFrames = parser.feed(decoder.decode());
      const flushedFrames = parser.flush();
      for (const frame of tailFrames.concat(flushedFrames)) emitFrame(frame);
      if (parser.lastEventId !== undefined) {
        cursor = updateSSECursor(cursor, parser.lastEventId);
      }
      safeError(new Error('Event stream closed'));
      scheduleReconnect();
    } catch (err) {
      if (closed || localController.signal.aborted) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      safeError(err instanceof Error ? err : new Error(String(err)));
      scheduleReconnect();
    } finally {
      releaseReader();
    }
  }

  void connect();
  return Object.assign(close, {close}) as SSESubscription;
}

// Client-side SSE subscription over fetch streaming. The browser EventSource
// API cannot attach an Authorization header, so we read the text/event-stream
// body ourselves, parse SSE frames and abort on cleanup.

import {API_BASE} from '@/lib/api';
import {getToken} from '@/lib/token';

export type SSEEvent = {
  id?: string;
  event?: string;
  data: string;
};

export type SubscribeSSEOptions = {
  afterSeq?: number;
  onEvent: (event: SSEEvent) => void;
  onError?: (error: Error) => void;
  signal?: AbortSignal;
};

export function buildSSEURL(path: string, afterSeq?: number): string {
  let url = `${API_BASE}${path}`;
  if (typeof afterSeq === 'number' && Number.isFinite(afterSeq) && afterSeq >= 0) {
    const separator = url.includes('?') ? '&' : '?';
    url += `${separator}after_seq=${encodeURIComponent(String(Math.trunc(afterSeq)))}`;
  }
  return url;
}

// subscribeSSE opens a single SSE connection with the operator bearer token.
// It returns a cleanup function that aborts the request and releases the
// stream reader. `id:` and `data:` fields are parsed, comment lines (`:`)
// are ignored, and chunks split across reads are buffered line by line.
export function subscribeSSE(path: string, opts: SubscribeSSEOptions): () => void {
  const controller = new AbortController();
  let aborted = false;
  let cleanedUp = false;
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;

  function cleanup() {
    if (cleanedUp) return;
    cleanedUp = true;
    aborted = true;
    opts.signal?.removeEventListener('abort', onExternalAbort);
    controller.abort();
    if (reader) {
      void reader.cancel().catch(() => {});
    }
  }

  function onExternalAbort() {
    cleanup();
  }

  if (opts.signal) {
    if (opts.signal.aborted) {
      return () => {};
    }
    opts.signal.addEventListener('abort', onExternalAbort, {once: true});
  }

  const reportError = (error: Error) => {
    if (aborted) return;
    try {
      opts.onError?.(error);
    } catch {
      // Listener errors must not crash the stream loop.
    }
  };

  const emit = (event: SSEEvent) => {
    if (!aborted) {
      try {
        opts.onEvent(event);
      } catch {
        // Listener errors must not tear down the connection.
      }
    }
  };

  void (async () => {
    try {
      const headers = new Headers();
      headers.set('Accept', 'text/event-stream');
      headers.set('Cache-Control', 'no-cache');
      const token = getToken();
      if (token) {
        headers.set('Authorization', `Bearer ${token}`);
      }
      const response = await fetch(buildSSEURL(path, opts.afterSeq), {
        method: 'GET',
        headers,
        signal: controller.signal,
        cache: 'no-store',
      });
      if (aborted) return;
      if (!response.ok) {
        let message =
          response.status === 401
            ? 'Unauthorized: invalid or missing token'
            : `Request failed with status ${response.status}`;
        try {
          const body = (await response.json()) as {error?: {message?: string}};
          if (typeof body?.error?.message === 'string' && body.error.message.trim() !== '') {
            message = body.error.message;
          }
        } catch {
          // Keep the status-based fallback when the body is not JSON.
        }
        reportError(new Error(message));
        return;
      }
      if (!response.body) {
        reportError(new Error('Event stream is not available'));
        return;
      }

      reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let lastEventId = '';
      let eventName = '';
      let dataLines: string[] = [];

      const dispatch = () => {
        const hasData = dataLines.length > 0;
        const data = dataLines.join('\n');
        const name = eventName;
        eventName = '';
        dataLines = [];
        if (!hasData) return;
        emit({id: lastEventId || undefined, event: name || undefined, data});
      };

      const handleLine = (rawLine: string) => {
        const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
        if (line === '') {
          dispatch();
          return;
        }
        if (line.startsWith(':')) {
          return; // Comment / heartbeat.
        }
        const colon = line.indexOf(':');
        const field = colon === -1 ? line : line.slice(0, colon);
        let value = colon === -1 ? '' : line.slice(colon + 1);
        if (value.startsWith(' ')) {
          value = value.slice(1);
        }
        switch (field) {
          case 'id':
            lastEventId = value;
            break;
          case 'event':
            eventName = value;
            break;
          case 'data':
            dataLines.push(value);
            break;
          default:
            // `retry` and unknown fields are ignored.
            break;
        }
      };

      for (;;) {
        const {value, done} = await reader.read();
        if (done) break;
        if (aborted) return;
        if (value) {
          buffer += decoder.decode(value, {stream: true});
        }
        let newline = buffer.indexOf('\n');
        while (newline !== -1) {
          const line = buffer.slice(0, newline);
          buffer = buffer.slice(newline + 1);
          handleLine(line);
          newline = buffer.indexOf('\n');
        }
      }

      if (!aborted) {
        const tail = decoder.decode();
        if (tail) buffer += tail;
        if (buffer.length > 0) {
          handleLine(buffer);
        }
        dispatch();
        reportError(new Error('Event stream closed'));
      }
    } catch (err) {
      if (aborted || controller.signal.aborted) return;
      if (err instanceof DOMException && err.name === 'AbortError') return;
      reportError(err instanceof Error ? err : new Error(String(err)));
    } finally {
      if (reader) {
        try {
          reader.releaseLock();
        } catch {
          // Reader may already be released/cancelled during cleanup.
        }
      }
    }
  })();

  return cleanup;
}

// Pure SSE helpers: frame parser, reconnect cursor/URL/header builders and
// exponential backoff. Kept free of DOM/fetch so Node tests can exercise them
// directly and the browser client can reuse the exact same logic.

export const DEFAULT_BASE_DELAY_MS = 1000;
export const DEFAULT_MAX_DELAY_MS = 30000;
export const DEFAULT_JITTER = 0.2;

// updateSSECursor advances the resume cursor from an SSE event `id:` value.
// Empty or non-string ids never clear a previously observed cursor.
export function updateSSECursor(current, eventId) {
  if (typeof eventId !== 'string') return current;
  const trimmed = eventId.trim();
  if (trimmed === '') return current;
  return trimmed;
}

// isSequenceCursor reports whether a cursor is a non-negative integer event
// sequence usable as an after_seq query fallback.
export function isSequenceCursor(cursor) {
  if (typeof cursor === 'number') return Number.isInteger(cursor) && cursor >= 0;
  if (typeof cursor !== 'string') return false;
  const trimmed = cursor.trim();
  return /^\d+$/.test(trimmed);
}

function appendAfterSeq(url, cursor) {
  if (!isSequenceCursor(cursor)) return url;
  const value = encodeURIComponent(String(cursor).trim());
  if (/[?&]after_seq=/.test(url)) {
    return url.replace(/([?&])after_seq=[^&#]*/, `$1after_seq=${value}`);
  }
  const separator = url.includes('?') ? '&' : '?';
  return `${url}${separator}after_seq=${value}`;
}

// buildSSEReconnectRequest builds the URL and headers for an SSE request or
// reconnect attempt. The Last-Event-ID header carries any non-empty cursor and
// after_seq is appended as a query fallback when the cursor is numeric.
export function buildSSEReconnectRequest(path, options = {}) {
  const base = typeof options.base === 'string' ? options.base : '';
  const cursor =
    options.cursor !== undefined && options.cursor !== null && String(options.cursor).trim() !== ''
      ? String(options.cursor).trim()
      : undefined;
  const fallback = cursor ?? options.afterSeq;
  const url = appendAfterSeq(`${base}${path}`, fallback);
  const headers = {};
  if (cursor !== undefined) {
    headers['Last-Event-ID'] = cursor;
  }
  return {url, headers};
}

// nextReconnectDelay returns the delay for a zero-based reconnect attempt:
// base * 2^attempt capped at max, with proportional jitter clamped to max.
export function nextReconnectDelay(attempt, options = {}) {
  const base =
    typeof options.baseDelayMs === 'number' && options.baseDelayMs >= 0
      ? options.baseDelayMs
      : DEFAULT_BASE_DELAY_MS;
  const max =
    typeof options.maxDelayMs === 'number' && options.maxDelayMs >= 0
      ? options.maxDelayMs
      : DEFAULT_MAX_DELAY_MS;
  const jitter =
    typeof options.jitter === 'number' && options.jitter >= 0
      ? options.jitter
      : DEFAULT_JITTER;
  const random = typeof options.random === 'function' ? options.random : Math.random;
  const safeAttempt = Number.isFinite(attempt) ? Math.max(0, Math.floor(attempt)) : 0;
  const exponential = Math.min(max, base * 2 ** safeAttempt);
  if (jitter === 0) return Math.round(exponential);
  const sample = Math.min(1, Math.max(0, Number(random()) || 0));
  const factor = 1 + (sample * 2 - 1) * jitter;
  return Math.max(0, Math.min(max, Math.round(exponential * factor)));
}

// ReconnectBackoff tracks attempt count and resets after a successful open.
export class ReconnectBackoff {
  constructor(options = {}) {
    this.options = options;
    this.attempt = 0;
  }

  next() {
    const delay = nextReconnectDelay(this.attempt, this.options);
    this.attempt += 1;
    return delay;
  }

  reset() {
    this.attempt = 0;
  }
}

// createSSEParser incrementally parses a text/event-stream body. `feed` accepts
// decoded string chunks and returns any complete events; `flush` emits the
// trailing event at end of stream. Handles LF, CRLF and lone CR line endings,
// multi-line data fields, comments/heartbeats, id/event fields and chunk
// boundaries split mid-line or mid-CRLF.
export function createSSEParser() {
  let buffer = '';
  let sawFirstChunk = false;
  let lastEventId;
  let pendingEventId;
  let eventName = '';
  let dataLines = [];

  function dispatch(out) {
    if (dataLines.length === 0) {
      eventName = '';
      return;
    }
    // Commit the buffered id only when the event is actually dispatched so a
    // reconnect cursor never advances past a frame that was not delivered.
    if (pendingEventId !== undefined) {
      lastEventId = pendingEventId === '' ? undefined : pendingEventId;
      pendingEventId = undefined;
    }
    const event = {data: dataLines.join('\n')};
    if (lastEventId !== undefined && lastEventId !== '') event.id = lastEventId;
    if (eventName !== '') event.event = eventName;
    eventName = '';
    dataLines = [];
    out.push(event);
  }

  function handleLine(line, out) {
    if (line === '') {
      dispatch(out);
      return;
    }
    if (line.startsWith(':')) return; // Comment / keepalive heartbeat.
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    switch (field) {
      case 'data':
        dataLines.push(value);
        break;
      case 'event':
        eventName = value;
        break;
      case 'id':
        if (!value.includes('\u0000')) {
          pendingEventId = value;
        }
        break;
      default:
        // `retry` and unknown fields are ignored.
        break;
    }
  }

  function drain(final, out) {
    let cursor = 0;
    while (cursor < buffer.length) {
      let newline = -1;
      for (let i = cursor; i < buffer.length; i += 1) {
        const ch = buffer[i];
        if (ch === '\n' || ch === '\r') {
          newline = i;
          break;
        }
      }
      if (newline === -1) break;
      const ch = buffer[newline];
      if (ch === '\r') {
        if (newline === buffer.length - 1 && !final) {
          // Wait for the next chunk to see whether this is a CRLF pair.
          break;
        }
        const skip = buffer[newline + 1] === '\n' ? 2 : 1;
        handleLine(buffer.slice(cursor, newline), out);
        cursor = newline + skip;
      } else {
        handleLine(buffer.slice(cursor, newline), out);
        cursor = newline + 1;
      }
    }
    buffer = buffer.slice(cursor);
    if (final) {
      if (buffer.length > 0) {
        handleLine(buffer, out);
        buffer = '';
      }
      dispatch(out);
    }
    return out;
  }

  return {
    feed(chunk) {
      const text = chunk === undefined || chunk === null ? '' : String(chunk);
      if (!sawFirstChunk) {
        sawFirstChunk = true;
        buffer += text.startsWith('\uFEFF') ? text.slice(1) : text;
      } else {
        buffer += text;
      }
      const out = [];
      return drain(false, out);
    },
    flush() {
      const out = [];
      return drain(true, out);
    },
    get lastEventId() {
      return lastEventId;
    },
  };
}

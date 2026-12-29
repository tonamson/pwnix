// Parser for the progressive chat stream SSE frames emitted by
// GET /api/v1/assistant|supervisor/threads/{id}/stream. Each frame's data is a
// JSON object with the accumulating answer/thinking, a status and a monotonic
// version. Everything here is defensive: malformed frames return null and are
// ignored by the caller.

const STREAM_STATUSES = ['streaming', 'done', 'error'];

function asRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value
    : null;
}

// parseStreamProgress returns a normalized progress snapshot, or null when the
// frame is not a valid progress object.
export function parseStreamProgress(data) {
  if (typeof data !== 'string' || data.trim() === '') return null;
  let parsed;
  try {
    parsed = JSON.parse(data);
  } catch {
    return null;
  }
  const record = asRecord(parsed);
  if (!record) return null;
  const status = typeof record.status === 'string' ? record.status : '';
  if (!STREAM_STATUSES.includes(status)) return null;
  const version =
    typeof record.version === 'number' && Number.isFinite(record.version)
      ? record.version
      : 0;
  return {
    status,
    answer: typeof record.answer === 'string' ? record.answer : '',
    thinking: typeof record.thinking === 'string' ? record.thinking : '',
    requestMessageId:
      typeof record.request_message_id === 'string'
        ? record.request_message_id
        : '',
    version,
  };
}

export {STREAM_STATUSES};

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
  const toolActivity = Array.isArray(record.tool_activity)
    ? record.tool_activity.filter((name) => typeof name === 'string' && name !== '')
    : [];
  return {
    status,
    answer: typeof record.answer === 'string' ? record.answer : '',
    thinking: typeof record.thinking === 'string' ? record.thinking : '',
    toolActivity,
    requestMessageId:
      typeof record.request_message_id === 'string'
        ? record.request_message_id
        : '',
    version,
  };
}

// streamPhaseKey changes whenever a frame is worth a REST refetch. The request
// id keeps two turns that fail the same way from looking like one frame.
export function streamPhaseKey(progress) {
  return `${progress.requestMessageId}:${progress.status}:${progress.toolActivity.length}`;
}

// formatToolName turns a snake_case tool identifier into a short human-readable
// label for the live activity strip (e.g. "propose_create_engagement" ->
// "Propose create engagement"). Unknown/empty input returns a neutral fallback.
export function formatToolName(name) {
  if (typeof name !== 'string' || name.trim() === '') return 'tool';
  const words = name.trim().replace(/[_-]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (words === '') return 'tool';
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export {STREAM_STATUSES};

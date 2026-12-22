// Pure helpers for the V2 U8 notification settings UI. Everything here returns
// plain strings/numbers for React text nodes; bot tokens are write-only and are
// never read back from a masked channel response.

export const NOTIFICATION_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
export const NOTIFICATION_EVENTS = [
  'new_finding',
  'finding_verified',
  'chain_created',
  'chain_upgraded',
];
export const DEFAULT_NOTIFY_ON = [...NOTIFICATION_EVENTS];
export const MAX_CHAT_IDS = 20;
export const MAX_ENGAGEMENT_FILTER = 100;
export const MAX_ENGAGEMENT_FILTER_ENTRY = 128;
export const MAX_TOKEN_LENGTH = 256;

export const NOTIFICATION_SEVERITY_LABEL_KEYS = {
  info: 'severityInfo',
  low: 'severityLow',
  medium: 'severityMedium',
  high: 'severityHigh',
  critical: 'severityCritical',
};

export const NOTIFICATION_EVENT_LABEL_KEYS = {
  new_finding: 'eventNewFinding',
  finding_verified: 'eventFindingVerified',
  chain_created: 'eventChainCreated',
  chain_upgraded: 'eventChainUpgraded',
};

export const NOTIFICATION_STATUS_LABEL_KEYS = {
  queued: 'statusQueued',
  retrying: 'statusRetrying',
  sent: 'statusSent',
  failed: 'statusFailed',
  skipped: 'statusSkipped',
};

const TOKEN_PATTERN = /^[0-9]+:[A-Za-z0-9_-]+$/;

export function notificationSeverityLabelKey(value) {
  return NOTIFICATION_SEVERITY_LABEL_KEYS[String(value ?? '').trim().toLowerCase()] ?? '';
}

export function notificationEventLabelKey(value) {
  return NOTIFICATION_EVENT_LABEL_KEYS[String(value ?? '').trim().toLowerCase()] ?? '';
}

export function notificationStatusLabelKey(value) {
  return NOTIFICATION_STATUS_LABEL_KEYS[String(value ?? '').trim().toLowerCase()] ?? '';
}

export function parseJSONValue(raw) {
  if (typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

export function parseJSONStringArray(raw) {
  const parsed = parseJSONValue(raw);
  if (!Array.isArray(parsed)) return [];
  return parsed.filter((item) => typeof item === 'string' && item.trim() !== '');
}

export function parseChatIDsJSON(raw) {
  const parsed = parseJSONValue(raw);
  if (!Array.isArray(parsed)) return [];
  const ids = [];
  for (const item of parsed) {
    if (typeof item === 'number' && Number.isSafeInteger(item) && item !== 0) {
      ids.push(item);
      continue;
    }
    if (typeof item === 'string' && /^-?\d+$/.test(item.trim())) {
      const parsedID = Number(item.trim());
      if (Number.isSafeInteger(parsedID) && parsedID !== 0) ids.push(parsedID);
    }
  }
  return ids;
}

export function channelChatIDsCount(channel) {
  return parseChatIDsJSON(channel?.chat_ids_json).length;
}

export function formatChatIDsForForm(channel) {
  return parseChatIDsJSON(channel?.chat_ids_json).join(', ');
}

export function parseChatIDsInput(text) {
  const parts = String(text ?? '')
    .split(/[,\n\r]+/)
    .map((part) => part.trim())
    .filter((part) => part !== '');
  if (parts.length === 0) return {ok: false, errorKey: 'chatIDsRequired'};
  const seen = new Set();
  const ids = [];
  for (const part of parts) {
    if (!/^-?\d+$/.test(part)) return {ok: false, errorKey: 'chatIDsInvalid'};
    if (part.startsWith('0') && part.length > 1) return {ok: false, errorKey: 'chatIDsInvalid'};
    if (part === '-0') return {ok: false, errorKey: 'chatIDsInvalid'};
    const numeric = Number(part);
    if (!Number.isSafeInteger(numeric) || numeric === 0) {
      return {ok: false, errorKey: 'chatIDsInvalid'};
    }
    if (seen.has(numeric)) continue;
    seen.add(numeric);
    ids.push(numeric);
  }
  if (ids.length === 0) return {ok: false, errorKey: 'chatIDsRequired'};
  if (ids.length > MAX_CHAT_IDS) return {ok: false, errorKey: 'chatIDsTooMany'};
  return {ok: true, ids};
}

export function parseStringListInput(text) {
  const seen = new Set();
  const out = [];
  for (const part of String(text ?? '').split(/[,\n\r]+/)) {
    const value = part.trim();
    if (!value || seen.has(value)) continue;
    seen.add(value);
    out.push(value);
  }
  return out;
}

export function sanitizeErrorText(text, maxLength = 300) {
  if (typeof text !== 'string') return '';
  const limit = Number.isFinite(maxLength) && maxLength > 0 ? Math.floor(maxLength) : 300;
  let out = text.replace(/bot[0-9]+:[A-Za-z0-9_-]+/g, '[REDACTED]');
  out = out.replace(/\b[0-9]+:[A-Za-z0-9_-]{16,}\b/g, '[REDACTED]');
  out = out.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (out.length > limit) out = out.slice(0, limit).trimEnd();
  return out;
}

export function maskedTokenText(channel) {
  if (!channel || channel.token_set !== true) return '—';
  // Always render the literal mask; never trust token_masked or any other
  // server field to contain redacted data.
  return '****';
}

export function validateNotificationForm(form, mode = 'create') {
  const errors = {};
  const name = String(form?.name ?? '').trim();
  if (name === '') errors.name = 'nameRequired';

  const token = String(form?.bot_token ?? '').trim();
  if (mode === 'create' && token === '') {
    errors.bot_token = 'botTokenRequired';
  } else if (token !== '' && (token.length > MAX_TOKEN_LENGTH || !TOKEN_PATTERN.test(token))) {
    errors.bot_token = 'tokenInvalid';
  }

  const chat = parseChatIDsInput(form?.chat_ids_text);
  if (!chat.ok) errors.chat_ids = chat.errorKey;

  const severity = String(form?.min_severity ?? '').trim();
  if (!NOTIFICATION_SEVERITIES.includes(severity)) {
    errors.min_severity = 'minSeverityInvalid';
  }

  const incomingNotifyOn = Array.isArray(form?.notify_on) ? form.notify_on : [];
  const seen = new Set();
  const notifyOn = [];
  for (const raw of incomingNotifyOn) {
    const event = String(raw ?? '').trim();
    if (!NOTIFICATION_EVENTS.includes(event) || seen.has(event)) continue;
    seen.add(event);
    notifyOn.push(event);
  }
  if (notifyOn.length === 0) errors.notify_on = 'notifyOnRequired';

  const engagementFilter = parseStringListInput(form?.engagement_filter_text);
  if (
    engagementFilter.length > MAX_ENGAGEMENT_FILTER ||
    engagementFilter.some(
      (entry) => entry.length > MAX_ENGAGEMENT_FILTER_ENTRY || /[\u0000-\u001f\u007f]/.test(entry),
    )
  ) {
    errors.engagement_filter = 'engagementFilterInvalid';
  }

  if (Object.keys(errors).length > 0) {
    return {ok: false, errors, payload: null};
  }

  const payload = {
    name,
    kind: 'telegram',
    chat_ids: chat.ids,
    enabled: Boolean(form?.enabled),
    min_severity: severity,
    notify_on: notifyOn,
    engagement_filter: engagementFilter,
  };
  if (token !== '') payload.bot_token = token;
  return {ok: true, errors: {}, payload};
}

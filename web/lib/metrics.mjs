// Pure formatting and validation helpers for the V2 U6 system health
// dashboard and retention settings UI. No HTML or unsafe rendering here:
// callers pass returned strings as React text nodes.

// Byte sizes are formatted using binary units (base 1024) with B, KB, MB, GB,
// TB and PB labels. One fractional digit is shown for values >= 1 KB; whole
// numbers are used for bytes. Invalid, unknown or negative values return
// "N/A" so callers never render NaN or negative sizes.
export function formatBytes(value, locale) {
  if (
    typeof value !== 'number' ||
    !Number.isFinite(value) ||
    value < 0
  ) {
    return 'N/A';
  }
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  if (unit === 0) {
    return `${Math.round(size)} B`;
  }
  let formatted;
  try {
    formatted = new Intl.NumberFormat(locale || 'en', {
      maximumFractionDigits: 1,
      minimumFractionDigits: 0,
    }).format(size);
  } catch {
    formatted = String(Number(size.toFixed(1)));
  }
  return `${formatted} ${units[unit]}`;
}

// Percentage of used / total. Invalid, unknown, negative used or non-positive
// totals return "N/A". Values are clamped to the 0-100 range and rounded to
// at most one decimal place with a trailing ".0" omitted.
export function formatPercent(used, total) {
  if (
    typeof used !== 'number' ||
    typeof total !== 'number' ||
    !Number.isFinite(used) ||
    !Number.isFinite(total) ||
    used < 0 ||
    total <= 0
  ) {
    return 'N/A';
  }
  const raw = (used / total) * 100;
  const clamped = Math.max(0, Math.min(100, raw));
  const rounded = Math.round(clamped * 10) / 10;
  return `${rounded}%`;
}

// Non-negative count formatting. Invalid, unknown, negative or non-finite
// values return "N/A"; zero renders as "0". Numeric strings from form inputs
// are accepted when they parse to a finite non-negative number.
export function formatCount(value, locale) {
  let numeric;
  if (typeof value === 'number') {
    numeric = value;
  } else if (typeof value === 'string' && value.trim() !== '') {
    numeric = Number(value);
  } else {
    return 'N/A';
  }
  if (!Number.isFinite(numeric) || numeric < 0) {
    return 'N/A';
  }
  try {
    return new Intl.NumberFormat(locale || 'en', {maximumFractionDigits: 0}).format(numeric);
  } catch {
    return String(Math.round(numeric));
  }
}

// Backend retention bounds (internal/domain/retention.go).
export const RETENTION_DAY_MAX = 3650;
export const RETENTION_KEEP_MAX = 100;

const RETENTION_DAY_FIELDS = [
  'artifacts_orphan_days',
  'backup_max_age_days',
  'logs_max_age_days',
  'kb_pending_days',
  'report_days',
];

function parseNonNegativeInt(raw) {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 ? raw : null;
  }
  if (typeof raw !== 'string') return null;
  const text = raw.trim();
  if (!/^\d+$/.test(text)) return null;
  const parsed = Number(text);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

// validateRetentionDraft validates the editable form draft against the exact
// backend policy ranges: all fields required, non-negative whole numbers,
// day fields 0-3650, backup keep count 0-100, schedule_enabled boolean. Zero
// disables the corresponding cleanup category. Error values are translation
// message keys ("fieldInvalidDays" or "fieldInvalidKeep").
export function validateRetentionDraft(draft) {
  const errors = {};
  const days = {};
  for (const field of RETENTION_DAY_FIELDS) {
    const parsed = parseNonNegativeInt(draft?.[field]);
    if (parsed === null || parsed > RETENTION_DAY_MAX) {
      errors[field] = 'fieldInvalidDays';
    } else {
      days[field] = parsed;
    }
  }
  const keepParsed = parseNonNegativeInt(draft?.backup_keep_count);
  if (keepParsed === null || keepParsed > RETENTION_KEEP_MAX) {
    errors.backup_keep_count = 'fieldInvalidKeep';
  }
  if (Object.keys(errors).length > 0) {
    return {ok: false, errors, payload: null};
  }
  return {
    ok: true,
    errors: {},
    payload: {
      artifacts_orphan_days: days.artifacts_orphan_days,
      backup_keep_count: keepParsed,
      backup_max_age_days: days.backup_max_age_days,
      logs_max_age_days: days.logs_max_age_days,
      kb_pending_days: days.kb_pending_days,
      report_days: days.report_days,
      schedule_enabled: draft?.schedule_enabled === true,
    },
  };
}

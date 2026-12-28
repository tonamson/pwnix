// Pure formatting helpers. No HTML or unsafe rendering here: callers pass the
// returned strings as React text nodes.

import {capabilityStatusTone} from './v4Platform.mjs';

export type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

export type DateTimeInput = string | number | Date | null | undefined;

function toDate(value: DateTimeInput): Date | null {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'string' && value.trim().startsWith('0001-01-01')) {
    // Go zero time represents an unset timestamp in API responses.
    return null;
  }
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDateTime(
  value: DateTimeInput,
  options: {locale?: string; timeZone?: string} = {},
): string {
  const date = toDate(value);
  if (!date) return 'N/A';
  try {
    return new Intl.DateTimeFormat(options.locale, {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone: options.timeZone,
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export function formatDateTimeUTC(value: DateTimeInput, locale?: string): string {
  return formatDateTime(value, {locale, timeZone: 'UTC'});
}

export function formatDateTimeLocal(value: DateTimeInput, locale?: string): string {
  return formatDateTime(value, {locale});
}

export function formatDate(
  value: DateTimeInput,
  options: {locale?: string; timeZone?: string} = {},
): string {
  const date = toDate(value);
  if (!date) return 'N/A';
  try {
    return new Intl.DateTimeFormat(options.locale, {
      dateStyle: 'medium',
      timeZone: options.timeZone,
    }).format(date);
  } catch {
    return date.toISOString().slice(0, 10);
  }
}

export function formatNumber(value: number | string | null | undefined, locale?: string): string {
  if (value === null || value === undefined || value === '') return 'N/A';
  const numeric = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(numeric)) return 'N/A';
  try {
    return new Intl.NumberFormat(locale).format(numeric);
  } catch {
    return String(numeric);
  }
}

export function formatTokens(value: number | string | null | undefined, locale?: string): string {
  return formatNumber(value, locale);
}

export function formatCompactNumber(
  value: number | string | null | undefined,
  locale?: string,
): string {
  if (value === null || value === undefined || value === '') return 'N/A';
  const numeric = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(numeric)) return 'N/A';
  try {
    return new Intl.NumberFormat(locale, {notation: 'compact', maximumFractionDigits: 1}).format(
      numeric,
    );
  } catch {
    return String(numeric);
  }
}

export function formatBytes(value: number | null | undefined, locale?: string): string {
  if (value === null || value === undefined || !Number.isFinite(value) || value < 0) return 'N/A';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  const formatted = unit === 0 ? String(Math.round(size)) : formatNumber(Number(size.toFixed(1)), locale);
  return `${formatted} ${units[unit]}`;
}

export function truncate(value: string | null | undefined, maxLength = 80): string {
  if (!value) return '';
  if (maxLength <= 0) return '';
  if (value.length <= maxLength) return value;
  if (maxLength === 1) return '…';
  return `${value.slice(0, maxLength - 1)}…`;
}

// Readable fallback for enum-like values that have no translation entry yet:
// replaces machine separators with spaces and capitalizes the first letter so
// the UI never shows a bare snake_case/dotted token.
export function humanizeEnum(value: string | null | undefined): string {
  const text = (value ?? '').trim();
  if (!text) return 'N/A';
  const spaced = text.replace(/[._-]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (!spaced) return text;
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function statusTone(status: string | null | undefined): Tone {
  const key = (status ?? '').trim().toLowerCase();
  switch (key) {
    case 'active':
    case 'approved':
    case 'completed':
    case 'complete':
    case 'done':
    case 'succeeded':
    case 'success':
    case 'healthy':
    case 'ok':
    case 'connected':
    case 'verified':
    case 'passed':
    case 'online':
      return 'success';
    case 'pending':
    case 'draft':
    case 'paused':
    case 'pausing':
    case 'stopping':
    case 'queued':
    case 'waiting':
    case 'waiting_approval':
    case 'expired':
    case 'warning':
    case 'medium':
      return 'warning';
    case 'failed':
    case 'failure':
    case 'error':
    case 'denied':
    case 'rejected':
    case 'stopped':
    case 'cancelled':
    case 'canceled':
    case 'unhealthy':
    case 'offline':
    case 'blocked':
    case 'critical':
    case 'high':
      return 'danger';
    case 'running':
    case 'in_progress':
    case 'processing':
    case 'started':
    case 'new':
    case 'low':
    case 'info':
    case 'ready':
    case 'open':
      return 'info';
    default:
      // V4 platform statuses (validated, available, unavailable,
      // license_gated, quarantined, uploaded, planned, building, starting,
      // invalid, archived, revoked, skipped, unverified, ...) share the
      // generalized capability tone map so badges stay consistent across
      // settings and campaign panels.
      return capabilityStatusTone(key);
  }
}

export function severityTone(severity: string | null | undefined): Tone {
  const key = (severity ?? '').trim().toLowerCase();
  switch (key) {
    case 'critical':
    case 'high':
    case 'severe':
      return 'danger';
    case 'medium':
    case 'moderate':
    case 'warning':
      return 'warning';
    case 'low':
    case 'info':
    case 'informational':
      return 'info';
    case 'success':
    case 'ok':
      return 'success';
    default:
      return 'neutral';
  }
}

// Severity tone tuned for an at-a-glance hot->cool scale on findings lists and
// summaries: critical/high read as danger (red), medium as warning (amber), and
// low/info as neutral (grey) so the lower severities don't borrow the
// attention-grabbing "info"/primary colour. Prefer this over severityTone for
// severity badges and bars.
export function severityDisplayTone(severity: string | null | undefined): Tone {
  const key = (severity ?? '').trim().toLowerCase();
  switch (key) {
    case 'critical':
    case 'high':
    case 'severe':
      return 'danger';
    case 'medium':
    case 'moderate':
      return 'warning';
    default:
      return 'neutral';
  }
}

// Rank for sorting findings worst-first (critical = 0). Unknown severities sort
// last so they never jump ahead of a known high-severity finding.
export function severityRank(severity: string | null | undefined): number {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const idx = order.indexOf((severity ?? '').trim().toLowerCase());
  return idx === -1 ? order.length : idx;
}

// Shared helpers for the Runs list and RunView. Everything here returns plain
// strings/data that callers render as React text nodes (never raw HTML).

import {ApiError} from '@/lib/api';
import type {CaseItem} from '@/lib/types';

export const CASE_KINDS = ['observation', 'hypothesis', 'finding', 'question', 'note'] as const;

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    return err.code ? `${err.message} (${err.code})` : err.message;
  }
  if (err instanceof Error) return err.message;
  return String(err);
}

export function runStatusKey(status: string): string {
  const map: Record<string, string> = {
    queued: 'statusQueued',
    running: 'statusRunning',
    pausing: 'statusPausing',
    paused: 'statusPaused',
    stopping: 'statusStopping',
    stopped: 'statusStopped',
    completed: 'statusCompleted',
    failed: 'statusFailed',
  };
  return map[status] ?? '';
}

export function runOriginKey(origin: string): string {
  if (origin === 'api') return 'originApi';
  if (origin === 'supervisor') return 'originSupervisor';
  return '';
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

export function parseMaybeJSON(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return value;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

export function prettyJSON(value: unknown): string {
  if (value === null || value === undefined) return '';
  let current: unknown = value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed === '') return '';
    try {
      current = JSON.parse(trimmed);
    } catch {
      return value;
    }
  }
  try {
    const text = JSON.stringify(current, null, 2);
    if (!text || text === '{}' || text === '[]' || text === 'null') return '';
    return text;
  } catch {
    return '';
  }
}

export function truncateText(value: string, maxLen: number): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen)}…`;
}

export function textValue(value: unknown, maxLen = 600): string {
  const current = parseMaybeJSON(value);
  if (current === null || current === undefined) return '';
  if (typeof current === 'string') return truncateText(current, maxLen);
  if (typeof current === 'number' || typeof current === 'boolean') return String(current);
  if (Array.isArray(current)) {
    return truncateText(
      current
        .map((item) => textValue(item, maxLen))
        .filter((item) => item !== '')
        .join('\n'),
      maxLen,
    );
  }
  const record = asRecord(current);
  if (!record) return '';
  for (const key of ['text', 'summary', 'markdown', 'message', 'title', 'content', 'description']) {
    const candidate = record[key];
    if (typeof candidate === 'string' && candidate.trim() !== '') {
      return truncateText(candidate, maxLen);
    }
  }
  return truncateText(prettyJSON(record), maxLen);
}

export function reportFields(report: CaseItem): {summary: string; markdown: string} {
  const content = parseMaybeJSON(report.content_json);
  const record = asRecord(content);
  const summary = record && typeof record.summary === 'string' ? record.summary : '';
  const markdown =
    record && typeof record.markdown === 'string' ? record.markdown : textValue(content, 200000);
  return {summary, markdown};
}

export function groupCaseItems(items: CaseItem[]): Array<{kind: string; items: CaseItem[]}> {
  const groups = new Map<string, CaseItem[]>();
  for (const kind of CASE_KINDS) groups.set(kind, []);
  for (const item of items) {
    const kind = item.kind || 'note';
    const bucket = groups.get(kind);
    if (bucket) bucket.push(item);
    else groups.set(kind, [item]);
  }
  return Array.from(groups.entries())
    .filter(([, groupItems]) => groupItems.length > 0)
    .map(([kind, groupItems]) => ({kind, items: groupItems}));
}

export function snapshotNodeCount(snapshot: {nodes: unknown}): number | null {
  const parsed = parseMaybeJSON(snapshot.nodes);
  return Array.isArray(parsed) ? parsed.length : null;
}

export function snapshotEdgeCount(snapshot: {edges: unknown}): number | null {
  const parsed = parseMaybeJSON(snapshot.edges);
  return Array.isArray(parsed) ? parsed.length : null;
}

// Triggers a client-side download of a JSON document built from API data. The
// Blob URL is revoked on a short delay so browsers that start the download
// asynchronously (Firefox/Safari) can still read it after click() returns.
export function downloadJSON(filename: string, value: unknown): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const text = JSON.stringify(value, null, 2) ?? '{}';
  const blob = new Blob([text], {type: 'application/json'});
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

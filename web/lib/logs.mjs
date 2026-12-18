// Pure query/filename helpers for the Logs UI and API client.

// Audit JSONL export is bounded by the backend export cap, not by the audit
// table's page limit (default 100, max 500). Always request the full export
// window while preserving every other active filter.
export const AUDIT_EXPORT_LIMIT = 10000;

export function auditExportQuery(query = {}) {
  const source = query !== null && typeof query === 'object' ? query : {};
  const {limit: _pageLimit, ...filters} = source;
  return {...filters, limit: AUDIT_EXPORT_LIMIT};
}

export function defaultSystemLogFilename(file) {
  const name = typeof file === 'string' ? file.trim() : '';
  if (name === '') return 'system-logs.jsonl';
  return /\.jsonl(?:\.\d+)?$/i.test(name) ? name : `${name}.jsonl`;
}

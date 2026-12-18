// Pure report helpers shared by the Reports UI and Node tests. All helpers
// return plain data; callers render the result as React text nodes or pass it
// through SafeMarkdown (never raw HTML).

export const REPORT_LANGS = ['en', 'vi'];
export const CASE_ITEM_STATUS_VALUES = ['open', 'verified', 'rejected', 'closed'];

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function normalizeReportLang(value) {
  return value === 'vi' ? 'vi' : 'en';
}

// Accepts a CaseItem response, a raw content JSON string, or an already parsed
// content object and returns the content record or null.
export function parseReportContent(value) {
  let content = value;
  if (isRecord(content) && 'content_json' in content) {
    content = content.content_json;
  }
  if (typeof content === 'string') {
    const trimmed = content.trim();
    if (trimmed === '') return null;
    try {
      content = JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  return isRecord(content) ? content : null;
}

export function selectReportMarkdown(value, lang) {
  const record = parseReportContent(value);
  if (!record) return '';
  const vi = typeof record.markdown_vi === 'string' ? record.markdown_vi : '';
  const en = typeof record.markdown_en === 'string' ? record.markdown_en : '';
  const legacy = typeof record.markdown === 'string' ? record.markdown : '';
  if (normalizeReportLang(lang) === 'vi') {
    return vi.trim() !== '' ? vi : legacy.trim() !== '' ? legacy : en;
  }
  return en.trim() !== '' ? en : legacy.trim() !== '' ? legacy : vi;
}

function countOrNull(value) {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return Math.trunc(value);
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isFinite(parsed) && parsed >= 0) return Math.trunc(parsed);
  }
  return null;
}

function listLength(value) {
  return Array.isArray(value) ? value.length : 0;
}

export function reportSummaryFields(value) {
  const record = parseReportContent(value) ?? {};
  const model = isRecord(record.model) ? record.model : null;
  const verified =
    countOrNull(record.verified_findings) ?? (model ? listLength(model.verified_findings) : 0);
  const unverified =
    countOrNull(record.unverified_findings) ??
    (model ? listLength(model.unverified_findings) : 0);
  const rejected =
    countOrNull(record.rejected_findings) ??
    (model ? listLength(model.rejected_findings) : 0);
  let persistence = '';
  if (record.persistence === 'present' || record.persistence === 'not_performed') {
    persistence = record.persistence;
  } else if (model && typeof model.persistence_not_performed === 'boolean') {
    persistence = model.persistence_not_performed ? 'not_performed' : 'present';
  }
  const graphMmd =
    typeof record.graph_mmd === 'string' && record.graph_mmd.trim() !== ''
      ? record.graph_mmd
      : model && isRecord(model.graph) && typeof model.graph.mermaid === 'string'
        ? model.graph.mermaid
        : '';
  const warnings =
    model && Array.isArray(model.warnings)
      ? model.warnings.filter((item) => typeof item === 'string' && item.trim() !== '')
      : [];
  return {
    summary: typeof record.summary === 'string' ? record.summary : '',
    markdownEn: typeof record.markdown_en === 'string' ? record.markdown_en : '',
    markdownVi: typeof record.markdown_vi === 'string' ? record.markdown_vi : '',
    markdown: typeof record.markdown === 'string' ? record.markdown : '',
    verified,
    unverified,
    rejected,
    persistence,
    graphMmd,
    model,
    warnings,
  };
}

function normalizeCitation(raw) {
  if (!isRecord(raw)) return null;
  const cveId = typeof raw.cve_id === 'string' ? raw.cve_id : '';
  const title = typeof raw.title === 'string' ? raw.title : '';
  const id = typeof raw.id === 'string' ? raw.id : '';
  const url = typeof raw.url === 'string' ? raw.url : '';
  const label = cveId || title || id || url;
  if (label === '') return null;
  return {id, cve_id: cveId, title, url, label};
}

function normalizeFinding(raw, sectionStatus) {
  if (!isRecord(raw)) return null;
  const cves = Array.isArray(raw.cve_refs)
    ? raw.cve_refs.map(normalizeCitation).filter(Boolean)
    : [];
  return {
    id: typeof raw.id === 'string' ? raw.id : '',
    title: typeof raw.title === 'string' ? raw.title : '',
    severity: typeof raw.severity === 'string' ? raw.severity : '',
    affected_asset: typeof raw.affected_asset === 'string' ? raw.affected_asset : '',
    confidence: typeof raw.confidence === 'string' ? raw.confidence : '',
    verification_status:
      typeof raw.verification_status === 'string' && raw.verification_status !== ''
        ? raw.verification_status
        : sectionStatus,
    provenance_agent: typeof raw.provenance_agent === 'string' ? raw.provenance_agent : '',
    provenance_node: typeof raw.provenance_node === 'string' ? raw.provenance_node : '',
    summary: typeof raw.summary === 'string' ? raw.summary : '',
    cve_refs: cves,
  };
}

function normalizeFindings(raw, status) {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((item) => normalizeFinding(item, status))
    .filter((item) => item !== null);
}

export function reportFindingSections(model) {
  const source = isRecord(model) ? model : {};
  return {
    verified: normalizeFindings(source.verified_findings, 'verified'),
    unverified: normalizeFindings(source.unverified_findings, 'unverified'),
    rejected: normalizeFindings(source.rejected_findings, 'rejected'),
  };
}

export function caseItemStatusPayload(status) {
  if (!CASE_ITEM_STATUS_VALUES.includes(status)) {
    throw new Error('invalid case item status');
  }
  return {status};
}

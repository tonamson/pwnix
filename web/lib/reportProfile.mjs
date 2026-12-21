// Pure U4 report profile / PoC payload builders shared by the UI and Node
// tests. No browser globals or React imports.

export const REPORT_PROFILES = [
  'bug_bounty',
  'client_redteam',
  'apt_attack',
  'technical_writeup',
];

export const REPORT_LANGUAGES = ['en', 'vi'];

export const REPORT_PROFILE_LABEL_KEYS = {
  bug_bounty: 'profileBugBounty',
  client_redteam: 'profileClientRedteam',
  apt_attack: 'profileAptAttack',
  technical_writeup: 'profileTechnicalWriteup',
};

export function isValidReportProfile(profile) {
  return REPORT_PROFILES.includes(profile);
}

export function isValidReportLanguage(language) {
  return REPORT_LANGUAGES.includes(language);
}

export function buildReportProfilePayload(input = {}) {
  const payload = {
    engagement_id: String(input.engagement_id ?? '').trim(),
    run_id: String(input.run_id ?? '').trim(),
    profile: isValidReportProfile(input.profile) ? input.profile : 'bug_bounty',
    language: isValidReportLanguage(input.language) ? input.language : 'en',
    require_narrative: Boolean(input.require_narrative),
  };
  if (payload.run_id === '') delete payload.run_id;
  return payload;
}

export function buildReportExportApprovalPayload(input = {}) {
  const payload = {
    approval_kind: 'report_export',
    report_run_id: String(input.report_run_id ?? '').trim(),
    format: String(input.format ?? 'zip').trim() || 'zip',
    language: isValidReportLanguage(input.language) ? input.language : 'en',
    include_evidence: input.include_evidence !== false,
    redact_pii: input.redact_pii !== false,
  };
  return payload;
}

export function buildPOCReplayApprovalPayload(input = {}) {
  const payload = {
    approval_kind: 'poc_replay',
    poc_id: String(input.poc_id ?? '').trim(),
    mode: String(input.mode ?? 'lab_replica').trim(),
    interpreter: String(input.interpreter ?? '').trim(),
    args: Array.isArray(input.args)
      ? input.args.map((arg) => String(arg))
      : [],
  };
  const findingId = String(input.finding_id ?? '').trim();
  if (findingId !== '') payload.finding_id = findingId;
  const targetRef = String(input.target_ref ?? '').trim();
  if (targetRef !== '') payload.target_ref = targetRef;
  const packageId = String(input.package_id ?? '').trim();
  if (packageId !== '') payload.package_id = packageId;
  if (Number.isInteger(input.timeout_s) && input.timeout_s > 0) {
    payload.timeout_s = input.timeout_s;
  }
  return payload;
}

export function buildPOCReplayRequestPayload(input = {}) {
  const approvalId = String(input.approval_id ?? '').trim();
  const approvalHash = String(input.approval_hash ?? '').trim();
  if (!approvalId || !approvalHash) {
    throw new Error('approval_required');
  }
  const payload = {
    mode: String(input.mode ?? 'lab_replica').trim(),
    interpreter: String(input.interpreter ?? '').trim(),
    args: Array.isArray(input.args)
      ? input.args.map((arg) => String(arg))
      : [],
    approval_id: approvalId,
    approval_hash: approvalHash,
  };
  const findingId = String(input.finding_id ?? '').trim();
  if (findingId !== '') payload.finding_id = findingId;
  const targetRef = String(input.target_ref ?? '').trim();
  if (targetRef !== '') payload.target_ref = targetRef;
  if (Number.isInteger(input.timeout_s) && input.timeout_s > 0) {
    payload.timeout_s = input.timeout_s;
  }
  return payload;
}

export function buildPOCPackagePayload(input = {}) {
  return {redact_pii: input.redact_pii !== false};
}

export function parseReplayArgsInput(raw) {
  const text = String(raw ?? '').trim();
  if (text === '') return [];
  if (text.startsWith('[')) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) {
        return parsed.map((item) => String(item));
      }
    } catch {
      return null;
    }
    return null;
  }
  return text.split(/\s+/).filter(Boolean);
}

export function buildSupervisorReportLink(engagementId, reportRunId) {
  const params = new URLSearchParams();
  const engagement = String(engagementId ?? '').trim();
  const runId = String(reportRunId ?? '').trim();
  if (engagement) params.set('engagement_id', engagement);
  if (runId) params.set('report_run_id', runId);
  const query = params.toString();
  return `/reports${query ? `?${query}` : ''}`;
}

export function buildReportProfileQuery(input = {}) {
  const params = new URLSearchParams();
  for (const key of [
    'engagement_id',
    'run_id',
    'report_run_id',
    'profile',
    'language',
  ]) {
    const value = String(input[key] ?? '').trim();
    if (value) params.set(key, value);
  }
  const query = params.toString();
  return `/reports${query ? `?${query}` : ''}`;
}

export function reportPreviewSummary(preview) {
  if (!preview || typeof preview !== 'object') {
    return {
      verified_findings: 0,
      unverified_findings: 0,
      headings: [],
      blocks: [],
      markdown: '',
      summary: '',
      narrative_status: '',
      input_hash: '',
    };
  }
  return {
    verified_findings: Number(preview.verified_findings ?? 0),
    unverified_findings: Number(preview.unverified_findings ?? 0),
    headings: Array.isArray(preview.headings)
      ? preview.headings.filter((h) => typeof h === 'string')
      : [],
    blocks: Array.isArray(preview.blocks) ? preview.blocks : [],
    markdown: typeof preview.markdown === 'string' ? preview.markdown : '',
    summary: typeof preview.summary === 'string' ? preview.summary : '',
    narrative_status:
      typeof preview.narrative_status === 'string' ? preview.narrative_status : '',
    input_hash: typeof preview.input_hash === 'string' ? preview.input_hash : '',
  };
}

export function reportLanguageIndependent(uiLocale, reportLanguage) {
  return isValidReportLanguage(reportLanguage) ? reportLanguage : 'en';
}

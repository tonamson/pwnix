// Pure helpers for finding chain list/graph rendering. All string output is
// untrusted display data intended for React text nodes, never raw HTML.

export const CHAIN_STATUSES = ['candidate', 'verified', 'rejected'];
export const FINDING_STATUSES = ['candidate', 'unverified', 'verified', 'rejected'];

export const CHAIN_STATUS_LABEL_KEYS = {
  candidate: 'statusCandidate',
  verified: 'statusVerified',
  rejected: 'statusRejected',
};

export const FINDING_STATUS_LABEL_KEYS = {
  candidate: 'findingStatusCandidate',
  unverified: 'findingStatusUnverified',
  verified: 'findingStatusVerified',
  rejected: 'findingStatusRejected',
};

export const CHAIN_SEVERITY_LABEL_KEYS = {
  info: 'severityInfo',
  low: 'severityLow',
  medium: 'severityMedium',
  high: 'severityHigh',
  critical: 'severityCritical',
};

export const STEP_ROLE_LABEL_KEYS = {
  step: 'roleStep',
  member: 'roleMember',
};

export function chainStatusLabelKey(status) {
  return CHAIN_STATUS_LABEL_KEYS[String(status ?? '').trim().toLowerCase()] ?? '';
}

export function findingStatusLabelKey(status) {
  return FINDING_STATUS_LABEL_KEYS[String(status ?? '').trim().toLowerCase()] ?? '';
}

export function severityLabelKey(severity) {
  return CHAIN_SEVERITY_LABEL_KEYS[String(severity ?? '').trim().toLowerCase()] ?? '';
}

export function stepRoleLabelKey(role) {
  return STEP_ROLE_LABEL_KEYS[String(role ?? '').trim().toLowerCase()] ?? '';
}

export function chainStatusTone(status) {
  const key = String(status ?? '').trim().toLowerCase();
  if (key === 'verified') return 'success';
  if (key === 'candidate') return 'warning';
  if (key === 'rejected') return 'danger';
  return 'neutral';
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

function asRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value
    : null;
}

function uniqueStrings(items) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    if (typeof item !== 'string') continue;
    const value = item.trim();
    if (!value || seen.has(value)) continue;
    seen.add(value);
    out.push(value);
  }
  return out;
}

export function normalizeSteps(chain) {
  const steps = Array.isArray(chain?.steps) ? chain.steps : [];
  return steps
    .filter(
      (step) =>
        step &&
        typeof step === 'object' &&
        typeof step.finding_id === 'string' &&
        step.finding_id.trim() !== '',
    )
    .slice()
    .sort((a, b) => {
      const left = Number.isFinite(Number(a.seq)) ? Number(a.seq) : 0;
      const right = Number.isFinite(Number(b.seq)) ? Number(b.seq) : 0;
      return left - right;
    });
}

export function indexFindings(findings) {
  const map = new Map();
  if (!Array.isArray(findings)) return map;
  for (const finding of findings) {
    if (finding && typeof finding === 'object' && typeof finding.id === 'string' && finding.id !== '') {
      map.set(finding.id, finding);
    }
  }
  return map;
}

export function isChainSafeForScope(chain, findings, scope = {}) {
  if (!chain || typeof chain !== 'object') return false;
  if (typeof chain.id !== 'string' || chain.id.trim() === '') return false;
  const engagementId = typeof scope.engagementId === 'string' ? scope.engagementId.trim() : '';
  const runId = typeof scope.runId === 'string' ? scope.runId.trim() : '';
  if (engagementId && chain.engagement_id !== engagementId) return false;
  if (runId && chain.run_id !== runId) return false;
  const steps = normalizeSteps(chain);
  if (steps.length === 0) return false;
  const findingByID = indexFindings(findings);
  for (const step of steps) {
    if (typeof step.chain_id === 'string' && step.chain_id !== '' && step.chain_id !== chain.id) {
      return false;
    }
    const finding = findingByID.get(step.finding_id);
    if (!finding) return false;
    if (finding.engagement_id !== chain.engagement_id) return false;
    if (engagementId && finding.engagement_id !== engagementId) return false;
    if (chain.run_id && finding.run_id && finding.run_id !== chain.run_id) return false;
    if (runId && finding.run_id && finding.run_id !== runId) return false;
  }
  return true;
}

export function safeChainsForScope(chains, findings, scope = {}) {
  if (!Array.isArray(chains)) return [];
  return chains.filter((chain) => isChainSafeForScope(chain, findings, scope));
}

export function parseEvidenceRefs(step) {
  const parsed = parseJSONValue(step?.evidence_ref_json);
  const refs = [];
  const artifactIds = [];
  if (!Array.isArray(parsed)) return {refs: [], artifactIds: []};
  for (const item of parsed) {
    if (typeof item === 'string') {
      refs.push(item);
      continue;
    }
    const record = asRecord(item);
    if (!record) continue;
    if (typeof record.evidence === 'string') refs.push(record.evidence);
    if (typeof record.artifact_id === 'string') artifactIds.push(record.artifact_id);
    else if (typeof record.id === 'string') artifactIds.push(record.id);
  }
  return {refs: uniqueStrings(refs), artifactIds: uniqueStrings(artifactIds)};
}

export function parseVerificationRecord(chain) {
  const parsed = parseJSONValue(chain?.verification_record_json);
  const record = asRecord(parsed);
  const valid = record !== null;
  const source = record ?? {};
  const str = (key) => (typeof source[key] === 'string' ? source[key].trim() : '');
  const list = (key) =>
    Array.isArray(source[key])
      ? uniqueStrings(source[key].filter((item) => typeof item === 'string'))
      : [];
  const replayPasses = Array.isArray(source.replay_passes)
    ? source.replay_passes
        .map((item) => asRecord(item))
        .filter((item) => item !== null)
        .map((item) => ({
          findingId: typeof item.finding_id === 'string' ? item.finding_id.trim() : '',
          pocRunId: typeof item.poc_run_id === 'string' ? item.poc_run_id.trim() : '',
          artifactId: typeof item.artifact_id === 'string' ? item.artifact_id.trim() : '',
          mode: typeof item.mode === 'string' ? item.mode.trim() : '',
        }))
    : [];
  return {
    valid,
    memberFindingIDs: list('member_finding_ids'),
    replayPOCRunIDs: list('replay_poc_run_ids'),
    replayArtifactIDs: list('replay_artifact_ids'),
    evidenceIDs: list('evidence_ids'),
    reproductionArtifactIDs: list('reproduction_artifact_ids'),
    mode: str('mode'),
    demonstratedImpact: str('demonstrated_impact'),
    demonstratedSeverity: str('demonstrated_severity'),
    verifiedBy: str('verified_by'),
    approvalID: str('approval_id'),
    approvalHash: str('approval_hash'),
    consumedRef: str('consumed_ref'),
    verifiedAt: str('verified_at'),
    replayPasses,
  };
}

export function parsePrerequisites(chain) {
  const parsed = parseJSONValue(chain?.prerequisites_json);
  if (!Array.isArray(parsed)) return [];
  return uniqueStrings(parsed.filter((item) => typeof item === 'string'));
}

// Severity ranking for "how high did a chain escalate". Mirrors the finding
// palette order (critical is strongest). Unknown severities rank below info.
const CHAIN_SEVERITY_RANK = {info: 1, low: 2, medium: 3, high: 4, critical: 5};

// Summarise, across the already scope-filtered chains, how far findings were
// escalated: how many chains exist, how many are verified, the deepest chain
// (step count), how many distinct findings took part, and the highest severity
// any chain reached. Pure + defensive so it is safe on untrusted API data.
export function chainEscalationStats(chains) {
  const list = Array.isArray(chains) ? chains : [];
  const findingIds = new Set();
  let verifiedChains = 0;
  let maxSteps = 0;
  let topSeverity = '';
  let topRank = 0;
  for (const chain of list) {
    if (!chain || typeof chain !== 'object') continue;
    if (String(chain.status ?? '').trim().toLowerCase() === 'verified') verifiedChains += 1;
    const steps = normalizeSteps(chain);
    if (steps.length > maxSteps) maxSteps = steps.length;
    for (const step of steps) findingIds.add(step.finding_id);
    const sev = String(chain.chain_severity ?? '').trim().toLowerCase();
    const rank = CHAIN_SEVERITY_RANK[sev] ?? 0;
    if (rank > topRank) {
      topRank = rank;
      topSeverity = sev;
    }
  }
  return {
    totalChains: list.length,
    verifiedChains,
    maxSteps,
    findingsInChains: findingIds.size,
    topSeverity,
  };
}

export function collectChainEvidence(chain, steps) {
  const record = parseVerificationRecord(chain);
  const artifactIds = [];
  const evidenceIds = [];
  if (typeof chain?.verification_artifact_id === 'string' && chain.verification_artifact_id.trim()) {
    artifactIds.push(chain.verification_artifact_id.trim());
  }
  artifactIds.push(...record.replayArtifactIDs);
  artifactIds.push(...record.reproductionArtifactIDs);
  for (const id of record.evidenceIDs) evidenceIds.push(id);
  for (const step of normalizeSteps({steps})) {
    const refs = parseEvidenceRefs(step);
    for (const id of refs.artifactIds) artifactIds.push(id);
  }
  return {
    artifactIds: uniqueStrings(artifactIds),
    evidenceIds: uniqueStrings(evidenceIds),
  };
}

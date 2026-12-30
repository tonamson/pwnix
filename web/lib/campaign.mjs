// Pure framework-free helpers for the V3 Campaign Concierge UI. Kept in plain
// ESM so node:test exercises the real filtering, payload, masking and abort
// cleanup decisions instead of only grepping component source.

export const LAB_SEED_MASK = '[MASKED:lab_seed]';

function asRecord(value) {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value;
  }
  return null;
}

function prettyValue(value) {
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '';
  }
}

export function filterCoverageItems(items, filters = {}) {
  const list = Array.isArray(items) ? items : [];
  const kind = typeof filters.kind === 'string' ? filters.kind.trim() : '';
  const status = typeof filters.status === 'string' ? filters.status.trim() : '';
  const runId = typeof filters.runId === 'string' ? filters.runId.trim() : '';
  return list.filter((item) => {
    if (!item || typeof item !== 'object') return false;
    if (kind && item.kind !== kind) return false;
    if (status && item.status !== status) return false;
    if (runId && item.run_id !== runId) return false;
    return true;
  });
}

export function coverageCounts(items) {
  const list = Array.isArray(items) ? items : [];
  return {
    total: list.length,
    openGaps: list.filter((item) => ['untested', 'in_progress', 'blocked'].includes(item?.status)).length,
    chains: list.filter((item) => item?.kind === 'chain_candidate').length,
    goals: list.filter((item) => item?.kind === 'impact_goal').length,
    leads: list.filter((item) => item?.kind === 'recon_lead').length,
  };
}

export function maskSeedRows(spec) {
  const record = asRecord(spec);
  const accounts = record && Array.isArray(record.seed_accounts) ? record.seed_accounts : [];
  return accounts.flatMap((raw) => {
    const account = asRecord(raw);
    if (!account) return [];
    const role = typeof account.role === 'string' ? account.role : 'user';
    return [{role, username: LAB_SEED_MASK, credential: LAB_SEED_MASK}];
  });
}

export function validateLabCreateInput(input = {}) {
  const sourceArtifactId = typeof input.sourceArtifactId === 'string' ? input.sourceArtifactId.trim() : '';
  if (!sourceArtifactId) return {ok: false, errorKey: 'labCreateRequiresSource'};
  const serviceName = typeof input.serviceName === 'string' ? input.serviceName.trim() : '';
  if (!serviceName) return {ok: false, errorKey: 'labServiceNameRequired'};
  const port = Number(input.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return {ok: false, errorKey: 'labPortInvalid'};
  }
  return {
    ok: true,
    payload: {
      kind: 'source_build',
      source_artifact_id: sourceArtifactId,
      service_name: serviceName,
      port,
    },
  };
}

export function buildLabPromotePayload(opsecPlan) {
  const opsec = typeof opsecPlan === 'string' ? opsecPlan.trim() : '';
  if (!opsec) return null;
  return {opsec_plan: opsec};
}

export function briefField(brief, key) {
  const record = asRecord(brief?.brief);
  if (!record) return '';
  const value = record[key];
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map((item) => (typeof item === 'string' ? item : prettyValue(item))).join(', ');
  if (value !== null && value !== undefined) return prettyValue(value);
  return '';
}

export function planGoalText(plan) {
  const reason = asRecord(plan?.reason);
  const direct = asRecord(plan?.plan);
  for (const record of [reason, direct]) {
    if (!record) continue;
    for (const key of ['goal_summary', 'goal', 'objective', 'summary', 'title']) {
      const value = record[key];
      if (typeof value === 'string' && value.trim() !== '') return value;
    }
  }
  return '';
}

export function convergenceSummary(value) {
  const record = asRecord(value);
  if (!record || Object.keys(record).length === 0) return null;
  return {
    passed: record.passed === true,
    gaps: Array.isArray(record.gaps) ? record.gaps.length : 0,
    hash: typeof record.audit_hash === 'string' ? record.audit_hash : '',
  };
}

export function isAbortError(error, signal) {
  if (signal && signal.aborted) return true;
  return Boolean(error && typeof error === 'object' && error.name === 'AbortError');
}

// createAbortableTask runs an async loader with an AbortController and returns
// its signal plus an idempotent abort function. Errors are swallowed after the
// loader has handled/reporting them, so effect cleanup never leaves unhandled
// rejections when a request is aborted or a component unmounts.
export function createAbortableTask(task) {
  const controller = new AbortController();
  let settled = false;
  let result;
  try {
    result = typeof task === 'function' ? task(controller.signal) : undefined;
  } catch {
    result = undefined;
  }
  const promise = Promise.resolve(result)
    .catch(() => undefined)
    .finally(() => {
      settled = true;
    });
  return {
    signal: controller.signal,
    abort() {
      if (!controller.signal.aborted) controller.abort();
    },
    isSettled() {
      return settled;
    },
    promise,
  };
}

export function closeSSESubscription(subscription) {
  if (!subscription || typeof subscription.close !== 'function') return false;
  subscription.close();
  return true;
}

// Campaign lifecycle states (see internal/domain/campaign.go CampaignStatus).
const CAMPAIGN_RUNNING_STATES = new Set(['planned', 'iterating', 'reporting']);
const CAMPAIGN_TERMINAL_STATES = new Set(['converged', 'completed', 'stopped']);
// Highest-to-lowest severity, matching severity.mjs SEVERITY_ORDER.
const VERDICT_SEVERITY_RANK = ['critical', 'high', 'medium', 'low', 'info'];

// campaignVerdict distills "hacked or not" for the compact result card. It is a
// pure function of the campaign state plus the report finding sections
// (verified/unverified/rejected). Pass sections = null when no report model has
// been built yet; the verdict then reflects the lifecycle state alone.
//
// kinds: hacked | inconclusive | clean | running | pending | paused | blocked | unknown
export function campaignVerdict({state, sections} = {}) {
  const status = typeof state === 'string' ? state : '';
  const hasReport = sections != null && typeof sections === 'object';
  const verified = hasReport && Array.isArray(sections.verified) ? sections.verified : [];
  const unverified = hasReport && Array.isArray(sections.unverified) ? sections.unverified : [];
  const verifiedCount = verified.length;

  let topSeverity = '';
  for (const sev of VERDICT_SEVERITY_RANK) {
    if (verified.some((f) => (f?.severity ?? '').trim().toLowerCase() === sev)) {
      topSeverity = sev;
      break;
    }
  }

  if (verifiedCount > 0) return {kind: 'hacked', verifiedCount, topSeverity};
  if (status === '' || status === 'draft') return {kind: 'pending', verifiedCount: 0, topSeverity: ''};
  if (status === 'paused' || status === 'blocked') return {kind: status, verifiedCount: 0, topSeverity: ''};
  if (CAMPAIGN_RUNNING_STATES.has(status)) return {kind: 'running', verifiedCount: 0, topSeverity: ''};
  if (CAMPAIGN_TERMINAL_STATES.has(status)) {
    // Terminal but the rollup report has not been fetched/built yet: still
    // "finalizing" rather than a confirmed clean result.
    if (!hasReport) return {kind: 'running', verifiedCount: 0, topSeverity: ''};
    return {
      kind: unverified.length > 0 ? 'inconclusive' : 'clean',
      verifiedCount: 0,
      topSeverity: '',
    };
  }
  return {kind: 'unknown', verifiedCount: 0, topSeverity: ''};
}

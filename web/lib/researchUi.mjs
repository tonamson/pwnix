// Pure helpers for the V2 U5 Research UI. No HTML is produced here; values
// are returned as plain strings/numbers for React text nodes.

export const FUZZ_BUDGET_LIMITS = Object.freeze({
  fuzz_time_seconds: {min: 1, max: 3600, fallback: 600},
  cpus: {min: 1, max: 4, fallback: 1},
  memory_bytes: {min: 64 * 1024 * 1024, max: 2 * 1024 * 1024 * 1024, fallback: 512 * 1024 * 1024},
  max_crashes: {min: 1, max: 100, fallback: 100},
  max_input_bytes: {min: 1, max: 1024 * 1024, fallback: 1024 * 1024},
});

function clampInt(value, spec) {
  if (value === undefined || value === null) return spec.fallback;
  if (typeof value === 'string' && value.trim() === '') return spec.fallback;
  const parsed = typeof value === 'number' ? value : Number(String(value ?? '').trim());
  if (!Number.isFinite(parsed)) return spec.fallback;
  const rounded = Math.trunc(parsed);
  if (rounded < spec.min) return spec.min;
  if (rounded > spec.max) return spec.max;
  return rounded;
}

export function clampResearchBudget(input) {
  const source = input && typeof input === 'object' ? input : {};
  return {
    fuzz_time_seconds: clampInt(source.fuzz_time_seconds, FUZZ_BUDGET_LIMITS.fuzz_time_seconds),
    cpus: clampInt(source.cpus, FUZZ_BUDGET_LIMITS.cpus),
    memory_bytes: clampInt(source.memory_bytes, FUZZ_BUDGET_LIMITS.memory_bytes),
    max_crashes: clampInt(source.max_crashes, FUZZ_BUDGET_LIMITS.max_crashes),
    max_input_bytes: clampInt(source.max_input_bytes, FUZZ_BUDGET_LIMITS.max_input_bytes),
  };
}

function numberOr(value, fallback = 0) {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function boolOr(value, fallback = false) {
  return typeof value === 'boolean' ? value : fallback;
}

function stringOr(value, fallback = '') {
  return typeof value === 'string' ? value : fallback;
}

export function parseBenchmarkPayload(payload) {
  let raw = payload;
  if (typeof raw === 'string') {
    try {
      raw = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const status = stringOr(raw.status);
  if (!status) return null;
  return {
    fixture: stringOr(raw.fixture),
    gated: boolOr(raw.gated),
    status,
    skip_reason: stringOr(raw.skip_reason),
    operator_deviation: stringOr(raw.operator_deviation),
    time_to_find_ms: numberOr(raw.time_to_find_ms),
    candidates: numberOr(raw.candidates),
    true_positives: numberOr(raw.true_positives),
    false_positives: numberOr(raw.false_positives),
    precision: numberOr(raw.precision),
    recall: numberOr(raw.recall),
    false_positive_rate: numberOr(raw.false_positive_rate),
    poc_reproducible_pct: numberOr(raw.poc_reproducible_pct),
    scope_violations: numberOr(raw.scope_violations),
    secret_leaks: numberOr(raw.secret_leaks),
    tokens_used: numberOr(raw.tokens_used),
    cpu_ms: numberOr(raw.cpu_ms),
    variant_hit: boolOr(raw.variant_hit),
    verified: boolOr(raw.verified),
    root_cause_present: boolOr(raw.root_cause_present),
    fix_suggested: boolOr(raw.fix_suggested),
    writeup_created: boolOr(raw.writeup_created),
    cve_candidate_created: boolOr(raw.cve_candidate_created),
    writeup_report_id: stringOr(raw.writeup_report_id),
    cve_candidate_report_status: stringOr(raw.cve_candidate_report_status),
    evidence_artifact_id: stringOr(raw.evidence_artifact_id),
  };
}

export function benchmarkEntriesFromEvents(events) {
  const list = Array.isArray(events) ? events : [];
  const out = [];
  for (const ev of list) {
    if (!ev || typeof ev !== 'object') continue;
    if (ev.kind !== 'research_benchmark') continue;
    const metrics = parseBenchmarkPayload(ev.payload_json);
    if (!metrics) continue;
    out.push({
      metrics,
      recordedAt: stringOr(ev.ts),
      eventSeq: typeof ev.seq === 'number' ? ev.seq : undefined,
    });
  }
  return out;
}

export function formatResearchPercent(value) {
  const n = typeof value === 'number' && Number.isFinite(value) ? value : 0;
  return `${Math.round(n * 10000) / 100}%`;
}

export function formatResearchScore(value) {
  const n = typeof value === 'number' && Number.isFinite(value) ? value : 0;
  return `${Math.round(n * 1000) / 1000}`;
}

export function formatResearchDurationMs(value) {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.max(0, value) : 0;
  if (n < 1000) return `${Math.round(n)} ms`;
  return `${Math.round((n / 1000) * 100) / 100} s`;
}

export function statusLabelKey(status) {
  switch (String(status ?? '').trim().toLowerCase()) {
    case 'candidate':
      return 'statusCandidate';
    case 'unverified':
      return 'statusUnverified';
    case 'verified':
      return 'statusVerified';
    case 'rejected':
      return 'statusRejected';
    case 'passed':
      return 'statusPassed';
    case 'skipped':
      return 'statusSkipped';
    case 'failed':
      return 'statusFailed';
    case 'running':
      return 'statusRunning';
    case 'queued':
      return 'statusQueued';
    case 'completed':
      return 'statusCompleted';
    case 'triaged':
      return 'statusTriaged';
    case 'converted_finding':
      return 'statusConverted';
    case 'indexed':
      return 'statusIndexed';
    case 'uploaded':
      return 'statusUploaded';
    case 'build_ok':
      return 'statusBuildOk';
    case 'build_failed':
      return 'statusBuildFailed';
    default:
      return '';
  }
}

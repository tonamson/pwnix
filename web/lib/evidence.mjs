// Scoped evidence display policy and helpers (ATEC boundary).
// Target evidence is required proof: masked in lists, exposed in detail/report,
// with reveal/copy/download. Operator secrets are never renderable. Lab seeds
// stay masked unless captured/promoted as target evidence. This is the ONLY
// module allowed to implement value masking.
export const SECRET_CLASSES = ['operator', 'target_evidence', 'lab_seed'];
export const EVIDENCE_SURFACES = ['list', 'detail', 'report'];

const POLICIES = {
  target_evidence: {
    list: {renderable: true, maskedByDefault: true, reveal: true, copy: true, download: true, badgeKey: 'evidenceTarget'},
    detail: {renderable: true, maskedByDefault: false, reveal: true, copy: true, download: true, badgeKey: 'evidenceTarget'},
    report: {renderable: true, maskedByDefault: false, reveal: true, copy: true, download: true, badgeKey: 'evidenceTarget'},
  },
  operator: {
    list: {renderable: false, maskedByDefault: true, reveal: false, copy: false, download: false, badgeKey: 'evidenceRestricted'},
    detail: {renderable: false, maskedByDefault: true, reveal: false, copy: false, download: false, badgeKey: 'evidenceRestricted'},
    report: {renderable: false, maskedByDefault: true, reveal: false, copy: false, download: false, badgeKey: 'evidenceRestricted'},
  },
  lab_seed: {
    list: {renderable: true, maskedByDefault: true, reveal: false, copy: false, download: false, badgeKey: 'evidenceLabSeed'},
    detail: {renderable: true, maskedByDefault: true, reveal: false, copy: false, download: false, badgeKey: 'evidenceLabSeed'},
    report: {renderable: true, maskedByDefault: true, reveal: false, copy: false, download: false, badgeKey: 'evidenceLabSeed'},
  },
};

function normalizeClass(secretClass) {
  const value = String(secretClass ?? '').trim().toLowerCase();
  return SECRET_CLASSES.includes(value) ? value : 'operator';
}

function normalizeSurface(surface) {
  const value = String(surface ?? '').trim().toLowerCase();
  return EVIDENCE_SURFACES.includes(value) ? value : 'list';
}

export function displayPolicy(secretClass, surface) {
  const cls = normalizeClass(secretClass);
  const surf = normalizeSurface(surface);
  return {...POLICIES[cls][surf]};
}

export function isTargetEvidence(secretClass) {
  return normalizeClass(secretClass) === 'target_evidence';
}

export function isOperatorSecret(secretClass) {
  return normalizeClass(secretClass) === 'operator';
}

export function isLabSeed(secretClass) {
  return normalizeClass(secretClass) === 'lab_seed';
}

// Fixed bullets plus a length indicator; never includes any prefix of the
// value, so the concealed state cannot leak content.
export function maskEvidence(value) {
  const text = String(value ?? '');
  const length = Array.from(text).length;
  return `${'•'.repeat(12)} (${length})`;
}

export function accessEventPayload(artifactId, action = 'copy', surface = 'evidence') {
  void artifactId;
  return {action, surface};
}

export function contentPath(artifactId, purpose = 'download') {
  const id = encodeURIComponent(String(artifactId ?? ''));
  const p = purpose === 'reveal' ? 'reveal' : 'download';
  return `/api/v1/artifacts/${id}/content?purpose=${p}`;
}

export function accessPath(artifactId) {
  return `/api/v1/artifacts/${encodeURIComponent(String(artifactId ?? ''))}/access`;
}

export function accessSurfaceForEvidence(surface) {
  const s = normalizeSurface(surface);
  return s === 'report' ? 'report' : 'evidence';
}

export function hashPrefix(sha256, length = 12) {
  const raw = String(sha256 ?? '').trim();
  if (!raw) return '';
  return raw.slice(0, Math.max(4, Math.min(length, raw.length)));
}

// Pure framework-free helpers for the V4 platform settings, evidence viewer
// and app artifact UI. Kept in plain ESM so Node tests execute the real
// status/error/reveal decisions instead of only grepping component source.

export const ARTIFACT_TARGET_KINDS = [
  'mobile_android',
  'mobile_ios',
  'desktop_electron',
  'desktop_native',
  'game_iap',
];

export const PLATFORM_LAB_KINDS = ['mobile', 'desktop', 'iap', 'xenforo'];

export const PLATFORM_LAB_PROFILES = [
  'lab-android-emulator',
  'lab-android-device',
  'lab-ios-static',
  'lab-electron',
  'lab-windows-qemu',
  'lab-linux-native',
  'lab-game-iap',
  'lab-xenforo',
];

export const CAPABILITY_STATUSES = [
  'available',
  'unavailable',
  'license_gated',
  'unverified',
  'skipped',
];

export const TARGET_KIND_LABEL_KEYS = {
  mobile_android: 'targetKindMobileAndroid',
  mobile_ios: 'targetKindMobileIos',
  desktop_electron: 'targetKindDesktopElectron',
  desktop_native: 'targetKindDesktopNative',
  game_iap: 'targetKindGameIAP',
};

export const LAB_KIND_LABEL_KEYS = {
  mobile: 'labKindMobile',
  desktop: 'labKindDesktop',
  iap: 'labKindIAP',
  xenforo: 'labKindXenforo',
};

const CAPABILITY_STATUS_KEYS = {
  available: 'statusAvailable',
  unavailable: 'statusUnavailable',
  license_gated: 'statusLicenseGated',
  unverified: 'statusUnverified',
  skipped: 'statusSkipped',
};

const CAPABILITY_STATUS_TONES = {
  available: 'success',
  unavailable: 'danger',
  license_gated: 'warning',
  unverified: 'warning',
  skipped: 'neutral',
};

const STATUS_LABEL_KEYS = {
  declared: 'statusDeclared',
  pulling: 'statusPulling',
  verified: 'statusVerified',
  available: 'statusAvailable',
  unavailable: 'statusUnavailable',
  license_gated: 'statusLicenseGated',
  skipped: 'statusSkipped',
  disabled: 'statusDisabled',
  queued: 'statusQueued',
  running: 'statusRunning',
  completed: 'statusCompleted',
  failed: 'statusFailed',
  stopped: 'statusStopped',
  ready: 'statusReady',
  captured: 'statusCaptured',
  retained: 'statusRetained',
  report_included: 'statusReportIncluded',
  purged: 'statusPurged',
  active: 'statusActive',
  authorized: 'statusAuthorized',
  pending: 'statusPending',
  offline: 'statusOffline',
  revoked: 'statusRevoked',
  expired: 'statusExpired',
  consumed: 'statusConsumed',
  issued: 'statusIssued',
  replayed: 'statusReplayed',
  rejected: 'statusRejected',
  created: 'statusCreated',
  paid: 'statusPaid',
  granted: 'statusGranted',
  refunded: 'statusRefunded',
  cancelled: 'statusCancelled',
  draft: 'statusDraft',
  reset: 'statusReset',
};

export function capabilityStatusKey(status) {
  const key = String(status ?? '').trim().toLowerCase();
  return CAPABILITY_STATUS_KEYS[key] ?? '';
}

export function capabilityStatusTone(status) {
  const key = capabilityStatusKey(status);
  return key ? CAPABILITY_STATUS_TONES[String(status ?? '').trim().toLowerCase()] ?? 'neutral' : 'neutral';
}

// statusLabelKey only maps known server enum values to translations. Unknown
// values return '' so the UI humanizes the raw API value and never invents
// availability.
export function statusLabelKey(status) {
  const key = String(status ?? '').trim().toLowerCase();
  return STATUS_LABEL_KEYS[key] ?? '';
}

export function artifactUploadErrorKey(error) {
  const status = Number(
    error && typeof error === 'object' && 'status' in error ? error.status : 0,
  );
  const code =
    error && typeof error === 'object' && typeof error.code === 'string' ? error.code : '';
  if (status === 413 || code === 'app_artifact_too_large') {
    return 'uploadErrorTooLarge';
  }
  if (status === 415 || code === 'app_artifact_unsupported') {
    return 'uploadErrorUnsupported';
  }
  return '';
}

export function evidenceCanReveal(row) {
  if (!row || typeof row !== 'object') return false;
  const id = typeof row.id === 'string' ? row.id.trim() : '';
  return id !== '' && row.raw_available === true;
}

export function artifactUploadValidation(draft) {
  const errors = {};
  const targetKind = typeof draft?.target_kind === 'string' ? draft.target_kind.trim() : '';
  if (!ARTIFACT_TARGET_KINDS.includes(targetKind)) {
    errors.target_kind = 'artifactTargetKindRequired';
  }
  if (!draft?.file) {
    errors.file = 'artifactFileRequired';
  }
  const note =
    typeof draft?.authorization_note === 'string' ? draft.authorization_note.trim() : '';
  if (!note) {
    errors.authorization_note = 'artifactNoteRequired';
  }
  return errors;
}

export function parseCommaList(value) {
  const parts = Array.isArray(value) ? value : String(value ?? '').split(',');
  const out = [];
  const seen = new Set();
  for (const part of parts) {
    const item = String(part ?? '').trim();
    if (!item || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function labCreatePayload(draft) {
  const kind = typeof draft?.kind === 'string' ? draft.kind.trim() : '';
  const payload = {kind};
  for (const field of ['target_id', 'app_artifact_id', 'profile', 'iap_fixture_id']) {
    const value = typeof draft?.[field] === 'string' ? draft[field].trim() : '';
    if (value) payload[field] = value;
  }
  const goals = parseCommaList(draft?.required_goals);
  if (goals.length > 0) payload.required_goals = goals;
  return payload;
}

export function mitmCanStop(status) {
  const key = String(status ?? '').trim().toLowerCase();
  return key !== 'stopped' && key !== 'failed';
}

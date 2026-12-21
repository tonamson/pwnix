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

// Only the Task 14 API-supported command for each target kind is offered.
// The engine adapter has a wider internal allowlist, but POST
// /campaigns/{id}/rea-analyses rejects anything except the command derived for
// the artifact target kind.
export const REA_ANALYSIS_COMMANDS = [
  'inspect-artifact',
  'analyze-javascript-application',
  'inspect-android-package',
];

export function allowedCommandsForTargetKind(targetKind) {
  const kind = typeof targetKind === 'string' ? targetKind.trim() : '';
  switch (kind) {
    case 'mobile_android':
      return ['inspect-android-package'];
    case 'desktop_electron':
      return ['analyze-javascript-application'];
    case 'mobile_ios':
    case 'desktop_native':
    case 'game_iap':
      return ['inspect-artifact'];
    default:
      return [];
  }
}

const STATUS_LABEL_KEYS = {
  declared: 'statusDeclared',
  pulling: 'statusPulling',
  verified: 'statusVerified',
  available: 'statusAvailable',
  unavailable: 'statusUnavailable',
  license_gated: 'statusLicenseGated',
  unverified: 'statusUnverified',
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
  uploaded: 'statusUploaded',
  validated: 'statusValidated',
  quarantined: 'statusQuarantined',
  planned: 'statusPlanned',
  building: 'statusBuilding',
  starting: 'statusStarting',
  stopping: 'statusStopping',
  archived: 'statusArchived',
  invalid: 'statusInvalid',
  // V5 crypto proof, plan and transfer statuses.
  requested: 'statusRequested',
  discovering: 'statusDiscovering',
  previewed: 'statusPreviewed',
  approval_pending: 'statusApprovalPending',
  approved: 'statusApproved',
  denied: 'statusDenied',
  executing: 'statusExecuting',
  broadcast: 'statusBroadcast',
  waived: 'statusWaived',
  blocked: 'statusBlocked',
  signed: 'statusSigned',
  confirmed: 'statusConfirmed',
  partial: 'statusPartial',
  reverted: 'statusReverted',
};

const STATUS_TONES = {
  available: 'success',
  verified: 'success',
  completed: 'success',
  active: 'success',
  authorized: 'success',
  validated: 'success',
  approved: 'success',
  confirmed: 'success',
  denied: 'danger',
  ready: 'success',
  paid: 'success',
  granted: 'success',
  captured: 'success',
  retained: 'success',
  report_included: 'success',
  unavailable: 'danger',
  failed: 'danger',
  rejected: 'danger',
  invalid: 'danger',
  revoked: 'danger',
  blocked: 'danger',
  reverted: 'danger',
  quarantined: 'warning',
  expired: 'warning',
  license_gated: 'warning',
  unverified: 'warning',
  pending: 'warning',
  approval_pending: 'warning',
  queued: 'warning',
  stopping: 'warning',
  partial: 'warning',
  refunded: 'warning',
  replayed: 'warning',
  consumed: 'warning',
  uploaded: 'info',
  running: 'info',
  pulling: 'info',
  starting: 'info',
  building: 'info',
  created: 'info',
  issued: 'info',
  requested: 'info',
  discovering: 'info',
  previewed: 'info',
  executing: 'info',
  broadcast: 'info',
  signed: 'info',
  declared: 'neutral',
  skipped: 'neutral',
  disabled: 'neutral',
  archived: 'neutral',
  stopped: 'neutral',
  offline: 'neutral',
  draft: 'neutral',
  reset: 'neutral',
  cancelled: 'neutral',
  planned: 'neutral',
  waived: 'neutral',
  purged: 'neutral',
};

export const KNOWN_STATUS_VALUES = Object.keys(STATUS_LABEL_KEYS);

export function capabilityStatusKey(status) {
  return statusLabelKey(status);
}

export function capabilityStatusTone(status) {
  const key = statusLabelKey(status);
  if (!key) return 'neutral';
  const normalized = String(status ?? '').trim().toLowerCase();
  return STATUS_TONES[normalized] ?? 'neutral';
}

// statusLabelKey only maps known server enum values to translations. Unknown
// values return '' so the UI humanizes the raw API value and never invents
// availability.
export function statusLabelKey(status) {
  const key = String(status ?? '').trim().toLowerCase();
  return STATUS_LABEL_KEYS[key] ?? '';
}

export function reaAnalysisValidation(draft) {
  const errors = {};
  const artifactId = typeof draft?.artifact_id === 'string' ? draft.artifact_id.trim() : '';
  if (!artifactId) {
    errors.artifact_id = 'artifactIdRequired';
  }
  const targetKind = typeof draft?.target_kind === 'string' ? draft.target_kind.trim() : '';
  if (targetKind && !ARTIFACT_TARGET_KINDS.includes(targetKind)) {
    errors.target_kind = 'targetKindInvalid';
  }
  const command = typeof draft?.command === 'string' ? draft.command.trim() : '';
  if (command) {
    const allowed = allowedCommandsForTargetKind(targetKind);
    if (allowed.length === 0 || !allowed.includes(command)) {
      errors.command = 'commandInvalid';
    }
  }
  for (const field of ['max_bytes', 'timeout_seconds']) {
    const raw = draft?.[field];
    if (raw === undefined || raw === null || String(raw).trim() === '') continue;
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      errors[field] = field === 'max_bytes' ? 'maxBytesInvalid' : 'timeoutSecondsInvalid';
    }
  }
  return errors;
}

export function reaAnalysisCreatePayload(draft) {
  const artifactId = typeof draft?.artifact_id === 'string' ? draft.artifact_id.trim() : '';
  const payload = {artifact_id: artifactId};
  for (const field of [
    'provider_id',
    'target_kind',
    'run_id',
    'node_id',
    'scope_ref',
    'approval_id',
    'finding_id',
    'command',
  ]) {
    const value = typeof draft?.[field] === 'string' ? draft[field].trim() : '';
    if (value) payload[field] = value;
  }
  for (const field of ['max_bytes', 'timeout_seconds']) {
    const raw = draft?.[field];
    if (raw === undefined || raw === null || String(raw).trim() === '') continue;
    const parsed = Number(raw);
    if (Number.isInteger(parsed) && parsed > 0) {
      payload[field] = parsed;
    }
  }
  return payload;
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

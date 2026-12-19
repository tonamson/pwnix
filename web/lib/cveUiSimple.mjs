// Pure, framework-free helpers for the simplified CVE Curator and CVE Library
// UI. Kept in plain ESM so Node tests execute the real availability and label
// decisions instead of only grepping component source.

const STATUS_LABEL_KEYS = {
  pending: 'statusPending',
  ready: 'statusReady',
  needs_review: 'statusNeedsReview',
  stale: 'statusStale',
};

const STATUS_HELP_KEYS = {
  pending: 'statusPendingHelp',
  ready: 'statusReadyHelp',
  needs_review: 'statusNeedsReviewHelp',
  stale: 'statusStaleHelp',
};

const SEVERITY_LABEL_KEYS = {
  critical: 'severityCritical',
  high: 'severityHigh',
  medium: 'severityMedium',
  low: 'severityLow',
  none: 'severityNone',
};

export function statusLabelKey(status) {
  return STATUS_LABEL_KEYS[String(status ?? '').trim().toLowerCase()] ?? '';
}

export function statusHelpKey(status) {
  return STATUS_HELP_KEYS[String(status ?? '').trim().toLowerCase()] ?? '';
}

export function severityLabelKey(severity) {
  return SEVERITY_LABEL_KEYS[String(severity ?? '').trim().toLowerCase()] ?? '';
}

export function scanAvailability({
  enabled = false,
  paused = false,
  activeRun = false,
  activeJob = false,
  pausedRun = false,
} = {}) {
  if (!enabled) {
    return {blocked: true, hintKey: 'curatorScanDisabledHint'};
  }
  if (paused) {
    return {blocked: true, hintKey: 'curatorScanPausedHint'};
  }
  if (activeRun || activeJob || pausedRun) {
    return {blocked: true, hintKey: 'curatorScanBusyHint'};
  }
  return {blocked: false, hintKey: ''};
}

export function scanErrorKey(status) {
  return status === 409 ? 'curatorScanConflict' : 'curatorScanFailed';
}

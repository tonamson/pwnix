// Pure UI helpers for V2 U3 sessions/C2, cloud resources and cleanup panels.
// They map API enums to message keys and normalize approval/cap error details
// so components never render raw machine enums or secret values.

export const SESSION_STATUS_KEYS = Object.freeze({
  creating: 'statusCreating',
  running: 'statusRunning',
  stopped: 'statusStopped',
  failed: 'statusFailed',
  cleaned: 'statusCleaned',
});

export function sessionStatusKey(status) {
  return SESSION_STATUS_KEYS[String(status || '').trim().toLowerCase()] ?? '';
}

export const SESSION_HEALTH_KEYS = Object.freeze({
  starting: 'healthStarting',
  healthy: 'healthHealthy',
  unhealthy: 'healthUnhealthy',
  unknown: 'healthUnknown',
});

export function sessionHealthKey(health) {
  return SESSION_HEALTH_KEYS[String(health || '').trim().toLowerCase()] ?? 'healthUnknown';
}

export const SERVICE_KIND_KEYS = Object.freeze({
  c2: 'kindC2',
  pivot: 'kindPivot',
  service: 'kindService',
});

export function serviceKindKey(kind) {
  return SERVICE_KIND_KEYS[String(kind || '').trim().toLowerCase()] ?? '';
}

export const SESSION_OP_KEYS = Object.freeze({
  start: 'opStart',
  health: 'opHealth',
  rotate: 'opRotate',
  stop: 'opStop',
  exec: 'opExec',
  file_upload: 'opFileUpload',
  file_download: 'opFileDownload',
  service_action: 'opServiceAction',
  listener: 'opListener',
  route: 'opRoute',
});

export const SESSION_OPS = Object.freeze([
  'service_action',
  'listener',
  'route',
  'start',
  'health',
  'rotate',
  'stop',
  'exec',
  'file_upload',
  'file_download',
]);

export function sessionOpKey(op) {
  return SESSION_OP_KEYS[String(op || '').trim()] ?? '';
}

export const SESSION_ACTION_STATUS_KEYS = Object.freeze({
  pending: 'actionStatusPending',
  running: 'actionStatusRunning',
  done: 'actionStatusDone',
  failed: 'actionStatusFailed',
  denied: 'actionStatusDenied',
});

export function sessionActionStatusKey(status) {
  return SESSION_ACTION_STATUS_KEYS[String(status || '').trim().toLowerCase()] ?? '';
}

export const CLEANUP_STATUS_KEYS = Object.freeze({
  pending: 'statusPending',
  running: 'statusRunning',
  done: 'statusDone',
  failed: 'statusFailed',
  skipped: 'statusSkipped',
});

export function cleanupStatusKey(status) {
  return CLEANUP_STATUS_KEYS[String(status || '').trim().toLowerCase()] ?? '';
}

export const CLOUD_RESOURCE_STATUS_KEYS = Object.freeze({
  discovered: 'statusDiscovered',
  created: 'statusCreated',
  deleted: 'statusDeleted',
  orphaned: 'statusOrphaned',
});

export function cloudResourceStatusKey(status) {
  return CLOUD_RESOURCE_STATUS_KEYS[String(status || '').trim().toLowerCase()] ?? '';
}

export const TACTIC_KEYS = Object.freeze({
  'reconnaissance': 'tacticReconnaissance',
  'resource-development': 'tacticResourceDevelopment',
  'initial-access': 'tacticInitialAccess',
  'execution': 'tacticExecution',
  'persistence': 'tacticPersistence',
  'privilege-escalation': 'tacticPrivilegeEscalation',
  'defense-evasion': 'tacticDefenseEvasion',
  'credential-access': 'tacticCredentialAccess',
  'discovery': 'tacticDiscovery',
  'lateral-movement': 'tacticLateralMovement',
  'collection': 'tacticCollection',
  'command-and-control': 'tacticCommandAndControl',
  'exfiltration': 'tacticExfiltration',
  'impact': 'tacticImpact',
});

export const ATTACK_TACTICS = Object.freeze(Object.keys(TACTIC_KEYS));

export function tacticKey(tactic) {
  return TACTIC_KEYS[String(tactic || '').trim().toLowerCase()] ?? '';
}

export function providerKey(provider) {
  switch (String(provider || '').trim().toLowerCase()) {
    case 'aws':
      return 'providerAWS';
    case 'azure':
      return 'providerAzure';
    case 'gcp':
      return 'providerGCP';
    default:
      return '';
  }
}

export function metricKey(metric) {
  switch (String(metric || '').trim().toLowerCase()) {
    case 'sessions':
      return 'capMetricSessions';
    case 'vms':
      return 'capMetricVMs';
    case 'actions':
      return 'capMetricActions';
    case 'cloud_resources':
      return 'capMetricCloudResources';
    default:
      return '';
  }
}

export function parseJsonObjectInput(text) {
  const raw = String(text ?? '').trim();
  if (raw === '') return {ok: true, value: {}};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {ok: false, error: 'invalid'};
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {ok: false, error: 'object'};
  }
  return {ok: true, value: parsed};
}

export function buildSessionActionBody({
  op,
  action = '',
  input = {},
  credentialRef = '',
  approvalId = '',
  approvalHash = '',
}) {
  const cleanOp = String(op ?? '').trim();
  const body = {op: cleanOp};
  const cleanAction = String(action ?? '').trim();
  if (cleanAction) body.action = cleanAction;
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    body.input = input;
  } else {
    body.input = {};
  }
  const ref = String(credentialRef ?? '').trim();
  if (ref) body.credential_ref = ref;
  if (approvalId && approvalHash) {
    body.approval_id = String(approvalId);
    body.approval_hash = String(approvalHash);
  }
  return body;
}

export function stepUpFromError(error) {
  if (!error || typeof error !== 'object') return null;
  if (error.code !== 'step_up_required') return null;
  const details = error.details && typeof error.details === 'object' ? error.details : {};
  const requiredApprovals = Array.isArray(details.requiredApprovals)
    ? details.requiredApprovals.filter(
        (item) =>
          item &&
          typeof item === 'object' &&
          typeof item.approvalId === 'string' &&
          item.approvalId !== '' &&
          typeof item.approvalHash === 'string' &&
          item.approvalHash !== '',
      )
    : [];
  let approvalId = typeof details.approvalId === 'string' ? details.approvalId : '';
  let approvalHash = typeof details.approvalHash === 'string' ? details.approvalHash : '';
  if ((!approvalId || !approvalHash) && requiredApprovals.length > 0) {
    approvalId = requiredApprovals[0].approvalId;
    approvalHash = requiredApprovals[0].approvalHash;
  }
  if (!approvalId || !approvalHash) return null;
  const requiredClasses = Array.isArray(details.requiredClasses)
    ? details.requiredClasses.filter((item) => typeof item === 'string' && item.trim() !== '')
    : [];
  const reason = typeof details.reason === 'string' ? details.reason : '';
  const result = {
    approvalId,
    approvalHash,
    requiredClasses,
    reason: reason || (typeof error.message === 'string' ? error.message : ''),
  };
  if (requiredApprovals.length > 0) {
    result.requiredApprovals = requiredApprovals;
  }
  return result;
}

export function capFromError(error) {
  if (!error || typeof error !== 'object' || error.code !== 'cap_reached') return null;
  const details = error.details && typeof error.details === 'object' ? error.details : {};
  return {
    metric: typeof details.metric === 'string' ? details.metric : '',
    limit: typeof details.limit === 'number' ? details.limit : undefined,
    value: typeof details.value === 'number' ? details.value : undefined,
  };
}

export function maskedSecretText(credential) {
  if (!credential || typeof credential !== 'object') return '—';
  const hasSecret = Boolean(credential.has_secret || credential.secret_set);
  if (!hasSecret) return '—';
  if (typeof credential.secret_masked === 'string' && credential.secret_masked.trim() !== '') {
    return credential.secret_masked;
  }
  return '****';
}

export function cleanupReportSummary(report) {
  const source = report && typeof report === 'object' ? report : {};
  const attestation =
    source.attestation && typeof source.attestation === 'object' ? source.attestation : {};
  const actions = Array.isArray(source.actions) ? source.actions : [];
  const counts = {total: actions.length, done: 0, failed: 0, pending: 0, running: 0, skipped: 0};
  for (const action of actions) {
    const status = String(action?.status || '').trim().toLowerCase();
    if (status in counts && status !== 'total') counts[status] += 1;
  }
  return {
    allDone: Boolean(source.all_done),
    total: typeof attestation.total === 'number' ? attestation.total : counts.total,
    done: typeof attestation.done === 'number' ? attestation.done : counts.done,
    failed: typeof attestation.failed === 'number' ? attestation.failed : counts.failed,
    pending: typeof attestation.pending === 'number' ? attestation.pending : counts.pending,
    running: typeof attestation.running === 'number' ? attestation.running : counts.running,
    skipped: typeof attestation.skipped === 'number' ? attestation.skipped : counts.skipped,
    actions,
    attestation,
  };
}

export function isAllowedQueryId(value) {
  return typeof value === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(value);
}

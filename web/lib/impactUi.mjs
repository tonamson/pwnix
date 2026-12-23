// Pure UI helpers for the Autonomous Impact Maximization A8 campaign UI.
// No HTML, secrets or API calls here: components render the returned strings
// as React text nodes and map fixed API enums to message keys.

export const IMPACT_STATUS_KEYS = Object.freeze({
  running: 'statusRunning',
  approval_wait: 'statusApprovalWait',
  completed: 'statusCompleted',
  stalled: 'statusStalled',
  budget_exhausted: 'statusBudgetExhausted',
  stopped: 'statusStopped',
});

export function impactStatusKey(status) {
  return IMPACT_STATUS_KEYS[String(status || '').trim().toLowerCase()] ?? '';
}

export function impactStatusTone(status) {
  const normalized = String(status || '').trim().toLowerCase();
  if (normalized === 'completed') return 'success';
  if (normalized === 'approval_wait' || normalized === 'stalled') return 'warning';
  if (normalized === 'budget_exhausted') return 'danger';
  if (normalized === 'stopped') return 'neutral';
  return 'info';
}

export const IMPACT_STOP_REASON_KEYS = Object.freeze({
  goals_complete: 'stopGoalsComplete',
  no_available_actions: 'stopNoAvailableActions',
  campaign_stalled: 'stopStalled',
  campaign_budget_exhausted: 'stopBudgetExhausted',
  approval_wait: 'stopApprovalWait',
  campaign_stopped: 'stopStopped',
  planner_post_action_error: 'stopPostActionError',
});

export function impactStopReasonKey(reason) {
  return IMPACT_STOP_REASON_KEYS[String(reason || '').trim().toLowerCase()] ?? '';
}

export function impactStopReasonTone(reason) {
  const normalized = String(reason || '').trim().toLowerCase();
  if (normalized === 'goals_complete') return 'success';
  if (normalized === 'campaign_stalled' || normalized === 'approval_wait') return 'warning';
  if (normalized === 'campaign_budget_exhausted' || normalized === 'planner_post_action_error') {
    return 'danger';
  }
  return 'neutral';
}

export const IMPACT_GOAL_KEYS = Object.freeze({
  info_exposure: 'goalInfoExposure',
  auth_or_session_abuse: 'goalAuthOrSessionAbuse',
  account_takeover_user: 'goalAccountTakeoverUser',
  account_takeover_admin: 'goalAccountTakeoverAdmin',
  privilege_escalation: 'goalPrivilegeEscalation',
  rce_code_execution: 'goalRceCodeExecution',
  data_exfil_db_source_env: 'goalDataExfilDbSourceEnv',
  secret_private_key_flag_exfil: 'goalSecretPrivateKeyFlagExfil',
  crypto_wallet_compromise_sweep: 'goalCryptoWalletCompromiseSweep',
  persistence_control: 'goalPersistenceControl',
  payment_or_entitlement_abuse: 'goalPaymentOrEntitlementAbuse',
  currency_or_item_minting: 'goalCurrencyOrItemMinting',
  player_data_breach: 'goalPlayerDataBreach',
  admin_backoffice_takeover: 'goalAdminBackofficeTakeover',
  server_rce: 'goalServerRce',
  source_db_env_exfil: 'goalSourceDbEnvExfil',
  ato_user: 'goalAtoUser',
  ato_admin: 'goalAtoAdmin',
});

export function impactGoalKey(goal) {
  return IMPACT_GOAL_KEYS[String(goal || '').trim()] ?? '';
}

export function impactAlertKind(status, stopReason, cleanupComplete) {
  const reason = String(stopReason || '').trim().toLowerCase();
  const state = String(status || '').trim().toLowerCase();
  if (reason === 'campaign_budget_exhausted' || state === 'budget_exhausted') return 'budget';
  if (reason === 'campaign_stalled' || state === 'stalled') return 'stalled';
  if (reason === 'approval_wait' || state === 'approval_wait') return 'approval';
  if (cleanupComplete === false && (state === 'stopped' || state === 'completed')) return 'cleanup';
  return '';
}

export function impactBudgetPercent(used, limit) {
  const u = Number(used);
  const l = Number(limit);
  if (!Number.isFinite(u) || !Number.isFinite(l) || l <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((u / l) * 100)));
}

export function formatImpactDurationMs(value) {
  const ms = Number(value);
  if (!Number.isFinite(ms) || ms < 0) return '0 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} s`;
  const minutes = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return `${minutes}m ${rem}s`;
}

export function formatImpactPercent(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return '0%';
  const clamped = Math.max(0, Math.min(1, numeric));
  return `${Math.round(clamped * 100)}%`;
}

export function normalizeImpactReasonInput(value) {
  const raw = String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return raw.slice(0, 128);
}

// Shared helpers for the Runs list and RunView. Everything here returns plain
// strings/data that callers render as React text nodes (never raw HTML).

import {ApiError} from '@/lib/api';
import type {CaseItem} from '@/lib/types';

export const CASE_KINDS = ['observation', 'hypothesis', 'finding', 'question', 'note'] as const;

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    return err.code ? `${err.message} (${err.code})` : err.message;
  }
  if (err instanceof Error) return err.message;
  return String(err);
}

export function runStatusKey(status: string): string {
  const map: Record<string, string> = {
    queued: 'statusQueued',
    running: 'statusRunning',
    pausing: 'statusPausing',
    paused: 'statusPaused',
    stopping: 'statusStopping',
    stopped: 'statusStopped',
    completed: 'statusCompleted',
    failed: 'statusFailed',
  };
  return map[status] ?? '';
}

export function runOriginKey(origin: string): string {
  if (origin === 'api') return 'originApi';
  if (origin === 'supervisor') return 'originSupervisor';
  return '';
}

// Maps stored event kind / actor identifiers (both the canonical dotted
// constants in internal/domain/event.go and the snake_case kinds emitted by the
// engine) to message keys under the `Events` namespace. Unknown values fall
// back to humanizeEnum in the UI.
export const EVENT_KIND_LABEL_KEYS: Record<string, string> = {
  'run.created': 'kindRunCreated',
  run_created: 'kindRunCreated',
  'run.status': 'kindRunStatus',
  run_started: 'kindRunStarted',
  run_completed: 'kindRunCompleted',
  run_failed: 'kindRunFailed',
  'run.paused': 'kindRunPaused',
  run_paused: 'kindRunPaused',
  'run.resumed': 'kindRunResumed',
  run_resume_requested: 'kindResumeRequested',
  pause_requested: 'kindPauseRequested',
  stop_requested: 'kindStopRequested',
  budget_exceeded: 'kindBudgetExceeded',
  'run.stopped': 'kindRunStopped',
  run_stopped: 'kindRunStopped',
  'plan.updated': 'kindPlanUpdated',
  plan_created: 'kindPlanCreated',
  'node.status': 'kindNodeStatus',
  node_started: 'kindNodeStarted',
  node_done: 'kindNodeDone',
  node_failed: 'kindNodeFailed',
  'tool.call': 'kindToolCall',
  tool_call: 'kindToolCall',
  'tool.result': 'kindToolResult',
  tool_result: 'kindToolResult',
  approval: 'kindApproval',
  approval_requested: 'kindApprovalRequested',
  approval_decided: 'kindApprovalDecided',
  'supervisor.turn': 'kindSupervisorTurn',
  supervisor_turn: 'kindSupervisorTurn',
  supervisor_reply: 'kindSupervisorReply',
  supervisor_message: 'kindSupervisorMessage',
  supervisor_tool_denied: 'kindSupervisorToolDenied',
  assistant_message: 'kindAssistantMessage',
  assistant_reply: 'kindAssistantReply',
  assistant_action: 'kindAssistantAction',
  assistant_action_proposed: 'kindAssistantActionProposed',
  assistant_action_succeeded: 'kindAssistantActionSucceeded',
  assistant_action_failed: 'kindAssistantActionFailed',
  assistant_action_rejected: 'kindAssistantActionRejected',
  run_control_proposed: 'kindRunControlProposed',
  'worker.report': 'kindWorkerReport',
  'case.item': 'kindCaseItem',
  'graph.snapshot': 'kindGraphSnapshot',
  graph_snapshot: 'kindGraphSnapshot',
  report_created: 'kindReportCreated',
  checkpoint: 'kindCheckpoint',
  'provider.call': 'kindProviderCall',
  rate_limit: 'kindRateLimit',
  rate_limit_exceeded: 'kindRateLimitExceeded',
  'cve.candidate': 'kindCVECandidate',
  'kb.hit': 'kindKnowledgeBaseHit',
  'system.boot': 'kindSystemBoot',
  system_boot: 'kindSystemBoot',
  'operator.action': 'kindOperatorAction',
  'operator.note': 'kindOperatorNote',
  case_item_status_updated: 'kindCaseItemStatusUpdated',
  report_rebuilt: 'kindReportRebuilt',
  report_exported: 'kindReportExported',
  engagement_report_exported: 'kindEngagementReportExported',
  audit_log_exported: 'kindAuditLogExported',
  system_logs_exported: 'kindSystemLogsExported',
  // V4 mobile/desktop/game-IAP/REA platform events.
  rea_analysis_queued: 'kindREAAnalysisQueued',
  rea_analysis_started: 'kindREAAnalysisStarted',
  rea_analysis_completed: 'kindREAAnalysisCompleted',
  rea_analysis_failed: 'kindREAAnalysisFailed',
  rea_analysis_skipped: 'kindREAAnalysisSkipped',
  capability_probe_started: 'kindCapabilityProbeStarted',
  capability_probe_completed: 'kindCapabilityProbeCompleted',
  capability_skip: 'kindCapabilitySkip',
  app_artifact_uploaded: 'kindAppArtifactUploaded',
  app_artifact_validated: 'kindAppArtifactValidated',
  app_artifact_rejected: 'kindAppArtifactRejected',
  target_evidence_captured: 'kindTargetEvidenceCaptured',
  target_evidence_read: 'kindTargetEvidenceRead',
  target_evidence_read_denied: 'kindTargetEvidenceReadDenied',
  target_evidence_verified: 'kindTargetEvidenceVerified',
  target_evidence_verify_rejected: 'kindTargetEvidenceVerifyRejected',
  target_evidence_purged: 'kindTargetEvidencePurged',
  platform_lab_created: 'kindPlatformLabCreated',
  platform_lab_started: 'kindPlatformLabStarted',
  platform_lab_action_requested: 'kindPlatformLabActionRequested',
  platform_lab_replay_passed: 'kindPlatformLabReplayPassed',
  platform_lab_replay_failed: 'kindPlatformLabReplayFailed',
  platform_lab_cleanup: 'kindPlatformLabCleanup',
  iap_replay_started: 'kindIAPReplayStarted',
  iap_fixture_reset: 'kindIAPFixtureReset',
  iap_proof_recorded: 'kindIAPProofRecorded',
  impact_goal_verified: 'kindImpactGoalVerified',
  live_promotion_granted: 'kindLivePromotionGranted',
  live_promotion_denied: 'kindLivePromotionDenied',
  platform_target_created: 'kindPlatformTargetCreated',
  mobile_device_registered: 'kindMobileDeviceRegistered',
  mobile_app_authorization_created: 'kindMobileAppAuthorizationCreated',
  rea_settings_updated: 'kindREASettingsUpdated',
  tool_profile_verified: 'kindToolProfileVerified',
  mitm_session_started: 'kindMITMSessionStarted',
  mitm_session_stopped: 'kindMITMSessionStopped',
  // V5 crypto impact proof, evidence and settings events.
  crypto_settings_updated: 'kindCryptoSettingsUpdated',
  crypto_config_updated: 'kindCryptoConfigUpdated',
  crypto_destination_registered: 'kindCryptoDestinationRegistered',
  crypto_destination_revoked: 'kindCryptoDestinationRevoked',
  crypto_proof_requested: 'kindCryptoProofRequested',
  crypto_proof_previewed: 'kindCryptoProofPreviewed',
  crypto_proof_sign_preview: 'kindCryptoProofSignPreview',
  crypto_sweep_approvals_requested: 'kindCryptoSweepApprovalsRequested',
  crypto_sweep_approved: 'kindCryptoSweepApproved',
  crypto_sweep_blocked: 'kindCryptoSweepBlocked',
  crypto_sweep_failed: 'kindCryptoSweepFailed',
  crypto_sweep_planned: 'kindCryptoSweepPlanned',
  crypto_sweep_signed: 'kindCryptoSweepSigned',
  crypto_sweep_broadcast: 'kindCryptoSweepBroadcast',
  crypto_sweep_verified: 'kindCryptoSweepVerified',
  crypto_sweep_skipped: 'kindCryptoSweepSkipped',
  crypto_sweep_execute_enqueued: 'kindCryptoSweepExecuteEnqueued',
  crypto_proof_verify_enqueued: 'kindCryptoProofVerifyEnqueued',
  crypto_proof_job_completed: 'kindCryptoProofJobCompleted',
  impact_planner_iteration: 'kindImpactPlannerIteration',
  impact_campaign_approval_requested: 'kindImpactCampaignApprovalRequested',
  impact_campaign_started: 'kindImpactCampaignStarted',
  impact_campaign_stopped: 'kindImpactCampaignStopped',
  crypto_two_key_partial: 'kindCryptoTwoKeyPartial',
  crypto_capability_skip: 'kindCryptoCapabilitySkip',
  crypto_custody_updated: 'kindCryptoCustodyUpdated',
  crypto_evidence_captured: 'kindCryptoEvidenceCaptured',
  crypto_evidence_revealed: 'kindCryptoEvidenceRevealed',
  crypto_evidence_purged: 'kindCryptoEvidencePurged',
  crypto_evidence_promoted: 'kindCryptoEvidencePromoted',
  crypto_key_found: 'kindCryptoKeyFound',
  crypto_wallet_inspected: 'kindCryptoWalletInspected',
  operator_secret_in_target: 'kindOperatorSecretInTarget',
};

export const EVENT_ACTOR_LABEL_KEYS: Record<string, string> = {
  operator: 'actorOperator',
  supervisor: 'actorSupervisor',
  assistant: 'actorAssistant',
  agent: 'actorAgent',
  tool: 'actorTool',
  system: 'actorSystem',
  worker: 'actorWorker',
  curator: 'actorCurator',
};

export function translatedLabels(
  keys: Record<string, string>,
  t: (key: string) => string,
): Record<string, string> {
  const labels: Record<string, string> = {};
  for (const [value, key] of Object.entries(keys)) {
    labels[value] = t(key);
  }
  return labels;
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

export function parseMaybeJSON(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return value;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

export function prettyJSON(value: unknown): string {
  if (value === null || value === undefined) return '';
  let current: unknown = value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed === '') return '';
    try {
      current = JSON.parse(trimmed);
    } catch {
      return value;
    }
  }
  try {
    const text = JSON.stringify(current, null, 2);
    if (!text || text === '{}' || text === '[]' || text === 'null') return '';
    return text;
  } catch {
    return '';
  }
}

export function truncateText(value: string, maxLen: number): string {
  if (value.length <= maxLen) return value;
  return `${value.slice(0, maxLen)}…`;
}

export function textValue(value: unknown, maxLen = 600): string {
  const current = parseMaybeJSON(value);
  if (current === null || current === undefined) return '';
  if (typeof current === 'string') return truncateText(current, maxLen);
  if (typeof current === 'number' || typeof current === 'boolean') return String(current);
  if (Array.isArray(current)) {
    return truncateText(
      current
        .map((item) => textValue(item, maxLen))
        .filter((item) => item !== '')
        .join('\n'),
      maxLen,
    );
  }
  const record = asRecord(current);
  if (!record) return '';
  for (const key of ['text', 'summary', 'markdown', 'message', 'title', 'content', 'description']) {
    const candidate = record[key];
    if (typeof candidate === 'string' && candidate.trim() !== '') {
      return truncateText(candidate, maxLen);
    }
  }
  return truncateText(prettyJSON(record), maxLen);
}

// Mirrors the API's GET /runs/{id}/report lookup: the latest case item whose
// content carries report_kind="report". Deriving it from an already-loaded
// case-item list avoids a guaranteed 404 request when a run has no report.
export function pickReportFromCaseItems(items: CaseItem[]): CaseItem | null {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i];
    const record = asRecord(parseMaybeJSON(item.content_json));
    if (record && record.report_kind === 'report') return item;
  }
  return null;
}

export function reportFields(report: CaseItem): {summary: string; markdown: string} {
  const content = parseMaybeJSON(report.content_json);
  const record = asRecord(content);
  const summary = record && typeof record.summary === 'string' ? record.summary : '';
  const markdown =
    record && typeof record.markdown === 'string' ? record.markdown : textValue(content, 200000);
  return {summary, markdown};
}

export function groupCaseItems(items: CaseItem[]): Array<{kind: string; items: CaseItem[]}> {
  const groups = new Map<string, CaseItem[]>();
  for (const kind of CASE_KINDS) groups.set(kind, []);
  for (const item of items) {
    const kind = item.kind || 'note';
    const bucket = groups.get(kind);
    if (bucket) bucket.push(item);
    else groups.set(kind, [item]);
  }
  return Array.from(groups.entries())
    .filter(([, groupItems]) => groupItems.length > 0)
    .map(([kind, groupItems]) => ({kind, items: groupItems}));
}

export function snapshotNodeCount(snapshot: {nodes: unknown}): number | null {
  const parsed = parseMaybeJSON(snapshot.nodes);
  return Array.isArray(parsed) ? parsed.length : null;
}

export function snapshotEdgeCount(snapshot: {edges: unknown}): number | null {
  const parsed = parseMaybeJSON(snapshot.edges);
  return Array.isArray(parsed) ? parsed.length : null;
}

// Triggers a client-side download of a JSON document built from API data. The
// Blob URL is revoked on a short delay so browsers that start the download
// asynchronously (Firefox/Safari) can still read it after click() returns.
export function downloadJSON(filename: string, value: unknown): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const text = JSON.stringify(value, null, 2) ?? '{}';
  const blob = new Blob([text], {type: 'application/json'});
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

// isRunInFlight is true while a run's status can still change on its own.
export function isRunInFlight(run: {status: string}): boolean {
  return ['queued', 'running', 'pausing', 'stopping'].includes(run.status);
}

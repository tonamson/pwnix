import {getToken, setToken} from '@/lib/token';
import {apiPaths} from '@/lib/apiPaths.mjs';
import {ApiError, parseErrorEnvelope} from '@/lib/apiErrors.mjs';
import type {ApiErrorDetails} from '@/lib/apiErrors.mjs';
import type {
  AutoVerifyRunsQuery,
  CampaignCoverageQuery,
  CuratorRunsQuery,
  DistillDocsQuery,
  DistillIdeasQuery,
  DistillRunsQuery,
  KBSearchQuery,
  LogAuditExportQuery,
  LogEventsQuery,
  PlaybooksQuery,
  AttackStepsQuery,
  NotificationDeliveriesQuery,
  ImpactCampaignQuery,
  ImpactIterationsQuery,
  ReportsListQuery,
  SystemLogsQuery,
  UsageStatsQuery,
  SourcesQuery,
  SourceSearchQuery,
  SourceSymbolsQuery,
  ResearchPatchesQuery,
  FuzzCampaignsQuery,
  FuzzCrashesQuery,
  ResearchExperimentsQuery,
  ResearchOastSessionsQuery,
} from '@/lib/apiPaths.mjs';
import {
  parseContentDispositionFilename,
  sanitizeDownloadFilename,
} from '@/lib/download.mjs';
import {defaultSystemLogFilename} from '@/lib/logs.mjs';
import {caseItemStatusPayload} from '@/lib/report.mjs';
import type {
  AppArtifact,
  AppArtifactUploadInput,
  Approval,
  CampaignBrief,
  CampaignBriefConfirmInput,
  CampaignConfirmResponse,
  CampaignCoverageResponse,
  CampaignCreateInput,
  CampaignCreateResponse,
  CampaignDetail,
  CampaignIteration,
  CampaignLab,
  CampaignPlan,
  CampaignPlanConfirmInput,
  CampaignScopeConfirmInput,
  CampaignSkillsResponse,
  CampaignSummary,
  CampaignLabCreateInput,
  CampaignLabCreateResponse,
  CampaignLabPromoteInput,
  CampaignLabPromoteResponse,
  CampaignLabSourceResponse,
  CampaignTrigger,
  CampaignWaiverInput,
  CryptoAssetTransfer,
  CryptoCapabilitiesResponse,
  CryptoCapabilityRow,
  CryptoCreateProofInput,
  CryptoDestination,
  CryptoDestinationInput,
  CryptoEngagementConfig,
  CryptoEngagementConfigUpdateInput,
  CryptoEvidenceRow,
  CryptoProofApprovalsResponse,
  CryptoProofApproveInput,
  CryptoProofExecuteInput,
  CryptoProofExecuteResponse,
  CryptoProofPreviewResponse,
  CryptoProofRun,
  CryptoProofStatusResponse,
  CryptoProofVerifyResponse,
  CryptoRPCEndpoint,
  CryptoSettings,
  CryptoSettingsUpdateInput,
  CryptoSweepPlan,
  CryptoTxEvidence,
  CryptoWalletFinding,
  Artifact,
  Asset,
  AssetInput,
  AssistantAction,
  AssistantConfirmResponse,
  AssistantMessage,
  AssistantPostResponse,
  AssistantThread,
  ChatFeedbackRating,
  AttackStep,
  AuditExportResponse,
  AutoVerifyBatchResponse,
  AutoVerifyControlResponse,
  AutoVerifyCVEResponse,
  AutoVerifyResearchResponse,
  AutoVerifyRun,
  AutoVerifyRunsResponse,
  AutoVerifySettings,
  AutoVerifySettingsInput,
  AutoVerifyStatus,
  CampaignPolicy,
  CampaignPolicyInput,
  CapabilityProbeResponse,
  CapabilityRow,
  CaseItem,
  CaseStatus,
  CleanupActionView,
  CloudAccount,
  CloudAccountInput,
  CloudCredential,
  CloudCredentialInput,
  CloudCredentialRevokeResponse,
  CloudCredentialVaultView,
  CloudResource,
  CloudResourcesQuery,
  CloudSettings,
  CloudSettingsInput,
  CredentialInput,
  CuratorControlResponse,
  CuratorRun,
  CuratorRunTriggerResponse,
  CuratorRunsResponse,
  CuratorSettings,
  CuratorSettingsInput,
  CuratorStatus,
  DistillBatchInput,
  DistillBatchResponse,
  DistillCompileResponse,
  DistillControlResponse,
  DistillDocResponse,
  DistillDocsResponse,
  DistillIdeaResponse,
  DistillPromoteResponse,
  DistillSettings,
  DistillSettingsInput,
  DistillStatus,
  DownloadFile,
  EffectiveL3Rate,
  Engagement,
  EngagementFinding,
  EngagementInput,
  EngagementPage,
  EngagementReportResponse,
  Evidence,
  EvidenceRow,
  Finding,
  GraphSnapshot,
  Health,
  IAPFixture,
  IAPFixtureLedgerResponse,
  IAPFixtureResetResponse,
  ImpactCampaignStartInput,
  ImpactCampaignStatus,
  ImpactGoalsResponse,
  ImpactIterationsResponse,
  ImpactProof,
  ImpactScorecardResponse,
  KBEntry,
  LabService,
  LabServiceActions,
  LabServiceStopResponse,
  LabSettings,
  LabSettingsInput,
  KBPOCResult,
  KBRebuildFTSResponse,
  KBSearchResponse,
  KBStats,
  ListResponse,
  LootCreateInput,
  LootItem,
  LootUpdateInput,
  LogEventsResponse,
  MaskedCredential,
  MITMSession,
  MITMSessionInput,
  MobileAppAuthorization,
  MobileAppAuthorizationInput,
  MobileDevice,
  MobileDeviceInput,
  Node,
  NodeEdge,
  RunWorkersResponse,
  OastSettings,
  OastSettingsInput,
  OperationalMetrics,
  PersistenceItem,
  PlaybookDetail,
  PlaybookRun,
  PlaybookRunInput,
  FindingChainCreateInput,
  FindingChainVerifyInput,
  FindingChainWithSteps,
  MaskedNotificationChannel,
  NotificationChannelCreateInput,
  NotificationChannelUpdateInput,
  NotificationDelivery,
  NotificationTestResponse,
  PlatformLab,
  PlatformLabActionResponse,
  PlatformLabCreateInput,
  PlatformTarget,
  PlatformTargetInput,
  PlaybookSummary,
  Policy,
  PolicyInput,
  PostSupervisorMessageResponse,
  ProviderInput,
  ProviderProbeResponse,
  ProviderCyberProbeResponse,
  ProviderProfile,
  ProviderTestResponse,
  RateLimitRule,
  RateLimitRuleInput,
  RateLimitSettings,
  RateLimitSettingsInput,
  REAAnalysis,
  REAAnalysisCreateInput,
  RunCleanupReport,
  ServiceProfile,
  ServiceSession,
  ServiceSessionAction,
  ServiceSessionActionInput,
  ServiceSessionActionResponse,
  ServiceSessionCreateInput,
  ServiceSessionResponse,
  SessionRotateResponse,
  REAAnalysisCreateResponse,
  REAProviderProfile,
  REASettingsResponse,
  REASettingsUpdateInput,
  IntelProvider,
  IntelProviderInput,
  IntelProviderTestResponse,
  IntelSettings,
  IntelSettingsInput,
  POCListResponse,
  POCPackageResponse,
  POCPreviewView,
  POCReplayResponse,
  POCRunView,
  POCView,
  ProfileReportListResponse,
  ProfileReportRun,
  ReportExportRow,
  ReportPreview,
  ReportProfileCreateResponse,
  ReportProfileDetailResponse,
  ReportResponse,
  ReportsListResponse,
  Run,
  RunCreateInput,
  PentestMap,
  RunGraph,
  RunReportModelResponse,
  ScopeRule,
  ScopeRuleInput,
  Segment,
  SegmentInput,
  StartPlaybookRunResponse,
  StatsOverview,
  SupervisorMessage,
  SupervisorThread,
  SystemLogsResponse,
  Tool,
  ToolProfile,
  Topology,
  TrainingCaptureSettings,
  UsageBreakdownResponse,
  UsageStats,
  FuzzBudget,
  FuzzCampaign,
  FuzzCrash,
  FuzzHarnessDraft,
  OastResearchInteraction,
  OastResearchSession,
  ResearchCompareSpec,
  ResearchExperiment,
  ResearchPatch,
  ResearchReplica,
  LLMPromptSettings,
  RetentionPolicy,
  RetentionRunResponse,
  RetentionSettings,
  SourceAsset,
  SourceDep,
  SourceEdge,
  SourceFileContent,
  SourceFileRecord,
  SourceFinding,
  SourcePatchVariantResult,
  SourceRoute,
  SourceSearchHit,
  SourceSink,
  SourceSymbol,
  PartnerBundle,
  PartnerConfigureInput,
  PartnerEngagement,
  PartnerTarget,
  PartnerTargetInput,
  AnonymitySettings,
  AnonymitySettingsInput,
  TorHealthStatus,
  PartnerOperation,
  PartnerAnonymityProofSummary,
  PartnerOperationScorecard,
} from '@/lib/types';

export {getToken, setToken};
export {apiPaths};
export type {
  AutoVerifyRunsQuery,
  CampaignCoverageQuery,
  CuratorRunsQuery,
  DistillDocsQuery,
  DistillIdeasQuery,
  DistillRunsQuery,
  KBSearchQuery,
  LogAuditExportQuery,
  LogEventsQuery,
  PlaybooksQuery,
  AttackStepsQuery,
  ReportsListQuery,
  SystemLogsQuery,
  UsageStatsQuery,
};
export type UsageStatsParams = UsageStatsQuery;
export type KBSearchParams = KBSearchQuery;

export {ApiError, parseErrorEnvelope};
export type {ApiErrorDetails};

export const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? '';

export type ApiRequestOptions = {
  signal?: AbortSignal;
  cache?: RequestCache;
};

export type ApprovalListOptions = ApiRequestOptions & {
  engagementId?: string;
};

async function throwResponseError(response: Response): Promise<never> {
  let text = '';
  try {
    text = await response.text();
  } catch {
    // Ignore unreadable error bodies and use the fallback message.
  }
  throw parseErrorEnvelope(response.status, text);
}

async function fetchDownload(
  path: string,
  options: ApiRequestOptions = {},
): Promise<{blob: Blob; headers: Headers}> {
  const token = getToken();
  const headers = new Headers();
  headers.set('Accept', '*/*');
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const response = await fetch(`${API_BASE}${path}`, {
    method: 'GET',
    headers,
    signal: options.signal,
    cache: options.cache,
  });
  if (!response.ok) {
    await throwResponseError(response);
  }
  const blob = await response.blob();
  return {blob, headers: response.headers};
}

function downloadFilenameFromHeaders(headers: Headers, fallback: string): string {
  const parsed = parseContentDispositionFilename(headers.get('Content-Disposition') ?? '');
  return parsed || sanitizeDownloadFilename(fallback, 'download');
}

function parseHeaderBool(value: string | null): boolean | null {
  if (value === 'true') return true;
  if (value === 'false') return false;
  return null;
}

function parseHeaderInt(value: string | null): number | null {
  if (value === null || value.trim() === '') return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

export async function apiFetch<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const response = await fetch(`${API_BASE}${path}`, {...init, headers});
  if (!response.ok) {
    await throwResponseError(response);
  }
  if (response.status === 204 || response.status === 205) {
    return null as T;
  }
  const text = await response.text();
  if (text.trim() === '') {
    return null as T;
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError(response.status, 'invalid_response', 'Server returned invalid JSON');
  }
}

function jsonInit(method: string, body?: unknown, options: ApiRequestOptions = {}): RequestInit {
  const init: RequestInit = {method, signal: options.signal};
  if (body !== undefined) {
    init.body = JSON.stringify(body);
  }
  return init;
}

async function apiList<T>(path: string, options: ApiRequestOptions = {}): Promise<T[]> {
  const body = await apiFetch<ListResponse<T>>(path, {signal: options.signal});
  return Array.isArray(body?.data) ? body.data : [];
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

export async function getHealth(options: ApiRequestOptions = {}): Promise<Health> {
  return apiFetch<Health>(apiPaths.health(), {signal: options.signal});
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

export function listProviders(options: ApiRequestOptions = {}): Promise<ProviderProfile[]> {
  return apiList<ProviderProfile>(apiPaths.providers(), options);
}

export function getProvider(id: string, options: ApiRequestOptions = {}): Promise<ProviderProfile> {
  return apiFetch<ProviderProfile>(apiPaths.provider(id), {signal: options.signal});
}

export function createProvider(input: ProviderInput): Promise<ProviderProfile> {
  return apiFetch<ProviderProfile>(apiPaths.providers(), jsonInit('POST', input));
}

export function updateProvider(id: string, input: ProviderInput): Promise<ProviderProfile> {
  return apiFetch<ProviderProfile>(apiPaths.provider(id), jsonInit('PUT', input));
}

export async function deleteProvider(id: string): Promise<void> {
  await apiFetch<null>(apiPaths.provider(id), {method: 'DELETE'});
}

export function testProvider(id: string): Promise<ProviderTestResponse> {
  return apiFetch<ProviderTestResponse>(apiPaths.providerTest(id), {method: 'POST'});
}

export function probeProvider(id: string): Promise<ProviderProbeResponse> {
  return apiFetch<ProviderProbeResponse>(apiPaths.providerProbe(id), {method: 'POST'});
}

export function probeProviderCyber(
  id: string,
  model?: string,
): Promise<ProviderCyberProbeResponse> {
  const init = model
    ? jsonInit('POST', {model})
    : {method: 'POST'};
  return apiFetch<ProviderCyberProbeResponse>(apiPaths.providerProbeCyber(id), init);
}

// ---------------------------------------------------------------------------
// Engagements, scope rules, policy
// ---------------------------------------------------------------------------

export function listEngagements(options: ApiRequestOptions = {}): Promise<Engagement[]> {
  return apiList<Engagement>(apiPaths.engagements(), options);
}

// listEngagementPage opts into server pagination, search and the
// active_severity rollup. An empty q is dropped from the URL.
export async function listEngagementPage(
  params: {q?: string; limit: number; offset: number},
  options: ApiRequestOptions = {},
): Promise<EngagementPage> {
  const body = await apiFetch<EngagementPage>(apiPaths.engagements(params), {signal: options.signal});
  const data = Array.isArray(body?.data) ? body.data : [];
  return {data, total: body?.total ?? data.length};
}

export function getEngagement(id: string, options: ApiRequestOptions = {}): Promise<Engagement> {
  return apiFetch<Engagement>(apiPaths.engagement(id), {signal: options.signal});
}

export function createEngagement(input: EngagementInput): Promise<Engagement> {
  return apiFetch<Engagement>(apiPaths.engagements(), jsonInit('POST', input));
}

export function updateEngagement(id: string, input: EngagementInput): Promise<Engagement> {
  return apiFetch<Engagement>(apiPaths.engagement(id), jsonInit('PUT', input));
}

export async function deleteEngagement(id: string): Promise<void> {
  await apiFetch<null>(apiPaths.engagement(id), {method: 'DELETE'});
}

export function activateEngagement(id: string): Promise<Engagement> {
  return apiFetch<Engagement>(apiPaths.engagementActivate(id), {method: 'POST'});
}

export function verifyLabTargets(id: string): Promise<{status: string}> {
  return apiFetch<{status: string}>(apiPaths.engagementVerifyLabTargets(id), {method: 'POST'});
}

export function archiveEngagement(id: string): Promise<Engagement> {
  return apiFetch<Engagement>(apiPaths.engagementArchive(id), {method: 'POST'});
}

export function listScopeRules(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<ScopeRule[]> {
  return apiList<ScopeRule>(apiPaths.engagementScopeRules(engagementId), options);
}

export function createScopeRule(engagementId: string, input: ScopeRuleInput): Promise<ScopeRule> {
  return apiFetch<ScopeRule>(apiPaths.engagementScopeRules(engagementId), jsonInit('POST', input));
}

export async function deleteScopeRule(engagementId: string, ruleId: string): Promise<void> {
  await apiFetch<null>(apiPaths.engagementScopeRule(engagementId, ruleId), {method: 'DELETE'});
}

export function getPolicy(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<Policy> {
  return apiFetch<Policy>(apiPaths.engagementPolicy(engagementId), {signal: options.signal});
}

export function updatePolicy(engagementId: string, input: PolicyInput): Promise<Policy> {
  return apiFetch<Policy>(apiPaths.engagementPolicy(engagementId), jsonInit('PUT', input));
}

// ---------------------------------------------------------------------------
// Supervisor threads and messages
// ---------------------------------------------------------------------------

export function listSupervisorThreads(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<SupervisorThread[]> {
  return apiList<SupervisorThread>(apiPaths.engagementThreads(engagementId), options);
}

export type EngagementAssistantThread = {thread_id: string; title: string};

// getEngagementAssistantThread returns the global "Pwnix AI" assistant thread
// that created this engagement, or null when none did (204; 404 from older
// servers). It lets Supervisor Chat link back to the originating conversation.
export async function getEngagementAssistantThread(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<EngagementAssistantThread | null> {
  try {
    return await apiFetch<EngagementAssistantThread>(
      apiPaths.engagementAssistantThread(engagementId),
      {signal: options.signal},
    );
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
}

export function createEngagementThread(
  engagementId: string,
  title?: string,
): Promise<SupervisorThread> {
  return apiFetch<SupervisorThread>(
    apiPaths.engagementThreads(engagementId),
    jsonInit('POST', title === undefined ? {} : {title}),
  );
}

export function createSupervisorThread(input: {
  engagement_id: string;
  title?: string;
}): Promise<SupervisorThread> {
  return apiFetch<SupervisorThread>(
    apiPaths.supervisorThreads(),
    jsonInit('POST', {engagement_id: input.engagement_id, title: input.title ?? ''}),
  );
}

export function listSupervisorMessages(
  threadId: string,
  options: ApiRequestOptions = {},
): Promise<SupervisorMessage[]> {
  return apiList<SupervisorMessage>(apiPaths.supervisorThreadMessages(threadId), options);
}

export function postSupervisorMessage(
  threadId: string,
  content: string | {text: string},
): Promise<PostSupervisorMessageResponse> {
  const payload = typeof content === 'string' ? {text: content} : content;
  return apiFetch<PostSupervisorMessageResponse>(
    apiPaths.supervisorThreadMessages(threadId),
    jsonInit('POST', {content: payload}),
  );
}

// Operator thumbs up/down on an assistant reply. rating 0 clears the rating.
export async function setChatMessageFeedback(
  kind: 'supervisor' | 'assistant',
  threadId: string,
  messageId: string,
  rating: ChatFeedbackRating,
): Promise<void> {
  const path =
    kind === 'supervisor'
      ? apiPaths.supervisorMessageFeedback(threadId, messageId)
      : apiPaths.assistantMessageFeedback(threadId, messageId);
  if (rating === 0) {
    await apiFetch<null>(path, {method: 'DELETE'});
    return;
  }
  await apiFetch(path, jsonInit('PUT', {rating}));
}

// ---------------------------------------------------------------------------
// Global site assistant threads, messages and action cards
// ---------------------------------------------------------------------------

export function listAssistantThreads(
  params: {limit?: number | string; before?: string} = {},
  options: ApiRequestOptions = {},
): Promise<AssistantThread[]> {
  return apiList<AssistantThread>(apiPaths.assistantThreads(params), options);
}

export function createAssistantThread(input: {
  title?: string;
  context?: Record<string, string>;
} = {}): Promise<AssistantThread> {
  const payload: {title?: string; context?: Record<string, string>} = {};
  if (input.title !== undefined) payload.title = input.title;
  if (input.context !== undefined) payload.context = input.context;
  return apiFetch<AssistantThread>(apiPaths.assistantThreads(), jsonInit('POST', payload));
}

export function getAssistantThread(threadId: string): Promise<AssistantThread> {
  return apiFetch<AssistantThread>(apiPaths.assistantThread(threadId));
}

export function listAssistantMessages(
  threadId: string,
  params: {limit?: number | string; before?: string} = {},
  options: ApiRequestOptions = {},
): Promise<AssistantMessage[]> {
  return apiList<AssistantMessage>(
    apiPaths.assistantThreadMessages(threadId, params),
    options,
  );
}

export function postAssistantMessage(
  threadId: string,
  input: {text: string; images?: string[]; context?: Record<string, string>},
): Promise<AssistantPostResponse> {
  return apiFetch<AssistantPostResponse>(
    apiPaths.assistantThreadMessages(threadId),
    jsonInit('POST', input),
  );
}

// deleteAssistantMessage permanently removes one message from a thread. The
// delete is hard server-side (content is not retained for history/training).
export async function deleteAssistantMessage(
  threadId: string,
  messageId: string,
): Promise<void> {
  await apiFetch<null>(
    apiPaths.assistantThreadMessage(threadId, messageId),
    {method: 'DELETE'},
  );
}

// deleteAssistantThread permanently removes an entire conversation (all its
// messages, feedback and action proposals). Irreversible.
export async function deleteAssistantThread(threadId: string): Promise<void> {
  await apiFetch<null>(apiPaths.assistantThread(threadId), {method: 'DELETE'});
}

export function listAssistantActions(
  threadId: string,
  params: {status?: string; limit?: number | string} = {},
  options: ApiRequestOptions = {},
): Promise<AssistantAction[]> {
  return apiList<AssistantAction>(
    apiPaths.assistantThreadActions(threadId, params),
    options,
  );
}

export function confirmAssistantAction(
  actionId: string,
  body: {thread_id: string; payload_hash: string},
): Promise<AssistantConfirmResponse> {
  return apiFetch<AssistantConfirmResponse>(
    apiPaths.assistantActionConfirm(actionId),
    jsonInit('POST', body),
  );
}

export function rejectAssistantAction(
  actionId: string,
  body: {thread_id: string; reason?: string},
): Promise<AssistantAction> {
  return apiFetch<AssistantAction>(
    apiPaths.assistantActionReject(actionId),
    jsonInit('POST', body),
  );
}

// ---------------------------------------------------------------------------
// Runs, graph, nodes, cases, report
// ---------------------------------------------------------------------------

export function createRun(engagementId: string, input: RunCreateInput): Promise<Run> {
  return apiFetch<Run>(apiPaths.engagementRuns(engagementId), jsonInit('POST', input));
}

export async function listRunsByEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<Run[]> {
  return apiList<Run>(apiPaths.runsForEngagement(engagementId), options);
}

export function getRun(runId: string, options: ApiRequestOptions = {}): Promise<Run> {
  return apiFetch<Run>(apiPaths.run(runId), {signal: options.signal});
}

export function runAction(runId: string, action: 'pause' | 'resume' | 'stop'): Promise<Run> {
  return apiFetch<Run>(apiPaths.runAction(runId, action), {method: 'POST'});
}

export function pauseRun(runId: string): Promise<Run> {
  return runAction(runId, 'pause');
}

export function resumeRun(runId: string): Promise<Run> {
  return runAction(runId, 'resume');
}

export function stopRun(runId: string): Promise<Run> {
  return runAction(runId, 'stop');
}

export type RetestResponse = {
  approval_id: string;
  replay_request_id: string;
  pending: boolean;
};

// retestFinding re-runs a finding's http PoC against the target to check if it
// is fixed. Lab auto-approves and runs it (pending=false); a real target queues
// an approval (pending=true). Backend: POST /api/v1/findings/{id}/retest.
export function retestFinding(findingId: string): Promise<RetestResponse> {
  return apiFetch<RetestResponse>(apiPaths.findingRetest(findingId), {method: 'POST'});
}

// rescanCampaign starts a new run for the campaign, reusing the most recent
// run's goal + routing. Backend: POST /api/v1/campaigns/{id}/rescan.
export function rescanCampaign(engagementId: string): Promise<{run_id: string}> {
  return apiFetch<{run_id: string}>(apiPaths.campaignRescan(engagementId), {method: 'POST'});
}

export function listRunNodes(runId: string, options: ApiRequestOptions = {}): Promise<Node[]> {
  return apiList<Node>(apiPaths.runNodes(runId), options);
}

export function listRunWorkers(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<RunWorkersResponse> {
  return apiFetch<RunWorkersResponse>(apiPaths.runWorkers(runId), {signal: options.signal});
}

export function listRunEdges(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<NodeEdge[]> {
  return apiList<NodeEdge>(apiPaths.runEdges(runId), options);
}

export async function getRunGraph(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<RunGraph> {
  const body = await apiFetch<{data?: RunGraph}>(
    apiPaths.runGraph(runId),
    {signal: options.signal},
  );
  const graph = body?.data;
  return {
    nodes: Array.isArray(graph?.nodes) ? graph.nodes : [],
    edges: Array.isArray(graph?.edges) ? graph.edges : [],
  };
}

// getEngagementMap fetches the engagement-wide impact map (all runs merged).
// Mirrors getRunGraph: unwrap data, safe empty-array fallback, never throws.
export async function getEngagementMap(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<PentestMap> {
  const body = await apiFetch<{data?: PentestMap}>(
    apiPaths.engagementMap(engagementId),
    {signal: options.signal},
  );
  const map = body?.data;
  return {
    nodes: Array.isArray(map?.nodes) ? map.nodes : [],
    edges: Array.isArray(map?.edges) ? map.edges : [],
    // Lifecycle overlays (Lát 2): pass through when present; the adapter derives
    // active_severity from node flags if the server omits it.
    goal_reach: map?.goal_reach,
    active_severity: map?.active_severity,
    overrides: map?.overrides,
  };
}

// Manual node identity overrides. The server regroups; callers refetch the map.
export async function mapMerge(engagementId: string, nodeA: string, nodeB: string): Promise<void> {
  await apiFetch(
    apiPaths.engagementMapMerge(engagementId),
    jsonInit('POST', {node_a: nodeA, node_b: nodeB}),
  );
}

export async function mapUndoOverride(engagementId: string, overrideId: string): Promise<void> {
  await apiFetch<null>(apiPaths.engagementMapOverride(engagementId, overrideId), {method: 'DELETE'});
}

export function listGraphSnapshots(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<GraphSnapshot[]> {
  return apiList<GraphSnapshot>(apiPaths.runGraphSnapshots(runId), options);
}

export function listCaseItems(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<CaseItem[]> {
  return apiList<CaseItem>(apiPaths.runCaseItems(runId), options);
}

export function getRunReport(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<ReportResponse> {
  return apiFetch<ReportResponse>(apiPaths.runReport(runId), {signal: options.signal});
}

// getRunReportOrNull treats the API's 404 (no report yet) as an expected state
// and returns null; other transport errors still propagate to the caller.
export async function getRunReportOrNull(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<CaseItem | null> {
  try {
    const body = await getRunReport(runId, options);
    return body.report ?? null;
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return null;
    }
    throw err;
  }
}

export function updateCaseItemStatus(
  runId: string,
  itemId: string,
  status: CaseStatus,
): Promise<CaseItem> {
  return apiFetch<CaseItem>(
    apiPaths.runCaseItem(runId, itemId),
    jsonInit('PATCH', caseItemStatusPayload(status)),
  );
}

export function getRunReportModel(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<RunReportModelResponse> {
  return apiFetch<RunReportModelResponse>(apiPaths.runReportModel(runId), {
    signal: options.signal,
  });
}

export function rebuildRunReport(runId: string): Promise<ReportResponse> {
  return apiFetch<ReportResponse>(apiPaths.runReportRebuild(runId), {method: 'POST'});
}

export function listReports(
  params: ReportsListQuery = {},
  options: ApiRequestOptions = {},
): Promise<ReportsListResponse> {
  return apiFetch<ReportsListResponse>(apiPaths.reportsList(params), {
    signal: options.signal,
  });
}

export function getEngagementReport(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<EngagementReportResponse> {
  return apiFetch<EngagementReportResponse>(apiPaths.engagementReport(engagementId), {
    signal: options.signal,
  });
}

export async function downloadRunReportExport(
  runId: string,
  lang: 'en' | 'vi',
  options: ApiRequestOptions = {},
): Promise<DownloadFile> {
  const {blob, headers} = await fetchDownload(
    apiPaths.runReportExport(runId, {lang}),
    options,
  );
  return {blob, filename: downloadFilenameFromHeaders(headers, `report-${runId}.zip`)};
}

export async function downloadEngagementReportExport(
  engagementId: string,
  lang: 'en' | 'vi',
  options: ApiRequestOptions = {},
): Promise<DownloadFile> {
  const {blob, headers} = await fetchDownload(
    apiPaths.engagementReportExport(engagementId, {lang}),
    options,
  );
  return {
    blob,
    filename: downloadFilenameFromHeaders(
      headers,
      `engagement-report-${engagementId}.zip`,
    ),
  };
}

// Clean, standalone findings-catalogue HTML (summary table + per-finding
// impact/evidence). Returned as text so the UI can open it in a print window.
export async function fetchEngagementFindingsReport(
  engagementId: string,
  lang: 'en' | 'vi',
  options: ApiRequestOptions = {},
): Promise<string> {
  const {blob} = await fetchDownload(
    apiPaths.engagementFindingsReport(engagementId, {lang}),
    options,
  );
  return blob.text();
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

export async function listApprovals(
  status = 'pending',
  options: ApprovalListOptions = {},
): Promise<Approval[]> {
  const engagementId = options.engagementId?.trim();
  if (engagementId) {
    return apiList<Approval>(
      apiPaths.approvalsList({status, engagement_id: engagementId}),
      {signal: options.signal},
    );
  }
  return apiList<Approval>(apiPaths.approvals(status), {signal: options.signal});
}

export function decideApproval(
  id: string,
  action: 'approve' | 'deny',
  reason = '',
): Promise<Approval> {
  return apiFetch<Approval>(apiPaths.approvalDecision(id, action), jsonInit('POST', {reason}));
}

export function approveApproval(id: string, reason = ''): Promise<Approval> {
  return decideApproval(id, 'approve', reason);
}

export function denyApproval(id: string, reason = ''): Promise<Approval> {
  return decideApproval(id, 'deny', reason);
}

// Hard-deletes decided approvals (approved/denied/expired) of one status,
// optionally scoped to an engagement. The backend refuses pending.
export function clearApprovals(
  status: string,
  engagementId?: string,
): Promise<{deleted: number}> {
  const body: {status: string; engagement_id?: string} = {status};
  const scope = engagementId?.trim();
  if (scope) body.engagement_id = scope;
  return apiFetch<{deleted: number}>(apiPaths.approvalsClear(), jsonInit('POST', body));
}

// ---------------------------------------------------------------------------
// V2 U1: topology/assets, vault credentials/loot, campaign policy, findings
// ---------------------------------------------------------------------------

export function getTopology(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<Topology> {
  return apiFetch<Topology>(apiPaths.engagementTopology(engagementId), {
    signal: options.signal,
  });
}

export function listAssets(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<Asset[]> {
  return apiList<Asset>(apiPaths.engagementAssets(engagementId), options);
}

export function createAsset(engagementId: string, input: AssetInput): Promise<Asset> {
  return apiFetch<Asset>(apiPaths.engagementAssets(engagementId), jsonInit('POST', input));
}

export function listSegments(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<Segment[]> {
  return apiList<Segment>(apiPaths.engagementSegments(engagementId), options);
}

export function createSegment(engagementId: string, input: SegmentInput): Promise<Segment> {
  return apiFetch<Segment>(apiPaths.engagementSegments(engagementId), jsonInit('POST', input));
}

export function listCredentials(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<MaskedCredential[]> {
  return apiList<MaskedCredential>(apiPaths.engagementCredentials(engagementId), options);
}

export function createCredential(
  engagementId: string,
  input: CredentialInput,
): Promise<MaskedCredential> {
  return apiFetch<MaskedCredential>(
    apiPaths.engagementCredentials(engagementId),
    jsonInit('POST', input),
  );
}

export type CredentialRevokeResponse = {
  id: string;
  credential_id: string;
  engagement_id: string;
  status: string;
};

export function revokeCredential(id: string): Promise<CredentialRevokeResponse> {
  return apiFetch<CredentialRevokeResponse>(apiPaths.credentialRevoke(id), {method: 'POST'});
}

export function listLoot(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<LootItem[]> {
  return apiList<LootItem>(apiPaths.lootList({engagement_id: engagementId}), options);
}

export function createLoot(input: LootCreateInput): Promise<LootItem> {
  return apiFetch<LootItem>(apiPaths.lootList(), jsonInit('POST', input));
}

export function updateLoot(
  id: string,
  input: LootUpdateInput,
  engagementId?: string,
): Promise<LootItem> {
  return apiFetch<LootItem>(
    apiPaths.lootItem(id, engagementId ? {engagement_id: engagementId} : {}),
    jsonInit('PUT', input),
  );
}

export function getCampaignPolicy(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CampaignPolicy> {
  return apiFetch<CampaignPolicy>(apiPaths.engagementCampaignPolicy(engagementId), {
    signal: options.signal,
  });
}

export function updateCampaignPolicy(
  engagementId: string,
  input: CampaignPolicyInput,
): Promise<CampaignPolicy> {
  return apiFetch<CampaignPolicy>(
    apiPaths.engagementCampaignPolicy(engagementId),
    jsonInit('PUT', input),
  );
}

export function listRunFindings(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<Finding[]> {
  return apiList<Finding>(apiPaths.runFindings(runId), options);
}

export function listEngagementFindings(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<EngagementFinding[]> {
  return apiList<EngagementFinding>(apiPaths.engagementFindings(engagementId), options);
}

export function listFindingEvidence(
  findingId: string,
  options: ApiRequestOptions = {},
): Promise<Evidence[]> {
  return apiList<Evidence>(apiPaths.findingEvidence(findingId), options);
}

// ---------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------

export function getRateLimitSettings(
  options: ApiRequestOptions = {},
): Promise<RateLimitSettings> {
  return apiFetch<RateLimitSettings>(apiPaths.rateLimitSettings(), {signal: options.signal});
}

export function updateRateLimitSettings(
  input: RateLimitSettingsInput,
): Promise<RateLimitSettings> {
  return apiFetch<RateLimitSettings>(apiPaths.rateLimitSettings(), jsonInit('PUT', input));
}

export function getEffectiveL3Rate(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<EffectiveL3Rate> {
  return apiFetch<EffectiveL3Rate>(apiPaths.effectiveL3Rate(engagementId), {
    signal: options.signal,
  });
}

export function listRateLimitRules(options: ApiRequestOptions = {}): Promise<RateLimitRule[]> {
  return apiList<RateLimitRule>(apiPaths.rateLimitRules(), options);
}

export function createRateLimitRule(input: RateLimitRuleInput): Promise<RateLimitRule> {
  return apiFetch<RateLimitRule>(apiPaths.rateLimitRules(), jsonInit('POST', input));
}

export function updateRateLimitRule(
  id: string,
  input: RateLimitRuleInput,
): Promise<RateLimitRule> {
  return apiFetch<RateLimitRule>(apiPaths.rateLimitRule(id), jsonInit('PUT', input));
}

// ---------------------------------------------------------------------------
// CVE research settings and intel providers
// ---------------------------------------------------------------------------

export function getIntelSettings(options: ApiRequestOptions = {}): Promise<IntelSettings> {
  return apiFetch<IntelSettings>(apiPaths.cveResearchSettings(), {signal: options.signal});
}

export function updateIntelSettings(input: IntelSettingsInput): Promise<IntelSettings> {
  return apiFetch<IntelSettings>(apiPaths.cveResearchSettings(), jsonInit('PUT', input));
}

export function listIntelProviders(options: ApiRequestOptions = {}): Promise<IntelProvider[]> {
  return apiList<IntelProvider>(apiPaths.cveResearchProviders(), options);
}

export function createIntelProvider(input: IntelProviderInput): Promise<IntelProvider> {
  return apiFetch<IntelProvider>(apiPaths.cveResearchProviders(), jsonInit('POST', input));
}

export function updateIntelProvider(
  id: string,
  input: IntelProviderInput,
): Promise<IntelProvider> {
  return apiFetch<IntelProvider>(apiPaths.cveResearchProvider(id), jsonInit('PUT', input));
}

export async function deleteIntelProvider(id: string): Promise<void> {
  await apiFetch<null>(apiPaths.cveResearchProvider(id), {method: 'DELETE'});
}

export function testIntelProvider(id: string): Promise<IntelProviderTestResponse> {
  return apiFetch<IntelProviderTestResponse>(apiPaths.cveResearchProviderTest(id), {
    method: 'POST',
  });
}

export function runEngagementCVEWatch(id: string): Promise<{job_id: string; status: string}> {
  return apiFetch<{job_id: string; status: string}>(apiPaths.engagementCVEWatchRun(id), {
    method: 'POST',
  });
}

export async function deleteRateLimitRule(id: string): Promise<void> {
  await apiFetch<null>(apiPaths.rateLimitRule(id), {method: 'DELETE'});
}

// ---------------------------------------------------------------------------
// OAST / Interactsh settings
// ---------------------------------------------------------------------------

export function getOASTSettings(options: ApiRequestOptions = {}): Promise<OastSettings> {
  return apiFetch<OastSettings>(apiPaths.oastSettings(), {signal: options.signal});
}

export function updateOASTSettings(input: OastSettingsInput): Promise<OastSettings> {
  return apiFetch<OastSettings>(apiPaths.oastSettings(), jsonInit('PUT', input));
}

export const getOastSettings = getOASTSettings;
export const updateOastSettings = updateOASTSettings;

// ---------------------------------------------------------------------------
// Training-data capture settings
// ---------------------------------------------------------------------------

export function getTrainingCaptureSettings(
  options: ApiRequestOptions = {},
): Promise<TrainingCaptureSettings> {
  return apiFetch<TrainingCaptureSettings>(apiPaths.trainingCaptureSettings(), {signal: options.signal});
}

export function updateTrainingCaptureSettings(
  input: Partial<TrainingCaptureSettings>,
): Promise<TrainingCaptureSettings> {
  return apiFetch<TrainingCaptureSettings>(apiPaths.trainingCaptureSettings(), jsonInit('PUT', input));
}

// ---------------------------------------------------------------------------
// Cloud settings, accounts and credentials
// ---------------------------------------------------------------------------

export function getCloudSettings(options: ApiRequestOptions = {}): Promise<CloudSettings> {
  return apiFetch<CloudSettings>(apiPaths.cloudSettings(), {signal: options.signal});
}

export function updateCloudSettings(input: CloudSettingsInput): Promise<CloudSettings> {
  return apiFetch<CloudSettings>(apiPaths.cloudSettings(), jsonInit('PUT', input));
}

export function listCloudAccounts(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CloudAccount[]> {
  return apiList<CloudAccount>(apiPaths.cloudAccounts(engagementId), options);
}

export function createCloudAccount(
  engagementId: string,
  input: CloudAccountInput,
): Promise<CloudAccount> {
  return apiFetch<CloudAccount>(apiPaths.cloudAccounts(engagementId), jsonInit('POST', input));
}

export async function deleteCloudAccount(
  engagementId: string,
  accountId: string,
): Promise<void> {
  await apiFetch<null>(apiPaths.cloudAccount(engagementId, accountId), {method: 'DELETE'});
}

export function listCloudCredentials(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CloudCredential[]> {
  return apiList<CloudCredential>(apiPaths.cloudCredentials(engagementId), options);
}

export function createCloudCredential(
  engagementId: string,
  input: CloudCredentialInput,
): Promise<CloudCredential> {
  return apiFetch<CloudCredential>(
    apiPaths.cloudCredentials(engagementId),
    jsonInit('POST', input),
  );
}

export function revokeCloudCredential(
  engagementId: string,
  credentialId: string,
): Promise<CloudCredentialRevokeResponse> {
  return apiFetch<CloudCredentialRevokeResponse>(
    apiPaths.cloudCredentialRevoke(engagementId, credentialId),
    {method: 'POST'},
  );
}

// ---------------------------------------------------------------------------
// Phase 3 lab settings, services and service action metadata
// ---------------------------------------------------------------------------

export function getLabSettings(options: ApiRequestOptions = {}): Promise<LabSettings> {
  return apiFetch<LabSettings>(apiPaths.labSettings(), {signal: options.signal});
}

export function updateLabSettings(input: LabSettingsInput): Promise<LabSettings> {
  return apiFetch<LabSettings>(apiPaths.labSettings(), jsonInit('PUT', input));
}

export function listLabServices(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<LabService[]> {
  return apiList<LabService>(apiPaths.labServices(engagementId), options);
}

export function stopLabService(
  engagementId: string,
  serviceId: string,
): Promise<LabServiceStopResponse> {
  return apiFetch<LabServiceStopResponse>(
    apiPaths.labServiceStop(engagementId, serviceId),
    {method: 'POST'},
  );
}

export function getLabServiceActions(
  engagementId: string,
  serviceId: string,
  options: ApiRequestOptions = {},
): Promise<LabServiceActions> {
  return apiFetch<LabServiceActions>(
    apiPaths.labServiceActions(engagementId, serviceId),
    {signal: options.signal},
  );
}

export const listLabServiceActions = getLabServiceActions;

// ---------------------------------------------------------------------------
// V2 U3 service profiles, sessions/C2 actions, cloud resources and cleanup
// ---------------------------------------------------------------------------

export function listServiceProfiles(
  options: ApiRequestOptions = {},
): Promise<ServiceProfile[]> {
  return apiList<ServiceProfile>(apiPaths.serviceProfiles(), options);
}

export function listSessions(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<ServiceSession[]> {
  return apiList<ServiceSession>(apiPaths.sessions({engagement_id: engagementId}), options);
}

export function createServiceSession(
  input: ServiceSessionCreateInput,
): Promise<ServiceSessionResponse> {
  return apiFetch<ServiceSessionResponse>(apiPaths.sessions(), jsonInit('POST', input));
}

export function createSessionAction(
  sessionId: string,
  input: ServiceSessionActionInput,
): Promise<ServiceSessionActionResponse> {
  return apiFetch<ServiceSessionActionResponse>(
    apiPaths.sessionActions(sessionId),
    jsonInit('POST', input),
  );
}

export function stopSession(
  sessionId: string,
  input: {approval_id?: string; approval_hash?: string} = {},
): Promise<ServiceSessionResponse> {
  return apiFetch<ServiceSessionResponse>(
    apiPaths.sessionStop(sessionId),
    jsonInit('POST', input),
  );
}

export function rotateSession(
  sessionId: string,
  input: {approval_id?: string; approval_hash?: string} = {},
): Promise<SessionRotateResponse> {
  return apiFetch<SessionRotateResponse>(apiPaths.sessionRotate(sessionId), jsonInit('POST', input));
}

export function listSessionActions(
  sessionId: string,
  options: ApiRequestOptions = {},
): Promise<ServiceSessionAction[]> {
  return apiList<ServiceSessionAction>(apiPaths.sessionActions(sessionId), options);
}

export function getSessionLogs(
  sessionId: string,
  options: ApiRequestOptions = {},
): Promise<string> {
  const token = getToken();
  const headers = new Headers();
  headers.set('Accept', 'text/plain');
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const request = fetch(`${API_BASE}${apiPaths.sessionLogs(sessionId)}`, {
    headers,
    signal: options.signal,
  }).then(async (response) => {
    if (!response.ok) {
      let text = '';
      try {
        text = await response.text();
      } catch {
        // ignore unreadable body
      }
      throw parseErrorEnvelope(response.status, text);
    }
    return response.text();
  });
  return request;
}

export function listCloudResources(
  engagementId: string,
  params: CloudResourcesQuery = {},
  options: ApiRequestOptions = {},
): Promise<CloudResource[]> {
  return apiList<CloudResource>(apiPaths.cloudResources(engagementId, params), options);
}

export function listCloudCredentialsVault(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CloudCredentialVaultView[]> {
  return apiList<CloudCredentialVaultView>(
    apiPaths.cloudCredentialsVault(engagementId),
    options,
  );
}

// ---------------------------------------------------------------------------
// V3 Campaign Concierge
// ---------------------------------------------------------------------------

export function listCampaigns(options: ApiRequestOptions = {}): Promise<CampaignSummary[]> {
  return apiList<CampaignSummary>(apiPaths.campaigns(), options);
}

export function createCampaign(input: CampaignCreateInput): Promise<CampaignCreateResponse> {
  return apiFetch<CampaignCreateResponse>(apiPaths.campaigns(), jsonInit('POST', input));
}

export function getCampaign(
  id: string,
  options: ApiRequestOptions = {},
): Promise<CampaignDetail> {
  return apiFetch<CampaignDetail>(apiPaths.campaign(id), {signal: options.signal});
}

export function listCampaignBriefs(
  id: string,
  options: ApiRequestOptions = {},
): Promise<CampaignBrief[]> {
  return apiList<CampaignBrief>(apiPaths.campaignBriefs(id), options);
}

export function confirmCampaignBrief(
  id: string,
  version: number,
  input: CampaignBriefConfirmInput,
): Promise<CampaignConfirmResponse> {
  return apiFetch<CampaignConfirmResponse>(
    apiPaths.campaignBriefConfirm(id, version),
    jsonInit('POST', input),
  );
}

export function listCampaignPlans(
  id: string,
  options: ApiRequestOptions = {},
): Promise<CampaignPlan[]> {
  return apiList<CampaignPlan>(apiPaths.campaignPlans(id), options);
}

export function confirmCampaignPlan(
  id: string,
  planId: string,
  input: CampaignPlanConfirmInput,
): Promise<CampaignConfirmResponse> {
  return apiFetch<CampaignConfirmResponse>(
    apiPaths.campaignPlanConfirm(id, planId),
    jsonInit('POST', input),
  );
}

export function confirmCampaignScopeProposal(
  id: string,
  proposalId: string,
  input: CampaignScopeConfirmInput = {},
): Promise<CampaignConfirmResponse> {
  return apiFetch<CampaignConfirmResponse>(
    apiPaths.campaignScopeProposalConfirm(id, proposalId),
    jsonInit('POST', input),
  );
}

export function waiveCampaignReport(
  id: string,
  input: CampaignWaiverInput,
): Promise<CampaignConfirmResponse> {
  return apiFetch<CampaignConfirmResponse>(
    apiPaths.campaignReportWaiver(id),
    jsonInit('POST', input),
  );
}

export function listCampaignCoverage(
  id: string,
  params: CampaignCoverageQuery = {},
  options: ApiRequestOptions = {},
): Promise<CampaignCoverageResponse> {
  return apiFetch<CampaignCoverageResponse>(apiPaths.campaignCoverage(id, params), {
    signal: options.signal,
  });
}

export function listCampaignIterations(
  id: string,
  options: ApiRequestOptions = {},
): Promise<CampaignIteration[]> {
  return apiList<CampaignIteration>(apiPaths.campaignIterations(id), options);
}

export function listCampaignLabs(
  id: string,
  options: ApiRequestOptions = {},
): Promise<CampaignLab[]> {
  return apiList<CampaignLab>(apiPaths.campaignLabs(id), options);
}

export function createCampaignLab(
  id: string,
  input: CampaignLabCreateInput,
): Promise<CampaignLabCreateResponse> {
  return apiFetch<CampaignLabCreateResponse>(apiPaths.campaignLabs(id), jsonInit('POST', input));
}

export async function uploadCampaignLabSource(
  id: string,
  file: File,
): Promise<CampaignLabSourceResponse> {
  const token = getToken();
  const headers = new Headers();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const form = new FormData();
  form.append('file', file);
  const response = await fetch(`${API_BASE}${apiPaths.campaignLabSource(id)}`, {
    method: 'POST',
    headers,
    body: form,
  });
  if (!response.ok) {
    await throwResponseError(response);
  }
  return (await response.json()) as CampaignLabSourceResponse;
}

export function promoteCampaignLab(
  id: string,
  labId: string,
  input: CampaignLabPromoteInput,
): Promise<CampaignLabPromoteResponse> {
  return apiFetch<CampaignLabPromoteResponse>(
    apiPaths.campaignLabPromote(id, labId),
    jsonInit('POST', input),
  );
}

export function campaignLabAction(
  id: string,
  labId: string,
  action: 'start' | 'stop' | 'replay',
): Promise<PlatformLabActionResponse> {
  return apiFetch<PlatformLabActionResponse>(
    apiPaths.campaignLabAction(id, labId, action),
    jsonInit('POST', {}),
  );
}

export function listCampaignTriggers(
  id: string,
  options: ApiRequestOptions = {},
): Promise<CampaignTrigger[]> {
  return apiList<CampaignTrigger>(apiPaths.campaignTriggers(id), options);
}

export function listAgentSkills(
  options: ApiRequestOptions = {},
): Promise<CampaignSkillsResponse> {
  return apiFetch<CampaignSkillsResponse>(apiPaths.agentSkills(), {
    signal: options.signal,
  });
}

// ---------------------------------------------------------------------------
// Tools, artifacts, stats, logs
// ---------------------------------------------------------------------------

export function listTools(options: ApiRequestOptions = {}): Promise<Tool[]> {
  return apiList<Tool>(apiPaths.tools(), options);
}

export function getArtifact(id: string, options: ApiRequestOptions = {}): Promise<Artifact> {
  return apiFetch<Artifact>(apiPaths.artifact(id), {signal: options.signal});
}

// getArtifactContent fetches the artifact as text with the operator token. The
// backend serves artifacts as text/plain with an attachment disposition and
// audits purpose=reveal|download before serving bytes.
export async function getArtifactContent(
  id: string,
  options: ApiRequestOptions & {purpose?: 'reveal' | 'download'} = {},
): Promise<string> {
  const token = getToken();
  const headers = new Headers();
  headers.set('Accept', 'text/plain');
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const path = options.purpose
    ? apiPaths.artifactContentPurpose(id, options.purpose)
    : apiPaths.artifactContent(id);
  const response = await fetch(`${API_BASE}${path}`, {
    method: 'GET',
    headers,
    cache: 'no-store',
    signal: options.signal,
  });
  if (!response.ok) {
    await throwResponseError(response);
  }
  return response.text();
}

// postArtifactAccess records an explicit copy audit before the UI writes the
// clipboard. The server returns 204 with no artifact value.
export async function postArtifactAccess(
  id: string,
  payload: {action: string; surface: string},
  options: ApiRequestOptions = {},
): Promise<void> {
  const token = getToken();
  const headers = new Headers({'Content-Type': 'application/json'});
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const response = await fetch(`${API_BASE}${apiPaths.artifactAccess(id)}`, {
    method: 'POST',
    headers,
    cache: 'no-store',
    body: JSON.stringify(payload),
    signal: options.signal,
  });
  if (!response.ok) {
    await throwResponseError(response);
  }
}

export function getUsageStats(
  params: UsageStatsQuery = {},
  options: ApiRequestOptions = {},
): Promise<UsageStats[]> {
  return apiList<UsageStats>(apiPaths.statsUsage(params), options);
}

export function getStatsUsageBreakdown(
  params: UsageStatsQuery = {},
  options: ApiRequestOptions = {},
): Promise<UsageBreakdownResponse> {
  return apiFetch<UsageBreakdownResponse>(apiPaths.statsUsage(params), {
    signal: options.signal,
  });
}

export function getStatsOverview(options: ApiRequestOptions = {}): Promise<StatsOverview> {
  return apiFetch<StatsOverview>(apiPaths.statsOverview(), {signal: options.signal});
}

export function getLogEvents(
  params: LogEventsQuery = {},
  options: ApiRequestOptions = {},
): Promise<LogEventsResponse> {
  return apiFetch<LogEventsResponse>(apiPaths.logsEvents(params), {signal: options.signal});
}

export async function exportAuditLogs(
  params: LogAuditExportQuery = {},
  options: ApiRequestOptions = {},
): Promise<AuditExportResponse> {
  const {blob, headers} = await fetchDownload(apiPaths.logsAuditExport(params), options);
  return {
    blob,
    filename: downloadFilenameFromHeaders(headers, 'audit-events.jsonl'),
    verifyOk: parseHeaderBool(headers.get('X-Audit-Verify-Ok')),
    truncated: parseHeaderBool(headers.get('X-Audit-Truncated')),
    exported: parseHeaderInt(headers.get('X-Audit-Exported')),
  };
}

export function getSystemLogs(
  params: SystemLogsQuery = {},
  options: ApiRequestOptions = {},
): Promise<SystemLogsResponse> {
  return apiFetch<SystemLogsResponse>(apiPaths.logsSystem(params), {
    signal: options.signal,
  });
}

export async function exportSystemLogs(
  file: string,
  options: ApiRequestOptions = {},
): Promise<DownloadFile> {
  const {blob, headers} = await fetchDownload(apiPaths.logsSystemExport({file}), options);
  return {
    blob,
    filename: downloadFilenameFromHeaders(headers, defaultSystemLogFilename(file)),
  };
}

// ---------------------------------------------------------------------------
// Knowledge base (CVE Library)
// ---------------------------------------------------------------------------

export function searchKB(
  params: KBSearchQuery = {},
  options: ApiRequestOptions = {},
): Promise<KBSearchResponse> {
  return apiFetch<KBSearchResponse>(apiPaths.kbSearch(params), {signal: options.signal});
}

export function getKBEntry(cveId: string, options: ApiRequestOptions = {}): Promise<KBEntry> {
  return apiFetch<KBEntry>(apiPaths.kbEntry(cveId), {signal: options.signal});
}

export function getKBPOC(pocId: string, options: ApiRequestOptions = {}): Promise<KBPOCResult> {
  return apiFetch<KBPOCResult>(apiPaths.kbPOC(pocId), {signal: options.signal});
}

export async function deleteKBEntry(cveId: string): Promise<void> {
  await apiFetch<null>(apiPaths.kbEntry(cveId), {method: 'DELETE'});
}

export function rebuildKBFTS(): Promise<KBRebuildFTSResponse> {
  return apiFetch<KBRebuildFTSResponse>(apiPaths.kbRebuildFTS(), {method: 'POST'});
}

export function getKBStats(options: ApiRequestOptions = {}): Promise<KBStats> {
  return apiFetch<KBStats>(apiPaths.kbStats(), {signal: options.signal});
}

// ---------------------------------------------------------------------------
// Curator settings, status, runs and controls
// ---------------------------------------------------------------------------

export function getCuratorSettings(options: ApiRequestOptions = {}): Promise<CuratorSettings> {
  return apiFetch<CuratorSettings>(apiPaths.cveResearchCuratorSettings(), {
    signal: options.signal,
  });
}

export function updateCuratorSettings(input: CuratorSettingsInput): Promise<CuratorSettings> {
  return apiFetch<CuratorSettings>(
    apiPaths.cveResearchCuratorSettings(),
    jsonInit('PUT', input),
  );
}

export function getCuratorStatus(options: ApiRequestOptions = {}): Promise<CuratorStatus> {
  return apiFetch<CuratorStatus>(apiPaths.curatorStatus(), {signal: options.signal});
}

export function runCurator(input: {
  trigger?: string;
  max_items?: number;
} = {}): Promise<CuratorRunTriggerResponse> {
  return apiFetch<CuratorRunTriggerResponse>(
    apiPaths.curatorRunTrigger(),
    jsonInit('POST', input),
  );
}

export function pauseCurator(): Promise<CuratorControlResponse> {
  return apiFetch<CuratorControlResponse>(apiPaths.curatorPause(), {method: 'POST'});
}

export function resumeCurator(): Promise<CuratorControlResponse> {
  return apiFetch<CuratorControlResponse>(apiPaths.curatorResume(), {method: 'POST'});
}

export function stopCurator(): Promise<CuratorControlResponse> {
  return apiFetch<CuratorControlResponse>(apiPaths.curatorStop(), {method: 'POST'});
}

export function listCuratorRuns(
  params: CuratorRunsQuery = {},
  options: ApiRequestOptions = {},
): Promise<CuratorRunsResponse> {
  return apiFetch<CuratorRunsResponse>(apiPaths.curatorRuns(params), {signal: options.signal});
}

export function getCuratorRun(
  id: string,
  options: ApiRequestOptions = {},
): Promise<CuratorRun> {
  return apiFetch<CuratorRun>(apiPaths.curatorRun(id), {signal: options.signal});
}

// ---------------------------------------------------------------------------
// CVE knowledge distiller settings, compile controls, docs and ideas
// ---------------------------------------------------------------------------

export function getDistillSettings(
  options: ApiRequestOptions = {},
): Promise<DistillSettings> {
  return apiFetch<DistillSettings>(apiPaths.distillSettings(), {signal: options.signal});
}

export function updateDistillSettings(input: DistillSettingsInput): Promise<DistillSettings> {
  return apiFetch<DistillSettings>(
    apiPaths.distillSettings(),
    jsonInit('PUT', input),
  );
}

export function compileDistill(input: {
  cve_id: string;
  force?: boolean;
}): Promise<DistillCompileResponse> {
  return apiFetch<DistillCompileResponse>(
    apiPaths.distillCompile(),
    jsonInit('POST', input),
  );
}

export function batchDistill(input: DistillBatchInput): Promise<DistillBatchResponse> {
  return apiFetch<DistillBatchResponse>(
    apiPaths.distillBatch(),
    jsonInit('POST', input),
  );
}

export function pauseDistill(): Promise<DistillControlResponse> {
  return apiFetch<DistillControlResponse>(apiPaths.distillPause(), {method: 'POST'});
}

export function resumeDistill(): Promise<DistillControlResponse> {
  return apiFetch<DistillControlResponse>(apiPaths.distillResume(), {method: 'POST'});
}

export function getDistillStatus(
  options: ApiRequestOptions = {},
): Promise<DistillStatus> {
  return apiFetch<DistillStatus>(apiPaths.distillStatus(), {signal: options.signal});
}

export function getDistillDoc(
  cveID: string,
  options: ApiRequestOptions = {},
): Promise<DistillDocResponse> {
  return apiFetch<DistillDocResponse>(apiPaths.distillDoc(cveID), {signal: options.signal});
}

export function listDistillDocs(
  params: DistillDocsQuery = {},
  options: ApiRequestOptions = {},
): Promise<DistillDocsResponse> {
  return apiFetch<DistillDocsResponse>(apiPaths.distillDocs(params), {
    signal: options.signal,
  });
}

export function getDistillIdea(
  id: string,
  options: ApiRequestOptions = {},
): Promise<DistillIdeaResponse> {
  return apiFetch<DistillIdeaResponse>(apiPaths.distillIdea(id), {signal: options.signal});
}

export function promoteDistillDoc(
  cveID: string,
  input: {trust: 'verified'; note: string},
): Promise<DistillPromoteResponse> {
  return apiFetch<DistillPromoteResponse>(
    apiPaths.distillPromote(cveID),
    jsonInit('POST', input),
  );
}

export async function deleteDistillDoc(cveID: string): Promise<void> {
  await apiFetch<null>(apiPaths.distillDoc(cveID), {method: 'DELETE'});
}

// ---------------------------------------------------------------------------
// Automated CVE research and independent verification
// ---------------------------------------------------------------------------

export function getAutoVerifySettings(
  options: ApiRequestOptions = {},
): Promise<AutoVerifySettings> {
  return apiFetch<AutoVerifySettings>(apiPaths.autoVerifySettings(), {
    signal: options.signal,
  });
}

export function updateAutoVerifySettings(
  input: AutoVerifySettingsInput,
): Promise<AutoVerifySettings> {
  return apiFetch<AutoVerifySettings>(
    apiPaths.autoVerifySettings(),
    jsonInit('PUT', input),
  );
}

export function startAutoVerifyResearch(input: {
  cve_id: string;
  force?: boolean;
}): Promise<AutoVerifyResearchResponse> {
  return apiFetch<AutoVerifyResearchResponse>(
    apiPaths.autoVerifyResearch(),
    jsonInit('POST', input),
  );
}

export function batchAutoVerify(input: {
  cve_ids?: string[];
  limit?: number;
  force?: boolean;
}): Promise<AutoVerifyBatchResponse> {
  return apiFetch<AutoVerifyBatchResponse>(
    apiPaths.autoVerifyBatch(),
    jsonInit('POST', input),
  );
}

export function pauseAutoVerify(): Promise<AutoVerifyControlResponse> {
  return apiFetch<AutoVerifyControlResponse>(apiPaths.autoVerifyPause(), {
    method: 'POST',
  });
}

export function resumeAutoVerify(): Promise<AutoVerifyControlResponse> {
  return apiFetch<AutoVerifyControlResponse>(apiPaths.autoVerifyResume(), {
    method: 'POST',
  });
}

export function getAutoVerifyStatus(
  options: ApiRequestOptions = {},
): Promise<AutoVerifyStatus> {
  return apiFetch<AutoVerifyStatus>(apiPaths.autoVerifyStatus(), {
    signal: options.signal,
  });
}

export function listAutoVerifyRuns(
  params: AutoVerifyRunsQuery = {},
  options: ApiRequestOptions = {},
): Promise<AutoVerifyRunsResponse> {
  return apiFetch<AutoVerifyRunsResponse>(apiPaths.autoVerifyRuns(params), {
    signal: options.signal,
  });
}

export function getAutoVerifyRun(
  id: string,
  options: ApiRequestOptions = {},
): Promise<AutoVerifyRun> {
  return apiFetch<AutoVerifyRun>(apiPaths.autoVerifyRun(id), {
    signal: options.signal,
  });
}

export function getAutoVerifyCVE(
  cveId: string,
  options: ApiRequestOptions = {},
): Promise<AutoVerifyCVEResponse> {
  return apiFetch<AutoVerifyCVEResponse>(apiPaths.autoVerifyCVE(cveId), {
    signal: options.signal,
  });
}

// ---------------------------------------------------------------------------
// V2 U2 playbooks and ATT&CK timeline
// ---------------------------------------------------------------------------

export function listPlaybooks(
  params: PlaybooksQuery = {},
  options: ApiRequestOptions = {},
): Promise<PlaybookSummary[]> {
  return apiList<PlaybookSummary>(apiPaths.playbooks(params), options);
}

export function getPlaybook(
  id: string,
  options: ApiRequestOptions = {},
): Promise<PlaybookDetail> {
  return apiFetch<PlaybookDetail>(apiPaths.playbook(id), {signal: options.signal});
}

export function setPlaybookEnabled(id: string, enabled: boolean): Promise<{id: string; enabled: boolean}> {
  return apiFetch<{id: string; enabled: boolean}>(apiPaths.playbookEnabled(id), jsonInit('PUT', {enabled}));
}

export function startPlaybookRun(
  engagementId: string,
  input: PlaybookRunInput,
): Promise<StartPlaybookRunResponse> {
  return apiFetch<StartPlaybookRunResponse>(apiPaths.engagementPlaybookRuns(engagementId), jsonInit('POST', input));
}

export function listRunPlaybookRuns(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<PlaybookRun[]> {
  return apiList<PlaybookRun>(apiPaths.runPlaybookRuns(runId), options);
}

export function listRunAttackSteps(
  runId: string,
  params: AttackStepsQuery = {},
  options: ApiRequestOptions = {},
): Promise<AttackStep[]> {
  return apiList<AttackStep>(apiPaths.runAttackSteps(runId, params), options);
}

export function listEngagementAttackSteps(
  engagementId: string,
  params: AttackStepsQuery = {},
  options: ApiRequestOptions = {},
): Promise<AttackStep[]> {
  return apiList<AttackStep>(apiPaths.engagementAttackSteps(engagementId, params), options);
}

export function listRunPersistence(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<PersistenceItem[]> {
  return apiList<PersistenceItem>(apiPaths.runPersistence(runId), options);
}

export function listRunCleanupActions(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<CleanupActionView[]> {
  return apiList<CleanupActionView>(apiPaths.runCleanupActions(runId), options);
}

export function getRunCleanup(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<RunCleanupReport> {
  return apiFetch<RunCleanupReport>(apiPaths.runCleanup(runId), {signal: options.signal});
}

// ---------------------------------------------------------------------------
// V4 platform settings, app artifacts, evidence, labs, MITM and IAP
// ---------------------------------------------------------------------------

export function getREASettings(
  options: ApiRequestOptions = {},
): Promise<REASettingsResponse> {
  return apiFetch<REASettingsResponse>(apiPaths.reaSettings(), {
    signal: options.signal,
  });
}

export function updateREASettings(
  input: REASettingsUpdateInput,
): Promise<REASettingsResponse> {
  return apiFetch<REASettingsResponse>(apiPaths.reaSettings(), jsonInit('PUT', input));
}

export function probeREAProvider(
  providerId: string,
): Promise<CapabilityProbeResponse> {
  return apiFetch<CapabilityProbeResponse>(apiPaths.reaProviderProbe(providerId), {
    method: 'POST',
  });
}

export function getCapabilities(
  options: ApiRequestOptions = {},
): Promise<CapabilityRow[]> {
  return apiList<CapabilityRow>(apiPaths.capabilities(), options);
}

export function probeCapability(
  name: string,
  input?: {provider_id?: string; engagement_id?: string},
): Promise<CapabilityProbeResponse> {
  return apiFetch<CapabilityProbeResponse>(
    apiPaths.capabilityProbe(name),
    input ? jsonInit('POST', input) : {method: 'POST'},
  );
}

export function listToolProfiles(
  options: ApiRequestOptions = {},
): Promise<ToolProfile[]> {
  return apiList<ToolProfile>(apiPaths.toolProfiles(), options);
}

export function verifyToolProfile(name: string): Promise<ToolProfile> {
  return apiFetch<ToolProfile>(apiPaths.toolProfileVerify(name), {method: 'POST'});
}

export async function uploadAppArtifact(
  input: AppArtifactUploadInput,
  options: ApiRequestOptions = {},
): Promise<AppArtifact> {
  const form = new FormData();
  form.set('engagement_id', input.engagement_id);
  form.set('target_kind', input.target_kind);
  form.set('authorization_note', input.authorization_note);
  if (input.package_id?.trim()) form.set('package_id', input.package_id.trim());
  if (input.bundle_id?.trim()) form.set('bundle_id', input.bundle_id.trim());
  if (input.version?.trim()) form.set('version', input.version.trim());
  const fallbackName =
    typeof File !== 'undefined' && input.file instanceof File && input.file.name
      ? input.file.name
      : 'artifact';
  form.set('file', input.file, input.filename?.trim() || fallbackName);

  const token = getToken();
  const headers = new Headers();
  headers.set('Accept', 'application/json');
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch(`${API_BASE}${apiPaths.appArtifacts()}`, {
    method: 'POST',
    headers,
    body: form,
    signal: options.signal,
  });
  if (!response.ok) {
    await throwResponseError(response);
  }
  const text = await response.text();
  if (text.trim() === '') {
    throw new ApiError(response.status, 'invalid_response', 'Server returned invalid JSON');
  }
  try {
    return JSON.parse(text) as AppArtifact;
  } catch {
    throw new ApiError(response.status, 'invalid_response', 'Server returned invalid JSON');
  }
}

export function getAppArtifact(
  id: string,
  options: ApiRequestOptions = {},
): Promise<AppArtifact> {
  return apiFetch<AppArtifact>(apiPaths.appArtifact(id), {signal: options.signal});
}

export function getREAAnalysis(
  id: string,
  options: ApiRequestOptions = {},
): Promise<REAAnalysis> {
  return apiFetch<REAAnalysis>(apiPaths.reaAnalysis(id), {signal: options.signal});
}

export function listREAAnalysesForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<REAAnalysis[]> {
  return apiList<REAAnalysis>(apiPaths.engagementREAAnalyses(engagementId), options);
}

export function createREAAnalysis(
  engagementId: string,
  input: REAAnalysisCreateInput,
): Promise<REAAnalysisCreateResponse> {
  return apiFetch<REAAnalysisCreateResponse>(
    apiPaths.engagementREAAnalyses(engagementId),
    jsonInit('POST', input),
  );
}

export function listPlatformTargetsForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<PlatformTarget[]> {
  return apiList<PlatformTarget>(apiPaths.engagementAppTargets(engagementId), options);
}

export function createPlatformTarget(
  engagementId: string,
  input: PlatformTargetInput,
): Promise<PlatformTarget> {
  return apiFetch<PlatformTarget>(
    apiPaths.engagementAppTargets(engagementId),
    jsonInit('POST', input),
  );
}

export function createMobileDevice(
  engagementId: string,
  input: MobileDeviceInput,
): Promise<MobileDevice> {
  return apiFetch<MobileDevice>(
    apiPaths.engagementDevices(engagementId),
    jsonInit('POST', input),
  );
}

export function createAppAuthorization(
  engagementId: string,
  input: MobileAppAuthorizationInput,
): Promise<MobileAppAuthorization> {
  return apiFetch<MobileAppAuthorization>(
    apiPaths.engagementAppAuthorizations(engagementId),
    jsonInit('POST', input),
  );
}

export function listPlatformLabsForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<PlatformLab[]> {
  return apiList<PlatformLab>(apiPaths.engagementPlatformLabs(engagementId), options);
}

export function createPlatformLab(
  engagementId: string,
  input: PlatformLabCreateInput,
): Promise<PlatformLab> {
  return apiFetch<PlatformLab>(
    apiPaths.engagementPlatformLabs(engagementId),
    jsonInit('POST', input),
  );
}

export function platformLabAction(
  engagementId: string,
  labId: string,
  action: 'start' | 'stop' | 'replay',
): Promise<PlatformLabActionResponse> {
  return apiFetch<PlatformLabActionResponse>(
    apiPaths.engagementPlatformLabAction(engagementId, labId, action),
    {method: 'POST'},
  );
}

export function listMITMSessionsForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<MITMSession[]> {
  return apiList<MITMSession>(apiPaths.engagementMITMSessions(engagementId), options);
}

export function createMITMSession(
  engagementId: string,
  input: MITMSessionInput,
): Promise<MITMSession> {
  return apiFetch<MITMSession>(
    apiPaths.engagementMITMSessions(engagementId),
    jsonInit('POST', input),
  );
}

export function stopMITMSession(id: string): Promise<MITMSession> {
  return apiFetch<MITMSession>(apiPaths.mitmSessionStop(id), {method: 'POST'});
}

export function listEvidenceForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<EvidenceRow[]> {
  return apiList<EvidenceRow>(apiPaths.engagementEvidence(engagementId), options);
}

export function getEvidence(
  id: string,
  options: ApiRequestOptions = {},
): Promise<EvidenceRow> {
  return apiFetch<EvidenceRow>(apiPaths.evidence(id), {signal: options.signal});
}

export async function getEvidenceRaw(
  id: string,
  options: ApiRequestOptions = {},
): Promise<DownloadFile & {headers: Headers}> {
  const {blob, headers} = await fetchDownload(apiPaths.evidenceRaw(id), options);
  return {
    blob,
    headers,
    filename: downloadFilenameFromHeaders(headers, `evidence-${id}.bin`),
  };
}

export function verifyEvidence(
  id: string,
  input: {verifier_id?: string; decision?: string} = {},
): Promise<EvidenceRow & {verified?: boolean; decision?: string}> {
  return apiFetch<EvidenceRow & {verified?: boolean; decision?: string}>(
    apiPaths.evidenceVerify(id),
    jsonInit('POST', input),
  );
}

export function listImpactProofsForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<ImpactProof[]> {
  return apiList<ImpactProof>(apiPaths.engagementImpactProofs(engagementId), options);
}

export function listIAPFixtures(
  engagementId?: string,
  options: ApiRequestOptions = {},
): Promise<IAPFixture[]> {
  return apiList<IAPFixture>(
    apiPaths.iapFixtures({engagement_id: engagementId}),
    options,
  );
}

export function getIAPFixtureLedger(
  fixtureId: string,
  accountId?: string,
  options: ApiRequestOptions = {},
): Promise<IAPFixtureLedgerResponse> {
  return apiFetch<IAPFixtureLedgerResponse>(
    apiPaths.iapFixtureLedger(fixtureId, {account_id: accountId}),
    {signal: options.signal},
  );
}

export function resetIAPFixture(
  fixtureId: string,
  approvalId: string,
): Promise<IAPFixtureResetResponse> {
  return apiFetch<IAPFixtureResetResponse>(
    apiPaths.iapFixtureReset(fixtureId),
    jsonInit('POST', {approval_id: approvalId}),
  );
}


// ---------------------------------------------------------------------------
// V2 U4 universal report profiles and PoC packages/replays
// ---------------------------------------------------------------------------

async function fetchDownloadWithHeaders(
  path: string,
  extraHeaders: Record<string, string>,
  options: ApiRequestOptions = {},
): Promise<{blob: Blob; headers: Headers}> {
  const token = getToken();
  const headers = new Headers();
  headers.set('Accept', '*/*');
  if (token) headers.set('Authorization', `Bearer ${token}`);
  for (const [key, value] of Object.entries(extraHeaders ?? {})) {
    if (value !== undefined && value !== null && String(value) !== '') {
      headers.set(key, String(value));
    }
  }
  const response = await fetch(`${API_BASE}${path}`, {
    method: 'GET',
    headers,
    signal: options.signal,
    cache: options.cache,
  });
  if (!response.ok) {
    await throwResponseError(response);
  }
  const blob = await response.blob();
  return {blob, headers: response.headers};
}

export function createProfileReport(input: {
  engagement_id: string;
  run_id?: string;
  profile: string;
  language: string;
  require_narrative?: boolean;
}): Promise<ReportProfileCreateResponse> {
  return apiFetch<ReportProfileCreateResponse>(
    apiPaths.reportsCreate(),
    jsonInit('POST', input),
  );
}

export function getProfileReport(
  reportRunId: string,
  options: ApiRequestOptions = {},
): Promise<ReportProfileDetailResponse> {
  return apiFetch<ReportProfileDetailResponse>(apiPaths.reportProfile(reportRunId), {
    signal: options.signal,
  });
}

export function listProfileReports(
  params: {
    engagement_id?: string;
    run_id?: string;
    profile?: string;
    language?: string;
    limit?: number | string;
    offset?: number | string;
  } = {},
  options: ApiRequestOptions = {},
): Promise<ProfileReportListResponse> {
  return apiFetch<ProfileReportListResponse>(
    apiPaths.reportsList({...params, source: 'profile'}),
    {signal: options.signal},
  );
}

export function requestReportExportApproval(input: {
  report_run_id: string;
  format: string;
  language?: string;
  include_evidence?: boolean;
  redact_pii?: boolean;
}): Promise<Approval> {
  return apiFetch<Approval>(
    apiPaths.approvalsList(),
    jsonInit('POST', {approval_kind: 'report_export', ...input}),
  );
}

export async function downloadProfileReportExport(
  reportRunId: string,
  params: {
    format: string;
    lang?: string;
    include_evidence?: boolean;
    redact_pii?: boolean;
  },
  approvalId: string,
  approvalHash: string,
  options: ApiRequestOptions = {},
): Promise<DownloadFile> {
  const {blob, headers} = await fetchDownloadWithHeaders(
    apiPaths.reportProfileExport(reportRunId, params),
    {
      'X-RT-Approval-Id': approvalId,
      'X-RT-Approval-Hash': approvalHash,
    },
    options,
  );
  const ext = params.format || 'zip';
  return {
    blob,
    filename: downloadFilenameFromHeaders(
      headers,
      `report-profile-${reportRunId}.${ext}`,
    ),
  };
}

export function createPOCPackage(
  pocId: string,
  input: {redact_pii?: boolean} = {},
): Promise<POCPackageResponse> {
  return apiFetch<POCPackageResponse>(
    apiPaths.pocPackage(pocId),
    jsonInit('POST', input),
  );
}

export function getPOCPackage(
  pocId: string,
  options: ApiRequestOptions = {},
): Promise<POCPreviewView> {
  return apiFetch<POCPreviewView>(apiPaths.pocPackage(pocId), {
    signal: options.signal,
  });
}

export function requestPOCReplayApproval(input: {
  poc_id: string;
  finding_id?: string;
  package_id?: string;
  mode: string;
  interpreter: string;
  args?: string[];
  target_ref?: string;
  timeout_s?: number;
}): Promise<Approval> {
  return apiFetch<Approval>(
    apiPaths.approvalsList(),
    jsonInit('POST', {approval_kind: 'poc_replay', ...input}),
  );
}

export function submitPOCReplay(
  pocId: string,
  input: {
    finding_id?: string;
    package_id?: string;
    mode: string;
    interpreter: string;
    args?: string[];
    target_ref?: string;
    timeout_s?: number;
    approval_id: string;
    approval_hash: string;
  },
): Promise<POCReplayResponse> {
  return apiFetch<POCReplayResponse>(
    apiPaths.pocReplays(pocId),
    jsonInit('POST', input),
  );
}

export function listPOCruns(
  params: {finding_id?: string; poc_id?: string; limit?: number | string},
  options: ApiRequestOptions = {},
): Promise<POCListResponse<POCRunView>> {
  return apiFetch<POCListResponse<POCRunView>>(apiPaths.pocRuns(params), {
    signal: options.signal,
  });
}

export function listPOCs(
  findingId: string,
  options: ApiRequestOptions = {},
): Promise<POCListResponse<POCView>> {
  return apiFetch<POCListResponse<POCView>>(
    apiPaths.pocs({finding_id: findingId}),
    {signal: options.signal},
  );
}

// ---------------------------------------------------------------------------
// V5 crypto impact proof, settings, destinations, capabilities and evidence
// ---------------------------------------------------------------------------

export function getCryptoSettings(
  options: ApiRequestOptions = {},
): Promise<CryptoSettings> {
  return apiFetch<CryptoSettings>(apiPaths.settingsCrypto(), {
    signal: options.signal,
  });
}

export function updateCryptoSettings(
  input: CryptoSettingsUpdateInput,
): Promise<CryptoSettings> {
  return apiFetch<CryptoSettings>(
    apiPaths.settingsCrypto(),
    jsonInit('PUT', input),
  );
}

export function getCryptoConfig(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoEngagementConfig> {
  return apiFetch<CryptoEngagementConfig>(apiPaths.engagementCryptoConfig(engagementId), {
    signal: options.signal,
  });
}

export function updateCryptoConfig(
  engagementId: string,
  input: CryptoEngagementConfigUpdateInput,
): Promise<CryptoEngagementConfig> {
  return apiFetch<CryptoEngagementConfig>(
    apiPaths.engagementCryptoConfig(engagementId),
    jsonInit('PUT', input),
  );
}

export function listCryptoDestinations(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoDestination[]> {
  return apiList<CryptoDestination>(
    apiPaths.engagementCryptoDestinations(engagementId),
    options,
  );
}

export function createCryptoDestination(
  engagementId: string,
  input: CryptoDestinationInput,
): Promise<CryptoDestination> {
  return apiFetch<CryptoDestination>(
    apiPaths.engagementCryptoDestinations(engagementId),
    jsonInit('POST', input),
  );
}

export function deleteCryptoDestination(
  engagementId: string,
  destinationId: string,
): Promise<CryptoDestination> {
  return apiFetch<CryptoDestination>(
    apiPaths.engagementCryptoDestination(engagementId, destinationId),
    {method: 'DELETE'},
  );
}

export function listCryptoProofsForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoProofRun[]> {
  return apiList<CryptoProofRun>(
    apiPaths.engagementCryptoProofs(engagementId),
    options,
  );
}

export function createCryptoProof(
  engagementId: string,
  input: CryptoCreateProofInput,
): Promise<CryptoProofRun> {
  return apiFetch<CryptoProofRun>(
    apiPaths.engagementCryptoProofs(engagementId),
    jsonInit('POST', input),
  );
}

export function getCryptoProof(
  proofId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoProofRun> {
  return apiFetch<CryptoProofRun>(apiPaths.cryptoProof(proofId), {
    signal: options.signal,
  });
}

export function listCryptoProofFindings(
  proofId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoWalletFinding[]> {
  return apiList<CryptoWalletFinding>(
    apiPaths.cryptoProofFindings(proofId),
    options,
  );
}

export function listCryptoProofPlans(
  proofId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoSweepPlan[]> {
  return apiList<CryptoSweepPlan>(
    apiPaths.cryptoProofPlans(proofId),
    options,
  );
}

export function listCryptoProofTransfers(
  proofId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoAssetTransfer[]> {
  return apiList<CryptoAssetTransfer>(
    apiPaths.cryptoProofTransfers(proofId),
    options,
  );
}

export function getCryptoProofStatus(
  proofId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoProofStatusResponse> {
  return apiFetch<CryptoProofStatusResponse>(apiPaths.cryptoProofStatus(proofId), {
    signal: options.signal,
  });
}

export function previewCryptoProof(
  proofId: string,
  input: {sign_only?: boolean} = {},
): Promise<CryptoProofPreviewResponse> {
  return apiFetch<CryptoProofPreviewResponse>(
    apiPaths.cryptoProofPreview(proofId),
    jsonInit('POST', input),
  );
}

export function signPreviewCryptoProof(
  proofId: string,
): Promise<CryptoProofPreviewResponse> {
  return apiFetch<CryptoProofPreviewResponse>(
    apiPaths.cryptoProofSignPreview(proofId),
    jsonInit('POST', {}),
  );
}

export function requestCryptoProofApprovals(
  proofId: string,
  input: {plan_id?: string; intent_hash?: string; plan_hash?: string} = {},
): Promise<CryptoProofApprovalsResponse> {
  return apiFetch<CryptoProofApprovalsResponse>(
    apiPaths.cryptoProofApprovals(proofId),
    jsonInit('POST', input),
  );
}

export function approveCryptoProof(
  proofId: string,
  input: CryptoProofApproveInput,
): Promise<CryptoProofRun> {
  return apiFetch<CryptoProofRun>(
    apiPaths.cryptoProofApprove(proofId),
    jsonInit('POST', input),
  );
}

export function executeCryptoProof(
  proofId: string,
  input: CryptoProofExecuteInput = {},
): Promise<CryptoProofExecuteResponse> {
  return apiFetch<CryptoProofExecuteResponse>(
    apiPaths.cryptoProofExecute(proofId),
    jsonInit('POST', input),
  );
}

export function verifyCryptoProof(
  proofId: string,
): Promise<CryptoProofVerifyResponse> {
  return apiFetch<CryptoProofVerifyResponse>(
    apiPaths.cryptoProofVerify(proofId),
    jsonInit('POST', {}),
  );
}

export function waiveCryptoProof(
  proofId: string,
  reason: string,
): Promise<CryptoProofRun> {
  return apiFetch<CryptoProofRun>(
    apiPaths.cryptoProofWaiver(proofId),
    jsonInit('POST', {reason}),
  );
}

export function listCryptoCapabilities(
  params: {engagement_id?: string; chain?: string; network?: string},
  options: ApiRequestOptions = {},
): Promise<CryptoCapabilitiesResponse> {
  return apiFetch<CryptoCapabilitiesResponse>(
    apiPaths.cryptoCapabilities(params),
    {signal: options.signal},
  );
}

export function listCryptoEvidenceForEngagement(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<CryptoEvidenceRow[]> {
  return apiList<CryptoEvidenceRow>(
    apiPaths.engagementCryptoEvidence(engagementId),
    options,
  );
}

export async function getEvidenceRawForPurpose(
  id: string,
  purpose = 'ui_reveal',
  options: ApiRequestOptions = {},
): Promise<DownloadFile & {headers: Headers}> {
  const {blob, headers} = await fetchDownload(
    apiPaths.evidenceRawPurpose(id, purpose),
    {...options, cache: 'no-store'},
  );
  return {
    blob,
    headers,
    filename: downloadFilenameFromHeaders(headers, `evidence-${id}.bin`),
  };
}

// ---------------------------------------------------------------------------
// V2 U8 notification settings and finding chains
// ---------------------------------------------------------------------------

export function listNotificationChannels(
  options: ApiRequestOptions = {},
): Promise<MaskedNotificationChannel[]> {
  return apiList<MaskedNotificationChannel>(apiPaths.notificationSettings(), options);
}

export function createNotificationChannel(
  input: NotificationChannelCreateInput,
): Promise<MaskedNotificationChannel> {
  return apiFetch<MaskedNotificationChannel>(
    apiPaths.notificationSettings(),
    jsonInit('POST', input),
  );
}

export function updateNotificationChannel(
  id: string,
  input: NotificationChannelUpdateInput,
): Promise<MaskedNotificationChannel> {
  return apiFetch<MaskedNotificationChannel>(
    apiPaths.notificationChannel(id),
    jsonInit('PUT', input),
  );
}

export async function deleteNotificationChannel(id: string): Promise<void> {
  await apiFetch<null>(apiPaths.notificationChannel(id), {method: 'DELETE'});
}

export function testNotificationChannel(id: string): Promise<NotificationTestResponse> {
  return apiFetch<NotificationTestResponse>(apiPaths.notificationChannelTest(id), {
    method: 'POST',
  });
}

export function listNotificationDeliveries(
  id: string,
  params: NotificationDeliveriesQuery = {},
  options: ApiRequestOptions = {},
): Promise<NotificationDelivery[]> {
  return apiList<NotificationDelivery>(apiPaths.notificationDeliveries(id, params), options);
}

export function listRunChains(
  runId: string,
  options: ApiRequestOptions = {},
): Promise<FindingChainWithSteps[]> {
  return apiList<FindingChainWithSteps>(apiPaths.runChains(runId), options);
}

export function listFindingChains(
  findingId: string,
  options: ApiRequestOptions = {},
): Promise<FindingChainWithSteps[]> {
  return apiList<FindingChainWithSteps>(apiPaths.findingChains(findingId), options);
}

export function createFindingChain(
  findingId: string,
  input: FindingChainCreateInput,
): Promise<FindingChainWithSteps> {
  return apiFetch<FindingChainWithSteps>(
    apiPaths.findingChains(findingId),
    jsonInit('POST', input),
  );
}

export function verifyChain(
  id: string,
  input: FindingChainVerifyInput,
): Promise<FindingChainWithSteps> {
  return apiFetch<FindingChainWithSteps>(apiPaths.chainVerify(id), jsonInit('POST', input));
}

export function rejectChain(id: string, reason: string): Promise<FindingChainWithSteps> {
  return apiFetch<FindingChainWithSteps>(apiPaths.chainReject(id), jsonInit('POST', {reason}));
}

// ---------------------------------------------------------------------------
// V2 U5 zero-day research: sources, patches/variants, fuzz, experiments,
// replicas, OAST sessions and verification/CVE candidate.
// ---------------------------------------------------------------------------

export function listSources(
  params: SourcesQuery = {},
  options: ApiRequestOptions = {},
): Promise<SourceAsset[]> {
  return apiList<SourceAsset>(apiPaths.sources(params), options);
}

export function getSource(
  id: string,
  options: ApiRequestOptions = {},
): Promise<SourceAsset> {
  return apiFetch<SourceAsset>(apiPaths.source(id), {signal: options.signal});
}

export function registerSourceRepo(input: {
  engagement_id: string;
  repo_url: string;
  ref?: string;
  license: string;
  authorization_note: string;
}): Promise<{job_id: string; source_asset_id: string}> {
  return apiFetch<{job_id: string; source_asset_id: string}>(
    apiPaths.sources(),
    jsonInit('POST', {kind: 'repo', ...input}),
  );
}

export async function uploadSourceArchive(
  input: {
    engagement_id: string;
    license: string;
    authorization_note: string;
    file: File;
  },
  options: ApiRequestOptions = {},
): Promise<SourceAsset> {
  const form = new FormData();
  form.append('archive', input.file, input.file.name);
  form.append('engagement_id', input.engagement_id);
  form.append('license', input.license);
  form.append('authorization_note', input.authorization_note);
  const headers = new Headers({Accept: 'application/json'});
  const token = getToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch(`${API_BASE}${apiPaths.sources()}`, {
    method: 'POST',
    body: form,
    headers,
    signal: options.signal,
  });
  if (!response.ok) {
    let text = '';
    try {
      text = await response.text();
    } catch {
      // ignore unreadable error body
    }
    throw parseErrorEnvelope(response.status, text);
  }
  return (await response.json()) as SourceAsset;
}

export function indexSource(id: string): Promise<{job_id: string}> {
  return apiFetch<{job_id: string}>(apiPaths.sourceIndex(id), jsonInit('POST', {}));
}

export function buildSource(
  id: string,
  input: {profile: string; language?: string; approval_id?: string; approval_hash?: string},
): Promise<{job_id: string}> {
  return apiFetch<{job_id: string}>(apiPaths.sourceBuild(id), jsonInit('POST', input));
}

export function listSourceFiles(
  id: string,
  options: ApiRequestOptions = {},
): Promise<SourceFileRecord[]> {
  return apiList<SourceFileRecord>(apiPaths.sourceFiles(id), options);
}

export function getSourceFileContent(
  id: string,
  fileId: string,
  options: ApiRequestOptions = {},
): Promise<SourceFileContent> {
  return apiFetch<SourceFileContent>(apiPaths.sourceFileContent(id, fileId), {
    signal: options.signal,
  });
}

export function listSourceSymbols(
  id: string,
  params: SourceSymbolsQuery = {},
  options: ApiRequestOptions = {},
): Promise<SourceSymbol[]> {
  return apiList<SourceSymbol>(apiPaths.sourceSymbols(id, params), options);
}

export function listSourceEdges(
  id: string,
  options: ApiRequestOptions = {},
): Promise<SourceEdge[]> {
  return apiList<SourceEdge>(apiPaths.sourceEdges(id), options);
}

export function listSourceRoutes(
  id: string,
  options: ApiRequestOptions = {},
): Promise<SourceRoute[]> {
  return apiList<SourceRoute>(apiPaths.sourceRoutes(id), options);
}

export function listSourceSinks(
  id: string,
  options: ApiRequestOptions = {},
): Promise<SourceSink[]> {
  return apiList<SourceSink>(apiPaths.sourceSinks(id), options);
}

export function listSourceDeps(
  id: string,
  options: ApiRequestOptions = {},
): Promise<SourceDep[]> {
  return apiList<SourceDep>(apiPaths.sourceDeps(id), options);
}

export function searchSource(
  id: string,
  params: SourceSearchQuery = {},
  options: ApiRequestOptions = {},
): Promise<SourceSearchHit[]> {
  return apiList<SourceSearchHit>(apiPaths.sourceSearch(id, params), options);
}

export function runSourceStaticScan(
  id: string,
  input: {
    analyzer: string;
    create_hypotheses?: boolean;
    approval_id?: string;
    approval_hash?: string;
  },
): Promise<{job_id: string}> {
  return apiFetch<{job_id: string}>(apiPaths.sourceStaticScan(id), jsonInit('POST', input));
}

export function listSourceFindings(
  id: string,
  options: ApiRequestOptions = {},
): Promise<SourceFinding[]> {
  return apiList<SourceFinding>(apiPaths.sourceFindings(id), options);
}

export function requestSourcePatchVariants(
  id: string,
  input: {
    patch_id?: string;
    cve_id?: string;
    source_asset_ids?: string[];
    approval_id?: string;
    approval_hash?: string;
  },
): Promise<SourcePatchVariantResult> {
  return apiFetch<SourcePatchVariantResult>(
    apiPaths.sourcePatchVariants(id),
    jsonInit('POST', input),
  );
}

export function diffSources(
  id: string,
  input: {from_source_id: string; to_source_id: string; path: string},
): Promise<Record<string, unknown>> {
  return apiFetch<Record<string, unknown>>(apiPaths.sourceDiff(id), jsonInit('POST', input));
}

export function listResearchPatches(
  params: ResearchPatchesQuery = {},
  options: ApiRequestOptions = {},
): Promise<ResearchPatch[]> {
  return apiList<ResearchPatch>(apiPaths.researchPatches(params), options);
}

export function importResearchPatch(input: {
  engagement_id?: string;
  cve_id?: string;
  source?: string;
  title?: string;
  repo_url?: string;
  license: string;
  license_note?: string;
  patch_ref?: string;
  trust?: string;
  provenance: string;
  diff?: string;
  approval_id?: string;
  approval_hash?: string;
}): Promise<ResearchPatch & {created?: boolean}> {
  return apiFetch<ResearchPatch & {created?: boolean}>(
    apiPaths.researchPatches(),
    jsonInit('POST', input),
  );
}

export function refreshResearchPatches(): Promise<{job_id: string}> {
  return apiFetch<{job_id: string}>(apiPaths.researchPatchRefresh(), jsonInit('POST', {}));
}

export function generateFuzzHarness(input: {
  engagement_id: string;
  source_asset_id: string;
  entrypoint: string;
  engine: string;
}): Promise<FuzzHarnessDraft> {
  return apiFetch<FuzzHarnessDraft>(apiPaths.fuzzHarness(), jsonInit('POST', input));
}

export function listFuzzCampaigns(
  params: FuzzCampaignsQuery = {},
  options: ApiRequestOptions = {},
): Promise<FuzzCampaign[]> {
  return apiList<FuzzCampaign>(apiPaths.fuzzCampaigns(params), options);
}

export function getFuzzCampaign(
  id: string,
  options: ApiRequestOptions = {},
): Promise<FuzzCampaign> {
  return apiFetch<FuzzCampaign>(apiPaths.fuzzCampaign(id), {signal: options.signal});
}

export function startFuzzCampaign(input: {
  engagement_id: string;
  run_id: string;
  node_id?: string;
  target_source_id: string;
  harness_artifact_id: string;
  engine: string;
  budget: FuzzBudget;
  approval_id?: string;
  approval_hash?: string;
}): Promise<{campaign_id: string; job_id: string}> {
  return apiFetch<{campaign_id: string; job_id: string}>(
    apiPaths.fuzzCampaigns(),
    jsonInit('POST', input),
  );
}

export function stopFuzzCampaign(id: string): Promise<FuzzCampaign> {
  return apiFetch<FuzzCampaign>(apiPaths.fuzzCampaignStop(id), jsonInit('POST', {}));
}

export function listFuzzCrashes(
  params: FuzzCrashesQuery = {},
  options: ApiRequestOptions = {},
): Promise<FuzzCrash[]> {
  return apiList<FuzzCrash>(apiPaths.fuzzCrashes(params), options);
}

export function getFuzzCrash(id: string, options: ApiRequestOptions = {}): Promise<FuzzCrash> {
  return apiFetch<FuzzCrash>(apiPaths.fuzzCrash(id), {signal: options.signal});
}

export function minimizeFuzzCrash(id: string): Promise<{job_id: string}> {
  return apiFetch<{job_id: string}>(apiPaths.fuzzCrashMinimize(id), jsonInit('POST', {}));
}

export function convertFuzzCrash(
  id: string,
  input: {
    title: string;
    severity: string;
    vuln_class?: string;
    summary?: string;
    impact?: string;
    remediation?: string;
    confidence?: number;
    cwe_ids?: string[];
    cve_ids?: string[];
    run_id?: string;
    node_id?: string;
    metadata_json?: string;
  },
): Promise<Finding> {
  return apiFetch<Finding>(apiPaths.fuzzCrashConvert(id), jsonInit('POST', input));
}

export function listResearchExperiments(
  params: ResearchExperimentsQuery = {},
  options: ApiRequestOptions = {},
): Promise<ResearchExperiment[]> {
  return apiList<ResearchExperiment>(apiPaths.researchExperiments(params), options);
}

export function createResearchExperiment(input: {
  engagement_id: string;
  run_id: string;
  node_id?: string;
  hypothesis_id: string;
  environment?: string;
  baseline: Record<string, unknown>;
  test: Record<string, unknown>;
  compare: ResearchCompareSpec;
  non_destructive?: boolean;
  approval_id?: string;
  approval_hash?: string;
  approvals?: Array<{action_class: string; approval_id: string; approval_hash: string}>;
}): Promise<{experiment_id: string; id: string; job_id: string; status: string}> {
  return apiFetch<{experiment_id: string; id: string; job_id: string; status: string}>(
    apiPaths.researchExperiments(),
    jsonInit('POST', input),
  );
}

export function createResearchReplica(input: {
  engagement_id: string;
  run_id: string;
  node_id?: string;
  source_asset_id: string;
  build_artifact_id?: string;
  version?: string;
  target_binding_id?: string;
  ttl_minutes?: number;
  approval_id?: string;
  approval_hash?: string;
}): Promise<{replica_id: string; id: string; job_id: string; status: string}> {
  return apiFetch<{replica_id: string; id: string; job_id: string; status: string}>(
    apiPaths.researchReplicas(),
    jsonInit('POST', input),
  );
}

export function getResearchReplica(
  id: string,
  options: ApiRequestOptions = {},
): Promise<ResearchReplica> {
  return apiFetch<ResearchReplica>(apiPaths.researchReplica(id), {signal: options.signal});
}

export function stopResearchReplica(id: string): Promise<{replica_id: string; job_id: string}> {
  return apiFetch<{replica_id: string; job_id: string}>(
    apiPaths.researchReplicaStop(id),
    jsonInit('POST', {}),
  );
}

export function listResearchOastSessions(
  params: ResearchOastSessionsQuery = {},
  options: ApiRequestOptions = {},
): Promise<OastResearchSession[]> {
  return apiList<OastResearchSession>(apiPaths.researchOastSessions(params), options);
}

export function createResearchOastSession(input: {
  engagement_id: string;
  run_id?: string;
  node_id?: string;
  ttl_minutes?: number;
  approval_id?: string;
  approval_hash?: string;
}): Promise<OastResearchSession & {job_id?: string}> {
  return apiFetch<OastResearchSession & {job_id?: string}>(
    apiPaths.researchOastSessions(),
    jsonInit('POST', input),
  );
}

export function pollResearchOastSession(id: string): Promise<{session_id: string; job_id: string}> {
  return apiFetch<{session_id: string; job_id: string}>(
    apiPaths.researchOastSessionPoll(id),
    jsonInit('POST', {}),
  );
}

export function stopResearchOastSession(id: string): Promise<{session_id: string; job_id: string}> {
  return apiFetch<{session_id: string; job_id: string}>(
    apiPaths.researchOastSessionStop(id),
    jsonInit('POST', {}),
  );
}

export function listResearchOastInteractions(
  id: string,
  options: ApiRequestOptions = {},
): Promise<OastResearchInteraction[]> {
  return apiList<OastResearchInteraction>(apiPaths.researchOastInteractions(id), options);
}

export function verifyResearchFinding(
  id: string,
  input: {
    mode: 'lab_replica' | 'live_target' | string;
    require_minimized?: boolean;
    approval_id?: string;
    approval_hash?: string;
  },
): Promise<{finding_id: string; job_id: string; mode: string}> {
  return apiFetch<{finding_id: string; job_id: string; mode: string}>(
    apiPaths.researchFindingVerify(id),
    jsonInit('POST', input),
  );
}

export function getResearchCveCandidate(
  id: string,
  options: ApiRequestOptions = {},
): Promise<Record<string, unknown>> {
  return apiFetch<Record<string, unknown>>(apiPaths.researchFindingCveCandidate(id), {
    signal: options.signal,
  });
}

export function buildResearchCveCandidate(
  id: string,
): Promise<{finding_id: string; job_id: string}> {
  return apiFetch<{finding_id: string; job_id: string}>(
    apiPaths.researchFindingCveCandidate(id),
    jsonInit('POST', {}),
  );
}

// ---------------------------------------------------------------------------
// Autonomous Impact Maximization A8
// ---------------------------------------------------------------------------

export function getEngagementImpactGoals(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<ImpactGoalsResponse> {
  return apiFetch<ImpactGoalsResponse>(apiPaths.engagementImpactGoals(engagementId), {
    signal: options.signal,
  });
}

export function startImpactCampaign(
  engagementId: string,
  input: ImpactCampaignStartInput,
): Promise<ImpactCampaignStatus> {
  return apiFetch<ImpactCampaignStatus>(
    apiPaths.engagementImpactCampaigns(engagementId),
    jsonInit('POST', input),
  );
}

export function getImpactCampaign(
  campaignId: string,
  params: ImpactCampaignQuery = {},
  options: ApiRequestOptions = {},
): Promise<ImpactCampaignStatus> {
  return apiFetch<ImpactCampaignStatus>(apiPaths.impactCampaign(campaignId, params), {
    signal: options.signal,
  });
}

export function listImpactCampaignIterations(
  campaignId: string,
  params: ImpactIterationsQuery = {},
  options: ApiRequestOptions = {},
): Promise<ImpactIterationsResponse> {
  return apiFetch<ImpactIterationsResponse>(
    apiPaths.impactCampaignIterations(campaignId, params),
    {signal: options.signal},
  );
}

export function getImpactCampaignScorecard(
  campaignId: string,
  params: ImpactCampaignQuery = {},
  options: ApiRequestOptions = {},
): Promise<ImpactScorecardResponse> {
  return apiFetch<ImpactScorecardResponse>(apiPaths.impactCampaignScorecard(campaignId, params), {
    signal: options.signal,
  });
}

export function stopImpactCampaign(
  campaignId: string,
  reason?: string,
): Promise<ImpactCampaignStatus> {
  const payload = reason && reason.trim() !== '' ? {reason} : {};
  return apiFetch<ImpactCampaignStatus>(
    apiPaths.impactCampaignStop(campaignId),
    jsonInit('POST', payload),
  );
}

// ---------------------------------------------------------------------------
// V2 U6 operational metrics and retention settings
// ---------------------------------------------------------------------------

export function getMetricsOperational(
  options: ApiRequestOptions = {},
): Promise<OperationalMetrics> {
  return apiFetch<OperationalMetrics>(apiPaths.metricsOperational(), {
    signal: options.signal,
  });
}

export function getRetentionSettings(
  options: ApiRequestOptions = {},
): Promise<RetentionSettings> {
  return apiFetch<RetentionSettings>(apiPaths.retentionSettings(), {
    signal: options.signal,
  });
}

export function updateRetentionSettings(
  input: RetentionPolicy,
): Promise<RetentionSettings> {
  return apiFetch<RetentionSettings>(apiPaths.retentionSettings(), jsonInit('PUT', input));
}

export function runRetention(input: {dry_run: boolean}): Promise<RetentionRunResponse> {
  return apiFetch<RetentionRunResponse>(
    apiPaths.retentionRun(),
    jsonInit('POST', {dry_run: input.dry_run}),
  );
}

// ---------------------------------------------------------------------------
// Global LLM system prompt (Settings > General)
// ---------------------------------------------------------------------------

export function getLLMPromptSettings(
  options: ApiRequestOptions = {},
): Promise<LLMPromptSettings> {
  return apiFetch<LLMPromptSettings>(apiPaths.llmPromptSettings(), {
    signal: options.signal,
  });
}

export function updateLLMPromptSettings(suffix: string): Promise<LLMPromptSettings> {
  return apiFetch<LLMPromptSettings>(
    apiPaths.llmPromptSettings(),
    jsonInit('PUT', {suffix}),
  );
}

export function resetLLMPromptSettings(): Promise<LLMPromptSettings> {
  return apiFetch<LLMPromptSettings>(apiPaths.llmPromptSettings(), {method: 'DELETE'});
}

export async function downloadAttackCoveragePlatformNavigator(
  matrix: string,
  options: ApiRequestOptions = {},
): Promise<DownloadFile> {
  const {blob, headers} = await fetchDownload(
    apiPaths.attackCoveragePlatformNavigator({matrix}),
    options,
  );
  return {
    blob,
    filename: downloadFilenameFromHeaders(headers, 'attack-navigator-layer.json'),
  };
}

export async function downloadAttackCoverageReportNavigator(
  reportId: string,
  options: ApiRequestOptions = {},
): Promise<DownloadFile> {
  const {blob, headers} = await fetchDownload(
    apiPaths.attackCoverageNavigator(reportId),
    options,
  );
  return {
    blob,
    filename: downloadFilenameFromHeaders(headers, 'attack-navigator-layer.json'),
  };
}

export function listAttackCoverageTechniques(options: ApiRequestOptions = {}): Promise<{data?: unknown[]}> {
  return apiFetch<{data?: unknown[]}>(apiPaths.attackCoverageTechniques(), {signal: options.signal});
}

export function listAttackCoverageReports(runId: string, options: ApiRequestOptions = {}): Promise<{data?: unknown[]}> {
  return apiFetch<{data?: unknown[]}>(apiPaths.attackCoverageReports({run_id: runId}), {signal: options.signal});
}

export function validateAttackCoverage(input: Record<string, unknown>): Promise<{job_id?: string}> {
  return apiFetch<{job_id?: string}>(apiPaths.attackCoverageValidate(), jsonInit('POST', input));
}

// M11 partner engagement, targets and Tor anonymity settings.
export async function getPartnerBundle(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<PartnerBundle> {
  return apiFetch<PartnerBundle>(apiPaths.partnerEngagement(engagementId), {signal: options.signal});
}

export async function configurePartnerEngagement(
  engagementId: string,
  input: PartnerConfigureInput,
): Promise<PartnerEngagement> {
  return apiFetch<PartnerEngagement>(
    apiPaths.partnerEngagement(engagementId),
    jsonInit('PUT', input),
  );
}

export async function listPartnerTargets(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<{targets: PartnerTarget[]}> {
  return apiFetch<{targets: PartnerTarget[]}>(apiPaths.partnerTargets(engagementId), {
    signal: options.signal,
  });
}

export async function addPartnerTarget(
  engagementId: string,
  input: PartnerTargetInput,
): Promise<PartnerTarget> {
  return apiFetch<PartnerTarget>(apiPaths.partnerTargets(engagementId), jsonInit('POST', input));
}

export async function deletePartnerTarget(
  engagementId: string,
  targetId: string,
): Promise<void> {
  await apiFetch<null>(apiPaths.partnerTarget(engagementId, targetId), {method: 'DELETE'});
}

export async function rotatePartnerAnonymity(
  engagementId: string,
): Promise<{engagement_id: string; circuit_generation: number}> {
  return apiFetch<{engagement_id: string; circuit_generation: number}>(
    apiPaths.partnerAnonymityRotate(engagementId),
    jsonInit('POST', {}),
  );
}

export async function getAnonymitySettings(
  options: ApiRequestOptions = {},
): Promise<AnonymitySettings> {
  return apiFetch<AnonymitySettings>(apiPaths.anonymitySettings(), {signal: options.signal});
}

export async function updateAnonymitySettings(
  input: AnonymitySettingsInput,
): Promise<AnonymitySettings> {
  return apiFetch<AnonymitySettings>(apiPaths.anonymitySettings(), jsonInit('PUT', input));
}

export async function testAnonymityTor(): Promise<TorHealthStatus> {
  return apiFetch<TorHealthStatus>(apiPaths.anonymityTorTest(), jsonInit('POST', {}));
}

export async function listPartnerOperations(
  engagementId: string,
  options: ApiRequestOptions = {},
): Promise<{operations: PartnerOperation[]}> {
  return apiFetch<{operations: PartnerOperation[]}>(apiPaths.partnerOperations(engagementId), {
    signal: options.signal,
  });
}

export async function getPartnerOperationAnonymity(
  operationId: string,
  options: ApiRequestOptions = {},
): Promise<{proofs: PartnerAnonymityProofSummary[]}> {
  return apiFetch<{proofs: PartnerAnonymityProofSummary[]}>(
    apiPaths.partnerOperationAnonymity(operationId),
    {signal: options.signal},
  );
}

export async function getPartnerOperationScorecard(
  operationId: string,
  options: ApiRequestOptions = {},
): Promise<PartnerOperationScorecard> {
  return apiFetch<PartnerOperationScorecard>(
    apiPaths.partnerOperationScorecard(operationId),
    {signal: options.signal},
  );
}

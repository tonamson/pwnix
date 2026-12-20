import {getToken, setToken} from '@/lib/token';
import {apiPaths} from '@/lib/apiPaths.mjs';
import {ApiError, parseErrorEnvelope} from '@/lib/apiErrors.mjs';
import type {ApiErrorDetails} from '@/lib/apiErrors.mjs';
import type {
  AutoVerifyRunsQuery,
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
} from '@/lib/apiPaths.mjs';
import {
  parseContentDispositionFilename,
  sanitizeDownloadFilename,
} from '@/lib/download.mjs';
import {defaultSystemLogFilename} from '@/lib/logs.mjs';
import {caseItemStatusPayload} from '@/lib/report.mjs';
import type {
  Approval,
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
  CaseItem,
  CaseStatus,
  CleanupActionView,
  CloudAccount,
  CloudAccountInput,
  CloudCredential,
  CloudCredentialInput,
  CloudCredentialRevokeResponse,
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
  EngagementInput,
  EngagementReportResponse,
  Evidence,
  Finding,
  GraphSnapshot,
  Health,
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
  Node,
  NodeEdge,
  OastSettings,
  OastSettingsInput,
  PersistenceItem,
  PlaybookDetail,
  PlaybookRun,
  PlaybookRunInput,
  PlaybookSummary,
  Policy,
  PolicyInput,
  PostSupervisorMessageResponse,
  ProviderInput,
  ProviderProbeResponse,
  ProviderProfile,
  ProviderTestResponse,
  RateLimitRule,
  RateLimitRuleInput,
  RateLimitSettings,
  RateLimitSettingsInput,
  IntelProvider,
  IntelProviderInput,
  IntelProviderTestResponse,
  IntelSettings,
  IntelSettingsInput,
  ReportResponse,
  ReportsListResponse,
  Run,
  RunCreateInput,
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
  Topology,
  TrainingCaptureSettings,
  UsageBreakdownResponse,
  UsageStats,
} from '@/lib/types';

export {getToken, setToken};
export {apiPaths};
export type {
  AutoVerifyRunsQuery,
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

// ---------------------------------------------------------------------------
// Engagements, scope rules, policy
// ---------------------------------------------------------------------------

export function listEngagements(options: ApiRequestOptions = {}): Promise<Engagement[]> {
  return apiList<Engagement>(apiPaths.engagements(), options);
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

export function listRunNodes(runId: string, options: ApiRequestOptions = {}): Promise<Node[]> {
  return apiList<Node>(apiPaths.runNodes(runId), options);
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
// Tools, artifacts, stats, logs
// ---------------------------------------------------------------------------

export function listTools(options: ApiRequestOptions = {}): Promise<Tool[]> {
  return apiList<Tool>(apiPaths.tools(), options);
}

export function getArtifact(id: string, options: ApiRequestOptions = {}): Promise<Artifact> {
  return apiFetch<Artifact>(apiPaths.artifact(id), {signal: options.signal});
}

// getArtifactContent fetches the artifact as text with the operator token. The
// backend serves artifacts as text/plain with an attachment disposition.
export async function getArtifactContent(
  id: string,
  options: ApiRequestOptions = {},
): Promise<string> {
  const token = getToken();
  const headers = new Headers();
  headers.set('Accept', 'text/plain');
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const response = await fetch(`${API_BASE}${apiPaths.artifactContent(id)}`, {
    method: 'GET',
    headers,
    signal: options.signal,
  });
  if (!response.ok) {
    await throwResponseError(response);
  }
  return response.text();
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

export type RunControlAction = 'pause' | 'resume' | 'stop';
export type ApprovalDecisionAction = 'approve' | 'deny';

export type UsageStatsGroupBy = 'model' | 'provider' | 'agent_role' | 'run' | 'day';

export type UsageStatsQuery = {
  model?: string;
  agent_role?: string;
  provider_profile_id?: string;
  since?: string;
  until?: string;
  run_id?: string;
  group_by?: UsageStatsGroupBy;
  limit?: number | string;
  offset?: number | string;
};

export type LogEventsQuery = {
  run_id?: string;
  after_seq?: number | string;
  limit?: number | string;
  kind?: string;
  actor_type?: string;
  actor_id?: string;
  since?: string;
  until?: string;
};

export type SourcesQuery = {
  engagement_id?: string;
};

export type SourceSearchQuery = {
  q?: string;
  limit?: number | string;
};

export type SourceSymbolsQuery = {
  name?: string;
  limit?: number | string;
};

export type ResearchPatchesQuery = {
  query?: string;
  cve_id?: string;
  limit?: number | string;
};

export type FuzzCampaignsQuery = {
  engagement_id?: string;
};

export type FuzzCrashesQuery = {
  campaign_id?: string;
};

export type ResearchExperimentsQuery = {
  engagement_id?: string;
  run_id?: string;
};

export type ResearchOastSessionsQuery = {
  engagement_id?: string;
};

export type LogAuditExportQuery = LogEventsQuery;

export type CryptoCapabilitiesQuery = {
  engagement_id?: string;
  chain?: string;
  network?: string;
};

export type EvidenceRawPurposeQuery = {
  purpose?: string;
};

export type SystemLogsQuery = {
  file?: string;
  limit?: number | string;
  level?: string;
};

export type CampaignCoverageQuery = {
  kind?: string;
  status?: string;
  run_id?: string;
};

export type NotificationDeliveriesQuery = {
  limit?: number | string;
};

export type ReportsListQuery = {
  engagement_id?: string;
  limit?: number | string;
  offset?: number | string;
  source?: string;
  run_id?: string;
  profile?: string;
  language?: string;
};

export type ReportProfileExportQuery = {
  format?: string;
  lang?: string;
  include_evidence?: boolean | string;
  redact_pii?: boolean | string;
};

export type POCListQuery = {
  finding_id?: string;
  poc_id?: string;
  limit?: number | string;
};

export type ReportExportQuery = {
  lang?: 'en' | 'vi' | string;
};

export type RunsQuery = {
  engagement_id?: string;
};

export type ApprovalsListQuery = {
  status?: string;
  engagement_id?: string;
};

export type LootListQuery = {
  engagement_id?: string;
};

export type LootItemQuery = {
  engagement_id?: string;
};

export type PlaybooksQuery = {
  profile?: string;
  enabled?: boolean | string;
};

export type AssistantThreadsQuery = {
  limit?: number | string;
  before?: string;
};

export type AssistantMessagesQuery = {
  limit?: number | string;
  before?: string;
};

export type AssistantActionsQuery = {
  status?: string;
  limit?: number | string;
};

export type AttackStepsQuery = {
  technique?: string;
  tactic?: string;
  outcome?: string;
  limit?: number | string;
};

export type CloudResourcesQuery = {
  status?: string;
  provider?: string;
};

export type SessionsQuery = {
  engagement_id?: string;
};

export type KBSearchQuery = {
  query?: string;
  cve_id?: string;
  vendor?: string;
  product?: string;
  cpe?: string;
  cvss_min?: number | string;
  epss_min?: number | string;
  kev?: boolean;
  has_poc?: boolean;
  has_writeup?: boolean;
  vuln_class?: string;
  severity?: string;
  since_days?: number | string;
  since?: string;
  until?: string;
  status?: string;
  sort?: string;
  limit?: number | string;
  offset?: number | string;
};

export type CuratorRunsQuery = {
  limit?: number | string;
  offset?: number | string;
  status?: string;
};

export type DistillRunsQuery = {
  limit?: number | string;
  offset?: number | string;
  status?: string;
};

export type DistillDocsQuery = {
  status?: string;
  trust?: string;
  cve_id?: string;
  limit?: number | string;
  offset?: number | string;
};

export type DistillIdeasQuery = {
  query?: string;
  target_context?: string;
  stack?: string;
  vuln_class?: string;
  cwe?: string;
  cve_id?: string;
  tool?: string;
  tactic?: string;
  limit?: number | string;
  offset?: number | string;
};

export type AutoVerifyRunsQuery = {
  kind?: string;
  batch_id?: string;
  cve_id?: string;
  status?: string;
  limit?: number | string;
  offset?: number | string;
};

export type IAPFixturesQuery = {
  engagement_id?: string;
};

export type IAPFixtureLedgerQuery = {
  account_id?: string;
};

export type ImpactCampaignQuery = {
  engagement_id?: string;
};

export type ImpactIterationsQuery = {
  limit?: number | string;
  cursor?: string;
  engagement_id?: string;
};

export type ApiPaths = {
  health: () => string;
  providers: () => string;
  provider: (id: string) => string;
  providerTest: (id: string) => string;
  providerProbe: (id: string) => string;
  providerProbeCyber: (id: string) => string;
  engagements: (params?: {q?: string; limit?: number; offset?: number}) => string;
  engagement: (id: string) => string;
  engagementActivate: (id: string) => string;
  engagementVerifyLabTargets: (id: string) => string;
  engagementArchive: (id: string) => string;
  engagementScopeRules: (id: string) => string;
  engagementScopeRule: (id: string, ruleId: string) => string;
  engagementPolicy: (id: string) => string;
  engagementThreads: (id: string) => string;
  engagementAssistantThread: (id: string) => string;
  engagementRuns: (id: string) => string;
  engagementReport: (id: string) => string;
  engagementReportExport: (id: string, params?: ReportExportQuery) => string;
  engagementFindingsReport: (id: string, params?: ReportExportQuery) => string;
  engagementCVEWatchRun: (id: string) => string;
  supervisorThreads: () => string;
  supervisorThreadMessages: (id: string) => string;
  supervisorMessageFeedback: (threadId: string, messageId: string) => string;
  supervisorThreadEvents: (id: string) => string;
  supervisorThreadStream: (id: string) => string;
  assistantThreads: (params?: AssistantThreadsQuery) => string;
  assistantThread: (id: string) => string;
  assistantThreadMessages: (id: string, params?: AssistantMessagesQuery) => string;
  assistantThreadMessage: (threadId: string, messageId: string) => string;
  assistantMessageFeedback: (threadId: string, messageId: string) => string;
  assistantThreadEvents: (id: string) => string;
  assistantThreadStream: (id: string) => string;
  assistantThreadActions: (id: string, params?: AssistantActionsQuery) => string;
  assistantActionConfirm: (id: string) => string;
  assistantActionReject: (id: string) => string;
  runs: (params?: RunsQuery) => string;
  runsForEngagement: (engagementId: string) => string;
  run: (id: string) => string;
  runAction: (id: string, action: RunControlAction) => string;
  runNodes: (id: string) => string;
  runWorkers: (id: string) => string;
  runEdges: (id: string) => string;
  runGraph: (id: string) => string;
  engagementMap: (id: string) => string;
  engagementMapMerge: (id: string) => string;
  engagementMapOverride: (id: string, overrideId: string) => string;
  runGraphSnapshots: (id: string) => string;
  runCaseItems: (id: string) => string;
  runCaseItem: (runId: string, itemId: string) => string;
  runReport: (id: string) => string;
  runReportModel: (id: string) => string;
  runReportRebuild: (id: string) => string;
  runReportExport: (id: string, params?: ReportExportQuery) => string;
  runEvents: (id: string) => string;
  reportsList: (params?: ReportsListQuery) => string;
  reportsCreate: () => string;
  reportProfile: (id: string) => string;
  reportProfileExport: (id: string, params?: ReportProfileExportQuery) => string;
  pocPackage: (id: string) => string;
  pocReplays: (id: string) => string;
  pocRuns: (params?: POCListQuery) => string;
  pocs: (params?: POCListQuery) => string;
  engagementTopology: (id: string) => string;
  engagementAssets: (id: string) => string;
  engagementSegments: (id: string) => string;
  engagementCredentials: (id: string) => string;
  credentialRevoke: (id: string) => string;
  lootList: (params?: LootListQuery) => string;
  lootItem: (id: string, params?: LootItemQuery) => string;
  engagementCampaignPolicy: (id: string) => string;
  approvals: (status?: string) => string;
  approvalsList: (params?: ApprovalsListQuery) => string;
  approvalDecision: (id: string, action: ApprovalDecisionAction) => string;
  approvalsClear: () => string;
  runFindings: (runId: string) => string;
  findings: () => string;
  engagementFindings: (id: string) => string;
  findingEvidence: (id: string) => string;
  findingRetest: (id: string) => string;
  playbooks: (params?: PlaybooksQuery) => string;
  playbook: (id: string) => string;
  playbookEnabled: (id: string) => string;
  engagementPlaybookRuns: (engagementId: string) => string;
  engagementAttackSteps: (engagementId: string, params?: AttackStepsQuery) => string;
  runPlaybookRuns: (runId: string) => string;
  runAttackSteps: (runId: string, params?: AttackStepsQuery) => string;
  runPersistence: (runId: string) => string;
  runCleanupActions: (runId: string) => string;
  rateLimitSettings: () => string;
  metricsOperational: () => string;
  retentionSettings: () => string;
  retentionRun: () => string;
  llmPromptSettings: () => string;
  effectiveL3Rate: (engagementId: string) => string;
  rateLimitRules: () => string;
  rateLimitRule: (id: string) => string;
  cloudSettings: () => string;
  cloudAccounts: (engagementId: string) => string;
  cloudAccount: (engagementId: string, accountId: string) => string;
  cloudCredentials: (engagementId: string) => string;
  cloudCredentialRevoke: (engagementId: string, credentialId: string) => string;
  labSettings: () => string;
  labServices: (engagementId: string) => string;
  labServiceStop: (engagementId: string, serviceId: string) => string;
  labServiceActions: (engagementId: string, serviceId: string) => string;
  serviceProfiles: () => string;
  sessions: (params?: SessionsQuery) => string;
  session: (id: string) => string;
  sessionStop: (id: string) => string;
  sessionRotate: (id: string) => string;
  sessionActions: (id: string) => string;
  sessionLogs: (id: string) => string;
  cloudResources: (engagementId: string, params?: CloudResourcesQuery) => string;
  cloudCredentialsVault: (engagementId: string) => string;
  runCleanup: (runId: string) => string;
  oastSettings: () => string;
  trainingCaptureSettings: () => string;
  notificationSettings: () => string;
  notificationChannel: (id: string) => string;
  notificationChannelTest: (id: string) => string;
  notificationDeliveries: (id: string, params?: NotificationDeliveriesQuery) => string;
  runChains: (runId: string) => string;
  findingChains: (findingId: string) => string;
  chainVerify: (id: string) => string;
  chainReject: (id: string) => string;
  cveResearchSettings: () => string;
  cveResearchCuratorSettings: () => string;
  cveResearchProviders: () => string;
  cveResearchProvider: (id: string) => string;
  cveResearchProviderTest: (id: string) => string;
  curatorStatus: () => string;
  curatorRuns: (params?: CuratorRunsQuery) => string;
  curatorRun: (id: string) => string;
  curatorRunTrigger: () => string;
  curatorPause: () => string;
  curatorResume: () => string;
  curatorStop: () => string;
  distillSettings: () => string;
  distillCompile: () => string;
  distillBatch: () => string;
  distillPause: () => string;
  distillResume: () => string;
  distillStatus: () => string;
  distillRuns: (params?: DistillRunsQuery) => string;
  distillRun: (id: string) => string;
  distillDocs: (params?: DistillDocsQuery) => string;
  distillDoc: (cveID: string) => string;
  distillPromote: (cveID: string) => string;
  distillIdeas: (params?: DistillIdeasQuery) => string;
  distillIdea: (id: string) => string;
  autoVerifySettings: () => string;
  autoVerifyResearch: () => string;
  autoVerifyBatch: () => string;
  autoVerifyPause: () => string;
  autoVerifyResume: () => string;
  autoVerifyStatus: () => string;
  autoVerifyRuns: (params?: AutoVerifyRunsQuery) => string;
  autoVerifyRun: (id: string) => string;
  autoVerifyCVE: (cveId: string) => string;
  reaSettings: () => string;
  reaProviderProbe: (providerId: string) => string;
  capabilities: () => string;
  capabilityProbe: (name: string) => string;
  toolProfiles: () => string;
  toolProfileVerify: (name: string) => string;
  appArtifacts: () => string;
  appArtifact: (id: string) => string;
  reaAnalysis: (id: string) => string;
  evidence: (id: string) => string;
  evidenceRaw: (id: string) => string;
  evidenceRawPurpose: (id: string, purpose?: string) => string;
  evidenceVerify: (id: string) => string;
  settingsCrypto: () => string;
  engagementCryptoProofs: (engagementId: string) => string;
  cryptoProof: (proofId: string) => string;
  cryptoProofFindings: (proofId: string) => string;
  cryptoProofPlans: (proofId: string) => string;
  cryptoProofTransfers: (proofId: string) => string;
  cryptoProofStatus: (proofId: string) => string;
  cryptoProofPreview: (proofId: string) => string;
  cryptoProofSignPreview: (proofId: string) => string;
  cryptoProofApprovals: (proofId: string) => string;
  cryptoProofApprove: (proofId: string) => string;
  cryptoProofExecute: (proofId: string) => string;
  cryptoProofVerify: (proofId: string) => string;
  cryptoProofWaiver: (proofId: string) => string;
  cryptoCapabilities: (params?: CryptoCapabilitiesQuery) => string;
  engagementCryptoConfig: (engagementId: string) => string;
  engagementCryptoDestinations: (engagementId: string) => string;
  engagementCryptoDestination: (engagementId: string, destinationId: string) => string;
  engagementCryptoEvidence: (engagementId: string) => string;
  mitmSessionStop: (id: string) => string;
  iapFixtures: (params?: IAPFixturesQuery) => string;
  iapFixtureLedger: (fixtureId: string, params?: IAPFixtureLedgerQuery) => string;
  iapFixtureReset: (fixtureId: string) => string;
  engagementAppTargets: (engagementId: string) => string;
  engagementDevices: (engagementId: string) => string;
  engagementAppAuthorizations: (engagementId: string) => string;
  engagementREAAnalyses: (engagementId: string) => string;
  engagementPlatformLabs: (engagementId: string) => string;
  engagementPlatformLabAction: (engagementId: string, labId: string, action: string) => string;
  engagementMITMSessions: (engagementId: string) => string;
  engagementEvidence: (engagementId: string) => string;
  engagementImpactProofs: (engagementId: string) => string;
  campaigns: () => string;
  campaign: (id: string) => string;
  campaignRescan: (id: string) => string;
  campaignBriefs: (id: string) => string;
  campaignBriefConfirm: (id: string, version: number | string) => string;
  campaignPlans: (id: string) => string;
  campaignPlanConfirm: (id: string, planId: string) => string;
  campaignScopeProposalConfirm: (id: string, proposalId: string) => string;
  campaignReportWaiver: (id: string) => string;
  campaignCoverage: (id: string, params?: CampaignCoverageQuery) => string;
  campaignIterations: (id: string) => string;
  campaignLabs: (id: string) => string;
  campaignLabSource: (id: string) => string;
  campaignLabPromote: (id: string, labId: string) => string;
  campaignLabAction: (id: string, labId: string, action: string) => string;
  campaignTriggers: (id: string) => string;
  campaignEvents: (id: string) => string;
  agentSkills: () => string;
  engagementImpactGoals: (id: string) => string;
  engagementImpactCampaigns: (id: string) => string;
  impactCampaign: (id: string, params?: ImpactCampaignQuery) => string;
  impactCampaignIterations: (id: string, params?: ImpactIterationsQuery) => string;
  impactCampaignScorecard: (id: string, params?: ImpactCampaignQuery) => string;
  impactCampaignStop: (id: string) => string;
  kbSearch: (params?: KBSearchQuery) => string;
  kbStats: () => string;
  kbRebuildFTS: () => string;
  kbEntry: (id: string) => string;
  kbPOC: (id: string) => string;
  tools: () => string;
  artifact: (id: string) => string;
  artifactContent: (id: string) => string;
  artifactContentPurpose: (id: string, purpose?: 'reveal' | 'download') => string;
  artifactAccess: (id: string) => string;
  statsUsage: (params?: UsageStatsQuery) => string;
  statsOverview: () => string;
  logsEvents: (params?: LogEventsQuery) => string;
  logsAuditExport: (params?: LogAuditExportQuery) => string;
  logsSystem: (params?: SystemLogsQuery) => string;
  logsSystemExport: (params?: {file?: string}) => string;
  sources: (params?: SourcesQuery) => string;
  source: (id: string) => string;
  sourceIndex: (id: string) => string;
  sourceBuild: (id: string) => string;
  sourceFiles: (id: string) => string;
  sourceFileContent: (id: string, fileId: string) => string;
  sourceSymbols: (id: string, params?: SourceSymbolsQuery) => string;
  sourceEdges: (id: string) => string;
  sourceRoutes: (id: string) => string;
  sourceSinks: (id: string) => string;
  sourceDeps: (id: string) => string;
  sourceSearch: (id: string, params?: SourceSearchQuery) => string;
  sourceStaticScan: (id: string) => string;
  sourceFindings: (id: string) => string;
  sourcePatchVariants: (id: string) => string;
  sourceDiff: (id: string) => string;
  researchPatches: (params?: ResearchPatchesQuery) => string;
  researchPatchRefresh: () => string;
  fuzzHarness: () => string;
  fuzzCampaigns: (params?: FuzzCampaignsQuery) => string;
  fuzzCampaign: (id: string) => string;
  fuzzCampaignStop: (id: string) => string;
  fuzzCrashes: (params?: FuzzCrashesQuery) => string;
  fuzzCrash: (id: string) => string;
  fuzzCrashMinimize: (id: string) => string;
  fuzzCrashConvert: (id: string) => string;
  researchExperiments: (params?: ResearchExperimentsQuery) => string;
  researchReplicas: () => string;
  researchReplica: (id: string) => string;
  researchReplicaStop: (id: string) => string;
  researchOastSessions: (params?: ResearchOastSessionsQuery) => string;
  researchOastSessionPoll: (id: string) => string;
  researchOastSessionStop: (id: string) => string;
  researchOastInteractions: (id: string) => string;
  researchFindingVerify: (id: string) => string;
  researchFindingCveCandidate: (id: string) => string;
  attackCoverageTechniques: () => string;
  attackCoverageReports: (params?: {run_id?: string}) => string;
  attackCoverageReport: (id: string) => string;
  attackCoverageNavigator: (id: string) => string;
  attackCoverageValidate: () => string;
  attackCoveragePlatform: (params?: {matrix?: string}) => string;
  attackCoveragePlatformNavigator: (params?: {matrix?: string}) => string;
  partnerEngagement: (engagementID: string) => string;
  partnerTargets: (engagementID: string) => string;
  partnerTarget: (engagementID: string, targetID: string) => string;
  partnerAnonymityRotate: (engagementID: string) => string;
  partnerOperations: (engagementID: string) => string;
  partnerOperationAnonymity: (operationID: string) => string;
  partnerOperationScorecard: (operationID: string) => string;
  partnerCollections: (engagementID: string) => string;
  partnerReports: (engagementID: string) => string;
  partnerOperationFlags: (operationID: string) => string;
  anonymitySettings: () => string;
  anonymityTorTest: () => string;
  platformTargets: (engagementID: string) => string;
  platformTargetStatus: (engagementID: string, targetID: string) => string;
  mobileDevices: (engagementID: string) => string;
  mobileDeviceRevoke: (engagementID: string, deviceID: string) => string;
  mobileApps: (engagementID: string) => string;
  mobileAppRevoke: (engagementID: string, appID: string) => string;
  k8sBootstrap: (engagementID: string) => string;
  platformCapabilities: () => string;
  collectionArtifacts: (params?: {run_id?: string}) => string;
  exfilStaged: (params?: {run_id?: string}) => string;
  m12Campaigns: (engagementID: string) => string;
  m12Campaign: (campaignID: string) => string;
  m12CampaignAction: (campaignID: string, action: string) => string;
  m12CampaignKill: (campaignID: string) => string;
  m12Implants: (engagementID: string) => string;
  m12ImplantSessions: (engagementID: string) => string;
  m12Persistence: (engagementID: string) => string;
  m12ExfilJobs: (engagementID: string) => string;
  m12ExfilChunks: (jobID: string) => string;
  m12ExfilDecrypt: (jobID: string) => string;
  m12StealthActions: (engagementID: string) => string;
  m12VulnRuns: (engagementID: string) => string;
  m12ExploitCandidates: (runID: string) => string;
  m12VulnResearch: (engagementID: string) => string;
  m12ExploitGenerate: (engagementID: string) => string;
  m12TelemetrySources: (engagementID: string) => string;
  m12TelemetryCollect: (engagementID: string, sourceID: string) => string;
};

export const apiPaths: ApiPaths;

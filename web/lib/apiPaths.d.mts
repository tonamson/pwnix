export type RunControlAction = 'pause' | 'resume' | 'stop';
export type ApprovalDecisionAction = 'approve' | 'deny';

export type UsageStatsQuery = {
  model?: string;
  agent_role?: string;
  provider_profile_id?: string;
  since?: string;
  until?: string;
};

export type LogEventsQuery = {
  run_id?: string;
  after_seq?: number | string;
  limit?: number | string;
};

export type RunsQuery = {
  engagement_id?: string;
};

export type ApiPaths = {
  health: () => string;
  providers: () => string;
  provider: (id: string) => string;
  providerTest: (id: string) => string;
  engagements: () => string;
  engagement: (id: string) => string;
  engagementActivate: (id: string) => string;
  engagementArchive: (id: string) => string;
  engagementScopeRules: (id: string) => string;
  engagementScopeRule: (id: string, ruleId: string) => string;
  engagementPolicy: (id: string) => string;
  engagementThreads: (id: string) => string;
  engagementRuns: (id: string) => string;
  engagementCVEWatchRun: (id: string) => string;
  supervisorThreads: () => string;
  supervisorThreadMessages: (id: string) => string;
  supervisorThreadEvents: (id: string) => string;
  runs: (params?: RunsQuery) => string;
  runsForEngagement: (engagementId: string) => string;
  run: (id: string) => string;
  runAction: (id: string, action: RunControlAction) => string;
  runNodes: (id: string) => string;
  runEdges: (id: string) => string;
  runGraph: (id: string) => string;
  runGraphSnapshots: (id: string) => string;
  runCaseItems: (id: string) => string;
  runReport: (id: string) => string;
  runEvents: (id: string) => string;
  approvals: (status?: string) => string;
  approvalDecision: (id: string, action: ApprovalDecisionAction) => string;
  rateLimitSettings: () => string;
  rateLimitRules: () => string;
  rateLimitRule: (id: string) => string;
  cveResearchSettings: () => string;
  cveResearchProviders: () => string;
  cveResearchProvider: (id: string) => string;
  cveResearchProviderTest: (id: string) => string;
  tools: () => string;
  artifact: (id: string) => string;
  artifactContent: (id: string) => string;
  statsUsage: (params?: UsageStatsQuery) => string;
  logsEvents: (params?: LogEventsQuery) => string;
};

export const apiPaths: ApiPaths;

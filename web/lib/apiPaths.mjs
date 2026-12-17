// Pure API path builders shared by the browser client and Node tests. Every
// identifier is URL-encoded and query strings are assembled with
// URLSearchParams so callers never hand-assemble routes.

function encodeId(value) {
  return encodeURIComponent(String(value));
}

function queryString(params = {}) {
  const search = new URLSearchParams();
  for (const key of Object.keys(params)) {
    const value = params[key];
    if (value === undefined || value === null) continue;
    const text = String(value);
    if (text === '') continue;
    search.append(key, text);
  }
  const query = search.toString();
  return query ? `?${query}` : '';
}

export const apiPaths = {
  health: () => '/api/v1/health',

  // Providers.
  providers: () => '/api/v1/providers',
  provider: (id) => `/api/v1/providers/${encodeId(id)}`,
  providerTest: (id) => `/api/v1/providers/${encodeId(id)}/test`,

  // Engagements, scope rules, policy and engagement-scoped threads/runs.
  engagements: () => '/api/v1/engagements',
  engagement: (id) => `/api/v1/engagements/${encodeId(id)}`,
  engagementActivate: (id) => `/api/v1/engagements/${encodeId(id)}/activate`,
  engagementArchive: (id) => `/api/v1/engagements/${encodeId(id)}/archive`,
  engagementScopeRules: (id) => `/api/v1/engagements/${encodeId(id)}/scope-rules`,
  engagementScopeRule: (id, ruleId) =>
    `/api/v1/engagements/${encodeId(id)}/scope-rules/${encodeId(ruleId)}`,
  engagementPolicy: (id) => `/api/v1/engagements/${encodeId(id)}/policy`,
  engagementThreads: (id) => `/api/v1/engagements/${encodeId(id)}/threads`,
  engagementRuns: (id) => `/api/v1/engagements/${encodeId(id)}/runs`,
  engagementCVEWatchRun: (id) => `/api/v1/engagements/${encodeId(id)}/cve-watch/run`,

  // Supervisor threads.
  supervisorThreads: () => '/api/v1/supervisor/threads',
  supervisorThreadMessages: (id) =>
    `/api/v1/supervisor/threads/${encodeId(id)}/messages`,
  supervisorThreadEvents: (id) =>
    `/api/v1/supervisor/threads/${encodeId(id)}/events`,

  // Runs.
  runs: (params = {}) => `/api/v1/runs${queryString({engagement_id: params.engagement_id})}`,
  runsForEngagement: (engagementId) =>
    `/api/v1/runs${queryString({engagement_id: engagementId})}`,
  run: (id) => `/api/v1/runs/${encodeId(id)}`,
  runAction: (id, action) => `/api/v1/runs/${encodeId(id)}/${encodeId(action)}`,
  runNodes: (id) => `/api/v1/runs/${encodeId(id)}/nodes`,
  runEdges: (id) => `/api/v1/runs/${encodeId(id)}/edges`,
  runGraph: (id) => `/api/v1/runs/${encodeId(id)}/graph`,
  runGraphSnapshots: (id) => `/api/v1/runs/${encodeId(id)}/graph-snapshots`,
  runCaseItems: (id) => `/api/v1/runs/${encodeId(id)}/case-items`,
  runReport: (id) => `/api/v1/runs/${encodeId(id)}/report`,
  runEvents: (id) => `/api/v1/runs/${encodeId(id)}/events`,

  // Approvals.
  approvals: (status = 'pending') => `/api/v1/approvals${queryString({status})}`,
  approvalDecision: (id, action) =>
    `/api/v1/approvals/${encodeId(id)}/${encodeId(action)}`,

  // Rate limits.
  rateLimitSettings: () => '/api/v1/settings/rate-limits',
  rateLimitRules: () => '/api/v1/settings/rate-limits/rules',
  rateLimitRule: (id) => `/api/v1/settings/rate-limits/rules/${encodeId(id)}`,

  // CVE research settings and intel providers.
  cveResearchSettings: () => '/api/v1/settings/cve-research',
  cveResearchProviders: () => '/api/v1/settings/cve-research/providers',
  cveResearchProvider: (id) => `/api/v1/settings/cve-research/providers/${encodeId(id)}`,
  cveResearchProviderTest: (id) =>
    `/api/v1/settings/cve-research/providers/${encodeId(id)}/test`,

  // Tools, artifacts, stats, logs.
  tools: () => '/api/v1/tools',
  artifact: (id) => `/api/v1/artifacts/${encodeId(id)}`,
  artifactContent: (id) => `/api/v1/artifacts/${encodeId(id)}/content`,
  statsUsage: (params = {}) =>
    `/api/v1/stats/usage${queryString({
      model: params.model,
      agent_role: params.agent_role,
      provider_profile_id: params.provider_profile_id,
      since: params.since,
      until: params.until,
    })}`,
  logsEvents: (params = {}) =>
    `/api/v1/logs/events${queryString({
      run_id: params.run_id,
      after_seq: params.after_seq,
      limit: params.limit,
    })}`,
};

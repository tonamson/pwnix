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
  providerProbe: (id) => `/api/v1/providers/${encodeId(id)}/probe`,
  providerProbeCyber: (id) => `/api/v1/providers/${encodeId(id)}/probe-cyber`,

  // Engagements, scope rules, policy and engagement-scoped threads/runs.
  engagements: (params = {}) =>
    `/api/v1/engagements${queryString({q: params.q, limit: params.limit, offset: params.offset})}`,
  engagement: (id) => `/api/v1/engagements/${encodeId(id)}`,
  engagementActivate: (id) => `/api/v1/engagements/${encodeId(id)}/activate`,
  engagementVerifyLabTargets: (id) =>
    `/api/v1/engagements/${encodeId(id)}/verify-lab-targets`,
  engagementArchive: (id) => `/api/v1/engagements/${encodeId(id)}/archive`,
  engagementScopeRules: (id) => `/api/v1/engagements/${encodeId(id)}/scope-rules`,
  engagementScopeRule: (id, ruleId) =>
    `/api/v1/engagements/${encodeId(id)}/scope-rules/${encodeId(ruleId)}`,
  engagementPolicy: (id) => `/api/v1/engagements/${encodeId(id)}/policy`,
  engagementThreads: (id) => `/api/v1/engagements/${encodeId(id)}/threads`,
  engagementAssistantThread: (id) => `/api/v1/engagements/${encodeId(id)}/assistant-thread`,
  engagementRuns: (id) => `/api/v1/engagements/${encodeId(id)}/runs`,
  engagementReport: (id) => `/api/v1/engagements/${encodeId(id)}/report`,
  engagementReportExport: (id, params = {}) =>
    `/api/v1/engagements/${encodeId(id)}/report/export${queryString({lang: params.lang})}`,
  engagementFindingsReport: (id, params = {}) =>
    `/api/v1/engagements/${encodeId(id)}/report/findings${queryString({lang: params.lang})}`,
  engagementCVEWatchRun: (id) => `/api/v1/engagements/${encodeId(id)}/cve-watch/run`,

  // Supervisor threads.
  supervisorThreads: () => '/api/v1/supervisor/threads',
  supervisorThreadMessages: (id) =>
    `/api/v1/supervisor/threads/${encodeId(id)}/messages`,
  supervisorMessageFeedback: (threadId, messageId) =>
    `/api/v1/supervisor/threads/${encodeId(threadId)}/messages/${encodeId(messageId)}/feedback`,
  supervisorThreadEvents: (id) =>
    `/api/v1/supervisor/threads/${encodeId(id)}/events`,
  supervisorThreadStream: (id) =>
    `/api/v1/supervisor/threads/${encodeId(id)}/stream`,

  // Global site assistant threads, messages, actions and thread-scoped SSE.
  assistantThreads: (params = {}) =>
    `/api/v1/assistant/threads${queryString({
      limit: params.limit,
      before: params.before,
    })}`,
  assistantThread: (id) => `/api/v1/assistant/threads/${encodeId(id)}`,
  assistantThreadMessages: (id, params = {}) =>
    `/api/v1/assistant/threads/${encodeId(id)}/messages${queryString({
      limit: params.limit,
      before: params.before,
    })}`,
  assistantThreadMessage: (threadId, messageId) =>
    `/api/v1/assistant/threads/${encodeId(threadId)}/messages/${encodeId(messageId)}`,
  assistantMessageFeedback: (threadId, messageId) =>
    `/api/v1/assistant/threads/${encodeId(threadId)}/messages/${encodeId(messageId)}/feedback`,
  assistantThreadEvents: (id) =>
    `/api/v1/assistant/threads/${encodeId(id)}/events`,
  assistantThreadStream: (id) =>
    `/api/v1/assistant/threads/${encodeId(id)}/stream`,
  assistantThreadActions: (id, params = {}) =>
    `/api/v1/assistant/threads/${encodeId(id)}/actions${queryString({
      status: params.status,
      limit: params.limit,
    })}`,
  assistantActionConfirm: (id) =>
    `/api/v1/assistant/actions/${encodeId(id)}/confirm`,
  assistantActionReject: (id) =>
    `/api/v1/assistant/actions/${encodeId(id)}/reject`,

  // Runs.
  runs: (params = {}) => `/api/v1/runs${queryString({engagement_id: params.engagement_id})}`,
  runsForEngagement: (engagementId) =>
    `/api/v1/runs${queryString({engagement_id: engagementId})}`,
  run: (id) => `/api/v1/runs/${encodeId(id)}`,
  runAction: (id, action) => `/api/v1/runs/${encodeId(id)}/${encodeId(action)}`,
  runNodes: (id) => `/api/v1/runs/${encodeId(id)}/nodes`,
  runWorkers: (id) => `/api/v1/runs/${encodeId(id)}/workers`,
  runEdges: (id) => `/api/v1/runs/${encodeId(id)}/edges`,
  runGraph: (id) => `/api/v1/runs/${encodeId(id)}/graph`,
  engagementMap: (id) => `/api/v1/engagements/${encodeId(id)}/map`,
  engagementMapMerge: (id) => `/api/v1/engagements/${encodeId(id)}/map/merge`,
  engagementMapOverride: (id, overrideId) =>
    `/api/v1/engagements/${encodeId(id)}/map/override/${encodeId(overrideId)}`,
  runGraphSnapshots: (id) => `/api/v1/runs/${encodeId(id)}/graph-snapshots`,
  runCaseItems: (id) => `/api/v1/runs/${encodeId(id)}/case-items`,
  runCaseItem: (runId, itemId) =>
    `/api/v1/runs/${encodeId(runId)}/case-items/${encodeId(itemId)}`,
  runReport: (id) => `/api/v1/runs/${encodeId(id)}/report`,
  runReportModel: (id) => `/api/v1/runs/${encodeId(id)}/report/model`,
  runReportRebuild: (id) => `/api/v1/runs/${encodeId(id)}/report/rebuild`,
  runReportExport: (id, params = {}) =>
    `/api/v1/runs/${encodeId(id)}/report/export${queryString({lang: params.lang})}`,
  runEvents: (id) => `/api/v1/runs/${encodeId(id)}/events`,

  // Generated report listing (legacy M5 list + U4 profile list filters).
  reportsList: (params = {}) =>
    `/api/v1/reports${queryString({
      engagement_id: params.engagement_id,
      limit: params.limit,
      offset: params.offset,
      source: params.source,
      run_id: params.run_id,
      profile: params.profile,
      language: params.language,
    })}`,
  reportsCreate: () => '/api/v1/reports',
  reportProfile: (id) => `/api/v1/reports/${encodeId(id)}`,
  reportProfileExport: (id, params = {}) =>
    `/api/v1/reports/${encodeId(id)}/export${queryString({
      format: params.format,
      lang: params.lang,
      include_evidence: params.include_evidence,
      redact_pii: params.redact_pii,
    })}`,
  pocPackage: (id) => `/api/v1/pocs/${encodeId(id)}/package`,
  pocReplays: (id) => `/api/v1/pocs/${encodeId(id)}/replays`,
  pocRuns: (params = {}) =>
    `/api/v1/poc-runs${queryString({
      finding_id: params.finding_id,
      poc_id: params.poc_id,
      limit: params.limit,
    })}`,
  pocs: (params = {}) =>
    `/api/v1/pocs${queryString({finding_id: params.finding_id, limit: params.limit})}`,

  // V2 topology, assets and segments.
  engagementTopology: (id) => `/api/v1/engagements/${encodeId(id)}/topology`,
  engagementAssets: (id) => `/api/v1/engagements/${encodeId(id)}/assets`,
  engagementSegments: (id) => `/api/v1/engagements/${encodeId(id)}/segments`,

  // V2 vault credentials, loot and campaign policy.
  engagementCredentials: (id) => `/api/v1/engagements/${encodeId(id)}/credentials`,
  credentialRevoke: (id) => `/api/v1/credentials/${encodeId(id)}/revoke`,
  lootList: (params = {}) => `/api/v1/loot${queryString({engagement_id: params.engagement_id})}`,
  lootItem: (id, params = {}) =>
    `/api/v1/loot/${encodeId(id)}${queryString({engagement_id: params.engagement_id})}`,
  engagementCampaignPolicy: (id) =>
    `/api/v1/engagements/${encodeId(id)}/policy/campaign`,

  // Approvals.
  approvals: (status = 'pending') => `/api/v1/approvals${queryString({status})}`,
  approvalsList: (params = {}) =>
    `/api/v1/approvals${queryString({status: params.status, engagement_id: params.engagement_id})}`,
  approvalDecision: (id, action) =>
    `/api/v1/approvals/${encodeId(id)}/${encodeId(action)}`,
  approvalsClear: () => `/api/v1/approvals/clear`,

  // V2 findings and evidence.
  runFindings: (runId) => `/api/v1/runs/${encodeId(runId)}/findings`,
  findings: () => '/api/v1/findings',
  engagementFindings: (id) => `/api/v1/engagements/${encodeId(id)}/findings`,
  findingEvidence: (id) => `/api/v1/findings/${encodeId(id)}/evidence`,
  findingRetest: (id) => `/api/v1/findings/${encodeId(id)}/retest`,

  // V2 U2 playbooks and ATT&CK timeline.
  playbooks: (params = {}) =>
    `/api/v1/playbooks${queryString({profile: params.profile, enabled: params.enabled})}`,
  playbook: (id) => `/api/v1/playbooks/${encodeId(id)}`,
  playbookEnabled: (id) => `/api/v1/playbooks/${encodeId(id)}/enabled`,
  engagementPlaybookRuns: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/playbook-runs`,
  engagementAttackSteps: (engagementId, params = {}) =>
    `/api/v1/engagements/${encodeId(engagementId)}/attack-steps${queryString({technique: params.technique, tactic: params.tactic, outcome: params.outcome, limit: params.limit})}`,
  runPlaybookRuns: (runId) => `/api/v1/runs/${encodeId(runId)}/playbook-runs`,
  runAttackSteps: (runId, params = {}) =>
    `/api/v1/runs/${encodeId(runId)}/attack-steps${queryString({technique: params.technique, tactic: params.tactic, outcome: params.outcome, limit: params.limit})}`,
  runPersistence: (runId) => `/api/v1/runs/${encodeId(runId)}/persistence`,
  runCleanupActions: (runId) => `/api/v1/runs/${encodeId(runId)}/cleanup-actions`,
  runCleanup: (runId) => `/api/v1/runs/${encodeId(runId)}/cleanup`,

  // Rate limits.
  rateLimitSettings: () => '/api/v1/settings/rate-limits',

  // V2 U6 operational metrics and retention settings.
  metricsOperational: () => '/api/v1/metrics/operational',
  retentionSettings: () => '/api/v1/settings/retention',
  retentionRun: () => '/api/v1/retention/run',
  llmPromptSettings: () => '/api/v1/settings/llm-prompt',
  effectiveL3Rate: (engagementId) =>
    `/api/v1/settings/rate-limits/effective-l3${queryString({engagement_id: engagementId})}`,
  rateLimitRules: () => '/api/v1/settings/rate-limits/rules',
  rateLimitRule: (id) => `/api/v1/settings/rate-limits/rules/${encodeId(id)}`,

  // Cloud settings, engagement-scoped accounts and write-only credentials.
  cloudSettings: () => '/api/v1/settings/cloud',
  cloudAccounts: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/cloud/accounts`,
  cloudAccount: (engagementId, accountId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/cloud/accounts/${encodeId(accountId)}`,
  cloudCredentials: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/cloud/credentials`,
  cloudCredentialRevoke: (engagementId, credentialId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/cloud/credentials/${encodeId(credentialId)}/revoke`,

  // Phase 3 lab settings, engagement-scoped services and service actions.
  labSettings: () => '/api/v1/settings/lab',
  labServices: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/lab/services`,
  labServiceStop: (engagementId, serviceId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/lab/services/${encodeId(serviceId)}/stop`,
  labServiceActions: (engagementId, serviceId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/lab/services/${encodeId(serviceId)}/actions`,

  // V2 U3 service profiles, sessions/C2 actions and cloud resources/cleanup.
  serviceProfiles: () => '/api/v1/service-profiles',
  sessions: (params = {}) =>
    `/api/v1/sessions${queryString({engagement_id: params.engagement_id})}`,
  session: (id) => `/api/v1/sessions/${encodeId(id)}`,
  sessionStop: (id) => `/api/v1/sessions/${encodeId(id)}/stop`,
  sessionRotate: (id) => `/api/v1/sessions/${encodeId(id)}/rotate`,
  sessionActions: (id) => `/api/v1/sessions/${encodeId(id)}/actions`,
  sessionLogs: (id) => `/api/v1/sessions/${encodeId(id)}/logs`,
  cloudResources: (engagementId, params = {}) =>
    `/api/v1/engagements/${encodeId(engagementId)}/cloud-resources${queryString({status: params.status, provider: params.provider})}`,
  cloudCredentialsVault: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/cloud-credentials`,

  // OAST / Interactsh settings (token is write-only and never returned).
  oastSettings: () => '/api/v1/settings/oast',

  // Global training-data capture settings (Settings → General).
  trainingCaptureSettings: () => '/api/v1/settings/training-capture',

  // V2 U8 Telegram notification settings and finding chains.
  notificationSettings: () => '/api/v1/settings/notifications',
  notificationChannel: (id) => `/api/v1/settings/notifications/${encodeId(id)}`,
  notificationChannelTest: (id) =>
    `/api/v1/settings/notifications/${encodeId(id)}/test`,
  notificationDeliveries: (id, params = {}) =>
    `/api/v1/settings/notifications/${encodeId(id)}/deliveries${queryString({
      limit: params.limit,
    })}`,
  runChains: (runId) => `/api/v1/runs/${encodeId(runId)}/chains`,
  findingChains: (findingId) => `/api/v1/findings/${encodeId(findingId)}/chains`,
  chainVerify: (id) => `/api/v1/chains/${encodeId(id)}/verify`,
  chainReject: (id) => `/api/v1/chains/${encodeId(id)}/reject`,

  // CVE research settings and intel providers.
  cveResearchSettings: () => '/api/v1/settings/cve-research',
  cveResearchCuratorSettings: () => '/api/v1/settings/cve-research/curator',
  cveResearchProviders: () => '/api/v1/settings/cve-research/providers',
  cveResearchProvider: (id) => `/api/v1/settings/cve-research/providers/${encodeId(id)}`,
  cveResearchProviderTest: (id) =>
    `/api/v1/settings/cve-research/providers/${encodeId(id)}/test`,

  // Curator dashboard and controls.
  curatorStatus: () => '/api/v1/curator/status',
  curatorRuns: (params = {}) =>
    `/api/v1/curator/runs${queryString({
      limit: params.limit,
      offset: params.offset,
      status: params.status,
    })}`,
  curatorRun: (id) => `/api/v1/curator/runs/${encodeId(id)}`,
  curatorRunTrigger: () => '/api/v1/curator/run',
  curatorPause: () => '/api/v1/curator/pause',
  curatorResume: () => '/api/v1/curator/resume',
  curatorStop: () => '/api/v1/curator/stop',

  // CVE knowledge distiller settings, compile controls, corpus and ideas.
  distillSettings: () => '/api/v1/settings/cve-knowledge-distiller',
  distillCompile: () => '/api/v1/cve-distill/compile',
  distillBatch: () => '/api/v1/cve-distill/batch',
  distillPause: () => '/api/v1/cve-distill/pause',
  distillResume: () => '/api/v1/cve-distill/resume',
  distillStatus: () => '/api/v1/cve-distill/status',
  distillRuns: (params = {}) =>
    `/api/v1/cve-distill/runs${queryString({
      limit: params.limit,
      offset: params.offset,
      status: params.status,
    })}`,
  distillRun: (id) => `/api/v1/cve-distill/runs/${encodeId(id)}`,
  distillDocs: (params = {}) =>
    `/api/v1/cve-distill/docs${queryString({
      status: params.status,
      trust: params.trust,
      cve_id: params.cve_id,
      limit: params.limit,
      offset: params.offset,
    })}`,
  distillDoc: (cveID) => `/api/v1/cve-distill/docs/${encodeId(cveID)}`,
  distillPromote: (cveID) => `/api/v1/cve-distill/docs/${encodeId(cveID)}/promote`,
  distillIdeas: (params = {}) =>
    `/api/v1/cve-distill/ideas${queryString({
      query: params.query,
      target_context: params.target_context,
      stack: params.stack,
      vuln_class: params.vuln_class,
      cwe: params.cwe,
      cve_id: params.cve_id,
      tool: params.tool,
      tactic: params.tactic,
      limit: params.limit,
      offset: params.offset,
    })}`,
  distillIdea: (id) => `/api/v1/cve-distill/ideas/${encodeId(id)}`,

  // Automated CVE research and independent verification.
  autoVerifySettings: () => '/api/v1/settings/cve-auto-verify',
  autoVerifyResearch: () => '/api/v1/cve-auto-verify/research',
  autoVerifyBatch: () => '/api/v1/cve-auto-verify/batch',
  autoVerifyPause: () => '/api/v1/cve-auto-verify/pause',
  autoVerifyResume: () => '/api/v1/cve-auto-verify/resume',
  autoVerifyStatus: () => '/api/v1/cve-auto-verify/status',
  autoVerifyRuns: (params = {}) =>
    `/api/v1/cve-auto-verify/runs${queryString({
      kind: params.kind,
      batch_id: params.batch_id,
      cve_id: params.cve_id,
      status: params.status,
      limit: params.limit,
      offset: params.offset,
    })}`,
  autoVerifyRun: (id) => `/api/v1/cve-auto-verify/runs/${encodeId(id)}`,
  autoVerifyCVE: (cveId) => `/api/v1/cve-auto-verify/cves/${encodeId(cveId)}`,

  // V4 REA settings, capability registry, lazy tool profiles and app artifacts.
  reaSettings: () => '/api/v1/settings/rea',
  reaProviderProbe: (providerId) =>
    `/api/v1/settings/rea/${encodeId(providerId)}/probe`,
  capabilities: () => '/api/v1/settings/capabilities',
  capabilityProbe: (name) =>
    `/api/v1/settings/capabilities/${encodeId(name)}/probe`,
  toolProfiles: () => '/api/v1/settings/tool-profiles',
  toolProfileVerify: (name) =>
    `/api/v1/settings/tool-profiles/${encodeId(name)}/verify`,
  appArtifacts: () => '/api/v1/app-artifacts',
  appArtifact: (id) => `/api/v1/app-artifacts/${encodeId(id)}`,
  reaAnalysis: (id) => `/api/v1/rea-analyses/${encodeId(id)}`,

  // V4 evidence metadata, audited raw reads and verifier decisions.
  evidence: (id) => `/api/v1/evidence/${encodeId(id)}`,
  evidenceRaw: (id) => `/api/v1/evidence/${encodeId(id)}/raw`,
  evidenceVerify: (id) => `/api/v1/evidence/${encodeId(id)}/verify`,

  // V5 crypto impact proof, destinations, settings and capability routes.
  settingsCrypto: () => '/api/v1/settings/crypto',
  engagementCryptoProofs: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/crypto-proofs`,
  cryptoProof: (proofId) => `/api/v1/crypto-proofs/${encodeId(proofId)}`,
  cryptoProofFindings: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/findings`,
  cryptoProofPlans: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/plans`,
  cryptoProofTransfers: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/transfers`,
  cryptoProofStatus: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/status`,
  cryptoProofPreview: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/preview`,
  cryptoProofSignPreview: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/preview/sign`,
  cryptoProofApprovals: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/approvals`,
  cryptoProofApprove: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/approve`,
  cryptoProofExecute: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/execute`,
  cryptoProofVerify: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/verify`,
  cryptoProofWaiver: (proofId) =>
    `/api/v1/crypto-proofs/${encodeId(proofId)}/waiver`,
  cryptoCapabilities: (params = {}) =>
    `/api/v1/crypto/capabilities${queryString({
      engagement_id: params.engagement_id,
      chain: params.chain,
      network: params.network,
    })}`,
  engagementCryptoConfig: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/crypto-config`,
  engagementCryptoDestinations: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/crypto-destinations`,
  engagementCryptoDestination: (engagementId, destinationId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/crypto-destinations/${encodeId(destinationId)}`,
  engagementCryptoEvidence: (engagementId) =>
    `/api/v1/engagements/${encodeId(engagementId)}/evidence`,
  evidenceRawPurpose: (id, purpose = 'ui_reveal') =>
    `/api/v1/evidence/${encodeId(id)}/raw${queryString({purpose})}`,

  // V4 MITM session stop and IAP fixture ledger/reset.
  mitmSessionStop: (id) => `/api/v1/mitm-sessions/${encodeId(id)}/stop`,
  iapFixtures: (params = {}) =>
    `/api/v1/iap/fixtures${queryString({engagement_id: params.engagement_id})}`,
  iapFixtureLedger: (fixtureId, params = {}) =>
    `/api/v1/iap/fixtures/${encodeId(fixtureId)}/ledger${queryString({
      account_id: params.account_id,
    })}`,
  iapFixtureReset: (fixtureId) =>
    `/api/v1/iap/fixtures/${encodeId(fixtureId)}/reset`,

  // V4 engagement-scoped platform workspace routes.
  engagementAppTargets: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/app-targets`,
  engagementDevices: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/devices`,
  engagementAppAuthorizations: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/app-authorizations`,
  engagementREAAnalyses: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/rea-analyses`,
  engagementPlatformLabs: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/labs`,
  engagementPlatformLabAction: (engagementId, labId, action) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/labs/${encodeId(labId)}/${encodeId(action)}`,
  engagementMITMSessions: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/mitm-sessions`,
  engagementEvidence: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/evidence`,
  engagementImpactProofs: (engagementId) =>
    `/api/v1/campaigns/${encodeId(engagementId)}/impact-proofs`,

  // V3 campaign concierge routes.
  campaigns: () => '/api/v1/campaigns',
  campaign: (id) => `/api/v1/campaigns/${encodeId(id)}`,
  campaignBriefs: (id) => `/api/v1/campaigns/${encodeId(id)}/briefs`,
  campaignBriefConfirm: (id, version) =>
    `/api/v1/campaigns/${encodeId(id)}/briefs/${encodeId(version)}/confirm`,
  campaignPlans: (id) => `/api/v1/campaigns/${encodeId(id)}/plans`,
  campaignPlanConfirm: (id, planId) =>
    `/api/v1/campaigns/${encodeId(id)}/plans/${encodeId(planId)}/confirm`,
  campaignScopeProposalConfirm: (id, proposalId) =>
    `/api/v1/campaigns/${encodeId(id)}/scope-proposals/${encodeId(proposalId)}/confirm`,
  campaignReportWaiver: (id) => `/api/v1/campaigns/${encodeId(id)}/report-waiver`,
  campaignCoverage: (id, params = {}) =>
    `/api/v1/campaigns/${encodeId(id)}/coverage${queryString({
      kind: params.kind,
      status: params.status,
      run_id: params.run_id,
    })}`,
  campaignIterations: (id) => `/api/v1/campaigns/${encodeId(id)}/iterations`,
  campaignLabs: (id) => `/api/v1/campaigns/${encodeId(id)}/labs`,
  campaignLabSource: (id) => `/api/v1/campaigns/${encodeId(id)}/labs/source`,
  campaignLabPromote: (id, labId) =>
    `/api/v1/campaigns/${encodeId(id)}/labs/${encodeId(labId)}/promote`,
  campaignLabAction: (id, labId, action) =>
    `/api/v1/campaigns/${encodeId(id)}/labs/${encodeId(labId)}/${encodeId(action)}`,
  campaignTriggers: (id) => `/api/v1/campaigns/${encodeId(id)}/triggers`,
  campaignEvents: (id) => `/api/v1/campaigns/${encodeId(id)}/events`,
  campaignRescan: (id) => `/api/v1/campaigns/${encodeId(id)}/rescan`,
  agentSkills: () => '/api/v1/agents/skills',

  // Autonomous Impact Maximization A8 goals, campaign, iterations, scorecard, stop.
  engagementImpactGoals: (id) => `/api/v1/engagements/${encodeId(id)}/impact-goals`,
  engagementImpactCampaigns: (id) => `/api/v1/engagements/${encodeId(id)}/impact-campaigns`,
  impactCampaign: (id, params = {}) =>
    `/api/v1/impact-campaigns/${encodeId(id)}${queryString({engagement_id: params.engagement_id})}`,
  impactCampaignIterations: (id, params = {}) =>
    `/api/v1/impact-campaigns/${encodeId(id)}/iterations${queryString({
      limit: params.limit,
      cursor: params.cursor,
      engagement_id: params.engagement_id,
    })}`,
  impactCampaignScorecard: (id, params = {}) =>
    `/api/v1/impact-campaigns/${encodeId(id)}/scorecard${queryString({engagement_id: params.engagement_id})}`,
  impactCampaignStop: (id) => `/api/v1/impact-campaigns/${encodeId(id)}/stop`,

  // Knowledge base search, entries, PoC text view and maintenance.
  kbSearch: (params = {}) =>
    `/api/v1/kb/search${queryString({
      query: params.query,
      cve_id: params.cve_id,
      vendor: params.vendor,
      product: params.product,
      cpe: params.cpe,
      cvss_min: params.cvss_min,
      epss_min: params.epss_min,
      kev: params.kev,
      has_poc: params.has_poc,
      has_writeup: params.has_writeup,
      vuln_class: params.vuln_class,
      severity: params.severity,
      since_days: params.since_days,
      since: params.since,
      until: params.until,
      status: params.status,
      sort: params.sort,
      limit: params.limit,
      offset: params.offset,
    })}`,
  kbStats: () => '/api/v1/kb/stats',
  kbRebuildFTS: () => '/api/v1/kb/rebuild-fts',
  kbEntry: (id) => `/api/v1/kb/${encodeId(id)}`,
  kbPOC: (id) => `/api/v1/kb/pocs/${encodeId(id)}`,

  // Tools, artifacts, stats, logs.
  tools: () => '/api/v1/tools',
  artifact: (id) => `/api/v1/artifacts/${encodeId(id)}`,
  artifactContent: (id) => `/api/v1/artifacts/${encodeId(id)}/content`,
  artifactContentPurpose: (id, purpose = 'download') =>
    `/api/v1/artifacts/${encodeId(id)}/content${queryString({purpose})}`,
  artifactAccess: (id) => `/api/v1/artifacts/${encodeId(id)}/access`,
  statsUsage: (params = {}) =>
    `/api/v1/stats/usage${queryString({
      model: params.model,
      agent_role: params.agent_role,
      provider_profile_id: params.provider_profile_id,
      since: params.since,
      until: params.until,
      run_id: params.run_id,
      group_by: params.group_by,
      limit: params.limit,
      offset: params.offset,
    })}`,
  statsOverview: () => '/api/v1/stats/overview',
  logsEvents: (params = {}) =>
    `/api/v1/logs/events${queryString({
      run_id: params.run_id,
      after_seq: params.after_seq,
      limit: params.limit,
      kind: params.kind,
      actor_type: params.actor_type,
      actor_id: params.actor_id,
      since: params.since,
      until: params.until,
    })}`,
  logsAuditExport: (params = {}) =>
    `/api/v1/logs/audit/export${queryString({
      run_id: params.run_id,
      after_seq: params.after_seq,
      limit: params.limit,
      kind: params.kind,
      actor_type: params.actor_type,
      actor_id: params.actor_id,
      since: params.since,
      until: params.until,
    })}`,
  logsSystem: (params = {}) =>
    `/api/v1/logs/system${queryString({
      file: params.file,
      limit: params.limit,
      level: params.level,
    })}`,
  logsSystemExport: (params = {}) =>
    `/api/v1/logs/system/export${queryString({file: params.file})}`,

  // V2 U5 zero-day research: sources, patches/variants, fuzz, experiments,
  // replicas, OAST sessions and verification/CVE candidate.
  sources: (params = {}) =>
    `/api/v1/sources${queryString({engagement_id: params.engagement_id})}`,
  source: (id) => `/api/v1/sources/${encodeId(id)}`,
  sourceIndex: (id) => `/api/v1/sources/${encodeId(id)}/index`,
  sourceBuild: (id) => `/api/v1/sources/${encodeId(id)}/build`,
  sourceFiles: (id) => `/api/v1/sources/${encodeId(id)}/files`,
  sourceFileContent: (id, fileId) =>
    `/api/v1/sources/${encodeId(id)}/files/${encodeId(fileId)}/content`,
  sourceSymbols: (id, params = {}) =>
    `/api/v1/sources/${encodeId(id)}/symbols${queryString({
      name: params.name,
      limit: params.limit,
    })}`,
  sourceEdges: (id) => `/api/v1/sources/${encodeId(id)}/edges`,
  sourceRoutes: (id) => `/api/v1/sources/${encodeId(id)}/routes`,
  sourceSinks: (id) => `/api/v1/sources/${encodeId(id)}/sinks`,
  sourceDeps: (id) => `/api/v1/sources/${encodeId(id)}/deps`,
  sourceSearch: (id, params = {}) =>
    `/api/v1/sources/${encodeId(id)}/search${queryString({
      q: params.q,
      limit: params.limit,
    })}`,
  sourceStaticScan: (id) => `/api/v1/sources/${encodeId(id)}/static-scan`,
  sourceFindings: (id) => `/api/v1/sources/${encodeId(id)}/findings`,
  sourcePatchVariants: (id) => `/api/v1/sources/${encodeId(id)}/patch-variants`,
  sourceDiff: (id) => `/api/v1/sources/${encodeId(id)}/diff`,
  researchPatches: (params = {}) =>
    `/api/v1/research/patches${queryString({
      query: params.query,
      cve_id: params.cve_id,
      limit: params.limit,
    })}`,
  researchPatchRefresh: () => '/api/v1/research/patches/refresh',
  fuzzHarness: () => '/api/v1/fuzz-harnesses',
  fuzzCampaigns: (params = {}) =>
    `/api/v1/fuzz-campaigns${queryString({engagement_id: params.engagement_id})}`,
  fuzzCampaign: (id) => `/api/v1/fuzz-campaigns/${encodeId(id)}`,
  fuzzCampaignStop: (id) => `/api/v1/fuzz-campaigns/${encodeId(id)}/stop`,
  fuzzCrashes: (params = {}) =>
    `/api/v1/fuzz-crashes${queryString({campaign_id: params.campaign_id})}`,
  fuzzCrash: (id) => `/api/v1/fuzz-crashes/${encodeId(id)}`,
  fuzzCrashMinimize: (id) => `/api/v1/fuzz-crashes/${encodeId(id)}/minimize`,
  fuzzCrashConvert: (id) => `/api/v1/fuzz-crashes/${encodeId(id)}/convert`,
  researchExperiments: (params = {}) =>
    `/api/v1/research/experiments${queryString({
      engagement_id: params.engagement_id,
      run_id: params.run_id,
    })}`,
  researchReplicas: () => '/api/v1/research/replicas',
  researchReplica: (id) => `/api/v1/research/replicas/${encodeId(id)}`,
  researchReplicaStop: (id) => `/api/v1/research/replicas/${encodeId(id)}/stop`,
  researchOastSessions: (params = {}) =>
    `/api/v1/research/oast/sessions${queryString({engagement_id: params.engagement_id})}`,
  researchOastSessionPoll: (id) =>
    `/api/v1/research/oast/sessions/${encodeId(id)}/poll`,
  researchOastSessionStop: (id) =>
    `/api/v1/research/oast/sessions/${encodeId(id)}/stop`,
  researchOastInteractions: (id) =>
    `/api/v1/research/oast/sessions/${encodeId(id)}/interactions`,
  researchFindingVerify: (id) => `/api/v1/research/findings/${encodeId(id)}/verify`,
  researchFindingCveCandidate: (id) =>
    `/api/v1/research/findings/${encodeId(id)}/cve-candidate`,
  attackCoverageTechniques: () => '/api/v1/attack-coverage/techniques',
  attackCoverageReports: (params = {}) =>
    `/api/v1/attack-coverage/reports${queryString({run_id: params.run_id})}`,
  attackCoverageReport: (id) => `/api/v1/attack-coverage/reports/${encodeId(id)}`,
  attackCoverageNavigator: (id) =>
    `/api/v1/attack-coverage/reports/${encodeId(id)}/navigator`,
  attackCoverageValidate: () => '/api/v1/attack-coverage/validate',
  attackCoveragePlatform: (params = {}) =>
    `/api/v1/attack-coverage/platform${queryString({matrix: params.matrix})}`,
  attackCoveragePlatformNavigator: (params = {}) =>
    `/api/v1/attack-coverage/platform/navigator${queryString({matrix: params.matrix})}`,
  partnerEngagement: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/partner`,
  partnerTargets: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/partner/targets`,
  partnerTarget: (engagementID, targetID) =>
    `/api/v1/engagements/${encodeId(engagementID)}/partner/targets/${encodeId(targetID)}`,
  partnerAnonymityRotate: (engagementID) =>
    `/api/v1/engagements/${encodeId(engagementID)}/partner/anonymity/rotate`,
  partnerOperations: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/partner/operations`,
  partnerOperationAnonymity: (operationID) => `/api/v1/partner/operations/${encodeId(operationID)}/anonymity`,
  partnerOperationScorecard: (operationID) => `/api/v1/partner/operations/${encodeId(operationID)}/scorecard`,
  partnerCollections: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/partner/collections`,
  partnerReports: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/partner/reports`,
  partnerOperationFlags: (operationID) => `/api/v1/partner/operations/${encodeId(operationID)}/flags`,
  anonymitySettings: () => '/api/v1/settings/anonymity',
  anonymityTorTest: () => '/api/v1/settings/anonymity/test',
  platformTargets: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/platform-targets`,
  platformTargetStatus: (engagementID, targetID) =>
    `/api/v1/engagements/${encodeId(engagementID)}/platform-targets/${encodeId(targetID)}/status`,
  mobileDevices: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/mobile/devices`,
  mobileDeviceRevoke: (engagementID, deviceID) =>
    `/api/v1/engagements/${encodeId(engagementID)}/mobile/devices/${encodeId(deviceID)}/revoke`,
  mobileApps: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/mobile/apps`,
  mobileAppRevoke: (engagementID, appID) =>
    `/api/v1/engagements/${encodeId(engagementID)}/mobile/apps/${encodeId(appID)}/revoke`,
  k8sBootstrap: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/k8s/bootstrap`,
  platformCapabilities: () => '/api/v1/platform/capabilities',
  collectionArtifacts: (params = {}) =>
    `/api/v1/collection/artifacts${queryString({run_id: params.run_id})}`,
  exfilStaged: (params = {}) =>
    `/api/v1/exfil/staged${queryString({run_id: params.run_id})}`,
  // M12 L4/L5 autonomous APT endpoints.
  m12Campaigns: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/campaigns`,
  m12Campaign: (campaignID) => `/api/v1/m12/campaigns/${encodeId(campaignID)}`,
  m12CampaignAction: (campaignID, action) => `/api/v1/m12/campaigns/${encodeId(campaignID)}/${encodeId(action)}`,
  m12CampaignKill: (campaignID) => `/api/v1/m12/campaigns/${encodeId(campaignID)}/kill`,
  m12Implants: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/implants`,
  m12ImplantSessions: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/implant-sessions`,
  m12Persistence: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/persistence`,
  m12ExfilJobs: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/exfil-jobs`,
  m12ExfilChunks: (jobID) => `/api/v1/m12/exfil-jobs/${encodeId(jobID)}/chunks`,
  m12ExfilDecrypt: (jobID) => `/api/v1/m12/exfil-jobs/${encodeId(jobID)}/decrypt`,
  m12StealthActions: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/stealth-actions`,
  m12VulnRuns: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/vuln-runs`,
  m12ExploitCandidates: (runID) => `/api/v1/m12/vuln-runs/${encodeId(runID)}/candidates`,
  m12VulnResearch: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/vulnresearch`,
  m12ExploitGenerate: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/exploit-candidates`,
  m12TelemetrySources: (engagementID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/telemetry-sources`,
  m12TelemetryCollect: (engagementID, sourceID) => `/api/v1/engagements/${encodeId(engagementID)}/m12/telemetry-sources/${encodeId(sourceID)}/collect`,
};

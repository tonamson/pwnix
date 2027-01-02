package api

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/curator"
	"pwnix/internal/cveauto"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/egresspolicy"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/exfil"
	"pwnix/internal/impactplanner"
	"pwnix/internal/impactproof"
	"pwnix/internal/kb"
	"pwnix/internal/metrics"
	"pwnix/internal/mobile"
	"pwnix/internal/notify"
	"pwnix/internal/oast"
	"pwnix/internal/ops"
	"pwnix/internal/platformapp"
	"pwnix/internal/platformtarget"
	"pwnix/internal/playbooks"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/reaadapter"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/telemetrybridge"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type Tester interface {
	TestConnection(ctx context.Context, profile domain.ProviderProfile, creds providers.Credentials, model string) (providers.Usage, error)
}

// RunController is the subset of the run engine used by the M3 API handlers.
// It creates runs, controls run lifecycle and enqueues supervisor chat turns.
// Read-only graph/case/event/message routes read from the store directly so
// they work even when no engine is wired.
type RunController interface {
	StartRun(ctx context.Context, engagementID, goal, origin, modelRouting string, budgetTokens ...int) (*domain.Run, error)
	PauseRun(ctx context.Context, runID string) error
	ResumeRun(ctx context.Context, runID string) error
	StopRun(ctx context.Context, runID string) error
	EnqueueSupervisorTurn(ctx context.Context, threadID, messageID string) (string, error)
	EnqueueAssistantTurn(ctx context.Context, threadID, messageID string) (string, error)
	EnqueueAssistantContinuation(ctx context.Context, threadID, actionID, note string) (string, error)
	EnqueueReport(ctx context.Context, runID string) (string, error)
	EnqueueSessionOp(ctx context.Context, op engine.SessionOpPayload) (string, error)
	// StartPlaybookRun creates an engine run from a compiled ATT&CK playbook.
	// The API never auto-approves tool actions; per-node policy and approvals
	// stay enforced by the worker.
	StartPlaybookRun(ctx context.Context, engagementID, playbookName, version, paramsJSON, origin string) (*domain.Run, *domain.PlaybookRun, error)
	EnqueuePOCReplay(ctx context.Context, p poc.POCReplayPayload) (string, error)
	// RetestFinding re-runs a finding's http PoC against the in-scope target.
	RetestFinding(ctx context.Context, findingID string) (engine.RetestResult, error)
}

// LabCommander enqueues Phase 3 lab service stop jobs on rtd's SQLite queue.
// It is implemented by *engine.Engine; rtd never talks to dind or the lab
// runners directly.
type LabCommander interface {
	EnqueueLabServiceStop(ctx context.Context, engagementID, serviceID, actorID string) (string, error)
}

// CryptoProofEnqueuer enqueues V5 crypto_proof jobs on the shared queue.
// *engine.Engine implements it. Nil fails closed with 503 for execute/verify.
type CryptoProofEnqueuer interface {
	EnqueueCryptoProof(ctx context.Context, proofID, action string, dryRun bool) (string, error)
}

type Deps struct {
	Store       *store.Store
	Sealer      *secrets.Sealer
	Auth        *Auth
	Tester      Tester
	IntelTester IntelConnectivityTester
	Artifacts   *artifacts.Store
	Engine      RunController
	KB          *kb.Service
	// CloudBroker is the M7 sealed cloud credential broker backing the cloud
	// settings/accounts/credentials API. Cloud routes fail closed with 503
	// when it is not wired.
	CloudBroker *cloudbroker.Broker
	// LabCommander enqueues lab_service_stop jobs for the Phase 3 services API.
	// Stop routes fail closed with 503 when it is not wired.
	LabCommander LabCommander
	// Services is the U3 service profile Manager backing /service-profiles,
	// service-profile session creation, service session action authorization
	// and rotation. Nil fails closed with 503 on those routes.
	Services *services.Manager
	// V2 U1 shared services. Routes requiring a nil service fail closed with
	// 503; legacy approval reads/decisions fall back to Store+Now.
	Vault     *vault.Service
	Verify    *verify.Service
	Approvals *approval.Service
	Caps      *policy.CapTracker
	// V2 U8 notification settings and finding chain services. Routes fail
	// closed with 503 when they are not wired.
	Notify *notify.Service
	Chains *verify.ChainService
	// V2 U5 zero-day research services and job enqueue boundary. Nil fails
	// research routes closed with 503.
	Research     *research.Services
	ResearchJobs ResearchJobEnqueuer
	// M9 coverage validation enqueuer. Nil falls back to Engine and fails
	// closed with 503 when neither implements it.
	CoverageJobs CoverageValidateEnqueuer
	// U4 universal report/PoC services. Nil fails routes closed with 503.
	Reports *report.Service
	POC     *poc.Service
	// M11 partner/anonymity services. Shared OAST is injected when supplied;
	// Partner is the stable carrier for M11 partner handlers.
	OAST          *oast.Service
	Partner       PartnerServices
	SessionEgress egresspolicy.SessionPolicy
	Now           func() time.Time
	// LogDir is the directory containing rotating rtd/rtw JSONL system logs
	// exposed by the system logs endpoints. Empty disables file reads.
	LogDir string
	// KBPacks is the offline KB pack ingester. Ingest routes fail closed with
	// 503 when it is not wired.
	KBPacks *curator.OfflinePackStore
	// KBRefresh enqueues kb_pack_refresh jobs on the shared queue.
	KBRefresh KBRefreshEnqueuer
	// Distiller backs the authenticated CVE knowledge distiller settings,
	// corpus reads and operator trust/delete actions. Read routes fail closed
	// with 503 when it is not wired.
	Distiller *distill.Service
	// DistillEnqueuer queues compile/batch jobs on the shared queue. Compile
	// routes fail closed with 409 when it is not wired.
	DistillEnqueuer DistillEnqueuer
	// AutoVerify backs the authenticated CVE auto-verification settings,
	// status, reads and manual research/batch enqueue routes. Nil fails closed
	// with 503 when it is not wired.
	AutoVerify *cveauto.Service
	// AutoVerifyEnqueuer queues CVE research/verify jobs on the shared queue.
	// Nil fails closed on enqueue routes.
	AutoVerifyEnqueuer AutoVerifyEnqueuer
	// Playbooks backs the U2 playbook catalog/run routes. Nil fails closed
	// with 503 for catalog reads and run creation.
	Playbooks *playbooks.Service
	// V3 campaign concierge services. Nil campaign/coverage fails closed with
	// 503 on campaign routes; legacy engagement routes remain unchanged.
	Campaign            *campaign.Service
	Coverage            *campaign.CoverageService
	CampaignLab         *engine.LabService
	CampaignNotify      *campaign.NotifyService
	CampaignLabEnqueuer CampaignLabEnqueuer

	// V4 platform/evidence operator APIs. Nil optional services fail closed
	// or are derived from Store/Artifacts/Sealer where safe.
	PlatformArtifacts *platformapp.ArtifactService
	PlatformTargets   *platformapp.TargetService
	// M10 assigned-sandbox platform expansion services/paths.
	AssignedPlatformTargets *platformtarget.Service
	MobileAuth              *mobile.AuthorizationService
	K8sKubeconfigPath       string
	Profiles                *platformapp.ProfileRegistry
	EvidenceStore           *evidence.Store
	REAAdapter              reaadapter.Adapter
	CapabilityProber        CapabilityProber
	ToolProfileVerifier     ToolProfileVerifier
	MITMSessionManager      MITMSessionManager

	// M12 L4/L5 autonomous APT API dependencies. Nil optional services fail
	// closed with 503 on enqueue/collect/decrypt routes.
	M12CampaignJobs     M12AutoCampaignEnqueuer
	M12VulnResearchJobs M12VulnResearchEnqueuer
	M12ExploitGenJobs   M12ExploitGenEnqueuer
	TelemetryBridge     *telemetrybridge.Bridge
	M12Exfil            *exfil.JobService
	// V5 crypto proof API raw-evidence/settings/proof dependencies (nil fails
	// closed with 503).
	Evidence       *evidence.Service
	ImpactProof    *impactproof.Service
	CryptoEngine   CryptoProofEnqueuer
	CryptoSettings *CryptoSettings

	// Autonomous Impact Maximization A8 planner service (built over the
	// existing store/evidence/coverage/approvals/caps/cleanup/chain services).
	// Nil fails all impact routes closed with 503.
	ImpactPlanner *impactplanner.Planner
	// RetentionEnqueuer queues retention jobs for the U6 retention settings/run
	// API. Nil fails POST /api/v1/retention/run closed with 503.
	RetentionEnqueuer RetentionEnqueuer
	// Metrics backs the U6 read-only operational health snapshot route. Nil
	// fails GET /api/v1/metrics/operational closed with 503.
	Metrics *metrics.Service
	// Readiness configures the public GET /api/v1/readyz dependency/schema
	// probe. Ready, when set, takes precedence and is primarily for tests or
	// alternate wiring.
	Readiness *ops.ReadinessDeps
	Ready     ReadyProvider
}

type Server struct {
	deps         Deps
	router       chi.Router
	oast         *oast.Service
	partner      PartnerServices
	v4Mu         sync.Mutex
	impactMu     sync.Mutex
	impactClaims map[string]bool
}

func New(deps Deps) *Server {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Store != nil {
		if deps.Vault != nil && deps.Vault.Redactor != nil {
			deps.Store.SetRedactor(deps.Vault.Redactor)
		} else if deps.EvidenceStore != nil && deps.EvidenceStore.Base != nil {
			deps.Store.SetRedactor(deps.EvidenceStore.Base)
		} else if deps.Evidence != nil && deps.Evidence.Redactor != nil {
			deps.Store.SetRedactor(deps.Evidence.Redactor)
		}
	}
	if deps.KB == nil && deps.Store != nil {
		deps.KB = kb.NewService(deps.Store, deps.Artifacts, deps.Now)
	}
	if deps.PlatformArtifacts == nil && deps.Store != nil && deps.Artifacts != nil {
		deps.PlatformArtifacts = &platformapp.ArtifactService{Store: deps.Store, Artifacts: deps.Artifacts}
	}
	if deps.PlatformTargets == nil && deps.Store != nil {
		deps.PlatformTargets = &platformapp.TargetService{Store: deps.Store}
	}
	if deps.Profiles == nil {
		deps.Profiles = &platformapp.ProfileRegistry{}
	}
	sharedOAST := deps.OAST
	if sharedOAST == nil {
		sharedOAST = oast.NewService(deps.Store, deps.Sealer)
	}
	s := &Server{deps: deps, oast: sharedOAST, partner: deps.Partner}
	r := chi.NewRouter()
	r.Get("/api/v1/health", s.handleHealth)
	r.Get("/api/v1/readyz", s.handleReadyz)
	r.Get("/api/v1/version", s.handleVersion)
	r.Post("/api/v1/auth/bootstrap", deps.Auth.BootstrapToken)
	r.Post("/api/v1/auth/login", deps.Auth.Login)
	r.Group(func(pr chi.Router) {
		pr.Use(deps.Auth.Middleware)
		pr.Post("/api/v1/auth/logout", deps.Auth.Logout)
		pr.Route("/api/v1/providers", func(pr chi.Router) {
			pr.Get("/", s.listProviders)
			pr.Post("/", s.createProvider)
			pr.Get("/{id}", s.getProvider)
			pr.Put("/{id}", s.updateProvider)
			pr.Delete("/{id}", s.deleteProvider)
			pr.Post("/{id}/test", s.testProvider)
			pr.Post("/{id}/probe", s.probeProvider)
			pr.Post("/{id}/probe-cyber", s.probeProviderCyber)
		})
		pr.Get("/api/v1/stats/usage", s.usageStats)
		pr.Get("/api/v1/stats/overview", s.statsOverview)
		pr.Get("/api/v1/metrics/operational", s.getOperationalMetrics)
		pr.Get("/api/v1/metrics/prometheus", s.getPrometheusMetrics)
		pr.Route("/api/v1/engagements", func(pr chi.Router) {
			pr.Get("/", s.listEngagements)
			pr.Post("/", s.createEngagement)
			pr.Get("/{id}", s.getEngagement)
			pr.Put("/{id}", s.updateEngagement)
			pr.Delete("/{id}", s.deleteEngagement)
			pr.Post("/{id}/activate", s.activateEngagement)
			pr.Post("/{id}/verify-lab-targets", s.verifyLabTargets)
			pr.Post("/{id}/archive", s.archiveEngagement)
			pr.Get("/{id}/scope-rules", s.listScopeRules)
			pr.Post("/{id}/scope-rules", s.createScopeRule)
			pr.Delete("/{id}/scope-rules/{ruleID}", s.deleteScopeRule)
			pr.Post("/{id}/playbook-runs", s.startPlaybookRun)
			pr.Get("/{id}/attack-steps", s.listEngagementAttackSteps)
			pr.Get("/{id}/policy", s.getPolicy)
			pr.Put("/{id}/policy", s.updatePolicy)
			pr.Get("/{id}/policy/campaign", s.getCampaignPolicy)
			pr.Put("/{id}/policy/campaign", s.updateCampaignPolicy)
			pr.Get("/{id}/topology", s.getTopology)
			pr.Route("/{id}/assets", func(pr chi.Router) {
				pr.Get("/", s.listAssets)
				pr.Post("/", s.createAsset)
			})
			pr.Route("/{id}/segments", func(pr chi.Router) {
				pr.Get("/", s.listSegments)
				pr.Post("/", s.createSegment)
			})
			pr.Route("/{id}/credentials", func(pr chi.Router) {
				pr.Get("/", s.listCredentials)
				pr.Post("/", s.createCredential)
			})
			pr.Route("/{id}/cloud", func(pr chi.Router) {
				pr.Get("/accounts", s.listCloudAccounts)
				pr.Post("/accounts", s.createCloudAccount)
				pr.Delete("/accounts/{accountID}", s.deleteCloudAccount)
				pr.Get("/credentials", s.listCloudCredentials)
				pr.Post("/credentials", s.createCloudCredential)
				pr.Post("/credentials/{credID}/revoke", s.revokeCloudCredential)
			})
			pr.Get("/{id}/cloud-resources", s.listCloudResources)
			// Vault-backed cloud-kind masked list alias (documented in
			// internal/api/cloud.go): the M7 broker route remains
			// /{id}/cloud/credentials and U1 vault list is /{id}/credentials.
			pr.Get("/{id}/cloud-credentials", s.listCloudCredentialsVault)
			pr.Route("/{id}/lab", func(pr chi.Router) {
				pr.Get("/services", s.listLabServices)
				pr.Post("/services/{serviceID}/stop", s.stopLabService)
				pr.Get("/services/{serviceID}/actions", s.listLabServiceActions)
			})
			pr.Post("/{id}/threads", s.createSupervisorThread)
			pr.Get("/{id}/threads", s.listSupervisorThreads)
			pr.Get("/{id}/assistant-thread", s.getEngagementAssistantThread)
			pr.Post("/{id}/runs", s.createRun)
			pr.Post("/{id}/cve-watch/run", s.runCVEWatch)
			pr.Get("/{id}/report", s.getEngagementReport)
			pr.Get("/{id}/report/findings", s.getEngagementFindingsReport)
			pr.Get("/{id}/report/export", s.exportEngagementReport)
			// V5 crypto proof/evidence/config/destination API.
			pr.Get("/{id}/crypto-proofs", s.listEngagementCryptoProofs)
			pr.Post("/{id}/crypto-proofs", s.createCryptoProof)
			pr.Get("/{id}/evidence", s.listEngagementEvidence)
			pr.Get("/{id}/crypto-config", s.getCryptoConfig)
			pr.Put("/{id}/crypto-config", s.updateCryptoConfig)
			pr.Get("/{id}/crypto-destinations", s.listCryptoDestinations)
			pr.Post("/{id}/crypto-destinations", s.createCryptoDestination)
			pr.Delete("/{id}/crypto-destinations", s.deleteCryptoDestination)
			pr.Delete("/{id}/crypto-destinations/{destID}", s.deleteCryptoDestination)
			// Autonomous Impact Maximization A8 operator API.
			pr.Get("/{id}/impact-goals", s.getImpactGoals)
			pr.Get("/{id}/map", s.getEngagementMap)
			pr.Post("/{id}/map/merge", s.mapMerge)
			pr.Post("/{id}/map/split", s.mapSplit)
			pr.Delete("/{id}/map/override/{overrideID}", s.deleteMapOverride)
			pr.Get("/{id}/findings", s.listEngagementFindings)
			pr.Post("/{id}/impact-campaigns", s.startImpactCampaign)
			// M12 L4/L5 autonomous APT operator APIs.
			pr.Route("/{id}/m12", func(pr chi.Router) {
				pr.Get("/campaigns", s.m12ListCampaigns)
				pr.Post("/campaigns", s.m12StartCampaign)
				pr.Get("/implants", s.m12ListImplants)
				pr.Get("/implant-sessions", s.m12ListImplantSessions)
				pr.Get("/persistence", s.m12ListPersistence)
				pr.Get("/exfil-jobs", s.m12ListExfilJobs)
				pr.Get("/stealth-actions", s.m12ListStealthActions)
				pr.Get("/vuln-runs", s.m12ListVulnRuns)
				pr.Post("/vulnresearch", s.m12StartVulnResearch)
				pr.Post("/exploit-candidates", s.m12StartExploitGen)
				pr.Get("/telemetry-sources", s.m12ListTelemetrySources)
				pr.Post("/telemetry-sources", s.m12CreateTelemetrySource)
				pr.Put("/telemetry-sources/{sourceID}/enabled", s.m12SetTelemetryEnabled)
				pr.Post("/telemetry-sources/{sourceID}/collect", s.m12CollectTelemetry)
			})
		})
		pr.Route("/api/v1/m12", func(pr chi.Router) {
			pr.Get("/campaigns/{id}", s.m12GetCampaign)
			pr.Post("/campaigns/{id}/pause", s.m12CampaignControl("pause"))
			pr.Post("/campaigns/{id}/resume", s.m12CampaignControl("resume"))
			pr.Post("/campaigns/{id}/stop", s.m12CampaignControl("stop"))
			pr.Post("/campaigns/{id}/kill", s.m12CampaignControl("stop"))
			pr.Get("/vuln-runs/{id}/candidates", s.m12ListExploitCandidates)
			pr.Get("/exfil-jobs/{id}/chunks", s.m12GetExfilJobChunks)
			pr.Post("/exfil-jobs/{id}/decrypt", s.m12DecryptExfilJob)
		})
		pr.Route("/api/v1/supervisor/threads", func(pr chi.Router) {
			pr.Post("/", s.createSupervisorThreadFromBody)
			pr.Get("/{id}/messages", s.listSupervisorMessages)
			pr.Post("/{id}/messages", s.postSupervisorMessage)
			pr.Put("/{id}/messages/{messageId}/feedback", s.setSupervisorMessageFeedback)
			pr.Delete("/{id}/messages/{messageId}/feedback", s.clearSupervisorMessageFeedback)
			pr.Get("/{id}/events", s.supervisorThreadEvents)
			pr.Get("/{id}/stream", s.supervisorThreadStream)
		})
		pr.Route("/api/v1/assistant", func(pr chi.Router) {
			pr.Get("/threads", s.listAssistantThreads)
			pr.Post("/threads", s.createAssistantThread)
			pr.Get("/threads/{id}", s.getAssistantThread)
			pr.Delete("/threads/{id}", s.deleteAssistantThread)
			pr.Get("/threads/{id}/messages", s.listAssistantMessages)
			pr.Post("/threads/{id}/messages", s.postAssistantMessage)
			pr.Delete("/threads/{id}/messages/{messageId}", s.deleteAssistantMessage)
			pr.Put("/threads/{id}/messages/{messageId}/feedback", s.setAssistantMessageFeedback)
			pr.Delete("/threads/{id}/messages/{messageId}/feedback", s.clearAssistantMessageFeedback)
			pr.Get("/threads/{id}/events", s.assistantThreadEvents)
			pr.Get("/threads/{id}/stream", s.assistantThreadStream)
			pr.Get("/threads/{id}/actions", s.listAssistantActions)
			pr.Post("/actions/{id}/confirm", s.confirmAssistantAction)
			pr.Post("/actions/{id}/reject", s.rejectAssistantAction)
		})
		pr.Route("/api/v1/runs", func(pr chi.Router) {
			pr.Get("/", s.listRuns)
			pr.Get("/{id}", s.getRun)
			pr.Post("/{id}/pause", s.pauseRun)
			pr.Post("/{id}/resume", s.resumeRun)
			pr.Post("/{id}/stop", s.stopRun)
			pr.Get("/{id}/nodes", s.listRunNodes)
			pr.Get("/{id}/workers", s.listRunWorkers)
			pr.Get("/{id}/edges", s.listRunEdges)
			pr.Get("/{id}/graph", s.getRunGraph)
			pr.Get("/{id}/graph-snapshots", s.listGraphSnapshots)
			pr.Get("/{id}/case-items", s.listCaseItems)
			pr.Get("/{id}/case-items/{itemID}", s.getCaseItem)
			pr.Patch("/{id}/case-items/{itemID}", s.updateCaseItemStatus)
			pr.Get("/{id}/report", s.getRunReport)
			pr.Get("/{id}/report/model", s.getRunReportModel)
			pr.Post("/{id}/report/rebuild", s.rebuildRunReport)
			pr.Get("/{id}/report/export", s.exportRunReport)
			pr.Get("/{id}/events", s.runEvents)
			pr.Get("/{id}/findings", s.listRunFindings)
			pr.Get("/{id}/chains", s.listRunChains)
			pr.Get("/{id}/playbook-runs", s.listRunPlaybookRuns)
			pr.Get("/{id}/attack-steps", s.listRunAttackSteps)
			pr.Get("/{id}/persistence", s.listRunPersistence)
			pr.Get("/{id}/cleanup-actions", s.listRunCleanupActions)
			pr.Get("/{id}/cleanup", s.getRunCleanup)
		})
		pr.Route("/api/v1/playbooks", func(pr chi.Router) {
			pr.Get("/", s.listPlaybooks)
			pr.Get("/{id}", s.getPlaybook)
			pr.Put("/{id}/enabled", s.setPlaybookEnabled)
		})
		pr.Post("/api/v1/reports", s.createProfileReport)
		pr.Get("/api/v1/reports", s.listReports)
		pr.Get("/api/v1/reports/{id}", s.getProfileReport)
		pr.Get("/api/v1/reports/{id}/export", s.exportProfileReport)
		pr.Get("/api/v1/poc-runs", s.listPOCruns)
		pr.Get("/api/v1/pocs", s.listPOCs)
		pr.Post("/api/v1/pocs/{id}/package", s.postPOCPackage)
		pr.Get("/api/v1/pocs/{id}/package", s.getPOCPackage)
		pr.Post("/api/v1/pocs/{id}/replays", s.postPOCReplay)
		pr.Route("/api/v1/settings/rate-limits", func(pr chi.Router) {
			pr.Get("/", s.getRateLimitSettings)
			pr.Put("/", s.updateRateLimitSettings)
			pr.Get("/effective-l3", s.getEffectiveL3Rate)
			pr.Get("/rules", s.listRateLimitRules)
			pr.Post("/rules", s.createRateLimitRule)
			pr.Put("/rules/{id}", s.updateRateLimitRule)
			pr.Delete("/rules/{id}", s.deleteRateLimitRule)
		})
		pr.Route("/api/v1/settings/retention", func(pr chi.Router) {
			pr.Get("/", s.getRetentionSettings)
			pr.Put("/", s.updateRetentionSettings)
		})
		pr.Route("/api/v1/settings/command-guard", func(pr chi.Router) {
			pr.Get("/", s.getCommandGuard)
			pr.Post("/", s.createCommandRule)
			pr.Put("/{id}", s.updateCommandRule)
			pr.Delete("/{id}", s.deleteCommandRule)
		})
		pr.Route("/api/v1/settings/llm-prompt", func(pr chi.Router) {
			pr.Get("/", s.getLLMPromptSettings)
			pr.Put("/", s.updateLLMPromptSettings)
			pr.Delete("/", s.resetLLMPromptSettings)
		})
		pr.Post("/api/v1/retention/run", s.postRetentionRun)
		pr.Route("/api/v1/settings/cloud", func(pr chi.Router) {
			pr.Get("/", s.getCloudSettings)
			pr.Put("/", s.updateCloudSettings)
		})
		pr.Route("/api/v1/settings/lab", func(pr chi.Router) {
			pr.Get("/", s.getLabSettings)
			pr.Put("/", s.updateLabSettings)
		})
		pr.Route("/api/v1/settings/cve-research", func(pr chi.Router) {
			pr.Get("/", s.getIntelSettings)
			pr.Put("/", s.updateIntelSettings)
			pr.Get("/curator", s.getCuratorSettings)
			pr.Put("/curator", s.updateCuratorSettings)
			pr.Get("/providers", s.listIntelProviders)
			pr.Post("/providers", s.createIntelProvider)
			pr.Put("/providers/{id}", s.updateIntelProvider)
			pr.Delete("/providers/{id}", s.deleteIntelProvider)
			pr.Post("/providers/{id}/test", s.testIntelProvider)
		})
		pr.Route("/api/v1/settings/training-capture", func(pr chi.Router) {
			pr.Get("/", s.getTrainingCaptureSettings)
			pr.Put("/", s.updateTrainingCaptureSettings)
		})
		pr.Route("/api/v1/settings/oast", func(pr chi.Router) {
			pr.Get("/", s.getOASTSettings)
			pr.Put("/", s.updateOASTSettings)
		})
		pr.Route("/api/v1/settings/anonymity", func(pr chi.Router) {
			pr.Get("/", s.getAnonymitySettings)
			pr.Put("/", s.updateAnonymitySettings)
			pr.Post("/test", s.testAnonymityTor)
		})
		pr.Route("/api/v1/engagements/{id}/partner", func(pr chi.Router) {
			pr.Get("/", s.getPartnerEngagement)
			pr.Put("/", s.configurePartnerEngagement)
			pr.Get("/targets", s.listPartnerTargets)
			pr.Post("/targets", s.addPartnerTarget)
			pr.Delete("/targets/{targetID}", s.deletePartnerTarget)
			pr.Post("/anonymity/rotate", s.rotatePartnerAnonymity)
			pr.Get("/operations", s.listPartnerOperations)
			pr.Get("/collections", s.listPartnerCollections)
			pr.Post("/source/capture", s.capturePartnerSource)
			pr.Get("/source", s.listPartnerSource)
			pr.Get("/source/findings", s.listPartnerSourceFindings)
			pr.Post("/source/{transferID}/resume", s.resumePartnerSource)
			pr.Post("/source/{transferID}/handoff", s.handoffPartnerSource)
			pr.Post("/reports/dev", s.generatePartnerDevReport)
			pr.Get("/reports", s.listPartnerReports)
		})
		pr.Get("/api/v1/partner/operations/{id}/anonymity", s.getOperationAnonymity)
		pr.Post("/api/v1/partner/operations/{id}/anonymity/partner-confirmation", s.partnerConfirmAnonymity)
		pr.Get("/api/v1/partner/operations/{id}/scorecard", s.getOperationScorecard)
		pr.Post("/api/v1/partner/operations/{id}/scorecard", s.buildOperationScorecard)
		pr.Get("/api/v1/partner/operations/{id}/impact", s.getOperationImpact)
		pr.Get("/api/v1/partner/operations/{id}/collections", s.listOperationCollections)
		pr.Get("/api/v1/partner/operations/{id}/flags", s.listOperationFlags)
		pr.Post("/api/v1/partner/operations/{id}/flag-manifest", s.buildOperationFlagManifest)
		pr.Post("/api/v1/partner/operations/{id}/asset-approval", s.partnerAssetApproval)
		pr.Get("/api/v1/partner/operations/{id}/asset-transfers", s.listPartnerAssetMovements)
		pr.Post("/api/v1/partner/collections/{id}/custody", s.updatePartnerCollectionCustody)
		pr.Post("/api/v1/partner/retention/purge", s.purgePartnerRetention)
		pr.Get("/api/v1/partner/operations/{id}", s.getPartnerOperation)
		pr.Post("/api/v1/partner/notifications/{id}/ack", s.ackPartnerNotification)
		pr.Route("/api/v1/settings/notifications", func(pr chi.Router) {
			pr.Get("/", s.listNotificationChannels)
			pr.Post("/", s.createNotificationChannel)
			pr.Put("/{id}", s.updateNotificationChannel)
			pr.Delete("/{id}", s.deleteNotificationChannel)
			pr.Post("/{id}/test", s.testNotificationChannel)
			pr.Get("/{id}/deliveries", s.listNotificationDeliveries)
		})
		pr.Route("/api/v1/settings/cve-knowledge-distiller", func(pr chi.Router) {
			pr.Get("/", s.getDistillSettings)
			pr.Put("/", s.updateDistillSettings)
		})
		pr.Route("/api/v1/settings/cve-auto-verify", func(pr chi.Router) {
			pr.Get("/", s.getAutoVerifySettings)
			pr.Put("/", s.updateAutoVerifySettings)
		})
		pr.Route("/api/v1/settings/rea", func(pr chi.Router) {
			pr.Get("/", s.getREASettings)
			pr.Put("/", s.updateREASettings)
			pr.Post("/{provider_id}/probe", s.postREAProviderProbe)
		})
		pr.Route("/api/v1/settings/capabilities", func(pr chi.Router) {
			pr.Get("/", s.listCapabilities)
			pr.Post("/{name}/probe", s.postCapabilityProbe)
		})
		pr.Route("/api/v1/settings/tool-profiles", func(pr chi.Router) {
			pr.Get("/", s.listToolProfiles)
			pr.Post("/{name}/verify", s.postToolProfileVerify)
		})
		pr.Route("/api/v1/app-artifacts", func(pr chi.Router) {
			pr.Post("/", s.postAppArtifact)
			pr.Get("/{id}", s.getAppArtifact)
		})
		pr.Route("/api/v1/rea-analyses", func(pr chi.Router) {
			pr.Get("/{id}", s.getREAAnalysis)
		})
		pr.Route("/api/v1/evidence", func(pr chi.Router) {
			pr.Get("/{id}", s.getEvidence)
			pr.Get("/{id}/raw", s.getEvidenceRaw)
			pr.Post("/{id}/verify", s.postEvidenceVerify)
		})
		pr.Route("/api/v1/crypto-proofs", func(pr chi.Router) {
			pr.Get("/{proofID}", s.getCryptoProof)
			pr.Get("/{proofID}/findings", s.listCryptoProofFindings)
			pr.Get("/{proofID}/plans", s.listCryptoProofPlans)
			pr.Get("/{proofID}/transfers", s.listCryptoProofTransfers)
			pr.Get("/{proofID}/status", s.getCryptoProofStatus)
			pr.Post("/{proofID}/preview", s.previewCryptoProof)
			pr.Post("/{proofID}/preview/sign", s.signPreviewCryptoProof)
			pr.Post("/{proofID}/approvals", s.requestCryptoProofApprovals)
			pr.Post("/{proofID}/approve", s.approveCryptoProof)
			pr.Post("/{proofID}/execute", s.executeCryptoProof)
			pr.Post("/{proofID}/verify", s.verifyCryptoProof)
			pr.Post("/{proofID}/waiver", s.waiveCryptoProof)
		})
		pr.Get("/api/v1/crypto/capabilities", s.listCryptoCapabilities)
		pr.Get("/api/v1/settings/crypto", s.getCryptoSettings)
		pr.Put("/api/v1/settings/crypto", s.updateCryptoSettings)
		pr.Route("/api/v1/mitm-sessions", func(pr chi.Router) {
			pr.Post("/{id}/stop", s.postMITMStop)
		})
		pr.Route("/api/v1/iap", func(pr chi.Router) {
			pr.Get("/fixtures", s.listIAPFixtures)
			pr.Get("/fixtures/{id}/ledger", s.getIAPFixtureLedger)
			pr.Post("/fixtures/{id}/reset", s.postIAPFixtureReset)
		})
		pr.Route("/api/v1/agents", func(pr chi.Router) {
			pr.Get("/skills", s.listAgentSkills)
		})
		pr.Route("/api/v1/campaigns", func(pr chi.Router) {
			pr.Get("/", s.listCampaigns)
			pr.Post("/", s.createCampaign)
			pr.Route("/{id}", func(pr chi.Router) {
				pr.Get("/", s.getCampaign)
				pr.Get("/briefs", s.listCampaignBriefs)
				pr.Post("/briefs/{version}/confirm", s.confirmCampaignBrief)
				pr.Get("/plans", s.listCampaignPlans)
				pr.Post("/plans/{plan_id}/confirm", s.confirmCampaignPlan)
				pr.Post("/scope-proposals/{proposal_id}/confirm", s.confirmCampaignScopeProposal)
				pr.Post("/report-waiver", s.waiveCampaignReport)
				pr.Post("/rescan", s.rescanCampaign)
				pr.Get("/coverage", s.listCampaignCoverage)
				pr.Get("/iterations", s.listCampaignIterations)
				pr.Get("/triggers", s.listCampaignTriggers)
				pr.Get("/events", s.campaignEvents)
				pr.Get("/app-targets", s.listAppTargets)
				pr.Post("/app-targets", s.postAppTarget)
				pr.Post("/devices", s.postDevice)
				pr.Post("/app-authorizations", s.postAppAuthorization)
				pr.Get("/rea-analyses", s.listREAAnalyses)
				pr.Post("/rea-analyses", s.postREAAnalysis)
				pr.Get("/labs", s.listPlatformLabs)
				pr.Post("/labs", s.postPlatformLab)
				pr.Post("/labs/source", s.postCampaignLabSource)
				pr.Post("/labs/{lab_id}/promote", s.promoteCampaignLabLive)
				pr.Post("/labs/{lab_id}/start", s.postPlatformLabAction("start"))
				pr.Post("/labs/{lab_id}/stop", s.postPlatformLabAction("stop"))
				pr.Post("/labs/{lab_id}/replay", s.postPlatformLabAction("replay"))
				pr.Get("/mitm-sessions", s.listMITMSessions)
				pr.Post("/mitm-sessions", s.postMITMSession)
				pr.Get("/evidence", s.listEvidence)
				pr.Get("/impact-proofs", s.listImpactProofs)
			})
		})
		pr.Route("/api/v1/cve-auto-verify", func(pr chi.Router) {
			pr.Post("/research", s.requestAutoVerifyResearch)
			pr.Post("/batch", s.batchAutoVerifyResearch)
			pr.Post("/pause", s.pauseAutoVerify)
			pr.Post("/resume", s.resumeAutoVerify)
			pr.Get("/status", s.getAutoVerifyStatus)
			pr.Get("/runs", s.listAutoVerifyRuns)
			pr.Get("/runs/{id}", s.getAutoVerifyRun)
			pr.Get("/cves/{cve_id}", s.getAutoVerifyCVE)
		})
		pr.Route("/api/v1/cve-distill", func(pr chi.Router) {
			pr.Post("/compile", s.compileDistill)
			pr.Post("/batch", s.batchDistill)
			pr.Post("/pause", s.pauseDistill)
			pr.Post("/resume", s.resumeDistill)
			pr.Get("/status", s.getDistillStatus)
			pr.Get("/runs", s.listDistillRuns)
			pr.Get("/runs/{id}", s.getDistillRun)
			pr.Get("/docs", s.listDistillDocs)
			pr.Get("/docs/{cve_id}", s.getDistillDoc)
			pr.Delete("/docs/{cve_id}", s.deleteDistillDoc)
			pr.Post("/docs/{cve_id}/promote", s.promoteDistillDoc)
			pr.Get("/ideas", s.listDistillIdeas)
			pr.Get("/ideas/{id}", s.getDistillIdea)
		})
		pr.Route("/api/v1/curator", func(pr chi.Router) {
			pr.Get("/status", s.curatorStatus)
			pr.Get("/runs", s.listCuratorRuns)
			pr.Get("/runs/{id}", s.getCuratorRun)
			pr.Post("/run", s.runCurator)
			pr.Post("/pause", s.pauseCurator)
			pr.Post("/resume", s.resumeCurator)
			pr.Post("/stop", s.stopCurator)
		})
		pr.Route("/api/v1/kb", func(pr chi.Router) {
			pr.Get("/search", s.searchKB)
			pr.Get("/stats", s.kbStats)
			pr.Post("/rebuild-fts", s.rebuildKBFTS)
			pr.Get("/ttps", s.searchKBTTPs)
			pr.Get("/detection-rules", s.searchKBDetectionRules)
			pr.Get("/playbooks", s.searchKBPlaybooks)
			pr.Post("/packs/ingest", s.ingestKBPack)
			pr.Post("/packs/refresh", s.refreshKBPacks)
			pr.Get("/pocs/{poc_id}", s.getKBPOC)
			pr.Get("/{cve_id}", s.getKBCVE)
			pr.Delete("/{cve_id}", s.deleteKBCVE)
		})
		pr.Route("/api/v1/approvals", func(pr chi.Router) {
			pr.Get("/", s.listApprovals)
			pr.Post("/", s.createApproval)
			pr.Post("/clear", s.clearApprovals)
			pr.Post("/{id}/approve", s.approveApproval)
			pr.Post("/{id}/deny", s.denyApproval)
		})
		pr.Route("/api/v1/impact-campaigns", func(pr chi.Router) {
			pr.Route("/{id}", func(pr chi.Router) {
				pr.Get("/", s.getImpactCampaign)
				pr.Get("/iterations", s.listImpactCampaignIterations)
				pr.Get("/scorecard", s.getImpactCampaignScorecard)
				pr.Post("/stop", s.stopImpactCampaign)
			})
		})
		pr.Post("/api/v1/credentials/{id}/revoke", s.revokeCredential)
		pr.Route("/api/v1/loot", func(pr chi.Router) {
			pr.Get("/", s.listLoot)
			pr.Post("/", s.createLoot)
			pr.Put("/{id}", s.updateLoot)
		})
		pr.Get("/api/v1/service-profiles", s.listServiceProfiles)
		pr.Route("/api/v1/sessions", func(pr chi.Router) {
			pr.Get("/", s.listSessions)
			pr.Post("/", s.createSession)
			pr.Post("/{id}/stop", s.stopSession)
			pr.Post("/{id}/rotate", s.rotateSession)
			pr.Post("/{id}/actions", s.createSessionAction)
			pr.Get("/{id}/actions", s.listSessionActions)
			pr.Get("/{id}/logs", s.getSessionLogs)
		})
		pr.Route("/api/v1/findings", func(pr chi.Router) {
			pr.Post("/", s.createFinding)
			pr.Get("/{id}", s.getFinding)
			pr.Get("/{id}/evidence", s.listFindingEvidence)
			pr.Post("/{id}/evidence", s.createFindingEvidence)
			pr.Get("/{id}/chains", s.listFindingChains)
			pr.Post("/{id}/chains", s.createFindingChain)
			pr.Post("/{id}/retest", s.retestFinding)
		})
		pr.Route("/api/v1/chains", func(pr chi.Router) {
			pr.Post("/{id}/verify", s.verifyChain)
			pr.Post("/{id}/reject", s.rejectChain)
		})
		// V2 U5 zero-day research APIs (sources, patches, fuzz, experiments,
		// replicas, OAST, verify, CVE candidate).
		pr.Route("/api/v1/sources", func(pr chi.Router) {
			pr.Post("/", s.postSource)
			pr.Get("/", s.listSources)
			pr.Get("/{id}", s.getSource)
			pr.Post("/{id}/index", s.postSourceIndex)
			pr.Post("/{id}/build", s.postSourceBuild)
			pr.Get("/{id}/files", s.listSourceFiles)
			pr.Get("/{id}/files/{fileID}/content", s.getSourceFileContent)
			pr.Get("/{id}/symbols", s.listSourceSymbols)
			pr.Get("/{id}/edges", s.listSourceEdges)
			pr.Get("/{id}/routes", s.listSourceRoutes)
			pr.Get("/{id}/sinks", s.listSourceSinks)
			pr.Get("/{id}/deps", s.listSourceDeps)
			pr.Get("/{id}/search", s.searchSource)
			pr.Post("/{id}/static-scan", s.postSourceStaticScan)
			pr.Get("/{id}/findings", s.listSourceFindings)
			pr.Post("/{id}/patch-variants", s.postSourcePatchVariants)
			pr.Post("/{id}/diff", s.postSourceDiff)
		})
		pr.Route("/api/v1/research/patches", func(pr chi.Router) {
			pr.Post("/", s.postResearchPatch)
			pr.Get("/", s.listResearchPatches)
			pr.Post("/refresh", s.postResearchPatchRefresh)
		})
		pr.Route("/api/v1/fuzz-harnesses", func(pr chi.Router) {
			pr.Post("/", s.postFuzzHarness)
		})
		pr.Route("/api/v1/fuzz-campaigns", func(pr chi.Router) {
			pr.Post("/", s.postFuzzCampaign)
			pr.Get("/", s.listFuzzCampaigns)
			pr.Get("/{id}", s.getFuzzCampaign)
			pr.Post("/{id}/stop", s.stopFuzzCampaign)
		})
		pr.Route("/api/v1/fuzz-crashes", func(pr chi.Router) {
			pr.Get("/", s.listFuzzCrashes)
			pr.Get("/{id}", s.getFuzzCrash)
			pr.Post("/{id}/minimize", s.minimizeFuzzCrash)
			pr.Post("/{id}/convert", s.convertFuzzCrash)
		})
		pr.Route("/api/v1/research/experiments", func(pr chi.Router) {
			pr.Post("/", s.postResearchExperiment)
			pr.Get("/", s.listResearchExperiments)
		})
		pr.Route("/api/v1/research/replicas", func(pr chi.Router) {
			pr.Post("/", s.postResearchReplica)
			pr.Get("/{id}", s.getResearchReplica)
			pr.Post("/{id}/stop", s.stopResearchReplica)
		})
		pr.Route("/api/v1/research/oast/sessions", func(pr chi.Router) {
			pr.Post("/", s.postOASTSession)
			pr.Get("/", s.listOASTSessions)
			pr.Post("/{id}/poll", s.postOASTPoll)
			pr.Post("/{id}/stop", s.postOASTStop)
			pr.Get("/{id}/interactions", s.getOASTInteractions)
		})
		pr.Route("/api/v1/research/findings", func(pr chi.Router) {
			pr.Post("/{id}/verify", s.postResearchVerify)
			pr.Get("/{id}/cve-candidate", s.getResearchCVECandidate)
			pr.Post("/{id}/cve-candidate", s.postResearchCVECandidate)
		})
		pr.Get("/api/v1/tools", s.listTools)
		pr.Get("/api/v1/attack-coverage/techniques", s.listAttackCoverageTechniques)
		pr.Get("/api/v1/attack-coverage/reports", s.listCoverageReports)
		pr.Route("/api/v1/engagements/{id}/platform-targets", func(pr chi.Router) {
			pr.Get("/", s.listPlatformTargets)
			pr.Post("/", s.createPlatformTarget)
			pr.Post("/{targetID}/status", s.setPlatformTargetStatus)
		})
		pr.Route("/api/v1/engagements/{id}/mobile", func(pr chi.Router) {
			pr.Get("/devices", s.listMobileDevices)
			pr.Post("/devices", s.createMobileDevice)
			pr.Post("/devices/{deviceID}/revoke", s.revokeMobileDevice)
			pr.Get("/apps", s.listMobileApps)
			pr.Post("/apps", s.createMobileApp)
			pr.Post("/apps/{appID}/revoke", s.revokeMobileApp)
		})
		pr.Post("/api/v1/engagements/{id}/k8s/bootstrap", s.bootstrapK8sKubeconfig)
		pr.Get("/api/v1/platform/capabilities", s.platformCapabilities)
		pr.Get("/api/v1/attack-coverage/platform", s.getPlatformCoverageReport)
		pr.Get("/api/v1/attack-coverage/platform/navigator", s.getPlatformCoverageNavigator)
		pr.Get("/api/v1/attack-coverage/reports/{id}", s.getCoverageReport)
		pr.Get("/api/v1/attack-coverage/reports/{id}/navigator", s.getCoverageNavigator)
		pr.Post("/api/v1/attack-coverage/validate", s.postCoverageValidate)
		pr.Get("/api/v1/collection/artifacts", s.listCollectionArtifactsMetadata)
		pr.Get("/api/v1/exfil/staged", s.listExfilStagedMetadata)
		pr.Get("/api/v1/logs/events", s.listLogEvents)
		pr.Get("/api/v1/logs/audit/export", s.exportAuditLog)
		pr.Get("/api/v1/logs/system", s.listSystemLogs)
		pr.Get("/api/v1/logs/system/export", s.exportSystemLogs)
		pr.Route("/api/v1/artifacts", func(pr chi.Router) {
			pr.Get("/{id}", s.getArtifact)
			pr.Get("/{id}/content", s.getArtifactContent)
			pr.Post("/{id}/access", s.postArtifactAccess)
		})
	})
	s.router = r
	return s
}

func (s *Server) Handler() http.Handler { return s.router }

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// requireEngine writes a 503 error and returns false when no engine is wired.
// Used by the start/control/message routes that need job enqueueing; read-only
// routes still work from the store when Engine is nil.
func (s *Server) requireEngine(w http.ResponseWriter) bool {
	if s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "engine is not configured")
		return false
	}
	return true
}

// httpStatusError carries an explicit API envelope for validation errors
// returned by shared record helpers. Handlers use writeStoreErr so the same
// helper path works for both HTTP requests and assistant action execution.
type httpStatusError struct {
	status  int
	code    string
	message string
}

func (e *httpStatusError) Error() string { return e.message }

func badRequestErr(message string) error {
	return &httpStatusError{status: http.StatusBadRequest, code: "bad_request", message: message}
}

func internalStatusErr(message string) error {
	return &httpStatusError{status: http.StatusInternalServerError, code: "internal_error", message: message}
}

// writeStoreErr maps store/engine sentinel errors to the JSON error envelope:
// engine.ErrEngagementNotAuthorized -> 409 engagement_not_authorized,
// ErrNotFound -> 404, ErrConflict -> 409, anything else -> 500 with a static
// generic message (raw internal errors are never echoed to clients).
func writeStoreErr(w http.ResponseWriter, err error, notFoundMsg string) {
	var apiErr *httpStatusError
	if errors.As(err, &apiErr) {
		writeError(w, apiErr.status, apiErr.code, apiErr.message)
		return
	}
	switch {
	case errors.Is(err, engine.ErrEngagementNotAuthorized):
		writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorization is invalid")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

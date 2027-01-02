// Package engine implements the durable run engine: DAG scheduling, run
// lifecycle (pause/resume/stop), budget enforcement, approval-gated tool
// execution, queue job dispatch and supervisor chat turns.
//
// All run state lives in the store; the engine itself is stateless apart from
// its dependencies and can be recreated after a crash. Every transition is
// written to the append-only, hash-chained event log.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/anon"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/attackkb"
	"pwnix/internal/campaign"
	"pwnix/internal/collection"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/curator"
	"pwnix/internal/datatools"
	"pwnix/internal/detection"
	"pwnix/internal/domain"
	"pwnix/internal/egresspolicy"
	"pwnix/internal/evidence"
	"pwnix/internal/exfittools"
	"pwnix/internal/gateway"
	"pwnix/internal/impact"
	"pwnix/internal/impactproof"
	"pwnix/internal/initialaccess"
	"pwnix/internal/inteltools"
	"pwnix/internal/kbtools"
	"pwnix/internal/labservice"
	"pwnix/internal/notify"
	"pwnix/internal/oast"
	"pwnix/internal/osinttools"
	"pwnix/internal/playbooks"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/researchtools"
	"pwnix/internal/retention"
	"pwnix/internal/runtime"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/stealth"
	"pwnix/internal/stealthtools"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	defaultHeartbeatInterval = 5 * time.Second
	defaultLeaseTTL          = 30 * time.Second
	defaultControlPoll       = 250 * time.Millisecond
)

// Sentinel errors used internally to unwind the scheduler when a run pauses
// or stops. ExecuteRun turns them into a nil return so the leased job finishes
// cleanly.
var (
	errPaused          = errors.New("engine: run paused")
	errStopped         = errors.New("engine: run stopped")
	errWaitingApproval = errors.New("engine: waiting for approval")
)

// ErrLeaseLost is returned when a run execution lease cannot be claimed,
// renewed or is lost mid-execution.
var ErrLeaseLost = errors.New("engine: run lease lost")

// ErrRunBusy is returned when another worker already holds the run execution
// lease. It wraps ErrLeaseLost so callers can match either sentinel.
var ErrRunBusy = fmt.Errorf("%w: run is busy", ErrLeaseLost)

// ErrCVEWatchBusy is returned when a CVE watch pass for the same engagement is
// already running in this Engine process. Callers should treat it as
// duplicate work already in flight, not as a watch failure.
var ErrCVEWatchBusy = errors.New("engine: cve watch is busy")

// Limit for untrusted/audit text embedded in events and prompts.
const maxEventTextRunes = 500

// effectiveRunBudget returns the token budget enforced for a run, or 0 for no
// token ceiling. Operators do not want runs killed mid-work for token spend, so
// a run whose policy leaves BudgetTokens unset/zero runs unmetered on tokens;
// the per-worker iteration caps and the loop/honeypot watchdog are the bounds
// that stop a prompt-injected or honeypot-led loop instead. An operator can
// still set an explicit positive BudgetTokens to re-impose a hard token cap.
func effectiveRunBudget(run *domain.Run) int {
	if run != nil && run.BudgetTokens > 0 {
		return run.BudgetTokens
	}
	return 0 // 0 = unlimited; see guardBoundary's budget > 0 guard
}

// stallNoProgressToolCalls pauses a run that has executed this many tool calls
// since its most recent finding (or since the run started, if none) without
// producing a new one — the honeypot / no-progress signal that is the loop
// watchdog bounding a run now that there is no default token ceiling. The run
// is paused (not failed), so the operator keeps the findings found so far and
// can resume or redirect. ponytail: a const for v1; lift to config
// (PWNIX_STALL_NO_PROGRESS_CALLS) if operators need to tune it per deployment.
const stallNoProgressToolCalls = 50

// stallNoProgressToolCallsLab is the trusted-lab threshold. Red-team labs probe
// far more between findings — deep recon before the first candidate, and long
// PoC verification after each (verifying a candidate is many tool calls that
// update an existing finding rather than create a new one). The production
// threshold pauses that legitimate deep work. Still bounded, not unbounded.
const stallNoProgressToolCallsLab = 400

// ToolRunner executes one tool call through the policy/scope/approval/sandbox
// pipeline. *toolexec.Executor implements it; tests provide fakes.
type ToolRunner interface {
	Execute(ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error)
}

var _ ToolRunner = (*toolexec.Executor)(nil)

// RouteResult is the resolved provider profile, decrypted credentials and
// model for one agent role.
type RouteResult struct {
	Profile domain.ProviderProfile
	Creds   providers.Credentials
	Model   string
}

// Router resolves which provider profile, credentials and model an agent role
// should use for a run.
type Router interface {
	Route(ctx context.Context, run domain.Run, role string) (RouteResult, error)
}

// Config holds the engine dependencies.
type Config struct {
	Store    *store.Store
	Queue    queue.Queue
	Agents   *agents.Set
	Tools    ToolRunner
	Router   Router
	Now      func() time.Time
	WorkerID string
	// Artifacts is the artifact store passed to grounded report generation.
	// Report generation only reads artifact metadata, never artifact bytes.
	Artifacts *artifacts.Store
	// InternalTools executes built-in intel/web-research tools inside the
	// control plane before any sandbox dispatch. Nil disables internal tool
	// execution (calls fail without touching the sandbox).
	InternalTools inteltools.Executor
	// KBTools executes built-in local kb_* tools inside the control plane
	// before any sandbox dispatch. Nil disables KB tool execution (calls fail
	// as a structured tool failure without touching the sandbox/network).
	KBTools kbtools.Executor
	// AttackKB executes the read-only knowledge_attack_* corpus tools inside
	// the control plane. Nil fails closed without touching the sandbox/network.
	AttackKB attackkb.Executor
	// PayloadLookup executes the local payload_lookup internal tool over the
	// curated data image (read-only, no network/exec). Nil fails closed.
	PayloadLookup *datatools.Service
	// OAST executes the control-plane interactsh_poll internal tool. Nil
	// returns structured oast_unavailable without touching any sandbox.
	OAST *oast.Service
	// OSINT executes the control-plane osint_lookup internal tool against the
	// configured encrypted OSINT providers. Nil fails closed with
	// "osint service is not configured".
	OSINT *osinttools.Service
	// ResearchTools executes the control-plane source_* research internal
	// tools (U5 Task 11). Nil fails closed without touching the sandbox.
	ResearchTools researchtools.Executor
	// ResearchVerifier runs the U5 research verification gate for research
	// findings. Nil fails research verification closed.
	ResearchVerifier *research.ResearchVerifier
	// Research holds the V2 U5 research service wiring used by research queue
	// jobs and experiment nodes. Nil fails research jobs/nodes closed.
	Research *research.Services
	// ApprovalWorkflow is the shared research_action approval wrapper used for
	// job-side binding re-checks. Nil falls back to Research.Approvals.
	ApprovalWorkflow *research.ResearchApprovals
	// PatchCurator ingests configured offline patch packs for the
	// research_kb_patch_refresh job. Nil fails refresh jobs closed.
	PatchCurator *curator.PatchCurator
	// WatchIntel supplies the CVE freshness query used by ExecuteCVEWatch.
	// Production wires the shared *intel.Service; nil causes cve_watch jobs
	// to fail with a clear configuration error.
	WatchIntel WatchIntel
	// NotifyCVEWatch is an optional best-effort notification hook invoked
	// only when a watch run creates at least one new match. Hook errors are
	// recorded as warnings/events and do not fail the watch.
	NotifyCVEWatch func(ctx context.Context, engagementID string, matches []WatchMatch) error
	// Curator runs one CVE curation pass for a cve_curate job. Production
	// wires *curator.Pipeline; nil causes cve_curate jobs to fail with a clear
	// configuration error.
	Curator Curator
	// Distiller compiles one CVE into a derived distiller document for a
	// cve_distill job. Production wires *distill.Service; nil fails jobs with
	// distill.ErrDistillerUnavailable and disables the backlog scheduler.
	Distiller Distiller
	// KBPacks ingests offline ATT&CK TTP/detection/playbook packs for the
	// kb_pack_refresh job. Nil causes the job and API enqueue to fail closed.
	KBPacks *curator.OfflinePackStore
	// Phase3Tools is the Phase 3 service runtime cleanup hook called on run
	// terminal paths. Nil disables run-scoped lab cleanup/events.
	Phase3Tools Phase3ToolRuntime
	// LabServices is the Phase 3 lab service manager used by lab_service_*
	// queue job handlers. Nil causes those jobs to fail closed.
	LabServices *labservice.Manager
	// Services is the U3 long-lived service manager over U1 sessions. Nil
	// fails closed for U3 session ops and service-profile sessions.
	Services *services.Manager
	// WindowsRunner is the U3 Windows-native WinRM/QEMU runner for
	// rubeus_action/mimikatz_action/sharphound_collect toolexec routing.
	WindowsRunner *services.WindowsRunner
	// MaxConcurrentNodes bounds concurrently executing DAG nodes. Zero or
	// negative is treated as 1 and preserves the M3 serial scheduler; values
	// >= 2 enable resource-lock-aware parallel dispatch.
	MaxConcurrentNodes int
	// Cleanup drains run cleanup actions on terminal run paths and cleanup
	// nodes. Nil disables cleanup orchestration.
	Cleanup *CleanupOrchestrator
	// VerificationRunner executes verification nodes. Nil fails verification
	// nodes closed.
	VerificationRunner VerificationRunner
	// Runtimes maps runtime provider names (dind/qemu/cloud) to providers.
	Runtimes map[string]runtime.RuntimeProvider
	// NodeHandlers executes session/vm/experiment/report_render nodes. Missing
	// handlers fail the node closed.
	NodeHandlers map[domain.NodeType]NodeHandler
	// Caps enforces engagement caps (actions/time_box_minutes/max_tokens at
	// tool/model boundaries and sessions/vms before handler side effects).
	// Nil disables cap enforcement for legacy tests/callers; non-nil is
	// enforced fail-closed (including a nil/nonfunctional Store).
	Caps *policy.CapTracker
	// Playbooks compiles and tracks ATT&CK playbook runs. Nil disables
	// StartPlaybookRun and compiled-plan execution.
	Playbooks *playbooks.Service
	// Attack records ATT&CK steps, detection rules and persistence cleanup.
	Attack *attack.Recorder
	// ExperimentKinds is the shared U3/U5 experiment dispatcher. Nil falls
	// back to NodeHandlers[experiment] for legacy callers.
	ExperimentKinds *ExperimentNodeDispatcher
	// CapTracker is a compatibility alias for Caps. New prefers Caps and falls
	// back to CapTracker when Caps is nil.
	CapTracker *policy.CapTracker
	// Approvals is the shared approval workflow service used to request,
	// reuse, verify and atomically consume tool approvals. Nil defaults to a
	// service backed by Store and the engine clock; an explicitly configured
	// service with a nil Store fails closed on use.
	Approvals *approval.Service
	// Vault resolves credential_ref secrets transiently for session bindings
	// and redaction. Nil fails closed when a session references secrets.
	Vault *vault.Service
	// Redactor is the shared exact-secret/pattern redactor used before
	// persisting session output, errors and events. Nil falls back to the
	// vault redactor or a fresh pattern redactor.
	Redactor *vault.Redactor
	// PartnerEgress is the neutral M11 internal-tool egress policy hook.
	PartnerEgress egresspolicy.InternalToolPolicy
	// SessionEgress is the neutral M11 session egress policy hook.
	SessionEgress egresspolicy.SessionPolicy
	// NotifyPolicy gates external notification delivery for anonymous
	// partner engagements. Nil preserves legacy behavior.
	NotifyPolicy notify.DeliveryPolicy
	// LocalNotifications persists local notifications when external delivery
	// is suppressed.
	LocalNotifications notify.LocalNotifier
	// PartnerOperations executes the M11 partner_operation_start internal tool.
	PartnerOperations PartnerOperationStarter
	// M11 flag exemption + base redactor + local IP redactor.
	FlagExemption *anon.ExemptionRegistry
	BaseRedactor  anon.BaseRedactor
	IPRedactor    *anon.IPRedactor
	// Verify is the canonical findings/evidence verification service.
	Verify *verify.Service
	// LogDir is the directory containing rotating rtd/rtw JSONL system logs
	// read by the global assistant's list_system_logs tool. Empty disables the
	// tool with a stable unavailable result.
	LogDir string
	// SessionTTL is the default session lifetime. Zero/negative defaults to
	// 60 minutes.
	SessionTTL time.Duration
	// SessionOpHandlers registers additive session operations for later
	// phases without changing the U1 base op semantics.
	SessionOpHandlers map[string]SessionOpHandler
	// WorkerRoleContexts resolves specialist role capability contexts
	// (lab_replay lab context and rea_analyst REA provider). Nil fails closed
	// for both specialist roles.
	WorkerRoleContexts WorkerRoleContextProvider
	// CampaignService exposes campaign orchestration lookups (V3 Task 7/8).
	// Nil keeps legacy behavior for engagements without campaign state.
	CampaignService *campaign.Service
	// CoverageService reads the campaign coverage ledger/review/convergence
	// audit for supervisor tools and report gates. Nil constructs a
	// zero-value-safe service from Store/Redactor.
	CoverageService *campaign.CoverageService
	// LabService holds lab replay dependencies (runtime, artifacts, notifier,
	// redactor). Nil constructs a zero-value-safe service from Engine fields.
	LabService *LabService
	// LabRuntime is the runtime provider used by lab replay jobs. Nil falls
	// back to LabService.Runtime and then Runtimes["dind"]/["lab"].
	LabRuntime RuntimeProvider
	// CampaignNotifier dispatches campaign triggers (campaign.NotifyService in
	// production). Nil persists triggers without delivery.
	CampaignNotifier campaign.Notifier
	// Notifier is the V2 U8 notification channel service used by the
	// notify_finding job handler. Nil skips notification jobs.
	Notifier *notify.Service
	// Chains is the V2 U8 chain proposal/verification service. Nil constructs
	// one from Store/Now/Approvals/Verify with the chain notification callback
	// wired to the notify_finding queue hook.
	Chains *verify.ChainService
	// ChainService is a compatibility alias for Chains.
	ChainService *verify.ChainService
	// Sleep optionally overrides retry backoff waits for notification jobs.
	// Nil uses a context-aware timer.
	Sleep func(ctx context.Context, d time.Duration) error
	// LabInteractions optionally provides actual lab victim interaction
	// callbacks; nil falls back to a runtime implementing LabInteractionSource.
	LabInteractions LabInteractionSource
	// LabSourceMaxBytes bounds expanded lab source archive bytes. Zero uses
	// PWNIX_LAB_SOURCE_MAX_BYTES/default 64 MiB.
	LabSourceMaxBytes int64
	// LabSourceMaxEntries bounds lab source archive entries. Zero uses 5000.
	LabSourceMaxEntries int
	// CVEResearch runs cve_research jobs. Production wires *cveauto.Service;
	// nil fails enqueue/jobs closed with cveauto.ErrAutoVerifyUnavailable.
	CVEResearch CVEResearchRunner
	// CVEVerify runs cve_verify jobs and promotion retries. Production wires
	// *cveauto.Service; nil fails enqueue/jobs closed.
	CVEVerify CVEVerifyRunner
	// CVEResearchPrefetch optionally prefetches bounded deterministic evidence
	// for the scheduler batch before enqueueing research jobs.
	CVEResearchPrefetch CVEResearchPrefetcher
	// REAAnalyzer is the configured pinned REA adapter used by rea_analysis
	// jobs. Nil fails analysis jobs closed with rea_provider_unavailable.
	REAAnalyzer REAAnalyzer
	// EvidenceStore captures authorized target proof for V4 evidence-backed
	// jobs (rea_analysis). Nil fails proof capture closed.
	EvidenceStore *evidence.Store
	// Evidence is an additive compatibility alias for EvidenceStore.
	Evidence *evidence.Store
	// PlatformLabs optionally supplies a configured V4 platform lab chain
	// handler for campaign_lab_replay platform dispatch. Nil constructs one
	// from Store/Evidence/Notifier/Redactor/Now/PlatformRunner.
	PlatformLabs *campaign.PlatformChainHandler
	// PlatformRunner executes deterministic V4 platform lab steps when no
	// explicit PlatformLabs handler is configured. Nil fails closed with
	// lab_replay_unavailable.
	PlatformRunner campaign.PlatformStepRunner
	// PlatformCleaner cleans platform lab fixtures after replay/stop.
	PlatformCleaner campaign.PlatformLabCleaner
	// PlatformToolBackend optionally performs server-side target evidence
	// capture for the platform_evidence_capture internal tool. Nil fails closed
	// with lab_replay_unavailable after approval/scope gates pass.
	PlatformToolBackend PlatformToolBackend
	// CryptoProof is the V5 impactproof approval/execution service used by
	// crypto_proof jobs. Nil fails execute/preview/approval-gated actions closed.
	CryptoProof *impactproof.Service
	// CryptoExecutor is the V5 sweep/verifier executor used by crypto_proof
	// jobs (inspect/plan/sign/verify). Nil fails those actions closed.
	CryptoExecutor *impactproof.Executor
	// CryptoScanner is the V5 key/flag scanner used by the discover action.
	CryptoScanner *cryptoproof.Scanner
	// CryptoKeyProvider optionally supplies ephemeral signing key material for
	// the crypto_proof sign action. Nil falls back to CryptoProof.KeyProvider.
	CryptoKeyProvider func(ctx context.Context, proof domain.CryptoProofRun, plan impactproof.SweepPlan) (impactproof.KeyMaterial, error)
	// CoverageSink receives verifier-backed crypto impact goal updates from
	// crypto_proof jobs. Nil disables coverage dispatch.
	CoverageSink impactproof.CoverageSink
	// Metrics receives neutral V5 crypto metric hooks. Nil defaults to
	// impactproof.NopMetrics.
	Metrics impactproof.Metrics
	// TriggerSink receives V5 wallet milestone trigger events through the V3
	// campaign notifier boundary. Nil disables milestone emission.
	TriggerSink impactproof.TriggerSink
	// MilestoneSink optionally supplies a preconfigured milestone sink. When
	// nil and TriggerSink is set, the engine wraps TriggerSink with
	// Store/Now for validation and dedupe.
	MilestoneSink *impactproof.MilestoneSink
	// Reports is the U4 universal report service (deterministic in rtd;
	// rtw wires the LLM narrator). Nil fails supervisor report requests closed.
	Reports *report.Service
	// POCs is the U4 PoC package/replay service. Nil fails poc_replay jobs closed.
	POCs *poc.Service
	// Retention runs safe U6 retention plan/apply jobs. Nil fails retention
	// jobs closed with a clear configuration error.
	Retention *retention.Service
	// AutoCampaign runs M12 autonomous APT campaign jobs. Nil fails
	// apt_autocampaign jobs closed.
	AutoCampaign AutoCampaignRunner
	// VulnResearch runs M12 L5 vulnerability research jobs. Nil fails
	// apt_vulnresearch jobs closed.
	VulnResearch VulnResearchRunner
	// ExploitGen runs M12 L5 exploit/PoC synthesis and verification jobs. Nil
	// fails apt_exploitgen jobs closed.
	ExploitGen ExploitGenRunner
	// M12Stealth runs the fixed-allowlist stealth_action internal tool
	// (Task 7). Nil fails stealth_action closed.
	M12Stealth *stealth.Service
	// M12Profiles resolves the operator-confirmed autonomous APT profile for
	// stealth_action. Nil fails stealth_action closed.
	M12Profiles stealthtools.M12ProfileResolver
}

// Engine is the durable run engine.
type Engine struct {
	Store         *store.Store
	Queue         queue.Queue
	Agents        *agents.Set
	Tools         ToolRunner
	Router        Router
	Now           func() time.Time
	WorkerID      string
	Artifacts     *artifacts.Store
	InternalTools inteltools.Executor
	KBTools       kbtools.Executor
	AttackKB      attackkb.Executor
	PayloadLookup *datatools.Service
	OAST          *oast.Service
	OSINT         *osinttools.Service
	// M9 assigned-target services (wired by cmd/rtw after construction).
	Collection       *collection.Service
	Stealth          *stealthtools.Service
	Impact           *impact.Service
	InitialAccess    *initialaccess.Service
	ExfilC2          *exfittools.C2Service
	Coverage         *detection.Runner
	ResearchTools    researchtools.Executor
	ResearchVerifier *research.ResearchVerifier
	Research         *research.Services
	ApprovalWorkflow *research.ResearchApprovals
	PatchCurator     *curator.PatchCurator
	WatchIntel       WatchIntel
	NotifyCVEWatch   func(ctx context.Context, engagementID string, matches []WatchMatch) error
	Curator          Curator
	Distiller        Distiller
	KBPacks          *curator.OfflinePackStore
	Phase3Tools      Phase3ToolRuntime
	LabServices      *labservice.Manager
	Services         *services.Manager
	WindowsRunner    *services.WindowsRunner

	// MaxConcurrentNodes bounds concurrent ready-node execution. 0 or 1 uses
	// the serial M3 scheduler.
	MaxConcurrentNodes int
	// Cleanup drains cleanup actions on terminal run paths and cleanup nodes.
	Cleanup *CleanupOrchestrator
	// VerificationRunner executes verification nodes.
	VerificationRunner VerificationRunner
	// Runtimes maps runtime provider names to providers.
	Runtimes map[string]runtime.RuntimeProvider
	// NodeHandlers executes session/vm/experiment/report_render nodes.
	NodeHandlers map[domain.NodeType]NodeHandler
	// Caps enforces caps before tool/model and session/vm node side effects.
	Caps *policy.CapTracker
	// Playbooks compiles and tracks ATT&CK playbook runs.
	Playbooks *playbooks.Service
	// Attack records ATT&CK steps, detection rules and persistence cleanup.
	Attack *attack.Recorder
	// ExperimentKinds is the shared U3/U5 experiment dispatcher.
	ExperimentKinds *ExperimentNodeDispatcher
	// CapTracker is a compatibility alias for Caps.
	CapTracker *policy.CapTracker
	// Approvals is the shared approval workflow service.
	Approvals *approval.Service
	// Vault resolves credential_ref secrets transiently for session bindings
	// and redaction.
	Vault *vault.Service
	// Redactor is the shared session/run redactor.
	Redactor *vault.Redactor
	// M11 neutral egress/notification hooks.
	PartnerEgress      egresspolicy.InternalToolPolicy
	SessionEgress      egresspolicy.SessionPolicy
	NotifyPolicy       notify.DeliveryPolicy
	LocalNotifications notify.LocalNotifier
	PartnerOperations  PartnerOperationStarter
	FlagExemption      *anon.ExemptionRegistry
	BaseRedactor       anon.BaseRedactor
	IPRedactor         *anon.IPRedactor
	// Verify is the canonical findings/evidence verification service.
	Verify *verify.Service
	// LogDir is the directory containing rotating rtd/rtw JSONL system logs.
	LogDir string
	// SessionTTL is the default session lifetime (default 60m).
	SessionTTL time.Duration
	// SessionOpHandlers registers additive session operations for later phases.
	SessionOpHandlers map[string]SessionOpHandler
	// WorkerRoleContexts resolves specialist role capability contexts; nil
	// fails closed for lab_replay and rea_analyst.
	WorkerRoleContexts WorkerRoleContextProvider
	// CampaignService exposes campaign orchestration lookups.
	CampaignService *campaign.Service
	// CoverageService reads campaign coverage/review/convergence state.
	CoverageService *campaign.CoverageService
	// LabService holds lab replay dependencies.
	LabService *LabService
	// LabRuntime is the runtime provider used by lab replay jobs.
	LabRuntime RuntimeProvider
	// CampaignNotifier dispatches campaign triggers.
	CampaignNotifier campaign.Notifier
	// Notifier is the V2 U8 notification channel service used by the
	// notify_finding job handler.
	Notifier *notify.Service
	// Chains is the V2 U8 chain proposal/verification service.
	Chains *verify.ChainService
	// ChainService is a compatibility alias for Chains.
	ChainService *verify.ChainService
	// Sleep optionally overrides retry backoff waits for notification jobs.
	Sleep func(ctx context.Context, d time.Duration) error
	// LabInteractions optionally provides actual lab interaction callbacks.
	LabInteractions LabInteractionSource
	// LabSourceMaxBytes bounds expanded lab source archive bytes.
	LabSourceMaxBytes int64
	// LabSourceMaxEntries bounds lab source archive entry counts.
	LabSourceMaxEntries int
	// CVEResearch runs cve_research jobs.
	CVEResearch CVEResearchRunner
	// CVEVerify runs cve_verify jobs and promotion retries.
	CVEVerify CVEVerifyRunner
	// CVEResearchPrefetch optionally prefetches scheduler batch evidence.
	CVEResearchPrefetch CVEResearchPrefetcher
	// REAAnalyzer is the configured pinned REA adapter for rea_analysis jobs.
	REAAnalyzer REAAnalyzer
	// EvidenceStore captures authorized target proof for V4 jobs.
	EvidenceStore *evidence.Store
	// Evidence is an additive compatibility alias for EvidenceStore.
	Evidence *evidence.Store
	// PlatformLabs supplies a configured V4 platform lab chain handler.
	PlatformLabs *campaign.PlatformChainHandler
	// PlatformRunner executes deterministic V4 platform lab steps.
	PlatformRunner campaign.PlatformStepRunner
	// PlatformCleaner cleans platform lab fixtures after replay/stop.
	PlatformCleaner campaign.PlatformLabCleaner
	// PlatformToolBackend performs server-side target evidence capture for
	// platform_evidence_capture when configured.
	PlatformToolBackend PlatformToolBackend
	// CryptoProof is the V5 impactproof approval/execution service.
	CryptoProof *impactproof.Service
	// CryptoExecutor is the V5 sweep/verifier executor.
	CryptoExecutor *impactproof.Executor
	// CryptoScanner is the V5 key/flag scanner for crypto_proof discover jobs.
	CryptoScanner *cryptoproof.Scanner
	// CryptoKeyProvider optionally supplies ephemeral signing key material for
	// crypto_proof sign jobs.
	CryptoKeyProvider func(ctx context.Context, proof domain.CryptoProofRun, plan impactproof.SweepPlan) (impactproof.KeyMaterial, error)
	// CoverageSink receives verifier-backed crypto impact goal updates.
	CoverageSink impactproof.CoverageSink
	// Metrics receives neutral V5 crypto metric hooks.
	Metrics impactproof.Metrics
	// TriggerSink receives V5 wallet milestone trigger events through the
	// V3 campaign notifier boundary. Nil disables milestone emission.
	TriggerSink impactproof.TriggerSink
	// MilestoneSink optionally supplies a preconfigured milestone sink;
	// when nil TriggerSink is wrapped with Store/Now.
	MilestoneSink *impactproof.MilestoneSink
	// Reports is the U4 report service.
	Reports *report.Service
	// POCs is the U4 PoC package/replay service.
	POCs *poc.Service
	// Retention runs safe U6 retention plan/apply jobs.
	Retention *retention.Service
	// AutoCampaign runs M12 autonomous APT campaign jobs.
	AutoCampaign AutoCampaignRunner
	// M12Stealth runs the fixed-allowlist stealth_action internal tool.
	M12Stealth *stealth.Service
	// M12Profiles resolves the autonomous APT profile for stealth_action.
	M12Profiles stealthtools.M12ProfileResolver
	// VulnResearch runs M12 L5 vulnerability research jobs.
	VulnResearch VulnResearchRunner
	// ExploitGen runs M12 L5 exploit/PoC synthesis and verification jobs.
	ExploitGen ExploitGenRunner

	// IntegrityDataDir and IntegritySealer back the scheduled integrity_check
	// job. When either is unset the job runs the DB-only checks and reports the
	// blob/evidence decryption portions as skipped rather than failing.
	IntegrityDataDir string
	IntegritySealer  *secrets.Sealer

	// toolMetrics aggregates bounded tool-call metrics for ToolMetrics().
	toolMetrics toolMetricsRecorder

	// stateMu serializes run/node durable state transitions (checkpoints,
	// pause/stop/fail/finalize and control mutations) while parallel node
	// goroutines execute. Node execution itself runs outside this lock.
	stateMu sync.Mutex

	// experimentKindMu guards lazy initialization and registration on
	// ExperimentKinds so concurrent RegisterExperimentKind calls are race-free.
	experimentKindMu sync.Mutex

	// HeartbeatInterval and LeaseTTL are optional overrides used by HandleJob
	// when it heartbeats a leased job and by ExecuteRun when it holds a run
	// execution lease. Zero means the 5s/30s defaults.
	HeartbeatInterval time.Duration
	LeaseTTL          time.Duration
	// ControlPollInterval controls how often a running ExecuteRun polls the
	// run row for StopRequested. Zero means the 250ms default.
	ControlPollInterval time.Duration

	// activeMu/activeRuns guard against two goroutines in the same Engine
	// executing the same run concurrently (in addition to the durable store
	// lease which guards across workers/processes).
	activeMu   sync.Mutex
	activeRuns map[string]struct{}

	// activeWatchMu/activeWatches guard against two goroutines in the same
	// Engine executing a CVE watch pass for the same engagement concurrently.
	// watchEnqueueMu serializes the fallback non-atomic enqueue check+insert
	// (the SQLite queue additionally provides an atomic transaction).
	activeWatchMu  sync.Mutex
	activeWatches  map[string]struct{}
	watchEnqueueMu sync.Mutex

	// activeCurateMu/activeCurate guard against two curator executions in the
	// same Engine process; curateEnqueueMu serializes the fallback non-atomic
	// enqueue check+insert (the SQLite queue provides an atomic transaction).
	activeCurateMu  sync.Mutex
	activeCurate    bool
	curateEnqueueMu sync.Mutex

	// kbPackEnqueueMu serializes the fallback non-atomic kb_pack_refresh
	// enqueue check+insert; the SQLite queue provides an atomic transaction.
	kbPackEnqueueMu sync.Mutex

	// distillEnqueueMu serializes the fallback non-atomic cve_distill enqueue
	// check+insert; the SQLite queue provides an atomic transaction.
	distillEnqueueMu sync.Mutex

	// cveAutoEnqueueMu serializes the fallback non-atomic cve_research /
	// cve_verify enqueue check+insert; the SQLite queue provides an atomic
	// transaction.
	cveAutoEnqueueMu sync.Mutex

	// cryptoEnqueueMu serializes the fallback non-atomic crypto_proof enqueue
	// check+insert; the SQLite queue provides an atomic transaction.
	cryptoEnqueueMu sync.Mutex

	// retentionEnqueueMu serializes the fallback non-atomic retention enqueue
	// check+insert; the SQLite queue provides an atomic transaction.
	retentionEnqueueMu sync.Mutex

	// integrityEnqueueMu serializes the fallback non-atomic integrity enqueue.
	integrityEnqueueMu sync.Mutex
}

// New constructs an Engine with production clock/worker defaults.
func New(cfg Config) *Engine {
	_ = EnsureInternalToolsRegistered()
	e := &Engine{
		Store:               cfg.Store,
		Queue:               cfg.Queue,
		Agents:              cfg.Agents,
		Tools:               cfg.Tools,
		Router:              cfg.Router,
		Now:                 cfg.Now,
		WorkerID:            cfg.WorkerID,
		Artifacts:           cfg.Artifacts,
		InternalTools:       cfg.InternalTools,
		KBTools:             cfg.KBTools,
		AttackKB:            cfg.AttackKB,
		PayloadLookup:       cfg.PayloadLookup,
		OAST:                cfg.OAST,
		OSINT:               cfg.OSINT,
		ResearchTools:       cfg.ResearchTools,
		ResearchVerifier:    cfg.ResearchVerifier,
		Research:            cfg.Research,
		ApprovalWorkflow:    cfg.ApprovalWorkflow,
		PatchCurator:        cfg.PatchCurator,
		WatchIntel:          cfg.WatchIntel,
		NotifyCVEWatch:      cfg.NotifyCVEWatch,
		Curator:             cfg.Curator,
		Distiller:           cfg.Distiller,
		KBPacks:             cfg.KBPacks,
		Phase3Tools:         cfg.Phase3Tools,
		LabServices:         cfg.LabServices,
		Services:            cfg.Services,
		WindowsRunner:       cfg.WindowsRunner,
		MaxConcurrentNodes:  cfg.MaxConcurrentNodes,
		Cleanup:             cfg.Cleanup,
		VerificationRunner:  cfg.VerificationRunner,
		Runtimes:            cfg.Runtimes,
		NodeHandlers:        cfg.NodeHandlers,
		Caps:                cfg.Caps,
		Playbooks:           cfg.Playbooks,
		Attack:              cfg.Attack,
		ExperimentKinds:     cfg.ExperimentKinds,
		Approvals:           cfg.Approvals,
		Vault:               cfg.Vault,
		Redactor:            cfg.Redactor,
		PartnerEgress:       cfg.PartnerEgress,
		SessionEgress:       cfg.SessionEgress,
		NotifyPolicy:        cfg.NotifyPolicy,
		LocalNotifications:  cfg.LocalNotifications,
		Verify:              cfg.Verify,
		LogDir:              cfg.LogDir,
		SessionTTL:          cfg.SessionTTL,
		SessionOpHandlers:   cfg.SessionOpHandlers,
		WorkerRoleContexts:  cfg.WorkerRoleContexts,
		CampaignService:     cfg.CampaignService,
		CoverageService:     cfg.CoverageService,
		LabService:          cfg.LabService,
		LabRuntime:          cfg.LabRuntime,
		CampaignNotifier:    cfg.CampaignNotifier,
		Notifier:            cfg.Notifier,
		Chains:              cfg.Chains,
		ChainService:        cfg.ChainService,
		Sleep:               cfg.Sleep,
		LabInteractions:     cfg.LabInteractions,
		LabSourceMaxBytes:   cfg.LabSourceMaxBytes,
		LabSourceMaxEntries: cfg.LabSourceMaxEntries,
		CVEResearch:         cfg.CVEResearch,
		CVEVerify:           cfg.CVEVerify,
		CVEResearchPrefetch: cfg.CVEResearchPrefetch,
		REAAnalyzer:         cfg.REAAnalyzer,
		EvidenceStore:       cfg.EvidenceStore,
		Evidence:            cfg.Evidence,
		PlatformLabs:        cfg.PlatformLabs,
		PlatformRunner:      cfg.PlatformRunner,
		PlatformCleaner:     cfg.PlatformCleaner,
		PlatformToolBackend: cfg.PlatformToolBackend,
		CryptoProof:         cfg.CryptoProof,
		CryptoExecutor:      cfg.CryptoExecutor,
		CryptoScanner:       cfg.CryptoScanner,
		CryptoKeyProvider:   cfg.CryptoKeyProvider,
		CoverageSink:        cfg.CoverageSink,
		Metrics:             cfg.Metrics,
		TriggerSink:         cfg.TriggerSink,
		MilestoneSink:       cfg.MilestoneSink,
		Reports:             cfg.Reports,
		POCs:                cfg.POCs,
		Retention:           cfg.Retention,
		AutoCampaign:        cfg.AutoCampaign,
		M12Stealth:          cfg.M12Stealth,
		M12Profiles:         cfg.M12Profiles,
		VulnResearch:        cfg.VulnResearch,
		ExploitGen:          cfg.ExploitGen,
	}
	if e.Metrics == nil {
		e.Metrics = impactproof.NopMetrics{}
	}
	if e.Caps == nil {
		e.Caps = cfg.CapTracker
	}
	if e.CapTracker == nil {
		e.CapTracker = e.Caps
	}
	if e.ApprovalWorkflow == nil && e.Research != nil {
		e.ApprovalWorkflow = e.Research.Approvals
	}
	if e.ResearchVerifier == nil && e.Research != nil {
		e.ResearchVerifier = e.Research.Verify
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.WorkerID == "" {
		e.WorkerID = "worker"
	}
	// Register the additive U5 research experiment node kinds when research
	// services are configured; existing/dispatcher-registered kinds (U3 atomic,
	// chain_analysis, test fakes) are never clobbered.
	if e.Research != nil {
		_ = e.registerResearchExperimentNodes()
	}
	if e.Cleanup != nil && e.Research != nil {
		_ = e.Cleanup.RegisterResearchCleanup(e.Research)
	}
	return e
}

func (e *Engine) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) heartbeatInterval() time.Duration {
	if e != nil && e.HeartbeatInterval > 0 {
		return e.HeartbeatInterval
	}
	return defaultHeartbeatInterval
}

func (e *Engine) leaseTTL() time.Duration {
	if e != nil && e.LeaseTTL > 0 {
		return e.LeaseTTL
	}
	return defaultLeaseTTL
}

func (e *Engine) controlPollInterval() time.Duration {
	if e != nil && e.ControlPollInterval > 0 {
		return e.ControlPollInterval
	}
	return defaultControlPoll
}

// detachedContext returns a context that ignores parent cancellation so
// durable state transitions (stop/failure finalization, lease release) can
// still be persisted during shutdown.
func detachedContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), 10*time.Second)
}

func (e *Engine) newNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic(fmt.Sprintf("engine: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(buf[:])
}

// appendEvent JSON-encodes payload (never secrets) and appends a hash-chained
// event at the current engine time.
func (e *Engine) appendEvent(ctx context.Context, runID *string, nodeID, kind, actorType, actorID string, payload any) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	payloadJSON := "{}"
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("engine: encode %s event payload: %w", kind, err)
		}
		payloadJSON = string(b)
	}
	_, err := e.Store.AppendEvent(ctx, domain.Event{
		RunID:       runID,
		Ts:          e.now(),
		Kind:        kind,
		ActorType:   actorType,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: payloadJSON,
	})
	if err != nil {
		return fmt.Errorf("engine: append %s event: %w", kind, err)
	}
	return nil
}

// saveCheckpoint persists a small durable checkpoint capturing the run phase,
// node status counts and usage totals, then updates the run's CheckpointID.
// Durable run-state mutations are serialized by stateMu for parallel workers.
func (e *Engine) saveCheckpoint(ctx context.Context, run *domain.Run, phase string, extra map[string]any) error {
	if e != nil {
		e.stateMu.Lock()
		defer e.stateMu.Unlock()
	}
	return e.saveCheckpointLocked(ctx, run, phase, extra)
}

// saveCheckpointLocked is saveCheckpoint with the caller holding stateMu.
func (e *Engine) saveCheckpointLocked(ctx context.Context, run *domain.Run, phase string, extra map[string]any) error {
	if run == nil {
		return errors.New("engine: run is nil")
	}
	checkpoints, err := e.Store.ListCheckpointsByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: list checkpoints: %w", err)
	}
	nextSeq := 1
	for _, cp := range checkpoints {
		if cp.Seq >= nextSeq {
			nextSeq = cp.Seq + 1
		}
	}
	counts := map[string]int{}
	nodeTotal := 0
	if nodes, err := e.Store.ListNodesByRun(ctx, run.ID); err != nil {
		return fmt.Errorf("engine: list nodes for checkpoint: %w", err)
	} else {
		nodeTotal = len(nodes)
		for _, n := range nodes {
			counts[string(n.Status)]++
		}
	}
	usedTokens, err := e.Store.SumUsageTokensByRun(ctx, run.ID)
	if err != nil {
		return fmt.Errorf("engine: sum usage for checkpoint: %w", err)
	}
	state := map[string]any{
		"phase":        phase,
		"run_id":       run.ID,
		"status":       string(run.Status),
		"node_count":   nodeTotal,
		"node_counts":  counts,
		"nodes":        counts,
		"usage_tokens": usedTokens,
		"used_tokens":  usedTokens,
		"total_tokens": usedTokens,
	}
	for k, v := range extra {
		state[k] = v
	}
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("engine: encode checkpoint state: %w", err)
	}
	cp := domain.Checkpoint{
		ID:        uuid.NewString(),
		RunID:     run.ID,
		Seq:       nextSeq,
		StateJSON: string(stateJSON),
		CreatedAt: e.now(),
	}
	if err := e.Store.SaveCheckpoint(ctx, cp); err != nil {
		return fmt.Errorf("engine: save checkpoint: %w", err)
	}
	run.CheckpointID = cp.ID
	fresh, rerr := e.reloadRun(ctx, run)
	if rerr != nil {
		return fmt.Errorf("engine: reload run: %w", rerr)
	}
	fresh.CheckpointID = cp.ID
	if err := e.Store.UpdateRun(ctx, *fresh); err != nil {
		return fmt.Errorf("engine: update run checkpoint id: %w", err)
	}
	return nil
}

// reloadRun returns the latest stored run row so callers updating the run do
// not clobber concurrent control changes (pause/stop flags, budget updates)
// with a stale in-memory copy.
func (e *Engine) reloadRun(ctx context.Context, run *domain.Run) (*domain.Run, error) {
	if run == nil {
		return nil, errors.New("engine: run is nil")
	}
	if e == nil || e.Store == nil {
		return run, nil
	}
	fresh, err := e.Store.GetRun(ctx, run.ID)
	if errors.Is(err, store.ErrNotFound) {
		return run, nil
	}
	if err != nil {
		return nil, err
	}
	return fresh, nil
}

// resetRunningNodes rewrites any node left in the running status to target
// (used when a run pauses/stops/crashes so stale running nodes are recovered
// from durable state).
func (e *Engine) resetRunningNodes(ctx context.Context, runID string, target domain.NodeStatus) error {
	nodes, err := e.Store.ListNodesByRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("engine: list nodes: %w", err)
	}
	now := e.now()
	for _, n := range nodes {
		if n.Status != domain.NodeRunning {
			continue
		}
		n.Status = target
		n.UpdatedAt = now
		if err := e.Store.UpdateNode(ctx, n); err != nil {
			return fmt.Errorf("engine: reset node %s: %w", n.ID, err)
		}
	}
	if _, err := e.Store.InterruptRunningInvocations(ctx, runID, now); err != nil {
		return fmt.Errorf("engine: interrupt running tool invocations: %w", err)
	}
	return nil
}

// defaultPolicy returns the default risk-based engagement policy used when an
// engagement has no persisted policy row.
func defaultPolicy(engagementID string) domain.EngagementPolicy {
	return domain.EngagementPolicy{
		EngagementID:          engagementID,
		ApprovalMode:          domain.ApprovalModeRiskBased,
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{},
	}
}

func (e *Engine) loadPolicy(ctx context.Context, engagementID string) (domain.EngagementPolicy, error) {
	p, err := e.Store.GetEngagementPolicy(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		return defaultPolicy(engagementID), nil
	}
	if err != nil {
		return domain.EngagementPolicy{}, fmt.Errorf("engine: load engagement policy: %w", err)
	}
	return *p, nil
}

// engagementSummary is the safe engagement description embedded in prompts.
type engagementSummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Client       string `json:"client"`
	ContractRef  string `json:"contract_ref"`
	AuthorizedBy string `json:"authorized_by"`
	Status       string `json:"status"`
	ValidFrom    string `json:"valid_from"`
	ValidTo      string `json:"valid_to"`
	Notes        string `json:"notes,omitempty"`
}

func summarizeEngagement(eng domain.Engagement) engagementSummary {
	from := ""
	to := ""
	if !eng.ValidFrom.IsZero() {
		from = eng.ValidFrom.UTC().Format(time.RFC3339)
	}
	if !eng.ValidTo.IsZero() {
		to = eng.ValidTo.UTC().Format(time.RFC3339)
	}
	return engagementSummary{
		ID:           eng.ID,
		Name:         eng.Name,
		Client:       eng.Client,
		ContractRef:  eng.ContractRef,
		AuthorizedBy: eng.AuthorizedBy,
		Status:       string(eng.Status),
		ValidFrom:    from,
		ValidTo:      to,
		Notes:        eng.Notes,
	}
}

func marshalEngagementSummary(eng domain.Engagement) (string, error) {
	b, err := json.Marshal(summarizeEngagement(eng))
	if err != nil {
		return "", fmt.Errorf("engine: encode engagement summary: %w", err)
	}
	return string(b), nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func isTerminalRun(status domain.RunStatus) bool {
	switch status {
	case domain.RunCompleted, domain.RunStopped, domain.RunFailed:
		return true
	}
	return false
}

func isTerminalNode(status domain.NodeStatus) bool {
	switch status {
	case domain.NodeDone, domain.NodeSkipped, domain.NodeCancelled, domain.NodeFailed:
		return true
	}
	return false
}

// guardedGateway wraps an agents.Gateway and checks run control (stop/pause)
// and token budget before every model call. This provides the "before LLM
// call" boundary without the agents package needing engine awareness.
type guardedGateway struct {
	engine *Engine
	runID  string
	nodeID string
	base   agents.Gateway
}

// fallbackRouter is the optional capability a Router implements to list
// alternate active provider profiles for failover. StoreRouter implements it;
// a Router that does not (e.g. a test stub) simply gets no failover.
type fallbackRouter interface {
	FallbackRoutes(ctx context.Context, run domain.Run, role, excludeProfileID string) ([]RouteResult, error)
}

func (g *guardedGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	if g == nil || g.base == nil {
		return gateway.CallResult{}, errors.New("engine: agent gateway is not configured")
	}
	if g.engine != nil && g.runID != "" {
		if err := g.engine.guardBoundary(ctx, g.runID, g.nodeID); err != nil {
			return gateway.CallResult{}, err
		}
	}
	res, err := g.base.Call(ctx, req)
	if g.shouldFailover(ctx, req, res, err) {
		if fres, ok := g.tryFailover(ctx, req); ok {
			res, err = fres, nil
		}
	}
	if err != nil {
		return res, err
	}
	if g.engine != nil && g.runID != "" {
		if cerr := g.engine.recordModelUsageCap(ctx, g.runID, g.nodeID, res); cerr != nil {
			return res, cerr
		}
	}
	return res, nil
}

// shouldFailover reports whether a primary provider call warrants retrying on a
// different provider: a provider/network error the gateway already exhausted
// its same-provider retries on, or a successful call whose body is not valid
// JSON when the caller declared ExpectJSON (a common flaky-model failure).
// Context cancellation and run-control errors never trigger failover.
func (g *guardedGateway) shouldFailover(ctx context.Context, req gateway.CallRequest, res gateway.CallResult, err error) bool {
	if g.engine == nil || g.runID == "" {
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		return true
	}
	return req.ExpectJSON && !agents.LooksLikeJSON(res.Text)
}

// tryFailover retries req on each alternate active provider profile in turn,
// returning the first result that succeeds (and is valid JSON when expected).
// ponytail: live deltas already streamed from the failed primary are not
// retracted; a failover re-streams from the fallback. Acceptable on this rare
// path; dedupe only if a client complains.
func (g *guardedGateway) tryFailover(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, bool) {
	fr, ok := g.engine.Router.(fallbackRouter)
	if !ok {
		return gateway.CallResult{}, false
	}
	run, err := g.engine.Store.GetRun(ctx, g.runID)
	if err != nil || run == nil {
		return gateway.CallResult{}, false
	}
	routes, err := fr.FallbackRoutes(ctx, *run, req.AgentRole, req.Profile.ID)
	if err != nil || len(routes) == 0 {
		return gateway.CallResult{}, false
	}
	for _, rt := range routes {
		if ctx.Err() != nil {
			return gateway.CallResult{}, false
		}
		next := req
		next.Profile = rt.Profile
		next.Creds = rt.Creds
		next.Req.Model = rt.Model
		res, err := g.base.Call(ctx, next)
		if err != nil {
			continue
		}
		if next.ExpectJSON && !agents.LooksLikeJSON(res.Text) {
			continue
		}
		return res, true
	}
	return gateway.CallResult{}, false
}

// agentSet returns a shallow copy of the configured agents.Set whose gateway
// is wrapped with the run boundary guard. The copy shares Store/Now/Nonce.
// An optional nodeID attributes cap/approval events to the executing node.
func (e *Engine) agentSet(run *domain.Run, nodeID ...string) *agents.Set {
	if e.Agents == nil {
		return nil
	}
	cp := *e.Agents
	if e.Now != nil {
		cp.Now = e.Now
	}
	if e.Agents.Gateway == nil {
		return &cp
	}
	runID := ""
	if run != nil {
		runID = run.ID
	}
	nid := ""
	if len(nodeID) > 0 {
		nid = nodeID[0]
	}
	cp.Gateway = &guardedGateway{engine: e, runID: runID, nodeID: nid, base: e.Agents.Gateway}
	return &cp
}

// guardBoundary checks stop/pause requests and the token budget for runID.
// It returns nil when execution may continue, or a sentinel (errStopped,
// errPaused, possibly wrapping budget context) after persisting the state
// transition. Inside a parallel node goroutine the run-level transition is
// deferred to the scheduler (after sibling cancellation/drain) and returned as
// a typed pause/stop signal instead of being applied here.
func (e *Engine) guardBoundary(ctx context.Context, runID string, nodeID ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	switch run.Status {
	case domain.RunStopped:
		return errStopped
	case domain.RunCompleted:
		return fmt.Errorf("%w: run is already completed", errStopped)
	case domain.RunFailed:
		return fmt.Errorf("engine: run %s has failed", runID)
	}
	parallel := isParallelNodeContext(ctx)
	if run.StopRequested {
		if parallel {
			return errStopped
		}
		if run.Status != domain.RunStopped {
			if err := e.markStopped(ctx, run); err != nil {
				return err
			}
		}
		return errStopped
	}
	if run.PauseRequested {
		if parallel {
			return &parallelPauseSignal{reason: "pause_requested"}
		}
		if run.Status != domain.RunPaused {
			if err := e.markPaused(ctx, run, "pause_requested"); err != nil {
				return err
			}
		}
		return errPaused
	}
	if run.Status == domain.RunPaused {
		return errPaused
	}
	used, err := e.Store.SumUsageTokensByRun(ctx, run.ID)
	if err != nil {
		return err
	}
	budget := effectiveRunBudget(run)
	if budget > 0 && used >= int64(budget) {
		if parallel {
			return &parallelPauseSignal{budget: true, usedTokens: used}
		}
		if err := e.markBudgetExceeded(ctx, run, used); err != nil {
			return err
		}
		return fmt.Errorf("%w: budget exceeded", errPaused)
	}
	nid := ""
	if len(nodeID) > 0 {
		nid = nodeID[0]
	}
	if err := e.checkStallBoundary(ctx, run, parallel); err != nil {
		return err
	}
	return e.checkRunCapsBoundary(ctx, run, nid)
}

// checkStallBoundary is the loop watchdog: it pauses a run that keeps probing
// without finding anything new (a honeypot or a dead lead), bounding a run now
// that there is no default token ceiling. parallel reports whether the caller
// is a parallel node goroutine, which defers the pause to the scheduler after
// siblings drain. Pausing (not failing) keeps the findings found so far.
func (e *Engine) checkStallBoundary(ctx context.Context, run *domain.Run, parallel bool) error {
	if e == nil || run == nil || e.Store == nil || stallNoProgressToolCalls <= 0 {
		return nil
	}
	threshold := stallNoProgressToolCalls
	// A declared lab engagement gets the lab threshold regardless of the
	// auto-approve flag: lab recon is probe-heavy before the first finding and
	// the production threshold paused a live Juice Shop run at 68 tool calls
	// with approvals still manual.
	if eng, eerr := e.Store.GetEngagement(ctx, run.EngagementID); eerr == nil && eng.Environment.Effective() == domain.EnvironmentLab {
		threshold = stallNoProgressToolCallsLab
	} else if pol, perr := e.loadPolicy(ctx, run.EngagementID); perr == nil && pol.AutoApproveHTTPFetch {
		threshold = stallNoProgressToolCallsLab
	}
	findings, err := e.Store.ListFindingsByRun(ctx, run.ID)
	if err != nil {
		return err
	}
	// Progress = any finding activity: a new candidate (CreatedAt) OR an update
	// to an existing one (UpdatedAt) — verifying a candidate into a verified
	// finding bumps UpdatedAt, not CreatedAt, so counting only CreatedAt would
	// treat the whole verification phase as "no progress" and pause mid-verify.
	var since time.Time
	for _, f := range findings {
		if f.CreatedAt.After(since) {
			since = f.CreatedAt
		}
		if f.UpdatedAt.After(since) {
			since = f.UpdatedAt
		}
	}
	// An operator resume starts a fresh no-progress window. Without this the
	// watchdog re-fires on the very next tool call using the pre-pause history,
	// so a paused run could never make progress again.
	if resumes, rerr := e.Store.ListEventsFiltered(ctx, store.EventFilter{
		RunID: run.ID, Kind: "run_resume_requested", Limit: 200,
	}); rerr == nil {
		for _, ev := range resumes {
			if ev.Ts.After(since) {
				since = ev.Ts
			}
		}
	}
	// ponytail: loads all invocations each boundary check; runs are iteration-
	// bounded so the list stays small. Swap for a COUNT(...) query if it matters.
	invs, err := e.Store.ListToolInvocationsByRun(ctx, run.ID)
	if err != nil {
		return err
	}
	noProgress := 0
	for _, inv := range invs {
		if (inv.Status == domain.InvocationDone || inv.Status == domain.InvocationFailed) &&
			inv.CreatedAt.After(since) {
			noProgress++
		}
	}
	if noProgress < threshold {
		return nil
	}
	// A pause here strands any live work the scheduler would otherwise
	// run next: a ready or running node the agent already built, or a
	// waiting_approval node whose approval was decided but never consumed.
	// Resume is a no-op in that shape (scheduler.go:320-351), so pausing
	// here wedges the run until an operator restarts it. Keep the guard
	// against honeypot loops, but only fire when the run really has no
	// live work left — the probe-only tail of an otherwise-idle run.
	if nodes, nerr := e.Store.ListNodesByRun(ctx, run.ID); nerr == nil {
		for _, n := range nodes {
			switch n.Status {
			case domain.NodeReady, domain.NodeRunning:
				return nil
			case domain.NodeWaitingApproval:
				if hasDecidedApproval(ctx, e.Store, n) {
					return nil
				}
			}
		}
	}
	if parallel {
		return &parallelPauseSignal{reason: "no_progress_watchdog"}
	}
	if err := e.markPaused(ctx, run, "no_progress_watchdog"); err != nil {
		return err
	}
	return fmt.Errorf("%w: no_progress_watchdog", errPaused)
}

// hasDecidedApproval reports whether a waiting_approval node points at an
// approval the owner (or an auto-approval) has already decided and that
// the worker has not yet consumed. When true the scheduler can drive the
// node forward on its next pass; pausing the run here would strand it.
// Falls safely to false on any load error so the watchdog can still bound
// a genuinely idle run.
func hasDecidedApproval(ctx context.Context, st nodeApprovalStore, n domain.Node) bool {
	if st == nil {
		return false
	}
	var state struct {
		Phase      string `json:"phase"`
		ApprovalID string `json:"approval_id"`
	}
	if err := json.Unmarshal([]byte(n.OutputJSON), &state); err != nil {
		return false
	}
	if state.ApprovalID == "" {
		return false
	}
	appr, err := st.GetApproval(ctx, state.ApprovalID)
	if err != nil || appr == nil {
		return false
	}
	return appr.Status != domain.ApprovalPending && appr.ConsumedAt.IsZero()
}

// nodeApprovalStore is the subset of *store.Store that hasDecidedApproval
// needs; declared here so the watchdog stays unit-testable against a fake
// store without pulling the whole store package surface into the guard.
type nodeApprovalStore interface {
	GetApproval(ctx context.Context, id string) (*domain.Approval, error)
}

// effectiveApprovals returns the shared approval service used by the engine.
// A nil configured service defaults to the durable store + engine clock so
// legacy callers/tests keep working; an explicitly configured service with a
// nil Store fails closed inside approval.Service.
func (e *Engine) effectiveApprovals() *approval.Service {
	if e == nil {
		return nil
	}
	if e.Approvals == nil {
		if e.Store == nil {
			return nil
		}
		return &approval.Service{Store: e.Store, Now: e.now}
	}
	if e.Approvals.Store == nil || e.Approvals.Now != nil {
		return e.Approvals
	}
	cp := *e.Approvals
	cp.Now = e.now
	return &cp
}

// handleCapExceeded emits a structured cap_reached event and pauses the run
// (or defers the pause as a parallel control signal) without executing the
// guarded side effect. The returned error wraps errPaused.
func (e *Engine) handleCapExceeded(ctx context.Context, run *domain.Run, nodeID string, capErr *policy.CapExceededError) error {
	if capErr == nil {
		capErr = &policy.CapExceededError{}
	}
	metric := capErr.Metric
	limit := capErr.Limit
	value := capErr.Value
	payload := map[string]any{
		"engagement_id": run.EngagementID,
		"run_id":        run.ID,
		"node_id":       nodeID,
		"metric":        metric,
		"limit":         limit,
		"value":         value,
	}
	if err := e.appendEvent(ctx, &run.ID, nodeID, "cap_reached", domain.EventActorSystem, "", payload); err != nil {
		return fmt.Errorf("engine: append cap_reached event: %w", err)
	}
	if isParallelNodeContext(ctx) {
		return &parallelPauseSignal{reason: "cap_reached"}
	}
	if err := e.markPaused(ctx, run, "cap_reached"); err != nil {
		return err
	}
	return errPaused
}

// handleCapCounterError records any non-cap-exceeded tracker/store failure and
// returns a clear fail-closed error (no guarded side effect may run).
func (e *Engine) handleCapCounterError(ctx context.Context, run *domain.Run, nodeID, metric string, cause error) error {
	if cause == nil {
		cause = errors.New("cap check failed")
	}
	safe := sanitizeCleanupText(cause.Error())
	if metric == "" {
		metric = "cap_check"
	}
	_ = e.appendEvent(ctx, &run.ID, nodeID, "cap_counter_error", domain.EventActorSystem, "", map[string]any{
		"engagement_id": run.EngagementID,
		"run_id":        run.ID,
		"node_id":       nodeID,
		"metric":        metric,
		"error":         safe,
	})
	return fmt.Errorf("engine: cap check failed for %s: %s", metric, safe)
}

// checkRunCapsBoundary enforces time_box_minutes and max_tokens at a run
// boundary (tool/model/tool-handler entry). Caps nil is legacy opt-in disabled;
// a configured tracker with a nil Store is skipped here so the metric-specific
// IncrementAndCheck path (actions/sessions/vms) emits its own fail-closed
// counter error.
func (e *Engine) checkRunCapsBoundary(ctx context.Context, run *domain.Run, nodeID string) error {
	if e == nil || run == nil {
		return nil
	}
	tracker := e.effectiveCapTracker()
	if tracker == nil || tracker.Store == nil {
		return nil
	}
	caps, err := tracker.EffectiveCaps(ctx, run.EngagementID)
	if err != nil {
		return e.handleCapCounterError(ctx, run, nodeID, "caps", err)
	}
	if caps.TimeBoxMinutes > 0 {
		start := run.StartedAt
		if start.IsZero() {
			start = run.CreatedAt
		}
		if !start.IsZero() {
			elapsed := e.now().Sub(start)
			if elapsed < 0 {
				elapsed = 0
			}
			elapsedMinutes := int((elapsed + time.Minute - 1) / time.Minute)
			if elapsed >= time.Duration(caps.TimeBoxMinutes)*time.Minute {
				if elapsedMinutes < 1 {
					elapsedMinutes = 1
				}
				return e.handleCapExceeded(ctx, run, nodeID, &policy.CapExceededError{
					Metric: domain.CapMetricTimeBox,
					Limit:  caps.TimeBoxMinutes,
					Value:  elapsedMinutes,
				})
			}
		}
	}
	if caps.MaxTokens > 0 {
		used, uerr := e.Store.SumUsageTokensByRun(ctx, run.ID)
		if uerr != nil {
			return e.handleCapCounterError(ctx, run, nodeID, domain.CapMetricTokens, fmt.Errorf("sum run usage: %w", uerr))
		}
		counter, cerr := tracker.Store.GetCapCounter(ctx, run.EngagementID, run.ID, domain.CapMetricTokens)
		if cerr != nil {
			return e.handleCapCounterError(ctx, run, nodeID, domain.CapMetricTokens, cerr)
		}
		value := counter
		if used > int64(value) {
			value = int(used)
		}
		if value >= caps.MaxTokens {
			return e.handleCapExceeded(ctx, run, nodeID, &policy.CapExceededError{
				Metric: domain.CapMetricTokens,
				Limit:  caps.MaxTokens,
				Value:  value,
			})
		}
	}
	return e.checkPerRoleTokenCap(ctx, run, nodeID)
}

// checkPerRoleTokenCap enforces the engagement's per_role_budget_tokens cap
// by summing usage_records.total_tokens for each agent_role of runID. Zero or
// missing policy disables the guard (backwards compatible). The first role
// whose usage reaches the cap pauses the run with reason
// role_cap_reached:<role> and the payload names the role and current value.
func (e *Engine) checkPerRoleTokenCap(ctx context.Context, run *domain.Run, nodeID string) error {
	if e == nil || run == nil || e.Store == nil {
		return nil
	}
	pol, err := e.Store.GetEngagementPolicy(ctx, run.EngagementID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return e.handleCapCounterError(ctx, run, nodeID, "per_role_tokens", fmt.Errorf("load policy: %w", err))
	}
	cap := pol.PerRoleBudgetTokens
	if cap <= 0 {
		return nil
	}
	byRole, err := e.Store.SumUsageTokensByRunGroupedByRole(ctx, run.ID)
	if err != nil {
		return e.handleCapCounterError(ctx, run, nodeID, "per_role_tokens", fmt.Errorf("sum run usage by role: %w", err))
	}
	// Deterministic role ordering so a run that exceeds two roles at once
	// always reports the same first offender.
	roles := make([]string, 0, len(byRole))
	for role, used := range byRole {
		if role == "" || used < int64(cap) {
			continue
		}
		roles = append(roles, role)
	}
	sort.Strings(roles)
	if len(roles) == 0 {
		return nil
	}
	role := roles[0]
	used := byRole[role]
	payload := map[string]any{
		"engagement_id": run.EngagementID,
		"run_id":        run.ID,
		"node_id":       nodeID,
		"metric":        "per_role_tokens",
		"role":          role,
		"limit":         cap,
		"value":         used,
	}
	reason := "role_cap_reached:" + role
	if err := e.appendEvent(ctx, &run.ID, nodeID, "role_cap_reached", domain.EventActorSystem, "", payload); err != nil {
		return fmt.Errorf("engine: append role_cap_reached event: %w", err)
	}
	if isParallelNodeContext(ctx) {
		return &parallelPauseSignal{reason: reason}
	}
	if err := e.markPaused(ctx, run, reason); err != nil {
		return err
	}
	return errPaused
}

// checkToolCaps increments the run's actions counter before each tool attempt
// and re-checks time/token caps at the tool boundary. Any non-exceeded tracker
// error fails closed.
func (e *Engine) checkToolCaps(ctx context.Context, run *domain.Run, nodeID string) error {
	if e == nil || run == nil {
		return nil
	}
	tracker := e.effectiveCapTracker()
	if tracker == nil {
		return nil
	}
	if err := tracker.IncrementAndCheck(ctx, run.EngagementID, run.ID, domain.CapMetricActions, 1); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			var capErr *policy.CapExceededError
			if !errors.As(err, &capErr) || capErr == nil {
				capErr = &policy.CapExceededError{Metric: domain.CapMetricActions}
			}
			return e.handleCapExceeded(ctx, run, nodeID, capErr)
		}
		return e.handleCapCounterError(ctx, run, nodeID, domain.CapMetricActions, err)
	}
	return e.checkRunCapsBoundary(ctx, run, nodeID)
}

// recordModelUsageCap accounts model tokens into the max_tokens cap counter
// immediately after a provider response and pauses before the next step when
// the increment exceeds the limit. Providers/tests without usage accounting
// report zero tokens and are skipped (no fabricated usage).
func (e *Engine) recordModelUsageCap(ctx context.Context, runID, nodeID string, res gateway.CallResult) error {
	if e == nil || runID == "" {
		return nil
	}
	tracker := e.effectiveCapTracker()
	if tracker == nil {
		return nil
	}
	tokens := res.Usage.TotalTokens
	if tokens <= 0 {
		tokens = res.Usage.InputTokens + res.Usage.OutputTokens
	}
	if tokens <= 0 {
		return nil
	}
	if tracker.Store == nil {
		run, err := e.Store.GetRun(ctx, runID)
		if err != nil {
			return err
		}
		return e.handleCapCounterError(ctx, run, nodeID, domain.CapMetricTokens, errors.New("cap tracker: store is not configured"))
	}
	run, err := e.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if err := tracker.IncrementAndCheck(ctx, run.EngagementID, run.ID, domain.CapMetricTokens, tokens); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			var capErr *policy.CapExceededError
			if !errors.As(err, &capErr) || capErr == nil {
				capErr = &policy.CapExceededError{Metric: domain.CapMetricTokens, Value: tokens}
			}
			return e.handleCapExceeded(ctx, run, nodeID, capErr)
		}
		return e.handleCapCounterError(ctx, run, nodeID, domain.CapMetricTokens, err)
	}
	return nil
}

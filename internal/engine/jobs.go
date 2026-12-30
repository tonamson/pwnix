package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"net/url"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/attackkb"
	"pwnix/internal/domain"
	"pwnix/internal/impact"
	"pwnix/internal/queue"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

// Queue job kinds handled by the engine.
const (
	JobKindRun                 = "run"
	JobKindResume              = "resume"
	JobKindSupervisorTurn      = "supervisor_turn"
	JobKindAssistantTurn       = "assistant_turn"
	JobKindAssistantContinue   = "assistant_continue"
	JobKindReport              = "report"
	JobKindCVEWatch            = "cve_watch"
	JobKindCVECurate           = "cve_curate"
	JobKindCVEDistill          = "cve_distill"
	JobKindKBPackRefresh       = "kb_pack_refresh"
	JobKindLabServiceStart     = "lab_service_start"
	JobKindLabServiceStop      = "lab_service_stop"
	JobKindLabServiceReconcile = "lab_service_reconcile"
	JobKindSessionOp           = "session_op"
	JobKindCampaignLabReplay   = "campaign_lab_replay"
	JobKindREAAnalysis         = "rea_analysis"
	JobKindCampaignReview      = "campaign_review"
	JobKindCryptoProof         = "crypto_proof"
	JobKindNotifyFinding       = "notify_finding"
	JobKindRetention           = "retention"
	JobKindIntegrity           = "integrity_check"
	JobKindCoverageValidate    = "coverage_validate"

	// V2 U5 zero-day research job kinds.
	JobKindResearchSourceIngest     = "research_source_ingest"
	JobKindResearchSourceIndex      = "research_source_index"
	JobKindResearchSourceBuild      = "research_source_build"
	JobKindResearchStaticScan       = "research_static_scan"
	JobKindFuzzCampaign             = "fuzz_campaign"
	JobKindResearchExperimentRun    = "research_experiment_run"
	JobKindResearchReplicaProvision = "research_replica_provision"
	JobKindResearchReplicaStop      = "research_replica_stop"
	JobKindResearchOASTStart        = "research_oast_start"
	JobKindResearchOASTPoll         = "research_oast_poll"
	JobKindResearchOASTStop         = "research_oast_stop"
	JobKindResearchVerify           = "research_verify"
	JobKindResearchCrashMinimize    = "research_crash_minimize"
	JobKindResearchCVECandidate     = "research_cve_candidate"
	JobKindResearchPatchRefresh     = "research_kb_patch_refresh"
)

// ResearchJobKinds returns the complete additive U5 research job kind set.
func ResearchJobKinds() []string {
	return []string{
		JobKindResearchSourceIngest,
		JobKindResearchSourceIndex,
		JobKindResearchSourceBuild,
		JobKindResearchStaticScan,
		JobKindFuzzCampaign,
		JobKindResearchExperimentRun,
		JobKindResearchReplicaProvision,
		JobKindResearchReplicaStop,
		JobKindResearchOASTStart,
		JobKindResearchOASTPoll,
		JobKindResearchOASTStop,
		JobKindResearchVerify,
		JobKindResearchCrashMinimize,
		JobKindResearchCVECandidate,
		JobKindResearchPatchRefresh,
	}
}

// IsResearchJobKind reports whether kind is a U5 research queue job kind.
func IsResearchJobKind(kind string) bool {
	switch kind {
	case JobKindResearchSourceIngest, JobKindResearchSourceIndex, JobKindResearchSourceBuild,
		JobKindResearchStaticScan, JobKindFuzzCampaign, JobKindResearchExperimentRun,
		JobKindResearchReplicaProvision, JobKindResearchReplicaStop,
		JobKindResearchOASTStart, JobKindResearchOASTPoll, JobKindResearchOASTStop,
		JobKindResearchVerify, JobKindResearchCrashMinimize,
		JobKindResearchCVECandidate, JobKindResearchPatchRefresh:
		return true
	}
	return false
}

// LabServiceJobPayload is the payload shared by Phase 3 lab service queue
// jobs (start/stop/reconcile). Fields unused by a job kind are omitted.
type LabServiceJobPayload struct {
	EngagementID string `json:"engagement_id"`
	ServiceID    string `json:"service_id,omitempty"`
	ServiceName  string `json:"service_name,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	ActorID      string `json:"actor_id,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
}

// RunJobPayload is the payload of a "run" job.
type RunJobPayload struct {
	RunID        string `json:"run_id"`
	EngagementID string `json:"engagement_id"`
}

// ResumeJobPayload is the payload of a "resume" job.
type ResumeJobPayload struct {
	RunID string `json:"run_id"`
}

// SupervisorTurnPayload is the payload of a "supervisor_turn" job.
type SupervisorTurnPayload struct {
	ThreadID  string `json:"thread_id"`
	MessageID string `json:"message_id"`
}

// AssistantTurnPayload is the payload of an "assistant_turn" job.
type AssistantTurnPayload struct {
	ThreadID  string `json:"thread_id"`
	MessageID string `json:"message_id"`
}

// AssistantContinuationPayload is the payload of an "assistant_continue" job:
// the automatic follow-up turn enqueued after an operator confirms an action.
type AssistantContinuationPayload struct {
	ThreadID string `json:"thread_id"`
	ActionID string `json:"action_id"`
	Note     string `json:"note"`
}

// ReportJobPayload is the payload of a "report" job.
type ReportJobPayload struct {
	RunID string `json:"run_id"`
}

// CVEWatchJobPayload is the payload of a "cve_watch" job.
type CVEWatchJobPayload struct {
	EngagementID string `json:"engagement_id"`
}

// EnqueueApprovalResume enqueues a resume job for the run linked to approvalID.
func (e *Engine) EnqueueApprovalResume(ctx context.Context, approvalID string) (string, error) {
	if e == nil || e.Store == nil {
		return "", errors.New("engine: store is not configured")
	}
	approval, err := e.Store.GetApproval(ctx, strings.TrimSpace(approvalID))
	if err != nil {
		return "", err
	}
	return e.EnqueueResume(ctx, approval.RunID)
}

// EnqueueResume enqueues a resume job for runID.
func (e *Engine) EnqueueResume(ctx context.Context, runID string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	payload, err := json.Marshal(ResumeJobPayload{RunID: runID})
	if err != nil {
		return "", fmt.Errorf("engine: encode resume job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindResume, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue resume job: %w", err)
	}
	return id, nil
}

// EnqueueReport enqueues a report job for runID.
func (e *Engine) EnqueueReport(ctx context.Context, runID string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	payload, err := json.Marshal(ReportJobPayload{RunID: runID})
	if err != nil {
		return "", fmt.Errorf("engine: encode report job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindReport, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue report job: %w", err)
	}
	return id, nil
}

// EnqueueSupervisorTurn enqueues a supervisor_chat turn for a thread/message.
func (e *Engine) EnqueueSupervisorTurn(ctx context.Context, threadID, messageID string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	payload, err := json.Marshal(SupervisorTurnPayload{ThreadID: threadID, MessageID: messageID})
	if err != nil {
		return "", fmt.Errorf("engine: encode supervisor_turn job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindSupervisorTurn, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue supervisor_turn job: %w", err)
	}
	return id, nil
}

// EnqueueAssistantTurn enqueues a global assistant turn for a thread/message.
func (e *Engine) EnqueueAssistantTurn(ctx context.Context, threadID, messageID string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	threadID = strings.TrimSpace(threadID)
	messageID = strings.TrimSpace(messageID)
	if threadID == "" || messageID == "" {
		return "", errors.New("engine: assistant_turn requires thread_id and message_id")
	}
	if err := validateAssistantTurnID("thread_id", threadID); err != nil {
		return "", err
	}
	if err := validateAssistantTurnID("message_id", messageID); err != nil {
		return "", err
	}
	payload, err := json.Marshal(AssistantTurnPayload{ThreadID: threadID, MessageID: messageID})
	if err != nil {
		return "", fmt.Errorf("engine: encode assistant_turn job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindAssistantTurn, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue assistant_turn job: %w", err)
	}
	return id, nil
}

// EnqueueAssistantContinuation enqueues the automatic follow-up turn that runs
// after an operator confirms an action card, so the assistant keeps working
// without a new operator message.
func (e *Engine) EnqueueAssistantContinuation(ctx context.Context, threadID, actionID, note string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	threadID = strings.TrimSpace(threadID)
	actionID = strings.TrimSpace(actionID)
	note = strings.TrimSpace(note)
	if threadID == "" || actionID == "" || note == "" {
		return "", errors.New("engine: assistant_continue requires thread_id, action_id and note")
	}
	if err := validateAssistantTurnID("thread_id", threadID); err != nil {
		return "", err
	}
	if err := validateAssistantTurnID("action_id", actionID); err != nil {
		return "", err
	}
	payload, err := json.Marshal(AssistantContinuationPayload{ThreadID: threadID, ActionID: actionID, Note: note})
	if err != nil {
		return "", fmt.Errorf("engine: encode assistant_continue job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindAssistantContinue, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue assistant_continue job: %w", err)
	}
	return id, nil
}

// EnqueueLabServiceStart enqueues a Phase 3 lab service start job. The job
// handler calls labservice.Manager.StartService with the approved request.
func (e *Engine) EnqueueLabServiceStart(ctx context.Context, engagementID, serviceName, runID, nodeID, actorID, approvalID string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	serviceName = strings.TrimSpace(serviceName)
	runID = strings.TrimSpace(runID)
	approvalID = strings.TrimSpace(approvalID)
	if engagementID == "" || serviceName == "" || runID == "" || approvalID == "" {
		return "", errors.New("engine: lab service start requires engagement_id, service_name, run_id and approval_id")
	}
	payload, err := json.Marshal(LabServiceJobPayload{
		EngagementID: engagementID,
		ServiceName:  serviceName,
		RunID:        runID,
		NodeID:       strings.TrimSpace(nodeID),
		ActorID:      strings.TrimSpace(actorID),
		ApprovalID:   approvalID,
	})
	if err != nil {
		return "", fmt.Errorf("engine: encode lab_service_start job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindLabServiceStart, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue lab_service_start job: %w", err)
	}
	return id, nil
}

type labServiceStopAtomicEnqueuer interface {
	EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
}

func sameLabServiceStop(engagementID, serviceID string) func([]byte) bool {
	return func(raw []byte) bool {
		var p LabServiceJobPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.TrimSpace(p.EngagementID) == engagementID &&
			strings.TrimSpace(p.ServiceID) == serviceID
	}
}

// EnqueueLabServiceStop enqueues a Phase 3 lab service stop job idempotently:
// when an active (queued or leased) stop job for the same engagement/service
// already exists its ID is returned instead of enqueueing a duplicate.
func (e *Engine) EnqueueLabServiceStop(ctx context.Context, engagementID, serviceID, actorID string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	serviceID = strings.TrimSpace(serviceID)
	if engagementID == "" || serviceID == "" {
		return "", errors.New("engine: lab service stop requires engagement_id and service_id")
	}
	payload, err := json.Marshal(LabServiceJobPayload{
		EngagementID: engagementID,
		ServiceID:    serviceID,
		ActorID:      strings.TrimSpace(actorID),
	})
	if err != nil {
		return "", fmt.Errorf("engine: encode lab_service_stop job payload: %w", err)
	}
	if atomicQ, ok := e.Queue.(labServiceStopAtomicEnqueuer); ok {
		id, _, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindLabServiceStop, payload, e.now(), sameLabServiceStop(engagementID, serviceID))
		if qerr != nil {
			return "", fmt.Errorf("engine: enqueue lab_service_stop job: %w", qerr)
		}
		return id, nil
	}
	id, err := e.Queue.Enqueue(ctx, JobKindLabServiceStop, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue lab_service_stop job: %w", err)
	}
	return id, nil
}

// EnqueueLabServiceReconcile enqueues a Phase 3 lab reconcile job for an
// engagement.
func (e *Engine) EnqueueLabServiceReconcile(ctx context.Context, engagementID, actorID string) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return "", errors.New("engine: lab service reconcile requires engagement_id")
	}
	payload, err := json.Marshal(LabServiceJobPayload{
		EngagementID: engagementID,
		ActorID:      strings.TrimSpace(actorID),
	})
	if err != nil {
		return "", fmt.Errorf("engine: encode lab_service_reconcile job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindLabServiceReconcile, payload, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue lab_service_reconcile job: %w", err)
	}
	return id, nil
}

// HandleJob dispatches one claimed queue job while heartbeating its lease in
// the background. A heartbeat error cancels the job context and is propagated
// to the caller (alongside any dispatch error). The caller (worker loop) is
// responsible for Complete/Fail.
func (e *Engine) HandleJob(ctx context.Context, job queue.Job) error {
	jobCtx, stopHeartbeat := e.startJobHeartbeat(ctx, job)
	dispatchErr := e.dispatchJob(jobCtx, job)
	hbErr := stopHeartbeat()
	if hbErr != nil && dispatchErr != nil {
		return errors.Join(dispatchErr, hbErr)
	}
	if hbErr != nil {
		return hbErr
	}
	return dispatchErr
}

func (e *Engine) dispatchJob(ctx context.Context, job queue.Job) error {
	owner := strings.TrimSpace(job.LeaseOwner)
	if owner == "" {
		owner = e.WorkerID
	}
	switch job.Kind {
	case JobKindRun:
		var p RunJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode run job payload: %w", err)
		}
		if strings.TrimSpace(p.RunID) == "" {
			return errors.New("engine: run job payload missing run_id")
		}
		return e.executeRun(ctx, p.RunID, owner)
	case JobKindResume:
		var p ResumeJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode resume job payload: %w", err)
		}
		if strings.TrimSpace(p.RunID) == "" {
			return errors.New("engine: resume job payload missing run_id")
		}
		return e.executeRun(ctx, p.RunID, owner)
	case JobKindSupervisorTurn:
		var p SupervisorTurnPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode supervisor_turn job payload: %w", err)
		}
		if strings.TrimSpace(p.ThreadID) == "" {
			return errors.New("engine: supervisor_turn job payload missing thread_id")
		}
		return e.ExecuteSupervisorTurn(ctx, p.ThreadID, p.MessageID)
	case JobKindAssistantTurn:
		p, err := decodeAssistantTurnJobPayload(job.Payload)
		if err != nil {
			return err
		}
		return e.ExecuteAssistantTurn(ctx, p.ThreadID, p.MessageID)
	case JobKindAssistantContinue:
		var p AssistantContinuationPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode assistant_continue job payload: %w", err)
		}
		return e.ExecuteAssistantContinuation(ctx, p.ThreadID, p.ActionID, p.Note)
	case JobKindReport:
		var p ReportJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode report job payload: %w", err)
		}
		if strings.TrimSpace(p.RunID) == "" {
			return errors.New("engine: report job payload missing run_id")
		}
		return e.executeRun(ctx, p.RunID, owner)
	case JobKindCVEWatch:
		var p CVEWatchJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode cve_watch job payload: %w", err)
		}
		if strings.TrimSpace(p.EngagementID) == "" {
			return errors.New("engine: cve_watch job payload missing engagement_id")
		}
		return e.ExecuteCVEWatch(ctx, p.EngagementID)
	case JobKindCVECurate:
		p, err := decodeCVECurateJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode cve_curate job payload: %w", err)
		}
		return e.executeCVECurate(ctx, p)
	case JobKindCVEDistill:
		p, err := decodeCVEDistillJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode cve_distill job payload: %w", err)
		}
		return e.executeCVEDistill(ctx, p)
	case JobKindCVEResearch:
		p, err := decodeCVEResearchJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode cve_research job payload: %w", err)
		}
		return e.executeCVEResearch(ctx, p)
	case JobKindCVEVerify:
		p, err := decodeCVEVerifyJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode cve_verify job payload: %w", err)
		}
		return e.executeCVEVerify(ctx, p)
	case JobKindKBPackRefresh:
		p, err := decodeKBPackRefreshJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode kb_pack_refresh job payload: %w", err)
		}
		return e.executeKBPackRefresh(ctx, p)
	case JobKindLabServiceStart:
		var p LabServiceJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode lab_service_start job payload: %w", err)
		}
		return e.handleLabServiceStart(ctx, p)
	case JobKindLabServiceStop:
		var p LabServiceJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode lab_service_stop job payload: %w", err)
		}
		return e.handleLabServiceStop(ctx, p)
	case JobKindLabServiceReconcile:
		var p LabServiceJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode lab_service_reconcile job payload: %w", err)
		}
		return e.handleLabServiceReconcile(ctx, p)
	case JobKindCoverageValidate:
		p, err := decodeCoverageValidateJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode coverage_validate job payload: %w", err)
		}
		_, err = e.ExecuteCoverageValidate(ctx, p)
		return err
	case JobKindExploitGen:
		p, err := decodeExploitGenJobPayload(job.Payload)
		if err != nil {
			return err
		}
		_, err = e.ExecuteExploitGenJob(ctx, p)
		return err
	case JobKindVulnResearch:
		p, err := decodeVulnResearchJobPayload(job.Payload)
		if err != nil {
			return err
		}
		_, err = e.ExecuteVulnResearchJob(ctx, p)
		return err
	case JobKindAutoCampaign:
		p, err := decodeAutoCampaignJobPayload(job.Payload)
		if err != nil {
			return err
		}
		_, err = e.ExecuteAutoCampaignJob(ctx, p)
		return err
	case JobKindSessionOp:
		var p SessionOpPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			return fmt.Errorf("engine: decode session_op job payload: %w", err)
		}
		return e.ExecuteSessionOp(ctx, p)
	case JobKindCampaignLabReplay:
		p, err := decodeLabReplayJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode campaign_lab_replay job payload: %w", err)
		}
		return e.ExecuteLabReplay(ctx, p)
	case JobKindREAAnalysis:
		p, err := decodeREAAnalysisJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode rea_analysis job payload: %w", err)
		}
		return e.handleREAAnalysis(ctx, p)
	case JobKindCampaignReview:
		p, err := decodeCampaignReviewJobPayload(job.Payload)
		if err != nil {
			return err
		}
		return e.executeCampaignReview(ctx, p)
	case JobKindCryptoProof:
		p, err := decodeCryptoProofJobPayload(job.Payload)
		if err != nil {
			return fmt.Errorf("engine: decode crypto_proof job payload: %w", err)
		}
		return e.executeCryptoProofJob(ctx, p)
	case JobKindPOCReplay:
		p, err := decodePOCReplayJobPayload(job.Payload)
		if err != nil {
			return err
		}
		return e.ExecutePOCReplay(ctx, p)
	case JobKindNotifyFinding:
		p, err := decodeNotifyFindingPayload(job.Payload)
		if err != nil {
			return err
		}
		return e.ExecuteNotifyFinding(ctx, p)
	case JobKindRetention:
		p, err := decodeRetentionJobPayload(job.Payload)
		if err != nil {
			return err
		}
		return e.executeRetentionJob(ctx, p)
	case JobKindIntegrity:
		return e.executeIntegrityJob(ctx, job.Payload)
	default:
		if IsResearchJobKind(job.Kind) {
			return e.dispatchResearchJob(ctx, job.Kind, job.Payload)
		}
		return fmt.Errorf("engine: unknown job kind %q", job.Kind)
	}
}

// startJobHeartbeat starts a background lease heartbeat goroutine for job and
// returns a cancellable job context plus an idempotent stop function that
// cancels/waites for the goroutine and returns the first heartbeat error.
// Heartbeat errors also cancel the returned job context so in-flight work
// stops promptly.
func (e *Engine) startJobHeartbeat(ctx context.Context, job queue.Job) (context.Context, func() error) {
	jobCtx, cancel := context.WithCancel(ctx)
	if e == nil || e.Queue == nil || strings.TrimSpace(job.ID) == "" {
		var once sync.Once
		return jobCtx, func() error {
			once.Do(cancel)
			return nil
		}
	}
	interval := e.heartbeatInterval()
	ttl := e.leaseTTL()
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var stopping atomic.Bool
	var errMu sync.Mutex
	var hbErr error
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-jobCtx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				callCtx, callCancel := context.WithTimeout(jobCtx, interval)
				err := e.Queue.Heartbeat(callCtx, job.ID, job.LeaseOwner, ttl)
				callCancel()
				if err != nil {
					if stopping.Load() {
						return
					}
					errMu.Lock()
					if hbErr == nil {
						hbErr = err
					}
					errMu.Unlock()
					cancel()
					return
				}
			}
		}
	}()
	var once sync.Once
	stop := func() error {
		once.Do(func() {
			stopping.Store(true)
			close(stopCh)
			cancel()
			<-done
		})
		errMu.Lock()
		defer errMu.Unlock()
		return hbErr
	}
	return jobCtx, stop
}

type scopeSummaryRule struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Value string `json:"value"`
	Ports string `json:"ports,omitempty"`
	Note  string `json:"note,omitempty"`
}

func marshalScopeSummary(rules []domain.ScopeRule) (string, error) {
	out := make([]scopeSummaryRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, scopeSummaryRule{
			ID: r.ID, Type: string(r.Type), Value: r.Value, Ports: r.Ports, Note: r.Note,
		})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("engine: encode scope summary: %w", err)
	}
	return string(b), nil
}

type supervisorRunDigest struct {
	RunID  string `json:"run_id"`
	Status string `json:"status"`
	Goal   string `json:"goal"`
}

func (e *Engine) supervisorUntrustedDigest(ctx context.Context, engagementID string) (string, error) {
	runs, err := e.Store.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return "", err
	}
	if len(runs) == 0 {
		return "", nil
	}
	if len(runs) > 20 {
		runs = runs[len(runs)-20:]
	}
	items := make([]supervisorRunDigest, 0, len(runs))
	for _, r := range runs {
		items = append(items, supervisorRunDigest{RunID: r.ID, Status: string(r.Status), Goal: truncateRunes(r.Goal, 300)})
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("engine: encode supervisor digest: %w", err)
	}
	return string(b), nil
}

func supervisorMessageText(contentJSON string) string {
	raw := strings.TrimSpace(contentJSON)
	if raw == "" {
		return ""
	}
	var payload struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err == nil {
		return strings.TrimSpace(payload.Text)
	}
	return raw
}

// ExecuteSupervisorTurn loads the thread/engagement context, runs one
// Supervisor chat turn with internal orchestration tools, persists the
// supervisor reply message and appends a supervisor_reply event.
func (e *Engine) ExecuteSupervisorTurn(ctx context.Context, threadID, messageID string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	threadID = strings.TrimSpace(threadID)
	thread, err := e.Store.GetSupervisorThread(ctx, threadID)
	if err != nil {
		return err
	}
	eng, err := e.Store.GetEngagement(ctx, thread.EngagementID)
	if err != nil {
		return err
	}
	policy, err := e.loadPolicy(ctx, thread.EngagementID)
	if err != nil {
		return err
	}
	messages, err := e.Store.ListSupervisorMessages(ctx, thread.ID, 1000)
	if err != nil {
		return err
	}
	if len(messages) > 50 {
		messages = messages[len(messages)-50:]
	}
	scopeRules, err := e.Store.ListScopeRules(ctx, thread.EngagementID)
	if err != nil {
		return err
	}
	scopeSummary, err := marshalScopeSummary(scopeRules)
	if err != nil {
		return err
	}
	digest, err := e.supervisorUntrustedDigest(ctx, thread.EngagementID)
	if err != nil {
		return err
	}
	campaignSummary, err := e.supervisorCampaignSummary(ctx, thread.EngagementID)
	if err != nil {
		return err
	}
	allowDraft := false
	if strings.TrimSpace(campaignSummary) != "" && eng.Status == domain.EngagementDraft {
		if state, serr := e.Store.GetCampaignState(ctx, thread.EngagementID); serr == nil && state.State == domain.CampaignDraft {
			allowDraft = true
		}
	}
	if e.Agents == nil {
		return errors.New("engine: agents are not configured")
	}
	call := agents.CallContext{
		AgentRole:    agents.RoleSupervisor,
		ThreadSource: domain.TrajectorySourceSupervisor,
		ThreadID:     thread.ID,
		EngagementID: thread.EngagementID,
	}
	if eng.Authorized(e.now()) || allowDraft {
		if e.Router == nil {
			return errors.New("engine: router is not configured")
		}
		route, err := e.Router.Route(ctx, domain.Run{EngagementID: thread.EngagementID, ModelRoutingJSON: "{}"}, agents.RoleSupervisor)
		if err != nil {
			return err
		}
		call.Profile = route.Profile
		call.Creds = route.Creds
		call.Model = route.Model
	}
	streamWriter := newStreamProgressWriter(e.Store, e.now, store.ChatSourceSupervisor, thread.ID, strings.TrimSpace(messageID))
	streamWriter.start(ctx)
	req := agents.SupervisorRequest{
		Call:            call,
		Thread:          *thread,
		Engagement:      *eng,
		Policy:          policy,
		ScopeSummary:    scopeSummary,
		CampaignSummary: campaignSummary,
		AllowDraft:      allowDraft,
		ToolGuidance:    e.roleToolGuidanceFor(ctx, thread.EngagementID, agents.RoleSupervisor),
		Messages:        messages,
		UntrustedDigest: digest,
		Tools:           &supervisorTools{engine: e, threadID: thread.ID, engagementID: thread.EngagementID},
		Nonce:           e.newNonce(),
		Stream:          streamWriter.sink(),
	}
	agentSet := *e.Agents
	if e.Now != nil {
		agentSet.Now = e.Now
	}
	reply, err := agentSet.SupervisorRespond(ctx, req)
	if err != nil {
		lastAt := time.Time{}
		if n := len(messages); n > 0 {
			lastAt = messages[n-1].CreatedAt
		}
		e.appendSupervisorFailureMessage(ctx, thread.ID, lastAt, err)
		streamWriter.finish(store.StreamStatusError, agentTurnFailureText(err), "")
		return err
	}
	content := strings.TrimSpace(reply.ContentJSON)
	if content == "" {
		b, encErr := json.Marshal(map[string]string{"text": reply.Text})
		if encErr != nil {
			return fmt.Errorf("engine: encode supervisor reply: %w", encErr)
		}
		content = string(b)
	}
	replyAt := e.now()
	for _, m := range messages {
		if !m.CreatedAt.IsZero() && !replyAt.After(m.CreatedAt) {
			replyAt = m.CreatedAt.Add(time.Nanosecond)
		}
	}
	replyMessageID := uuid.NewString()
	msg := domain.SupervisorMessage{
		ID:          replyMessageID,
		ThreadID:    thread.ID,
		Role:        domain.SupervisorRoleSupervisor,
		ContentJSON: content,
		CreatedAt:   replyAt,
	}
	if err := e.Store.AppendSupervisorMessage(ctx, msg); err != nil {
		streamWriter.finish(store.StreamStatusError, "", "")
		return fmt.Errorf("engine: append supervisor reply: %w", err)
	}
	streamWriter.finish(store.StreamStatusDone, reply.Text, reply.Reasoning)
	payload := map[string]any{
		"thread_id":        thread.ID,
		"message_id":       messageID,
		"reply_message_id": replyMessageID,
		"text":             truncateRunes(reply.Text, maxEventTextRunes),
		"text_length":      len([]rune(reply.Text)),
		"text_len":         len([]rune(reply.Text)),
		"tool_calls_count": len(reply.ToolCalls),
	}
	if err := e.appendEvent(ctx, nil, "", "supervisor_reply", domain.EventActorSupervisor, thread.ID, payload); err != nil {
		return err
	}
	return nil
}

// supervisorTools implements agents.SupervisorTools against the engine/store.
// All run-scoped operations are restricted to runs belonging to the thread's
// engagement and require that engagement to still be authorized; denied calls
// append a supervisor_tool_denied audit event.
type supervisorTools struct {
	engine       *Engine
	threadID     string
	engagementID string
}

func (t *supervisorTools) recordDenied(ctx context.Context, runID *string, tool, reason string) error {
	return t.engine.appendEvent(ctx, runID, "", "supervisor_tool_denied", domain.EventActorSupervisor, t.threadID, map[string]any{
		"thread_id": t.threadID,
		"tool":      tool,
		"reason":    reason,
	})
}

func (t *supervisorTools) deny(ctx context.Context, runID *string, tool, reason string) error {
	deniedErr := fmt.Errorf("engine: supervisor tool %q denied: %s", tool, reason)
	if err := t.recordDenied(ctx, runID, tool, reason); err != nil {
		return errors.Join(deniedErr, err)
	}
	return deniedErr
}

// authorizeRun loads runID and verifies it belongs to this thread's engagement
// and that the engagement is currently authorized.
func (t *supervisorTools) authorizeRun(ctx context.Context, tool, runID string) (*domain.Run, error) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, fmt.Errorf("engine: supervisor tool %q: run_id is required", tool)
	}
	run, err := t.engine.Store.GetRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	if run.EngagementID != t.engagementID {
		reason := fmt.Sprintf("run %q does not belong to this engagement", run.ID)
		return nil, t.deny(ctx, nil, tool, reason)
	}
	eng, err := t.engine.Store.GetEngagement(ctx, t.engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("engine: supervisor tool %q denied: engagement %q not found", tool, t.engagementID)
		}
		return nil, err
	}
	if !eng.Authorized(t.engine.now()) {
		reason := fmt.Sprintf("engagement %q is not active or authorization is invalid", t.engagementID)
		runPtr := run.ID
		return nil, t.deny(ctx, &runPtr, tool, reason)
	}
	return run, nil
}

func (t *supervisorTools) StartRunPlan(ctx context.Context, engagementID, goal, modelRouting string) (string, error) {
	engagementID = strings.TrimSpace(engagementID)
	if engagementID != t.engagementID {
		return "", t.deny(ctx, nil, agents.ToolStartRunPlan, "engagement_id does not match this thread's engagement")
	}
	state, err := t.engine.Store.GetCampaignState(ctx, engagementID)
	if err == nil {
		return t.startCampaignRunPlan(ctx, engagementID, state)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	// Legacy engagements without campaign state keep the existing behavior.
	eng, err := t.engine.Store.GetEngagement(ctx, t.engagementID)
	if err != nil {
		return "", err
	}
	if !eng.Authorized(t.engine.now()) {
		reason := fmt.Sprintf("engagement %q is not active or authorization is invalid", t.engagementID)
		return "", t.deny(ctx, nil, agents.ToolStartRunPlan, reason)
	}
	run, err := t.engine.StartRun(ctx, engagementID, goal, domain.OriginSupervisor, modelRouting)
	if err != nil {
		return "", err
	}
	return run.ID, nil
}

type runStatusSummary struct {
	ID             string `json:"run_id"`
	EngagementID   string `json:"engagement_id"`
	Goal           string `json:"goal"`
	Origin         string `json:"origin"`
	Status         string `json:"status"`
	PauseRequested bool   `json:"pause_requested"`
	StopRequested  bool   `json:"stop_requested"`
	CheckpointID   string `json:"checkpoint_id,omitempty"`
	BudgetTokens   int    `json:"budget_tokens"`
	Error          string `json:"error,omitempty"`
}

func (t *supervisorTools) GetRunStatus(ctx context.Context, runID string) (string, error) {
	run, err := t.authorizeRun(ctx, agents.ToolGetRunStatus, runID)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(runStatusSummary{
		ID:             run.ID,
		EngagementID:   run.EngagementID,
		Goal:           truncateRunes(run.Goal, 300),
		Origin:         run.Origin,
		Status:         string(run.Status),
		PauseRequested: run.PauseRequested,
		StopRequested:  run.StopRequested,
		CheckpointID:   run.CheckpointID,
		BudgetTokens:   run.BudgetTokens,
		Error:          run.Error,
	})
	if err != nil {
		return "", fmt.Errorf("engine: encode run status: %w", err)
	}
	return string(b), nil
}

type nodeSummary struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	AgentRole string `json:"agent_role"`
	Status    string `json:"status"`
	Title     string `json:"title"`
}

func (t *supervisorTools) GetGraphSummary(ctx context.Context, runID string) (string, error) {
	run, err := t.authorizeRun(ctx, agents.ToolGetGraphSummary, runID)
	if err != nil {
		return "", err
	}
	nodes, err := t.engine.Store.ListNodesByRun(ctx, run.ID)
	if err != nil {
		return "", err
	}
	out := make([]nodeSummary, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, nodeSummary{
			ID:        n.ID,
			Type:      string(n.Type),
			AgentRole: n.AgentRole,
			Status:    string(n.Status),
			Title:     n.Title,
		})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("engine: encode graph summary: %w", err)
	}
	return string(b), nil
}

func (t *supervisorTools) ListCaseItems(ctx context.Context, runID string) ([]domain.CaseItem, error) {
	run, err := t.authorizeRun(ctx, agents.ToolListCaseItems, runID)
	if err != nil {
		return nil, err
	}
	return t.engine.Store.ListCaseItemsByRun(ctx, run.ID)
}

func (t *supervisorTools) RequestReport(ctx context.Context, runID, profile, language string) (agents.ReportSummary, error) {
	run, err := t.authorizeRun(ctx, agents.ToolRequestReport, runID)
	if err != nil {
		return agents.ReportSummary{}, err
	}
	if strings.TrimSpace(profile) == "" {
		profile = string(domain.DefaultReportProfile)
	}
	if strings.TrimSpace(language) == "" {
		language = string(domain.DefaultReportLanguage)
	}
	prof := domain.ReportProfile(strings.TrimSpace(profile))
	if !prof.Valid() {
		return agents.ReportSummary{}, errors.New("engine: request_report invalid profile")
	}
	lang := strings.TrimSpace(language)
	if lang != "en" && lang != "vi" {
		return agents.ReportSummary{}, errors.New("engine: request_report invalid language")
	}
	state, err := t.engine.Store.GetCampaignState(ctx, run.EngagementID)
	if err == nil {
		if err := t.requestCampaignReport(ctx, run, state); err != nil {
			return agents.ReportSummary{}, err
		}
		link := "/reports?engagement_id=" + url.QueryEscape(run.EngagementID) + "&run_id=" + url.QueryEscape(run.ID)
		t.engine.appendEvent(ctx, &run.ID, "", "report_requested", domain.EventActorSupervisor, t.threadID, map[string]any{
			"run_id": run.ID, "report_run_id": "", "profile": string(prof), "language": lang,
		})
		return agents.ReportSummary{
			RunID: run.ID, Profile: string(prof), Language: lang, Link: link, Status: "requested",
		}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return agents.ReportSummary{}, err
	}
	if isTerminalRun(run.Status) {
		return agents.ReportSummary{}, fmt.Errorf("%w: run %s is %s and cannot create a report", store.ErrConflict, run.ID, run.Status)
	}
	if t.engine.Reports == nil {
		return agents.ReportSummary{}, errors.New("engine: report service is not configured")
	}
	res, err := t.engine.Reports.RenderProfileReport(ctx, report.RenderRequest{
		EngagementID: run.EngagementID, RunID: run.ID, Profile: prof, Language: lang,
		RequireNarrative: true, Persist: true,
	})
	if err != nil {
		return agents.ReportSummary{}, err
	}
	if res.ReportRun == nil {
		return agents.ReportSummary{}, errors.New("engine: report service returned no report run")
	}
	t.engine.appendEvent(ctx, &run.ID, "", "report_requested", domain.EventActorSupervisor, t.threadID, map[string]any{
		"run_id": run.ID, "report_run_id": res.ReportRun.ID, "profile": string(prof), "language": lang,
	})
	link := "/reports?engagement_id=" + url.QueryEscape(run.EngagementID) + "&report_run_id=" + url.QueryEscape(res.ReportRun.ID)
	return agents.ReportSummary{
		ReportRunID: res.ReportRun.ID, RunID: run.ID, Profile: string(prof), Language: lang,
		Summary: res.Summary, Link: link, Status: "rendered",
	}, nil
}

func (t *supervisorTools) ProposeRunControl(ctx context.Context, runID, action string) error {
	run, err := t.authorizeRun(ctx, agents.ToolProposeRunControl, runID)
	if err != nil {
		return err
	}
	switch action {
	case "pause", "resume", "stop":
	default:
		return fmt.Errorf("engine: invalid proposed run control action %q", action)
	}
	runIDCopy := run.ID
	return t.engine.appendEvent(ctx, &runIDCopy, "", "run_control_proposed", domain.EventActorSupervisor, t.threadID, map[string]any{
		"run_id":    run.ID,
		"action":    action,
		"thread_id": t.threadID,
	})
}

func (t *supervisorTools) authorizeEngagement(ctx context.Context, tool, engagementID string) (*domain.Engagement, error) {
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, fmt.Errorf("engine: supervisor tool %q: engagement_id is required", tool)
	}
	if engagementID != t.engagementID {
		return nil, t.deny(ctx, nil, tool, "engagement_id does not match this thread's engagement")
	}
	eng, err := t.engine.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	if !eng.Authorized(t.engine.now()) {
		reason := fmt.Sprintf("engagement %q is not active or authorization is invalid", engagementID)
		return nil, t.deny(ctx, nil, tool, reason)
	}
	return eng, nil
}

func (t *supervisorTools) RunPlaybook(ctx context.Context, engagementID, playbook, paramsJSON string) (string, string, error) {
	if _, err := t.authorizeEngagement(ctx, agents.ToolRunPlaybook, engagementID); err != nil {
		return "", "", err
	}
	run, playbookRun, err := t.engine.StartPlaybookRun(ctx, engagementID, playbook, "", paramsJSON, domain.OriginSupervisor)
	if err != nil {
		return "", "", err
	}
	runIDCopy := run.ID
	if err := t.engine.appendEvent(ctx, &runIDCopy, "", "supervisor_run_playbook", domain.EventActorSupervisor, t.threadID, map[string]any{
		"thread_id":       t.threadID,
		"run_id":          run.ID,
		"playbook_run_id": playbookRun.ID,
		"playbook":        playbook,
	}); err != nil {
		return "", "", err
	}
	return run.ID, playbookRun.ID, nil
}

func (t *supervisorTools) GetTopology(ctx context.Context, engagementID string) (domain.Topology, error) {
	if _, err := t.authorizeEngagement(ctx, agents.ToolGetTopology, engagementID); err != nil {
		return domain.Topology{}, err
	}
	topo, err := t.engine.Store.GetTopology(ctx, engagementID)
	if err != nil {
		return domain.Topology{}, err
	}
	return sanitizeSupervisorTopology(topo), nil
}

// sanitizeSupervisorTopology clears free-form attribute JSON (notes may hold
// operator data) while keeping segments/assets/services/edges readable.
func sanitizeSupervisorTopology(topo domain.Topology) domain.Topology {
	out := topo
	out.Segments = make([]domain.Segment, len(topo.Segments))
	for i, seg := range topo.Segments {
		seg.AttributesJSON = "{}"
		out.Segments[i] = seg
	}
	out.Assets = make([]domain.Asset, len(topo.Assets))
	for i, asset := range topo.Assets {
		asset.AttributesJSON = "{}"
		out.Assets[i] = asset
	}
	out.ServicesByAsset = make(map[string][]domain.Service, len(topo.ServicesByAsset))
	for id, services := range topo.ServicesByAsset {
		cp := make([]domain.Service, len(services))
		for i, svc := range services {
			svc.TLSJSON = "{}"
			cp[i] = svc
		}
		out.ServicesByAsset[id] = cp
	}
	out.Edges = append([]domain.AssetEdge(nil), topo.Edges...)
	return out
}

func (t *supervisorTools) ListFindings(ctx context.Context, engagementID, runID string) ([]domain.Finding, error) {
	if _, err := t.authorizeEngagement(ctx, agents.ToolListFindings, engagementID); err != nil {
		return nil, err
	}
	runID = strings.TrimSpace(runID)
	var findings []domain.Finding
	var err error
	if runID != "" {
		run, rerr := t.authorizeRun(ctx, agents.ToolListFindings, runID)
		if rerr != nil {
			return nil, rerr
		}
		findings, err = t.engine.Store.ListFindingsByRun(ctx, run.ID)
	} else {
		findings, err = t.engine.Store.ListFindingsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return nil, err
	}
	out := make([]domain.Finding, 0, len(findings))
	for _, f := range findings {
		out = append(out, domain.Finding{
			ID:                     f.ID,
			EngagementID:           f.EngagementID,
			RunID:                  f.RunID,
			Title:                  truncateRunes(f.Title, 300),
			Severity:               f.Severity,
			VulnClass:              f.VulnClass,
			Status:                 f.Status,
			AttackTechniqueIDsJSON: f.AttackTechniqueIDsJSON,
		})
	}
	return out, nil
}

func (t *supervisorTools) ProposeCleanup(ctx context.Context, engagementID, runID, reason string) error {
	if _, err := t.authorizeEngagement(ctx, agents.ToolProposeCleanup, engagementID); err != nil {
		return err
	}
	run, err := t.authorizeRun(ctx, agents.ToolProposeCleanup, runID)
	if err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 256 {
		return errors.New("engine: propose_cleanup: reason must be 1-256 characters")
	}
	actions, err := t.engine.Store.ListCleanupActionsByRun(ctx, run.ID)
	if err != nil {
		return err
	}
	for _, action := range actions {
		if action.EngagementID != engagementID {
			return t.deny(ctx, &run.ID, agents.ToolProposeCleanup, "cleanup action does not belong to this engagement")
		}
	}
	items, err := t.engine.Store.ListPersistenceItemsByRun(ctx, run.ID)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.EngagementID != engagementID {
			return t.deny(ctx, &run.ID, agents.ToolProposeCleanup, "persistence item does not belong to this engagement")
		}
	}
	runIDCopy := run.ID
	return t.engine.appendEvent(ctx, &runIDCopy, "", "cleanup_proposed", domain.EventActorSupervisor, t.threadID, map[string]any{
		"engagement_id": engagementID,
		"run_id":        run.ID,
		"reason":        truncateRunes(sanitizeCleanupText(reason), 256),
		"thread_id":     t.threadID,
	})
}

type impactConfirmationArgs struct {
	EngagementID string `json:"engagement_id"`
	TargetID     string `json:"target_id"`
	EndpointRef  string `json:"endpoint_ref,omitempty"`
	Action       string `json:"action"`
	Destructive  bool   `json:"destructive"`
	TargetPath   string `json:"target_path,omitempty"`
	PlanHash     string `json:"plan_hash,omitempty"`
}

// RequestImpactConfirmation creates one pending impact_confirmation approval
// request for a destructive assigned-target impact action. It never calls
// Decide or Consume and never executes anything; the operator decides through
// the existing approvals API.
func (t *supervisorTools) RequestImpactConfirmation(ctx context.Context, engagementID string, args json.RawMessage) (string, error) {
	if _, err := t.authorizeEngagement(ctx, agents.ToolRequestImpactConfirmation, engagementID); err != nil {
		return "", err
	}
	dec := json.NewDecoder(strings.NewReader(string(args)))
	dec.DisallowUnknownFields()
	var in impactConfirmationArgs
	if err := dec.Decode(&in); err != nil {
		return "", fmt.Errorf("engine: request_impact_confirmation: %w", err)
	}
	in.Action = strings.TrimSpace(in.Action)
	action, ok := impact.LookupAction(in.Action)
	if !ok {
		return "", errors.New("engine: request_impact_confirmation: action must be an allowlisted impact action")
	}
	if !in.Destructive {
		return "", errors.New("engine: request_impact_confirmation: destructive must be true")
	}
	targetPath := strings.TrimSpace(in.TargetPath)
	planHash := strings.TrimSpace(in.PlanHash)
	if targetPath != "" {
		platform := impact.PlatformForPath(targetPath)
		validated, err := impact.ValidateTargetPath(platform, targetPath)
		if err != nil {
			return "", err
		}
		targetPath = validated
		computed, err := impact.PlanHash(action, platform, targetPath)
		if err != nil {
			return "", err
		}
		if planHash != "" && planHash != computed {
			return "", errors.New("engine: request_impact_confirmation: plan_hash does not match action/path")
		}
		planHash = computed
	}
	if planHash == "" {
		return "", errors.New("engine: request_impact_confirmation: target_path or plan_hash is required")
	}
	if t.engine.Approvals == nil {
		return "", errors.New("engine: approval service is not configured")
	}
	payload := impact.ApprovalPayload(engagementID, in.TargetID, in.EndpointRef, action.Name, true, targetPath, planHash)
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	hash, err := impact.ApprovalHash(domain.ApprovalKindImpactConfirmation, payload)
	if err != nil {
		return "", err
	}
	blast, err := json.Marshal(map[string]any{
		"action": action.Name, "destructive": true, "target_id": in.TargetID,
		"endpoint_ref": in.EndpointRef, "target_path": targetPath, "plan_hash": planHash,
	})
	if err != nil {
		return "", err
	}
	cleanup, err := json.Marshal(map[string]any{
		"strategy": "backup_restore_verify", "target_path": targetPath, "plan_hash": planHash,
	})
	if err != nil {
		return "", err
	}
	created, err := t.engine.Approvals.Request(ctx, approval.RequestInput{
		EngagementID:       engagementID,
		ApprovalKind:       domain.ApprovalKindImpactConfirmation,
		Description:        "impact_confirmation: destructive impact action request (pending operator decision)",
		Risk:               "critical",
		ProposedActionJSON: string(payloadJSON),
		BlastRadiusJSON:    string(blast),
		CleanupPlanJSON:    string(cleanup),
		InvocationHash:     hash,
	})
	if err != nil {
		return "", err
	}
	_ = t.engine.appendEvent(ctx, nil, "", "supervisor_impact_confirmation_requested", domain.EventActorSupervisor, t.threadID, map[string]any{
		"thread_id": t.threadID, "approval_id": created.ID, "action": action.Name,
		"destructive": true, "target_id": in.TargetID, "plan_hash": planHash,
	})
	out, err := json.Marshal(map[string]any{
		"approval_id": created.ID, "approval_hash": hash,
		"approval_kind": string(domain.ApprovalKindImpactConfirmation),
		"status":        string(domain.ApprovalPending), "proposed": true, "execution": false,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SearchKnowledgeAttacks delegates a supervisor knowledge_attack_search call
// to the read-only attack corpus executor. It never uses approvals, the
// sandbox, target tools or the network.
func (t *supervisorTools) SearchKnowledgeAttacks(ctx context.Context, args json.RawMessage) (string, error) {
	return t.executeKnowledgeAttack(ctx, attackkb.ToolKnowledgeAttackSearch, args)
}

// GetKnowledgeAttack delegates a supervisor knowledge_attack_get call to the
// read-only attack corpus executor.
func (t *supervisorTools) GetKnowledgeAttack(ctx context.Context, id string, includeDoc bool) (string, error) {
	args, err := json.Marshal(map[string]any{"id": strings.TrimSpace(id), "include_doc": includeDoc})
	if err != nil {
		return "", fmt.Errorf("engine: encode knowledge_attack_get args: %w", err)
	}
	return t.executeKnowledgeAttack(ctx, attackkb.ToolKnowledgeAttackGet, args)
}

func (t *supervisorTools) executeKnowledgeAttack(ctx context.Context, tool string, args json.RawMessage) (string, error) {
	if t == nil || t.engine == nil || t.engine.AttackKB == nil {
		return "", errors.New("engine: attack corpus is not configured")
	}
	canonical, err := attackkb.ValidateArgs(tool, args)
	if err != nil {
		return "", err
	}
	res, err := t.engine.AttackKB.Execute(ctx, attackkb.Request{
		ToolName:     tool,
		Args:         canonical,
		Role:         agents.RoleSupervisor,
		EngagementID: t.engagementID,
		ThreadID:     t.threadID,
	})
	if err != nil {
		return "", err
	}
	return res.Output, nil
}

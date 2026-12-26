package exfittools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/exfil"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

const (
	C2ToolName        = "exfil_c2_send"
	C2RemotePath      = "/tmp/rt-exfil/canary.bin"
	C2DestinationID   = "target-c2"
	C2DefaultMaxBytes = int64(64 << 10)
	C2MaxMaxBytes     = int64(1 << 20)
)

const C2SchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"target_id":{"type":"string","minLength":1,"maxLength":128},"service_ref":{"type":"string","minLength":1,"maxLength":128},"staged_artifact_id":{"type":"string","minLength":1,"maxLength":128},"session_id":{"type":"string","minLength":1,"maxLength":128},"remote_path":{"type":"string","enum":["/tmp/rt-exfil/canary.bin"]},"max_bytes":{"type":"integer","minimum":1,"maximum":1048576,"default":65536},"approval_id":{"type":"string","minLength":1,"maxLength":128},"approval_hash":{"type":"string","minLength":1,"maxLength":256}},"required":["target_id","service_ref","staged_artifact_id","session_id","remote_path"]}`

var C2Roles = []string{"exploit"}

// C2StepUpRequiredError reports that exfil_c2_send requires an approved
// tool_invocation approval; the pending approval was created server-side.
type C2StepUpRequiredError struct {
	ApprovalID   string
	ApprovalHash string
	Approval     *domain.Approval
}

func (e *C2StepUpRequiredError) Error() string {
	if e == nil {
		return "exfil_c2_send: approval required"
	}
	return fmt.Sprintf("exfil_c2_send: approval required: %s", e.ApprovalID)
}

// Session upload/delete adapter requests (engine wiring supplies the real U1
// session_op adapter; tests use fake implementations).
type C2UploadRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	RemotePath   string
	ArtifactID   string
	Marker       string
	SHA256       string
	MaxBytes     int64
	ApprovalID   string
	ApprovalHash string
}

type C2DeleteRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	RemotePath   string
	ApprovalID   string
}

// C2Sessions is the U1 session adapter used by exfil_c2_send.
type C2Sessions interface {
	GetSession(ctx context.Context, id string) (*domain.Session, error)
	UploadArtifact(ctx context.Context, req C2UploadRequest) (actionID string, err error)
	DeleteRemoteFile(ctx context.Context, req C2DeleteRequest) (actionID string, err error)
}

// C2Service implements the exfil_c2_send internal tool.
type C2Service struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Approvals *approval.Service
	Targets   *assignedtarget.Resolver
	Attack    *attack.Recorder
	Caps      *policy.CapTracker
	Sessions  C2Sessions
	Now       func() time.Time
}

func (s *C2Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// C2Request is one exfil_c2_send execution request.
type C2Request struct {
	EngagementID     string
	RunID            string
	NodeID           string
	TargetID         string
	ServiceRef       string
	StagedArtifactID string
	SessionID        string
	RemotePath       string
	MaxBytes         int64
	ApprovalID       string
	ApprovalHash     string
}

// C2Result is the bounded sanitized outcome of exfil_c2_send.
type C2Result struct {
	Status          string
	BytesSent       int64
	Marker          string
	ApprovalID      string
	CleanupActionID string
	AttackStepID    string
	AttestationJSON string
}

func c2ValidateID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("exfil_c2_send args: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("exfil_c2_send args: %s contains an invalid character", field)
		}
	}
	return nil
}

// C2Args are validated exfil_c2_send arguments.
type C2Args struct {
	TargetID         string `json:"target_id"`
	ServiceRef       string `json:"service_ref"`
	StagedArtifactID string `json:"staged_artifact_id"`
	SessionID        string `json:"session_id"`
	RemotePath       string `json:"remote_path"`
	MaxBytes         int64  `json:"max_bytes"`
	ApprovalID       string `json:"approval_id,omitempty"`
	ApprovalHash     string `json:"approval_hash,omitempty"`
}

type rawC2Args struct {
	TargetID         string  `json:"target_id"`
	ServiceRef       string  `json:"service_ref"`
	StagedArtifactID string  `json:"staged_artifact_id"`
	SessionID        string  `json:"session_id"`
	RemotePath       string  `json:"remote_path"`
	MaxBytes         *int64  `json:"max_bytes"`
	ApprovalID       *string `json:"approval_id"`
	ApprovalHash     *string `json:"approval_hash"`
}

func DecodeC2Args(raw json.RawMessage) (C2Args, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return C2Args{}, errors.New("exfil_c2_send args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in rawC2Args
	if err := dec.Decode(&in); err != nil {
		return C2Args{}, fmt.Errorf("exfil_c2_send args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return C2Args{}, errors.New("exfil_c2_send args: unexpected trailing content")
	}
	for field, value := range map[string]string{
		"target_id": in.TargetID, "service_ref": in.ServiceRef,
		"staged_artifact_id": in.StagedArtifactID, "session_id": in.SessionID,
	} {
		if err := c2ValidateID(field, value); err != nil {
			return C2Args{}, err
		}
	}
	if in.RemotePath != C2RemotePath {
		return C2Args{}, fmt.Errorf("exfil_c2_send args: remote_path must be %q", C2RemotePath)
	}
	maxBytes := C2DefaultMaxBytes
	if in.MaxBytes != nil {
		maxBytes = *in.MaxBytes
	}
	if maxBytes < 1 || maxBytes > C2MaxMaxBytes {
		return C2Args{}, fmt.Errorf("exfil_c2_send args: max_bytes must be between 1 and %d", C2MaxMaxBytes)
	}
	approvalID, approvalHash := "", ""
	if in.ApprovalID != nil {
		approvalID = *in.ApprovalID
	}
	if in.ApprovalHash != nil {
		approvalHash = *in.ApprovalHash
	}
	if (approvalID == "") != (approvalHash == "") {
		return C2Args{}, errors.New("exfil_c2_send args: approval_id and approval_hash must be provided together")
	}
	if approvalID != "" {
		if err := c2ValidateID("approval_id", approvalID); err != nil {
			return C2Args{}, err
		}
		if len(approvalHash) > 256 || approvalHash != strings.TrimSpace(approvalHash) {
			return C2Args{}, errors.New("exfil_c2_send args: approval_hash is invalid")
		}
	}
	return C2Args{
		TargetID: in.TargetID, ServiceRef: in.ServiceRef, StagedArtifactID: in.StagedArtifactID,
		SessionID: in.SessionID, RemotePath: in.RemotePath, MaxBytes: maxBytes,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}, nil
}

func canonicalC2Args(a C2Args) (json.RawMessage, error) {
	payload := map[string]any{
		"target_id": a.TargetID, "service_ref": a.ServiceRef,
		"staged_artifact_id": a.StagedArtifactID, "session_id": a.SessionID,
		"remote_path": a.RemotePath, "max_bytes": a.MaxBytes,
	}
	if a.ApprovalID != "" {
		payload["approval_id"] = a.ApprovalID
		payload["approval_hash"] = a.ApprovalHash
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func ValidateC2Args(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeC2Args(raw)
	if err != nil {
		return nil, err
	}
	return canonicalC2Args(args)
}

func C2PolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             C2ToolName,
		Pack:             policy.PackExfiltration,
		Class:            policy.ClassExfiltration,
		Risk:             "high",
		NetworkMode:      "local",
		ApprovalClass:    policy.ApprovalClassExfiltration,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": policy.ApprovalClassExfiltration},
		RequiresApproval: true,
	}, nil
}

func SanitizeC2Args(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeC2Args(canonical)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(eng.ID) == "" {
		return nil, errors.New("exfil_c2_send: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("exfil_c2_send: engagement %q is not active", eng.ID)
	}
	return canonicalC2Args(args)
}

type c2ApprovalPayload struct {
	ApprovalClass    string `json:"approval_class"`
	EngagementID     string `json:"engagement_id"`
	TargetID         string `json:"target_id"`
	ServiceRef       string `json:"service_ref"`
	StagedArtifactID string `json:"staged_artifact_id"`
	SessionID        string `json:"session_id"`
	RemotePath       string `json:"remote_path"`
	MaxBytes         int64  `json:"max_bytes"`
	Marker           string `json:"marker"`
	SHA256           string `json:"sha256"`
}

func (s *C2Service) appendEvent(ctx context.Context, req C2Request, kind string, payload map[string]any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev := domain.Event{
		Ts: s.now(), Kind: kind, ActorType: domain.EventActorTool, ActorID: C2ToolName,
		NodeID: req.NodeID, PayloadJSON: string(body),
	}
	if strings.TrimSpace(req.RunID) != "" {
		id := req.RunID
		ev.RunID = &id
	}
	_, err = s.Store.AppendEvent(ctx, ev)
	return err
}

// Execute runs one exfil_c2_send action: pins the assigned C2 service, binds
// the staged canary artifact, requires/consumes single-use tool_invocation
// approval with class exfiltration, calls the session upload op, records
// T1041/bytes and registers+verifies cleanup deleting the remote file.
func (s *C2Service) Execute(ctx context.Context, req C2Request) (C2Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Approvals == nil || s.Targets == nil || s.Sessions == nil {
		return C2Result{}, errors.New("exfil_c2_send: service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.ServiceRef = strings.TrimSpace(req.ServiceRef)
	req.StagedArtifactID = strings.TrimSpace(req.StagedArtifactID)
	req.SessionID = strings.TrimSpace(req.SessionID)
	req.RemotePath = strings.TrimSpace(req.RemotePath)
	for field, value := range map[string]string{
		"engagement_id": req.EngagementID, "run_id": req.RunID, "target_id": req.TargetID,
		"service_ref": req.ServiceRef, "staged_artifact_id": req.StagedArtifactID, "session_id": req.SessionID,
	} {
		if err := c2ValidateID(field, value); err != nil {
			return C2Result{}, err
		}
	}
	if req.RemotePath != C2RemotePath {
		return C2Result{}, fmt.Errorf("exfil_c2_send: remote_path must be %q", C2RemotePath)
	}
	maxBytes := req.MaxBytes
	if maxBytes == 0 {
		maxBytes = C2DefaultMaxBytes
	}
	if maxBytes < 1 || maxBytes > C2MaxMaxBytes {
		return C2Result{}, fmt.Errorf("exfil_c2_send: max_bytes must be between 1 and %d", C2MaxMaxBytes)
	}

	resolved, err := s.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return C2Result{}, err
	}
	svc, ok := resolved.Target.Service(req.ServiceRef)
	if !ok || svc.Kind != "c2" {
		return C2Result{}, fmt.Errorf("%w: assigned c2 service %q is unavailable", assignedtarget.ErrTargetServiceUnavailable, req.ServiceRef)
	}
	if _, _, err := s.Targets.Service(ctx, resolved, req.ServiceRef); err != nil {
		return C2Result{}, err
	}
	staged, err := exfil.ResolveStagedArtifact(ctx, s.Store, s.Artifacts, req.StagedArtifactID, C2DestinationID, exfil.ChannelC2, s.now())
	if err != nil {
		return C2Result{}, err
	}
	if staged.Bytes > maxBytes {
		return C2Result{}, fmt.Errorf("exfil_c2_send: staged canary %d bytes exceeds max_bytes %d", staged.Bytes, maxBytes)
	}
	sess, err := s.Sessions.GetSession(ctx, req.SessionID)
	if err != nil || sess == nil {
		return C2Result{}, fmt.Errorf("exfil_c2_send: session %q unavailable", req.SessionID)
	}
	if sess.EngagementID != req.EngagementID || sess.RunID != req.RunID {
		return C2Result{}, errors.New("exfil_c2_send: session belongs to another engagement/run")
	}

	payload := c2ApprovalPayload{
		ApprovalClass: policy.ApprovalClassExfiltration, EngagementID: req.EngagementID,
		TargetID: req.TargetID, ServiceRef: req.ServiceRef,
		StagedArtifactID: req.StagedArtifactID, SessionID: req.SessionID,
		RemotePath: req.RemotePath, MaxBytes: maxBytes,
		Marker: staged.Marker, SHA256: staged.SHA256,
	}
	hash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindToolInvocation), payload)
	if err != nil {
		return C2Result{}, err
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		raw, _ := json.Marshal(payload)
		created, err := s.Approvals.Request(ctx, approval.RequestInput{
			EngagementID: req.EngagementID, ApprovalKind: domain.ApprovalKindToolInvocation,
			RunID: req.RunID, NodeID: req.NodeID, SessionID: req.SessionID,
			Description: "exfil_c2_send: upload staged canary through assigned C2 session",
			Risk:        "high", ProposedActionJSON: string(raw), InvocationHash: hash,
		})
		if err != nil {
			return C2Result{}, fmt.Errorf("exfil_c2_send: create approval: %w", err)
		}
		return C2Result{}, &C2StepUpRequiredError{ApprovalID: created.ID, ApprovalHash: hash, Approval: created}
	}
	if supplied := strings.TrimSpace(req.ApprovalHash); supplied != "" && supplied != hash {
		return C2Result{}, approval.ErrApprovalHashMismatch
	}
	apr, err := s.Store.GetApproval(ctx, approvalID)
	if err != nil {
		return C2Result{}, fmt.Errorf("%w: approval %q not found", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.ApprovalKind != domain.ApprovalKindToolInvocation || apr.InvocationHash != hash {
		return C2Result{}, fmt.Errorf("%w: approval %q does not match exfil_c2_send", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.EngagementID != "" && apr.EngagementID != req.EngagementID {
		return C2Result{}, fmt.Errorf("%w: approval belongs to another engagement", approval.ErrApprovalInvalid)
	}
	if apr.Status != domain.ApprovalApproved {
		return C2Result{}, fmt.Errorf("%w: approval %q is %s", approval.ErrApprovalInvalid, approvalID, apr.Status)
	}
	if !s.now().Before(apr.ExpiresAt) {
		return C2Result{}, fmt.Errorf("%w: approval %q expired", approval.ErrApprovalExpired, approvalID)
	}
	consumed, err := s.Approvals.Consume(ctx, apr.ID, hash, "tool", "exfil_c2_send:"+req.RunID+":"+req.ServiceRef)
	if err != nil {
		return C2Result{}, fmt.Errorf("exfil_c2_send: consume approval: %w", err)
	}
	if s.Caps != nil {
		if err := s.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricActions, 1); err != nil {
			return C2Result{}, fmt.Errorf("exfil_c2_send: caps: %w", err)
		}
		if err := s.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricHosts, 1); err != nil {
			return C2Result{}, fmt.Errorf("exfil_c2_send: caps: %w", err)
		}
	}

	now := s.now()
	cleanupID := uuid.NewString()
	cmdJSON, _ := json.Marshal(map[string]any{
		"action": "exfil_c2_send_delete", "session_id": req.SessionID,
		"remote_path": req.RemotePath, "marker": staged.Marker,
	})
	if err := s.Store.CreateCleanupAction(ctx, domain.CleanupAction{
		ID: cleanupID, EngagementID: req.EngagementID, RunID: req.RunID,
		Kind: domain.CleanupKindFile, TargetRef: req.TargetID + "/" + req.ServiceRef,
		CommandJSON: string(cmdJSON), Status: domain.CleanupStatusPending,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		return C2Result{}, fmt.Errorf("exfil_c2_send: register cleanup: %w", err)
	}
	if err := s.Store.UpdateCleanupAction(ctx, cleanupID, domain.CleanupStatusRunning, "", "{}"); err != nil {
		return C2Result{}, fmt.Errorf("exfil_c2_send: start cleanup: %w", err)
	}

	uploadActionID, uploadErr := s.Sessions.UploadArtifact(ctx, C2UploadRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		SessionID: req.SessionID, RemotePath: req.RemotePath, ArtifactID: staged.ArtifactID,
		Marker: staged.Marker, SHA256: staged.SHA256, MaxBytes: maxBytes,
		ApprovalID: consumed.ID, ApprovalHash: hash,
	})
	uploaded := uploadErr == nil && strings.TrimSpace(uploadActionID) != ""

	cleanupVerified := false
	cleanupErr := error(nil)
	if uploaded {
		if _, err := s.Sessions.DeleteRemoteFile(ctx, C2DeleteRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
			SessionID: req.SessionID, RemotePath: req.RemotePath, ApprovalID: consumed.ID,
		}); err != nil {
			cleanupErr = err
		} else {
			cleanupVerified = true
		}
	}
	status := "sent_confirmed"
	cleanupStatus := domain.CleanupStatusDone
	if !uploaded {
		status = "failed"
		cleanupStatus = domain.CleanupStatusSkipped
	} else if !cleanupVerified {
		status = "cleanup_failed"
		cleanupStatus = domain.CleanupStatusFailed
	}
	attMap := map[string]any{
		"action": C2ToolName, "target_id": req.TargetID, "service_ref": req.ServiceRef,
		"session_id": req.SessionID, "remote_path": req.RemotePath,
		"marker": staged.Marker, "sha256": staged.SHA256, "bytes": staged.Bytes,
		"uploaded": uploaded, "cleanup_verified": cleanupVerified,
		"upload_action_id": uploadActionID, "approval_id": consumed.ID,
	}
	attRaw, _ := json.Marshal(attMap)
	attestation := string(attRaw)
	if err := s.Store.UpdateCleanupAction(ctx, cleanupID, cleanupStatus, "", attestation); err != nil {
		return C2Result{}, fmt.Errorf("exfil_c2_send: finalize cleanup: %w", err)
	}

	attackStepID := ""
	if s.Attack != nil {
		step := domain.AttackStep{
			ID: uuid.NewString(), EngagementID: req.EngagementID, RunID: req.RunID,
			NodeID: req.NodeID, TechniqueID: "T1041", Platform: "linux",
			Target:  req.TargetID + "/" + req.ServiceRef,
			Outcome: attack.OutcomeSuccess,
		}
		if !uploaded {
			step.Outcome = attack.OutcomeFailure
		}
		if err := s.Attack.RecordStep(ctx, step); err != nil {
			return C2Result{}, fmt.Errorf("exfil_c2_send: record attack step: %w", err)
		}
		attackStepID = step.ID
	}
	_ = s.appendEvent(ctx, req, "exfil_sent", map[string]any{
		"channel": "c2", "destination_id": C2DestinationID, "service_ref": req.ServiceRef,
		"bytes": staged.Bytes, "marker": staged.Marker, "status": status,
		"cleanup_action_id": cleanupID, "approval_id": consumed.ID,
	})
	if uploaded && !cleanupVerified {
		_ = s.appendEvent(ctx, req, "cleanup_failed", map[string]any{
			"action": C2ToolName, "target_id": req.TargetID, "service_ref": req.ServiceRef,
			"cleanup_action_id": cleanupID, "escalation": "operator_review_required",
			"reason": "remote_delete_failed",
		})
		return C2Result{
			Status: status, BytesSent: staged.Bytes, Marker: staged.Marker,
			ApprovalID: consumed.ID, CleanupActionID: cleanupID,
			AttackStepID: attackStepID, AttestationJSON: attestation,
		}, fmt.Errorf("exfil_c2_send: cleanup delete failed: %v", cleanupErr)
	}
	if !uploaded {
		return C2Result{
			Status: status, BytesSent: 0, Marker: staged.Marker,
			ApprovalID: consumed.ID, CleanupActionID: cleanupID,
			AttackStepID: attackStepID, AttestationJSON: attestation,
		}, fmt.Errorf("exfil_c2_send: session upload failed: %v", uploadErr)
	}
	return C2Result{
		Status: status, BytesSent: staged.Bytes, Marker: staged.Marker,
		ApprovalID: consumed.ID, CleanupActionID: cleanupID,
		AttackStepID: attackStepID, AttestationJSON: attestation,
	}, nil
}

// C2ToolRequest is one exfil_c2_send tool execution.
type C2ToolRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

type C2ToolResult struct {
	Output string
}

// C2Executor validates exfil_c2_send args and delegates to C2Service.
type C2Executor struct {
	Service *C2Service
}

func (e *C2Executor) Execute(ctx context.Context, req C2ToolRequest) (C2ToolResult, error) {
	if e == nil || e.Service == nil {
		return C2ToolResult{}, errors.New("exfil_c2_send: service is not configured")
	}
	canonical, err := ValidateC2Args(req.Args)
	if err != nil {
		return C2ToolResult{}, err
	}
	a, err := DecodeC2Args(canonical)
	if err != nil {
		return C2ToolResult{}, err
	}
	res, err := e.Service.Execute(ctx, C2Request{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: a.TargetID, ServiceRef: a.ServiceRef, StagedArtifactID: a.StagedArtifactID,
		SessionID: a.SessionID, RemotePath: a.RemotePath, MaxBytes: a.MaxBytes,
		ApprovalID: a.ApprovalID, ApprovalHash: a.ApprovalHash,
	})
	if err != nil {
		return C2ToolResult{}, err
	}
	out, err := json.Marshal(map[string]any{
		"status": res.Status, "bytes_sent": res.BytesSent, "marker": res.Marker,
		"approval_id": res.ApprovalID, "cleanup_action_id": res.CleanupActionID,
		"attack_step_id": res.AttackStepID, "attestation": json.RawMessage(res.AttestationJSON),
	})
	if err != nil {
		return C2ToolResult{}, err
	}
	return C2ToolResult{Output: string(out)}, nil
}

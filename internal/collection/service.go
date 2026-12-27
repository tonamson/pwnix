package collection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	DefaultMaxBytes = int64(1 << 20) // 1 MiB
	MinMaxBytes     = int64(1)
	MaxMaxBytes     = int64(8 << 20) // 8 MiB

	collectionRequestedKind = "collection_requested"
	collectionCompletedKind = "collection_completed"
	collectionFailedKind    = "collection_failed"

	collectionActionWaitTimeout = 10 * time.Second
)

// StepUpRequiredError reports that collection requires an approved
// session_action approval; the pending approval has been created server-side.
type StepUpRequiredError struct {
	ApprovalID   string
	ApprovalHash string
	Approval     *domain.Approval
}

func (e *StepUpRequiredError) Error() string {
	if e == nil {
		return "collection: approval required"
	}
	return fmt.Sprintf("collection: approval required: %s", e.ApprovalID)
}

// SessionOpRequest is the adapter request sent to a session runtime for one
// fixed file_download operation with a fixed inspect argv.
type SessionOpRequest struct {
	Op           string   `json:"op"`
	EngagementID string   `json:"engagement_id"`
	RunID        string   `json:"run_id"`
	NodeID       string   `json:"node_id"`
	SessionID    string   `json:"session_id"`
	RemotePath   string   `json:"remote_path"`
	Purpose      string   `json:"purpose"`
	MaxBytes     int64    `json:"max_bytes"`
	InspectArgv  []string `json:"inspect_argv"`
	ApprovalID   string   `json:"approval_id"`
	ApprovalHash string   `json:"approval_hash"`
}

// SessionService is the U1 session adapter boundary used by collection.
// Post-M8 adaptation: the engine enqueue API uses engine.SessionOpPayload; the
// collection package defines this engine-free adapter contract so it can be
// wired by the engine adapter without an import cycle.
type SessionService interface {
	GetSession(ctx context.Context, id string) (*domain.Session, error)
	EnqueueSessionOp(ctx context.Context, req SessionOpRequest) (actionID string, err error)
}

// Service implements controlled session file collection.
type Service struct {
	Store      *store.Store
	Artifacts  *artifacts.Store
	Sessions   SessionService
	Approvals  *approval.Service
	Redactor   *vault.Redactor
	Caps       *policy.CapTracker
	Targets    *assignedtarget.Resolver
	RawCapture domain.RawCaptureSink
	Now        func() time.Time
}

// CollectRequest is one controlled collection request.
type CollectRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	TargetID     string
	EndpointRef  string
	SessionID    string
	RemotePath   string
	Purpose      string
	MaxBytes     int64
	ApprovalID   string
	ApprovalHash string // M12RealPolicy optionally enables operator-selected real paths for M12
	// (requires ProfileAuthorized=true). Nil preserves the M9 canary prefix
	// allowlist and approval payload exactly.
	M12RealPolicy *RealCollectionPolicy
}

// CollectResult is the bounded outcome of a completed collection.
type CollectResult struct {
	ArtifactID string
	LootItemID string
	SHA256     string
	Bytes      int64
	Redacted   bool
	Truncated  bool
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *Service) appendEvent(ctx context.Context, req CollectRequest, kind string, payload map[string]any) error {
	if s.Store == nil {
		return errors.New("collection: store is not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	redacted := RedactText(s.redactor(), string(body))
	ev := domain.Event{
		Ts:          s.now(),
		Kind:        kind,
		ActorType:   domain.EventActorTool,
		ActorID:     "session_collect",
		NodeID:      req.NodeID,
		PayloadJSON: redacted,
	}
	if strings.TrimSpace(req.RunID) != "" {
		runID := req.RunID
		ev.RunID = &runID
	}
	_, err = s.Store.AppendEvent(ctx, ev)
	return err
}

func (s *Service) failCollection(ctx context.Context, req CollectRequest, actionID string, cause error) error {
	reason := "collection_failed"
	if cause != nil {
		reason = RedactText(s.redactor(), cause.Error())
		if len([]rune(reason)) > 240 {
			reason = string([]rune(reason)[:240])
		}
	}
	_ = s.appendEvent(ctx, req, collectionFailedKind, map[string]any{
		"session_id":        req.SessionID,
		"session_action_id": actionID,
		"target_id":         req.TargetID,
		"endpoint_ref":      req.EndpointRef,
		"remote_path":       req.RemotePath,
		"status":            "failed",
		"reason":            reason,
	})
	return errors.New(reason)
}

func derivePlatform(sess *domain.Session) (Platform, error) {
	if sess == nil {
		return "", errors.New("collection: session is required")
	}
	raw := strings.TrimSpace(sess.MetadataJSON)
	if raw != "" {
		var meta map[string]any
		if err := json.Unmarshal([]byte(raw), &meta); err != nil {
			return "", fmt.Errorf("collection: session metadata_json is invalid: %w", err)
		}
		for _, key := range []string{"platform", "os", "remote_os", "target_os"} {
			v, ok := meta[key].(string)
			if !ok || strings.TrimSpace(v) == "" {
				continue
			}
			lower := strings.ToLower(strings.TrimSpace(v))
			switch {
			case strings.Contains(lower, "windows"):
				return PlatformWindows, nil
			case strings.Contains(lower, "linux"):
				return PlatformLinux, nil
			default:
				return "", fmt.Errorf("collection: unsupported session platform %q", v)
			}
		}
	}
	// dind/qemu/cloud Linux workloads are the default when metadata omits it.
	return PlatformLinux, nil
}

func collectionApprovalPayload(req CollectRequest, validatedPath string, platform Platform, maxBytes int64) map[string]any {
	return map[string]any{
		"kind":          string(domain.ApprovalKindSessionAction),
		"tool":          "session_collect",
		"action":        "file_download",
		"engagement_id": req.EngagementID,
		"run_id":        req.RunID,
		"node_id":       req.NodeID,
		"target_id":     req.TargetID,
		"endpoint_ref":  req.EndpointRef,
		"session_id":    req.SessionID,
		"remote_path":   validatedPath,
		"platform":      string(platform),
		"purpose":       req.Purpose,
		"max_bytes":     maxBytes,
	}
}

func (s *Service) waitForSessionAction(ctx context.Context, sessionID, actionID string) (domain.SessionAction, error) {
	deadline := time.Now().Add(collectionActionWaitTimeout)
	for {
		actions, err := s.Store.ListSessionActionsBySession(ctx, sessionID)
		if err != nil {
			return domain.SessionAction{}, fmt.Errorf("collection: load session actions: %w", err)
		}
		for _, act := range actions {
			if act.ID != actionID {
				continue
			}
			switch act.Status {
			case domain.SessionActionDone:
				return act, nil
			case domain.SessionActionFailed, domain.SessionActionDenied:
				return domain.SessionAction{}, fmt.Errorf("collection: session action %s %s: %s", actionID, act.Status, act.Error)
			}
		}
		if time.Now().After(deadline) {
			return domain.SessionAction{}, fmt.Errorf("collection: timed out waiting for session action %s", actionID)
		}
		select {
		case <-ctx.Done():
			return domain.SessionAction{}, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

// CollectFile validates the session/path/target, enforces the single-use
// session_action approval, runs the fixed inspect + file_download operation,
// redacts and persists the collected file as an untrusted artifact plus loot
// item, and emits IDs/counts-only audit events.
func (s *Service) CollectFile(ctx context.Context, req CollectRequest) (CollectResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Sessions == nil || s.Approvals == nil || s.Targets == nil {
		return CollectResult{}, errors.New("collection: service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.EndpointRef = strings.TrimSpace(req.EndpointRef)
	req.SessionID = strings.TrimSpace(req.SessionID)
	req.Purpose = strings.TrimSpace(req.Purpose)
	if req.EngagementID == "" || req.RunID == "" || req.SessionID == "" ||
		req.TargetID == "" || req.EndpointRef == "" || req.RemotePath == "" {
		return CollectResult{}, errors.New("collection: engagement_id, run_id, session_id, target_id, endpoint_ref and remote_path are required")
	}
	switch req.Purpose {
	case "evidence", "triage", "config":
	default:
		return CollectResult{}, fmt.Errorf("collection: purpose must be evidence|triage|config, got %q", req.Purpose)
	}
	maxBytes := req.MaxBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBytes < MinMaxBytes || maxBytes > MaxMaxBytes {
		return CollectResult{}, fmt.Errorf("collection: max_bytes must be between %d and %d", MinMaxBytes, MaxMaxBytes)
	}

	sess, err := s.Sessions.GetSession(ctx, req.SessionID)
	if err != nil {
		return CollectResult{}, fmt.Errorf("collection: load session: %w", err)
	}
	if sess == nil {
		return CollectResult{}, errors.New("collection: session not found")
	}
	if sess.EngagementID != req.EngagementID {
		return CollectResult{}, errors.New("collection: session belongs to another engagement")
	}
	if sess.RunID != req.RunID {
		return CollectResult{}, errors.New("collection: session belongs to another run")
	}
	if sess.Status != domain.SessionStatusRunning {
		return CollectResult{}, fmt.Errorf("collection: session %s is not running (status %s)", sess.ID, sess.Status)
	}
	platform, err := derivePlatform(sess)
	if err != nil {
		return CollectResult{}, err
	}
	var validatedPath string
	var inspectArgv []string
	if req.M12RealPolicy != nil {
		validatedPath, err = ValidateRealRemotePath(platform, req.RemotePath, *req.M12RealPolicy)
		if err != nil {
			return CollectResult{}, err
		}
		inspectArgv, err = FixedRealInspectCommand(platform, validatedPath, *req.M12RealPolicy)
	} else {
		validatedPath, err = ValidateRemotePath(platform, req.RemotePath)
		if err != nil {
			return CollectResult{}, err
		}
		inspectArgv, err = FixedInspectCommand(platform, validatedPath)
	}
	if err != nil {
		return CollectResult{}, err
	}

	// Resolve the assigned target and bind the session host to its endpoint
	// (scope + constant-time fingerprint pin) before approval or download.
	resolved, err := s.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return CollectResult{}, err
	}
	if _, err := s.Targets.SessionHost(ctx, resolved, req.EndpointRef, req.SessionID); err != nil {
		return CollectResult{}, err
	}

	payload := collectionApprovalPayloadWithReal(req, validatedPath, platform, maxBytes, req.M12RealPolicy)
	approvalHash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindSessionAction), payload)
	if err != nil {
		return CollectResult{}, fmt.Errorf("collection: compute approval hash: %w", err)
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	if approvalID == "" {
		proposed, err := json.Marshal(payload)
		if err != nil {
			return CollectResult{}, err
		}
		created, err := s.Approvals.Request(ctx, approval.RequestInput{
			EngagementID:       req.EngagementID,
			ApprovalKind:       domain.ApprovalKindSessionAction,
			RunID:              req.RunID,
			NodeID:             req.NodeID,
			SessionID:          req.SessionID,
			Description:        "session_collect: collect one allowlisted file from an assigned-target session",
			Risk:               "high",
			ProposedActionJSON: string(proposed),
			InvocationHash:     approvalHash,
		})
		if err != nil {
			return CollectResult{}, fmt.Errorf("collection: create approval: %w", err)
		}
		return CollectResult{}, &StepUpRequiredError{ApprovalID: created.ID, ApprovalHash: approvalHash, Approval: created}
	}
	if supplied := strings.TrimSpace(req.ApprovalHash); supplied != "" && supplied != approvalHash {
		return CollectResult{}, fmt.Errorf("%w: approval hash does not match the collection request", approval.ErrApprovalHashMismatch)
	}
	apr, err := s.Store.GetApproval(ctx, approvalID)
	if err != nil {
		return CollectResult{}, fmt.Errorf("%w: approval %q not found", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.ApprovalKind != domain.ApprovalKindSessionAction {
		return CollectResult{}, fmt.Errorf("%w: approval %q has kind %q", approval.ErrApprovalInvalid, approvalID, apr.ApprovalKind)
	}
	if apr.EngagementID != "" && apr.EngagementID != req.EngagementID {
		return CollectResult{}, fmt.Errorf("%w: approval %q belongs to another engagement", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.RunID != "" && apr.RunID != req.RunID {
		return CollectResult{}, fmt.Errorf("%w: approval %q belongs to another run", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.SessionID != "" && apr.SessionID != req.SessionID {
		return CollectResult{}, fmt.Errorf("%w: approval %q belongs to another session", approval.ErrApprovalInvalid, approvalID)
	}
	if apr.InvocationHash != approvalHash {
		return CollectResult{}, fmt.Errorf("%w: approval %q does not match the collection hash", approval.ErrApprovalHashMismatch, approvalID)
	}
	if apr.Status != domain.ApprovalApproved {
		return CollectResult{}, fmt.Errorf("%w: approval %q is %s", approval.ErrApprovalInvalid, approvalID, apr.Status)
	}
	now := s.now()
	if !now.Before(apr.ExpiresAt) {
		return CollectResult{}, fmt.Errorf("%w: approval %q expired", approval.ErrApprovalExpired, approvalID)
	}
	consumed, err := s.Approvals.Consume(ctx, apr.ID, approvalHash, "tool", "session_collect:"+req.RunID+":"+req.SessionID)
	if err != nil {
		return CollectResult{}, fmt.Errorf("collection: consume approval: %w", err)
	}
	if s.Caps != nil {
		if err := s.Caps.IncrementAndCheck(ctx, req.EngagementID, req.RunID, domain.CapMetricActions, 1); err != nil {
			return CollectResult{}, fmt.Errorf("collection: caps: %w", err)
		}
	}

	if err := s.appendEvent(ctx, req, collectionRequestedKind, map[string]any{
		"session_id":   req.SessionID,
		"target_id":    req.TargetID,
		"endpoint_ref": req.EndpointRef,
		"remote_path":  validatedPath,
		"purpose":      req.Purpose,
		"max_bytes":    maxBytes,
		"approval_id":  consumed.ID,
		"status":       "requested",
	}); err != nil {
		return CollectResult{}, fmt.Errorf("collection: append requested event: %w", err)
	}

	actionID, err := s.Sessions.EnqueueSessionOp(ctx, SessionOpRequest{
		Op: "file_download", EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		SessionID: req.SessionID, RemotePath: validatedPath, Purpose: req.Purpose,
		MaxBytes: maxBytes, InspectArgv: inspectArgv, ApprovalID: consumed.ID, ApprovalHash: approvalHash,
	})
	if err != nil {
		return CollectResult{}, s.failCollection(ctx, req, "", fmt.Errorf("collection: enqueue session op: %w", err))
	}
	action, err := s.waitForSessionAction(ctx, req.SessionID, actionID)
	if err != nil {
		return CollectResult{}, s.failCollection(ctx, req, actionID, err)
	}
	if strings.TrimSpace(action.OutputArtifactID) == "" {
		return CollectResult{}, s.failCollection(ctx, req, actionID, errors.New("collection: session action produced no artifact"))
	}
	data, rec, err := s.Artifacts.Read(ctx, action.OutputArtifactID, maxBytes+1)
	if err != nil {
		return CollectResult{}, s.failCollection(ctx, req, actionID, fmt.Errorf("collection: read downloaded artifact: %w", err))
	}
	if int64(len(data)) > maxBytes {
		return CollectResult{}, s.failCollection(ctx, req, actionID, fmt.Errorf("collection: downloaded file exceeds max_bytes %d", maxBytes))
	}
	sum := sha256.Sum256(data)
	sourceSHA := hex.EncodeToString(sum[:])
	if rec != nil && strings.TrimSpace(rec.SHA256) != "" &&
		!strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(rec.SHA256), "sha256:"), sourceSHA) {
		return CollectResult{}, s.failCollection(ctx, req, actionID, errors.New("collection: downloaded artifact hash mismatch"))
	}

	if s.RawCapture != nil {
		rawCopy := append([]byte(nil), data...)
		_, capErr := s.RawCapture.CaptureRaw(ctx, domain.RawCaptureRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID, SessionID: req.SessionID,
			RemotePath: validatedPath, MaxBytes: maxBytes, Purpose: req.Purpose, Data: rawCopy,
		})
		for i := range rawCopy {
			rawCopy[i] = 0
		}
		if capErr != nil {
			return CollectResult{}, s.failCollection(ctx, req, actionID, fmt.Errorf("collection: raw capture: %w", capErr))
		}
	}
	redactedBytes, redacted := RedactBytes(s.redactor(), data)
	mediaType := "application/octet-stream"
	if utf8.Valid(redactedBytes) {
		mediaType = "text/plain"
	}
	art, err := s.Artifacts.Put(ctx, req.RunID, "session_collect:"+req.SessionID+":"+actionID, domain.ArtifactUntrusted, mediaType, redactedBytes)
	if err != nil {
		return CollectResult{}, s.failCollection(ctx, req, actionID, fmt.Errorf("collection: store artifact: %w", err))
	}
	title := path.Base(strings.ReplaceAll(validatedPath, `\`, "/"))
	if title == "" || title == "." || title == "/" {
		title = "collected-file"
	}
	if len([]rune(title)) > 120 {
		title = string([]rune(title)[:120])
	}
	metaJSON, err := json.Marshal(map[string]any{
		"session_id":        req.SessionID,
		"session_action_id": actionID,
		"target_id":         req.TargetID,
		"endpoint_ref":      req.EndpointRef,
		"remote_path":       validatedPath,
		"purpose":           req.Purpose,
		"sha256":            art.SHA256,
		"bytes":             len(redactedBytes),
		"redacted":          redacted,
	})
	if err != nil {
		return CollectResult{}, s.failCollection(ctx, req, actionID, err)
	}
	loot := domain.LootItem{
		ID: uuid.NewString(), EngagementID: req.EngagementID, Kind: "file",
		Title: RedactText(s.redactor(), title), ArtifactID: art.ID,
		MetadataJSON: string(metaJSON), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateLootItem(ctx, loot); err != nil {
		return CollectResult{}, s.failCollection(ctx, req, actionID, fmt.Errorf("collection: create loot item: %w", err))
	}
	if err := s.appendEvent(ctx, req, collectionCompletedKind, map[string]any{
		"session_id":        req.SessionID,
		"session_action_id": actionID,
		"artifact_id":       art.ID,
		"loot_item_id":      loot.ID,
		"sha256":            art.SHA256,
		"bytes":             len(redactedBytes),
		"redacted":          redacted,
		"truncated":         false,
		"status":            "completed",
	}); err != nil {
		return CollectResult{}, fmt.Errorf("collection: append completed event: %w", err)
	}
	return CollectResult{
		ArtifactID: art.ID, LootItemID: loot.ID, SHA256: art.SHA256,
		Bytes: int64(len(redactedBytes)), Redacted: redacted, Truncated: false,
	}, nil
}

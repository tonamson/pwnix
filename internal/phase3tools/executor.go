package phase3tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/approvalhash"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/labservice"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

// Tool names registered in the M6 shared internal-tool registry.
const (
	ToolLabServiceStart     = engine.LabServiceStartToolName
	ToolLabServiceStop      = "lab_service_stop"
	ToolLabServiceStatus    = "lab_service_status"
	ToolLabServiceAction    = "lab_service_action"
	ToolLabServiceReconcile = "lab_service_reconcile"
)

// ErrScopeDenied is returned when a chisel pivot forward target fails the
// engagement scope check (exclude rules always win).
var ErrScopeDenied = errors.New("phase3tools: pivot scope denied")

var (
	serviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	actionNameRe     = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	forwardHostRe    = regexp.MustCompile(`^[A-Za-z0-9._\[\]:-]+$`)
)

// JobEnqueuer is implemented by *engine.Engine to enqueue lab service jobs.
type JobEnqueuer interface {
	EnqueueLabServiceStart(ctx context.Context, engagementID, serviceName, runID, nodeID, actorID, approvalID string) (string, error)
	EnqueueLabServiceStop(ctx context.Context, engagementID, serviceID, actorID string) (string, error)
	EnqueueLabServiceReconcile(ctx context.Context, engagementID, actorID string) (string, error)
}

// Executor implements the Phase 3 internal service tools over the shared
// labservice.Manager and the SQLite queue enqueuer.
type Executor struct {
	Store     *store.Store
	Manager   *labservice.Manager
	Artifacts *artifacts.Store
	Jobs      JobEnqueuer
	Now       func() time.Time
}

func (x *Executor) now() time.Time {
	if x != nil && x.Now != nil {
		return x.Now().UTC()
	}
	return time.Now().UTC()
}

func (x *Executor) emitEvent(ctx context.Context, runID, nodeID, kind, actorType, actorID string, payload map[string]any) error {
	if x == nil || x.Store == nil {
		return errors.New("phase3tools: store is not configured")
	}
	if payload == nil {
		payload = map[string]any{}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("phase3tools: encode event %s: %w", kind, err)
	}
	payloadJSON := intel.RedactSecrets(string(encoded), nil)
	if runID == "" {
		runID, nodeID = engine.InternalToolRunInfo(ctx)
		if nodeID == "" {
			nodeID = ""
		}
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		value := runID
		runPtr = &value
	}
	_, err = x.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          x.now(),
		Kind:        kind,
		ActorType:   actorType,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: payloadJSON,
	})
	if err != nil {
		return fmt.Errorf("phase3tools: append %s event: %w", kind, err)
	}
	return nil
}

func (x *Executor) deny(ctx context.Context, toolName, engagementID, serviceID, serviceName, action, reason string) error {
	return x.denyCause(ctx, toolName, engagementID, serviceID, serviceName, action, errors.New(reason))
}

func (x *Executor) denyCause(ctx context.Context, toolName, engagementID, serviceID, serviceName, action string, cause error) error {
	if cause == nil {
		cause = errors.New("denied")
	}
	_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
		"tool":          toolName,
		"engagement_id": engagementID,
		"service_id":    serviceID,
		"service_name":  serviceName,
		"action":        action,
		"reason":        intel.RedactSecrets(cause.Error(), nil),
	})
	return cause
}

func normalizeNetworkMode(d labservice.ServiceDescriptor) string {
	switch d.NetworkProfile {
	case labservice.NetworkProfileIsolatedL2:
		return "l2_isolated"
	case labservice.NetworkProfileMulti:
		return "lab_isolated"
	default:
		return "lab_isolated"
	}
}

func (x *Executor) requireDeps() error {
	if x == nil || x.Store == nil {
		return errors.New("phase3tools: store is not configured")
	}
	if x.Manager == nil {
		return errors.New("phase3tools: lab service manager is not configured")
	}
	return nil
}

func (x *Executor) loadServiceDescriptor(ctx context.Context, serviceID, engagementID string) (*domain.LabService, labservice.ServiceDescriptor, error) {
	if x == nil || x.Store == nil {
		return nil, labservice.ServiceDescriptor{}, errors.New("phase3tools: store is not configured")
	}
	if !serviceIDPattern.MatchString(serviceID) {
		return nil, labservice.ServiceDescriptor{}, fmt.Errorf("%w: invalid service_id", labservice.ErrActionDenied{Reason: "invalid service_id"})
	}
	svc, err := x.Store.GetLabService(ctx, serviceID)
	if err != nil {
		return nil, labservice.ServiceDescriptor{}, err
	}
	if svc.EngagementID != engagementID {
		return nil, labservice.ServiceDescriptor{}, fmt.Errorf("%w: lab service not found in engagement", store.ErrNotFound)
	}
	d, ok := labservice.LookupDescriptor(svc.ServiceName)
	if !ok {
		return nil, labservice.ServiceDescriptor{}, labservice.ErrActionDenied{Reason: "service descriptor not found"}
	}
	return svc, d, nil
}

func (x *Executor) checkLabGates(ctx context.Context, engagementID string, d labservice.ServiceDescriptor, requireEnabled, requireRunner bool) error {
	if x == nil || x.Store == nil {
		return errors.New("phase3tools: store is not configured")
	}
	if !d.LabOnly || d.ProductionAllowable {
		return labservice.ErrServiceUnavailable{Reason: fmt.Sprintf("service %q is not lab-only", d.Name)}
	}
	if reason := strings.TrimSpace(d.UnavailableReason); reason != "" {
		return labservice.ErrServiceUnavailable{Reason: reason}
	}
	if d.RequiresPrivilegedNetwork {
		return labservice.ErrServiceUnavailable{Reason: fmt.Sprintf("%s requires a privileged network/TUN; baseline lab runner is unavailable", d.Name)}
	}
	settings, err := x.Store.GetLabSettings(ctx)
	if err != nil || settings == nil {
		return labservice.ErrServiceUnavailable{Reason: "global lab settings are unavailable"}
	}
	if !containsString(settings.AllowedLabProfiles, string(d.LabProfile)) {
		return labservice.ErrServiceUnavailable{Reason: fmt.Sprintf("lab profile %q is not allowed by global lab settings", d.LabProfile)}
	}
	if requireEnabled && !containsString(settings.EnabledServices, d.Name) {
		return labservice.ErrServiceUnavailable{Reason: fmt.Sprintf("lab service %q is not enabled by global lab settings", d.Name)}
	}
	pol, err := x.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		return labservice.ErrServiceUnavailable{Reason: "engagement policy is unavailable"}
	}
	if err := domain.ValidateLabProfiles(pol.LabProfiles); err != nil {
		return labservice.ErrServiceUnavailable{Reason: "engagement lab profile policy is invalid"}
	}
	if !pol.Phase3Enabled {
		return labservice.ErrServiceUnavailable{Reason: "phase3 is not enabled for this engagement"}
	}
	if !containsString(pol.LabProfiles, string(d.LabProfile)) {
		return labservice.ErrServiceUnavailable{Reason: fmt.Sprintf("lab profile %q is not enabled for this engagement", d.LabProfile)}
	}
	if requireRunner {
		if x.Manager == nil || x.Manager.Runner == nil {
			return labservice.ErrServiceUnavailable{Reason: "lab runner is not configured"}
		}
		avail, err := x.Manager.Runner.Available(ctx)
		if err != nil {
			return labservice.ErrServiceUnavailable{Reason: "lab runner availability check failed: " + intel.RedactSecrets(err.Error(), nil)}
		}
		if !avail.Available {
			reason := strings.TrimSpace(avail.Reason)
			if reason == "" {
				reason = "lab runner unavailable"
			}
			return labservice.ErrServiceUnavailable{Reason: reason}
		}
		img, err := x.Manager.Runner.EnsureImage(ctx, d.Image)
		if err != nil {
			return labservice.ErrServiceUnavailable{Reason: fmt.Sprintf("image %q unavailable: %s", d.Image, intel.RedactSecrets(err.Error(), nil))}
		}
		if !img.Available {
			reason := strings.TrimSpace(img.Reason)
			if reason == "" {
				reason = "image unavailable"
			}
			return labservice.ErrServiceUnavailable{Reason: fmt.Sprintf("image %q unavailable: %s", d.Image, reason)}
		}
	}
	return nil
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func (x *Executor) checkReconcileGate(ctx context.Context, engagementID string) (domain.LabProfile, error) {
	if x == nil || x.Store == nil {
		return "", errors.New("phase3tools: store is not configured")
	}
	settings, err := x.Store.GetLabSettings(ctx)
	if err != nil || settings == nil {
		return "", labservice.ErrServiceUnavailable{Reason: "global lab settings are unavailable"}
	}
	pol, err := x.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil || pol == nil {
		return "", labservice.ErrServiceUnavailable{Reason: "engagement policy is unavailable"}
	}
	// Reconcile mutates lab-only resources and requires the same explicit
	// global + engagement lab profile opt-in as service start (no default
	// enablement from phase3_enabled alone).
	profile, err := labservice.ResolveEnabledLabProfile(settings, pol)
	if err != nil {
		return "", err
	}
	return profile, nil
}

// --- execute methods -------------------------------------------------------

func (x *Executor) execute(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	if x == nil {
		return engine.InternalToolResult{}, errors.New("phase3tools: executor is not configured")
	}
	switch req.ToolName {
	case ToolLabServiceStart:
		return x.executeStart(ctx, req)
	case ToolLabServiceStop:
		return x.executeStop(ctx, req)
	case ToolLabServiceStatus:
		return x.executeStatus(ctx, req)
	case ToolLabServiceAction:
		return x.executeAction(ctx, req)
	case ToolLabServiceReconcile:
		return x.executeReconcile(ctx, req)
	default:
		return engine.InternalToolResult{}, fmt.Errorf("phase3tools: unknown tool %q", req.ToolName)
	}
}

func (x *Executor) executeStart(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	args, err := parseStartArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	if req.RunID == "" || args.RunID != req.RunID {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, "", args.Service, "start", "run_id does not match the active run")
	}
	d, ok := labservice.LookupDescriptor(args.Service)
	if !ok {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, "", args.Service, "start", fmt.Sprintf("unknown lab service %q", args.Service))
	}
	if err := x.requireDeps(); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, "", d.Name, "start", err)
	}
	if err := x.checkLabGates(ctx, req.EngagementID, d, true, true); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, "", d.Name, "start", err)
	}
	if x.Jobs == nil {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, "", d.Name, "start", "job queue is not configured")
	}
	actor := "tool:" + req.ToolName
	jobID, err := x.Jobs.EnqueueLabServiceStart(ctx, req.EngagementID, d.Name, req.RunID, req.NodeID, actor, req.ApprovalID)
	if err != nil {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, "", d.Name, "start", "enqueue start job failed: "+err.Error())
	}
	output := map[string]any{
		"tool":          ToolLabServiceStart,
		"status":        "queued",
		"job_id":        jobID,
		"engagement_id": req.EngagementID,
		"run_id":        req.RunID,
		"service":       d.Name,
		"approval_id":   req.ApprovalID,
		"untrusted":     true,
	}
	return engine.InternalToolResult{Output: encodeRedacted(output)}, nil
}

func (x *Executor) executeStop(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	args, err := parseServiceIDArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	_, d, err := x.loadServiceDescriptor(ctx, args.ServiceID, req.EngagementID)
	if err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, args.ServiceID, "", "stop", err)
	}
	if err := x.requireDeps(); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, args.ServiceID, d.Name, "stop", err)
	}
	if err := x.checkLabGates(ctx, req.EngagementID, d, false, false); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, args.ServiceID, d.Name, "stop", err)
	}
	if x.Jobs == nil {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, args.ServiceID, d.Name, "stop", "job queue is not configured")
	}
	jobID, err := x.Jobs.EnqueueLabServiceStop(ctx, req.EngagementID, args.ServiceID, "tool:"+req.ToolName)
	if err != nil {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, args.ServiceID, d.Name, "stop", "enqueue stop job failed: "+err.Error())
	}
	output := map[string]any{
		"tool":          ToolLabServiceStop,
		"status":        "queued",
		"job_id":        jobID,
		"engagement_id": req.EngagementID,
		"service_id":    args.ServiceID,
		"service_name":  d.Name,
		"untrusted":     true,
	}
	return engine.InternalToolResult{Output: encodeRedacted(output)}, nil
}

func (x *Executor) executeStatus(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	args, err := parseServiceIDArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	svc, d, err := x.loadServiceDescriptor(ctx, args.ServiceID, req.EngagementID)
	if err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, args.ServiceID, "", "status", err)
	}
	if err := x.requireDeps(); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, "status", err)
	}
	if err := x.checkLabGates(ctx, req.EngagementID, d, false, false); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, "status", err)
	}
	output := map[string]any{
		"tool":           ToolLabServiceStatus,
		"service_id":     svc.ID,
		"engagement_id":  svc.EngagementID,
		"run_id":         svc.RunID,
		"service_name":   svc.ServiceName,
		"status":         string(svc.Status),
		"health":         string(svc.Health),
		"cleanup_state":  string(svc.CleanupState),
		"lab_profile":    string(svc.LabProfile),
		"image_ref":      svc.ImageRef,
		"network_name":   svc.NetworkName,
		"last_error":     intel.RedactSecrets(truncateText(svc.LastError, 512), nil),
		"expires_at":     formatOptionalTime(svc.ExpiresAt),
		"created_at":     formatOptionalTime(svc.CreatedAt),
		"updated_at":     formatOptionalTime(svc.UpdatedAt),
		"stopped_at":     formatOptionalTime(svc.StoppedAt),
		"untrusted":      true,
		"approval_class": d.ApprovalClass,
	}
	if svc.ContainerID != "" {
		output["container_id"] = svc.ContainerID
	}
	return engine.InternalToolResult{Output: encodeRedacted(output)}, nil
}

func (x *Executor) executeAction(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	args, paramsObj, err := parseActionArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	svc, d, err := x.loadServiceDescriptor(ctx, args.ServiceID, req.EngagementID)
	if err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, args.ServiceID, "", args.Action, err)
	}
	if err := x.requireDeps(); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, args.Action, err)
	}
	spec, ok := d.LookupAction(args.Action)
	if !ok {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, args.Action, labservice.ErrActionDenied{Reason: fmt.Sprintf("action %q is not allowlisted for service %q", args.Action, d.Name)})
	}
	paramsJSON, err := json.Marshal(paramsObj)
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	if err := domain.ValidateActionInputJSON(spec.InputSchema, paramsJSON); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, args.Action, fmt.Errorf("%w: action params rejected: %s", labservice.ErrActionDenied{Reason: "action input rejected"}, truncateText(err.Error(), 256)))
	}
	if err := phase3.RejectSecretArgs(map[string]any{"service_id": args.ServiceID, "action": args.Action, "params": paramsObj}); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, args.Action, err)
	}
	var (
		chiselArgv       []string
		chiselRemotes    []string
		chiselListenPort int
	)
	if d.Name == "chisel" && args.Action == "start_tunnel" {
		if d.LabProfile != domain.LabProfileIsolated {
			return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, args.Action, "chisel tunnels are only allowed in lab-isolated")
		}
		remotes, err := parseChiselForwards(paramsObj)
		if err != nil {
			_ = x.emitPivotScopeDenied(ctx, req, svc.ID, "start_tunnel", err.Error(), "")
			return engine.InternalToolResult{}, err
		}
		listenPort, _, err := chiselListenPortFromParams(paramsObj)
		if err != nil {
			_ = x.emitPivotScopeDenied(ctx, req, svc.ID, "start_tunnel", err.Error(), "")
			return engine.InternalToolResult{}, err
		}
		scopeRules, err := x.Store.ListScopeRules(ctx, req.EngagementID)
		if err != nil {
			_ = x.emitPivotScopeDenied(ctx, req, svc.ID, "start_tunnel", "scope rules unavailable", "")
			return engine.InternalToolResult{}, fmt.Errorf("%w: scope rules unavailable", ErrScopeDenied)
		}
		if err := x.validatePivotScope(ctx, req, svc.ID, remotes, scopeRules); err != nil {
			return engine.InternalToolResult{}, err
		}
		argv, err := BuildChiselClientArgv(remotes, listenPort)
		if err != nil {
			_ = x.emitPivotScopeDenied(ctx, req, svc.ID, "start_tunnel", err.Error(), "")
			return engine.InternalToolResult{}, err
		}
		chiselArgv = argv
		chiselRemotes = remotes
		chiselListenPort = listenPort
	}
	if err := x.checkLabGates(ctx, req.EngagementID, d, true, true); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, args.Action, err)
	}
	action, err := x.Manager.RecordAction(ctx, domain.LabServiceAction{
		ServiceID:    svc.ID,
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		Action:       args.Action,
		InputJSON:    paramsJSON,
		ApprovalID:   req.ApprovalID,
	})
	if err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, svc.ID, d.Name, args.Action, err)
	}
	output := map[string]any{
		"tool":          ToolLabServiceAction,
		"service_id":    svc.ID,
		"service_name":  d.Name,
		"engagement_id": req.EngagementID,
		"action":        args.Action,
		"action_id":     action.ID,
		"status":        string(action.Status),
		"approval_id":   req.ApprovalID,
		"untrusted":     true,
	}
	if len(chiselArgv) > 0 {
		output["argv"] = chiselArgv
		output["remotes"] = chiselRemotes
		output["listen_port"] = chiselListenPort
		output["server"] = ChiselServerURL
		output["mode"] = "no-socks"
		output["execution"] = "record_only_baseline"
	}
	var artifactIDs []string
	if x.Artifacts != nil && req.RunID != "" {
		artifactID, perr := x.persistActionArtifact(ctx, req.RunID, action.ID, output)
		if perr != nil {
			output["artifact_error"] = "artifact persistence failed"
		} else if artifactID != "" {
			artifactIDs = append(artifactIDs, artifactID)
			output["output_artifact_id"] = artifactID
			// Persist the artifact reference on the action row (ownership and
			// status validation are repeated by the manager/store).
			action.OutputArtifactID = artifactID
			if _, uerr := x.Manager.UpdateAction(ctx, *action); uerr != nil {
				output["artifact_update_error"] = "action artifact link failed"
			}
		}
	}
	if len(chiselArgv) > 0 {
		// Baseline record-only pivoting: the validated chisel client argv is
		// requested and persisted as a pending action; no tunnel process is
		// launched (there is no remote exec wrapper in the M7 baseline), so the
		// audit event must not claim the tunnel started.
		payload := map[string]any{
			"service_id":    svc.ID,
			"engagement_id": req.EngagementID,
			"run_id":        req.RunID,
			"service_name":  d.Name,
			"action":        args.Action,
			"action_id":     action.ID,
			"approval_id":   req.ApprovalID,
			"status":        string(action.Status),
			"requested":     true,
			"execution":     "record_only_baseline",
			"mode":          "no-socks",
			"server":        ChiselServerURL,
			"listen_port":   chiselListenPort,
			"argv":          chiselArgv,
			"remotes":       chiselRemotes,
		}
		if err := x.emitEvent(ctx, req.RunID, req.NodeID, "pivot_tunnel_requested", domain.EventActorSystem, "phase3tools", payload); err != nil {
			return engine.InternalToolResult{}, err
		}
	}
	return engine.InternalToolResult{Output: encodeRedacted(output), ArtifactIDs: artifactIDs}, nil
}

func (x *Executor) persistActionArtifact(ctx context.Context, runID, actionID string, output map[string]any) (string, error) {
	data, err := json.Marshal(map[string]any{
		"tool":      ToolLabServiceAction,
		"action_id": actionID,
		"output":    output,
		"untrusted": true,
	})
	if err != nil {
		return "", err
	}
	data = []byte(intel.RedactSecrets(string(data), nil))
	art, err := x.Artifacts.Put(ctx, runID, "lab_service_action:"+actionID, domain.ArtifactUntrusted, "application/json", data)
	if err != nil {
		return "", err
	}
	return art.ID, nil
}

func (x *Executor) executeReconcile(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	args, err := parseReconcileArgs(json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	if args.EngagementID != req.EngagementID {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, "", "", "reconcile", "engagement_id does not match the active engagement")
	}
	if err := x.requireDeps(); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, "", "", "reconcile", err)
	}
	if _, err := x.checkReconcileGate(ctx, req.EngagementID); err != nil {
		return engine.InternalToolResult{}, x.denyCause(ctx, req.ToolName, req.EngagementID, "", "", "reconcile", err)
	}
	if x.Jobs == nil {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, "", "", "reconcile", "job queue is not configured")
	}
	jobID, err := x.Jobs.EnqueueLabServiceReconcile(ctx, req.EngagementID, "tool:"+req.ToolName)
	if err != nil {
		return engine.InternalToolResult{}, x.deny(ctx, req.ToolName, req.EngagementID, "", "", "reconcile", "enqueue reconcile job failed: "+err.Error())
	}
	output := map[string]any{
		"tool":          ToolLabServiceReconcile,
		"status":        "queued",
		"job_id":        jobID,
		"engagement_id": req.EngagementID,
		"untrusted":     true,
	}
	return engine.InternalToolResult{Output: encodeRedacted(output)}, nil
}

// CleanupRun implements engine.Phase3ToolRuntime and removes all lab services
// belonging to runID with cleanup attestation events.
func (x *Executor) CleanupRun(ctx context.Context, runID string) error {
	if x == nil || x.Manager == nil {
		return errors.New("phase3tools: lab service manager is not configured")
	}
	return x.Manager.CleanupForRun(ctx, runID)
}

// labServiceActionTargetExtractor extracts nested pivot/agent targets from
// lab_service_action params so the shared internal tool gate applies scope,
// segment, policy and rate checks before approval or side effects.
func labServiceActionTargetExtractor(canonical json.RawMessage) ([]engine.InternalToolTarget, error) {
	_, params, err := parseActionArgsStrict(canonical)
	if err != nil {
		return nil, err
	}
	out := make([]engine.InternalToolTarget, 0, 4)
	seen := map[string]bool{}
	addTarget := func(raw string, requirePort bool) error {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return errors.New("target is empty")
		}
		host := raw
		port := 0
		if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
			pv, convErr := strconv.Atoi(p)
			if convErr != nil || pv < 1 || pv > 65535 {
				return fmt.Errorf("target port is invalid")
			}
			host = h
			port = pv
		} else if strings.Contains(raw, "://") {
			u, perr := url.Parse(raw)
			if perr != nil || u.Hostname() == "" {
				return fmt.Errorf("target URL is invalid")
			}
			host = u.Hostname()
			if p := u.Port(); p != "" {
				pv, convErr := strconv.Atoi(p)
				if convErr != nil || pv < 1 || pv > 65535 {
					return fmt.Errorf("target port is invalid")
				}
				port = pv
			}
		} else if requirePort {
			return errors.New("target must be host:port")
		}
		host = strings.Trim(host, "[]")
		if host == "" {
			return errors.New("target host is empty")
		}
		key := host + ":" + strconv.Itoa(port)
		if seen[key] {
			return nil
		}
		seen[key] = true
		out = append(out, engine.InternalToolTarget{Host: host, Port: port})
		return nil
	}
	var walk func(any) error
	walk = func(v any) error {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				lk := strings.ToLower(strings.TrimSpace(k))
				switch lk {
				case "remote", "agent_addr":
					text, ok := child.(string)
					if !ok {
						return fmt.Errorf("%s must be a string", k)
					}
					requirePort := lk == "remote"
					if err := addTarget(text, requirePort); err != nil {
						return err
					}
				case "remotes":
					arr, ok := child.([]any)
					if !ok {
						return errors.New("remotes must be an array")
					}
					for _, item := range arr {
						text, ok := item.(string)
						if !ok {
							return errors.New("remotes entries must be strings")
						}
						if err := addTarget(text, true); err != nil {
							return err
						}
					}
				case "target", "host":
					if text, ok := child.(string); ok && strings.TrimSpace(text) != "" {
						if err := addTarget(text, false); err != nil {
							return err
						}
					}
				default:
					if err := walk(child); err != nil {
						return err
					}
				}
			}
		case []any:
			for _, item := range x {
				if err := walk(item); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(params); err != nil {
		return nil, err
	}
	return out, nil
}

// --- chisel pivoting -------------------------------------------------------

func parseChiselForwards(params map[string]any) ([]string, error) {
	var raw []string
	if v, ok := params["remote"]; ok {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%w: remote must be a string", ErrScopeDenied)
		}
		raw = append(raw, s)
	}
	if v, ok := params["remotes"]; ok {
		arr, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: remotes must be an array", ErrScopeDenied)
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%w: remotes entries must be strings", ErrScopeDenied)
			}
			raw = append(raw, s)
		}
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: at least one explicit forward target is required", ErrScopeDenied)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, target := range raw {
		normalized, err := normalizeForwardTarget(target)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		out = append(out, normalized)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no explicit forward targets", ErrScopeDenied)
	}
	return out, nil
}

func normalizeForwardTarget(target string) (string, error) {
	if target == "" || target != strings.TrimSpace(target) {
		return "", errors.New("forward target is empty or has surrounding whitespace")
	}
	if len(target) > 256 || !forwardHostRe.MatchString(target) {
		return "", errors.New("forward target contains unsupported characters")
	}
	if strings.HasPrefix(target, "-") {
		return "", errors.New("forward target must not start with a flag prefix")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return "", errors.New("forward target must be host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("forward target port is invalid")
	}
	if host == "" || strings.HasPrefix(host, "-") {
		return "", errors.New("forward target host is invalid")
	}
	// Reject loopback, link-local, metadata and unspecified addresses and
	// shell/control characters before scope evaluation.
	validatedHost, err := phase3.ValidateTarget(host)
	if err != nil {
		return "", fmt.Errorf("forward target host rejected: %v", err)
	}
	hostLower := strings.ToLower(validatedHost)
	return net.JoinHostPort(hostLower, strconv.Itoa(port)), nil
}

const (
	// ChiselServerURL is the fixed loopback server address inside the
	// pwnix-lab-pivot service container used by the recorded client argv contract.
	ChiselServerURL = "http://127.0.0.1:8080"
	// DefaultChiselListenPort is used when start_tunnel omits listen_port.
	DefaultChiselListenPort = 18080
)

func chiselListenPortFromParams(params map[string]any) (int, bool, error) {
	raw, ok := params["listen_port"]
	if !ok || raw == nil {
		return DefaultChiselListenPort, false, nil
	}
	var value int
	switch v := raw.(type) {
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			return 0, false, fmt.Errorf("%w: listen_port must be an integer", ErrScopeDenied)
		}
		value = int(i)
	case float64:
		if float64(int(v)) != v {
			return 0, false, fmt.Errorf("%w: listen_port must be an integer", ErrScopeDenied)
		}
		value = int(v)
	case int:
		value = v
	case int64:
		value = int(v)
	default:
		return 0, false, fmt.Errorf("%w: listen_port must be an integer", ErrScopeDenied)
	}
	if value < 1024 || value > 65535 {
		return 0, false, fmt.Errorf("%w: listen_port must be between 1024 and 65535", ErrScopeDenied)
	}
	return value, true, nil
}

func chiselRemoteMapping(localPort int, target string) (string, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return "", fmt.Errorf("forward target must be host:port")
	}
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	return fmt.Sprintf("%d:%s:%s", localPort, hostPart, portText), nil
}

// BuildChiselClientArgv returns a valid fixed chisel client argv for explicitly
// validated forward targets: client [options] <server> <localPort:remoteHost:remotePort>.
// It intentionally contains no SOCKS mode, reverse tunneling, shell
// interpretation or arbitrary flags. listenPort is the first local forward
// port (defaulting to DefaultChiselListenPort when zero); additional remotes
// map to consecutive local ports.
func BuildChiselClientArgv(remotes []string, listenPort int) ([]string, error) {
	if len(remotes) == 0 {
		return nil, fmt.Errorf("%w: no explicit forward targets", ErrScopeDenied)
	}
	if len(remotes) > 16 {
		return nil, fmt.Errorf("%w: too many forward targets", ErrScopeDenied)
	}
	basePort := listenPort
	if basePort == 0 {
		basePort = DefaultChiselListenPort
	}
	if basePort < 1024 || basePort > 65535 {
		return nil, fmt.Errorf("%w: listen_port must be between 1024 and 65535", ErrScopeDenied)
	}
	normalized := make([]string, 0, len(remotes))
	seen := map[string]bool{}
	for _, remote := range remotes {
		target, err := normalizeForwardTarget(remote)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		if seen[target] {
			continue
		}
		seen[target] = true
		normalized = append(normalized, target)
	}
	if len(normalized) == 0 {
		return nil, fmt.Errorf("%w: no explicit forward targets", ErrScopeDenied)
	}
	if basePort+len(normalized)-1 > 65535 {
		return nil, fmt.Errorf("%w: listen_port range exceeds 65535", ErrScopeDenied)
	}
	argv := []string{"/usr/local/bin/chisel", "client", "--no-color", "--max-retry-count", "1", ChiselServerURL}
	for i, target := range normalized {
		mapping, err := chiselRemoteMapping(basePort+i, target)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		argv = append(argv, mapping)
	}
	return argv, nil
}

func (x *Executor) emitPivotScopeDenied(ctx context.Context, req engine.InternalToolRequest, serviceID, action, reason, target string) error {
	payload := map[string]any{
		"tool":          ToolLabServiceAction,
		"engagement_id": req.EngagementID,
		"service_id":    serviceID,
		"action":        action,
		"reason":        intel.RedactSecrets(reason, nil),
	}
	if target != "" {
		payload["target"] = target
	}
	return x.emitEvent(ctx, req.RunID, req.NodeID, "pivot_scope_denied", domain.EventActorSystem, "phase3tools", payload)
}

func (x *Executor) validatePivotScope(ctx context.Context, req engine.InternalToolRequest, serviceID string, targets []string, scopeRules []domain.ScopeRule) error {
	if len(targets) == 0 {
		_ = x.emitPivotScopeDenied(ctx, req, serviceID, "start_tunnel", "no explicit forward targets", "")
		return fmt.Errorf("%w: no explicit forward targets", ErrScopeDenied)
	}
	matcher, err := scope.Compile(scopeRules)
	if err != nil {
		_ = x.emitPivotScopeDenied(ctx, req, serviceID, "start_tunnel", "invalid engagement scope rules", "")
		return fmt.Errorf("%w: invalid engagement scope rules", ErrScopeDenied)
	}
	for _, target := range targets {
		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			_ = x.emitPivotScopeDenied(ctx, req, serviceID, "start_tunnel", "invalid forward target", "")
			return fmt.Errorf("%w: invalid forward target", ErrScopeDenied)
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			_ = x.emitPivotScopeDenied(ctx, req, serviceID, "start_tunnel", "invalid forward target port", "")
			return fmt.Errorf("%w: invalid forward target port", ErrScopeDenied)
		}
		res := matcher.CheckHost(host, port)
		if res.Excluded || res.PortDenied || !res.Allowed {
			reason := strings.TrimSpace(res.Reason)
			if reason == "" {
				reason = "no matching allow rule"
			}
			_ = x.emitPivotScopeDenied(ctx, req, serviceID, "start_tunnel", reason, target)
			return fmt.Errorf("%w: %s", ErrScopeDenied, reason)
		}
	}
	return nil
}

// --- spec hooks ------------------------------------------------------------

func (x *Executor) validateArgs(ctx context.Context, toolName string, raw json.RawMessage) (json.RawMessage, error) {
	switch toolName {
	case ToolLabServiceStart:
		args, err := parseStartArgsStrict(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	case ToolLabServiceStop, ToolLabServiceStatus:
		args, err := parseServiceIDArgsStrict(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	case ToolLabServiceAction:
		if _, _, err := parseActionArgsStrict(raw); err != nil {
			return nil, err
		}
		return canonicalActionArgs(raw)
	case ToolLabServiceReconcile:
		args, err := parseReconcileArgsStrict(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(args)
	default:
		return nil, fmt.Errorf("phase3tools: unknown tool %q", toolName)
	}
}

func (x *Executor) sanitizeArgs(ctx context.Context, toolName string, canonical json.RawMessage, eng domain.Engagement, scopeRules []domain.ScopeRule, redactor intel.Redactor) (json.RawMessage, error) {
	switch toolName {
	case ToolLabServiceStart:
		args, err := parseStartArgs(canonical)
		if err != nil {
			return nil, err
		}
		if err := rejectSecrets(map[string]any{"service": args.Service, "run_id": args.RunID}); err != nil {
			return nil, err
		}
		d, ok := labservice.LookupDescriptor(args.Service)
		if !ok {
			return nil, fmt.Errorf("phase3tools: unknown lab service %q", args.Service)
		}
		if err := x.checkLabGates(ctx, eng.ID, d, true, true); err != nil {
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_name": d.Name, "action": "start",
				"reason": intel.RedactSecrets(err.Error(), nil),
			})
			return nil, err
		}
		return json.Marshal(args)
	case ToolLabServiceStop, ToolLabServiceStatus:
		args, err := parseServiceIDArgs(canonical)
		if err != nil {
			return nil, err
		}
		if err := rejectSecrets(map[string]any{"service_id": args.ServiceID}); err != nil {
			return nil, err
		}
		_, d, err := x.loadServiceDescriptor(ctx, args.ServiceID, eng.ID)
		if err != nil {
			actionName := map[bool]string{true: "status", false: "stop"}[toolName == ToolLabServiceStatus]
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_id": args.ServiceID, "action": actionName,
				"reason": intel.RedactSecrets(err.Error(), nil),
			})
			return nil, err
		}
		if err := x.checkLabGates(ctx, eng.ID, d, false, false); err != nil {
			actionName := map[bool]string{true: "status", false: "stop"}[toolName == ToolLabServiceStatus]
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_id": args.ServiceID, "service_name": d.Name,
				"action": actionName, "reason": intel.RedactSecrets(err.Error(), nil),
			})
			return nil, err
		}
		return json.Marshal(args)
	case ToolLabServiceReconcile:
		args, err := parseReconcileArgs(canonical)
		if err != nil {
			return nil, err
		}
		if err := rejectSecrets(map[string]any{"engagement_id": args.EngagementID}); err != nil {
			return nil, err
		}
		if args.EngagementID != eng.ID {
			return nil, fmt.Errorf("phase3tools: engagement_id does not match the active engagement")
		}
		if err := x.requireDeps(); err != nil {
			return nil, err
		}
		if _, err := x.checkReconcileGate(ctx, eng.ID); err != nil {
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "action": "reconcile", "reason": intel.RedactSecrets(err.Error(), nil),
			})
			return nil, err
		}
		return json.Marshal(args)
	case ToolLabServiceAction:
		args, paramsObj, err := parseActionArgs(canonical)
		if err != nil {
			return nil, err
		}
		if err := rejectSecrets(map[string]any{"service_id": args.ServiceID, "action": args.Action, "params": paramsObj}); err != nil {
			return nil, err
		}
		svc, d, err := x.loadServiceDescriptor(ctx, args.ServiceID, eng.ID)
		if err != nil {
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_id": args.ServiceID, "action": args.Action,
				"reason": intel.RedactSecrets(err.Error(), nil),
			})
			return nil, err
		}
		if svc.Status != domain.LabServiceStatusRunning {
			reason := fmt.Sprintf("service %q is not running (status %q)", svc.ID, svc.Status)
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_id": args.ServiceID, "service_name": d.Name,
				"action": args.Action, "reason": reason,
			})
			return nil, labservice.ErrActionDenied{Reason: reason}
		}
		spec, ok := d.LookupAction(args.Action)
		if !ok {
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_id": args.ServiceID, "service_name": d.Name,
				"action": args.Action, "reason": "action not allowlisted",
			})
			return nil, fmt.Errorf("%w: action %q is not allowlisted for service %q", labservice.ErrActionDenied{Reason: "action not allowlisted"}, args.Action, d.Name)
		}
		paramsJSON, err := json.Marshal(paramsObj)
		if err != nil {
			return nil, err
		}
		if err := domain.ValidateActionInputJSON(spec.InputSchema, paramsJSON); err != nil {
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_id": args.ServiceID, "service_name": d.Name,
				"action": args.Action, "reason": "action input rejected",
			})
			return nil, fmt.Errorf("%w: action input rejected: %v", labservice.ErrActionDenied{Reason: "action input rejected"}, err)
		}
		if d.Name == "chisel" && args.Action == "start_tunnel" {
			remotes, err := parseChiselForwards(paramsObj)
			if err != nil {
				runID, nodeID := engine.InternalToolRunInfo(ctx)
				_ = x.emitEvent(ctx, runID, nodeID, "pivot_scope_denied", domain.EventActorSystem, "phase3tools", map[string]any{
					"tool":          ToolLabServiceAction,
					"engagement_id": eng.ID,
					"service_id":    args.ServiceID,
					"action":        args.Action,
					"reason":        intel.RedactSecrets(err.Error(), nil),
				})
				return nil, err
			}
			listenPort, hasListenPort, err := chiselListenPortFromParams(paramsObj)
			if err != nil {
				return nil, err
			}
			if err := x.validatePivotScope(ctx, engine.InternalToolRequest{
				EngagementID:  eng.ID,
				ToolName:      ToolLabServiceAction,
				CanonicalArgs: string(canonical),
			}, args.ServiceID, remotes, scopeRules); err != nil {
				return nil, err
			}
			// Return canonical chisel params with normalized explicit remotes
			// and the caller-supplied listen_port preserved.
			normalized := make([]any, 0, len(remotes))
			for _, remote := range remotes {
				normalized = append(normalized, remote)
			}
			paramsObj = map[string]any{"remotes": normalized}
			if hasListenPort {
				paramsObj["listen_port"] = listenPort
			}
		}
		if err := x.checkLabGates(ctx, eng.ID, d, true, true); err != nil {
			_ = x.emitEvent(ctx, "", "", "lab_service_denied", domain.EventActorSystem, toolName, map[string]any{
				"tool": toolName, "engagement_id": eng.ID, "service_id": args.ServiceID, "service_name": d.Name,
				"action": args.Action, "reason": intel.RedactSecrets(err.Error(), nil),
			})
			return nil, err
		}
		if redactor != nil {
			paramsObj = redactMapStrings(paramsObj, redactor)
		}
		canonicalParams, err := json.Marshal(paramsObj)
		if err != nil {
			return nil, err
		}
		out := LabServiceActionArgs{ServiceID: args.ServiceID, Action: args.Action, Params: canonicalParams}
		return json.Marshal(out)
	default:
		return nil, fmt.Errorf("phase3tools: unknown tool %q", toolName)
	}
}

func rejectSecrets(args map[string]any) error {
	return phase3.RejectSecretArgs(args)
}

func redactMapStrings(in map[string]any, redactor intel.Redactor) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch t := v.(type) {
		case string:
			out[k] = redactor.RedactString(t)
		case map[string]any:
			out[k] = redactMapStrings(t, redactor)
		default:
			out[k] = v
		}
	}
	return out
}

func (x *Executor) policyMeta(ctx context.Context, toolName string, validatedArgs json.RawMessage) (policy.ToolMeta, error) {
	meta := policy.ToolMeta{
		Name:             toolName,
		Pack:             policy.PackPhase3,
		Class:            policy.ClassPhase3,
		RequiresApproval: true,
	}
	switch toolName {
	case ToolLabServiceStart:
		args, err := parseStartArgs(validatedArgs)
		if err != nil {
			return policy.ToolMeta{}, err
		}
		d, ok := labservice.LookupDescriptor(args.Service)
		if !ok {
			return policy.ToolMeta{}, fmt.Errorf("phase3tools: unknown lab service %q", args.Service)
		}
		meta.Risk = "high"
		meta.LabProfile = string(d.LabProfile)
		meta.LabOnly = d.LabOnly
		meta.NetworkMode = normalizeNetworkMode(d)
		meta.ApprovalClass = d.ApprovalClass
		meta.ActionKey = "start"
		meta.ActionClasses = map[string]string{"start": d.ApprovalClass}
		return meta, nil
	case ToolLabServiceStop, ToolLabServiceStatus:
		args, err := parseServiceIDArgs(validatedArgs)
		if err != nil {
			return policy.ToolMeta{}, err
		}
		_, d, err := x.loadServiceDescriptorAnyEngagement(ctx, args.ServiceID)
		if err != nil {
			return policy.ToolMeta{}, err
		}
		actionKey := "stop"
		meta.Risk = "medium"
		if toolName == ToolLabServiceStatus {
			actionKey = "status"
			meta.Risk = "low"
		}
		meta.LabProfile = string(d.LabProfile)
		meta.LabOnly = d.LabOnly
		meta.NetworkMode = normalizeNetworkMode(d)
		meta.ApprovalClass = d.ApprovalClass
		meta.ActionKey = actionKey
		meta.ActionClasses = map[string]string{actionKey: d.ApprovalClass}
		return meta, nil
	case ToolLabServiceAction:
		args, _, err := parseActionArgs(validatedArgs)
		if err != nil {
			return policy.ToolMeta{}, err
		}
		_, d, err := x.loadServiceDescriptorAnyEngagement(ctx, args.ServiceID)
		if err != nil {
			return policy.ToolMeta{}, err
		}
		spec, ok := d.LookupAction(args.Action)
		if !ok {
			return policy.ToolMeta{}, labservice.ErrActionDenied{Reason: fmt.Sprintf("action %q is not allowlisted for service %q", args.Action, d.Name)}
		}
		meta.Risk = spec.Risk
		if strings.TrimSpace(meta.Risk) == "" {
			meta.Risk = "high"
		}
		meta.LabProfile = string(d.LabProfile)
		meta.LabOnly = d.LabOnly
		meta.NetworkMode = normalizeNetworkMode(d)
		meta.ApprovalClass = d.ApprovalClass
		meta.ActionKey = args.Action
		meta.ActionClasses = map[string]string{args.Action: d.ApprovalClass}
		if spec.RequiresApproval {
			meta.RequiresApproval = true
		}
		return meta, nil
	case ToolLabServiceReconcile:
		args, err := parseReconcileArgs(validatedArgs)
		if err != nil {
			return policy.ToolMeta{}, err
		}
		profile, err := x.checkReconcileGate(ctx, args.EngagementID)
		if err != nil {
			return policy.ToolMeta{}, err
		}
		meta.Risk = "medium"
		meta.LabProfile = string(profile)
		meta.LabOnly = true
		meta.NetworkMode = "local"
		meta.ApprovalClass = "exploit"
		meta.ActionKey = "reconcile"
		meta.ActionClasses = map[string]string{"reconcile": "exploit"}
		return meta, nil
	default:
		return policy.ToolMeta{}, fmt.Errorf("phase3tools: unknown tool %q", toolName)
	}
}

// loadServiceDescriptorForMeta resolves a service without an engagement
// filter for policy metadata (the engine verifies engagement ownership at
// execution time and scope checks run with the engagement's scope rules).
func (x *Executor) loadServiceDescriptorAnyEngagement(ctx context.Context, serviceID string) (*domain.LabService, labservice.ServiceDescriptor, error) {
	svc, err := x.Store.GetLabService(ctx, serviceID)
	if err != nil {
		return nil, labservice.ServiceDescriptor{}, err
	}
	d, ok := labservice.LookupDescriptor(svc.ServiceName)
	if !ok {
		return nil, labservice.ServiceDescriptor{}, fmt.Errorf("phase3tools: service descriptor not found")
	}
	return svc, d, nil
}

func (x *Executor) descriptorForApproval(ctx context.Context, toolName string, validatedArgs json.RawMessage) (labservice.ServiceDescriptor, string, string, error) {
	switch toolName {
	case ToolLabServiceStart:
		args, err := parseStartArgs(validatedArgs)
		if err != nil {
			return labservice.ServiceDescriptor{}, "", "", err
		}
		d, ok := labservice.LookupDescriptor(args.Service)
		if !ok {
			return labservice.ServiceDescriptor{}, "", "", fmt.Errorf("phase3tools: unknown lab service %q", args.Service)
		}
		return d, d.Name, "start", nil
	case ToolLabServiceStop, ToolLabServiceStatus:
		args, err := parseServiceIDArgs(validatedArgs)
		if err != nil {
			return labservice.ServiceDescriptor{}, "", "", err
		}
		_, d, err := x.loadServiceDescriptorAnyEngagement(ctx, args.ServiceID)
		if err != nil {
			return labservice.ServiceDescriptor{}, "", "", err
		}
		return d, d.Name, map[bool]string{true: "status", false: "stop"}[toolName == ToolLabServiceStatus], nil
	case ToolLabServiceAction:
		args, _, err := parseActionArgs(validatedArgs)
		if err != nil {
			return labservice.ServiceDescriptor{}, "", "", err
		}
		_, d, err := x.loadServiceDescriptorAnyEngagement(ctx, args.ServiceID)
		if err != nil {
			return labservice.ServiceDescriptor{}, "", "", err
		}
		if _, ok := d.LookupAction(args.Action); !ok {
			return labservice.ServiceDescriptor{}, "", "", labservice.ErrActionDenied{Reason: "action not allowlisted"}
		}
		return d, d.Name, args.Action, nil
	case ToolLabServiceReconcile:
		if _, err := parseReconcileArgs(validatedArgs); err != nil {
			return labservice.ServiceDescriptor{}, "", "", err
		}
		return labservice.ServiceDescriptor{}, "", "reconcile", nil
	default:
		return labservice.ServiceDescriptor{}, "", "", fmt.Errorf("phase3tools: unknown tool %q", toolName)
	}
}

func (x *Executor) approvalHash(ctx context.Context, engagementID, toolName string, validatedArgs json.RawMessage, meta policy.ToolMeta) (string, error) {
	argsObj := map[string]any{}
	if err := json.Unmarshal(validatedArgs, &argsObj); err != nil {
		return "", err
	}
	d, serviceName, actionName, err := x.descriptorForApproval(ctx, toolName, validatedArgs)
	if err != nil {
		return "", err
	}
	digest := ""
	if serviceName != "" {
		digest = DescriptorDigest(d)
	}
	var serviceRefs, actionRefs []string
	if serviceName != "" {
		serviceRefs = append(serviceRefs, serviceName)
	}
	if actionName != "" {
		actionRefs = append(actionRefs, actionName)
	}
	if serviceID, ok := argsObj["service_id"].(string); ok && serviceID != "" {
		serviceRefs = append(serviceRefs, serviceID)
	}
	extra := map[string]string{
		"service":           serviceName,
		"action":            actionName,
		"approval_class":    meta.ApprovalClass,
		"lab_profile":       meta.LabProfile,
		"lab_only":          strconv.FormatBool(meta.LabOnly),
		"network_mode":      meta.NetworkMode,
		"image_ref":         d.Image,
		"descriptor_digest": digest,
		"resolved_risk":     meta.Risk,
		"resolved_policy":   meta.ApprovalClass + ":" + meta.Risk + ":" + meta.ActionKey,
	}
	return approvalhash.Compute(approvalhash.Binding{
		EngagementID:    engagementID,
		ToolName:        toolName,
		ValidatedArgs:   validatedArgs,
		EffectivePolicy: toolPolicyEffective(meta),
		ImageRef:        d.Image,
		ImageDigest:     digest,
		NetworkMode:     meta.NetworkMode,
		ServiceRefs:     serviceRefs,
		ActionRefs:      actionRefs,
		Extra:           extra,
	})
}

func toolPolicyEffective(meta policy.ToolMeta) toolcatalog.EffectivePolicy {
	actionKey := meta.ActionKey
	if actionKey == "" {
		actionKey = "_default"
	}
	return toolcatalog.EffectivePolicy{
		ApprovalClass:    meta.ApprovalClass,
		ActionKey:        actionKey,
		Risk:             meta.Risk,
		Class:            string(meta.Class),
		LabProfile:       meta.LabProfile,
		LabOnly:          meta.LabOnly,
		NetworkMode:      meta.NetworkMode,
		RequiresApproval: meta.RequiresApproval,
	}
}

func (x *Executor) approvalPreview(ctx context.Context, engagementID, toolName string, validatedArgs json.RawMessage, meta policy.ToolMeta) (json.RawMessage, error) {
	d, serviceName, actionName, err := x.descriptorForApproval(ctx, toolName, validatedArgs)
	if err != nil {
		return nil, err
	}
	argsObj := map[string]any{}
	if err := json.Unmarshal(validatedArgs, &argsObj); err != nil {
		return nil, err
	}
	preview := map[string]any{
		"service":           serviceName,
		"action":            actionName,
		"approval_class":    meta.ApprovalClass,
		"lab_profile":       meta.LabProfile,
		"lab_only":          meta.LabOnly,
		"network_mode":      meta.NetworkMode,
		"image_ref":         d.Image,
		"descriptor_digest": "",
	}
	if serviceName != "" {
		preview["descriptor_digest"] = DescriptorDigest(d)
	}
	if serviceID, ok := argsObj["service_id"].(string); ok && serviceID != "" {
		preview["service_id"] = serviceID
	}
	if toolName == ToolLabServiceStart {
		preview["service"] = serviceName
	}
	preview["resolved_policy"] = map[string]any{
		"name":              toolName,
		"pack":              policy.PackPhase3,
		"class":             string(policy.ClassPhase3),
		"risk":              meta.Risk,
		"approval_class":    meta.ApprovalClass,
		"action_key":        meta.ActionKey,
		"lab_profile":       meta.LabProfile,
		"lab_only":          meta.LabOnly,
		"network_mode":      meta.NetworkMode,
		"requires_approval": meta.RequiresApproval,
	}
	if d.Name == "chisel" && actionName == "start_tunnel" {
		if params, ok := argsObj["params"].(map[string]any); ok {
			if remotes, err := parseChiselForwards(params); err == nil {
				preview["forwards"] = remotes
				preview["mode"] = "no-socks"
				if listenPort, _, lerr := chiselListenPortFromParams(params); lerr == nil {
					preview["listen_port"] = listenPort
				}
			}
		}
	}
	return json.Marshal(preview)
}

func encodeRedacted(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"status":"failed","error":"encode output failed","untrusted":true}`
	}
	return intel.RedactSecrets(string(b), nil)
}

func truncateText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func canonicalCompactJSON(raw []byte) []byte {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return append([]byte(nil), raw...)
	}
	return buf.Bytes()
}

// DescriptorDigest returns a stable SHA-256 hex digest of the validated
// service descriptor (including its allowlisted action schemas).
func DescriptorDigest(d labservice.ServiceDescriptor) string {
	type actionDigest struct {
		Name             string          `json:"name"`
		InputSchema      json.RawMessage `json:"input_schema"`
		Risk             string          `json:"risk"`
		RequiresApproval bool            `json:"requires_approval"`
		Mutating         bool            `json:"mutating"`
	}
	actions := make([]actionDigest, 0, len(d.AllowedActions))
	for _, a := range d.AllowedActions {
		actions = append(actions, actionDigest{
			Name:             a.Name,
			InputSchema:      canonicalCompactJSON(a.InputSchema),
			Risk:             a.Risk,
			RequiresApproval: a.RequiresApproval,
			Mutating:         a.Mutating,
		})
	}
	input := struct {
		Name                      string          `json:"name"`
		Title                     string          `json:"title"`
		Pack                      string          `json:"pack"`
		Image                     string          `json:"image"`
		Version                   string          `json:"version"`
		License                   string          `json:"license"`
		LabProfile                string          `json:"lab_profile"`
		LabOnly                   bool            `json:"lab_only"`
		ProductionAllowable       bool            `json:"production_allowable"`
		ApprovalClass             string          `json:"approval_class"`
		NetworkProfile            string          `json:"network_profile"`
		RequiresPrivilegedNetwork bool            `json:"requires_privileged_network"`
		Capabilities              []string        `json:"capabilities"`
		MemoryBytes               int64           `json:"memory_bytes"`
		NanoCPUs                  float64         `json:"nano_cpus"`
		PidsLimit                 int             `json:"pids_limit"`
		TTLSeconds                int64           `json:"ttl_seconds"`
		TimeoutSeconds            int64           `json:"timeout_seconds"`
		MaxInstances              int             `json:"max_instances_per_engagement"`
		AllowedActions            []actionDigest  `json:"allowed_actions"`
		CleanupSpec               json.RawMessage `json:"cleanup_spec"`
		Optional                  bool            `json:"optional"`
		UnavailableReason         string          `json:"unavailable_reason"`
	}{
		Name: d.Name, Title: d.Title, Pack: d.Pack, Image: d.Image, Version: d.Version,
		License: d.License, LabProfile: string(d.LabProfile), LabOnly: d.LabOnly,
		ProductionAllowable: d.ProductionAllowable, ApprovalClass: d.ApprovalClass,
		NetworkProfile: d.NetworkProfile, RequiresPrivilegedNetwork: d.RequiresPrivilegedNetwork,
		Capabilities: append([]string(nil), d.Capabilities...),
		MemoryBytes:  d.ResourceLimits.MemoryBytes, NanoCPUs: d.ResourceLimits.NanoCPUs,
		PidsLimit:  d.ResourceLimits.PidsLimit,
		TTLSeconds: int64(d.ResourceLimits.TTL / time.Second), TimeoutSeconds: int64(d.ResourceLimits.Timeout / time.Second),
		MaxInstances: d.MaxInstancesPerEngagement, AllowedActions: actions,
		CleanupSpec: canonicalCompactJSON(d.CleanupSpec), Optional: d.Optional,
		UnavailableReason: d.UnavailableReason,
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

package emulation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/approvalhash"
	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/phase3"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

// ErrLabOnlyDenied is returned when a destructive/persistence/evasion Atomic
// atom is requested outside environment=lab.
var ErrLabOnlyDenied = errors.New("atomic atom is lab-only")

// ErrCleanupRequired is returned when a destructive/persistence/evasion atom
// has no pinned cleanup_command; denial happens before any approval request.
var ErrCleanupRequired = errors.New("atomic atom requires cleanup_command")

// DeniedError is a fail-closed policy/scope/validation denial.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return "atomic denied: " + e.Reason }

// StepUpRequiredError is returned when the U1 shared approval flow requires
// explicit operator approval before the atom may execute.
type StepUpRequiredError struct {
	Class           string
	ApprovalID      string
	ApprovalHash    string
	RequiredClasses []string
	Reason          string
}

func (e *StepUpRequiredError) Error() string {
	return fmt.Sprintf("step-up approval required for class %s: %s", e.Class, e.Reason)
}

// RunInput is the strict input to Runner.Run. No plaintext secret is accepted.
type RunInput struct {
	EngagementID  string
	RunID         string
	NodeID        string
	SessionID     string
	ActionID      string
	TechniqueID   string
	AtomicIndex   int
	Inputs        map[string]string
	CredentialRef string

	// Target is optional; when provided (or when a target-like declared input
	// is supplied) it must match the engagement scope rules.
	Target        string
	Platform      string
	TargetProfile string
	ApprovalID    string
	ApprovalHash  string
}

// RunResult is the redacted outcome of one Atomic atom execution.
type RunResult struct {
	TechniqueID       string `json:"technique_id"`
	Tactic            string `json:"tactic"`
	TechniqueName     string `json:"technique_name"`
	TestName          string `json:"test_name"`
	TestGUID          string `json:"test_guid,omitempty"`
	AtomicIndex       int    `json:"atomic_index"`
	Platform          string `json:"platform"`
	Target            string `json:"target,omitempty"`
	ExitCode          int    `json:"exit_code"`
	CleanupExitCode   int    `json:"cleanup_exit_code"`
	AttackStepID      string `json:"attack_step_id,omitempty"`
	ArtifactID        string `json:"artifact_id,omitempty"`
	PersistenceItemID string `json:"persistence_item_id,omitempty"`
	CleanupActionID   string `json:"cleanup_action_id,omitempty"`
	Output            string `json:"output,omitempty"`
	CleanupOutput     string `json:"cleanup_output,omitempty"`
}

// SessionExecRequest is one session service action exec request for an
// Atomic command/cleanup command.
type SessionExecRequest struct {
	EngagementID  string
	RunID         string
	NodeID        string
	SessionID     string
	ActionID      string
	ApprovalID    string
	ApprovalHash  string
	CredentialRef string
	Purpose       string
	TechniqueID   string
	Command       string
	Argv          []string
}

// SessionExecResult is the bounded result of one session exec action.
type SessionExecResult struct {
	ExitCode   int
	Stdout     []byte
	Stderr     []byte
	ArtifactID string
}

// SessionExecutor executes a fixed command through the U1 session exec action.
type SessionExecutor interface {
	ExecAtomic(ctx context.Context, req SessionExecRequest) (SessionExecResult, error)
}

// SessionFunc adapts a function to SessionExecutor.
type SessionFunc func(ctx context.Context, req SessionExecRequest) (SessionExecResult, error)

func (f SessionFunc) ExecAtomic(ctx context.Context, req SessionExecRequest) (SessionExecResult, error) {
	return f(ctx, req)
}

// Runner executes pinned Atomic Red Team atoms with policy/scope/approval/caps,
// ATT&CK recording and cleanup registration.
type Runner struct {
	Store      *store.Store
	Attack     *attack.Recorder
	Sessions   any
	Policy     any
	Registry   any
	Caps       *policy.CapTracker
	Approvals  *approval.Service
	Catalog    *Catalog
	CatalogDir string
	Artifacts  *artifacts.Store
	Vault      *vault.Service
	Redactor   *vault.Redactor
	Now        func() time.Time
}

// AtomicRunner is an alias for Runner matching the plan terminology.
type AtomicRunner = Runner

// NewRunner constructs an Atomic Runner with the required dependencies.
func NewRunner(st *store.Store, rec *attack.Recorder, sessions SessionExecutor, caps *policy.CapTracker) *Runner {
	return &Runner{Store: st, Attack: rec, Sessions: sessions, Caps: caps}
}

func (r *Runner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) redactor() *vault.Redactor {
	if r != nil && r.Redactor != nil {
		return r.Redactor.Clone()
	}
	if r != nil && r.Vault != nil && r.Vault.Redactor != nil {
		return r.Vault.Redactor.Clone()
	}
	return vault.NewRedactor()
}

func (r *Runner) approvals() (*approval.Service, error) {
	if r == nil || r.Store == nil {
		return nil, errors.New("emulation: store is not configured")
	}
	if r.Approvals != nil {
		cp := *r.Approvals
		if cp.Store == nil {
			cp.Store = r.Store
		}
		if cp.Now == nil {
			cp.Now = r.now
		}
		return &cp, nil
	}
	return &approval.Service{Store: r.Store, Now: r.now}, nil
}

func (r *Runner) sessionExecutor() (SessionExecutor, error) {
	if r == nil || r.Sessions == nil {
		return nil, errors.New("emulation: session exec executor is not configured")
	}
	switch s := r.Sessions.(type) {
	case SessionExecutor:
		return s, nil
	case SessionFunc:
		return s, nil
	case func(context.Context, SessionExecRequest) (SessionExecResult, error):
		return SessionFunc(s), nil
	default:
		return nil, fmt.Errorf("emulation: unsupported session executor type %T", r.Sessions)
	}
}

func (r *Runner) appendEvent(ctx context.Context, engagementID, runID, nodeID, kind string, payload map[string]any) error {
	if r == nil || r.Store == nil {
		return nil
	}
	if payload == nil {
		payload = map[string]any{}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		value := runID
		runPtr = &value
	}
	ev := domain.Event{
		RunID:       runPtr,
		Ts:          r.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     "emulation",
		NodeID:      nodeID,
		PayloadJSON: intel.RedactSecrets(string(b), nil),
	}
	_, err = r.Store.AppendEvent(ctx, ev)
	return err
}

type atomClass struct {
	tactic             string
	actionClass        string
	approvalClass      string
	risk               string
	labOnly            bool
	requiresLabDefault bool
	cleanupRequired    bool
}

func classifyAtom(tactic string) atomClass {
	switch strings.ToLower(strings.TrimSpace(tactic)) {
	case "persistence":
		return atomClass{tactic: "persistence", actionClass: "persistence", approvalClass: "persistence", risk: "high", labOnly: true, requiresLabDefault: true, cleanupRequired: true}
	case "defense-evasion":
		return atomClass{tactic: "defense-evasion", actionClass: "persistence", approvalClass: "persistence", risk: "high", labOnly: true, requiresLabDefault: true, cleanupRequired: true}
	case "impact":
		return atomClass{tactic: "impact", actionClass: "destructive", approvalClass: "destructive", risk: "critical", labOnly: true, requiresLabDefault: true, cleanupRequired: true}
	case "discovery":
		return atomClass{tactic: "discovery", actionClass: "exploit", approvalClass: "c2_listener", risk: "high", labOnly: false, requiresLabDefault: true}
	default:
		return atomClass{tactic: tactic, actionClass: "exploit", approvalClass: "c2_listener", risk: "high", labOnly: false, requiresLabDefault: true}
	}
}

var userInputPattern = regexp.MustCompile(`^[A-Za-z0-9._:/@=+,-]{1,256}$`)

func validateUserInputValue(key, value string) error {
	if !userInputPattern.MatchString(value) {
		return &DeniedError{Reason: fmt.Sprintf("input %q contains unsupported characters or is too long", key)}
	}
	if phase3.LooksLikeSecretValue(value) {
		return &DeniedError{Reason: fmt.Sprintf("input %q contains secret-like material", key)}
	}
	return nil
}

func validateCatalogDefault(key, value string) error {
	if len(value) > maxAtomicArgValueLen || strings.ContainsAny(value, "\r\n\x00;|&`$<>") {
		return &DeniedError{Reason: fmt.Sprintf("input %q default contains unsafe characters", key)}
	}
	if err := rejectDownloadReference("catalog", 0, "input "+key, value); err != nil {
		return &DeniedError{Reason: err.Error()}
	}
	if phase3.LooksLikeSecretValue(value) {
		return &DeniedError{Reason: fmt.Sprintf("input %q default contains secret-like material", key)}
	}
	return nil
}

func renderAtomicCommand(test AtomicTest, inputs map[string]string) (string, string, map[string]string, error) {
	merged := map[string]string{}
	for key, arg := range test.InputArguments {
		if arg.HasDefault {
			if err := validateCatalogDefault(key, arg.Default); err != nil {
				return "", "", nil, err
			}
			merged[key] = arg.Default
		}
	}
	for key, value := range inputs {
		if _, ok := test.InputArguments[key]; !ok {
			return "", "", nil, &DeniedError{Reason: fmt.Sprintf("input %q is not declared by the pinned atomic test", key)}
		}
		if err := validateUserInputValue(key, value); err != nil {
			return "", "", nil, err
		}
		merged[key] = value
	}
	render := func(template string) (string, error) {
		out := template
		for key, value := range merged {
			out = strings.ReplaceAll(out, "#{"+key+"}", value)
		}
		if strings.Contains(out, "#{") {
			return "", &DeniedError{Reason: "atomic command contains an unresolved or undeclared placeholder"}
		}
		if len(out) > maxAtomicCommandBytes {
			return "", &DeniedError{Reason: "rendered atomic command exceeds length limit"}
		}
		for _, forbidden := range forbiddenAtomPatterns {
			if strings.Contains(strings.ToLower(out), forbidden) {
				return "", &DeniedError{Reason: fmt.Sprintf("rendered atomic command contains forbidden download/URL reference %q", forbidden)}
			}
		}
		return out, nil
	}
	command, err := render(test.Executor.Command)
	if err != nil {
		return "", "", nil, err
	}
	cleanup := ""
	if strings.TrimSpace(test.Executor.CleanupCommand) != "" {
		cleanup, err = render(test.Executor.CleanupCommand)
		if err != nil {
			return "", "", nil, err
		}
	}
	return command, cleanup, merged, nil
}

func executorArgv(executorName, command string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(executorName)) {
	case "sh":
		return []string{"/bin/sh", "-c", command}, nil
	case "bash":
		return []string{"/bin/bash", "-c", command}, nil
	case "powershell":
		return []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", command}, nil
	case "command_prompt":
		return []string{"cmd.exe", "/C", command}, nil
	default:
		return nil, fmt.Errorf("emulation: executor %q is not allowlisted", executorName)
	}
}

func normalizeAtomicPlatform(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "", "linux":
		return "linux", nil
	case "windows", "windows_wine":
		return "windows", nil
	case "macos":
		return "macos", nil
	default:
		return "", &DeniedError{Reason: fmt.Sprintf("unsupported atomic platform %q", raw)}
	}
}

func platformSupported(test AtomicTest, tech AtomicTechnique, platform string) bool {
	list := test.SupportedPlatforms
	if len(list) == 0 {
		list = tech.SupportedPlatforms
	}
	for _, p := range list {
		if strings.EqualFold(p, platform) {
			return true
		}
	}
	return false
}

var targetInputNames = map[string]bool{
	"target": true, "host": true, "hostname": true, "ip": true, "rhost": true,
	"rhosts": true, "destination": true, "remote_host": true, "dcip": true,
}

func (r *Runner) validateTargetScope(ctx context.Context, engagementID, raw string) error {
	target := strings.TrimSpace(raw)
	if target == "" {
		return nil
	}
	host := target
	port := 80
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return &DeniedError{Reason: "target URL is invalid"}
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return &DeniedError{Reason: "target URL scheme must be http or https"}
		}
		host = u.Hostname()
		if scheme == "https" {
			port = 443
		}
		if p := u.Port(); p != "" {
			n, err := parsePort(p)
			if err != nil {
				return &DeniedError{Reason: "target URL port is invalid"}
			}
			port = n
		}
	} else {
		if h, p, err := net.SplitHostPort(target); err == nil {
			host = h
			n, err := parsePort(p)
			if err != nil {
				return &DeniedError{Reason: "target port is invalid"}
			}
			port = n
		} else {
			host = strings.Trim(target, "[]")
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			return &DeniedError{Reason: "target address is not allowed"}
		}
		if addr == netip.MustParseAddr("169.254.169.254") || addr == netip.MustParseAddr("fd00:ec2::254") {
			return &DeniedError{Reason: "metadata address is not allowed"}
		}
	} else {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.ContainsAny(host, " \t\r\n/?#@") {
			return &DeniedError{Reason: "target host is not allowed"}
		}
	}
	rules, err := r.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("emulation: load scope rules: %w", err)
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return fmt.Errorf("emulation: invalid scope rules: %w", err)
	}
	res := matcher.CheckHost(host, port)
	if !res.Allowed {
		return &DeniedError{Reason: fmt.Sprintf("target %s:%d is not allowed by engagement scope", host, port)}
	}
	return nil
}

func parsePort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, errors.New("invalid port")
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid port")
		}
		n = n*10 + int(c-'0')
	}
	if n < 1 || n > 65535 {
		return 0, errors.New("invalid port")
	}
	return n, nil
}

func (r *Runner) loadCatalog() (*Catalog, error) {
	if r != nil && r.Catalog != nil {
		return r.Catalog, nil
	}
	if r != nil && strings.TrimSpace(r.CatalogDir) != "" {
		return LoadCatalog(r.CatalogDir)
	}
	return DefaultCatalog()
}

func (r *Runner) approvalHash(input RunInput, class atomClass, tech AtomicTechnique, test AtomicTest, platform, target, command, cleanupCommand string, merged map[string]string) (string, string, error) {
	rawObj := map[string]any{
		"engagement_id":   input.EngagementID,
		"run_id":          input.RunID,
		"node_id":         input.NodeID,
		"session_id":      input.SessionID,
		"action_id":       input.ActionID,
		"technique_id":    tech.TechniqueID,
		"atomic_index":    input.AtomicIndex,
		"inputs":          merged,
		"target":          target,
		"platform":        platform,
		"command":         command,
		"cleanup_command": cleanupCommand,
	}
	raw, err := json.Marshal(rawObj)
	if err != nil {
		return "", "", err
	}
	imageRef := phase3.ImageLabTools
	if platform == "windows" {
		imageRef = phase3.ImageLabWine
	}
	resolved := toolcatalog.ResolvedActionPolicy{
		ApprovalClass:    class.approvalClass,
		ActionKey:        "_default",
		Risk:             class.risk,
		Class:            "phase3",
		LabProfile:       "lab-isolated",
		LabOnly:          class.labOnly,
		NetworkMode:      "lab_isolated",
		RequiresApproval: true,
		ImageRef:         imageRef,
	}
	hash, err := approvalhash.Compute(approvalhash.Binding{
		Kind:            string(domain.ApprovalKindServiceAction),
		EngagementID:    input.EngagementID,
		ToolName:        "atomic_run",
		ValidatedArgs:   json.RawMessage(raw),
		EffectivePolicy: resolved,
		ImageRef:        imageRef,
		NetworkMode:     "lab_isolated",
		CredentialScope: strings.TrimSpace(input.CredentialRef),
		ServiceRefs:     []string{input.SessionID},
		ActionRefs:      []string{input.ActionID, tech.TechniqueID},
		Extra: map[string]string{
			"operation":      "atomic_run",
			"technique_id":   tech.TechniqueID,
			"atomic_index":   fmt.Sprint(input.AtomicIndex),
			"tactic":         class.tactic,
			"credential_ref": strings.TrimSpace(input.CredentialRef),
		},
	})
	if err != nil {
		return "", "", err
	}
	return hash, string(raw), nil
}

// Run validates and executes one pinned Atomic atom. It fails closed on
// unknown techniques/inputs, missing cleanup for destructive/persistence atoms,
// out-of-scope targets, policy/lab denials, unapproved step-up, caps and
// unavailable sessions. No plaintext secret enters argv, events or artifacts.
func (r *Runner) Run(ctx context.Context, input RunInput) (*RunResult, error) {
	if r == nil || r.Store == nil {
		return nil, errors.New("emulation: store is not configured")
	}
	if strings.TrimSpace(input.EngagementID) == "" || strings.TrimSpace(input.RunID) == "" || strings.TrimSpace(input.SessionID) == "" || strings.TrimSpace(input.ActionID) == "" {
		return nil, errors.New("emulation: engagement_id, run_id, session_id and action_id are required")
	}
	if strings.TrimSpace(input.TechniqueID) == "" {
		return nil, errors.New("emulation: technique_id is required")
	}
	if ref := strings.TrimSpace(input.CredentialRef); ref != "" {
		if err := phase3.RejectSecretArgs(map[string]any{"credential_ref": ref}); err != nil {
			return nil, err
		}
	}
	cat, err := r.loadCatalog()
	if err != nil {
		return nil, err
	}
	tech, test, err := cat.FindTest(input.TechniqueID, input.AtomicIndex)
	if err != nil {
		return nil, err
	}
	techInfo, ok := playbooks.LookupTechnique(tech.TechniqueID)
	if !ok {
		return nil, &DeniedError{Reason: fmt.Sprintf("ATT&CK technique %s is not verified for recording", tech.TechniqueID)}
	}
	rawPlatform := input.Platform
	if strings.TrimSpace(rawPlatform) == "" {
		rawPlatform = input.TargetProfile
	}
	platform, err := normalizeAtomicPlatform(rawPlatform)
	if err != nil {
		return nil, err
	}
	if !platformSupported(test, tech, platform) {
		return nil, &DeniedError{Reason: fmt.Sprintf("atomic test does not support platform %q", platform)}
	}
	command, cleanupCommand, merged, err := renderAtomicCommand(test, input.Inputs)
	if err != nil {
		return nil, err
	}
	class := classifyAtom(techInfo.Tactic)
	// Missing cleanup command for destructive/persistence/evasion is denied
	// before any approval request or side effect.
	if class.cleanupRequired && strings.TrimSpace(cleanupCommand) == "" {
		return nil, fmt.Errorf("%w: %s atom %q lacks cleanup_command", ErrCleanupRequired, class.tactic, test.Name)
	}
	target := strings.TrimSpace(input.Target)
	if target == "" {
		for _, key := range test.InputOrder {
			if targetInputNames[strings.ToLower(key)] && strings.TrimSpace(merged[key]) != "" {
				target = strings.TrimSpace(merged[key])
				break
			}
		}
	}
	if target != "" {
		if err := r.validateTargetScope(ctx, input.EngagementID, target); err != nil {
			return nil, err
		}
	}
	eng, err := r.Store.GetEngagement(ctx, input.EngagementID)
	if err != nil {
		return nil, err
	}
	polPtr, err := r.Store.GetEngagementPolicy(ctx, input.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("emulation: engagement policy is required: %w", err)
	}
	pol := *polPtr
	sess, err := r.Store.GetSession(ctx, input.SessionID)
	if err != nil {
		return nil, err
	}
	if sess.EngagementID != input.EngagementID {
		return nil, &DeniedError{Reason: "session does not belong to engagement"}
	}
	if sess.Status != domain.SessionStatusRunning {
		return nil, fmt.Errorf("emulation: session %s is %s and not running", sess.ID, sess.Status)
	}
	env := eng.Environment.Effective()
	if class.labOnly && env != domain.EnvironmentLab {
		return nil, fmt.Errorf("%w: %s atom %q cannot run in environment %s", ErrLabOnlyDenied, class.tactic, test.Name, env)
	}
	if class.requiresLabDefault && env != domain.EnvironmentLab {
		// Use the shared U1 policy.ExplicitPermitRule evaluator exactly like
		// services.Manager: exact tool/action selectors, risk bounds,
		// scope_constraint and constraints, with deny rules failing closed.
		ok, _ := policy.ExplicitPermitRule(*eng, pol, "atomic_run", class.actionClass, class.risk, target, sess.SegmentID, r.now())
		if !ok {
			return nil, &DeniedError{Reason: "atomic requires an explicit production campaign rule"}
		}
	}
	decision := policy.EvaluateToolV2(policy.ToolV2Context{
		Tool:             "atomic_run",
		Pack:             "phase3",
		ActionClass:      class.actionClass,
		ApprovalClass:    class.approvalClass,
		Risk:             class.risk,
		LabProfile:       "lab-isolated",
		LabOnly:          class.labOnly,
		NetworkMode:      "lab_isolated",
		RequiresApproval: true,
		Engagement:       *eng,
		Policy:           pol,
		TargetHost:       target,
		SegmentID:        sess.SegmentID,
		Now:              r.now(),
	})
	if decision.Decision == policy.DecisionDeny {
		return nil, &DeniedError{Reason: decision.Reason}
	}
	hash, canonical, err := r.approvalHash(input, class, tech, test, platform, target, command, cleanupCommand, merged)
	if err != nil {
		return nil, err
	}
	approvalSvc, err := r.approvals()
	if err != nil {
		return nil, err
	}
	aid := strings.TrimSpace(input.ApprovalID)
	ah := strings.TrimSpace(input.ApprovalHash)
	if (aid == "") != (ah == "") {
		return nil, errors.New("emulation: approval_id and approval_hash must be provided together")
	}
	if aid == "" {
		desc := fmt.Sprintf("run Atomic %s/%d", tech.TechniqueID, input.AtomicIndex)
		pending, rerr := approvalSvc.Request(ctx, approval.RequestInput{
			EngagementID:       input.EngagementID,
			ApprovalKind:       domain.ApprovalKindServiceAction,
			RunID:              input.RunID,
			NodeID:             input.NodeID,
			SessionID:          input.SessionID,
			SessionActionID:    input.ActionID,
			Description:        desc,
			Risk:               class.risk,
			ProposedActionJSON: canonical,
			BlastRadiusJSON:    fmt.Sprintf(`{"actions":1,"technique_id":%q,"platform":%q}`, tech.TechniqueID, platform),
			CleanupPlanJSON:    `{"cleanup_kind":"persistence"}`,
			InvocationHash:     hash,
		})
		if rerr != nil {
			return nil, rerr
		}
		reason := decision.Reason
		if reason == "" {
			reason = fmt.Sprintf("step-up class %q requires explicit approval", class.approvalClass)
		}
		return nil, &StepUpRequiredError{Class: class.approvalClass, ApprovalID: pending.ID, ApprovalHash: hash, RequiredClasses: []string{class.approvalClass}, Reason: reason}
	}
	if ah != hash {
		return nil, approval.ErrApprovalHashMismatch
	}
	if _, cerr := approvalSvc.Consume(ctx, aid, ah, "experiment", "atomic_run:"+input.ActionID); cerr != nil {
		return nil, cerr
	}
	if r.Caps == nil {
		_ = r.appendEvent(ctx, input.EngagementID, input.RunID, input.NodeID, "cap_counter_error", map[string]any{
			"engagement_id": input.EngagementID, "run_id": input.RunID, "node_id": input.NodeID,
			"metric": domain.CapMetricActions, "error": "cap tracker is not configured",
		})
		return nil, errors.New("emulation: cap tracker is not configured")
	}
	if err := r.Caps.IncrementAndCheck(ctx, input.EngagementID, input.RunID, domain.CapMetricActions, 1); err != nil {
		if errors.Is(err, policy.ErrCapExceeded) {
			limit, value := 0, 0
			var ce *policy.CapExceededError
			if errors.As(err, &ce) && ce != nil {
				limit, value = ce.Limit, ce.Value
			}
			_ = r.appendEvent(ctx, input.EngagementID, input.RunID, input.NodeID, "cap_reached", map[string]any{
				"engagement_id": input.EngagementID, "run_id": input.RunID, "node_id": input.NodeID,
				"metric": domain.CapMetricActions, "limit": limit, "value": value,
			})
			return nil, err
		}
		_ = r.appendEvent(ctx, input.EngagementID, input.RunID, input.NodeID, "cap_counter_error", map[string]any{
			"engagement_id": input.EngagementID, "run_id": input.RunID, "node_id": input.NodeID,
			"metric": domain.CapMetricActions, "error": "counter error",
		})
		return nil, fmt.Errorf("emulation: actions cap check failed: %w", err)
	}
	if r.Attack == nil {
		return nil, errors.New("emulation: attack recorder is not configured")
	}
	exec, err := r.sessionExecutor()
	if err != nil {
		return nil, err
	}
	redactor := r.redactor()
	if strings.TrimSpace(input.CredentialRef) != "" {
		if err := phase3.RejectSecretArgs(map[string]any{"credential_ref": input.CredentialRef}); err != nil {
			return nil, err
		}
		if r.Vault == nil || r.Vault.Store == nil {
			return nil, errors.New("emulation: vault is not configured for credential_ref")
		}
		plain, rerr := r.Vault.Resolve(ctx, input.CredentialRef, input.EngagementID)
		if rerr != nil || len(plain) == 0 {
			return nil, errors.New("emulation: credential_ref resolution failed")
		}
		redactor.AddSecretBytes(plain)
		if rerr := r.Vault.RecordUse(ctx, domain.SecretUse{
			ID: uuid.NewString(), CredentialID: input.CredentialRef, EngagementID: input.EngagementID,
			RunID: input.RunID, NodeID: input.NodeID, SessionID: input.SessionID,
			InvocationID: input.ActionID, Purpose: "atomic_run:" + tech.TechniqueID, UsedAt: r.now(),
		}); rerr != nil {
			return nil, fmt.Errorf("emulation: record credential use: %w", rerr)
		}
	}
	mainArgv, err := executorArgv(test.Executor.Name, command)
	if err != nil {
		return nil, err
	}
	targetLabel := target
	if targetLabel == "" {
		targetLabel = "session:" + sess.ID
	}
	mainRes, execErr := exec.ExecAtomic(ctx, SessionExecRequest{
		EngagementID: input.EngagementID, RunID: input.RunID, NodeID: input.NodeID,
		SessionID: input.SessionID, ActionID: input.ActionID,
		ApprovalID: aid, ApprovalHash: ah, CredentialRef: strings.TrimSpace(input.CredentialRef),
		Purpose: "atomic_exec", TechniqueID: tech.TechniqueID, Command: command, Argv: mainArgv,
	})
	combined := append([]byte(nil), mainRes.Stdout...)
	if len(mainRes.Stderr) > 0 {
		if len(combined) > 0 {
			combined = append(combined, '\n')
		}
		combined = append(combined, mainRes.Stderr...)
	}
	output := redactor.RedactString(intel.RedactSecrets(string(combined), nil))
	var runErrs []error
	if execErr != nil {
		runErrs = append(runErrs, redactorError(redactor, execErr))
	}
	artifactFailed := false
	if r.Artifacts != nil && strings.TrimSpace(mainRes.ArtifactID) == "" {
		if art, aerr := r.Artifacts.Put(ctx, input.RunID, "atomic:"+tech.TechniqueID+":"+test.Name, domain.ArtifactUntrusted, "text/plain", []byte(output)); aerr == nil && art != nil {
			mainRes.ArtifactID = art.ID
		} else if aerr != nil {
			artifactFailed = true
			runErrs = append(runErrs, fmt.Errorf("emulation: store untrusted atomic output: %w", aerr))
		}
	}
	outcome := attack.OutcomeSuccess
	if execErr != nil || mainRes.ExitCode != 0 || artifactFailed {
		outcome = attack.OutcomeFailure
	}
	evidence := []string{}
	if mainRes.ArtifactID != "" {
		evidence = append(evidence, mainRes.ArtifactID)
	}
	evJSON, _ := json.Marshal(evidence)
	stepID := uuid.NewString()
	step := domain.AttackStep{
		ID: stepID, EngagementID: input.EngagementID, RunID: input.RunID, NodeID: input.NodeID,
		InvocationID: input.ActionID, SessionID: input.SessionID,
		Tactic: techInfo.Tactic, TechniqueID: techIDUpper(tech.TechniqueID), TechniqueName: techInfo.Name,
		Platform: platform, Target: targetLabel, Outcome: outcome,
		Timestamp: r.now(), EvidenceRefJSON: string(evJSON),
	}
	recordedStepID := stepID
	if rerr := r.Attack.RecordStep(ctx, step); rerr != nil {
		recordedStepID = ""
		runErrs = append(runErrs, fmt.Errorf("emulation: record attack step: %w", rerr))
	}
	result := &RunResult{
		TechniqueID: tech.TechniqueID, Tactic: techInfo.Tactic, TechniqueName: techInfo.Name,
		TestName: test.Name, TestGUID: test.GUID, AtomicIndex: input.AtomicIndex,
		Platform: platform, Target: target, ExitCode: mainRes.ExitCode,
		AttackStepID: recordedStepID, ArtifactID: mainRes.ArtifactID, Output: output,
	}
	// Cleanup registration and execution for atoms that declare a cleanup
	// command. Persistence/cleanup is always attempted after an atom was
	// attempted even when the main command, artifact store or attack recorder
	// fails; all cleanup and post-exec errors are aggregated fail-closed.
	if strings.TrimSpace(cleanupCommand) != "" {
		now := r.now()
		cmdJSON, _ := json.Marshal(map[string]any{
			"session_id": sess.ID, "technique_id": tech.TechniqueID, "atomic_index": input.AtomicIndex,
			"command": cleanupCommand,
		})
		item := domain.PersistenceItem{
			ID: uuid.NewString(), EngagementID: input.EngagementID, RunID: input.RunID,
			TechniqueID: techIDUpper(tech.TechniqueID), Target: targetLabel,
			Description: "Atomic Red Team " + tech.TechniqueID + "/" + test.Name,
			ArtifactID:  mainRes.ArtifactID, InstalledAt: now,
			RollbackStatus: domain.RollbackStatusPending, CreatedAt: now, UpdatedAt: now,
		}
		action := domain.CleanupAction{
			ID: uuid.NewString(), EngagementID: input.EngagementID, RunID: input.RunID,
			Kind: domain.CleanupKindPersistence, TargetRef: targetLabel,
			CommandJSON: string(cmdJSON), Status: domain.CleanupStatusPending,
			AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
		}
		registered := false
		if rerr := r.Attack.RegisterCleanupForPersistence(ctx, item, action); rerr != nil {
			runErrs = append(runErrs, fmt.Errorf("emulation: register cleanup: %w", rerr))
		} else {
			registered = true
			result.PersistenceItemID = item.ID
			result.CleanupActionID = action.ID
		}
		if registered {
			if uerr := r.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusRunning, "", "{}"); uerr != nil {
				runErrs = append(runErrs, fmt.Errorf("emulation: mark cleanup running: %w", uerr))
			}
		}
		cleanupArgv, aerr := executorArgv(test.Executor.Name, cleanupCommand)
		if aerr != nil {
			if registered {
				_ = r.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusFailed, "", `{"verified":false,"reason":"executor"}`)
				if uerr := r.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, domain.RollbackStatusFailed); uerr != nil && !errors.Is(uerr, store.ErrConflict) {
					runErrs = append(runErrs, fmt.Errorf("emulation: update persistence rollback status: %w", uerr))
				}
			}
			runErrs = append(runErrs, fmt.Errorf("emulation: build cleanup command: %w", aerr))
		} else {
			cleanupRes, cerr := exec.ExecAtomic(ctx, SessionExecRequest{
				EngagementID: input.EngagementID, RunID: input.RunID, NodeID: input.NodeID,
				SessionID: input.SessionID, ActionID: input.ActionID + "-cleanup",
				ApprovalID: aid, ApprovalHash: ah, CredentialRef: strings.TrimSpace(input.CredentialRef),
				Purpose: "atomic_cleanup", TechniqueID: tech.TechniqueID, Command: cleanupCommand, Argv: cleanupArgv,
			})
			cleanupCombined := append([]byte(nil), cleanupRes.Stdout...)
			if len(cleanupRes.Stderr) > 0 {
				if len(cleanupCombined) > 0 {
					cleanupCombined = append(cleanupCombined, '\n')
				}
				cleanupCombined = append(cleanupCombined, cleanupRes.Stderr...)
			}
			result.CleanupOutput = redactor.RedactString(intel.RedactSecrets(string(cleanupCombined), nil))
			result.CleanupExitCode = cleanupRes.ExitCode
			att := map[string]any{
				"verified": cerr == nil && cleanupRes.ExitCode == 0, "technique_id": tech.TechniqueID,
				"atomic_index": input.AtomicIndex, "session_id": sess.ID,
				"cleanup_exit_code": cleanupRes.ExitCode,
			}
			if cerr != nil {
				att["error"] = redactor.RedactString(cerr.Error())
			}
			attJSON, _ := json.Marshal(att)
			cleanupFailed := cerr != nil || cleanupRes.ExitCode != 0
			if cerr != nil {
				runErrs = append(runErrs, fmt.Errorf("emulation: cleanup command failed: %w", redactorError(redactor, cerr)))
			} else if cleanupRes.ExitCode != 0 {
				runErrs = append(runErrs, fmt.Errorf("emulation: cleanup command exited %d", cleanupRes.ExitCode))
			}
			if registered {
				rollbackStatus := domain.RollbackStatusDone
				if cleanupFailed {
					rollbackStatus = domain.RollbackStatusFailed
					if uerr := r.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusFailed, cleanupRes.ArtifactID, string(attJSON)); uerr != nil {
						runErrs = append(runErrs, fmt.Errorf("emulation: mark cleanup failed: %w", uerr))
					}
					_ = r.appendEvent(ctx, input.EngagementID, input.RunID, input.NodeID, "cleanup_failed", map[string]any{
						"engagement_id": input.EngagementID, "session_id": sess.ID,
						"cleanup_action_id": action.ID, "technique_id": tech.TechniqueID,
					})
				} else if uerr := r.Store.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusDone, cleanupRes.ArtifactID, string(attJSON)); uerr != nil {
					runErrs = append(runErrs, fmt.Errorf("emulation: mark cleanup done: %w", uerr))
				} else {
					_ = r.appendEvent(ctx, input.EngagementID, input.RunID, input.NodeID, "cleanup_attestation", map[string]any{
						"engagement_id": input.EngagementID, "session_id": sess.ID,
						"cleanup_action_id": action.ID, "technique_id": tech.TechniqueID, "verified": true,
					})
				}
				if uerr := r.Store.UpdatePersistenceRollbackStatus(ctx, item.ID, rollbackStatus); uerr != nil && !errors.Is(uerr, store.ErrConflict) {
					runErrs = append(runErrs, fmt.Errorf("emulation: update persistence rollback status: %w", uerr))
				}
			}
		}
	}
	if execErr != nil {
		_ = r.appendEvent(ctx, input.EngagementID, input.RunID, input.NodeID, "atomic_failed", map[string]any{
			"engagement_id": input.EngagementID, "run_id": input.RunID, "node_id": input.NodeID,
			"technique_id": tech.TechniqueID, "atomic_index": input.AtomicIndex,
			"error": redactor.RedactString(execErr.Error()),
		})
	}
	_ = r.appendEvent(ctx, input.EngagementID, input.RunID, input.NodeID, "atomic_completed", map[string]any{
		"engagement_id": input.EngagementID, "run_id": input.RunID, "node_id": input.NodeID,
		"session_id": sess.ID, "technique_id": tech.TechniqueID, "atomic_index": input.AtomicIndex,
		"platform": platform, "outcome": outcome, "attack_step_id": result.AttackStepID,
		"artifact_id": mainRes.ArtifactID, "cleanup_action_id": result.CleanupActionID,
	})
	if mainRes.ExitCode != 0 {
		runErrs = append(runErrs, fmt.Errorf("emulation: atomic command exited %d", mainRes.ExitCode))
	}
	if len(runErrs) > 0 {
		return result, errors.Join(runErrs...)
	}
	return result, nil
}

func techIDUpper(id string) string { return strings.ToUpper(strings.TrimSpace(id)) }

func redactorError(redactor *vault.Redactor, err error) error {
	if err == nil {
		return nil
	}
	if redactor == nil {
		return err
	}
	return errors.New(redactor.RedactString(err.Error()))
}

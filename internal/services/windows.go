package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/approvalhash"
	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
	"pwnix/internal/winrm"
)

// ErrWindowsNativeUnavailable is returned when the QEMU Windows VM,
// lab-windows network, WinRM client/transport or pinned Windows tool binary
// is unavailable. There is never a host Wine/host WinRM fallback.
var ErrWindowsNativeUnavailable = errors.New("services: windows-native runner unavailable")

// WindowsToolSpec pins the in-image Windows tool binary name and SHA-256.
// The binary is sourced from /opt/rt-windows-tools/<sha256>/<binary> in the
// canonical pwnix-lab-wine:local transfer image.
type WindowsToolSpec struct {
	BinaryName string
	SHA256     string
}

// DefaultWindowsToolSpecs returns the pinned Windows tool binary names and
// SHA-256 checksums packaged into pwnix-lab-wine:local:
//   - Rubeus.exe 1.6.4 built from pinned SharpCollection commit a6c0808...
//   - Mimikatz.exe x64 from gentilkiwi/mimikatz 2.2.0-20220919 trunk
//   - SharpHound.exe from SpecterOps/SharpHound v2.18.0 windows_x86 release
//
// The lab-wine image Dockerfile fetches and verifies these exact artifacts.
// An operator can override via WindowsRunner.Tools for a verified custom
// staging; an empty/unverified checksum still fails closed.
func DefaultWindowsToolSpecs() map[string]WindowsToolSpec {
	return map[string]WindowsToolSpec{
		"rubeus":     {BinaryName: "Rubeus.exe", SHA256: "aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1"},
		"mimikatz":   {BinaryName: "Mimikatz.exe", SHA256: "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1"},
		"sharphound": {BinaryName: "SharpHound.exe", SHA256: "5bf434555c0a7ab718f1e30f8cdf7c6754faa7d67df7a36fe7df688663d11475"},
	}
}

// WindowsToolInput is one approved Windows-native tool run.
type WindowsToolInput struct {
	EngagementID       string
	RunID              string
	NodeID             string
	SessionID          string
	Target             winrm.Target
	Action             string
	Domain             string
	DC                 string
	Service            string
	Username           string
	User               string
	TicketRef          string
	CredentialRef      string
	WinRMCredentialRef string
	Collection         string
	Zip                bool
	TimeoutS           int
	ApprovalID         string
	ApprovalHash       string
	ResetVM            bool
	Snapshot           string
	ImageDigest        string
}

// WindowsToolResult is the bounded, redacted result of a Windows-native run.
type WindowsToolResult struct {
	Tool        string
	Action      string
	ExitCode    int
	Output      string
	Stderr      string
	Files       map[string][]byte
	VaultRefs   []string
	CleanupDone bool
	VMReset     bool
}

// WindowsRunner executes Rubeus/Mimikatz/SharpHound via the internal WinRM
// transport against the registered QEMU Windows VM. Approval/step-up, actions
// caps, secret extraction into the vault and redaction are enforced here.
type WindowsRunner struct {
	Store     *store.Store
	Manager   *Manager
	WinRM     *winrm.Client
	Vault     *vault.Service
	Redactor  *vault.Redactor
	Caps      *policy.CapTracker
	Approvals Approvals
	Tools     map[string]WindowsToolSpec
	Now       func() time.Time
}

func (w *WindowsRunner) now() time.Time {
	if w != nil && w.Now != nil {
		return w.Now().UTC()
	}
	return time.Now().UTC()
}

func (w *WindowsRunner) redactor() *vault.Redactor {
	if w != nil {
		if w.Redactor != nil {
			return w.Redactor.Clone()
		}
		if w.Vault != nil && w.Vault.Redactor != nil {
			return w.Vault.Redactor.Clone()
		}
	}
	return vault.NewRedactor()
}

func (w *WindowsRunner) toolSpec(tool string) (WindowsToolSpec, bool) {
	tools := w.Tools
	if tools == nil {
		tools = DefaultWindowsToolSpecs()
	}
	spec, ok := tools[tool]
	return spec, ok
}

func windowsToolClass(tool, action string) string {
	switch tool {
	case "rubeus":
		if action == "dump" {
			return "credential_dump"
		}
		return "kerberos_abuse"
	case "mimikatz":
		return "credential_dump"
	case "sharphound":
		return "ad_graph"
	default:
		return "credential_dump"
	}
}

func canonicalScopeRulesHash(rules []domain.ScopeRule) string {
	cp := append([]domain.ScopeRule(nil), rules...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].ID != cp[j].ID {
			return cp[i].ID < cp[j].ID
		}
		if cp[i].Type != cp[j].Type {
			return cp[i].Type < cp[j].Type
		}
		if cp[i].Value != cp[j].Value {
			return cp[i].Value < cp[j].Value
		}
		return cp[i].Ports < cp[j].Ports
	})
	raw, _ := json.Marshal(cp)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func windowsApprovalHash(w *WindowsRunner, tool string, class string, input WindowsToolInput, resolved winrm.ResolvedTarget, spec WindowsToolSpec, scopeHash string) (string, string, error) {
	args := map[string]any{
		"tool": tool, "action": input.Action, "domain": input.Domain, "dc": input.DC,
		"service": input.Service, "username": input.Username, "user": input.User,
		"ticket_ref": input.TicketRef, "credential_ref": input.CredentialRef,
		"winrm_credential_ref": input.WinRMCredentialRef,
		"collection":           input.Collection, "zip": input.Zip,
		"engagement_id": input.EngagementID,
		"run_id":        input.RunID, "node_id": input.NodeID, "session_id": input.SessionID,
		"target_engagement_id": input.Target.EngagementID,
		"target_host":          input.Target.Host, "target_port": input.Target.Port,
		"target_segment": input.Target.SegmentID, "target_network": input.Target.NetworkName,
		"target_run_id": input.Target.RunID, "target_node_id": input.Target.NodeID,
		"target_session_id": input.Target.SessionID,
		"target_asset_id":   resolved.AssetID, "target_segment_cidr": resolved.SegmentCIDR,
		"image_ref": runtime.WindowsBaseImage, "image_digest": input.ImageDigest,
		"binary_name": spec.BinaryName, "binary_sha256": strings.ToLower(spec.SHA256),
		"scope_rules_hash": scopeHash, "reset_vm": input.ResetVM, "snapshot": input.Snapshot,
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "", "", err
	}
	canonical := string(raw)
	hash, err := approvalhash.Compute(approvalhash.Binding{
		Kind:          string(domain.ApprovalKindServiceAction),
		EngagementID:  input.EngagementID,
		ToolName:      tool,
		ValidatedArgs: raw,
		EffectivePolicy: toolcatalog.ResolvedActionPolicy{
			ApprovalClass: class, ActionKey: input.Action, Risk: "high",
			Class: "windows_native", LabProfile: "lab-windows", LabOnly: false,
			NetworkMode: "lab_windows", RequiresApproval: true, ImageRef: runtime.WindowsBaseImage,
		},
		ImageRef:        runtime.WindowsBaseImage,
		ImageDigest:     input.ImageDigest,
		NetworkMode:     "lab_windows",
		CredentialScope: firstNonEmpty(input.WinRMCredentialRef, input.CredentialRef),
		ServiceRefs:     []string{"windows", input.SessionID},
		ActionRefs:      []string{input.Action},
		Extra: map[string]string{
			"tool": tool, "action": input.Action, "domain": input.Domain, "dc": input.DC,
			"service": input.Service, "username": input.Username, "user": input.User,
			"credential_ref": input.CredentialRef, "winrm_credential_ref": input.WinRMCredentialRef,
			"target_host": input.Target.Host, "target_segment": input.Target.SegmentID,
			"target_engagement_id": input.Target.EngagementID,
			"profile":              "lab-windows", "collection": input.Collection,
			"image_digest": input.ImageDigest, "binary_sha256": strings.ToLower(spec.SHA256),
			"scope_rules_hash": scopeHash,
			"reset_vm":         fmt.Sprintf("%t", input.ResetVM), "snapshot": input.Snapshot,
		},
	})
	if err != nil {
		return "", "", err
	}
	return hash, canonical, nil
}

var (
	windowsServicePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)
	windowsPrincipalPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)
	windowsRefPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	windowsSnapshotPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func validateWindowsToolInput(tool string, input *WindowsToolInput) error {
	if input == nil {
		return &DeniedError{Reason: "windows tool input is required"}
	}
	trim := strings.TrimSpace
	if trim(input.EngagementID) == "" {
		input.EngagementID = trim(input.Target.EngagementID)
	}
	if input.EngagementID == "" || input.EngagementID != trim(input.EngagementID) {
		return &DeniedError{Reason: "windows tool engagement_id is required"}
	}
	if input.Target.EngagementID == "" {
		input.Target.EngagementID = input.EngagementID
	}
	if input.Target.EngagementID != input.EngagementID {
		return &DeniedError{Reason: "windows tool target engagement does not match request engagement"}
	}
	for _, pair := range []struct {
		name   string
		in     *string
		target *string
	}{
		{"run_id", &input.RunID, &input.Target.RunID},
		{"node_id", &input.NodeID, &input.Target.NodeID},
		{"session_id", &input.SessionID, &input.Target.SessionID},
	} {
		if trim(*pair.target) == "" {
			*pair.target = trim(*pair.in)
		}
		if trim(*pair.in) == "" {
			*pair.in = trim(*pair.target)
		}
		if *pair.in != trim(*pair.in) || *pair.target != trim(*pair.target) || *pair.in != *pair.target {
			return &DeniedError{Reason: fmt.Sprintf("windows tool target %s does not match request", pair.name)}
		}
	}
	if err := validateWindowsToolAction(tool, input.Action, input.Collection); err != nil {
		return err
	}
	if input.Domain != "" {
		domain, err := phase3.ValidateDomain(input.Domain)
		if err != nil {
			return &DeniedError{Reason: "windows tool domain is invalid"}
		}
		input.Domain = domain
	}
	if input.DC != "" {
		dc, err := phase3.ValidateDC(input.DC)
		if err != nil {
			return &DeniedError{Reason: "windows tool dc is invalid"}
		}
		input.DC = dc
	}
	if input.Service != "" && !windowsServicePattern.MatchString(input.Service) {
		return &DeniedError{Reason: "windows tool service is invalid"}
	}
	for _, val := range []struct{ name, value string }{{"username", input.Username}, {"user", input.User}} {
		if val.value != "" && !windowsPrincipalPattern.MatchString(val.value) {
			return &DeniedError{Reason: "windows tool " + val.name + " is invalid"}
		}
	}
	for _, ref := range []struct{ name, value string }{
		{"credential_ref", input.CredentialRef},
		{"winrm_credential_ref", input.WinRMCredentialRef},
		{"ticket_ref", input.TicketRef},
	} {
		if ref.value != "" {
			if !windowsRefPattern.MatchString(ref.value) || phase3.LooksLikeSecretValue(ref.value) {
				return &DeniedError{Reason: "windows tool " + ref.name + " is invalid"}
			}
		}
	}
	if input.TicketRef != "" && tool != "rubeus" {
		return &DeniedError{Reason: "ticket_ref is only supported for rubeus"}
	}
	if strings.TrimSpace(input.WinRMCredentialRef) == "" && strings.TrimSpace(input.CredentialRef) == "" {
		return &DeniedError{Reason: "windows tool winrm_credential_ref or credential_ref transport credential is required"}
	}
	if input.ResetVM {
		if input.Snapshot == "" {
			input.Snapshot = "clean"
		}
		if !windowsSnapshotPattern.MatchString(input.Snapshot) {
			return &DeniedError{Reason: "windows tool reset snapshot is invalid"}
		}
	} else if input.Snapshot != "" {
		return &DeniedError{Reason: "snapshot requires reset_vm=true"}
	}
	if input.TimeoutS < 0 || input.TimeoutS > 600 {
		return &DeniedError{Reason: "windows tool timeout_s is invalid"}
	}
	return nil
}

// Run executes one Windows-native tool through WinRM with shared step-up
// approval, actions caps, pinned binary checks and vault secret extraction.
func (w *WindowsRunner) Run(ctx context.Context, tool string, input WindowsToolInput) (*WindowsToolResult, error) {
	return w.run(ctx, tool, input, true)
}

// RunApproved executes a Windows-native tool after the toolexec pipeline has
// already validated policy, approval binding and invocation hash. It still
// enforces target/scope/topology/validation, pinned checksum, caps accounting
// is owned by the caller, and all secret extraction/redaction/cleanup checks.
func (w *WindowsRunner) RunApproved(ctx context.Context, tool string, input WindowsToolInput) (*WindowsToolResult, error) {
	return w.run(ctx, tool, input, false)
}

func (w *WindowsRunner) run(ctx context.Context, tool string, input WindowsToolInput, enforceApproval bool) (*WindowsToolResult, error) {
	if w == nil || w.Store == nil {
		return nil, fmt.Errorf("%w: store is not configured", ErrWindowsNativeUnavailable)
	}
	if w.WinRM == nil {
		return nil, fmt.Errorf("%w: winrm client is not configured", ErrWindowsNativeUnavailable)
	}
	if w.Vault == nil {
		return nil, fmt.Errorf("%w: vault is not configured", ErrWindowsNativeUnavailable)
	}
	if err := validateWindowsToolInput(tool, &input); err != nil {
		return nil, err
	}
	// Validate policy/topology/scope/asset before approval request.
	resolved, err := w.WinRM.ValidateTarget(ctx, input.Target)
	if err != nil {
		return nil, err
	}
	input.Target = resolved.Target
	spec, ok := w.toolSpec(tool)
	if !ok || strings.TrimSpace(spec.BinaryName) == "" || strings.TrimSpace(spec.SHA256) == "" || len(spec.SHA256) != 64 {
		return nil, fmt.Errorf("%w: pinned %s binary checksum unavailable (operator must stage a verified tool binary spec)", ErrWindowsNativeUnavailable, tool)
	}
	scopeRules, serr := w.Store.ListScopeRules(ctx, input.EngagementID)
	if serr != nil {
		return nil, fmt.Errorf("%w: load scope rules: %v", ErrWindowsNativeUnavailable, serr)
	}
	scopeHash := canonicalScopeRulesHash(scopeRules)
	class := windowsToolClass(tool, input.Action)
	hash, canonical, err := windowsApprovalHash(w, tool, class, input, resolved, spec, scopeHash)
	if err != nil {
		return nil, err
	}
	approvals := w.Approvals
	if approvals == nil && w.Manager != nil {
		approvals = w.Manager.Approvals
	}
	if enforceApproval {
		aid := strings.TrimSpace(input.ApprovalID)
		ah := strings.TrimSpace(input.ApprovalHash)
		if (aid == "") != (ah == "") {
			return nil, errors.New("services: approval_id and approval_hash must be provided together")
		}
		if aid == "" {
			if approvals == nil {
				return nil, errors.New("services: approval service is not configured")
			}
			desc := fmt.Sprintf("windows-native %s %s engagement=%s target=%s domain=%s dc=%s service=%s user=%s collection=%s reset_vm=%t snapshot=%s",
				tool, input.Action, input.EngagementID, input.Target.Host, input.Domain, input.DC, input.Service,
				firstNonEmpty(input.Username, input.User), input.Collection, input.ResetVM, input.Snapshot)
			desc = w.redactor().RedactString(desc)
			pending, rerr := approvals.RequestApproval(ctx, ApprovalRequest{
				ApprovalKind: domain.ApprovalKindServiceAction,
				EngagementID: input.EngagementID, RunID: input.RunID, NodeID: input.NodeID,
				SessionID:          input.SessionID,
				Description:        desc,
				Risk:               "high",
				ProposedActionJSON: canonical,
				BlastRadiusJSON:    fmt.Sprintf(`{"actions":1,"profile":"lab-windows","engagement_id":%s,"target":%s}`, quoteJSON(input.EngagementID), quoteJSON(input.Target.Host)),
				CleanupPlanJSON:    `{"cleanup_kind":"windows_remote_dir","vm_snapshot_reset":true}`,
				ApprovalHash:       hash,
			})
			if rerr != nil {
				return nil, rerr
			}
			return nil, &StepUpRequiredError{
				Class: class, ApprovalID: pending.ID, ApprovalHash: hash,
				RequiredClasses: []string{class},
				Reason:          fmt.Sprintf("step-up class %q requires explicit approval", class),
			}
		}
		if ah != hash {
			return nil, approval.ErrApprovalHashMismatch
		}
		if approvals == nil {
			return nil, errors.New("services: approval service is not configured")
		}
		// Actions cap is checked before approval consumption/side effects; release
		// the reserved cap if approval consumption fails.
		if w.Caps == nil {
			return nil, errors.New("services: cap tracker is not configured for actions")
		}
		if err := w.Caps.IncrementAndCheck(ctx, input.EngagementID, input.RunID, domain.CapMetricActions, 1); err != nil {
			if errors.Is(err, policy.ErrCapExceeded) {
				var ce *policy.CapExceededError
				limit := 0
				if errors.As(err, &ce) && ce != nil {
					limit = ce.Limit
				}
				w.appendEvent(ctx, input, "cap_reached", map[string]any{
					"engagement_id": input.EngagementID, "run_id": input.RunID, "node_id": input.NodeID,
					"metric": "actions", "limit": limit,
				})
			}
			return nil, err
		}
		releaseCap := func() {
			if w.Caps != nil && w.Caps.Store != nil {
				_ = w.Caps.Store.ReleaseCapCounter(ctx, input.EngagementID, input.RunID, domain.CapMetricActions, 1, w.now())
			}
		}
		ref := "windows_tool:" + tool + ":" + input.Action
		if input.RunID != "" {
			ref += ":" + input.RunID
		}
		if _, cerr := approvals.ConsumeApproval(ctx, aid, ah, "service", ref); cerr != nil {
			releaseCap()
			return nil, cerr
		}
	}
	command := fixedWindowsCommand(tool, spec.BinaryName, input)
	req := winrm.RunRequest{
		Target:        input.Target,
		Action:        input.Action,
		BinaryName:    spec.BinaryName,
		BinarySHA256:  strings.ToLower(spec.SHA256),
		Command:       command,
		CredentialRef: firstNonEmpty(input.WinRMCredentialRef, input.CredentialRef),
		Timeout:       time.Duration(defaultWindowsTimeout(input.TimeoutS)) * time.Second,
	}
	if tool == "sharphound" {
		if input.Zip {
			req.DownloadPaths = []string{"sharphound.zip"}
		} else {
			// SharpHound without zip writes JSON files named by collection;
			// expose a deterministic bounded set in the remote work dir.
			req.DownloadPaths = []string{"users.json", "groups.json", "computers.json", "domains.json"}
		}
	}
	result, err := w.WinRM.Run(ctx, req)
	if err != nil {
		return nil, err
	}
	out := &WindowsToolResult{
		Tool: tool, Action: input.Action, ExitCode: result.ExitCode,
		Output: string(result.Stdout), Stderr: string(result.Stderr),
		Files: result.Files, CleanupDone: result.CleanupVerified,
	}
	redactor := w.redactor()
	// Extract and seal secrets in the vault; register exact values with the
	// redactor before returning/persisting anything.
	raw := result.RawOutput()
	secrets := ExtractWindowsSecrets(tool, input.Action, string(raw.Stdout), string(raw.Stderr), raw.Files)
	for _, s := range secrets {
		meta, _ := json.Marshal(map[string]any{
			"source": tool, "action": input.Action, "format": s.Format,
			"provenance_session_id": input.SessionID, "provenance_run_id": input.RunID,
		})
		cred, cerr := w.Vault.AddCredential(ctx, vault.AddCredentialInput{
			EngagementID: input.EngagementID, Kind: s.Kind, Principal: s.Principal,
			Domain: s.Domain, Target: input.Target.Host, Secret: []byte(s.Secret),
			MetadataJSON: string(meta), ProvenanceInvocationID: s.InvocationID,
			SourceHost: input.Target.Host,
		})
		if cerr != nil {
			return nil, fmt.Errorf("services: store extracted windows secret failed")
		}
		redactor.AddSecret(s.Secret)
		out.VaultRefs = append(out.VaultRefs, cred.ID)
	}
	out.Output = redactor.RedactString(out.Output)
	out.Stderr = redactor.RedactString(out.Stderr)
	for name, data := range out.Files {
		out.Files[name] = redactor.RedactBytes(data)
	}
	if input.ResetVM {
		if err := w.ResetWindowsVMForEngagement(ctx, input.EngagementID, input.SessionID, input.Snapshot); err != nil {
			return out, fmt.Errorf("services: windows tool cleanup snapshot reset failed: %w", err)
		}
		out.VMReset = true
	}
	w.appendEvent(ctx, input, "windows_tool_run", map[string]any{
		"engagement_id": input.EngagementID, "run_id": input.RunID, "node_id": input.NodeID,
		"session_id": input.SessionID, "tool": tool, "action": input.Action,
		"exit_code": result.ExitCode, "vault_refs": out.VaultRefs,
		"cleanup_verified": out.CleanupDone, "vm_reset": out.VMReset,
	})
	return out, nil
}

func (w *WindowsRunner) appendEvent(ctx context.Context, input WindowsToolInput, kind string, payload map[string]any) {
	if w == nil || w.Store == nil {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	var runPtr *string
	if input.RunID != "" {
		runPtr = &input.RunID
	}
	_, _ = w.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: w.now(), Kind: kind,
		ActorType: domain.EventActorSystem, ActorID: "windows-runner", NodeID: input.NodeID,
		PayloadJSON: w.redactor().RedactString(string(raw)),
	})
}

// ResetWindowsVM is retained for compatibility but requires the caller to
// provide engagement context via ResetWindowsVMForEngagement.
func (w *WindowsRunner) ResetWindowsVM(ctx context.Context, sessionID, snapshot string) error {
	return fmt.Errorf("%w: engagement_id is required for VM snapshot reset", ErrWindowsNativeUnavailable)
}

func (w *WindowsRunner) ResetWindowsVMForEngagement(ctx context.Context, engagementID, sessionID, snapshot string) error {
	if snapshot == "" {
		snapshot = "clean"
	}
	if w == nil || w.Manager == nil || w.Manager.Store == nil {
		return fmt.Errorf("%w: service manager is not configured", ErrWindowsNativeUnavailable)
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return fmt.Errorf("%w: engagement_id is required for VM snapshot reset", ErrWindowsNativeUnavailable)
	}
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("%w: VM session id is required for snapshot reset", ErrWindowsNativeUnavailable)
	}
	s, err := w.Manager.Store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if s.EngagementID != engagementID {
		return fmt.Errorf("%w: VM session %s does not belong to engagement %s", ErrWindowsNativeUnavailable, sessionID, engagementID)
	}
	if s.Provider != domain.SessionProviderQemu || s.Kind != domain.SessionKindVM || s.ImageRef != runtime.WindowsBaseImage {
		return fmt.Errorf("%w: session %s is not a QEMU Windows VM", ErrWindowsNativeUnavailable, sessionID)
	}
	if domain.ServiceProfileFromSessionMetadata(s.MetadataJSON) != "windows" {
		return fmt.Errorf("%w: session %s is not a registered windows service VM", ErrWindowsNativeUnavailable, sessionID)
	}
	rt, err := w.Manager.runtimeFor(domain.SessionProviderQemu)
	if err != nil {
		return err
	}
	ref := w.Manager.workloadRef(*s, nil)
	if err := rt.Reset(ctx, ref, snapshot); err != nil {
		return fmt.Errorf("%w: reset QEMU Windows VM snapshot: %v", ErrWindowsNativeUnavailable, err)
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (w *WindowsRunner) RunRubeus(ctx context.Context, input WindowsToolInput) (*WindowsToolResult, error) {
	return w.Run(ctx, "rubeus", input)
}

func (w *WindowsRunner) RunMimikatz(ctx context.Context, input WindowsToolInput) (*WindowsToolResult, error) {
	return w.Run(ctx, "mimikatz", input)
}

func (w *WindowsRunner) RunSharpHound(ctx context.Context, input WindowsToolInput) (*WindowsToolResult, error) {
	return w.Run(ctx, "sharphound", input)
}

func validateWindowsToolAction(tool, action, collection string) error {
	switch tool {
	case "rubeus":
		if _, ok := phase3.LookupRubeusAction(action); !ok {
			return &DeniedError{Reason: fmt.Sprintf("rubeus action %q is not allowlisted", action)}
		}
	case "mimikatz":
		if _, ok := phase3.LookupMimikatzCommand(action); !ok {
			return &DeniedError{Reason: fmt.Sprintf("mimikatz action %q is not allowlisted", action)}
		}
	case "sharphound":
		if action != "" && action != "collect" {
			return &DeniedError{Reason: fmt.Sprintf("sharphound action %q is not allowlisted", action)}
		}
		switch collection {
		case "Default", "All", "DCOnly", "Session", "ACL", "Group", "Trusts", "Container", "":
		default:
			return &DeniedError{Reason: fmt.Sprintf("sharphound collection %q is not allowlisted", collection)}
		}
	default:
		return &DeniedError{Reason: fmt.Sprintf("windows tool %q is not allowlisted", tool)}
	}
	return nil
}

func fixedWindowsCommand(tool, binary string, input WindowsToolInput) []string {
	cmd := []string{binary}
	switch tool {
	case "rubeus":
		cmd = append(cmd, input.Action)
		if input.Domain != "" {
			cmd = append(cmd, "/domain:"+input.Domain)
		}
		if input.DC != "" {
			cmd = append(cmd, "/dc:"+input.DC)
		}
		if input.Service != "" {
			cmd = append(cmd, "/service:"+input.Service)
		}
		if input.Username != "" {
			cmd = append(cmd, "/user:"+input.Username)
		} else if input.User != "" {
			cmd = append(cmd, "/user:"+input.User)
		}
	case "mimikatz":
		if spec, ok := phase3.LookupMimikatzCommand(input.Action); ok {
			cmd = append(cmd, strings.Fields(spec.Command)...)
		} else {
			cmd = append(cmd, input.Action)
		}
		if input.Domain != "" {
			cmd = append(cmd, "/domain:"+input.Domain)
		}
		if input.DC != "" {
			cmd = append(cmd, "/dc:"+input.DC)
		}
		if input.Username != "" {
			cmd = append(cmd, "/user:"+input.Username)
		} else if input.User != "" {
			cmd = append(cmd, "/user:"+input.User)
		}
	case "sharphound":
		cmd = append(cmd, "-c", input.Collection)
		if input.Domain != "" {
			cmd = append(cmd, "-d", input.Domain)
		}
		if input.DC != "" {
			cmd = append(cmd, "--dc", input.DC)
		}
		if input.Zip {
			cmd = append(cmd, "--zipfilename", "sharphound.zip")
		}
	}
	return cmd
}

func defaultWindowsTimeout(timeoutS int) int {
	if timeoutS <= 0 {
		return 120
	}
	if timeoutS > 600 {
		return 600
	}
	return timeoutS
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ExtractWindowsSecrets parses bounded NTLM hashes, passwords and Kerberos
// ticket/hash lines from Windows-native tool output for transient vault
// storage and redaction. It never returns arbitrary shell output.
type WindowsSecret struct {
	Kind         domain.CredentialKind
	Principal    string
	Domain       string
	Secret       string
	Format       string
	InvocationID string
}

var (
	windowsNTLMPairRe = regexp.MustCompile(`(?im)\*?\s*(?:NTLM(?:v[12])?|Hash)\s*[:=]\s*\*?([0-9a-f]{32}(?::[0-9a-f]{32})?)`)
	windowsPasswordRe = regexp.MustCompile(`(?im)^\s*\*?\s*(?:Password|Senha)\s*[:=]\s*\*?(\S.{0,127}?)\s*$`)
	windowsKrbTGSRe   = regexp.MustCompile(`(?i)(\$krb5tgs\$[^\s"'<>]+)`)
	windowsKrbASREPRe = regexp.MustCompile(`(?i)(\$krb5asrep\$[^\s"']+)`)
	windowsUserRe     = regexp.MustCompile(`(?im)^\s*(?:User Name|Username|Principal)\s*[:=]\s*([A-Za-z0-9._-]+)\s*$`)
	windowsDomainRe   = regexp.MustCompile(`(?im)^\s*Domain\s*[:=]\s*([A-Za-z0-9.-]+)\s*$`)
)

func ExtractWindowsSecrets(tool, action, stdout, stderr string, files map[string][]byte) []WindowsSecret {
	var text strings.Builder
	text.WriteString(stdout)
	text.WriteString("\n")
	text.WriteString(stderr)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if len(files[name]) <= 1<<20 && isLikelyText(files[name]) {
			text.WriteString("\n")
			text.Write(files[name])
		}
	}
	content := text.String()
	user := ""
	if m := windowsUserRe.FindStringSubmatch(content); len(m) > 1 {
		user = m[1]
	}
	dom := ""
	if m := windowsDomainRe.FindStringSubmatch(content); len(m) > 1 {
		dom = m[1]
	}
	seen := map[string]bool{}
	var out []WindowsSecret
	add := func(s WindowsSecret) {
		key := string(s.Kind) + "|" + s.Secret
		if s.Secret == "" || seen[key] || len(out) >= 32 {
			return
		}
		seen[key] = true
		out = append(out, s)
	}
	for _, m := range windowsNTLMPairRe.FindAllStringSubmatch(content, 16) {
		add(WindowsSecret{Kind: domain.CredentialNTLMHash, Principal: user, Domain: dom, Secret: m[1], Format: "ntlm"})
	}
	for _, m := range windowsPasswordRe.FindAllStringSubmatch(content, 16) {
		pw := strings.TrimSpace(m[1])
		if pw == "" || strings.EqualFold(pw, "(null)") || strings.HasPrefix(pw, "[REDACTED]") {
			continue
		}
		add(WindowsSecret{Kind: domain.CredentialPassword, Principal: user, Domain: dom, Secret: pw, Format: "plaintext"})
	}
	for _, m := range windowsKrbTGSRe.FindAllStringSubmatch(content, 16) {
		add(WindowsSecret{Kind: domain.CredentialKerberosTGS, Principal: user, Domain: dom, Secret: m[1], Format: "krb5tgs"})
	}
	for _, m := range windowsKrbASREPRe.FindAllStringSubmatch(content, 16) {
		add(WindowsSecret{Kind: domain.CredentialKerberosTGT, Principal: user, Domain: dom, Secret: m[1], Format: "krb5asrep"})
	}
	return out
}

func isLikelyText(data []byte) bool {
	for _, b := range data {
		if b == 0 {
			return false
		}
	}
	return true
}

func handleWindowsAction(ctx context.Context, ac *actionContext) (map[string]any, error) {
	switch ac.action {
	case "start", "health", "status":
		return map[string]any{"status": "running", "provider": "qemu", "vm": ac.session.VMID}, nil
	case "rotate":
		ref, err := ac.m.rotateSessionToken(ctx, ac.session, ac.profile, ac.actionID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"rotated": true, "token_ref": ref}, nil
	case "stop":
		ac.stopAfter = true
		return map[string]any{"status": "stopping"}, nil
	default:
		return nil, fmt.Errorf("services: unsupported windows action %q", ac.action)
	}
}

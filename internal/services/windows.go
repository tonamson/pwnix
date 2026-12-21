package services

import (
	"context"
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

// DefaultWindowsToolSpecs returns the canonical tool binary names. SHA-256
// values are filled by the verified image build (Task 2); an empty checksum
// fails closed instead of guessing or fabricating a binary hash.
func DefaultWindowsToolSpecs() map[string]WindowsToolSpec {
	return map[string]WindowsToolSpec{
		"rubeus":     {BinaryName: "Rubeus.exe"},
		"mimikatz":   {BinaryName: "Mimikatz.exe"},
		"sharphound": {BinaryName: "SharpHound.exe"},
	}
}

// WindowsToolInput is one approved Windows-native tool run.
type WindowsToolInput struct {
	EngagementID  string
	RunID         string
	NodeID        string
	SessionID     string
	Target        winrm.Target
	Action        string
	Domain        string
	DC            string
	Service       string
	Username      string
	User          string
	TicketRef     string
	CredentialRef string
	Collection    string
	Zip           bool
	TimeoutS      int
	ApprovalID    string
	ApprovalHash  string
	ResetVM       bool
	Snapshot      string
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

func windowsApprovalHash(w *WindowsRunner, tool string, class string, input WindowsToolInput) (string, string, error) {
	args := map[string]any{
		"tool": tool, "action": input.Action, "domain": input.Domain, "dc": input.DC,
		"service": input.Service, "username": input.Username, "user": input.User,
		"ticket_ref": input.TicketRef, "credential_ref": input.CredentialRef,
		"collection": input.Collection, "zip": input.Zip,
		"target_host": input.Target.Host, "target_port": input.Target.Port,
		"target_segment": input.Target.SegmentID, "session_id": input.SessionID,
		"run_id": input.RunID, "node_id": input.NodeID,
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
		NetworkMode:     "lab_windows",
		CredentialScope: input.CredentialRef,
		ServiceRefs:     []string{"windows", input.SessionID},
		ActionRefs:      []string{input.Action},
		Extra: map[string]string{
			"tool": tool, "action": input.Action, "domain": input.Domain, "dc": input.DC,
			"target_host": input.Target.Host, "target_segment": input.Target.SegmentID,
			"profile": "lab-windows", "collection": input.Collection,
		},
	})
	if err != nil {
		return "", "", err
	}
	return hash, canonical, nil
}

// Run executes one Windows-native tool through WinRM with shared step-up
// approval, actions caps, pinned binary checks and vault secret extraction.
func (w *WindowsRunner) Run(ctx context.Context, tool string, input WindowsToolInput) (*WindowsToolResult, error) {
	if w == nil || w.Store == nil {
		return nil, fmt.Errorf("%w: store is not configured", ErrWindowsNativeUnavailable)
	}
	if w.WinRM == nil {
		return nil, fmt.Errorf("%w: winrm client is not configured", ErrWindowsNativeUnavailable)
	}
	if w.Vault == nil {
		return nil, fmt.Errorf("%w: vault is not configured", ErrWindowsNativeUnavailable)
	}
	if strings.TrimSpace(input.EngagementID) == "" {
		input.EngagementID = input.Target.EngagementID
	}
	if input.Target.EngagementID == "" {
		input.Target.EngagementID = input.EngagementID
	}
	if input.Target.SessionID == "" {
		input.Target.SessionID = input.SessionID
	}
	if input.Target.RunID == "" {
		input.Target.RunID = input.RunID
	}
	if input.Target.NodeID == "" {
		input.Target.NodeID = input.NodeID
	}
	if err := validateWindowsToolAction(tool, input.Action, input.Collection); err != nil {
		return nil, err
	}
	// Validate policy/topology/scope/asset before approval request.
	resolved, err := w.WinRM.ValidateTarget(ctx, input.Target)
	if err != nil {
		return nil, err
	}
	input.Target = resolved.Target
	spec, ok := w.toolSpec(tool)
	if !ok || strings.TrimSpace(spec.BinaryName) == "" || strings.TrimSpace(spec.SHA256) == "" {
		return nil, fmt.Errorf("%w: pinned %s binary checksum unavailable (pwnix-lab-wine:local image not verified in this build)", ErrWindowsNativeUnavailable, tool)
	}
	class := windowsToolClass(tool, input.Action)
	hash, _, err := windowsApprovalHash(w, tool, class, input)
	if err != nil {
		return nil, err
	}
	approvals := w.Approvals
	if approvals == nil && w.Manager != nil {
		approvals = w.Manager.Approvals
	}
	aid := strings.TrimSpace(input.ApprovalID)
	ah := strings.TrimSpace(input.ApprovalHash)
	if (aid == "") != (ah == "") {
		return nil, errors.New("services: approval_id and approval_hash must be provided together")
	}
	if aid == "" {
		if approvals == nil {
			return nil, errors.New("services: approval service is not configured")
		}
		pending, rerr := approvals.RequestApproval(ctx, ApprovalRequest{
			ApprovalKind: domain.ApprovalKindServiceAction,
			EngagementID: input.EngagementID, RunID: input.RunID, NodeID: input.NodeID,
			SessionID:          input.SessionID,
			Description:        fmt.Sprintf("windows-native %s %s", tool, input.Action),
			Risk:               "high",
			ProposedActionJSON: `{"tool":` + quoteJSON(tool) + `,"action":` + quoteJSON(input.Action) + `,"target":` + quoteJSON(input.Target.Host) + `,"credential_ref":` + quoteJSON(input.CredentialRef) + `}`,
			BlastRadiusJSON:    `{"actions":1,"profile":"lab-windows"}`,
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
	ref := "windows_tool:" + tool + ":" + input.Action
	if input.RunID != "" {
		ref += ":" + input.RunID
	}
	if _, cerr := approvals.ConsumeApproval(ctx, aid, ah, "service", ref); cerr != nil {
		return nil, cerr
	}
	// Actions cap is enforced before any tool side effect.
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
	command := fixedWindowsCommand(tool, spec.BinaryName, input)
	req := winrm.RunRequest{
		Target:        input.Target,
		Action:        input.Action,
		BinaryName:    spec.BinaryName,
		BinarySHA256:  strings.ToLower(spec.SHA256),
		Command:       command,
		CredentialRef: input.CredentialRef,
		Timeout:       time.Duration(defaultWindowsTimeout(input.TimeoutS)) * time.Second,
	}
	if tool == "sharphound" {
		req.DownloadPaths = []string{"sharphound.zip"}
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
		if err := w.ResetWindowsVM(ctx, input.SessionID, input.Snapshot); err != nil {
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

func (w *WindowsRunner) ResetWindowsVM(ctx context.Context, sessionID, snapshot string) error {
	if snapshot == "" {
		snapshot = "clean"
	}
	if w == nil || w.Manager == nil {
		return fmt.Errorf("%w: service manager is not configured", ErrWindowsNativeUnavailable)
	}
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("%w: VM session id is required for snapshot reset", ErrWindowsNativeUnavailable)
	}
	s, err := w.Manager.Store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if s.Provider != domain.SessionProviderQemu {
		return fmt.Errorf("%w: session %s is not a QEMU Windows VM", ErrWindowsNativeUnavailable, sessionID)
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
		if action == "" {
			action = "collect"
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
	case "mimikatz":
		cmd = append(cmd, input.Action)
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
	windowsNTLMPairRe = regexp.MustCompile(`(?im)(?:NTLM|Hash)\s*[:=]\s*([0-9a-f]{32}(?::[0-9a-f]{32})?)`)
	windowsPasswordRe = regexp.MustCompile(`(?im)^\s*(?:Password|Senha)\s*[:=]\s*(\S.{0,127})\s*$`)
	windowsKrbTGSRe   = regexp.MustCompile(`(?i)(\$krb5tgs\$[^\s"']+)`)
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

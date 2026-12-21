package cryptotools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/campaign"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// KeyScanSourceRequest is the bounded non-secret key-source resolution input.
type KeyScanSourceRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	ArtifactID   string
	Source       string
	Path         string
	KindHint     string
}

// KeyScanSource resolves approved local/artifact bytes for crypto_key_scan.
type KeyScanSource interface {
	Resolve(ctx context.Context, req KeyScanSourceRequest) ([]byte, error)
}

// ImageStatusFunc reports runtime availability of a lazy chain image. When
// nil, the digest-pinned manifest is treated as the verified baseline; wiring
// can inject a runtime checker to fail closed on missing images.
type ImageStatusFunc func(ctx context.Context, chain impactproof.Chain) (available bool, reason string)

// LabVerifier verifies that labID is an active, isolated lab record bound to
// the engagement and run. Task 10 can inject a verifier backed by the Task 6
// crypto lab provisioner; when nil, the executor verifies the persisted
// campaign_labs record (status, engagement, run and isolation markers).
type LabVerifier interface {
	VerifyLabContext(ctx context.Context, labID, engagementID, runID string) error
}

// LabVerifierFunc adapts a function to LabVerifier.
type LabVerifierFunc func(ctx context.Context, labID, engagementID, runID string) error

// VerifyLabContext implements LabVerifier.
func (f LabVerifierFunc) VerifyLabContext(ctx context.Context, labID, engagementID, runID string) error {
	return f(ctx, labID, engagementID, runID)
}

// SecretResolver resolves a non-secret password_ref to a transient passphrase.
// The resolved value is never placed in args, output or errors.
type SecretResolver func(ctx context.Context, ref string) (string, error)

// Executor carries the injected services used by the V5 crypto internal tool
// handlers. Handlers never shell out, never accept arbitrary RPC URLs/commands
// and never expose key material in args, output or errors.
type Executor struct {
	Store          *store.Store
	Evidence       *evidence.Service
	Scanner        *cryptoproof.Scanner
	KeyScanSource  KeyScanSource
	Impact         *impactproof.Service
	Sweep          *impactproof.Executor
	Adapters       map[impactproof.Chain]impactproof.ChainAdapter
	Inspectors     map[impactproof.Chain]impactproof.Inspector
	Approvals      *approval.Service
	Now            func() time.Time
	SecretResolver SecretResolver
	ImageStatus    ImageStatusFunc
	LabVerifier    LabVerifier
}

type labContextKey struct{}
type labContextValue struct{ labID string }

// WithLabContext attaches an untrusted lab_id hint to ctx. The hint is never
// sufficient by itself: handleKeyScan must verify it through LabVerifier or the
// persisted isolated lab record before lab_replay can scan.
func WithLabContext(ctx context.Context, labID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	labID = strings.TrimSpace(labID)
	if labID == "" {
		labID = "lab-context"
	}
	return context.WithValue(ctx, labContextKey{}, labContextValue{labID: labID})
}

// LabContextID returns the lab id attached with WithLabContext.
func LabContextID(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(labContextKey{}).(labContextValue)
	if !ok || strings.TrimSpace(v.labID) == "" {
		return "", false
	}
	return v.labID, true
}

func (e *Executor) nowUTC() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func labContextError(reason string) error {
	if strings.TrimSpace(reason) == "" {
		reason = "lab_replay requires a verified isolated lab context"
	}
	return &engine.RolePolicyError{
		Role:   agents.RoleLabReplay,
		Code:   engine.RolePolicyCodeLabContextRequired,
		Reason: reason,
	}
}

func (e *Executor) verifyStoredLabContext(ctx context.Context, labID, engagementID, runID string) error {
	if e == nil || e.Store == nil {
		return errors.New("lab store is not configured")
	}
	lab, err := e.Store.GetCampaignLab(ctx, labID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("lab record not found")
		}
		return err
	}
	if err := lab.Validate(); err != nil {
		return errors.New("stored lab record is invalid")
	}
	if lab.EngagementID != engagementID {
		return errors.New("lab belongs to a foreign engagement")
	}
	switch lab.Status {
	case domain.LabReady, domain.LabRunning, domain.LabVerified:
	default:
		return fmt.Errorf("lab status %s is not ready/running/verified", lab.Status)
	}
	if _, err := campaign.ParseLabSpec(lab.SpecJSON); err != nil {
		return errors.New("stored lab spec is invalid: " + sanitizeErrorText(err.Error()))
	}
	refs := map[string]any{}
	if strings.TrimSpace(lab.RuntimeRefsJSON) != "" {
		if err := json.Unmarshal([]byte(lab.RuntimeRefsJSON), &refs); err != nil {
			return errors.New("lab runtime refs are malformed")
		}
	}
	internalNet, ok := refs["internal_network"].(bool)
	if !ok || !internalNet {
		return errors.New("lab record is not marked internal_network=true")
	}
	egress, ok := refs["external_egress"].(bool)
	if !ok || egress {
		return errors.New("lab record is not marked external_egress=false")
	}
	env, ok := refs["environment"].(string)
	if !ok || strings.TrimSpace(env) != "lab" {
		return errors.New("lab record environment must be explicitly lab")
	}
	rawNetwork, ok := refs["network"].(string)
	network := strings.TrimSpace(rawNetwork)
	if !ok || network == "" || rawNetwork != network || len(network) > 128 {
		return errors.New("lab record has no isolated internal network")
	}
	for i, r := range network {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case (r == '-' || r == '_' || r == '.') && i > 0 && i < len(network)-1:
		default:
			return errors.New("lab record network name is malformed")
		}
	}
	lowerNetwork := strings.ToLower(network)
	for _, bad := range []string{"public", "default", "host", "bridge", "nat", "egress", "external"} {
		if strings.Contains(lowerNetwork, bad) {
			return errors.New("lab record network is not an isolated internal network")
		}
	}
	if !strings.HasPrefix(lowerNetwork, "pwnix-") &&
		!strings.Contains(lowerNetwork, "lab") &&
		!strings.Contains(lowerNetwork, "isolated") &&
		!strings.Contains(lowerNetwork, "internal") &&
		!strings.Contains(lowerNetwork, "private") {
		return errors.New("lab record network name is not an explicit isolated lab network")
	}
	rawLabels, labelsPresent := refs["labels"]
	if !labelsPresent {
		return errors.New("lab record isolation labels are missing")
	}
	labels, ok := rawLabels.(map[string]any)
	if !ok || labels == nil {
		return errors.New("lab record isolation labels are malformed")
	}
	rawIso, isoPresent := labels["lab.isolation"]
	if !isoPresent {
		return errors.New("lab record isolation label is missing")
	}
	iso, ok := rawIso.(string)
	if !ok || iso != "internal" {
		return errors.New("lab record isolation label is not internal")
	}
	boundRun := ""
	if rawRun, exists := refs["run_id"]; exists {
		s, ok := rawRun.(string)
		if !ok {
			return errors.New("lab run_id binding is malformed")
		}
		boundRun = strings.TrimSpace(s)
	}
	planRun := ""
	if strings.TrimSpace(lab.PlanID) != "" {
		plan, perr := e.Store.GetCampaignPlan(ctx, lab.PlanID)
		if perr != nil {
			if !errors.Is(perr, store.ErrNotFound) {
				return perr
			}
		} else {
			if plan.EngagementID != engagementID {
				return errors.New("lab plan belongs to a foreign engagement")
			}
			planRun = strings.TrimSpace(plan.RunID)
		}
	}
	if boundRun != "" && planRun != "" && boundRun != planRun {
		return errors.New("lab runtime run_id does not match plan run_id")
	}
	if boundRun == "" {
		boundRun = planRun
	}
	if strings.TrimSpace(runID) == "" || boundRun == "" || boundRun != strings.TrimSpace(runID) {
		return errors.New("lab run binding does not match")
	}
	return nil
}

func (e *Executor) verifyLabContext(ctx context.Context, req engine.InternalToolRequest, args KeyScanArgs) (string, error) {
	labID, ok := LabContextID(ctx)
	if !ok || strings.TrimSpace(labID) == "" {
		return "", labContextError("lab_replay requires an isolated lab context hint")
	}
	reqRunID := strings.TrimSpace(req.RunID)
	argsRunID := strings.TrimSpace(args.RunID)
	if reqRunID == "" {
		return "", labContextError("lab_replay requires the authoritative request run_id")
	}
	if argsRunID != "" && argsRunID != reqRunID {
		return "", labContextError("lab_replay run_id does not match the authoritative request run")
	}
	runID := reqRunID
	if strings.TrimSpace(args.EngagementID) == "" || runID == "" {
		return "", labContextError("lab_replay requires a verified lab engagement and run binding")
	}
	if e != nil && e.LabVerifier != nil {
		if err := e.LabVerifier.VerifyLabContext(ctx, labID, args.EngagementID, runID); err != nil {
			return "", labContextError("lab_replay lab verifier rejected context: " + sanitizeErrorText(err.Error()))
		}
		return labID, nil
	}
	if err := e.verifyStoredLabContext(ctx, labID, args.EngagementID, runID); err != nil {
		return "", labContextError("lab_replay requires a verified isolated lab context: " + sanitizeErrorText(err.Error()))
	}
	return labID, nil
}

func roleAllowed(toolName, role string) bool {
	for _, r := range cryptoToolRoles(toolName) {
		if r == role {
			return true
		}
	}
	return false
}

// Execute runs one crypto internal tool invocation with strict schema, role
// and lab-context enforcement.
func (e *Executor) Execute(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return e.execute(ctx, req.ToolName, req)
}

func (e *Executor) execute(ctx context.Context, toolName string, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
	toolName = strings.TrimSpace(toolName)
	if toolName == "" {
		toolName = strings.TrimSpace(req.ToolName)
	}
	if toolName == "" {
		return engine.InternalToolResult{}, errors.New("cryptotools: tool name is required")
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		return engine.InternalToolResult{}, errors.New("cryptotools: role is required")
	}
	req.Role = role
	req.ToolName = toolName
	if !roleAllowed(toolName, role) {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: tool %q is not allowed for role %q", toolName, role)
	}
	canonical, err := ValidateArgs(toolName, json.RawMessage(req.CanonicalArgs))
	if err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: %s: %w", toolName, err)
	}
	switch toolName {
	case ToolKeyScan:
		args, err := parseKeyScanArgs(canonical)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		return e.handleKeyScan(ctx, req, args)
	case ToolWalletInspect:
		args, err := parseWalletInspectArgs(canonical)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		return e.handleWalletInspect(ctx, req, args)
	case ToolSweepPlan:
		args, err := parseSweepPlanArgs(canonical)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		return e.handleSweepPlan(ctx, req, args)
	case ToolSweepExecute:
		args, err := parseSweepExecuteArgs(canonical)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		return e.handleSweepExecute(ctx, req, args)
	case ToolSweepVerify:
		args, err := parseSweepVerifyArgs(canonical)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		return e.handleSweepVerify(ctx, req, args)
	case ToolCapabilityProbe:
		args, err := parseCapabilityProbeArgs(canonical)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		return e.handleCapabilityProbe(ctx, req, args)
	default:
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: unknown tool %q", toolName)
	}
}

func marshalResult(v any) (engine.InternalToolResult, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: encode result: %w", err)
	}
	return engine.InternalToolResult{Output: string(data)}, nil
}

type capabilitySkipOutput struct {
	Status     string `json:"status"`
	Capability string `json:"capability,omitempty"`
	Reason     string `json:"reason"`
}

func normalizeSkipReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return CapabilityUnavailable("unknown")
	}
	if strings.HasPrefix(reason, "capability_unavailable:") || strings.HasPrefix(reason, "skipped:") {
		return reason
	}
	return CapabilityUnavailable(reason)
}

func capabilitySkipResult(capability, reason string) engine.InternalToolResult {
	data, _ := json.Marshal(capabilitySkipOutput{
		Status:     "capability_unavailable",
		Capability: capability,
		Reason:     normalizeSkipReason(reason),
	})
	return engine.InternalToolResult{Output: string(data)}
}

func capabilityReason(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	if errors.Is(err, cryptoproof.ErrRPCNotConfigured) {
		return CapabilityUnavailable(SkipRPCNotConfigured), true
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	idx := strings.Index(lower, "capability_unavailable:")
	if idx < 0 {
		return "", false
	}
	rest := msg[idx:]
	for i, r := range rest {
		if r == ' ' || r == ':' && i > len("capability_unavailable:") || r == '\n' || r == '\t' {
			rest = rest[:i]
			break
		}
	}
	return normalizeSkipReason(rest), true
}

var (
	redactHexPattern = regexp.MustCompile(`[0-9a-fA-F]{64,}`)
)

func sanitizeErrorText(msg string) string {
	msg = secretAssignmentValuePattern.ReplaceAllString(msg, "[REDACTED]")
	msg = secretAssignmentPattern.ReplaceAllString(msg, "[REDACTED]")
	msg = evmKeyPattern.ReplaceAllString(msg, "[REDACTED]")
	msg = redactHexPattern.ReplaceAllString(msg, "[REDACTED]")
	msg = xprvSecretPattern.ReplaceAllString(msg, "[REDACTED]")
	msg = wifSecretPattern.ReplaceAllString(msg, "[REDACTED]")
	msg = solanaSecretPattern.ReplaceAllString(msg, "[REDACTED]")
	msg = solanaKeypairArrayPattern.ReplaceAllString(msg, "[REDACTED]")
	msg = flagValuePattern.ReplaceAllString(msg, "[REDACTED]")
	msg = redactBase64Secrets(msg)
	// Redact BIP39 mnemonic runs from the end so byte spans stay valid.
	runs := mnemonicRuns(msg)
	for i := len(runs) - 1; i >= 0; i-- {
		msg = msg[:runs[i][0]] + "[REDACTED]" + msg[runs[i][1]:]
	}
	return msg
}

func (e *Executor) appendEvent(ctx context.Context, kind, engagementID, proofRunID string, payload map[string]any) error {
	if e == nil || e.Store == nil {
		return nil
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("cryptotools: encode %s event: %w", kind, err)
	}
	ev := domain.Event{
		Kind:        kind,
		ActorType:   domain.EventActorTool,
		ActorID:     "crypto_tools",
		PayloadJSON: string(data),
		Ts:          e.nowUTC(),
	}
	if strings.TrimSpace(proofRunID) != "" {
		r := proofRunID
		ev.RunID = &r
	}
	if _, err := e.Store.AppendEvent(ctx, ev); err != nil {
		return fmt.Errorf("cryptotools: append %s event: %w", kind, err)
	}
	_ = engagementID
	return nil
}

func (e *Executor) inspector(chain impactproof.Chain) impactproof.Inspector {
	if e == nil {
		return nil
	}
	if e.Adapters != nil {
		if a := e.Adapters[chain]; a != nil {
			return a
		}
	}
	if e.Inspectors != nil {
		if i := e.Inspectors[chain]; i != nil {
			return i
		}
	}
	if e.Sweep != nil && e.Sweep.Adapters != nil {
		if a := e.Sweep.Adapters[chain]; a != nil {
			return a
		}
	}
	if e.Impact != nil && e.Impact.Executor != nil && e.Impact.Executor.Adapters != nil {
		if a := e.Impact.Executor.Adapters[chain]; a != nil {
			return a
		}
	}
	return nil
}

func (e *Executor) chainAdapter(chain impactproof.Chain) impactproof.ChainAdapter {
	if e == nil {
		return nil
	}
	if e.Adapters != nil {
		if a := e.Adapters[chain]; a != nil {
			return a
		}
	}
	if e.Sweep != nil && e.Sweep.Adapters != nil {
		if a := e.Sweep.Adapters[chain]; a != nil {
			return a
		}
	}
	if e.Impact != nil && e.Impact.Executor != nil && e.Impact.Executor.Adapters != nil {
		if a := e.Impact.Executor.Adapters[chain]; a != nil {
			return a
		}
	}
	return nil
}

func (e *Executor) sweepExecutor() *impactproof.Executor {
	if e == nil {
		return nil
	}
	if e.Sweep != nil {
		return e.Sweep
	}
	if e.Impact != nil && e.Impact.Executor != nil {
		return e.Impact.Executor
	}
	if e.Store != nil && len(e.Adapters) > 0 {
		return &impactproof.Executor{Store: e.Store, Adapters: e.Adapters, Evidence: e.Evidence, Now: e.Now}
	}
	return nil
}

func (e *Executor) loadAuthorizedEngagement(ctx context.Context, engagementID string) (domain.Engagement, error) {
	if e == nil || e.Store == nil {
		return domain.Engagement{}, errors.New("cryptotools: store is not configured")
	}
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return domain.Engagement{}, fmt.Errorf("cryptotools: load engagement: %w", err)
	}
	if !eng.Authorized(e.nowUTC()) {
		return domain.Engagement{}, errors.New("cryptotools: engagement is not active or outside its authorized validity window")
	}
	if strings.TrimSpace(eng.AuthorizedBy) == "" || strings.TrimSpace(eng.ContractRef) == "" {
		return domain.Engagement{}, errors.New("cryptotools: engagement authorization record is incomplete")
	}
	return *eng, nil
}

func (e *Executor) tokenAllowlist(ctx context.Context, engagementID string) ([]string, error) {
	if e == nil || e.Store == nil {
		return nil, nil
	}
	cfg, err := e.Store.GetCryptoProofConfig(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	raw := strings.TrimSpace(cfg.TokenAllowlistJSON)
	if raw == "" || raw == "[]" {
		return nil, nil
	}
	var out []string
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, errors.New("cryptotools: crypto token allowlist is malformed")
	}
	if err := validateAllowlistArg(out); err != nil {
		return nil, errors.New("cryptotools: crypto token allowlist is invalid")
	}
	return out, nil
}

func (e *Executor) feePolicyFor(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network) (impactproof.FeePolicy, error) {
	caps := policy.DefaultCryptoCaps()
	if e != nil && e.Store != nil {
		cfg, err := e.Store.GetCryptoProofConfig(ctx, engagementID)
		if err == nil {
			caps, err = policy.EffectiveCryptoCaps(*cfg)
			if err != nil {
				return impactproof.FeePolicy{}, fmt.Errorf("%w: %v", impactproof.ErrCapsExceeded, err)
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return impactproof.FeePolicy{}, err
		}
	}
	entry, ok := caps.FeeCaps[string(chain)][string(network)]
	if !ok {
		return impactproof.FeePolicy{}, fmt.Errorf("%w: missing fee cap for %s/%s", impactproof.ErrCapsExceeded, chain, network)
	}
	return impactproof.FeePolicy{
		MaxFeeAtomic:         entry.MaxFeeAtomic,
		MaxPriorityFeeAtomic: entry.MaxPriorityFeeAtomic,
		MaxTotalFeeAtomic:    entry.MaxTotalFeeAtomic,
		MaxFeePercent:        entry.MaxFeePercent,
		MaxSatPerVbyte:       entry.MaxSatPerVbyte,
	}, nil
}

// --- crypto_key_scan ---

type keyScanOutput struct {
	Status     string                       `json:"status"`
	Capability string                       `json:"capability,omitempty"`
	Reason     string                       `json:"reason,omitempty"`
	Findings   []domain.CryptoWalletFinding `json:"findings"`
	Captures   []domain.EvidenceCapture     `json:"captures"`
	Skipped    []cryptoproof.CapabilitySkip `json:"skipped"`
}

func (e *Executor) handleKeyScan(ctx context.Context, req engine.InternalToolRequest, args KeyScanArgs) (engine.InternalToolResult, error) {
	if e == nil || e.Store == nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: store is not configured")
	}
	if strings.TrimSpace(req.EngagementID) == "" || strings.TrimSpace(req.EngagementID) != strings.TrimSpace(args.EngagementID) {
		return engine.InternalToolResult{}, errors.New("cryptotools: crypto_key_scan engagement_id does not match the active request engagement")
	}
	if _, err := e.loadAuthorizedEngagement(ctx, args.EngagementID); err != nil {
		return engine.InternalToolResult{}, err
	}
	var labID string
	isLabReplay := strings.TrimSpace(req.Role) == agents.RoleLabReplay
	if isLabReplay {
		id, err := e.verifyLabContext(ctx, req, args)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		labID = id
	}
	if e.Scanner == nil {
		return capabilitySkipResult("scanner", SkipScannerUnavailable), nil
	}
	password := ""
	if args.PasswordRef != "" {
		if e.SecretResolver == nil {
			return capabilitySkipResult("password_ref", SkipPasswordRefProviderUnavailable), nil
		}
		resolved, err := e.SecretResolver(ctx, args.PasswordRef)
		if err != nil {
			return engine.InternalToolResult{}, fmt.Errorf("cryptotools: resolve password_ref: %s", sanitizeErrorText(err.Error()))
		}
		password = resolved
	}
	runID := args.RunID
	if runID == "" {
		runID = req.RunID
	}
	nodeID := args.NodeID
	if nodeID == "" {
		nodeID = req.NodeID
	}
	scanReq := cryptoproof.ScanRequest{
		EngagementID: args.EngagementID,
		RunID:        runID,
		NodeID:       nodeID,
		ArtifactID:   args.ArtifactID,
		Source:       args.Source,
		Path:         args.Path,
		KindHint:     args.KindHint,
		Password:     password,
	}
	if isLabReplay {
		scanReq.LabID = labID
		scanReq.SourceKind = domain.SourceLab
	}
	var (
		result cryptoproof.ScanResult
		err    error
	)
	if e.KeyScanSource != nil {
		data, rerr := e.KeyScanSource.Resolve(ctx, KeyScanSourceRequest{
			EngagementID: args.EngagementID, RunID: runID, NodeID: nodeID,
			ArtifactID: args.ArtifactID, Source: args.Source, Path: args.Path, KindHint: args.KindHint,
		})
		if rerr != nil {
			if reason, ok := capabilityReason(rerr); ok {
				return capabilitySkipResult("key_source", reason), nil
			}
			return engine.InternalToolResult{}, fmt.Errorf("cryptotools: key scan source: %s", sanitizeErrorText(rerr.Error()))
		}
		scanReq.Data = data
		result, err = e.Scanner.ScanBytes(ctx, scanReq)
	} else {
		result, err = e.Scanner.ScanArtifact(ctx, scanReq)
	}
	if err != nil {
		if reason, ok := capabilityReason(err); ok {
			return capabilitySkipResult("key_scan", reason), nil
		}
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: key scan: %s", sanitizeErrorText(err.Error()))
	}
	out := keyScanOutput{
		Status:   "ok",
		Findings: result.Findings,
		Captures: result.Captures,
		Skipped:  result.Skipped,
	}
	if out.Findings == nil {
		out.Findings = []domain.CryptoWalletFinding{}
	}
	if out.Captures == nil {
		out.Captures = []domain.EvidenceCapture{}
	}
	if out.Skipped == nil {
		out.Skipped = []cryptoproof.CapabilitySkip{}
	}
	if len(out.Findings) == 0 && len(out.Captures) == 0 && len(out.Skipped) > 0 {
		out.Status = "capability_unavailable"
		out.Capability = out.Skipped[0].Name
		out.Reason = normalizeSkipReason(out.Skipped[0].Reason)
	}
	return marshalResult(out)
}

// --- crypto_wallet_inspect ---

type walletInspectOutput struct {
	Status   string                     `json:"status"`
	ProofID  string                     `json:"proof_id"`
	Snapshot impactproof.WalletSnapshot `json:"snapshot"`
}

func (e *Executor) handleWalletInspect(ctx context.Context, req engine.InternalToolRequest, args WalletInspectArgs) (engine.InternalToolResult, error) {
	if e == nil || e.Store == nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: store is not configured")
	}
	proof, err := e.Store.GetCryptoProofRun(ctx, args.ProofID)
	if err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load proof: %w", err)
	}
	if req.EngagementID != "" && proof.EngagementID != req.EngagementID {
		return engine.InternalToolResult{}, fmt.Errorf("%w: proof engagement mismatch", impactproof.ErrIntentMismatch)
	}
	if _, err := e.loadAuthorizedEngagement(ctx, proof.EngagementID); err != nil {
		return engine.InternalToolResult{}, err
	}
	chain := impactproof.Chain(proof.Chain)
	network := impactproof.Network(proof.Network)
	if err := chain.Validate(); err != nil {
		return engine.InternalToolResult{}, err
	}
	if err := network.Validate(); err != nil {
		return engine.InternalToolResult{}, err
	}
	address := strings.TrimSpace(proof.WalletAddress)
	if address == "" && strings.TrimSpace(proof.KeyFindingID) != "" {
		finding, ferr := e.Store.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
		if ferr != nil {
			return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load proof finding: %w", ferr)
		}
		address = strings.TrimSpace(finding.Address)
	}
	if address == "" {
		return engine.InternalToolResult{}, errors.New("cryptotools: proof has no target wallet address")
	}
	insp := e.inspector(chain)
	if insp == nil {
		return capabilitySkipResult("rpc", SkipRPCNotConfigured), nil
	}
	allowlist, err := e.tokenAllowlist(ctx, proof.EngagementID)
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	reqCtx := cryptoproof.WithEngagementID(ctx, proof.EngagementID)
	snapshot, err := insp.Inspect(reqCtx, impactproof.InspectRequest{
		EngagementID:   proof.EngagementID,
		Address:        address,
		Chain:          chain,
		Network:        network,
		TokenAllowlist: allowlist,
	})
	if err != nil {
		if reason, ok := capabilityReason(err); ok {
			return capabilitySkipResult("rpc", reason), nil
		}
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: wallet inspect: %s", sanitizeErrorText(err.Error()))
	}
	if err := snapshot.Validate(); err != nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: wallet adapter returned an invalid snapshot")
	}
	if err := e.appendEvent(ctx, "crypto_wallet_inspected", proof.EngagementID, proof.ID, map[string]any{
		"proof_run_id":        proof.ID,
		"chain":               string(chain),
		"network":             string(network),
		"address":             snapshot.Address,
		"native_atomic":       snapshot.NativeAtomic,
		"token_count":         len(snapshot.Tokens),
		"skipped_count":       len(snapshot.Skipped),
		"raw_response_sha256": snapshot.RawResponseSHA256,
	}); err != nil {
		return engine.InternalToolResult{}, err
	}
	return marshalResult(walletInspectOutput{Status: "ok", ProofID: proof.ID, Snapshot: snapshot})
}

// --- crypto_sweep_plan ---

type sweepPlanOutput struct {
	Status     string                `json:"status"`
	ProofID    string                `json:"proof_id"`
	PlanID     string                `json:"plan_id"`
	IntentHash string                `json:"intent_hash"`
	PlanHash   string                `json:"plan_hash"`
	Plan       impactproof.SweepPlan `json:"plan"`
}

func sameAddress(chain domain.Chain, a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if chain == domain.ChainEVM {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (e *Executor) handleSweepPlan(ctx context.Context, req engine.InternalToolRequest, args SweepPlanArgs) (engine.InternalToolResult, error) {
	if e == nil || e.Store == nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: store is not configured")
	}
	proof, err := e.Store.GetCryptoProofRun(ctx, args.ProofID)
	if err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load proof: %w", err)
	}
	if req.EngagementID != "" && proof.EngagementID != req.EngagementID {
		return engine.InternalToolResult{}, fmt.Errorf("%w: proof engagement mismatch", impactproof.ErrIntentMismatch)
	}
	if _, err := e.loadAuthorizedEngagement(ctx, proof.EngagementID); err != nil {
		return engine.InternalToolResult{}, err
	}
	dst, err := e.Store.GetCryptoDestination(ctx, args.DestinationID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return engine.InternalToolResult{}, fmt.Errorf("%w: %w: destination is not registered", impactproof.ErrDestinationNotRegistered, impactproof.ErrThirdPartyWallet)
		}
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load destination: %w", err)
	}
	if dst.EngagementID != proof.EngagementID || dst.Chain != proof.Chain || !dst.RevokedAt.IsZero() {
		return engine.InternalToolResult{}, fmt.Errorf("%w: %w: destination is not registered for this proof chain", impactproof.ErrDestinationMismatch, impactproof.ErrThirdPartyWallet)
	}
	if proof.DestinationID != "" && proof.DestinationID != dst.ID {
		return engine.InternalToolResult{}, fmt.Errorf("%w: proof destination cannot change", impactproof.ErrDestinationMismatch)
	}
	if proof.DestinationAddress != "" && !sameAddress(proof.Chain, proof.DestinationAddress, dst.Address) {
		return engine.InternalToolResult{}, fmt.Errorf("%w: proof destination address mismatch", impactproof.ErrDestinationMismatch)
	}
	from := strings.TrimSpace(proof.WalletAddress)
	if from == "" && strings.TrimSpace(proof.KeyFindingID) != "" {
		finding, ferr := e.Store.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
		if ferr != nil {
			return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load proof finding: %w", ferr)
		}
		from = strings.TrimSpace(finding.Address)
	}
	if from == "" {
		return engine.InternalToolResult{}, errors.New("cryptotools: proof has no target wallet address")
	}
	chain := impactproof.Chain(proof.Chain)
	network := impactproof.Network(proof.Network)
	if err := chain.Validate(); err != nil {
		return engine.InternalToolResult{}, err
	}
	if err := network.Validate(); err != nil {
		return engine.InternalToolResult{}, err
	}
	adapter := e.chainAdapter(chain)
	if adapter == nil {
		return capabilitySkipResult("rpc", SkipRPCNotConfigured), nil
	}
	allowlist := args.TokenAllowlist
	if allowlist == nil {
		allowlist, err = e.tokenAllowlist(ctx, proof.EngagementID)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
	} else if err := validateAllowlistArg(allowlist); err != nil {
		return engine.InternalToolResult{}, err
	}
	feePolicy, err := e.feePolicyFor(ctx, proof.EngagementID, chain, network)
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	reqCtx := cryptoproof.WithEngagementID(ctx, proof.EngagementID)
	snapshot, err := adapter.Inspect(reqCtx, impactproof.InspectRequest{
		EngagementID:   proof.EngagementID,
		Address:        from,
		Chain:          chain,
		Network:        network,
		TokenAllowlist: allowlist,
	})
	if err != nil {
		if reason, ok := capabilityReason(err); ok {
			return capabilitySkipResult("rpc", reason), nil
		}
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: wallet inspect before plan: %s", sanitizeErrorText(err.Error()))
	}
	if err := snapshot.Validate(); err != nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: wallet adapter returned an invalid snapshot")
	}
	sweep := e.sweepExecutor()
	if sweep == nil {
		return capabilitySkipResult("crypto_service", SkipCryptoServiceUnavailable), nil
	}
	plan, err := sweep.Plan(ctx, impactproof.PlanRequest{
		EngagementID:   proof.EngagementID,
		ProofRunID:     proof.ID,
		Chain:          chain,
		Network:        network,
		From:           from,
		To:             dst.Address,
		Snapshot:       snapshot,
		FeePolicy:      feePolicy,
		TokenAllowlist: allowlist,
		DryRun:         false,
	})
	if err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: sweep plan: %w", err)
	}
	updated, err := e.Store.GetCryptoProofRun(ctx, proof.ID)
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	updated.DestinationID = dst.ID
	updated.DestinationAddress = dst.Address
	updated.WalletAddress = from
	updated.UpdatedAt = e.nowUTC()
	if err := e.Store.UpdateCryptoProofRun(ctx, *updated); err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: update proof destination: %w", err)
	}
	return marshalResult(sweepPlanOutput{
		Status: "ok", ProofID: proof.ID, PlanID: plan.ID,
		IntentHash: plan.IntentHash, PlanHash: plan.PlanHash, Plan: plan,
	})
}

// --- crypto_sweep_execute ---

type sweepExecuteOutput struct {
	Status     string                    `json:"status"`
	ProofID    string                    `json:"proof_id"`
	PlanID     string                    `json:"plan_id"`
	IntentHash string                    `json:"intent_hash"`
	PlanHash   string                    `json:"plan_hash"`
	Transfer   impactproof.TransferState `json:"transfer"`
}

func (e *Executor) precheckApproval(ctx context.Context, engagementID string, kind domain.ApprovalKind, id, hash string, requiredErr error, mustBeUnconsumed bool) error {
	if id == "" || hash == "" {
		return requiredErr
	}
	a, err := e.Store.GetApproval(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: approval not found", requiredErr, approval.ErrApprovalInvalid)
		}
		return err
	}
	if a.EngagementID != engagementID || a.ApprovalKind != kind {
		return fmt.Errorf("%w: approval kind or engagement mismatch", approval.ErrApprovalInvalid)
	}
	if a.Status != domain.ApprovalApproved {
		return fmt.Errorf("%w: approval is %s", approval.ErrApprovalInvalid, a.Status)
	}
	if mustBeUnconsumed && (!a.ConsumedAt.IsZero() || strings.TrimSpace(a.ConsumedRef) != "") {
		return fmt.Errorf("%w: approval was already consumed", approval.ErrApprovalConsumed)
	}
	if a.InvocationHash == "" || a.InvocationHash != hash {
		return fmt.Errorf("%w: approval hash mismatch", approval.ErrApprovalHashMismatch)
	}
	return nil
}

func (e *Executor) precheckExecuteApprovals(ctx context.Context, proof *domain.CryptoProofRun, args SweepExecuteArgs, mustBeUnconsumed bool) error {
	mainnet := proof.Network == domain.NetworkMainnet
	if mainnet {
		if args.ConfirmationApprovalID == "" || args.ConfirmationHash == "" {
			return impactproof.ErrImpactConfirmationRequired
		}
		if args.ConfirmationApprovalID == args.ApprovalID {
			return fmt.Errorf("%w: approvals must be distinct", approval.ErrApprovalInvalid)
		}
		if err := e.precheckApproval(ctx, proof.EngagementID, domain.ApprovalKindImpactConfirmation, args.ConfirmationApprovalID, args.ConfirmationHash, impactproof.ErrImpactConfirmationRequired, mustBeUnconsumed); err != nil {
			return err
		}
	}
	return e.precheckApproval(ctx, proof.EngagementID, domain.ApprovalKindToolInvocation, args.ApprovalID, args.ApprovalHash, impactproof.ErrToolApprovalRequired, mustBeUnconsumed)
}

func matchFinalizedApprovalBinding(proof *domain.CryptoProofRun, args SweepExecuteArgs) error {
	var result map[string]any
	if strings.TrimSpace(proof.ResultJSON) != "" {
		_ = json.Unmarshal([]byte(proof.ResultJSON), &result)
	}
	str := func(key string) string {
		if v, ok := result[key].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	if str("approval_tool_id") != args.ApprovalID || str("tool_approval_hash") != args.ApprovalHash {
		return fmt.Errorf("%w: finalized tool approval binding mismatch", impactproof.ErrApprovalMismatch)
	}
	if proof.Network == domain.NetworkMainnet {
		if str("approval_confirmation_id") != args.ConfirmationApprovalID || str("impact_approval_hash") != args.ConfirmationHash {
			return fmt.Errorf("%w: finalized impact approval binding mismatch", impactproof.ErrApprovalMismatch)
		}
	}
	return nil
}

func (e *Executor) handleSweepExecute(ctx context.Context, req engine.InternalToolRequest, args SweepExecuteArgs) (engine.InternalToolResult, error) {
	if e == nil || e.Store == nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: store is not configured")
	}
	proof, err := e.Store.GetCryptoProofRun(ctx, args.ProofID)
	if err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load proof: %w", err)
	}
	if req.EngagementID != "" && proof.EngagementID != req.EngagementID {
		return engine.InternalToolResult{}, fmt.Errorf("%w: proof engagement mismatch", impactproof.ErrIntentMismatch)
	}
	if _, err := e.loadAuthorizedEngagement(ctx, proof.EngagementID); err != nil {
		return engine.InternalToolResult{}, err
	}
	chain := impactproof.Chain(proof.Chain)
	if e.ImageStatus != nil {
		ok, reason := e.ImageStatus(ctx, chain)
		if !ok {
			if strings.TrimSpace(reason) == "" {
				reason = SkipImageUnverified
			}
			return capabilitySkipResult("image", reason), nil
		}
	}
	if e.Impact == nil {
		return capabilitySkipResult("crypto_service", SkipCryptoServiceUnavailable), nil
	}
	plan, err := e.Store.GetCryptoSweepPlan(ctx, args.PlanID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return engine.InternalToolResult{}, fmt.Errorf("%w: plan not found", impactproof.ErrIntentMismatch)
		}
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load plan: %w", err)
	}
	if plan.ProofRunID != proof.ID || plan.IntentHash != args.IntentHash || proof.IntentHash != args.IntentHash ||
		proof.PlanHash != plan.PlanHash {
		return engine.InternalToolResult{}, fmt.Errorf("%w: plan/intent hash does not match proof", impactproof.ErrIntentMismatch)
	}
	if proof.Network == domain.NetworkMainnet && (args.ConfirmationApprovalID == "" || args.ConfirmationHash == "") {
		return engine.InternalToolResult{}, impactproof.ErrImpactConfirmationRequired
	}
	binding := impactproof.ApprovalBinding{
		IntentHash:       args.IntentHash,
		PlanHash:         plan.PlanHash,
		ToolApprovalID:   args.ApprovalID,
		ToolHash:         args.ApprovalHash,
		ImpactApprovalID: args.ConfirmationApprovalID,
		ImpactHash:       args.ConfirmationHash,
		Mainnet:          proof.Network == domain.NetworkMainnet,
	}
	switch proof.Status {
	case domain.ProofPlanned, domain.ProofPreviewed, domain.ProofApprovalPending:
		if err := e.precheckExecuteApprovals(ctx, proof, args, true); err != nil {
			return engine.InternalToolResult{}, err
		}
		approved, err := e.Impact.FinalizeApproval(ctx, proof.ID, binding)
		if err != nil {
			return engine.InternalToolResult{}, err
		}
		proof = &approved
	case domain.ProofApproved, domain.ProofExecuting, domain.ProofBroadcast, domain.ProofVerified:
		// Idempotent repeat: bindings must still match the finalized approval
		// records, which are already consumed by the first finalize call.
		if err := matchFinalizedApprovalBinding(proof, args); err != nil {
			return engine.InternalToolResult{}, err
		}
		if err := e.precheckExecuteApprovals(ctx, proof, args, false); err != nil {
			return engine.InternalToolResult{}, err
		}
	default:
		return engine.InternalToolResult{}, fmt.Errorf("%w: proof status %q cannot execute", impactproof.ErrProofNotApproved, proof.Status)
	}
	state, err := e.Impact.Execute(ctx, proof.ID, args.DryRun)
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	return marshalResult(sweepExecuteOutput{
		Status: "ok", ProofID: proof.ID, PlanID: plan.ID,
		IntentHash: plan.IntentHash, PlanHash: plan.PlanHash, Transfer: state,
	})
}

// --- crypto_sweep_verify ---

type sweepVerifyOutput struct {
	Status       string                         `json:"status"`
	ProofID      string                         `json:"proof_id"`
	Verification impactproof.VerificationResult `json:"verification"`
	Transfer     *impactproof.TransferState     `json:"transfer,omitempty"`
}

func (e *Executor) handleSweepVerify(ctx context.Context, req engine.InternalToolRequest, args SweepVerifyArgs) (engine.InternalToolResult, error) {
	if e == nil || e.Store == nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: store is not configured")
	}
	proof, err := e.Store.GetCryptoProofRun(ctx, args.ProofID)
	if err != nil {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load proof: %w", err)
	}
	if req.EngagementID != "" && proof.EngagementID != req.EngagementID {
		return engine.InternalToolResult{}, fmt.Errorf("%w: proof engagement mismatch", impactproof.ErrIntentMismatch)
	}
	if _, err := e.loadAuthorizedEngagement(ctx, proof.EngagementID); err != nil {
		return engine.InternalToolResult{}, err
	}
	if args.TransferID != "" {
		tr, terr := e.Store.GetCryptoTransfer(ctx, args.TransferID)
		if terr != nil {
			if errors.Is(terr, store.ErrNotFound) {
				return engine.InternalToolResult{}, fmt.Errorf("%w: transfer not found for proof", impactproof.ErrIntentMismatch)
			}
			return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load transfer: %w", terr)
		}
		if tr.ProofRunID != "" && tr.ProofRunID != proof.ID {
			return engine.InternalToolResult{}, fmt.Errorf("%w: transfer does not belong to proof", impactproof.ErrIntentMismatch)
		}
		if tr.ProofRunID == "" {
			plan, perr := e.Store.GetCryptoSweepPlan(ctx, tr.PlanID)
			if perr != nil || plan.ProofRunID != proof.ID {
				return engine.InternalToolResult{}, fmt.Errorf("%w: transfer plan does not belong to proof", impactproof.ErrIntentMismatch)
			}
		}
	}
	chain := impactproof.Chain(proof.Chain)
	sweep := e.sweepExecutor()
	if sweep == nil || e.chainAdapter(chain) == nil {
		return capabilitySkipResult("verifier", SkipVerifierUnavailable), nil
	}
	result, err := sweep.Verify(ctx, proof.ID)
	if err != nil {
		if reason, ok := capabilityReason(err); ok {
			return capabilitySkipResult("verifier", reason), nil
		}
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: sweep verify: %w", err)
	}
	out := sweepVerifyOutput{Status: "ok", ProofID: proof.ID, Verification: result}
	if args.TransferID != "" {
		if tr, terr := e.Store.GetCryptoTransfer(ctx, args.TransferID); terr == nil {
			state := impactproof.TransferState{
				TransferID:          tr.ID,
				Status:              string(tr.Status),
				TxHash:              tr.TxHash,
				RawSignedArtifactID: tr.RawSignedArtifactID,
				Confirmations:       int(tr.Confirmations),
				SkipReason:          tr.SkipReason,
			}
			out.Transfer = &state
		}
	}
	return marshalResult(out)
}

// --- crypto_capability_probe ---

type probeCapability struct {
	Chain  string `json:"chain,omitempty"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type probeSkipped struct {
	Chain      string `json:"chain,omitempty"`
	Capability string `json:"capability"`
	Reason     string `json:"reason"`
}

type capabilityProbeOutput struct {
	Status       string            `json:"status"`
	EngagementID string            `json:"engagement_id"`
	Chain        string            `json:"chain,omitempty"`
	Network      string            `json:"network"`
	Capabilities []probeCapability `json:"capabilities"`
	Skipped      []probeSkipped    `json:"skipped"`
}

var registryCapabilityNames = []string{
	"rpc", "signer", "token_enum", "keystore_decrypt", "frida",
	"anvil", "hardhat", "solana_validator", "bitcoind",
	"verifier", "independent_rpc", "token2022", "wallet_dat_parser",
}

// RegistryCapabilities returns the canonical §14 capability registry names.
func RegistryCapabilities() []string {
	return append([]string(nil), registryCapabilityNames...)
}

func normalizeCapabilityReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return CapabilityUnavailable("unknown")
	}
	if strings.HasPrefix(reason, "capability_unavailable:") || strings.HasPrefix(reason, "skipped:") {
		return reason
	}
	return CapabilityUnavailable(reason)
}

func (e *Executor) chainImageStatus(ctx context.Context, chain impactproof.Chain) (bool, string) {
	if e != nil && e.ImageStatus != nil {
		return e.ImageStatus(ctx, chain)
	}
	return true, ""
}

func (e *Executor) handleCapabilityProbe(ctx context.Context, req engine.InternalToolRequest, args CapabilityProbeArgs) (engine.InternalToolResult, error) {
	if e == nil || e.Store == nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: store is not configured")
	}
	if strings.TrimSpace(req.EngagementID) == "" || strings.TrimSpace(req.EngagementID) != strings.TrimSpace(args.EngagementID) {
		return engine.InternalToolResult{}, errors.New("cryptotools: crypto_capability_probe engagement_id does not match the active request engagement")
	}
	eng, err := e.loadAuthorizedEngagement(ctx, args.EngagementID)
	if err != nil {
		return engine.InternalToolResult{}, err
	}
	network := impactproof.Network(args.Network)
	var cfg *domain.CryptoProofConfig
	cfgRow, cfgErr := e.Store.GetCryptoProofConfig(ctx, eng.ID)
	if cfgErr == nil {
		cfg = cfgRow
	} else if !errors.Is(cfgErr, store.ErrNotFound) {
		return engine.InternalToolResult{}, fmt.Errorf("cryptotools: load crypto config: %w", cfgErr)
	}
	if network == "" {
		if cfg != nil && cfg.DefaultNetwork.Valid() {
			network = impactproof.Network(cfg.DefaultNetwork)
		} else {
			network = impactproof.NetworkLabLocal
		}
	}
	if err := network.Validate(); err != nil {
		return engine.InternalToolResult{}, errors.New("cryptotools: network is invalid")
	}
	caps := policy.DefaultCryptoCaps()
	mainnetEnabled := false
	if cfg != nil {
		mainnetEnabled = cfg.MainnetEnabled
		if effective, cerr := policy.EffectiveCryptoCaps(*cfg); cerr == nil {
			caps = effective
		} else {
			return engine.InternalToolResult{}, fmt.Errorf("%w: %v", impactproof.ErrCapsExceeded, cerr)
		}
	}
	chains := []impactproof.Chain{impactproof.ChainEVM, impactproof.ChainSolana, impactproof.ChainBitcoin}
	chainFilter := impactproof.Chain(args.Chain)
	if chainFilter != "" {
		chains = []impactproof.Chain{chainFilter}
	}
	out := capabilityProbeOutput{
		Status: "ok", EngagementID: eng.ID, Chain: args.Chain, Network: string(network),
		Capabilities: []probeCapability{}, Skipped: []probeSkipped{},
	}
	now := e.nowUTC()
	var persistErr error
	for _, chain := range chains {
		seen := map[string]bool{}
		add := func(name, status, reason string) {
			if name == "" || seen[name] {
				return
			}
			seen[name] = true
			if status != "available" {
				reason = normalizeCapabilityReason(reason)
				out.Skipped = append(out.Skipped, probeSkipped{Chain: string(chain), Capability: name, Reason: reason})
				if eerr := e.appendEvent(ctx, "crypto_capability_skip", eng.ID, "", map[string]any{
					"engagement_id": eng.ID,
					"chain":         string(chain),
					"network":       string(network),
					"capability":    name,
					"status":        status,
					"reason":        reason,
				}); eerr != nil && persistErr == nil {
					persistErr = eerr
				}
			}
			out.Capabilities = append(out.Capabilities, probeCapability{
				Chain: string(chain), Name: name, Status: status, Reason: reason,
			})
			capability := domain.CryptoCapability{
				EngagementID: eng.ID,
				Chain:        domain.Chain(chain),
				Network:      domain.Network(network),
				Capability:   name,
				Status:       domain.CapabilityStatus(status),
				Reason:       truncateReason(reason, 512),
				DetailJSON:   "{}",
				CheckedAt:    now,
			}
			if uerr := e.Store.UpsertCryptoCapability(ctx, capability); uerr != nil && persistErr == nil {
				persistErr = fmt.Errorf("cryptotools: persist capability %s: %w", name, uerr)
			}
		}
		insp := e.inspector(chain)
		if insp == nil {
			add("rpc", "unavailable", CapabilityUnavailable(SkipRPCNotConfigured))
		} else {
			for _, c := range insp.Capabilities() {
				name := c.Name
				if name == "solana_token2022" {
					name = "token2022"
				}
				status := c.Status
				if status == "" {
					status = "unavailable"
				}
				add(name, status, c.Reason)
			}
			if !seen["rpc"] {
				add("rpc", "unavailable", CapabilityUnavailable("rpc_capability_not_reported"))
			}
			probeCtx := impactproof.WithAdapterContext(cryptoproof.WithEngagementID(ctx, eng.ID), impactproof.AdapterContext{EngagementID: eng.ID, Chain: chain, Network: network})
			if tv, ok := insp.(impactproof.TransactionVerifier); ok {
				mode := tv.VerifierMode(probeCtx, network)
				switch mode {
				case impactproof.VerificationModeIndependentRPC:
					add("verifier", "available", mode)
					add("independent_rpc", "available", mode)
				case "", impactproof.VerificationModeDecodeOnly:
					add("verifier", "unavailable", CapabilityUnavailable(SkipVerifierUnavailable))
					add("independent_rpc", "unavailable", CapabilityUnavailable("independent_rpc_unavailable"))
				default:
					add("verifier", "available", mode)
					add("independent_rpc", "unavailable", CapabilityUnavailable("independent_rpc_unavailable"))
				}
			} else {
				add("verifier", "unavailable", CapabilityUnavailable(SkipVerifierUnavailable))
				add("independent_rpc", "unavailable", CapabilityUnavailable("independent_rpc_unavailable"))
			}
		}
		switch chain {
		case impactproof.ChainEVM:
			ok, reason := e.chainImageStatus(ctx, chain)
			if ok {
				add("anvil", "available", "")
			} else {
				if strings.TrimSpace(reason) == "" {
					reason = SkipAnvilImageUnavailable
				}
				add("anvil", "unavailable", reason)
			}
			add("hardhat", "skipped", CapabilityUnavailable(SkipHardhatImageUnavailable))
		case impactproof.ChainSolana:
			ok, reason := e.chainImageStatus(ctx, chain)
			if ok {
				add("solana_validator", "available", "")
			} else {
				if strings.TrimSpace(reason) == "" {
					reason = SkipSolanaValidatorImageUnavailable
				}
				add("solana_validator", "unavailable", reason)
			}
		case impactproof.ChainBitcoin:
			ok, reason := e.chainImageStatus(ctx, chain)
			if ok {
				add("bitcoind", "available", "")
			} else {
				if strings.TrimSpace(reason) == "" {
					reason = SkipBitcoindImageUnavailable
				}
				add("bitcoind", "unavailable", reason)
			}
		}
		// Record the full §14 registry per chain with truthful fallbacks.
		for _, name := range registryCapabilityNames {
			if seen[name] {
				continue
			}
			switch name {
			case "rpc":
				add("rpc", "unavailable", CapabilityUnavailable(SkipRPCNotConfigured))
			case "signer":
				add("signer", "unavailable", CapabilityUnavailable("signer_unavailable"))
			case "token_enum":
				if chain == impactproof.ChainBitcoin {
					add("token_enum", "skipped", "skipped:non_bitcoin_asset")
				} else if insp == nil {
					add("token_enum", "unavailable", CapabilityUnavailable(SkipRPCNotConfigured))
				} else {
					add("token_enum", "unavailable", CapabilityUnavailable("token_enum_unavailable"))
				}
			case "keystore_decrypt":
				if chain == impactproof.ChainEVM {
					add("keystore_decrypt", "available", "builtin_go_keystore_decrypt")
				} else {
					add("keystore_decrypt", "skipped", "skipped:keystore_not_applicable")
				}
			case "frida":
				if e.Scanner != nil && e.Scanner.Frida != nil {
					add("frida", "available", "frida_adapter_configured")
				} else {
					add("frida", "unavailable", CapabilityUnavailable("frida_unavailable"))
				}
			case "anvil":
				if chain != impactproof.ChainEVM {
					add("anvil", "skipped", "skipped:not_applicable_chain")
				} else {
					ok, reason := e.chainImageStatus(ctx, chain)
					if ok {
						add("anvil", "available", "")
					} else {
						if strings.TrimSpace(reason) == "" {
							reason = SkipAnvilImageUnavailable
						}
						add("anvil", "unavailable", reason)
					}
				}
			case "hardhat":
				if chain != impactproof.ChainEVM {
					add("hardhat", "skipped", "skipped:not_applicable_chain")
				} else {
					add("hardhat", "skipped", CapabilityUnavailable(SkipHardhatImageUnavailable))
				}
			case "solana_validator":
				if chain != impactproof.ChainSolana {
					add("solana_validator", "skipped", "skipped:not_applicable_chain")
				} else {
					ok, reason := e.chainImageStatus(ctx, chain)
					if ok {
						add("solana_validator", "available", "")
					} else {
						if strings.TrimSpace(reason) == "" {
							reason = SkipSolanaValidatorImageUnavailable
						}
						add("solana_validator", "unavailable", reason)
					}
				}
			case "bitcoind":
				if chain != impactproof.ChainBitcoin {
					add("bitcoind", "skipped", "skipped:not_applicable_chain")
				} else {
					ok, reason := e.chainImageStatus(ctx, chain)
					if ok {
						add("bitcoind", "available", "")
					} else {
						if strings.TrimSpace(reason) == "" {
							reason = SkipBitcoindImageUnavailable
						}
						add("bitcoind", "unavailable", reason)
					}
				}
			case "verifier":
				add("verifier", "unavailable", CapabilityUnavailable(SkipVerifierUnavailable))
			case "independent_rpc":
				add("independent_rpc", "unavailable", CapabilityUnavailable("independent_rpc_unavailable"))
			case "token2022":
				if chain == impactproof.ChainSolana {
					add("token2022", "skipped", "skipped:token2022_unsupported")
				} else {
					add("token2022", "skipped", "skipped:not_applicable_chain")
				}
			case "wallet_dat_parser":
				if chain == impactproof.ChainBitcoin {
					add("wallet_dat_parser", "skipped", "skipped:wallet_dat_parser_unavailable")
				} else {
					add("wallet_dat_parser", "skipped", "skipped:not_applicable_chain")
				}
			}
		}
		if network == impactproof.NetworkMainnet {
			if !mainnetEnabled {
				add("mainnet", "unavailable", CapabilityUnavailable("mainnet_disabled"))
			} else if err := policy.CheckCryptoMainnetCaps(caps, string(chain)); err != nil {
				add("mainnet", "unavailable", CapabilityUnavailable("mainnet_caps_unconfigured"))
			} else {
				add("mainnet", "available", "")
			}
		}
	}
	if persistErr != nil {
		return engine.InternalToolResult{}, persistErr
	}
	return marshalResult(out)
}

func truncateReason(reason string, max int) string {
	if len(reason) <= max {
		return reason
	}
	return reason[:max]
}

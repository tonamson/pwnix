package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// V5 Task 10 crypto_proof job actions and V3/V4 boundary integration. Actions
// map to the existing Task 4 cryptoproof.Scanner and Task 7/8 impactproof
// Executor/Service instead of duplicating orchestration. No LLM role may
// approve, execute or verify a crypto proof.

const (
	CryptoActionDiscover  = "discover"
	CryptoActionInspect   = "inspect"
	CryptoActionPlan      = "plan"
	CryptoActionSign      = "sign"
	CryptoActionPreview   = "preview"
	CryptoActionExecute   = "execute"
	CryptoActionBroadcast = "broadcast"
	CryptoActionVerify    = "verify"
	CryptoActionCleanup   = "cleanup"

	// MaxCryptoProofAttempts bounds the Attempt value accepted in a
	// crypto_proof job payload (0 defaults to attempt 1).
	MaxCryptoProofAttempts = 5
)

// ErrCryptoAttemptLimit is returned when a crypto_proof payload Attempt
// exceeds MaxCryptoProofAttempts or is negative.
var ErrCryptoAttemptLimit = errors.New("crypto_attempt_limit_exceeded")

// CryptoProofPayload is the queue payload for a crypto_proof job.
type CryptoProofPayload struct {
	ProofID string `json:"proof_id"`
	Action  string `json:"action"`
	Attempt int    `json:"attempt,omitempty"`
	DryRun  bool   `json:"dry_run,omitempty"`
}

// Additive aliases for callers that reference the required Task 10 interface
// names from the engine package.
type CoverageSink = impactproof.CoverageSink
type Metrics = impactproof.Metrics
type NopMetrics = impactproof.NopMetrics
type KeyEvidence = impactproof.KeyEvidence
type SweepEvidence = impactproof.SweepEvidence
type SkipEvidence = impactproof.SkipEvidence

func (e *Engine) metricsSink() impactproof.Metrics {
	if e != nil && e.Metrics != nil {
		return e.Metrics
	}
	return impactproof.NopMetrics{}
}

func (e *Engine) cryptoMilestoneSink() *impactproof.MilestoneSink {
	if e == nil {
		return nil
	}
	if e.MilestoneSink != nil {
		cp := *e.MilestoneSink
		if cp.Store == nil {
			cp.Store = e.Store
		}
		if cp.Now == nil {
			cp.Now = func() time.Time { return e.now() }
		}
		if cp.Sink == nil {
			return nil
		}
		return &cp
	}
	if e.Store == nil || e.TriggerSink == nil {
		return nil
	}
	return &impactproof.MilestoneSink{
		Sink: e.TriggerSink, Store: e.Store,
		Now: func() time.Time { return e.now() },
	}
}

func cryptoMilestonePhase(network domain.Network) string {
	if network == domain.NetworkLabLocal {
		return impactproof.MilestoneTriggerPhaseLab
	}
	return impactproof.MilestoneTriggerPhaseLive
}

func cryptoMilestoneSafeHashes(values ...string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] || !impactproof.ValidCryptoMilestoneHash(value) {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// emitCryptoMilestone is best-effort: milestone validation/notification
// failures never fail or roll back the crypto_proof job or proof run.
func (e *Engine) emitCryptoMilestone(ctx context.Context, proof *domain.CryptoProofRun, milestone, summary string, captureIDs, hashes []string) {
	sink := e.cryptoMilestoneSink()
	if sink == nil || proof == nil {
		return
	}
	ev := impactproof.TriggerEvent{
		EngagementID:  proof.EngagementID,
		ProofRunID:    proof.ID,
		Phase:         cryptoMilestonePhase(proof.Network),
		Milestone:     milestone,
		Chain:         string(proof.Chain),
		Network:       string(proof.Network),
		MaskedSummary: summary,
		CaptureIDs:    captureIDs,
		Hashes:        cryptoMilestoneSafeHashes(hashes...),
	}
	_ = sink.Emit(ctx, ev)
}

func normalizeCryptoProofAction(action string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case CryptoActionDiscover, CryptoActionInspect, CryptoActionPlan, CryptoActionSign,
		CryptoActionPreview, CryptoActionExecute, CryptoActionBroadcast,
		CryptoActionVerify, CryptoActionCleanup:
		return strings.ToLower(strings.TrimSpace(action)), true
	}
	return "", false
}

func validateCryptoProofAttempt(attempt int) (int, error) {
	if attempt == 0 {
		return 1, nil
	}
	if attempt < 0 || attempt > MaxCryptoProofAttempts {
		return 0, fmt.Errorf("%w: attempt %d must be between 1 and %d", ErrCryptoAttemptLimit, attempt, MaxCryptoProofAttempts)
	}
	return attempt, nil
}

func decodeCryptoProofJobPayload(raw []byte) (CryptoProofPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return CryptoProofPayload{}, errors.New("empty crypto_proof payload")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var p CryptoProofPayload
	if err := dec.Decode(&p); err != nil {
		return CryptoProofPayload{}, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return CryptoProofPayload{}, err
	}
	p.ProofID = strings.TrimSpace(p.ProofID)
	p.Action = strings.ToLower(strings.TrimSpace(p.Action))
	return p, nil
}

func sameCryptoProofPayload(proofID, action string, dryRun bool) func([]byte) bool {
	return func(raw []byte) bool {
		var p CryptoProofPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.TrimSpace(p.ProofID) == strings.TrimSpace(proofID) &&
			strings.ToLower(strings.TrimSpace(p.Action)) == strings.ToLower(strings.TrimSpace(action)) &&
			p.DryRun == dryRun
	}
}

// EnqueueCryptoProof idempotently enqueues a crypto_proof job. The idempotency
// key is proof_id + action + dry_run for active (queued/leased) jobs; duplicate
// calls return the existing job ID without creating a second job.
func (e *Engine) EnqueueCryptoProof(ctx context.Context, proofID, action string, dryRun bool) (string, error) {
	if e == nil || e.Store == nil {
		return "", errors.New("engine: store is not configured")
	}
	if e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	proofID = strings.TrimSpace(proofID)
	if proofID == "" {
		return "", errors.New("engine: crypto_proof requires proof_id")
	}
	normalizedAction, ok := normalizeCryptoProofAction(action)
	if !ok {
		return "", errors.New("engine: unknown crypto_proof action")
	}
	if _, err := e.Store.GetCryptoProofRun(ctx, proofID); err != nil {
		return "", fmt.Errorf("engine: load crypto proof run %q: %w", proofID, err)
	}
	payload := CryptoProofPayload{ProofID: proofID, Action: normalizedAction, Attempt: 1, DryRun: dryRun}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("engine: encode crypto_proof job payload: %w", err)
	}
	type atomicEnqueuer interface {
		EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
	}
	if atomicQ, ok := e.Queue.(atomicEnqueuer); ok {
		id, _, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCryptoProof, raw, e.now(), sameCryptoProofPayload(proofID, normalizedAction, dryRun))
		if qerr != nil {
			return "", fmt.Errorf("engine: enqueue crypto_proof job: %w", qerr)
		}
		return id, nil
	}
	e.cryptoEnqueueMu.Lock()
	defer e.cryptoEnqueueMu.Unlock()
	active, err := e.Store.ListActiveJobsByKind(ctx, JobKindCryptoProof)
	if err != nil {
		return "", fmt.Errorf("engine: list active crypto_proof jobs: %w", err)
	}
	same := sameCryptoProofPayload(proofID, normalizedAction, dryRun)
	for _, job := range active {
		if same(job.Payload) {
			return job.ID, nil
		}
	}
	id, err := e.Queue.Enqueue(ctx, JobKindCryptoProof, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue crypto_proof job: %w", err)
	}
	return id, nil
}

// CryptoProofRoleGate enforces the V5 crypto_proof role/lab boundary for a
// worker role and proof network/action with fail-closed role and lab context
// checks. Empty/unknown roles are rejected. lab_replay requires verified lab
// context and is restricted to isolated lab_local proofs; verify requires the
// verifier role; LLM/supervisor roles never have approve/execute/verify
// authority. rea_analyst requires the WithContext variant with a verified REA
// provider and is rejected by this wrapper (fail closed).
func CryptoProofRoleGate(role string, network impactproof.Network, action string, hasLabContext bool) error {
	return CryptoProofRoleGateWithContext(role, network, action, hasLabContext, false)
}

// CryptoProofRoleGateWithContext is CryptoProofRoleGate with explicit REA
// provider context so worker gates can enforce HasREAProvider fail-closed.
func CryptoProofRoleGateWithContext(role string, network impactproof.Network, action string, hasLabContext, hasREAProvider bool) error {
	role = strings.TrimSpace(role)
	if role == "" {
		return &RolePolicyError{
			Role:   role,
			Code:   RolePolicyCodeInvalidWorkerRole,
			Reason: "worker role is required for crypto_proof actions",
		}
	}
	normalizedAction, ok := normalizeCryptoProofAction(action)
	if !ok {
		return errors.New("engine: unknown crypto_proof action")
	}
	switch role {
	case agents.RoleSupervisor, agents.RolePlanner, agents.RoleReporter, agents.RoleCurator, agents.RoleDistiller, agents.RoleAssistant:
		return &RolePolicyError{
			Role:   role,
			Code:   RolePolicyCodeToolNotAllowedForRole,
			Reason: "LLM roles cannot approve, execute or verify crypto proofs",
		}
	case agents.RoleLabReplay:
		if network != impactproof.NetworkLabLocal {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeLiveTargetNotAllowed,
				Reason: "lab_replay is restricted to isolated lab_local crypto proofs; live/mainnet/testnet proofs are rejected",
			}
		}
		if normalizedAction == CryptoActionVerify {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeToolNotAllowedForRole,
				Reason: "crypto proof verification requires verifier role",
			}
		}
		if !hasLabContext {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeLabContextRequired,
				Reason: "lab_replay requires verified isolated lab context",
			}
		}
		return nil
	case agents.RoleREAAnalyst:
		if !hasREAProvider {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeREAProviderUnavailable,
				Reason: "rea_analyst requires a configured REA provider/artifact context",
			}
		}
		switch normalizedAction {
		case CryptoActionDiscover, CryptoActionInspect, CryptoActionCleanup:
			return nil
		default:
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeToolNotAllowedForRole,
				Reason: fmt.Sprintf("action %s is not allowed for offline rea_analyst", normalizedAction),
			}
		}
	case agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier:
		// Checked against the action matrix below.
	default:
		return &RolePolicyError{
			Role:   role,
			Code:   RolePolicyCodeInvalidWorkerRole,
			Reason: "invalid worker role",
		}
	}
	switch normalizedAction {
	case CryptoActionDiscover, CryptoActionInspect, CryptoActionCleanup:
		return nil
	case CryptoActionPlan, CryptoActionSign, CryptoActionPreview, CryptoActionExecute, CryptoActionBroadcast:
		if role != agents.RoleExploit {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeToolNotAllowedForRole,
				Reason: fmt.Sprintf("crypto_proof action %s requires exploit role", normalizedAction),
			}
		}
	case CryptoActionVerify:
		if role != agents.RoleVerifier {
			return &RolePolicyError{
				Role:   role,
				Code:   RolePolicyCodeToolNotAllowedForRole,
				Reason: "crypto proof verification requires verifier role",
			}
		}
	}
	return nil
}

func cryptoActionLabel(action string) string {
	if normalized, ok := normalizeCryptoProofAction(action); ok {
		return normalized
	}
	return "invalid"
}

var (
	cryptoProofSkipAllowedFrom = []domain.CryptoProofStatus{
		domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned,
		domain.ProofPreviewed, domain.ProofApprovalPending, domain.ProofSkipped,
	}
	cryptoProofMutableFrom = []domain.CryptoProofStatus{
		domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned,
		domain.ProofPreviewed, domain.ProofApprovalPending,
	}
	cryptoProofFailureAllowedFrom = []domain.CryptoProofStatus{
		domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned,
		domain.ProofPreviewed, domain.ProofApprovalPending, domain.ProofApproved,
		domain.ProofExecuting,
	}
)

func cryptoProofStatusIn(status domain.CryptoProofStatus, allowed []domain.CryptoProofStatus) bool {
	for _, s := range allowed {
		if status == s {
			return true
		}
	}
	return false
}

// guardedCryptoProofUpdate reloads the proof and applies mutate only through
// the store's atomic conditional status UPDATE. It refuses to downgrade
// verified/broadcast/other protected statuses and never overwrites concurrent
// status changes.
func (e *Engine) guardedCryptoProofUpdate(ctx context.Context, proofID string, allowed []domain.CryptoProofStatus, mutate func(*domain.CryptoProofRun)) (*domain.CryptoProofRun, bool, error) {
	fresh, err := e.Store.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		return nil, false, err
	}
	if !cryptoProofStatusIn(fresh.Status, allowed) {
		return fresh, false, nil
	}
	updated := *fresh
	mutate(&updated)
	updated.UpdatedAt = e.now()
	ok, err := e.Store.UpdateCryptoProofRunIfStatus(ctx, updated, allowed...)
	if err != nil {
		return fresh, false, err
	}
	if !ok {
		latest, gerr := e.Store.GetCryptoProofRun(ctx, proofID)
		if gerr != nil {
			return fresh, false, nil
		}
		return latest, false, nil
	}
	return &updated, true, nil
}

func (e *Engine) executeCryptoProofJob(ctx context.Context, payload CryptoProofPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	payload.ProofID = strings.TrimSpace(payload.ProofID)
	payload.Action = strings.ToLower(strings.TrimSpace(payload.Action))
	if payload.ProofID == "" {
		return errors.New("engine: crypto_proof payload missing proof_id")
	}
	proof, err := e.Store.GetCryptoProofRun(ctx, payload.ProofID)
	if err != nil {
		return fmt.Errorf("engine: load crypto proof run %q: %w", payload.ProofID, err)
	}
	attempt, aerr := validateCryptoProofAttempt(payload.Attempt)
	if aerr != nil {
		payload.Action = cryptoActionLabel(payload.Action)
		e.finishCryptoProofFailure(ctx, proof, payload, aerr)
		return aerr
	}
	payload.Attempt = attempt
	normalizedAction, actionOK := normalizeCryptoProofAction(payload.Action)
	if !actionOK {
		payload.Action = "invalid"
		err := errors.New("engine: unknown crypto_proof action")
		e.finishCryptoProofFailure(ctx, proof, payload, err)
		return err
	}
	payload.Action = normalizedAction
	if err := e.validateCryptoProofWorkerRole(ctx, proof, payload.Action); err != nil {
		e.finishCryptoProofFailure(ctx, proof, payload, err)
		return err
	}
	if _, err := e.runCryptoProofAction(ctx, proof, payload); err != nil {
		e.finishCryptoProofFailure(ctx, proof, payload, err)
		return err
	}
	e.finishCryptoProofSuccess(ctx, proof, payload)
	return nil
}

func (e *Engine) runCryptoProofAction(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	switch payload.Action {
	case CryptoActionDiscover:
		return e.cryptoActionDiscover(ctx, proof, payload)
	case CryptoActionInspect:
		return e.cryptoActionInspect(ctx, proof, payload)
	case CryptoActionPlan:
		return e.cryptoActionPlan(ctx, proof, payload)
	case CryptoActionSign:
		return e.cryptoActionSign(ctx, proof, payload)
	case CryptoActionPreview:
		return e.cryptoActionPreview(ctx, proof, payload)
	case CryptoActionExecute, CryptoActionBroadcast:
		return e.cryptoActionExecute(ctx, proof, payload)
	case CryptoActionVerify:
		return e.cryptoActionVerify(ctx, proof, payload)
	case CryptoActionCleanup:
		return e.cryptoActionCleanup(ctx, proof, payload)
	default:
		return "", fmt.Errorf("engine: unknown crypto_proof action %q", payload.Action)
	}
}

func (e *Engine) cryptoRedactText(text string) string {
	if e != nil {
		if red := e.effectiveRedactor(); red != nil {
			text = red.RedactString(text)
		}
	}
	return impactproof.SafeMetricLabel(text)
}

func (e *Engine) appendCryptoProofEvent(ctx context.Context, proof *domain.CryptoProofRun, kind, actorType string, payload map[string]any) {
	if e == nil || e.Store == nil {
		return
	}
	var runPtr *string
	if proof != nil && strings.TrimSpace(proof.RunID) != "" {
		rid := proof.RunID
		runPtr = &rid
	}
	nodeID := ""
	if proof != nil {
		nodeID = proof.NodeID
	}
	_ = e.appendEvent(ctx, runPtr, nodeID, kind, actorType, "crypto_proof", payload)
}

func (e *Engine) finishCryptoProofSuccess(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) {
	if e == nil || e.Store == nil || proof == nil {
		return
	}
	status := string(proof.Status)
	if latest, err := e.Store.GetCryptoProofRun(ctx, proof.ID); err == nil && latest != nil {
		proof = latest
		status = string(latest.Status)
	}
	chain := impactproof.SafeMetricLabel(string(proof.Chain))
	network := impactproof.SafeMetricLabel(string(proof.Network))
	e.metricsSink().CryptoProofRun(impactproof.SafeMetricLabel(status), chain, network)
	e.appendCryptoProofEvent(ctx, proof, "crypto_proof_job_completed", domain.EventActorSystem, map[string]any{
		"proof_run_id": proof.ID,
		"action":       cryptoActionLabel(payload.Action),
		"attempt":      payload.Attempt,
		"dry_run":      payload.DryRun,
		"chain":        string(proof.Chain),
		"network":      string(proof.Network),
		"status":       status,
	})
}

func (e *Engine) finishCryptoProofFailure(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload, cause error) {
	if e == nil || e.Store == nil || cause == nil {
		return
	}
	reason := e.cryptoRedactText(cause.Error())
	metrics := e.metricsSink()
	chain := "unknown"
	network := "unknown"
	if proof != nil {
		if proof.Chain.Valid() {
			chain = string(proof.Chain)
		}
		if proof.Network.Valid() {
			network = string(proof.Network)
		}
	}
	if errors.Is(cause, impactproof.ErrMainnetDisabled) || errors.Is(cause, impactproof.ErrLiveGateDenied) ||
		errors.Is(cause, impactproof.ErrLabProofRequired) || errors.Is(cause, policy.ErrCryptoMainnetDisabled) {
		label := reason
		if errors.Is(cause, impactproof.ErrMainnetDisabled) || errors.Is(cause, policy.ErrCryptoMainnetDisabled) {
			label = "mainnet_disabled"
		}
		metrics.MainnetBlocked(impactproof.SafeMetricLabel(label))
	}
	metrics.CryptoProofRun("failed", impactproof.SafeMetricLabel(chain), impactproof.SafeMetricLabel(network))
	if proof == nil {
		return
	}
	if latest, updated, err := e.guardedCryptoProofUpdate(ctx, proof.ID, cryptoProofFailureAllowedFrom, func(p *domain.CryptoProofRun) {
		p.Status = domain.ProofFailed
		p.SkipReason = reason
	}); err == nil && latest != nil {
		proof = latest
		if updated {
			proof.Status = domain.ProofFailed
		}
	}
	status := string(proof.Status)
	action := cryptoActionLabel(payload.Action)
	runID := strings.TrimSpace(proof.RunID)
	var runPtr *string
	if runID != "" {
		runPtr = &runID
	}
	for _, kind := range []string{"crypto_proof_failed", "crypto_sweep_failed"} {
		_ = e.appendEvent(ctx, runPtr, proof.NodeID, kind, domain.EventActorSystem, "crypto_proof", map[string]any{
			"proof_run_id": proof.ID,
			"action":       action,
			"attempt":      payload.Attempt,
			"dry_run":      payload.DryRun,
			"chain":        string(proof.Chain),
			"network":      string(proof.Network),
			"status":       status,
			"reason":       reason,
		})
	}
}

func mergeCryptoProofResultJSON(raw string, fields map[string]any) string {
	obj := map[string]any{}
	if trimmed := strings.TrimSpace(raw); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
			obj = map[string]any{}
		}
	}
	for k, v := range fields {
		obj[k] = v
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return "{}"
	}
	return string(data)
}

func (e *Engine) cryptoChainAdapter(chain impactproof.Chain) impactproof.ChainAdapter {
	if e == nil {
		return nil
	}
	if e.CryptoExecutor != nil && e.CryptoExecutor.Adapters != nil {
		if a := e.CryptoExecutor.Adapters[chain]; a != nil {
			return a
		}
	}
	if e.CryptoProof != nil && e.CryptoProof.Executor != nil && e.CryptoProof.Executor.Adapters != nil {
		if a := e.CryptoProof.Executor.Adapters[chain]; a != nil {
			return a
		}
	}
	return nil
}

func (e *Engine) cryptoExecutor() *impactproof.Executor {
	if e == nil {
		return nil
	}
	if e.CryptoExecutor != nil {
		return e.CryptoExecutor
	}
	if e.CryptoProof != nil && e.CryptoProof.Executor != nil {
		return e.CryptoProof.Executor
	}
	return nil
}

func (e *Engine) cryptoKeyProvider() func(ctx context.Context, proof domain.CryptoProofRun, plan impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
	if e != nil && e.CryptoKeyProvider != nil {
		return e.CryptoKeyProvider
	}
	if e != nil && e.CryptoProof != nil {
		return e.CryptoProof.KeyProvider
	}
	return nil
}

func (e *Engine) cryptoProofAddress(ctx context.Context, proof *domain.CryptoProofRun) (string, error) {
	if proof == nil {
		return "", errors.New("engine: crypto proof run is nil")
	}
	address := strings.TrimSpace(proof.WalletAddress)
	if address != "" {
		return address, nil
	}
	if strings.TrimSpace(proof.KeyFindingID) != "" {
		finding, err := e.Store.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
		if err != nil {
			return "", fmt.Errorf("engine: load crypto proof finding: %w", err)
		}
		address = strings.TrimSpace(finding.Address)
	}
	if address == "" {
		return "", errors.New("engine: crypto proof has no target wallet address")
	}
	return address, nil
}

func (e *Engine) cryptoTokenAllowlist(ctx context.Context, engagementID string) ([]string, error) {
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
		return nil, errors.New("engine: crypto token allowlist is malformed")
	}
	return out, nil
}

func (e *Engine) cryptoFeePolicy(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network) (impactproof.FeePolicy, error) {
	caps := policy.DefaultCryptoCaps()
	cfg, err := e.Store.GetCryptoProofConfig(ctx, engagementID)
	if err == nil {
		caps, err = policy.EffectiveCryptoCaps(*cfg)
		if err != nil {
			return impactproof.FeePolicy{}, fmt.Errorf("%w: %v", impactproof.ErrCapsExceeded, err)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return impactproof.FeePolicy{}, err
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

func cryptoCapabilityReason(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	if errors.Is(err, cryptoproof.ErrRPCNotConfigured) {
		return "capability_unavailable:rpc_not_configured", true
	}
	msg := strings.ToLower(err.Error())
	idx := strings.Index(msg, "capability_unavailable:")
	if idx < 0 {
		return "", false
	}
	rest := msg[idx:]
	for i, r := range rest {
		if r == ' ' || r == '\n' || r == '\t' || (r == ':' && i > len("capability_unavailable:")) {
			rest = rest[:i]
			break
		}
	}
	return rest, true
}

func (e *Engine) cryptoCapabilitySkip(ctx context.Context, proof *domain.CryptoProofRun, action, goal, capability, reason string) (string, error) {
	if proof == nil {
		return "", errors.New("engine: crypto proof run is nil")
	}
	_, safeReason, ok := impactproof.NormalizeSkipReason(reason)
	if !ok {
		return "", errors.New("crypto_skip_reason_invalid")
	}
	safeCapability := impactproof.SafeMetricLabel(capability)
	e.metricsSink().CapabilitySkip(safeCapability)
	e.appendCryptoProofEvent(ctx, proof, "crypto_capability_skip", domain.EventActorSystem, map[string]any{
		"proof_run_id": proof.ID,
		"action":       cryptoActionLabel(action),
		"chain":        string(proof.Chain),
		"network":      string(proof.Network),
		"capability":   safeCapability,
		"reason":       safeReason,
	})
	latest, updated, err := e.guardedCryptoProofUpdate(ctx, proof.ID, cryptoProofSkipAllowedFrom, func(p *domain.CryptoProofRun) {
		p.Status = domain.ProofSkipped
		p.SkipReason = safeReason
	})
	if err != nil {
		return "", err
	}
	if latest != nil {
		*proof = *latest
		if updated {
			proof.Status = domain.ProofSkipped
			proof.SkipReason = safeReason
		}
	}
	if updated {
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepSkipped, safeReason, nil, nil)
	}
	if updated && e.CoverageSink != nil && goal != "" {
		if err := e.CoverageSink.RecordSkip(ctx, impactproof.SkipEvidence{
			EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
			ProofRunID: proof.ID, Goal: goal, Chain: string(proof.Chain), Network: string(proof.Network),
			Capability: capability, Reason: safeReason,
		}); err != nil {
			return "", err
		}
	}
	return string(proof.Status), nil
}

func (e *Engine) cryptoActionDiscover(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	if e.CryptoScanner == nil {
		e.metricsSink().CapabilitySkip("scanner")
		return "", errors.New("crypto_scanner_unavailable")
	}
	artifactID := strings.TrimSpace(proof.SourceRef)
	if artifactID == "" {
		return "", errors.New("crypto_proof_source_missing")
	}
	scanReq := cryptoproof.ScanRequest{
		EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
		ProofRunID: proof.ID, ArtifactID: artifactID,
		Source: string(proof.SourceKind), SourceRef: artifactID,
		SourceKind: proof.SourceKind,
	}
	if proof.Network == domain.NetworkLabLocal && proof.SourceKind == domain.SourceLab {
		scanReq.LabID = artifactID
	}
	res, err := e.CryptoScanner.ScanArtifact(ctx, scanReq)
	if err != nil {
		return "", err
	}
	captureIDs := make([]string, 0, len(res.Captures))
	for _, cap := range res.Captures {
		if strings.TrimSpace(cap.ID) != "" {
			captureIDs = append(captureIDs, cap.ID)
		}
		e.metricsSink().EvidenceCapture(impactproof.SafeMetricLabel(string(cap.Class)), impactproof.SafeMetricLabel(string(cap.Kind)))
	}
	keyCaptureIDs := append([]string(nil), captureIDs...)
	keyHashes := make([]string, 0, len(res.Findings))
	keySummary := ""
	for _, finding := range res.Findings {
		if strings.TrimSpace(finding.EvidenceID) != "" {
			keyCaptureIDs = append(keyCaptureIDs, finding.EvidenceID)
		}
		if strings.TrimSpace(finding.RawSHA256) != "" {
			keyHashes = append(keyHashes, finding.RawSHA256)
		}
		if keySummary == "" {
			if preview := strings.TrimSpace(finding.MaskedPreview); preview != "" {
				keySummary = preview
			} else if finding.Format.Valid() {
				keySummary = string(finding.Format) + " key found"
			} else {
				keySummary = "key found"
			}
		}
	}
	var firstFindingID, firstAddress string
	for _, finding := range res.Findings {
		if strings.TrimSpace(finding.ID) != "" && firstFindingID == "" {
			firstFindingID = finding.ID
		}
		if strings.TrimSpace(finding.Address) != "" && firstAddress == "" {
			firstAddress = finding.Address
		}
		e.metricsSink().CryptoFinding(impactproof.SafeMetricLabel(string(finding.Format)), impactproof.SafeMetricLabel(string(finding.Chain)))
		if e.CoverageSink != nil {
			refs := append([]string(nil), captureIDs...)
			if strings.TrimSpace(finding.EvidenceID) != "" {
				refs = append(refs, finding.EvidenceID)
			}
			status := ""
			reason := ""
			if !finding.Validated {
				status = "blocked"
				reason = "validation_failed"
			}
			if err := e.CoverageSink.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
				EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
				ProofRunID: proof.ID, CaptureID: finding.EvidenceID, CaptureIDs: captureIDs,
				FindingID: finding.ID, FindingIDs: []string{finding.ID}, EvidenceRefs: refs,
				Format: string(finding.Format), Chain: string(finding.Chain), Network: string(proof.Network),
				Address: finding.Address, Goal: impactproof.ImpactGoalSecretPrivateKeyFlagExfil,
				Status: status, Reason: reason, VerifierStatus: proof.VerifierStatus,
			}); err != nil {
				return "", err
			}
		}
	}
	proofMutable := cryptoProofStatusIn(proof.Status, cryptoProofMutableFrom)
	skipped := false
	safeSkipReason := ""
	for _, skip := range res.Skipped {
		_, detail, ok := impactproof.NormalizeSkipReason(skip.Reason)
		if !ok {
			return "", errors.New("crypto_skip_reason_invalid")
		}
		safeSkipReason = detail
		e.metricsSink().CapabilitySkip(impactproof.SafeMetricLabel(skip.Name))
		skipped = true
		if proofMutable && e.CoverageSink != nil {
			if err := e.CoverageSink.RecordSkip(ctx, impactproof.SkipEvidence{
				EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
				ProofRunID: proof.ID, Goal: impactproof.ImpactGoalSecretPrivateKeyFlagExfil,
				Chain: string(proof.Chain), Network: string(proof.Network),
				Capability: skip.Name, Reason: detail,
				EvidenceRefs: captureIDs,
			}); err != nil {
				return "", err
			}
		}
	}
	if proofMutable {
		changedFields := func(p *domain.CryptoProofRun) bool {
			changed := false
			if p.KeyFindingID == "" && firstFindingID != "" {
				p.KeyFindingID = firstFindingID
				changed = true
			}
			if p.WalletAddress == "" && firstAddress != "" {
				p.WalletAddress = firstAddress
				changed = true
			}
			if len(res.Findings) == 0 && len(res.Captures) == 0 && skipped {
				p.Status = domain.ProofSkipped
				p.SkipReason = safeSkipReason
				changed = true
			}
			return changed
		}
		// Determine whether any field changes before calling the guarded update.
		probe := *proof
		if changedFields(&probe) {
			latest, updated, err := e.guardedCryptoProofUpdate(ctx, proof.ID, cryptoProofMutableFrom, func(p *domain.CryptoProofRun) {
				changedFields(p)
			})
			if err != nil {
				return "", err
			}
			if latest != nil {
				*proof = *latest
				if updated {
					*proof = probe
				}
			}
		}
	}
	if len(res.Findings) > 0 {
		if keySummary == "" {
			keySummary = "key found"
		}
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneWalletKeyFound,
			keySummary, keyCaptureIDs, cryptoMilestoneSafeHashes(keyHashes...))
	}
	if skipped && proof.Status == domain.ProofSkipped && len(res.Findings) == 0 {
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepSkipped,
			safeSkipReason, captureIDs, nil)
	}
	return string(proof.Status), nil
}

func (e *Engine) cryptoActionInspect(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	chain := impactproof.Chain(proof.Chain)
	network := impactproof.Network(proof.Network)
	if err := chain.Validate(); err != nil {
		return "", err
	}
	if err := network.Validate(); err != nil {
		return "", err
	}
	adapter := e.cryptoChainAdapter(chain)
	if adapter == nil {
		return e.cryptoCapabilitySkip(ctx, proof, CryptoActionInspect, impactproof.ImpactGoalCryptoWalletCompromiseSweep,
			"rpc", "capability_unavailable:rpc_not_configured")
	}
	address, err := e.cryptoProofAddress(ctx, proof)
	if err != nil {
		return "", err
	}
	allowlist, err := e.cryptoTokenAllowlist(ctx, proof.EngagementID)
	if err != nil {
		return "", err
	}
	snapshot, err := adapter.Inspect(cryptoproof.WithEngagementID(ctx, proof.EngagementID), impactproof.InspectRequest{
		EngagementID: proof.EngagementID, Address: address, Chain: chain, Network: network,
		TokenAllowlist: allowlist,
	})
	if err != nil {
		if reason, ok := cryptoCapabilityReason(err); ok {
			return e.cryptoCapabilitySkip(ctx, proof, CryptoActionInspect, impactproof.ImpactGoalCryptoWalletCompromiseSweep, "rpc", reason)
		}
		return "", fmt.Errorf("engine: crypto wallet inspect: %w", err)
	}
	if err := snapshot.Validate(); err != nil {
		return "", errors.New("engine: crypto wallet adapter returned an invalid snapshot")
	}
	updated := *proof
	updated.WalletAddress = address
	updated.ResultJSON = mergeCryptoProofResultJSON(updated.ResultJSON, map[string]any{
		"inspection": map[string]any{
			"chain": string(chain), "network": string(network),
			"block_height": snapshot.BlockHeight, "native_atomic": snapshot.NativeAtomic,
			"token_count": len(snapshot.Tokens), "skipped_count": len(snapshot.Skipped),
			"raw_response_sha256": snapshot.RawResponseSHA256,
		},
	})
	updated.UpdatedAt = e.now()
	if err := e.Store.UpdateCryptoProofRun(ctx, updated); err != nil {
		return "", err
	}
	*proof = updated
	e.appendCryptoProofEvent(ctx, proof, "crypto_wallet_inspected", domain.EventActorSystem, map[string]any{
		"proof_run_id": proof.ID, "chain": string(chain), "network": string(network),
		"native_atomic": snapshot.NativeAtomic, "token_count": len(snapshot.Tokens),
		"skipped_count": len(snapshot.Skipped), "raw_response_sha256": snapshot.RawResponseSHA256,
	})
	e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneWalletBalanceChecked,
		fmt.Sprintf("wallet balance checked: tokens=%d skipped=%d", len(snapshot.Tokens), len(snapshot.Skipped)),
		nil, cryptoMilestoneSafeHashes(snapshot.RawResponseSHA256))
	return string(proof.Status), nil
}

func (e *Engine) cryptoActionPlan(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	chain := impactproof.Chain(proof.Chain)
	network := impactproof.Network(proof.Network)
	if err := chain.Validate(); err != nil {
		return "", err
	}
	if err := network.Validate(); err != nil {
		return "", err
	}
	executor := e.cryptoExecutor()
	if executor == nil {
		return "", errors.New("crypto_service_unavailable: impactproof executor is not configured")
	}
	adapter := e.cryptoChainAdapter(chain)
	if adapter == nil {
		return e.cryptoCapabilitySkip(ctx, proof, CryptoActionPlan, impactproof.ImpactGoalCryptoWalletCompromiseSweep,
			"rpc", "capability_unavailable:rpc_not_configured")
	}
	address, err := e.cryptoProofAddress(ctx, proof)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(proof.DestinationID) == "" {
		return "", fmt.Errorf("%w: proof run has no registered destination", impactproof.ErrDestinationNotRegistered)
	}
	dst, err := e.Store.GetCryptoDestination(ctx, proof.DestinationID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: destination is not registered", impactproof.ErrDestinationNotRegistered)
		}
		return "", fmt.Errorf("engine: load crypto destination: %w", err)
	}
	if dst.EngagementID != proof.EngagementID || dst.Chain != proof.Chain || !dst.RevokedAt.IsZero() {
		return "", fmt.Errorf("%w: destination is not an active registered destination for this proof", impactproof.ErrDestinationNotRegistered)
	}
	if proof.DestinationAddress != "" && !strings.EqualFold(strings.TrimSpace(proof.DestinationAddress), strings.TrimSpace(dst.Address)) {
		return "", fmt.Errorf("%w: proof destination address mismatch", impactproof.ErrDestinationMismatch)
	}
	allowlist, err := e.cryptoTokenAllowlist(ctx, proof.EngagementID)
	if err != nil {
		return "", err
	}
	feePolicy, err := e.cryptoFeePolicy(ctx, proof.EngagementID, chain, network)
	if err != nil {
		return "", err
	}
	snapshot, err := adapter.Inspect(cryptoproof.WithEngagementID(ctx, proof.EngagementID), impactproof.InspectRequest{
		EngagementID: proof.EngagementID, Address: address, Chain: chain, Network: network, TokenAllowlist: allowlist,
	})
	if err != nil {
		if reason, ok := cryptoCapabilityReason(err); ok {
			return e.cryptoCapabilitySkip(ctx, proof, CryptoActionPlan, impactproof.ImpactGoalCryptoWalletCompromiseSweep, "rpc", reason)
		}
		return "", fmt.Errorf("engine: crypto wallet inspect before plan: %w", err)
	}
	if err := snapshot.Validate(); err != nil {
		return "", errors.New("engine: crypto wallet adapter returned an invalid snapshot")
	}
	e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneWalletBalanceChecked,
		fmt.Sprintf("wallet balance checked: tokens=%d skipped=%d", len(snapshot.Tokens), len(snapshot.Skipped)),
		nil, cryptoMilestoneSafeHashes(snapshot.RawResponseSHA256))
	plan, err := executor.Plan(ctx, impactproof.PlanRequest{
		EngagementID: proof.EngagementID, ProofRunID: proof.ID,
		Chain: chain, Network: network, From: address, To: dst.Address,
		Snapshot: snapshot, FeePolicy: feePolicy, TokenAllowlist: allowlist, DryRun: payload.DryRun,
	})
	if err != nil {
		return "", err
	}
	fresh, err := e.Store.GetCryptoProofRun(ctx, proof.ID)
	if err != nil {
		return "", err
	}
	fresh.DestinationID = dst.ID
	fresh.DestinationAddress = dst.Address
	fresh.WalletAddress = address
	fresh.ResultJSON = mergeCryptoProofResultJSON(fresh.ResultJSON, map[string]any{
		"plan_id": plan.ID, "intent_hash": plan.IntentHash, "plan_hash": plan.PlanHash,
		"dry_run": payload.DryRun,
	})
	fresh.UpdatedAt = e.now()
	if err := e.Store.UpdateCryptoProofRun(ctx, *fresh); err != nil {
		return "", err
	}
	*proof = *fresh
	transferable := 0
	for _, item := range plan.Items {
		if item.Transferable {
			transferable++
		}
	}
	e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepPlanned,
		fmt.Sprintf("sweep plan created: items=%d transferable=%d", len(plan.Items), transferable),
		nil, cryptoMilestoneSafeHashes(plan.IntentHash, plan.PlanHash))
	return string(proof.Status), nil
}

func assetKindFromTransfer(ctx context.Context, st *store.Store, transferID string) string {
	if st == nil || strings.TrimSpace(transferID) == "" {
		return "unknown"
	}
	tr, err := st.GetCryptoTransfer(ctx, transferID)
	if err != nil || tr == nil || !tr.AssetKind.Valid() {
		return "unknown"
	}
	return string(tr.AssetKind)
}

func (e *Engine) emitCryptoSweepMetricsForTransfer(ctx context.Context, proof *domain.CryptoProofRun, status, transferID string) {
	kind := assetKindFromTransfer(ctx, e.Store, transferID)
	if kind == "" {
		kind = "unknown"
	}
	e.metricsSink().CryptoSweep(impactproof.SafeMetricLabel(status), impactproof.SafeMetricLabel(kind))
	if proof == nil {
		return
	}
}

func (e *Engine) emitCryptoSweepMetricsForProof(ctx context.Context, proof *domain.CryptoProofRun, fallbackStatus string) {
	if proof == nil {
		e.metricsSink().CryptoSweep(impactproof.SafeMetricLabel(fallbackStatus), "unknown")
		return
	}
	transfers, err := e.Store.ListCryptoTransfersByProofRun(ctx, proof.ID)
	if err != nil || len(transfers) == 0 {
		e.metricsSink().CryptoSweep(impactproof.SafeMetricLabel(fallbackStatus), "unknown")
		return
	}
	for _, tr := range transfers {
		e.metricsSink().CryptoSweep(impactproof.SafeMetricLabel(string(tr.Status)), impactproof.SafeMetricLabel(string(tr.AssetKind)))
	}
}

func (e *Engine) cryptoProofService() *impactproof.Service {
	if e == nil || e.CryptoProof == nil {
		return nil
	}
	cp := *e.CryptoProof
	if cp.KeyProvider == nil && e.CryptoKeyProvider != nil {
		cp.KeyProvider = e.CryptoKeyProvider
	}
	return &cp
}

func (e *Engine) cryptoActionSign(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	if err := e.ensureCryptoMainnetEnabled(ctx, proof); err != nil {
		return "", err
	}
	service := e.cryptoProofService()
	if service == nil {
		return "", errors.New("crypto_service_unavailable: impactproof service is not configured")
	}
	if payload.DryRun {
		// Dry-run signing uses the approval pre-approval preview path, which
		// enforces proof status (Planned/Previewed/ApprovalPending; Requested is
		// rejected), scope/policy/caps and the mainnet/lab-proof live gate
		// without signing for broadcast.
		state, err := service.Preview(ctx, proof.ID)
		if err != nil {
			return "", err
		}
		e.emitCryptoSweepMetricsForTransfer(ctx, proof, state.Status, state.TransferID)
		return string(proof.Status), nil
	}
	if proof.Status == domain.ProofApproved || proof.Status == domain.ProofExecuting {
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepApproved,
			"sweep approved", nil, cryptoMilestoneSafeHashes(proof.IntentHash, proof.PlanHash))
	}
	// Non-dry-run signing enforces the same approved proof + consumed
	// approvals + live gate/lab proof + policy/caps gates as Execute and never
	// broadcasts.
	if _, err := service.SignApproved(ctx, proof.ID); err != nil {
		return "", err
	}
	e.emitCryptoSweepMetricsForProof(ctx, proof, "signed")
	return string(proof.Status), nil
}

func (e *Engine) ensureCryptoMainnetEnabled(ctx context.Context, proof *domain.CryptoProofRun) error {
	if proof == nil || proof.Network != domain.NetworkMainnet {
		return nil
	}
	cfg, err := e.Store.GetCryptoProofConfig(ctx, proof.EngagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: mainnet is disabled by default", impactproof.ErrMainnetDisabled)
		}
		return err
	}
	if cfg == nil || !cfg.MainnetEnabled {
		return fmt.Errorf("%w: mainnet is disabled by default", impactproof.ErrMainnetDisabled)
	}
	return nil
}

func (e *Engine) cryptoActionPreview(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	if err := e.ensureCryptoMainnetEnabled(ctx, proof); err != nil {
		return "", err
	}
	service := e.cryptoProofService()
	if service == nil {
		return "", errors.New("crypto_service_unavailable: impactproof service is not configured")
	}
	state, err := service.Preview(ctx, proof.ID)
	if err != nil {
		return "", err
	}
	e.emitCryptoSweepMetricsForTransfer(ctx, proof, state.Status, state.TransferID)
	return string(proof.Status), nil
}

func (e *Engine) cryptoActionExecute(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	if err := e.ensureCryptoMainnetEnabled(ctx, proof); err != nil {
		return "", err
	}
	service := e.cryptoProofService()
	if service == nil {
		return "", errors.New("crypto_service_unavailable: impactproof service is not configured")
	}
	if !payload.DryRun && (proof.Status == domain.ProofApproved || proof.Status == domain.ProofExecuting) {
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepApproved,
			"sweep approved", nil, cryptoMilestoneSafeHashes(proof.IntentHash, proof.PlanHash))
	}
	state, err := service.Execute(ctx, proof.ID, payload.DryRun)
	if err != nil {
		return "", err
	}
	e.emitCryptoSweepMetricsForTransfer(ctx, proof, state.Status, state.TransferID)
	if !payload.DryRun {
		transfers, _ := e.Store.ListCryptoTransfersByProofRun(ctx, proof.ID)
		broadcast := 0
		captureIDs := []string{}
		hashes := []string{proof.IntentHash, proof.PlanHash}
		for _, tr := range transfers {
			if tr.Status == domain.TransferBroadcast || tr.Status == domain.TransferConfirmed {
				broadcast++
				if strings.TrimSpace(tr.EvidenceID) != "" {
					captureIDs = append(captureIDs, tr.EvidenceID)
				}
				hashes = append(hashes, tr.SignedTxSHA256)
			}
		}
		if broadcast == 0 && (state.Status == impactproof.TransferBroadcast || state.Status == impactproof.TransferConfirmed) &&
			strings.TrimSpace(state.TransferID) != "" {
			if tr, terr := e.Store.GetCryptoTransfer(ctx, state.TransferID); terr == nil && tr != nil {
				broadcast++
				if strings.TrimSpace(tr.EvidenceID) != "" {
					captureIDs = append(captureIDs, tr.EvidenceID)
				}
				hashes = append(hashes, tr.SignedTxSHA256)
			}
		}
		if broadcast > 0 || state.Status == impactproof.TransferBroadcast || state.Status == impactproof.TransferConfirmed {
			e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepBroadcast,
				fmt.Sprintf("sweep broadcast: transfers=%d", broadcast),
				captureIDs, cryptoMilestoneSafeHashes(hashes...))
		}
	}
	return string(proof.Status), nil
}

func parseProofEvidenceRefs(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return nil
	}
	var refs []string
	if err := json.Unmarshal([]byte(trimmed), &refs); err != nil {
		return nil
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if strings.TrimSpace(ref) != "" {
			out = append(out, ref)
		}
	}
	return out
}

func (e *Engine) cryptoActionVerify(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	if payload.DryRun {
		return "", errors.New("crypto_verify_dry_run_unsupported: verify does not support dry_run")
	}
	if proof.Status != domain.ProofBroadcast && proof.Status != domain.ProofVerified {
		return "", fmt.Errorf("crypto_verify_status_invalid: proof status %s cannot be verified; broadcast stage required", proof.Status)
	}
	ctx = impactproof.WithAdapterContext(ctx, impactproof.AdapterContext{
		EngagementID: proof.EngagementID,
		Chain:        impactproof.Chain(proof.Chain),
		Network:      impactproof.Network(proof.Network),
	})
	executor := e.cryptoExecutor()
	if executor == nil {
		return "", errors.New("crypto_service_unavailable: impactproof executor is not configured")
	}
	chain := impactproof.Chain(proof.Chain)
	adapter := e.cryptoChainAdapter(chain)
	if adapter == nil {
		return e.cryptoCapabilitySkip(ctx, proof, CryptoActionVerify, impactproof.ImpactGoalCryptoWalletCompromiseSweep,
			"verifier", "capability_unavailable:verifier_unavailable")
	}
	if _, ok := adapter.(impactproof.TransactionVerifier); !ok {
		return e.cryptoCapabilitySkip(ctx, proof, CryptoActionVerify, impactproof.ImpactGoalCryptoWalletCompromiseSweep,
			"verifier", "capability_unavailable:verifier_unavailable")
	}
	result, err := executor.Verify(ctx, proof.ID)
	if err != nil {
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneVerificationFailed,
			e.cryptoRedactText(err.Error()), nil, nil)
		return "", err
	}
	e.emitCryptoSweepMetricsForProof(ctx, proof, result.Status)
	if latest, gerr := e.Store.GetCryptoProofRun(ctx, proof.ID); gerr == nil && latest != nil {
		proof = latest
	}
	if result.Verified && proof.Status == domain.ProofVerified {
		refs := parseProofEvidenceRefs(proof.EvidenceRefsJSON)
		transfers, _ := e.Store.ListCryptoTransfersByProofRun(ctx, proof.ID)
		transferIDs := make([]string, 0, len(transfers))
		txHashes := make([]string, 0, len(transfers))
		confirmedCaps := append([]string(nil), refs...)
		confirmedHashes := []string{proof.IntentHash, proof.PlanHash}
		for _, tr := range transfers {
			if strings.TrimSpace(tr.ID) != "" {
				transferIDs = append(transferIDs, tr.ID)
			}
			if strings.TrimSpace(tr.TxHash) != "" {
				txHashes = append(txHashes, tr.TxHash)
			}
			if strings.TrimSpace(tr.EvidenceID) != "" {
				confirmedCaps = append(confirmedCaps, tr.EvidenceID)
			}
			if strings.TrimSpace(tr.SignedTxSHA256) != "" {
				confirmedHashes = append(confirmedHashes, tr.SignedTxSHA256)
			}
		}
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepConfirmed,
			fmt.Sprintf("sweep confirmed: transfers=%d", len(transferIDs)),
			confirmedCaps, cryptoMilestoneSafeHashes(confirmedHashes...))
		var findingIDs []string
		if strings.TrimSpace(proof.KeyFindingID) != "" {
			findingIDs = append(findingIDs, proof.KeyFindingID)
		}
		if e.CoverageSink != nil {
			if err := e.CoverageSink.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
				EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
				ProofRunID: proof.ID, Goal: impactproof.ImpactGoalCryptoWalletCompromiseSweep,
				Chain: string(proof.Chain), Network: string(proof.Network),
				Status: "verified", Verified: true, VerifierStatus: proof.VerifierStatus,
				TransferIDs: transferIDs, TxHashes: txHashes, EvidenceRefs: refs,
				FindingIDs: findingIDs,
			}); err != nil {
				return "", err
			}
			if strings.TrimSpace(proof.KeyFindingID) != "" {
				if finding, ferr := e.Store.GetCryptoWalletFinding(ctx, proof.KeyFindingID); ferr == nil && finding != nil {
					keyRefs := append([]string(nil), refs...)
					if strings.TrimSpace(finding.EvidenceID) != "" {
						keyRefs = append(keyRefs, finding.EvidenceID)
					}
					if strings.TrimSpace(finding.ArtifactID) != "" {
						keyRefs = append(keyRefs, finding.ArtifactID)
					}
					if err := e.CoverageSink.RecordKeyEvidence(ctx, impactproof.KeyEvidence{
						EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
						ProofRunID: proof.ID, CaptureID: finding.EvidenceID,
						FindingID: finding.ID, FindingIDs: []string{finding.ID},
						EvidenceRefs: keyRefs, Format: string(finding.Format),
						Chain: string(proof.Chain), Network: string(proof.Network),
						Address: finding.Address, Goal: impactproof.ImpactGoalSecretPrivateKeyFlagExfil,
						VerifierStatus: proof.VerifierStatus,
					}); err != nil {
						return "", err
					}
				}
			}
		}
		return string(proof.Status), nil
	}
	if result.Status == "skipped" && result.Reason == "no_sweepable_assets" {
		// Zero balance is truthful non-success and only becomes not_vulnerable
		// when balance-check evidence is retained.
		refs := parseProofEvidenceRefs(proof.EvidenceRefsJSON)
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepSkipped,
			"no_sweepable_assets", refs, nil)
		if len(refs) > 0 && e.CoverageSink != nil {
			if err := e.CoverageSink.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
				EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
				ProofRunID: proof.ID, Goal: impactproof.ImpactGoalCryptoWalletCompromiseSweep,
				Chain: string(proof.Chain), Network: string(proof.Network),
				Status: "not_vulnerable", ZeroBalance: true, Reason: "no_sweepable_assets",
				EvidenceRefs: refs, VerifierStatus: proof.VerifierStatus,
			}); err != nil {
				return "", err
			}
		}
		return "skipped", nil
	}
	if result.Status == "blocked" && (result.Reason == "verifier_required" || result.Reason == "verifier_unavailable" || strings.Contains(result.Reason, "independent_verifier")) {
		e.metricsSink().CapabilitySkip("verifier")
		e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneSweepSkipped,
			"capability_unavailable:verifier_unavailable", parseProofEvidenceRefs(proof.EvidenceRefsJSON), nil)
		e.appendCryptoProofEvent(ctx, proof, "crypto_capability_skip", domain.EventActorSystem, map[string]any{
			"proof_run_id": proof.ID, "action": CryptoActionVerify,
			"chain": string(proof.Chain), "network": string(proof.Network),
			"capability": "verifier", "reason": impactproof.SafeMetricLabel(result.Reason),
		})
		if e.CoverageSink != nil {
			if err := e.CoverageSink.RecordSkip(ctx, impactproof.SkipEvidence{
				EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
				ProofRunID: proof.ID, Goal: impactproof.ImpactGoalCryptoWalletCompromiseSweep,
				Chain: string(proof.Chain), Network: string(proof.Network),
				Capability: "verifier", Reason: "capability_unavailable:verifier_unavailable",
			}); err != nil {
				return "", err
			}
		}
		return "skipped", nil
	}
	e.metricsSink().VerifierFailure()
	refs := parseProofEvidenceRefs(proof.EvidenceRefsJSON)
	failSummary := strings.TrimSpace(result.Reason)
	if failSummary == "" {
		failSummary = "verification_failed"
	}
	e.emitCryptoMilestone(ctx, proof, impactproof.MilestoneVerificationFailed,
		e.cryptoRedactText(failSummary), refs, nil)
	if e.CoverageSink != nil {
		status := result.Status
		if status == "" || status == "broadcast" {
			status = "failed"
		}
		if err := e.CoverageSink.RecordSweepEvidence(ctx, impactproof.SweepEvidence{
			EngagementID: proof.EngagementID, RunID: proof.RunID, NodeID: proof.NodeID,
			ProofRunID: proof.ID, Goal: impactproof.ImpactGoalCryptoWalletCompromiseSweep,
			Chain: string(proof.Chain), Network: string(proof.Network),
			Status: status, Verified: false, Reason: result.Reason,
			EvidenceRefs: refs, VerifierStatus: proof.VerifierStatus,
		}); err != nil {
			return "", err
		}
	}
	reason := strings.TrimSpace(result.Reason)
	if reason == "" {
		reason = "verification_failed"
	}
	return "", fmt.Errorf("crypto_verification_failed: %s", e.cryptoRedactText(reason))
}

func (e *Engine) cryptoActionCleanup(ctx context.Context, proof *domain.CryptoProofRun, payload CryptoProofPayload) (string, error) {
	if proof.SourceKind == domain.SourceLab && strings.TrimSpace(proof.SourceRef) != "" {
		lab, err := e.Store.GetCampaignLab(ctx, proof.SourceRef)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("engine: load crypto lab %q: %w", proof.SourceRef, err)
		}
		if err == nil && lab != nil && lab.EngagementID == proof.EngagementID && lab.Status != domain.LabStopped {
			if err := e.ExecuteLabReplay(ctx, LabReplayPayload{
				EngagementID: proof.EngagementID, LabID: lab.ID, Action: "stop",
			}); err != nil {
				return "", err
			}
		}
	}
	e.appendCryptoProofEvent(ctx, proof, "crypto_proof_cleanup", domain.EventActorSystem, map[string]any{
		"proof_run_id": proof.ID, "action": CryptoActionCleanup,
		"dry_run": payload.DryRun, "chain": string(proof.Chain), "network": string(proof.Network),
	})
	return string(proof.Status), nil
}

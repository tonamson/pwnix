package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/domain"
)

const (
	// MaxMinimizeTrials bounds ddmin oracle trials per Minimize call.
	MaxMinimizeTrials = 500
	// MaxMinimizeDuration bounds wall-clock minimization time.
	MaxMinimizeDuration = 60 * time.Second
)

// ErrMinimizerFailed reports a non-availability oracle failure without
// echoing raw oracle output or errors (which may contain secrets).
var ErrMinimizerFailed = errors.New("research: minimizer failed")

var (
	errMinimizeTrialLimit  = errors.New("research: minimizer trial limit reached")
	errMinimizeDeadline    = errors.New("research: minimizer deadline reached")
	errMinimizeUnavailable = errors.New("research: minimizer oracle unavailable")
	errMinimizeOracle      = errors.New("research: minimizer oracle error")
)

// MinimizerOracle reports whether input reproduces the target crash. The
// returned string is optional stack/output text used to confirm the same
// crash; production oracles run the target harness in the sandbox.
type MinimizerOracle interface {
	Reproduces(ctx context.Context, input []byte) (bool, string, error)
}

// MinimizedResult is the bounded outcome of crash minimization.
type MinimizedResult struct {
	CrashID                  string `json:"crash_id"`
	CampaignID               string `json:"campaign_id"`
	EngagementID             string `json:"engagement_id"`
	StackHash                string `json:"stack_hash"`
	Minimizer                string `json:"minimizer"`
	OriginalSize             int    `json:"original_size"`
	MinimizedSize            int    `json:"minimized_size"`
	Trials                   int    `json:"trials"`
	Reproduced               bool   `json:"reproduced"`
	MinimizedInputArtifactID string `json:"minimized_input_artifact_id,omitempty"`
	Reason                   string `json:"reason,omitempty"`
	TriageJSON               string `json:"triage_json,omitempty"`
}

type minimizeEventPayload struct {
	CrashID       string `json:"crash_id"`
	CampaignID    string `json:"campaign_id"`
	EngagementID  string `json:"engagement_id"`
	StackHash     string `json:"stack_hash"`
	Status        string `json:"status"`
	Minimizer     string `json:"minimizer"`
	OriginalSize  int    `json:"original_size,omitempty"`
	MinimizedSize int    `json:"minimized_size,omitempty"`
	Reproduced    bool   `json:"reproduced"`
	Reason        string `json:"reason,omitempty"`
}

func crashFaultClassForCrash(crash *domain.FuzzCrash) string {
	rec, err := loadCrashTriageRecord(crash.TriageJSON)
	if err == nil {
		if fc := normalizeFaultType(rec.FaultClass); validCrashFaultClass(fc) {
			return fc
		}
		if rec.FaultType != "" {
			if fc := classifyCrashFault(rec.FaultType + "\n" + rec.Summary); fc != "" && fc != CrashFaultCrash {
				return fc
			}
			if ft := normalizeFaultType(rec.FaultType); validCrashFaultClass(ft) {
				return ft
			}
		}
		if fc := classifyCrashFault(rec.Summary); fc != "" && validCrashFaultClass(fc) {
			return fc
		}
	}
	return CrashFaultCrash
}

// Minimize runs bounded deterministic ddmin against a crash input artifact.
// Production uses a sandboxed target harness oracle; tests may inject Oracle.
// Caps.Consume(actions,1) and Caps.Deadline are enforced before any oracle
// trial. Secrets are redacted before storing the minimized artifact. Oracle
// unavailability/not-reproducible leaves the crash status and artifact set
// untouched with a reason; cap/deadline exhaustion returns ErrCapReached with
// a cap_reached event and no artifact.
func (s *CrashService) Minimize(ctx context.Context, crashID string) (*MinimizedResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: crash store is not configured")
	}
	if s.Artifacts == nil {
		return nil, errors.New("research: crash artifacts store is not configured")
	}
	crashID = strings.TrimSpace(crashID)
	if crashID == "" {
		return nil, errors.New("research: crash id is required")
	}
	crash, err := s.getCrashByID(ctx, crashID)
	if err != nil {
		return nil, err
	}
	campaign, err := s.loadCampaignForCrash(ctx, crash)
	if err != nil {
		return nil, err
	}
	runID, err := ResolveCrashRunScope(ctx, s.Store, crash, campaign, "")
	if err != nil {
		return nil, err
	}
	if s.Caps == nil || s.Caps.Tracker == nil {
		return nil, errors.New("research: crash caps tracker is not configured")
	}
	// Every relevant cap metric is checked before artifact/oracle work or any
	// persisted mutation so an exhausted budget leaves no side effects.
	if err := s.Caps.CheckAtCap(ctx, crash.EngagementID, runID, campaign.NodeID); err != nil {
		s.blockCrashForCap(ctx, runID, campaign, err)
		return nil, err
	}
	if err := s.Caps.CheckUsageTokens(ctx, crash.EngagementID, runID, campaign.NodeID); err != nil {
		s.blockCrashForCap(ctx, runID, campaign, err)
		return nil, err
	}
	if strings.TrimSpace(crash.CrashInputArtifactID) == "" {
		return nil, errors.New("research: crash has no input artifact")
	}
	inputData, inputRec, err := s.Artifacts.Read(ctx, crash.CrashInputArtifactID, MaxCrashInputBytes+1)
	if err != nil {
		return nil, fmt.Errorf("research: read crash input artifact: %w", err)
	}
	if inputRec == nil || inputRec.Trust != domain.ArtifactUntrusted {
		return nil, errors.New("research: crash input artifact must be untrusted")
	}
	if len(inputData) > MaxCrashInputBytes || inputRec.Size > int64(MaxCrashInputBytes) {
		return nil, fmt.Errorf("research: crash input artifact exceeds %d bytes", MaxCrashInputBytes)
	}
	input := append([]byte(nil), inputData...)
	faultClass := crashFaultClassForCrash(crash)
	if err := s.Caps.Consume(ctx, crash.EngagementID, runID, campaign.NodeID, domain.CapMetricActions, 1); err != nil {
		s.blockCrashForCap(ctx, runID, campaign, err)
		return nil, err
	}

	oracle := s.Oracle
	if oracle == nil {
		prod, prodErr := s.newProductionOracle(ctx, crash, campaign, runID, faultClass)
		if prodErr != nil {
			if errors.Is(prodErr, ErrToolUnavailable) {
				return s.finishMinimizeUnavailable(ctx, crash, campaign, runID, len(input), prodErr)
			}
			res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "oracle_unavailable", prodErr)
			if recErr != nil {
				return res, errors.Join(prodErr, recErr)
			}
			return res, prodErr
		}
		oracle = prod
	}
	timeBoxMinutes := 0
	effective, err := s.Caps.Tracker.EffectiveCaps(ctx, crash.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("research: load caps for minimization: %w", err)
	}
	timeBoxMinutes = effective.TimeBoxMinutes
	deadlineCtx, cancelDeadline, err := s.Caps.Deadline(ctx, crash.EngagementID, runID, timeBoxMinutes)
	if err != nil {
		return nil, err
	}
	defer cancelDeadline()
	minCtx, cancelMin := context.WithTimeout(deadlineCtx, MaxMinimizeDuration)
	defer cancelMin()

	trials := 0
	try := func(candidate []byte) (bool, error) {
		if trials >= MaxMinimizeTrials {
			return false, errMinimizeTrialLimit
		}
		if err := minCtx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return false, errMinimizeDeadline
			}
			return false, err
		}
		trials++
		ok, output, callErr := oracle.Reproduces(minCtx, candidate)
		if callErr != nil {
			if errors.Is(callErr, context.DeadlineExceeded) || errors.Is(minCtx.Err(), context.DeadlineExceeded) {
				return false, errMinimizeDeadline
			}
			if errors.Is(callErr, context.Canceled) || errors.Is(minCtx.Err(), context.Canceled) {
				return false, context.Canceled
			}
			if errors.Is(callErr, ErrToolUnavailable) {
				return false, errMinimizeUnavailable
			}
			return false, errMinimizeOracle
		}
		if !ok {
			return false, nil
		}
		if !crashOutputMatches(output, crash.StackHash, faultClass) {
			return false, nil
		}
		return true, nil
	}

	handleTrialError := func(trialErr error) (*MinimizedResult, error) {
		switch {
		case errors.Is(trialErr, errMinimizeDeadline):
			if timeBoxMinutes > 0 && ctx.Err() == nil && deadlineCtx.Err() == context.DeadlineExceeded {
				s.recordMinimizeDeadlineCap(ctx, crash, campaign, runID, timeBoxMinutes)
			}
			res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "deadline", nil)
			capErr := fmt.Errorf("%w: minimization deadline exceeded: %w", ErrCapReached, context.DeadlineExceeded)
			if recErr != nil {
				return res, errors.Join(capErr, recErr)
			}
			return nil, capErr
		case errors.Is(trialErr, errMinimizeUnavailable):
			_ = AppendToolUnavailableEvent(context.WithoutCancel(ctx), s.Store, crash.EngagementID, runID, "minimizer_oracle", "oracle_unavailable")
			res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "oracle_unavailable", nil)
			unavailableErr := fmt.Errorf("%w: minimizer oracle unavailable", ErrToolUnavailable)
			if recErr != nil {
				return res, errors.Join(unavailableErr, recErr)
			}
			return res, unavailableErr
		case errors.Is(trialErr, errMinimizeOracle):
			res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "oracle_error", nil)
			failErr := fmt.Errorf("%w: oracle_error", ErrMinimizerFailed)
			if recErr != nil {
				return res, errors.Join(failErr, recErr)
			}
			return res, failErr
		case errors.Is(trialErr, context.Canceled):
			res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "canceled", nil)
			if recErr != nil {
				return res, errors.Join(trialErr, recErr)
			}
			return nil, trialErr
		default:
			res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "oracle_error", nil)
			failErr := fmt.Errorf("%w: oracle_error", ErrMinimizerFailed)
			if recErr != nil {
				return res, errors.Join(failErr, recErr)
			}
			return res, failErr
		}
	}

	// The original input must reproduce the same crash before minimization.
	reproduced, err := try(input)
	if err != nil {
		if errors.Is(err, errMinimizeTrialLimit) {
			res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "trial_cap", nil)
			if recErr != nil {
				return res, recErr
			}
			return res, nil
		}
		return handleTrialError(err)
	}
	if !reproduced {
		res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "not_reproducible", nil)
		if recErr != nil {
			return res, recErr
		}
		return res, nil
	}

	current := append([]byte(nil), input...)
	n := 2
	for len(current) >= 2 && trials < MaxMinimizeTrials {
		if err := minCtx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return handleTrialError(errMinimizeDeadline)
			}
			return handleTrialError(err)
		}
		if n > len(current) {
			n = len(current)
		}
		if n < 2 {
			break
		}
		chunks := splitCrashChunks(current, n)
		reduced := false
		for i := range chunks {
			if trials >= MaxMinimizeTrials {
				break
			}
			candidate := joinCrashChunksExcept(chunks, i)
			if len(candidate) == 0 || len(candidate) == len(current) {
				continue
			}
			ok, trialErr := try(candidate)
			if trialErr != nil {
				if errors.Is(trialErr, errMinimizeTrialLimit) {
					break
				}
				return handleTrialError(trialErr)
			}
			if ok {
				current = candidate
				if n > 2 {
					n--
				}
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}
		if n >= len(current) {
			break
		}
		n *= 2
		if n > len(current) {
			n = len(current)
		}
	}

	if err := minCtx.Err(); err != nil && errors.Is(err, context.DeadlineExceeded) {
		return handleTrialError(errMinimizeDeadline)
	}
	if len(current) >= len(input) {
		reason := "no_smaller_input"
		if trials >= MaxMinimizeTrials {
			reason = "trial_cap"
		}
		res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), reason, nil)
		if recErr != nil {
			return res, recErr
		}
		return res, nil
	}

	redactor := s.redactor()
	minimized := redactCrashInputBytes(current, redactor)
	if len(minimized) >= len(input) {
		res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, len(input), "no_smaller_input", nil)
		if recErr != nil {
			return res, recErr
		}
		return res, nil
	}
	art, err := s.Artifacts.Put(ctx, "", "fuzz:"+crash.CampaignID+":minimized",
		domain.ArtifactUntrusted, "application/octet-stream", minimized)
	if err != nil {
		return nil, fmt.Errorf("research: store minimized crash artifact: %w", err)
	}
	rec, err := loadCrashTriageRecord(crash.TriageJSON)
	if err != nil {
		_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
		return nil, err
	}
	rec.Minimizer = "builtin"
	rec.OriginalSize = len(input)
	rec.MinimizedSize = len(minimized)
	reproducedTrue := true
	rec.Reproduced = &reproducedTrue
	rec.StackHash = crash.StackHash
	rec.Reason = ""
	encoded, err := json.Marshal(rec)
	if err != nil {
		_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
		return nil, fmt.Errorf("research: encode crash triage: %w", err)
	}
	if len(encoded) > MaxCrashTriageJSONBytes {
		_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
		return nil, errors.New("research: crash triage JSON exceeds size bound")
	}
	origStatus := crash.Status
	origTriage := crash.TriageJSON
	origMinimized := crash.MinimizedInputArtifactID
	origFinding := crash.FindingID
	origUpdated := crash.UpdatedAt
	statusBefore := crash.Status
	now := s.nowUTC()
	crash.MinimizedInputArtifactID = art.ID
	crash.TriageJSON = string(encoded)
	crash.UpdatedAt = now
	crash.Status = ""
	if err := s.Store.UpdateFuzzCrash(ctx, *crash); err != nil {
		_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
		return nil, err
	}
	result := &MinimizedResult{
		CrashID: crash.ID, CampaignID: crash.CampaignID, EngagementID: crash.EngagementID,
		StackHash: crash.StackHash, Minimizer: "builtin",
		OriginalSize: len(input), MinimizedSize: len(minimized), Trials: trials,
		Reproduced: true, MinimizedInputArtifactID: art.ID, TriageJSON: string(encoded),
	}
	payload := minimizeEventPayload{
		CrashID: crash.ID, CampaignID: crash.CampaignID, EngagementID: crash.EngagementID,
		StackHash: crash.StackHash, Status: string(statusBefore), Minimizer: "builtin",
		OriginalSize: len(input), MinimizedSize: len(minimized), Reproduced: true,
	}
	if err := s.appendCrashEvent(ctx, "research_crash_triaged", crash.EngagementID, runID, campaign.NodeID, payload); err != nil {
		restoreErr := s.restoreFuzzCrashState(ctx, crash.ID, origStatus, origTriage, origMinimized, origFinding, origUpdated)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, delErr := s.Artifacts.DeleteIfUnreferenced(cleanupCtx, art.ID)
		cancel()
		return nil, errors.Join(err, restoreErr, delErr)
	}
	return result, nil
}

func splitCrashChunks(data []byte, n int) [][]byte {
	if n < 1 {
		n = 1
	}
	if n > len(data) {
		n = len(data)
	}
	chunks := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		start := i * len(data) / n
		end := (i + 1) * len(data) / n
		chunks = append(chunks, data[start:end])
	}
	return chunks
}

func joinCrashChunksExcept(chunks [][]byte, skip int) []byte {
	total := 0
	for i, chunk := range chunks {
		if i == skip {
			continue
		}
		total += len(chunk)
	}
	out := make([]byte, 0, total)
	for i, chunk := range chunks {
		if i == skip {
			continue
		}
		out = append(out, chunk...)
	}
	return out
}

func crashOutputMatches(output, stackHashValue, faultClass string) bool {
	if strings.TrimSpace(output) == "" {
		return true
	}
	if stackHashValue == "" {
		return true
	}
	if stackHash(output, faultClass) == stackHashValue {
		return true
	}
	if faultClass != "" && faultClass != CrashFaultCrash && classifyCrashFault(output) == faultClass {
		return true
	}
	return false
}

func (s *CrashService) blockCrashForCap(ctx context.Context, runID string, campaign *domain.FuzzCampaign, err error) {
	if err == nil {
		return
	}
	if !errors.Is(err, ErrCapReached) {
		return
	}
	_ = PauseRunAndBlockCampaignForCap(context.WithoutCancel(ctx), s.Store, runID, campaign, s.nowUTC())
}

func (s *CrashService) recordMinimizeDeadlineCap(ctx context.Context, crash *domain.FuzzCrash, campaign *domain.FuzzCampaign, runID string, timeBoxMinutes int) {
	if s == nil || s.Caps == nil || timeBoxMinutes <= 0 {
		return
	}
	evCtx := context.WithoutCancel(ctx)
	_ = s.Caps.appendCapReached(evCtx, crash.EngagementID, runID, campaign.NodeID, domain.CapMetricTimeBox, timeBoxMinutes, timeBoxMinutes)
}

func (s *CrashService) recordMinimizeFailure(ctx context.Context, crash *domain.FuzzCrash, campaign *domain.FuzzCampaign, runID string, originalSize int, reason string, cause error) (*MinimizedResult, error) {
	redactor := s.redactor()
	rec, err := loadCrashTriageRecord(crash.TriageJSON)
	if err != nil {
		return nil, err
	}
	rec.Minimizer = "builtin"
	if originalSize > 0 {
		rec.OriginalSize = originalSize
	}
	reproducedFalse := false
	rec.Reproduced = &reproducedFalse
	rec.StackHash = crash.StackHash
	rec.Reason = sanitizeCrashLabel(reason, redactor, MaxCrashReasonRunes)
	rec.MinimizedSize = 0
	encoded, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("research: encode crash triage: %w", err)
	}
	statusBefore := crash.Status
	now := s.nowUTC()
	crash.TriageJSON = string(encoded)
	crash.UpdatedAt = now
	crash.Status = ""
	updateErr := s.Store.UpdateFuzzCrash(ctx, *crash)
	result := &MinimizedResult{
		CrashID: crash.ID, CampaignID: crash.CampaignID, EngagementID: crash.EngagementID,
		StackHash: crash.StackHash, Minimizer: "builtin", OriginalSize: originalSize,
		Reproduced: false, Reason: rec.Reason, TriageJSON: string(encoded),
	}
	payload := minimizeEventPayload{
		CrashID: crash.ID, CampaignID: crash.CampaignID, EngagementID: crash.EngagementID,
		StackHash: crash.StackHash, Status: string(statusBefore), Minimizer: "builtin",
		OriginalSize: originalSize, Reproduced: false, Reason: rec.Reason,
	}
	eventErr := s.appendCrashEvent(ctx, "research_crash_triaged", crash.EngagementID, runID, campaign.NodeID, payload)
	if updateErr != nil && eventErr != nil {
		return result, errors.Join(updateErr, eventErr)
	}
	if updateErr != nil {
		return result, updateErr
	}
	return result, eventErr
}

func (s *CrashService) finishMinimizeUnavailable(ctx context.Context, crash *domain.FuzzCrash, campaign *domain.FuzzCampaign, runID string, originalSize int, cause error) (*MinimizedResult, error) {
	reason := "oracle_unavailable"
	// The production oracle already emits research_tool_unavailable once for
	// its own availability failures; do not emit a duplicate here.
	res, recErr := s.recordMinimizeFailure(ctx, crash, campaign, runID, originalSize, reason, cause)
	unavailableErr := fmt.Errorf("%w: minimizer oracle unavailable", ErrToolUnavailable)
	if recErr != nil {
		return res, errors.Join(unavailableErr, recErr)
	}
	return res, unavailableErr
}

// sandboxMinimizerOracle runs the campaign's target harness in the hardened
// SandboxRunner with network disabled and the campaign's clamped budget,
// staging each candidate input read-only at /src/pwnix-repro-input.
type sandboxMinimizerOracle struct {
	svc        *CrashService
	crash      *domain.FuzzCrash
	campaign   *domain.FuzzCampaign
	loaded     *loadedHarness
	budget     Budget
	imageRef   string
	runID      string
	baseFiles  []SandboxFile
	faultClass string
}

func (s *CrashService) newProductionOracle(ctx context.Context, crash *domain.FuzzCrash, campaign *domain.FuzzCampaign, runID, faultClass string) (MinimizerOracle, error) {
	if s.Runner == nil || s.Availability == nil {
		_ = AppendToolUnavailableEvent(context.WithoutCancel(ctx), s.Store, crash.EngagementID, runID, "minimizer_oracle", "sandbox_runner_unavailable")
		return nil, fmt.Errorf("%w: minimizer sandbox runner or availability is not configured", ErrToolUnavailable)
	}
	asset, err := s.Store.GetSourceAsset(ctx, campaign.TargetSourceID)
	if err != nil || asset == nil || asset.EngagementID != crash.EngagementID {
		return nil, fmt.Errorf("%w: minimizer target source outside engagement", ErrScopeDenied)
	}
	loaded, err := loadHarnessArtifact(ctx, s.Artifacts, campaign.HarnessArtifactID)
	if err != nil {
		return nil, err
	}
	if loaded.Draft.Engine != string(campaign.Engine) ||
		loaded.Draft.SourceAssetID != campaign.TargetSourceID ||
		!engineLanguageAllowed(campaign.Engine, loaded.Language) {
		return nil, fmt.Errorf("%w: harness does not match campaign", ErrHarnessInvalid)
	}
	fs := &FuzzService{
		Store: s.Store, Artifacts: s.Artifacts, Redactor: s.redactor(),
		Runner: s.Runner, Availability: s.Availability, Now: s.Now,
		Getenv: s.Getenv, NetworkMode: "none",
	}
	imageRef, err := fs.requireFuzzToolAvailable(ctx, crash.EngagementID, runID, campaign.Engine, loaded.Language, true)
	if err != nil {
		return nil, err
	}
	requestedBudget, err := decodeFuzzBudgetJSON(campaign.BudgetJSON)
	if err != nil {
		return nil, err
	}
	budget := fs.clampBudget(requestedBudget)
	files, err := fs.prepareSandboxFiles(ctx, campaign, loaded)
	if err != nil {
		return nil, err
	}
	return &sandboxMinimizerOracle{
		svc: s, crash: crash, campaign: campaign, loaded: loaded,
		budget: budget, imageRef: imageRef, runID: runID,
		baseFiles: files, faultClass: faultClass,
	}, nil
}

func (o *sandboxMinimizerOracle) Reproduces(ctx context.Context, input []byte) (bool, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	if len(input) > MaxCrashInputBytes {
		return false, "", fmt.Errorf("research: minimized candidate exceeds %d bytes", MaxCrashInputBytes)
	}
	files := append([]SandboxFile(nil), o.baseFiles...)
	for _, f := range files {
		if f.Path == "pwnix-repro-input" {
			return false, "", errors.New("research: sandbox repro input path conflicts with source")
		}
	}
	files = append(files, SandboxFile{
		Path: "pwnix-repro-input", Content: append([]byte(nil), input...), ReadOnly: true,
	})
	timeout := 5 * time.Second
	maxTimeout := time.Duration(o.budget.FuzzTimeSeconds) * time.Second
	if maxTimeout <= 0 {
		maxTimeout = timeout
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	args := []string{
		"/usr/local/bin/pwnix-fuzz-run",
		"--engine=" + string(o.campaign.Engine),
		"--entrypoint=" + o.loaded.Draft.Entrypoint,
		"--harness=" + o.loaded.Metadata.HarnessFile,
		"--time=1",
		"--max-input=" + strconv.FormatInt(o.budget.MaxInputBytes, 10),
		"--max-crashes=1",
		"--repro-input=/src/pwnix-repro-input",
	}
	if o.loaded.Metadata.BuildFile != "" {
		args = append(args, "--build-script="+o.loaded.Metadata.BuildFile)
	}
	env := map[string]string{
		"HOME":                 "/work",
		"TMPDIR":               "/tmp",
		"FUZZ_ENGINE":          string(o.campaign.Engine),
		"FUZZ_ENTRYPOINT":      o.loaded.Draft.Entrypoint,
		"FUZZ_HARNESS_FILE":    o.loaded.Metadata.HarnessFile,
		"FUZZ_BUDGET_SECONDS":  "1",
		"FUZZ_MAX_INPUT_BYTES": strconv.FormatInt(o.budget.MaxInputBytes, 10),
		"FUZZ_MAX_CRASHES":     "1",
		"FUZZ_REPRO_INPUT":     "/src/pwnix-repro-input",
		"FUZZ_REPRO_MODE":      "1",
	}
	req := SandboxRunRequest{
		EngagementID: o.crash.EngagementID,
		RunID:        o.runID,
		NodeID:       o.campaign.NodeID,
		Kind:         "fuzz_repro",
		ImageRef:     o.imageRef,
		NetworkMode:  "none",
		Args:         args,
		Env:          env,
		SourceFiles:  files,
		Timeout:      timeout,
		MaxTimeout:   maxTimeout,
		Limits: SandboxLimits{
			CPUS: o.budget.CPUS, MemoryBytes: o.budget.MemoryBytes, PidsLimit: DefaultBuildPids,
		},
		Labels: map[string]string{
			"research.campaign_id":         o.campaign.ID,
			"research.crash_id":            o.crash.ID,
			"research.engine":              string(o.campaign.Engine),
			"research.target_source_id":    o.campaign.TargetSourceID,
			"research.harness_artifact_id": o.campaign.HarnessArtifactID,
			"research.minimize":            "repro",
		},
	}
	res, err := o.svc.Runner.Run(ctx, req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
			errors.Is(err, ErrToolUnavailable) {
			return false, "", err
		}
		return false, "", errMinimizeOracle
	}
	output := composeBuildLog(res.Stdout, res.Stderr, o.svc.redactor(), MaxCrashStackBytes)
	text := string(output)
	if strings.TrimSpace(text) == "" {
		return false, "", nil
	}
	if stackHash(text, o.faultClass) != o.crash.StackHash {
		return false, text, nil
	}
	return true, text, nil
}

// compile-time assertion that the production oracle implements the interface.
var _ MinimizerOracle = (*sandboxMinimizerOracle)(nil)

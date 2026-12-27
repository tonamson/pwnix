package vulnresearch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Service orchestrates the L5 autonomous vulnerability research loop. All
// source/artifact input is treated as untrusted; execution is delegated only to
// the injected Sandbox boundary (pinned isolated images, no host exec).
type Service struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Sandbox   Sandbox
	Now       func() time.Time
}

func NewService(st *store.Store, arts *artifacts.Store, red *vault.Redactor, sandbox Sandbox, now ...func() time.Time) (*Service, error) {
	if st == nil || arts == nil {
		return nil, errors.New("vulnresearch: store and artifacts are required")
	}
	if sandbox == nil {
		return nil, ErrSandboxUnavailable
	}
	svc := &Service{Store: st, Artifacts: arts, Redactor: red, Sandbox: sandbox}
	if len(now) > 0 && now[0] != nil {
		svc.Now = now[0]
	}
	return svc, nil
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) redact(text string) string {
	if s != nil && s.Redactor != nil {
		return s.Redactor.RedactString(text)
	}
	return text
}

func sanitizeText(redact func(string) string, raw string, max int) string {
	if redact != nil {
		raw = redact(raw)
	}
	raw = strings.ToValidUTF8(raw, "\uFFFD")
	raw = strings.ReplaceAll(raw, "\x00", "")
	raw = strings.TrimSpace(raw)
	if max > 0 && len(raw) > max {
		raw = raw[:max]
	}
	return raw
}

func newRunID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "vrun_" + hex.EncodeToString(buf), nil
}

func (s *Service) ready() error {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return errors.New("vulnresearch: service is not configured")
	}
	if s.Sandbox == nil {
		return ErrSandboxUnavailable
	}
	return nil
}

// Start validates the authorized target/source snapshot, persists the initial
// run state and returns the planned state. Call Run/StartAndRun to execute.
func (s *Service) Start(ctx context.Context, req Request) (State, error) {
	var zero State
	if err := s.ready(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req.Normalize()
	if req.RunID == "" {
		id, err := newRunID()
		if err != nil {
			return zero, err
		}
		req.RunID = id
	}
	if err := req.Validate(); err != nil {
		return zero, err
	}
	eng, err := s.Store.GetEngagement(ctx, req.EngagementID)
	if err != nil {
		return zero, err
	}
	if eng == nil || (eng.Status != "" && eng.Status != domain.EngagementActive) {
		return zero, fmt.Errorf("%w: engagement is not active", ErrInvalidRequest)
	}
	red := s.redact
	files := make([]SourceFile, 0, len(req.SourceFiles))
	for _, f := range req.SourceFiles {
		content := sanitizeText(red, f.Content, MaxSourceFileBytes)
		if content == "" {
			return zero, fmt.Errorf("%w: source file %q became empty after redaction", ErrInvalidRequest, f.Path)
		}
		files = append(files, SourceFile{
			Path: strings.TrimSpace(f.Path), Language: normalizeLanguage(f.Language),
			Content: content, SHA256: sha256Hex([]byte(content)),
		})
	}
	if err := validateSourceFiles(files); err != nil {
		return zero, err
	}
	now := s.now()
	state := State{
		SchemaVersion: StateSchemaVersion, RunID: req.RunID, EngagementID: req.EngagementID,
		CampaignID: req.CampaignID, TargetID: req.TargetID, Goal: sanitizeText(red, req.Goal, 2000),
		Engine: string(req.Engine), Language: req.Language, Entrypoint: req.Entrypoint,
		Status: StatusPlanned, Phase: PhaseIngest, Budget: req.Budget,
		SourceFiles: files, StartedAt: now, UpdatedAt: now,
	}
	if err := state.Validate(); err != nil {
		return zero, err
	}
	if _, err := s.Store.GetAPTVulnRun(ctx, req.RunID); err == nil {
		return zero, fmt.Errorf("%w: run_id already exists", ErrInvalidRequest)
	} else if !errors.Is(err, store.ErrNotFound) {
		return zero, err
	}
	row := domain.APTVulnRun{
		ID: state.RunID, EngagementID: state.EngagementID, CampaignID: state.CampaignID,
		TargetID: state.TargetID, Status: StatusPlanned, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateAPTVulnRun(ctx, row); err != nil {
		return zero, err
	}
	saved, err := s.saveState(ctx, &state)
	if err != nil {
		return zero, err
	}
	s.appendEvent(ctx, &saved, "m12_vulnresearch_started", map[string]any{
		"vuln_run_id": saved.RunID, "engagement_id": saved.EngagementID,
		"target_id": saved.TargetID, "engine": saved.Engine, "language": saved.Language,
		"entrypoint": saved.Entrypoint, "source_files": len(saved.SourceFiles),
		"goal": saved.Goal,
	})
	return saved, nil
}

// StartAndRun starts and immediately executes the bounded research loop.
func (s *Service) StartAndRun(ctx context.Context, req Request) (State, error) {
	state, err := s.Start(ctx, req)
	if err != nil {
		return state, err
	}
	return s.Run(ctx, state.RunID)
}

func (s *Service) saveState(ctx context.Context, state *State) (State, error) {
	if state == nil {
		return State{}, ErrInvalidState
	}
	if err := state.Validate(); err != nil {
		return *state, err
	}
	now := s.now()
	state.UpdatedAt = now
	raw, err := json.Marshal(state)
	if err != nil {
		return *state, err
	}
	if len(raw) > MaxStateBytes {
		return *state, fmt.Errorf("%w: state exceeds bound", ErrInvalidState)
	}
	provenance := "m12_vulnresearch:state"
	if state.Status == StatusCompleted {
		provenance = "m12_vulnresearch:findings"
	}
	art, err := s.Artifacts.PutOrReuse(ctx, state.RunID, provenance, domain.ArtifactGenerated, "application/json", raw)
	if err != nil {
		return *state, err
	}
	state.StateArtifactID = art.ID
	if state.Status == StatusCompleted {
		state.FindingsArtifactID = art.ID
	}
	if err := s.Store.UpdateAPTVulnRunStatus(ctx, state.RunID, state.Status, art.ID, now); err != nil {
		return *state, err
	}
	return *state, nil
}

func (s *Service) loadState(ctx context.Context, runID string) (State, error) {
	var zero State
	if err := s.ready(); err != nil {
		return zero, err
	}
	run, err := s.Store.GetAPTVulnRun(ctx, strings.TrimSpace(runID))
	if err != nil {
		return zero, err
	}
	if strings.TrimSpace(run.ArtifactID) == "" {
		return zero, fmt.Errorf("%w: run has no state artifact", ErrInvalidState)
	}
	raw, _, err := s.Artifacts.Read(ctx, run.ArtifactID, MaxStateBytes)
	if err != nil {
		return zero, err
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return zero, fmt.Errorf("%w: decode state: %v", ErrInvalidState, err)
	}
	if err := state.Validate(); err != nil {
		return zero, fmt.Errorf("%w: %v", ErrInvalidState, err)
	}
	if state.RunID != run.ID || state.EngagementID != run.EngagementID {
		return zero, fmt.Errorf("%w: state binding mismatch", ErrInvalidState)
	}
	state.StateArtifactID = run.ArtifactID
	return state, nil
}

func (s *Service) appendEvent(ctx context.Context, state *State, kind string, payload map[string]any) {
	if s == nil || s.Store == nil || state == nil {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	runID := state.RunID
	_, _ = s.Store.AppendEvent(ctx, domain.Event{
		RunID: &runID, Ts: s.now(), Kind: kind, ActorType: domain.EventActorTool,
		ActorID: "m12_vulnresearch", NodeID: state.TargetID, PayloadJSON: string(raw),
	})
}

func (s *Service) failRun(ctx context.Context, state *State, cause error) (State, error) {
	reason := sanitizeText(s.redact, cause.Error(), 512)
	state.Status = StatusFailed
	state.Phase = PhaseCompleted
	state.Error = reason
	state.CompletedAt = s.now()
	saved, err := s.saveState(ctx, state)
	if err != nil {
		return *state, err
	}
	s.appendEvent(ctx, &saved, "m12_vulnresearch_failed", map[string]any{
		"vuln_run_id": saved.RunID, "reason": reason,
	})
	return saved, cause
}

func (s *Service) stopRun(ctx context.Context, state *State, reason string, cause error) (State, error) {
	safe := sanitizeText(s.redact, reason, 512)
	state.Status = StatusStopped
	state.Error = safe
	state.CompletedAt = s.now()
	saved, err := s.saveState(ctx, state)
	if err != nil {
		return *state, err
	}
	s.appendEvent(ctx, &saved, "m12_vulnresearch_stopped", map[string]any{
		"vuln_run_id": saved.RunID, "reason": safe,
	})
	if cause == nil {
		cause = ErrBudgetExceeded
	}
	return saved, cause
}

func (s *Service) elapsedExceeded(state *State) bool {
	if state == nil || state.Budget.MaxSeconds <= 0 {
		return false
	}
	start := state.StartedAt
	if start.IsZero() {
		start = state.UpdatedAt
	}
	return s.now().Sub(start) > time.Duration(state.Budget.MaxSeconds)*time.Second
}

// Run executes or resumes the durable research loop for runID.
func (s *Service) Run(ctx context.Context, runID string) (State, error) {
	if err := s.ready(); err != nil {
		return State{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	state, err := s.loadState(ctx, runID)
	if err != nil {
		return state, err
	}
	switch state.Status {
	case StatusCompleted:
		return state, nil
	case StatusStopped:
		return state, ErrRunStopped
	case StatusFailed:
		return state, fmt.Errorf("%w: run previously failed: %s", ErrInvalidState, state.Error)
	case StatusRunning:
		s.appendEvent(ctx, &state, "m12_vulnresearch_resumed", map[string]any{
			"vuln_run_id": state.RunID, "phase": state.Phase, "round": state.Round,
		})
	case StatusPlanned:
		state.Status = StatusRunning
	}
	if state.Status != StatusRunning {
		state.Status = StatusRunning
	}
	state, err = s.saveState(ctx, &state)
	if err != nil {
		return state, err
	}

	for {
		if err := ctx.Err(); err != nil {
			persistCtx := context.WithoutCancel(ctx)
			_, _ = s.saveState(persistCtx, &state)
			return state, err
		}
		if s.elapsedExceeded(&state) {
			return s.stopRun(ctx, &state, "time_budget_exceeded", fmt.Errorf("%w: time budget", ErrBudgetExceeded))
		}
		switch state.Phase {
		case PhaseIngest:
			state.Phase = PhaseAnalyze
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_phase", map[string]any{
				"vuln_run_id": state.RunID, "phase": PhaseAnalyze, "source_files": len(state.SourceFiles),
			})
		case PhaseAnalyze:
			sinks, err := AnalyzeSinks(state.SourceFiles)
			if err != nil {
				return s.failRun(ctx, &state, err)
			}
			state.Sinks = sinks
			state.Phase = PhaseHarness
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_phase", map[string]any{
				"vuln_run_id": state.RunID, "phase": PhaseHarness, "sinks": len(sinks),
			})
		case PhaseHarness:
			if state.Harness == nil {
				h, err := SynthesizeHarness(domain.FuzzEngine(state.Engine), state.Language, state.Entrypoint)
				if err != nil {
					return s.failRun(ctx, &state, err)
				}
				raw, err := json.Marshal(h)
				if err != nil {
					return s.failRun(ctx, &state, err)
				}
				art, err := s.Artifacts.Put(ctx, state.RunID, "m12_vulnresearch:harness", domain.ArtifactUntrusted, "application/json", raw)
				if err != nil {
					return s.failRun(ctx, &state, err)
				}
				h.ArtifactID = art.ID
				state.Harness = &h
				s.appendEvent(ctx, &state, "m12_vulnresearch_harness", map[string]any{
					"vuln_run_id": state.RunID, "engine": h.Engine, "language": h.Language,
					"entrypoint": h.Entrypoint, "sha256": h.SHA256, "artifact_id": art.ID,
				})
			}
			state.Phase = PhaseFuzz
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
		case PhaseFuzz:
			if state.Round == 0 {
				state.Round = 1
			}
			if state.Harness == nil {
				return s.failRun(ctx, &state, fmt.Errorf("%w: harness missing", ErrInvalidState))
			}
			res, runErr := s.Sandbox.RunFuzz(ctx, FuzzRunRequest{
				RunID: state.RunID, EngagementID: state.EngagementID, TargetID: state.TargetID,
				Entrypoint: state.Entrypoint, Engine: domain.FuzzEngine(state.Engine),
				Language: state.Language, Harness: *state.Harness, Round: state.Round, Budget: state.Budget,
			})
			if runErr != nil {
				if ctx.Err() != nil || errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
					persistCtx := context.WithoutCancel(ctx)
					_, _ = s.saveState(persistCtx, &state)
					return state, runErr
				}
				return s.failRun(ctx, &state, fmt.Errorf("vulnresearch: sandbox fuzz: %s", sanitizeText(s.redact, runErr.Error(), 256)))
			}
			if res.TimedOut {
				return s.stopRun(ctx, &state, "fuzz_timeout", fmt.Errorf("%w: fuzz timeout", ErrBudgetExceeded))
			}
			if res.Executions < 0 || state.Executions+res.Executions > state.Budget.MaxExecutions {
				return s.stopRun(ctx, &state, "execution_budget_exceeded", fmt.Errorf("%w: executions", ErrBudgetExceeded))
			}
			state.Executions += res.Executions
			newUnique := 0
			seen := map[string]bool{}
			for _, c := range state.Crashes {
				seen[c.DedupKey] = true
			}
			for _, c := range res.Crashes {
				fault := normalizeFault(c.FaultType)
				if !c.Reproduces || strings.TrimSpace(c.Stack) == "" || fault == "" || len(c.Input) == 0 || int64(len(c.Input)) > state.Budget.MaxInputBytes {
					state.CrashesIgnored++
					s.appendEvent(ctx, &state, "m12_vulnresearch_crash_ignored", map[string]any{
						"vuln_run_id": state.RunID, "reason": "not_reproducible_or_invalid",
					})
					continue
				}
				key, stackHash := crashDedupKey(c.Stack, fault, s.redact)
				if seen[key] {
					state.CrashesDeduped++
					for i := range state.Crashes {
						if state.Crashes[i].DedupKey == key {
							state.Crashes[i].DuplicateObservations++
							break
						}
					}
					s.appendEvent(ctx, &state, "m12_vulnresearch_crash_duplicate", map[string]any{
						"vuln_run_id": state.RunID, "stack_hash": stackHash, "fault_class": fault,
					})
					continue
				}
				if len(state.Crashes) >= state.Budget.MaxCrashes {
					return s.stopRun(ctx, &state, "crash_budget_exceeded", fmt.Errorf("%w: crashes", ErrBudgetExceeded))
				}
				minRes, minErr := s.Sandbox.Minimize(ctx, MinimizeRequest{
					RunID: state.RunID, Crash: c, FaultClass: fault, MaxBytes: state.Budget.MaxInputBytes,
				})
				if minErr != nil {
					if ctx.Err() != nil || errors.Is(minErr, context.Canceled) || errors.Is(minErr, context.DeadlineExceeded) {
						persistCtx := context.WithoutCancel(ctx)
						_, _ = s.saveState(persistCtx, &state)
						return state, minErr
					}
					return s.failRun(ctx, &state, fmt.Errorf("%w: %s", ErrMinimizeFailed, sanitizeText(s.redact, minErr.Error(), 256)))
				}
				if len(minRes.Input) == 0 || len(minRes.Input) > len(c.Input) || len(minRes.Input) > int(state.Budget.MaxInputBytes) {
					return s.failRun(ctx, &state, ErrMinimizeFailed)
				}
				minArt, err := s.Artifacts.Put(ctx, state.RunID, "m12_vulnresearch:minimized", domain.ArtifactUntrusted, "application/octet-stream", minRes.Input)
				if err != nil {
					return s.failRun(ctx, &state, err)
				}
				cl := classifyCrash(fault, c.Stack, s.redact)
				id := crashIDFromKey(key)
				rec := CrashRecord{
					ID: id, DedupKey: key, FaultClass: fault, StackHash: stackHash,
					RootCause: sanitizeText(s.redact, cl.RootCause, 240), CWE: cl.CWE,
					Exploitability: cl.Exploitability, Confidence: cl.Confidence,
					InputSHA256: sha256Hex(c.Input), InputSize: int64(len(c.Input)),
					MinimizedSHA256: minArt.SHA256, MinimizedSize: minArt.Size,
					MinimizedArtifactID: minArt.ID,
				}
				evidenceJSON, err := json.Marshal(map[string]any{
					"vuln_run_id": state.RunID, "crash_id": rec.ID, "fault_class": rec.FaultClass,
					"stack_hash": rec.StackHash, "root_cause": rec.RootCause, "cwe": rec.CWE,
					"exploitability": rec.Exploitability, "confidence": rec.Confidence,
					"input_sha256": rec.InputSHA256, "input_size": rec.InputSize,
					"minimized_sha256": rec.MinimizedSHA256, "minimized_size": rec.MinimizedSize,
				})
				if err != nil {
					return s.failRun(ctx, &state, err)
				}
				evArt, err := s.Artifacts.Put(ctx, state.RunID, "m12_vulnresearch:crash:"+rec.ID, domain.ArtifactGenerated, "application/json", evidenceJSON)
				if err != nil {
					return s.failRun(ctx, &state, err)
				}
				rec.EvidenceArtifactID = evArt.ID
				state.Crashes = append(state.Crashes, rec)
				seen[key] = true
				newUnique++
				s.appendEvent(ctx, &state, "m12_vulnresearch_crash", map[string]any{
					"vuln_run_id": state.RunID, "crash_id": rec.ID, "fault_class": rec.FaultClass,
					"cwe": rec.CWE, "exploitability": rec.Exploitability, "confidence": rec.Confidence,
					"stack_hash": rec.StackHash, "input_sha256": rec.InputSHA256,
					"minimized_sha256": rec.MinimizedSHA256, "artifact_id": rec.EvidenceArtifactID,
				})
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_fuzz", map[string]any{
				"vuln_run_id": state.RunID, "round": state.Round, "executions": res.Executions,
				"new_crashes": newUnique, "deduped": state.CrashesDeduped, "ignored": state.CrashesIgnored,
			})
			if newUnique == 0 && state.Round < state.Budget.MaxRounds {
				state.Round++
				state, err = s.saveState(ctx, &state)
				if err != nil {
					return state, err
				}
				continue
			}
			state.Phase = PhaseTriage
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_phase", map[string]any{
				"vuln_run_id": state.RunID, "phase": PhaseTriage, "crashes": len(state.Crashes),
			})
		case PhaseTriage:
			state.Phase = PhaseClassify
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_phase", map[string]any{
				"vuln_run_id": state.RunID, "phase": PhaseClassify,
			})
		case PhaseClassify:
			state.Phase = PhaseHypotheses
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_phase", map[string]any{
				"vuln_run_id": state.RunID, "phase": PhaseHypotheses, "crashes": len(state.Crashes),
			})
		case PhaseHypotheses:
			s.classifyAndHypothesize(&state)
			state.Phase = PhaseCandidate
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_hypotheses", map[string]any{
				"vuln_run_id": state.RunID, "hypotheses": len(state.Hypotheses),
			})
		case PhaseCandidate:
			for _, c := range state.Crashes {
				if candidateExists(state.Candidates, c.ID) {
					continue
				}
				cand := Candidate{
					ID: candidateIDFromCrash(c.ID), CrashID: c.ID, FaultClass: c.FaultClass,
					RootCause: c.RootCause, Confidence: c.Confidence,
					ArtifactID: c.EvidenceArtifactID, Status: "candidate",
				}
				row := domain.APTExploitCandidate{
					ID: cand.ID, EngagementID: state.EngagementID, VulnRunID: state.RunID,
					FindingID: c.ID, Status: "candidate", Confidence: cand.Confidence,
					ArtifactID: cand.ArtifactID, CreatedAt: s.now(), UpdatedAt: s.now(),
				}
				if _, getErr := s.Store.GetAPTExploitCandidate(ctx, cand.ID); getErr == nil {
					state.Candidates = append(state.Candidates, cand)
					continue
				} else if !errors.Is(getErr, store.ErrNotFound) {
					return s.failRun(ctx, &state, getErr)
				}
				if err := s.Store.CreateAPTExploitCandidate(ctx, row); err != nil {
					return s.failRun(ctx, &state, err)
				}
				state.Candidates = append(state.Candidates, cand)
				s.appendEvent(ctx, &state, "m12_vulnresearch_candidate", map[string]any{
					"vuln_run_id": state.RunID, "candidate_id": cand.ID, "crash_id": cand.CrashID,
					"fault_class": cand.FaultClass, "confidence": cand.Confidence,
					"artifact_id": cand.ArtifactID,
				})
			}
			state.NoCrashFound = len(state.Crashes) == 0
			state.Phase = PhaseCompleted
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
		case PhaseCompleted:
			state.Status = StatusCompleted
			state.CompletedAt = s.now()
			state, err = s.saveState(ctx, &state)
			if err != nil {
				return state, err
			}
			s.appendEvent(ctx, &state, "m12_vulnresearch_completed", map[string]any{
				"vuln_run_id": state.RunID, "crashes": len(state.Crashes),
				"candidates": len(state.Candidates), "no_crash_found": state.NoCrashFound,
				"executions": state.Executions, "findings_artifact_id": state.FindingsArtifactID,
			})
			return state, nil
		default:
			return s.failRun(ctx, &state, fmt.Errorf("%w: unknown phase %q", ErrInvalidState, state.Phase))
		}
	}
}

func candidateExists(cands []Candidate, crashID string) bool {
	for _, c := range cands {
		if c.CrashID == crashID {
			return true
		}
	}
	return false
}

// Stop marks a run stopped; it is safe/idempotent for already completed runs.
func (s *Service) Stop(ctx context.Context, runID string) (State, error) {
	if err := s.ready(); err != nil {
		return State{}, err
	}
	state, err := s.loadState(ctx, runID)
	if err != nil {
		return state, err
	}
	if state.Status == StatusCompleted || state.Status == StatusStopped {
		return state, nil
	}
	state.Status = StatusStopped
	state.Error = "stopped_by_operator"
	state.CompletedAt = s.now()
	saved, err := s.saveState(ctx, &state)
	if err != nil {
		return saved, err
	}
	s.appendEvent(ctx, &saved, "m12_vulnresearch_stopped", map[string]any{
		"vuln_run_id": saved.RunID, "reason": "stopped_by_operator",
	})
	return saved, nil
}

// Status returns the durable state for runID.
func (s *Service) Status(ctx context.Context, runID string) (State, error) {
	return s.loadState(ctx, runID)
}

// ValidateRunState exposes strict state validation for persistence/resume
// callers and tests.
func ValidateRunState(state State) error {
	return state.Validate()
}

var _ = utf8.ValidString

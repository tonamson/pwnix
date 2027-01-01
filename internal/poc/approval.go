package poc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type ReplayApprovalPayload struct {
	Kind              string   `json:"kind"`
	EngagementID      string   `json:"engagement_id"`
	RunID             string   `json:"run_id"`
	FindingID         string   `json:"finding_id"`
	POCID             string   `json:"poc_id"`
	PackageID         string   `json:"package_id"`
	PackageArtifactID string   `json:"package_artifact_id"`
	ManifestSHA256    string   `json:"manifest_sha256"`
	Entrypoint        string   `json:"entrypoint"`
	Interpreter       string   `json:"interpreter"`
	Args              []string `json:"args"`
	Mode              string   `json:"mode"`
	TargetRef         string   `json:"target_ref"`
	TimeoutSeconds    int      `json:"timeout_seconds"`
	SandboxImageRef   string   `json:"sandbox_image_ref"`
}

func ReplayApprovalHash(p ReplayApprovalPayload) (string, error) {
	return policy.CanonicalApprovalHash(string(domain.ApprovalKindPocReplay), p)
}

type ReplayApprovalRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	FindingID    string
	POCID        string
	PackageID    string
	Mode         domain.POCRunMode
	Interpreter  string
	Args         []string
	TargetRef    string
	Timeout      time.Duration
	// Retest marks this replay as a retest of an already-verified finding (vs an
	// initial lab verification). It rides end-to-end so the completion handler
	// can record a durable retest outcome; it is NOT part of the hashed approval
	// payload, so it never affects the approval binding/hash.
	Retest bool
}

type ReplayRequest struct {
	EngagementID    string
	RunID           string
	NodeID          string
	FindingID       string
	POCID           string
	PackageID       string
	Mode            domain.POCRunMode
	Interpreter     string
	Args            []string
	TargetRef       string
	Timeout         time.Duration
	ApprovalID      string
	ApprovalHash    string
	ReplayRequestID string
	// Retest — see ReplayApprovalRequest.Retest. Gates the retest-outcome write
	// in Replay's completion handler.
	Retest bool
}

type ReplayPlan struct {
	Request       ReplayRequest
	Payload       ReplayApprovalPayload
	ApprovalHash  string
	Approval      domain.Approval
	Finding       domain.Finding
	POC           domain.POC
	Package       domain.POCPackage
	PackageFiles  map[string][]byte
	ExpectedCheck ExpectedCheck
	Manifest      Manifest
	ScopeVerified bool
}

type loadedReplayInputs struct {
	Finding       domain.Finding
	POC           domain.POC
	Row           domain.POCPackage
	Package       *Package
	PackageFiles  map[string][]byte
	ExpectedCheck ExpectedCheck
}

func normalizeReplayTimeout(d time.Duration, def time.Duration) time.Duration {
	if d <= 0 {
		d = def
	}
	if d <= 0 {
		d = 120 * time.Second
	}
	if d < time.Second {
		d = time.Second
	}
	if d > 120*time.Second {
		d = 120 * time.Second
	}
	return d
}

func validateReplayArgs(args []string, redactor *vault.Redactor) error {
	if len(args) > 10 {
		return fmt.Errorf("%w: too many arguments", ErrArgsContainSecret)
	}
	for _, arg := range args {
		if len(arg) > 512 {
			return fmt.Errorf("%w: argument exceeds 512 chars", ErrArgsContainSecret)
		}
		if strings.ContainsAny(arg, "\x00\r\n") {
			return fmt.Errorf("%w: argument contains NUL/newline", ErrArgsContainSecret)
		}
		if strings.TrimSpace(arg) != arg {
			// allow surrounding whitespace? reject control-like only; keep simple
		}
		if redactor != nil && redactor.RedactString(arg) != arg {
			return fmt.Errorf("%w: argument contains vault secret", ErrArgsContainSecret)
		}
		if hasPOCSecretPattern(arg) || piiEmailPattern.MatchString(arg) {
			return fmt.Errorf("%w: argument contains secret pattern", ErrArgsContainSecret)
		}
	}
	return nil
}

func validateReplayTargetURL(target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return ErrTargetRequired
	}
	if strings.ContainsAny(target, "\r\n\x00") {
		return ErrTargetRequired
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return ErrTargetRequired
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ErrTargetRequired
	}
	return nil
}

func (s *Service) loadReplayInputs(ctx context.Context, engagementID, runID, findingID, pocID, packageID string) (*loadedReplayInputs, error) {
	engagementID = strings.TrimSpace(engagementID)
	findingID = strings.TrimSpace(findingID)
	pocID = strings.TrimSpace(pocID)
	runID = strings.TrimSpace(runID)
	packageID = strings.TrimSpace(packageID)
	if engagementID == "" || findingID == "" || pocID == "" {
		return nil, ErrInvalidPackage
	}
	if runID != "" {
		run, err := s.Store.GetRun(ctx, runID)
		if err != nil {
			return nil, err
		}
		if run.EngagementID != engagementID {
			return nil, ErrInvalidPackage
		}
	}
	finding, err := s.Store.GetFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if finding.EngagementID != engagementID {
		return nil, ErrInvalidPackage
	}
	pocRow, err := s.Store.GetPOC(ctx, pocID)
	if err != nil {
		return nil, err
	}
	if pocRow.FindingID != finding.ID {
		return nil, ErrInvalidPackage
	}
	var row *domain.POCPackage
	if packageID != "" {
		row, err = s.Store.GetPOCPackage(ctx, packageID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrPackageNotFound
		}
		if err != nil {
			return nil, err
		}
		if row.POCID != pocRow.ID || row.FindingID != finding.ID {
			return nil, ErrPackageNotFound
		}
	} else {
		row, err = s.Store.GetLatestPOCPackageByPOC(ctx, pocRow.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrPackageNotFound
		}
		if err != nil {
			return nil, err
		}
	}
	pkg, files, err := s.loadBundlePackage(ctx, row)
	if err != nil {
		return nil, err
	}
	if pkg.FindingID != finding.ID || pkg.POCID != pocRow.ID {
		return nil, ErrInvalidPackage
	}
	ledger := &ValidateLedger{
		FindingID: finding.ID, POCID: pocRow.ID, ScriptArtifactID: pocRow.ScriptArtifactID,
		ExpectedCheckJSON: pocRow.ExpectedCheckJSON,
		FindingVerified:   findingPackageReplayAllowed(*finding), HaveFindingStatus: true,
		LabEngagement:     s.labEngagement(ctx, finding.EngagementID),
	}
	if errs := ValidatePackage(pkg, ledger, s.Redactor); len(errs) > 0 {
		return nil, fmt.Errorf("%w: package validation failed", ErrInvalidPackage)
	}
	ec, err := parseExpectedCheckJSON(pocRow.ExpectedCheckJSON)
	if err != nil || ec != pkg.Manifest.ExpectedCheck {
		return nil, ErrInvalidPackage
	}
	return &loadedReplayInputs{
		Finding: *finding, POC: *pocRow, Row: *row, Package: pkg,
		PackageFiles: files, ExpectedCheck: ec,
	}, nil
}

func (s *Service) buildReplayPayload(ctx context.Context, in *loadedReplayInputs, req ReplayApprovalRequest) (ReplayApprovalPayload, error) {
	if !req.Mode.Valid() {
		return ReplayApprovalPayload{}, ErrInvalidMode
	}
	if err := validateReplayArgs(req.Args, s.Redactor); err != nil {
		return ReplayApprovalPayload{}, err
	}
	interpreter := strings.TrimSpace(req.Interpreter)
	if interpreter == "" {
		interpreter = in.Package.Interpreter
	}
	if interpreter != in.Package.Interpreter {
		return ReplayApprovalPayload{}, ErrInvalidInterpreter
	}
	targetRef := strings.TrimSpace(req.TargetRef)
	switch req.Mode {
	case domain.POCRunModeLabReplica:
		if targetRef != "" {
			return ReplayApprovalPayload{}, fmt.Errorf("%w: lab_replica must not set target_ref", ErrTargetRequired)
		}
		// offline lab replica never needs a target/scope check
	case domain.POCRunModeInScopeTarget:
		if in.Package.Language != string(domain.POCLanguageHTTP) || interpreter != "curl" {
			return ReplayApprovalPayload{}, ErrInvalidInterpreter
		}
		if err := validateReplayTargetURL(targetRef); err != nil {
			return ReplayApprovalPayload{}, err
		}
		if s.Scope == nil {
			return ReplayApprovalPayload{}, ErrScopeUnavailable
		}
		if err := s.Scope.Validate(ctx, req.EngagementID, targetRef); err != nil {
			if errors.Is(err, ErrEngagementUnauthorized) {
				return ReplayApprovalPayload{}, ErrEngagementUnauthorized
			}
			if errors.Is(err, ErrScopeDenied) {
				return ReplayApprovalPayload{}, ErrScopeDenied
			}
			if errors.Is(err, ErrScopeUnavailable) {
				return ReplayApprovalPayload{}, ErrScopeUnavailable
			}
			return ReplayApprovalPayload{}, ErrScopeDenied
		}
	}
	timeout := normalizeReplayTimeout(req.Timeout, s.DefaultTimeout)
	args := make([]string, len(req.Args))
	copy(args, req.Args)
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = in.Finding.RunID
	}
	return ReplayApprovalPayload{
		Kind:         string(domain.ApprovalKindPocReplay),
		EngagementID: req.EngagementID, RunID: runID, FindingID: in.Finding.ID,
		POCID: in.POC.ID, PackageID: in.Row.ID, PackageArtifactID: in.Row.PackageArtifactID,
		ManifestSHA256: in.Row.ManifestSHA256, Entrypoint: in.Package.Entrypoint,
		Interpreter: interpreter, Args: args, Mode: string(req.Mode),
		TargetRef: targetRef, TimeoutSeconds: int(timeout.Seconds()),
		SandboxImageRef: s.sandboxImageRef(),
	}, nil
}

// ResolveReplayPayload validates the exact replay binding (scope, package
// integrity, hashes, mode/args/target) and returns the canonical replay
// payload plus its approval hash. It creates no approval row and performs no
// replay or other state mutation.
func (s *Service) ResolveReplayPayload(ctx context.Context, req ReplayApprovalRequest) (ReplayApprovalPayload, string, error) {
	if s == nil || s.Store == nil || s.Redactor == nil {
		return ReplayApprovalPayload{}, "", errors.New("poc: service is not configured")
	}
	in, err := s.loadReplayInputs(ctx, req.EngagementID, req.RunID, req.FindingID, req.POCID, req.PackageID)
	if err != nil {
		return ReplayApprovalPayload{}, "", err
	}
	payload, err := s.buildReplayPayload(ctx, in, req)
	if err != nil {
		return ReplayApprovalPayload{}, "", err
	}
	hash, err := ReplayApprovalHash(payload)
	if err != nil {
		return ReplayApprovalPayload{}, "", err
	}
	return payload, hash, nil
}

func (s *Service) RequestReplayApproval(ctx context.Context, req ReplayApprovalRequest) (*domain.Approval, error) {
	if s == nil || s.Store == nil || s.Redactor == nil || s.Approvals == nil {
		return nil, errors.New("poc: service is not configured")
	}
	in, err := s.loadReplayInputs(ctx, req.EngagementID, req.RunID, req.FindingID, req.POCID, req.PackageID)
	if err != nil {
		return nil, err
	}
	payload, err := s.buildReplayPayload(ctx, in, req)
	if err != nil {
		return nil, err
	}
	hash, err := ReplayApprovalHash(payload)
	if err != nil {
		return nil, err
	}
	proposed, err := policy.CanonicalApprovalJSON(payload)
	if err != nil {
		return nil, err
	}
	title := sanitizeInlineString(s.Redactor.RedactString(in.Finding.Title), 120)
	desc := "PoC replay: " + title
	now := s.nowUTC()
	created, err := s.Approvals.Request(ctx, approval.RequestInput{
		EngagementID: in.Finding.EngagementID, ApprovalKind: domain.ApprovalKindPocReplay,
		RunID: payload.RunID, NodeID: req.NodeID, Description: desc, Risk: "high",
		ProposedActionJSON: string(proposed), InvocationHash: hash,
		RequestedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func (s *Service) PrepareReplay(ctx context.Context, req ReplayRequest) (ReplayPlan, error) {
	if s == nil || s.Store == nil || s.Redactor == nil {
		return ReplayPlan{}, errors.New("poc: service is not configured")
	}
	in, err := s.loadReplayInputs(ctx, req.EngagementID, req.RunID, req.FindingID, req.POCID, req.PackageID)
	if err != nil {
		return ReplayPlan{}, err
	}
	approvalReq := ReplayApprovalRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		FindingID: req.FindingID, POCID: req.POCID, PackageID: req.PackageID,
		Mode: req.Mode, Interpreter: req.Interpreter, Args: req.Args,
		TargetRef: req.TargetRef, Timeout: req.Timeout,
	}
	payload, err := s.buildReplayPayload(ctx, in, approvalReq)
	if err != nil {
		return ReplayPlan{}, err
	}
	expectedHash, err := ReplayApprovalHash(payload)
	if err != nil {
		return ReplayPlan{}, err
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if approvalID == "" || approvalHash == "" {
		return ReplayPlan{}, ErrApprovalRequired
	}
	if subtle.ConstantTimeCompare([]byte(approvalHash), []byte(expectedHash)) != 1 {
		return ReplayPlan{}, ErrApprovalHashMismatch
	}
	appr, err := s.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ReplayPlan{}, ErrApprovalInvalid
		}
		return ReplayPlan{}, err
	}
	if appr.ApprovalKind != domain.ApprovalKindPocReplay {
		return ReplayPlan{}, ErrApprovalInvalid
	}
	switch appr.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return ReplayPlan{}, ErrApprovalExpired
	default:
		return ReplayPlan{}, ErrApprovalInvalid
	}
	now := s.nowUTC()
	if !appr.ExpiresAt.IsZero() && !appr.ExpiresAt.After(now) {
		return ReplayPlan{}, ErrApprovalExpired
	}
	if appr.InvocationHash == "" || subtle.ConstantTimeCompare([]byte(appr.InvocationHash), []byte(expectedHash)) != 1 {
		return ReplayPlan{}, ErrApprovalHashMismatch
	}
	if appr.EngagementID != "" && appr.EngagementID != in.Finding.EngagementID {
		return ReplayPlan{}, ErrApprovalInvalid
	}
	if strings.TrimSpace(appr.ProposedActionJSON) != "" && appr.ProposedActionJSON != "{}" {
		var storedPayload ReplayApprovalPayload
		if err := jsonUnmarshalStrictReplay(appr.ProposedActionJSON, &storedPayload); err == nil {
			storedHash, herr := ReplayApprovalHash(storedPayload)
			if herr != nil || storedHash != expectedHash {
				return ReplayPlan{}, ErrApprovalHashMismatch
			}
		}
	}
	files := map[string][]byte{}
	for p, data := range in.PackageFiles {
		files[p] = append([]byte(nil), data...)
	}
	return ReplayPlan{
		Request: req, Payload: payload, ApprovalHash: expectedHash, Approval: *appr,
		Finding: in.Finding, POC: in.POC, Package: in.Row, PackageFiles: files,
		ExpectedCheck: in.ExpectedCheck, Manifest: in.Package.Manifest,
		ScopeVerified: req.Mode == domain.POCRunModeLabReplica || req.Mode == domain.POCRunModeInScopeTarget,
	}, nil
}

func jsonUnmarshalStrictReplay(raw string, out *ReplayApprovalPayload) error {
	dec := jsonNewDecoder(raw)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}

func (s *Service) ConsumeReplayApproval(ctx context.Context, plan ReplayPlan, replayRequestID string) (domain.Approval, error) {
	replayRequestID = strings.TrimSpace(replayRequestID)
	if replayRequestID == "" {
		return domain.Approval{}, ErrReplayRequestRequired
	}
	if s.Approvals == nil {
		return domain.Approval{}, ErrApprovalsRequired
	}
	ref := "poc_replay:" + replayRequestID
	appr, err := s.Approvals.Consume(ctx, plan.Approval.ID, plan.ApprovalHash, "poc_replay", ref)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrApprovalConsumed):
			return domain.Approval{}, ErrApprovalConsumed
		case errors.Is(err, store.ErrApprovalExpired), errors.Is(err, approval.ErrApprovalExpired):
			return domain.Approval{}, ErrApprovalExpired
		case errors.Is(err, store.ErrApprovalHashMismatch), errors.Is(err, approval.ErrApprovalHashMismatch):
			return domain.Approval{}, ErrApprovalHashMismatch
		case errors.Is(err, store.ErrApprovalInvalid), errors.Is(err, approval.ErrApprovalInvalid):
			return domain.Approval{}, ErrApprovalInvalid
		default:
			return domain.Approval{}, err
		}
	}
	return *appr, nil
}

type jsonDecoder = json.Decoder

func jsonNewDecoder(raw string) *json.Decoder {
	return json.NewDecoder(strings.NewReader(raw))
}

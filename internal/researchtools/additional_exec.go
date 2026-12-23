package researchtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/research"
	"pwnix/internal/store"
	"pwnix/internal/verify"
)

type redactedToolError struct {
	msg   string
	cause error
}

func (e *redactedToolError) Error() string { return e.msg }
func (e *redactedToolError) Unwrap() error { return e.cause }

func (d *Default) redactToolError(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(d.redactor().RedactString(strings.Join(strings.Fields(err.Error()), " ")))
	if msg == "" {
		msg = "research tool failed"
	}
	if msg == err.Error() {
		return err
	}
	return &redactedToolError{msg: msg, cause: err}
}

func unavailableReason(tool string, err error) (string, bool) {
	if err == nil {
		return "", false
	}
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, research.ErrBuildDisabled):
		return "build_disabled", true
	case errors.Is(err, research.ErrOASTNotConfigured):
		return "oast_not_configured", true
	case errors.Is(err, research.ErrReplicaUnavailable):
		return "replica_unavailable", true
	case errors.Is(err, research.ErrClonerUnavailable):
		return "cloner_unavailable", true
	case errors.Is(err, research.ErrToolUnavailable):
		if strings.Contains(msg, "image") {
			return "image_unavailable", true
		}
		if tool == ToolResearchFuzzRun {
			return "fuzz_unavailable", true
		}
		return "tool_unavailable", true
	case strings.Contains(msg, "disabled"):
		return "unavailable", true
	}
	return "", false
}

func (d *Default) unavailableResult(tool, reason string, cause error) (Result, error) {
	out, encErr := d.encodeEnvelope(map[string]any{
		"status": "unavailable",
		"tool":   tool,
		"reason": reason,
	})
	if encErr != nil {
		return Result{}, d.redactToolError(cause)
	}
	if cause == nil {
		cause = errors.New(reason)
	}
	return out, fmt.Errorf("researchtools: %s unavailable (%s): %w", tool, reason, d.redactToolError(cause))
}

func (d *Default) baseStore() *store.Store {
	if d != nil && d.Store != nil {
		return d.Store
	}
	if d != nil && d.Services != nil {
		return d.Services.Store
	}
	return nil
}

func (d *Default) resolveAdditionalStore() (*store.Store, error) {
	st := d.baseStore()
	if st == nil {
		return nil, errors.New("researchtools: store is not configured")
	}
	return st, nil
}

func (d *Default) baseArtifacts() *artifacts.Store {
	if d != nil && d.Artifacts != nil {
		return d.Artifacts
	}
	if d != nil && d.Artifact != nil {
		return d.Artifact
	}
	if d != nil && d.Services != nil {
		return d.Services.Artifacts
	}
	return nil
}

func (d *Default) capsService(fallback *research.Caps) *research.Caps {
	if d != nil && d.Caps != nil {
		return d.Caps
	}
	if fallback != nil {
		return fallback
	}
	if d != nil && d.Services != nil && d.Services.Caps != nil {
		return d.Services.Caps
	}
	return nil
}

func requireCaps(caps *research.Caps) error {
	if caps == nil || caps.Tracker == nil || caps.Tracker.Store == nil {
		return errors.New("researchtools: caps tracker is not configured")
	}
	return nil
}

func precheckAdditionalCaps(ctx context.Context, caps *research.Caps, engID, runID, nodeID string) (context.Context, context.CancelFunc, error) {
	if err := requireCaps(caps); err != nil {
		return ctx, func() {}, err
	}
	if err := caps.CheckAtCap(ctx, engID, runID, nodeID); err != nil {
		return ctx, func() {}, err
	}
	if err := caps.CheckUsageTokens(ctx, engID, runID, nodeID); err != nil {
		return ctx, func() {}, err
	}
	eff, err := caps.Tracker.EffectiveCaps(ctx, engID)
	if err != nil {
		return ctx, func() {}, err
	}
	if eff.TimeBoxMinutes > 0 {
		return caps.Deadline(ctx, engID, runID, eff.TimeBoxMinutes)
	}
	return ctx, func() {}, nil
}

func (d *Default) resolveAdditionalEngagement(ctx context.Context, req Request, argEngagement string) (string, *domain.Engagement, error) {
	engID, err := d.resolveRoleEngagement(req.EngagementID, argEngagement)
	if err != nil {
		return "", nil, err
	}
	eng, err := d.verifyRoleEngagement(ctx, engID)
	if err != nil {
		return "", nil, err
	}
	return engID, eng, nil
}

func (d *Default) verifyOptionalToolRun(ctx context.Context, engID, runID string, required bool) error {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		if required {
			return fmt.Errorf("%w: run_id is required", ErrScopeDenied)
		}
		return nil
	}
	if _, err := d.verifyRoleRun(ctx, engID, runID); err != nil {
		return err
	}
	return nil
}

func (d *Default) buildService() (*research.BuildService, error) {
	var svc *research.BuildService
	if d.Build != nil {
		svc = d.Build
	} else if d.Services != nil {
		svc = d.Services.Build
	}
	if svc == nil {
		return nil, errors.New("researchtools: build service is not configured")
	}
	if svc.Store == nil {
		svc.Store = d.baseStore()
	}
	if svc.Artifacts == nil {
		svc.Artifacts = d.baseArtifacts()
	}
	if svc.Redactor == nil {
		svc.Redactor = d.redactor()
	}
	if svc.Caps == nil {
		svc.Caps = d.capsService(nil)
	}
	if svc.Store == nil || svc.Artifacts == nil {
		return nil, errors.New("researchtools: build service dependencies are not configured")
	}
	return svc, nil
}

func (d *Default) staticService() (*research.StaticService, error) {
	var svc *research.StaticService
	if d.Static != nil {
		svc = d.Static
	} else if d.Services != nil {
		svc = d.Services.Static
	}
	if svc == nil {
		return nil, errors.New("researchtools: static analysis service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Artifacts == nil {
		cp.Artifacts = d.baseArtifacts()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Store == nil || cp.Artifacts == nil {
		return nil, errors.New("researchtools: static analysis service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) patchService() (*research.PatchService, error) {
	var svc *research.PatchService
	if d.Patches != nil {
		svc = d.Patches
	} else if d.Patch != nil {
		svc = d.Patch
	} else if d.Services != nil {
		svc = d.Services.Patches
	}
	if svc == nil {
		return nil, errors.New("researchtools: patch service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Artifacts == nil {
		cp.Artifacts = d.baseArtifacts()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Store == nil || cp.Artifacts == nil {
		return nil, errors.New("researchtools: patch service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) variantService() (*research.VariantService, error) {
	var svc *research.VariantService
	if d.Variant != nil {
		svc = d.Variant
	} else if d.Services != nil {
		svc = d.Services.Variant
	}
	if svc == nil {
		return nil, errors.New("researchtools: variant service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Source == nil {
		if q, qerr := d.queryService(); qerr == nil {
			cp.Source = q
		}
	}
	if cp.Source != nil {
		if cp.Source.Store == nil {
			cp.Source.Store = d.baseStore()
		}
		if cp.Source.Artifacts == nil {
			cp.Source.Artifacts = d.baseArtifacts()
		}
		if cp.Source.Redactor == nil {
			cp.Source.Redactor = d.redactor()
		}
	}
	if cp.Patches == nil {
		if p, perr := d.patchService(); perr == nil {
			cp.Patches = p
		}
	}
	if cp.Store == nil {
		return nil, errors.New("researchtools: variant service dependencies are not configured")
	}
	if cp.Source == nil && cp.Patches == nil {
		return nil, errors.New("researchtools: variant service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) fuzzService() (*research.FuzzService, error) {
	var svc *research.FuzzService
	if d.Fuzz != nil {
		svc = d.Fuzz
	} else if d.Services != nil {
		svc = d.Services.Fuzz
	}
	if svc == nil {
		return nil, errors.New("researchtools: fuzz service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Artifacts == nil {
		cp.Artifacts = d.baseArtifacts()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Store == nil || cp.Artifacts == nil {
		return nil, errors.New("researchtools: fuzz service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) crashService() (*research.CrashService, error) {
	var svc *research.CrashService
	if d.Crash != nil {
		svc = d.Crash
	} else if d.Services != nil {
		svc = d.Services.Crash
	}
	if svc == nil {
		return nil, errors.New("researchtools: crash service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Artifacts == nil {
		cp.Artifacts = d.baseArtifacts()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Store == nil {
		return nil, errors.New("researchtools: crash service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) hypothesisService() (*research.HypothesisService, error) {
	var svc *research.HypothesisService
	if d.Hypothesis != nil {
		svc = d.Hypothesis
	} else if d.Experiment != nil {
		svc = d.Experiment
	} else if d.Services != nil {
		svc = d.Services.Hypothesis
	}
	if svc == nil {
		return nil, errors.New("researchtools: hypothesis service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Store == nil {
		return nil, errors.New("researchtools: hypothesis service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) differentialService() (*research.DifferentialService, error) {
	var svc *research.DifferentialService
	if d.Differential != nil {
		svc = d.Differential
	} else if d.Services != nil {
		svc = d.Services.Differential
	}
	if svc == nil {
		return nil, errors.New("researchtools: differential service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Artifacts == nil {
		cp.Artifacts = d.baseArtifacts()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Store == nil || cp.Artifacts == nil {
		return nil, errors.New("researchtools: differential service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) oastService() (*research.OASTAdapter, error) {
	var svc *research.OASTAdapter
	if d.OAST != nil {
		svc = d.OAST
	} else if d.Services != nil {
		svc = d.Services.OAST
	}
	if svc == nil {
		return nil, errors.New("researchtools: OAST service is not configured")
	}
	if svc.Store == nil {
		svc.Store = d.baseStore()
	}
	if svc.Artifacts == nil {
		svc.Artifacts = d.baseArtifacts()
	}
	if svc.Redactor == nil {
		svc.Redactor = d.redactor()
	}
	if svc.Caps == nil {
		svc.Caps = d.capsService(nil)
	}
	if svc.Store == nil {
		return nil, errors.New("researchtools: OAST service dependencies are not configured")
	}
	return svc, nil
}

func (d *Default) replicaService() (*research.ReplicaService, error) {
	var svc *research.ReplicaService
	if d.Replica != nil {
		svc = d.Replica
	} else if d.Services != nil {
		svc = d.Services.Replica
	}
	if svc == nil {
		return nil, errors.New("researchtools: replica service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Artifacts == nil {
		cp.Artifacts = d.baseArtifacts()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Store == nil {
		return nil, errors.New("researchtools: replica service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) verifierService() (*research.ResearchVerifier, error) {
	var svc *research.ResearchVerifier
	if d.Verify != nil {
		svc = d.Verify
	} else if d.Candidate != nil {
		svc = d.Candidate
	} else if d.Services != nil {
		svc = d.Services.Verify
	}
	if svc == nil {
		return nil, errors.New("researchtools: research verifier service is not configured")
	}
	cp := *svc
	if cp.Store == nil {
		cp.Store = d.baseStore()
	}
	if cp.Artifacts == nil {
		cp.Artifacts = d.baseArtifacts()
	}
	if cp.Redactor == nil {
		cp.Redactor = d.redactor()
	}
	if cp.Caps == nil {
		cp.Caps = d.capsService(nil)
	}
	if cp.Store == nil {
		return nil, errors.New("researchtools: research verifier service dependencies are not configured")
	}
	return &cp, nil
}

func (d *Default) verifyService() (*verify.Service, error) {
	if d.VerifyService != nil {
		if d.VerifyService.Store == nil {
			cp := *d.VerifyService
			cp.Store = d.baseStore()
			if cp.Store == nil {
				return nil, errors.New("researchtools: verify service dependencies are not configured")
			}
			return &cp, nil
		}
		return d.VerifyService, nil
	}
	if d.Verify != nil && d.Verify.Verify != nil {
		cp := *d.Verify.Verify
		if cp.Store == nil {
			cp.Store = d.baseStore()
		}
		if cp.Store != nil {
			return &cp, nil
		}
	}
	if d.Services != nil && d.Services.Verify != nil && d.Services.Verify.Verify != nil {
		cp := *d.Services.Verify.Verify
		if cp.Store == nil {
			cp.Store = d.baseStore()
		}
		if cp.Store != nil {
			return &cp, nil
		}
	}
	return nil, errors.New("researchtools: verify service is not configured")
}

func (d *Default) executeAdditionalTool(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req.ToolName == "" || !isAdditionalTool(req.ToolName) {
		return Result{}, fmt.Errorf("%w: %q", ErrUnknownTool, req.ToolName)
	}
	switch req.ToolName {
	case ToolResearchSourceBuild:
		return d.executeResearchSourceBuild(ctx, req, sanitized)
	case ToolResearchStaticScan:
		return d.executeResearchStaticScan(ctx, req, sanitized)
	case ToolResearchPatchSearch:
		return d.executeResearchPatchSearch(ctx, req, sanitized)
	case ToolResearchVariantAnalyze:
		return d.executeResearchVariantAnalyze(ctx, req, sanitized)
	case ToolResearchFuzzRun:
		return d.executeResearchFuzzRun(ctx, req, sanitized)
	case ToolResearchCrashTriage:
		return d.executeResearchCrashTriage(ctx, req, sanitized)
	case ToolResearchExperimentRun:
		return d.executeResearchExperimentRun(ctx, req, sanitized)
	case ToolResearchOASTSession:
		return d.executeResearchOASTSession(ctx, req, sanitized)
	case ToolResearchOASTInteractions:
		return d.executeResearchOASTInteractions(ctx, req, sanitized)
	case ToolResearchVerifySubmit:
		return d.executeResearchVerifySubmit(ctx, req, sanitized)
	case ToolResearchCandidateReport:
		return d.executeResearchCandidateReport(ctx, req, sanitized)
	default:
		return Result{}, fmt.Errorf("%w: %q", ErrUnknownTool, req.ToolName)
	}
}

func (d *Default) executeResearchSourceBuild(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID  string `json:"engagement_id"`
		SourceAssetID string `json:"source_asset_id"`
		Profile       string `json:"profile"`
		TimeoutS      int    `json:"timeout_s"`
		NetworkMode   string `json:"network_mode"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if err := d.verifyOptionalToolRun(ctx, engID, req.RunID, false); err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	asset, err := st.GetSourceAsset(ctx, strings.TrimSpace(args.SourceAssetID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: source asset not found", ErrScopeDenied)
		}
		return Result{}, d.redactToolError(err)
	}
	if asset == nil || asset.EngagementID != engID {
		return Result{}, fmt.Errorf("%w: source asset outside engagement", ErrScopeDenied)
	}
	build, err := d.buildService()
	if err != nil {
		return Result{}, err
	}
	profile := strings.TrimSpace(args.Profile)
	if profile == "" {
		profile = inferBuildProfile(ctx, st, asset.ID)
	}
	networkMode := strings.TrimSpace(args.NetworkMode)
	if networkMode == "internal_mirror" {
		networkMode = "internal-mirror"
	}
	br, err := build.Build(ctx, research.BuildRequest{
		EngagementID: engID, RunID: strings.TrimSpace(req.RunID), NodeID: strings.TrimSpace(req.NodeID),
		SourceAssetID: asset.ID, Profile: profile,
		Timeout:     time.Duration(args.TimeoutS) * time.Second,
		NetworkMode: networkMode,
	})
	if err != nil {
		if reason, ok := unavailableReason(ToolResearchSourceBuild, err); ok {
			return d.unavailableResult(ToolResearchSourceBuild, reason, err)
		}
		return Result{}, d.redactToolError(err)
	}
	if br == nil {
		return Result{}, errors.New("researchtools: source build returned no result")
	}
	res, err := d.encodeEnvelope(map[string]any{
		"status":          br.Status,
		"exit_code":       br.ExitCode,
		"log_artifact_id": br.LogArtifactID,
		"image_ref":       br.ImageRef,
		"duration_ms":     br.Duration.Milliseconds(),
		"profile":         profile,
		"source_asset_id": asset.ID,
	})
	if err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(br.LogArtifactID) != "" {
		res.ArtifactIDs = []string{br.LogArtifactID}
	}
	return res, nil
}

func inferBuildProfile(ctx context.Context, st *store.Store, assetID string) string {
	files, err := st.ListSourceFilesByAsset(ctx, assetID)
	if err == nil {
		langs := map[string]bool{}
		for _, f := range files {
			langs[strings.ToLower(strings.TrimSpace(f.Language))] = true
		}
		switch {
		case langs["go"]:
			return "go_build"
		case langs["c"]:
			return "c_compile"
		case langs["python"]:
			return "python_compile"
		}
	}
	return "go_build"
}

func (d *Default) executeResearchStaticScan(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID  string `json:"engagement_id"`
		SourceAssetID string `json:"source_asset_id"`
		Analyzer      string `json:"analyzer"`
		Ruleset       string `json:"ruleset"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if err := d.verifyOptionalToolRun(ctx, engID, req.RunID, false); err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	asset, err := st.GetSourceAsset(ctx, strings.TrimSpace(args.SourceAssetID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: source asset not found", ErrScopeDenied)
		}
		return Result{}, d.redactToolError(err)
	}
	if asset == nil || asset.EngagementID != engID {
		return Result{}, fmt.Errorf("%w: source asset outside engagement", ErrScopeDenied)
	}
	static, err := d.staticService()
	if err != nil {
		return Result{}, err
	}
	analyzer := strings.TrimSpace(args.Analyzer)
	if analyzer == "" {
		analyzer = "builtin"
	}
	sr, err := static.RunStaticScan(ctx, research.StaticRequest{
		EngagementID: engID, RunID: strings.TrimSpace(req.RunID), NodeID: strings.TrimSpace(req.NodeID),
		SourceAssetID: asset.ID, Analyzer: analyzer, Ruleset: strings.TrimSpace(args.Ruleset),
		CreateHypotheses: false,
	})
	if err != nil {
		if reason, ok := unavailableReason(ToolResearchStaticScan, err); ok {
			return d.unavailableResult(ToolResearchStaticScan, reason, err)
		}
		return Result{}, d.redactToolError(err)
	}
	if sr == nil {
		return Result{}, errors.New("researchtools: static analysis returned no result")
	}
	if sr.Status == "unavailable" {
		return d.unavailableResult(ToolResearchStaticScan, "analyzer_unavailable", fmt.Errorf("%w: analyzer unavailable", research.ErrToolUnavailable))
	}
	res, err := d.encodeEnvelope(sr)
	if err != nil {
		return Result{}, err
	}
	for _, ar := range sr.Analyzers {
		if strings.TrimSpace(ar.SARIFArtifactID) != "" {
			res.ArtifactIDs = append(res.ArtifactIDs, ar.SARIFArtifactID)
		}
	}
	return res, nil
}

func (d *Default) executeResearchPatchSearch(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID string `json:"engagement_id"`
		Query        string `json:"query"`
		CVEID        string `json:"cve_id"`
		Limit        int    `json:"limit"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if err := d.verifyOptionalToolRun(ctx, engID, req.RunID, false); err != nil {
		return Result{}, err
	}
	patches, err := d.patchService()
	if err != nil {
		return Result{}, err
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > MaxPatchLimit {
		limit = MaxPatchLimit
	}
	query := strings.TrimSpace(args.Query)
	hits, err := patches.SearchPatchesFTS(ctx, query, limit)
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	cveID := strings.ToUpper(strings.TrimSpace(args.CVEID))
	views := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		if len(views) >= limit {
			break
		}
		if cveID != "" && !strings.EqualFold(strings.TrimSpace(h.CVEID), cveID) {
			continue
		}
		views = append(views, map[string]any{
			"id":           h.ID,
			"cve_id":       redactStringValue(d.redactor(), h.CVEID),
			"source":       redactStringValue(d.redactor(), h.Source),
			"title":        redactStringValue(d.redactor(), h.Title),
			"repo_url":     redactStringValue(d.redactor(), h.RepoURL),
			"license":      redactStringValue(d.redactor(), h.License),
			"license_note": redactStringValue(d.redactor(), h.LicenseNote),
			"trust":        h.Trust,
			"patch_ref":    redactStringValue(d.redactor(), h.PatchRef),
			"diff_sha256":  h.DiffSHA256,
			"snippet":      redactStringValue(d.redactor(), h.Snippet),
			"score":        h.Score,
			"updated_at":   h.UpdatedAt,
		})
	}
	return d.encodeEnvelope(map[string]any{
		"query": query, "cve_id": cveID, "limit": limit, "hits": views,
	})
}

func redactStringValue(redactor interface{ RedactString(string) string }, s string) string {
	if redactor == nil {
		return s
	}
	return redactor.RedactString(s)
}

// maskToolOpaque returns at most a short opaque prefix followed by a fixed
// marker so correlation IDs/tokens can never leak in full through tool output.
func maskToolOpaque(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= 4 {
		return "***"
	}
	prefix := 4
	if len(runes) < 8 {
		prefix = 2
	}
	return string(runes[:prefix]) + "***"
}

func (d *Default) executeResearchVariantAnalyze(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID  string `json:"engagement_id"`
		SourceAssetID string `json:"source_asset_id"`
		PatchID       string `json:"patch_id"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if err := d.verifyOptionalToolRun(ctx, engID, req.RunID, false); err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	asset, err := st.GetSourceAsset(ctx, strings.TrimSpace(args.SourceAssetID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: source asset not found", ErrScopeDenied)
		}
		return Result{}, d.redactToolError(err)
	}
	if asset == nil || asset.EngagementID != engID {
		return Result{}, fmt.Errorf("%w: source asset outside engagement", ErrScopeDenied)
	}
	variant, err := d.variantService()
	if err != nil {
		return Result{}, err
	}
	vr, err := variant.FindVariants(ctx, research.VariantRequest{
		EngagementID: engID, RunID: strings.TrimSpace(req.RunID), NodeID: strings.TrimSpace(req.NodeID),
		PatchID: strings.TrimSpace(args.PatchID), SourceAssetIDs: []string{asset.ID},
		MaxHits: research.DefaultVariantMaxHits, CreateHypotheses: false,
	})
	if err != nil {
		if reason, ok := unavailableReason(ToolResearchVariantAnalyze, err); ok {
			return d.unavailableResult(ToolResearchVariantAnalyze, reason, err)
		}
		return Result{}, d.redactToolError(err)
	}
	if vr == nil {
		return Result{}, errors.New("researchtools: variant analysis returned no result")
	}
	res, err := d.encodeEnvelope(vr)
	if err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(vr.EvidenceArtifactID) != "" {
		res.ArtifactIDs = []string{vr.EvidenceArtifactID}
	}
	return res, nil
}

func parseFuzzBudgetJSON(raw string) (research.Budget, error) {
	budget := research.DefaultBudget()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return budget, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var b research.Budget
	if err := dec.Decode(&b); err != nil {
		return research.Budget{}, fmt.Errorf("invalid budget_json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return research.Budget{}, errors.New("invalid budget_json trailing content")
	}
	if b.FuzzTimeSeconds < 0 || b.CPUS < 0 || b.MemoryBytes < 0 || b.MaxCrashes < 0 || b.MaxInputBytes < 0 {
		return research.Budget{}, errors.New("budget_json values must not be negative")
	}
	if b.FuzzTimeSeconds == 0 && b.CPUS == 0 && b.MemoryBytes == 0 && b.MaxCrashes == 0 && b.MaxInputBytes == 0 {
		return budget, nil
	}
	return b, nil
}

func (d *Default) executeResearchFuzzRun(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID      string `json:"engagement_id"`
		SourceAssetID     string `json:"source_asset_id"`
		HarnessArtifactID string `json:"harness_artifact_id"`
		Engine            string `json:"engine"`
		BudgetJSON        string `json:"budget_json"`
		TimeoutS          int    `json:"timeout_s"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	runID := strings.TrimSpace(req.RunID)
	if err := d.verifyOptionalToolRun(ctx, engID, runID, true); err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	asset, err := st.GetSourceAsset(ctx, strings.TrimSpace(args.SourceAssetID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: source asset not found", ErrScopeDenied)
		}
		return Result{}, d.redactToolError(err)
	}
	if asset == nil || asset.EngagementID != engID {
		return Result{}, fmt.Errorf("%w: source asset outside engagement", ErrScopeDenied)
	}
	fuzz, err := d.fuzzService()
	if err != nil {
		return Result{}, err
	}
	budget, err := parseFuzzBudgetJSON(args.BudgetJSON)
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	caps := d.capsService(fuzz.Caps)
	workCtx, capCancel, err := precheckAdditionalCaps(ctx, caps, engID, runID, req.NodeID)
	if err != nil {
		if reason, ok := unavailableReason(ToolResearchFuzzRun, err); ok {
			return d.unavailableResult(ToolResearchFuzzRun, reason, err)
		}
		return Result{}, d.redactToolError(err)
	}
	defer capCancel()
	if args.TimeoutS > 0 {
		var timeoutCancel context.CancelFunc
		workCtx, timeoutCancel = context.WithTimeout(workCtx, time.Duration(args.TimeoutS)*time.Second)
		defer timeoutCancel()
	}
	started := d.nowTime()
	campaign, err := fuzz.StartCampaign(workCtx, research.CampaignRequest{
		EngagementID: engID, RunID: runID, NodeID: strings.TrimSpace(req.NodeID),
		TargetSourceID: asset.ID, HarnessArtifactID: strings.TrimSpace(args.HarnessArtifactID),
		Engine: strings.TrimSpace(args.Engine), Budget: budget,
	})
	if err != nil {
		if reason, ok := unavailableReason(ToolResearchFuzzRun, err); ok {
			return d.unavailableResult(ToolResearchFuzzRun, reason, err)
		}
		return Result{}, d.redactToolError(err)
	}
	if campaign == nil {
		return Result{}, errors.New("researchtools: fuzz campaign returned no result")
	}
	execErr := fuzz.ExecuteCampaign(workCtx, campaign.ID)
	if caps != nil {
		_ = caps.RecordElapsedMinutes(ctx, engID, runID, req.NodeID, d.nowTime().Sub(started))
	}
	latest, getErr := st.GetFuzzCampaign(ctx, campaign.ID)
	if getErr == nil && latest != nil {
		campaign = latest
	}
	if execErr != nil {
		if reason, ok := unavailableReason(ToolResearchFuzzRun, execErr); ok {
			return d.unavailableResult(ToolResearchFuzzRun, reason, execErr)
		}
		wrapped := d.redactToolError(execErr)
		// Preserve the actual failed/unavailable campaign state in bounded output.
		out, encErr := d.encodeEnvelope(map[string]any{
			"campaign_id": campaign.ID, "status": string(campaign.Status),
			"engine": string(campaign.Engine), "error": wrapped.Error(),
		})
		if encErr == nil {
			return out, wrapped
		}
		return Result{}, wrapped
	}
	out, err := d.encodeEnvelope(map[string]any{
		"campaign_id":         campaign.ID,
		"engagement_id":       campaign.EngagementID,
		"target_source_id":    campaign.TargetSourceID,
		"harness_artifact_id": campaign.HarnessArtifactID,
		"engine":              string(campaign.Engine),
		"status":              string(campaign.Status),
		"budget_json":         redactStringValue(d.redactor(), campaign.BudgetJSON),
		"coverage_json":       redactStringValue(d.redactor(), campaign.CoverageJSON),
	})
	if err != nil {
		return Result{}, err
	}
	return out, nil
}

func (d *Default) executeResearchCrashTriage(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID string `json:"engagement_id"`
		CampaignID   string `json:"campaign_id"`
		CrashID      string `json:"crash_id"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if err := d.verifyOptionalToolRun(ctx, engID, req.RunID, false); err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	crash, err := st.GetFuzzCrash(ctx, strings.TrimSpace(args.CrashID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: fuzz crash not found", ErrScopeDenied)
		}
		return Result{}, d.redactToolError(err)
	}
	if crash == nil || crash.EngagementID != engID || crash.CampaignID != strings.TrimSpace(args.CampaignID) {
		return Result{}, fmt.Errorf("%w: fuzz crash outside campaign/engagement", ErrScopeDenied)
	}
	campaign, err := st.GetFuzzCampaign(ctx, crash.CampaignID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: fuzz campaign not found", ErrScopeDenied)
		}
		return Result{}, d.redactToolError(err)
	}
	if campaign == nil || campaign.EngagementID != engID {
		return Result{}, fmt.Errorf("%w: fuzz campaign outside engagement", ErrScopeDenied)
	}
	crashSvc, err := d.crashService()
	if err != nil {
		return Result{}, err
	}
	caps := d.capsService(crashSvc.Caps)
	if err := requireCaps(caps); err != nil {
		return Result{}, err
	}
	runID, err := research.ResolveCrashRunScope(ctx, st, crash, campaign, strings.TrimSpace(req.RunID))
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if _, _, err := precheckAdditionalCaps(ctx, caps, engID, runID, nodeID); err != nil {
		return Result{}, d.redactToolError(err)
	}
	reservedCtx, releaseCaps, err := research.ReserveToolCaps(ctx, caps, engID, runID, nodeID, map[string]int{
		domain.CapMetricActions: 1,
	})
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	keepReservation := false
	defer func() {
		if !keepReservation {
			releaseCaps()
		}
	}()
	if err := crashSvc.Triage(reservedCtx, crash.ID, research.TriageOptions{}); err != nil {
		if reason, ok := unavailableReason(ToolResearchCrashTriage, err); ok {
			return d.unavailableResult(ToolResearchCrashTriage, reason, err)
		}
		return Result{}, d.redactToolError(err)
	}
	keepReservation = true
	updated, err := st.GetFuzzCrash(ctx, crash.ID)
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	var triage any
	if trimmed := strings.TrimSpace(updated.TriageJSON); trimmed != "" && json.Valid([]byte(trimmed)) {
		_ = json.Unmarshal([]byte(trimmed), &triage)
	}
	if triage == nil {
		triage = redactStringValue(d.redactor(), updated.TriageJSON)
	}
	return d.encodeEnvelope(map[string]any{
		"crash_id":                    updated.ID,
		"campaign_id":                 updated.CampaignID,
		"engagement_id":               updated.EngagementID,
		"status":                      string(updated.Status),
		"triage":                      triage,
		"finding_id":                  updated.FindingID,
		"crash_input_artifact_id":     updated.CrashInputArtifactID,
		"minimized_input_artifact_id": updated.MinimizedInputArtifactID,
		"updated_at":                  updated.UpdatedAt,
	})
}

type additionalExperimentBudget struct {
	ExperimentID   string                `json:"experiment_id"`
	Baseline       *research.RequestSpec `json:"baseline"`
	Test           *research.RequestSpec `json:"test"`
	Compare        *research.CompareSpec `json:"compare"`
	Environment    string                `json:"environment"`
	NonDestructive bool                  `json:"non_destructive"`
	TTLSeconds     int                   `json:"ttl_s"`
	TTLMinutes     int                   `json:"ttl_minutes"`
	TokensUsed     int                   `json:"tokens_used"`
	Version        string                `json:"version"`
	TargetBinding  string                `json:"target_binding_id"`
	BuildArtifact  string                `json:"build_artifact_id"`
}

func parseExperimentBudget(raw string) (additionalExperimentBudget, error) {
	var cfg additionalExperimentBudget
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return cfg, nil
	}
	if !strings.HasPrefix(trimmed, "{") || !json.Valid([]byte(trimmed)) {
		return cfg, errors.New("budget_json must be a JSON object")
	}
	if len(trimmed) > MaxBudgetJSONBytes {
		return cfg, errors.New("budget_json exceeds size bound")
	}
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return cfg, fmt.Errorf("invalid budget_json: %w", err)
	}
	if cfg.TTLSeconds < 0 || cfg.TTLSeconds > 3600 || cfg.TTLMinutes < 0 || cfg.TTLMinutes > 1440 || cfg.TokensUsed < 0 {
		return cfg, errors.New("budget_json values are out of range")
	}
	if cfg.Environment != "" {
		env := strings.ToLower(strings.TrimSpace(cfg.Environment))
		if env != string(domain.EnvironmentLab) && env != string(domain.EnvironmentProduction) {
			return cfg, errors.New("budget_json environment is invalid")
		}
		cfg.Environment = env
	}
	if cfg.Version != "" && (len(cfg.Version) > 128 || hasControlOrInvalidUTF8(cfg.Version)) {
		return cfg, errors.New("budget_json version is invalid")
	}
	if cfg.TargetBinding != "" && (len(cfg.TargetBinding) > 128 || hasControlOrInvalidUTF8(cfg.TargetBinding)) {
		return cfg, errors.New("budget_json target_binding_id is invalid")
	}
	if cfg.BuildArtifact != "" && (len(cfg.BuildArtifact) > 128 || hasControlOrInvalidUTF8(cfg.BuildArtifact)) {
		return cfg, errors.New("budget_json build_artifact_id is invalid")
	}
	if cfg.ExperimentID != "" && (len(cfg.ExperimentID) > 128 || hasControlOrInvalidUTF8(cfg.ExperimentID)) {
		return cfg, errors.New("budget_json experiment_id is invalid")
	}
	return cfg, nil
}

func safeOASTSessionView(sess *domain.OASTSession) map[string]any {
	if sess == nil {
		return map[string]any{}
	}
	return map[string]any{
		"id":            sess.ID,
		"session_id":    sess.ID,
		"engagement_id": sess.EngagementID,
		"run_id":        sess.RunID,
		"node_id":       sess.NodeID,
		"status":        string(sess.Status),
		"ttl_seconds":   sess.TTLSeconds,
		"expires_at":    sess.ExpiresAt,
		"created_at":    sess.CreatedAt,
		"updated_at":    sess.UpdatedAt,
	}
}

func additionalExperimentToolView(exp *domain.Experiment) map[string]any {
	if exp == nil {
		return map[string]any{}
	}
	return map[string]any{
		"experiment_id": exp.ID,
		"id":            exp.ID,
		"run_id":        exp.RunID,
		"node_id":       exp.NodeID,
		"hypothesis_id": exp.HypothesisID,
		"status":        string(exp.Status),
		"setup_json":    exp.SetupJSON,
		"result_json":   exp.ResultJSON,
		"evidence_ids":  exp.EvidenceIDsJSON,
		"created_at":    exp.CreatedAt,
		"updated_at":    exp.UpdatedAt,
	}
}

func (d *Default) ensureToolHypothesis(ctx context.Context, hs *research.HypothesisService, engID, runID, nodeID, hypothesisID, title string) (string, error) {
	hypothesisID = strings.TrimSpace(hypothesisID)
	if hypothesisID != "" {
		return hypothesisID, nil
	}
	item, err := hs.CreateHypothesis(ctx, research.HypothesisRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID, Title: title, ContentJSON: "{}",
	})
	if err != nil {
		return "", err
	}
	if item == nil || strings.TrimSpace(item.ID) == "" {
		return "", errors.New("researchtools: hypothesis creation returned no id")
	}
	return item.ID, nil
}

func differentialRequestShape(baseline, test research.RequestSpec) (normalizedBaseline, normalizedTest research.RequestSpec, destructive bool, hosts, accounts int, err error) {
	normalize := func(spec research.RequestSpec) (research.RequestSpec, bool, error) {
		out := spec
		out.Method = strings.ToUpper(strings.TrimSpace(spec.Method))
		switch out.Method {
		case "GET", "HEAD", "POST":
		case "PUT", "PATCH", "DELETE":
		default:
			return research.RequestSpec{}, false, errors.New("invalid differential method")
		}
		out.URL = strings.TrimSpace(spec.URL)
		u, perr := url.Parse(out.URL)
		if perr != nil || u.Scheme == "" || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return research.RequestSpec{}, false, errors.New("invalid differential URL")
		}
		out.AccountLabel = strings.TrimSpace(spec.AccountLabel)
		out.CredentialRef = strings.TrimSpace(spec.CredentialRef)
		if out.Headers != nil {
			headers := make(map[string]string, len(spec.Headers))
			for k, v := range spec.Headers {
				headers[k] = v
			}
			out.Headers = headers
		}
		if spec.Body != nil {
			out.Body = append([]byte(nil), spec.Body...)
		}
		return out, out.Method == "PUT" || out.Method == "PATCH" || out.Method == "DELETE", nil
	}
	nb, bd, err := normalize(baseline)
	if err != nil {
		return research.RequestSpec{}, research.RequestSpec{}, false, 0, 0, err
	}
	nt, td, err := normalize(test)
	if err != nil {
		return research.RequestSpec{}, research.RequestSpec{}, false, 0, 0, err
	}
	hostSet := map[string]bool{}
	for _, spec := range []research.RequestSpec{nb, nt} {
		u, perr := url.Parse(spec.URL)
		if perr != nil || u.Hostname() == "" {
			return research.RequestSpec{}, research.RequestSpec{}, false, 0, 0, errors.New("invalid differential URL")
		}
		hostSet[strings.ToLower(u.Hostname())] = true
	}
	accountSet := map[string]bool{}
	if nb.AccountLabel != "" {
		accountSet[nb.AccountLabel] = true
	}
	if nt.AccountLabel != "" {
		accountSet[nt.AccountLabel] = true
	}
	return nb, nt, bd || td, len(hostSet), len(accountSet), nil
}

func (d *Default) executeResearchExperimentRun(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID  string `json:"engagement_id"`
		Kind          string `json:"kind"`
		SourceAssetID string `json:"source_asset_id"`
		HypothesisID  string `json:"hypothesis_id"`
		TargetRef     string `json:"target_ref"`
		BudgetJSON    string `json:"budget_json"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, eng, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	runID := strings.TrimSpace(req.RunID)
	if err := d.verifyOptionalToolRun(ctx, engID, runID, true); err != nil {
		return Result{}, err
	}
	cfg, err := parseExperimentBudget(args.BudgetJSON)
	if err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	kind := strings.ToLower(strings.TrimSpace(args.Kind))
	nodeID := strings.TrimSpace(req.NodeID)
	started := d.nowTime()
	switch kind {
	case "oast":
		oast, err := d.oastService()
		if err != nil {
			return Result{}, err
		}
		caps := d.capsService(oast.Caps)
		workCtx, cancel, err := precheckAdditionalCaps(ctx, caps, engID, runID, nodeID)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		defer cancel()
		deltas := map[string]int{
			domain.CapMetricActions:  1,
			domain.CapMetricSessions: 1,
		}
		if cfg.TokensUsed > 0 {
			deltas[domain.CapMetricTokens] = cfg.TokensUsed
		}
		reservedCtx, releaseCaps, err := research.ReserveToolCaps(workCtx, caps, engID, runID, nodeID, deltas)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		keepReservation := false
		defer func() {
			if !keepReservation {
				releaseCaps()
			}
		}()
		ttl := time.Duration(cfg.TTLSeconds) * time.Second
		sess, _, err := oast.CreateSession(reservedCtx, research.OASTRequest{
			EngagementID: engID, RunID: runID, NodeID: nodeID, TTL: ttl,
		})
		if err != nil {
			if reason, ok := unavailableReason(ToolResearchExperimentRun, err); ok {
				return d.unavailableResult(ToolResearchExperimentRun, reason, err)
			}
			return Result{}, d.redactToolError(err)
		}
		keepReservation = true
		if caps != nil {
			_ = caps.RecordElapsedMinutes(ctx, engID, runID, nodeID, d.nowTime().Sub(started))
		}
		return d.encodeEnvelope(map[string]any{"kind": kind, "session": safeOASTSessionView(sess)})
	case "replica":
		sourceAssetID := strings.TrimSpace(args.SourceAssetID)
		if sourceAssetID == "" {
			return Result{}, errors.New("researchtools: source_asset_id is required for kind=replica")
		}
		replica, err := d.replicaService()
		if err != nil {
			return Result{}, err
		}
		caps := d.capsService(replica.Caps)
		if err := requireCaps(caps); err != nil {
			return Result{}, err
		}
		workCtx, cancel, err := precheckAdditionalCaps(ctx, caps, engID, runID, nodeID)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		defer cancel()
		deltas := map[string]int{
			domain.CapMetricActions:  1,
			domain.CapMetricSessions: 1,
		}
		if cfg.TokensUsed > 0 {
			deltas[domain.CapMetricTokens] = cfg.TokensUsed
		}
		reservedCtx, releaseCaps, err := research.ReserveToolCaps(workCtx, caps, engID, runID, nodeID, deltas)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		keepReservation := false
		defer func() {
			if !keepReservation {
				releaseCaps()
			}
		}()
		rep, err := replica.Provision(reservedCtx, research.ReplicaRequest{
			EngagementID: engID, RunID: runID, NodeID: nodeID,
			SourceAssetID: sourceAssetID, BuildArtifactID: cfg.BuildArtifact,
			Version: cfg.Version, TargetBindingID: cfg.TargetBinding,
			TTL: time.Duration(cfg.TTLMinutes) * time.Minute,
		})
		if err != nil {
			if reason, ok := unavailableReason(ToolResearchExperimentRun, err); ok {
				return d.unavailableResult(ToolResearchExperimentRun, reason, err)
			}
			return Result{}, d.redactToolError(err)
		}
		keepReservation = true
		if caps != nil {
			_ = caps.RecordElapsedMinutes(ctx, engID, runID, nodeID, d.nowTime().Sub(started))
		}
		if rep == nil {
			return Result{}, errors.New("researchtools: replica provision returned no result")
		}
		return d.encodeEnvelope(map[string]any{
			"kind": kind, "session_id": rep.SessionID, "status": rep.Status,
			"segment_id": rep.SegmentID, "source_commit": rep.SourceCommit, "expires_at": rep.ExpiresAt,
		})
	case "differential":
		diff, err := d.differentialService()
		if err != nil {
			return Result{}, err
		}
		caps := d.capsService(diff.Caps)
		if err := requireCaps(caps); err != nil {
			return Result{}, err
		}
		experimentID := strings.TrimSpace(cfg.ExperimentID)
		var baseline, test research.RequestSpec
		var compare research.CompareSpec
		var setupJSON string
		environment := strings.TrimSpace(cfg.Environment)
		nonDestructive := cfg.NonDestructive
		var existingExperiment bool
		var existingExp *domain.Experiment
		hypothesisID := strings.TrimSpace(args.HypothesisID)
		if experimentID != "" {
			exp, gerr := research.GetExperiment(ctx, d.baseStore(), experimentID)
			if gerr != nil {
				return Result{}, d.redactToolError(gerr)
			}
			if exp == nil || exp.RunID != runID {
				return Result{}, fmt.Errorf("%w: experiment outside run", ErrScopeDenied)
			}
			if hypothesisID != "" && exp.HypothesisID != hypothesisID {
				return Result{}, fmt.Errorf("%w: experiment hypothesis mismatch", ErrScopeDenied)
			}
			doc, perr := research.ParseExperimentSetupDocument(exp.SetupJSON)
			if perr != nil {
				return Result{}, d.redactToolError(perr)
			}
			baseline, test, compare = doc.Baseline, doc.Test, doc.Compare
			if environment == "" {
				environment = doc.Environment
			}
			if !nonDestructive {
				nonDestructive = doc.NonDestructive
			}
			hypothesisID = exp.HypothesisID
			setupJSON = exp.SetupJSON
			existingExperiment = true
			existingExp = exp
		} else {
			if cfg.Baseline != nil {
				baseline = *cfg.Baseline
			}
			if cfg.Test != nil {
				test = *cfg.Test
			}
			if cfg.Compare != nil {
				compare = *cfg.Compare
			}
			targetRef := strings.TrimSpace(args.TargetRef)
			if strings.TrimSpace(baseline.URL) == "" && targetRef != "" {
				baseline = research.RequestSpec{Method: "GET", URL: targetRef}
			}
			if strings.TrimSpace(test.URL) == "" && targetRef != "" {
				test = research.RequestSpec{Method: "GET", URL: targetRef}
			}
			if strings.TrimSpace(baseline.URL) == "" || strings.TrimSpace(test.URL) == "" {
				return Result{}, errors.New("researchtools: differential experiment requires baseline/test specs in budget_json or target_ref")
			}
			if environment == "" {
				environment = string(eng.Environment.Effective())
			}
		}
		baseline, test, destructive, hosts, accounts, shapeErr := differentialRequestShape(baseline, test)
		if shapeErr != nil {
			return Result{}, fmt.Errorf("%w: %s", ErrScopeDenied, shapeErr.Error())
		}
		if destructive && nonDestructive {
			return Result{}, fmt.Errorf("%w: destructive method contradicts non_destructive request", ErrScopeDenied)
		}
		if environment == "" {
			environment = string(eng.Environment.Effective())
		}
		workCtx, cancel, err := precheckAdditionalCaps(ctx, caps, engID, runID, nodeID)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		defer cancel()
		deltas := map[string]int{
			domain.CapMetricActions: 1,
			domain.CapMetricHosts:   hosts,
		}
		if accounts > 0 {
			deltas[domain.CapMetricAccounts] = accounts
		}
		if cfg.TokensUsed > 0 {
			deltas[domain.CapMetricTokens] = cfg.TokensUsed
		}
		reservedCtx, releaseCaps, err := research.ReserveToolCaps(workCtx, caps, engID, runID, nodeID, deltas)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		keepReservation := false
		defer func() {
			if !keepReservation {
				releaseCaps()
			}
		}()
		if !existingExperiment {
			hs, herr := d.hypothesisService()
			if herr != nil {
				return Result{}, herr
			}
			hypID, herr := d.ensureToolHypothesis(reservedCtx, hs, engID, runID, nodeID, hypothesisID, "Research differential experiment")
			if herr != nil {
				return Result{}, d.redactToolError(herr)
			}
			hypothesisID = hypID
			setupRaw, merr := json.Marshal(map[string]any{
				"hypothesis_id": hypID, "environment": environment,
				"baseline": baseline, "test": test, "compare": compare,
				"non_destructive": nonDestructive, "destructive": destructive,
			})
			if merr != nil {
				return Result{}, errors.New("researchtools: encode experiment setup failed")
			}
			setupJSON = string(setupRaw)
			exp, eerr := hs.StartExperiment(reservedCtx, research.ExperimentRequest{
				EngagementID: engID, RunID: runID, NodeID: nodeID,
				HypothesisID: hypID, SetupJSON: setupJSON, Environment: environment,
			})
			if eerr != nil {
				return Result{}, d.redactToolError(eerr)
			}
			if exp == nil {
				return Result{}, errors.New("researchtools: experiment start returned no result")
			}
			experimentID = exp.ID
		} else if existingExp != nil {
			if err := research.ValidateExperimentSetupMatchesRequest(*existingExp, environment, baseline, test, compare, nonDestructive, destructive); err != nil {
				return Result{}, d.redactToolError(err)
			}
		}
		dr, err := diff.Compare(reservedCtx, research.DifferentialRequest{
			EngagementID: engID, RunID: runID, NodeID: nodeID,
			ExperimentID: experimentID, Baseline: baseline, Test: test, Compare: compare,
			Environment: environment, NonDestructive: nonDestructive,
		})
		if err != nil {
			if reason, ok := unavailableReason(ToolResearchExperimentRun, err); ok {
				return d.unavailableResult(ToolResearchExperimentRun, reason, err)
			}
			return Result{}, d.redactToolError(err)
		}
		keepReservation = true
		if caps != nil {
			_ = caps.RecordElapsedMinutes(ctx, engID, runID, nodeID, d.nowTime().Sub(started))
		}
		return d.encodeEnvelope(map[string]any{
			"kind": kind, "experiment_id": experimentID, "result": dr,
		})
	case "hypothesis", "generic":
		hs, err := d.hypothesisService()
		if err != nil {
			return Result{}, err
		}
		caps := d.capsService(hs.Caps)
		if err := requireCaps(caps); err != nil {
			return Result{}, err
		}
		workCtx, cancel, err := precheckAdditionalCaps(ctx, caps, engID, runID, nodeID)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		defer cancel()
		deltas := map[string]int{domain.CapMetricActions: 1}
		if cfg.TokensUsed > 0 {
			deltas[domain.CapMetricTokens] = cfg.TokensUsed
		}
		reservedCtx, releaseCaps, err := research.ReserveToolCaps(workCtx, caps, engID, runID, nodeID, deltas)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		keepReservation := false
		defer func() {
			if !keepReservation {
				releaseCaps()
			}
		}()
		hypID, err := d.ensureToolHypothesis(reservedCtx, hs, engID, runID, nodeID, args.HypothesisID,
			"Research "+kind+" experiment")
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		setup := strings.TrimSpace(args.BudgetJSON)
		if setup == "" {
			setup = "{}"
		}
		exp, err := hs.StartExperiment(reservedCtx, research.ExperimentRequest{
			EngagementID: engID, RunID: runID, NodeID: nodeID,
			HypothesisID: hypID, SetupJSON: setup, Environment: cfg.Environment,
		})
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		keepReservation = true
		if caps != nil {
			_ = caps.RecordElapsedMinutes(ctx, engID, runID, nodeID, d.nowTime().Sub(started))
		}
		return d.encodeEnvelope(map[string]any{"kind": kind, "experiment": additionalExperimentToolView(exp)})
	default:
		return Result{}, fmt.Errorf("researchtools: invalid experiment kind %q", args.Kind)
	}
}

func (d *Default) executeResearchOASTSession(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID string `json:"engagement_id"`
		Op           string `json:"op"`
		SessionID    string `json:"session_id"`
		TTLS         int    `json:"ttl_s"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	runID := strings.TrimSpace(req.RunID)
	if err := d.verifyOptionalToolRun(ctx, engID, runID, false); err != nil {
		return Result{}, err
	}
	oast, err := d.oastService()
	if err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	nodeID := strings.TrimSpace(req.NodeID)
	op := strings.ToLower(strings.TrimSpace(args.Op))
	switch op {
	case "start":
		caps := d.capsService(oast.Caps)
		workCtx, cancel, err := precheckAdditionalCaps(ctx, caps, engID, runID, nodeID)
		if err != nil {
			return Result{}, d.redactToolError(err)
		}
		defer cancel()
		sess, _, err := oast.CreateSession(workCtx, research.OASTRequest{
			EngagementID: engID, RunID: runID, NodeID: nodeID,
			TTL: time.Duration(args.TTLS) * time.Second,
		})
		if err != nil {
			if reason, ok := unavailableReason(ToolResearchOASTSession, err); ok {
				return d.unavailableResult(ToolResearchOASTSession, reason, err)
			}
			return Result{}, d.redactToolError(err)
		}
		return d.encodeEnvelope(map[string]any{"op": op, "session": safeOASTSessionView(sess)})
	case "stop":
		sessionID := strings.TrimSpace(args.SessionID)
		sess, err := st.GetOASTSession(ctx, sessionID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return Result{}, fmt.Errorf("%w: OAST session not found", ErrScopeDenied)
			}
			return Result{}, d.redactToolError(err)
		}
		if sess == nil || sess.EngagementID != engID {
			return Result{}, fmt.Errorf("%w: OAST session outside engagement", ErrScopeDenied)
		}
		if err := oast.Stop(ctx, sess.ID); err != nil {
			if reason, ok := unavailableReason(ToolResearchOASTSession, err); ok {
				return d.unavailableResult(ToolResearchOASTSession, reason, err)
			}
			return Result{}, d.redactToolError(err)
		}
		updated, err := st.GetOASTSession(ctx, sess.ID)
		if err != nil {
			updated = sess
		}
		return d.encodeEnvelope(map[string]any{"op": op, "session": safeOASTSessionView(updated)})
	case "status":
		sessionID := strings.TrimSpace(args.SessionID)
		sess, err := st.GetOASTSession(ctx, sessionID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return Result{}, fmt.Errorf("%w: OAST session not found", ErrScopeDenied)
			}
			return Result{}, d.redactToolError(err)
		}
		if sess == nil || sess.EngagementID != engID {
			return Result{}, fmt.Errorf("%w: OAST session outside engagement", ErrScopeDenied)
		}
		return d.encodeEnvelope(map[string]any{"op": op, "session": safeOASTSessionView(sess)})
	default:
		return Result{}, fmt.Errorf("researchtools: invalid OAST op %q", args.Op)
	}
}

func (d *Default) executeResearchOASTInteractions(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID string `json:"engagement_id"`
		SessionID    string `json:"session_id"`
		Limit        int    `json:"limit"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if err := d.verifyOptionalToolRun(ctx, engID, req.RunID, false); err != nil {
		return Result{}, err
	}
	if _, err := d.oastService(); err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	sess, err := st.GetOASTSession(ctx, strings.TrimSpace(args.SessionID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: OAST session not found", ErrScopeDenied)
		}
		return Result{}, d.redactToolError(err)
	}
	if sess == nil || sess.EngagementID != engID {
		return Result{}, fmt.Errorf("%w: OAST session outside engagement", ErrScopeDenied)
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	items, err := st.ListOASTInteractionsBySession(ctx, sess.ID)
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	red := d.redactor()
	views := make([]map[string]any, 0, minRoleInt(len(items), limit))
	for i := range items {
		if len(views) >= limit {
			break
		}
		in := items[i]
		views = append(views, map[string]any{
			"id":                    in.ID,
			"interaction_id":        in.ID,
			"session_id":            in.SessionID,
			"correlation_id":        maskToolOpaque(red.RedactString(in.CorrelationID)),
			"protocol":              red.RedactString(in.Protocol),
			"remote_addr":           red.RedactString(in.RemoteAddr),
			"raw_artifact_id":       in.RawArtifactID,
			"raw_sha256":            in.RawSHA256,
			"matched_experiment_id": in.MatchedExperimentID,
			"created_at":            in.CreatedAt,
		})
	}
	return d.encodeEnvelope(map[string]any{
		"session_id": sess.ID, "limit": limit, "interactions": views,
	})
}

func (d *Default) pocService() *poc.Service {
	if d == nil {
		return nil
	}
	if d.POCs != nil {
		return d.POCs
	}
	if d.Verify != nil && d.Verify.POC != nil {
		return d.Verify.POC
	}
	if d.Candidate != nil && d.Candidate.POC != nil {
		return d.Candidate.POC
	}
	return nil
}

func (d *Default) executeResearchVerifySubmit(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID  string `json:"engagement_id"`
		FindingID     string `json:"finding_id"`
		POCArtifactID string `json:"poc_artifact_id"`
		LabReplay     bool   `json:"lab_replay"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	rawRunID := strings.TrimSpace(req.RunID)
	if err := d.verifyOptionalToolRun(ctx, engID, rawRunID, false); err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	pocSvc := d.pocService()
	if pocSvc == nil || pocSvc.Store == nil || pocSvc.Artifacts == nil || pocSvc.Verify == nil ||
		pocSvc.Redactor == nil || pocSvc.Approvals == nil || pocSvc.Executor == nil {
		return d.unavailableResult(ToolResearchVerifySubmit, "replay_runner_unavailable", ErrVerifyReplayUnavailable)
	}
	plan, err := ResolveVerifyReplayPlan(ctx, pocSvc, engID, rawRunID, args.FindingID, args.POCArtifactID, args.LabReplay)
	if err != nil {
		if errors.Is(err, ErrVerifyReplayUnavailable) {
			return d.unavailableResult(ToolResearchVerifySubmit, "replay_runner_unavailable", err)
		}
		return Result{}, d.redactToolError(err)
	}
	researchPolicy := domain.EffectiveVerificationPolicy(plan.Finding.VerificationPolicy) == domain.VerificationPolicyResearchRepro
	verifier, verr := d.verifierService()
	if researchPolicy && (verr != nil || verifier == nil) {
		return d.unavailableResult(ToolResearchVerifySubmit, "verifier_unavailable", errors.New("researchtools: research verifier is not configured"))
	}
	if plan.Finding.EngagementID != engID {
		return Result{}, fmt.Errorf("%w: finding outside engagement", ErrScopeDenied)
	}
	runID := plan.Request.RunID
	nodeID := strings.TrimSpace(req.NodeID)
	approvalID, approvalHash, err := d.resolveVerifySubmitApproval(ctx, st, plan, engID, runID, nodeID)
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	caps := d.capsService(nil)
	if verifier != nil && verifier.Caps != nil {
		caps = d.capsService(verifier.Caps)
	}
	if err := requireCaps(caps); err != nil {
		return Result{}, err
	}
	if _, _, err := precheckAdditionalCaps(ctx, caps, engID, runID, nodeID); err != nil {
		return Result{}, d.redactToolError(err)
	}
	reservedCtx, releaseCaps, err := research.ReserveToolCaps(ctx, caps, engID, runID, nodeID, map[string]int{
		domain.CapMetricActions: 1,
	})
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	keepReservation := false
	defer func() {
		if !keepReservation {
			releaseCaps()
		}
	}()
	replayReq := plan.Request
	replayReq.NodeID = nodeID
	replayReq.ApprovalID = approvalID
	replayReq.ApprovalHash = approvalHash
	replayReq.ReplayRequestID = "research_verify_submit:" + uuid.NewString()
	recorded, err := pocSvc.Replay(reservedCtx, replayReq)
	if err != nil {
		if runs, lerr := st.ListPOCRunByPOC(ctx, plan.POC.ID); lerr == nil {
			for i := range runs {
				if runs[i].InvocationID == replayReq.ReplayRequestID {
					keepReservation = true
					break
				}
			}
		}
		return Result{}, d.redactToolError(err)
	}
	keepReservation = true
	if recorded.Result != domain.POCRunResultPass {
		return Result{}, fmt.Errorf("researchtools: poc replay result %s (no verification)", recorded.Result)
	}
	verificationStatus := ""
	if researchPolicy && recorded.Mode == domain.POCRunModeLabReplica {
		rec, gerr := verifier.VerifyResearchFinding(reservedCtx, research.VerifyRequest{
			EngagementID: engID, RunID: runID, FindingID: plan.Finding.ID, Mode: "lab_replica",
		})
		if gerr != nil {
			return Result{}, d.redactToolError(gerr)
		}
		if rec != nil {
			verificationStatus = rec.Status
		}
	}
	updated, err := st.GetFinding(ctx, plan.Finding.ID)
	if err != nil || updated == nil {
		updated = &plan.Finding
	}
	updatedPOC, err := st.GetPOC(ctx, plan.POC.ID)
	if err != nil || updatedPOC == nil {
		updatedPOC = &plan.POC
	}
	passes, _ := st.CountMatchingLabReplicaPasses(ctx, plan.POC.ID, plan.POC.ScriptArtifactID, plan.POC.ExpectedCheckJSON, engID)
	required := 1
	if pocSvc.Verify != nil {
		required = pocSvc.Verify.RequiredLabReplays(*updated)
	}
	if researchPolicy && required < 2 {
		required = 2
	}
	res, err := d.encodeEnvelope(map[string]any{
		"finding_id":           plan.Finding.ID,
		"poc_id":               plan.POC.ID,
		"poc_artifact_id":      strings.TrimSpace(args.POCArtifactID),
		"poc_run_id":           recorded.ID,
		"run_id":               recorded.RunID,
		"mode":                 string(recorded.Mode),
		"result":               string(recorded.Result),
		"verification_policy":  domain.EffectiveVerificationPolicy(plan.Finding.VerificationPolicy),
		"verification_status":  verificationStatus,
		"required_lab_replays": required,
		"passing_lab_replays":  passes,
		"verification_hash":    recorded.VerificationHash,
		"finding_status":       string(updated.Status),
		"poc_status":           string(updatedPOC.Status),
		"verified":             updated.Status == domain.FindingStatusVerified,
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

func parseFindingCVEIDs(raw string) []string {
	var ids []string
	if strings.TrimSpace(raw) == "" {
		return ids
	}
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if !strings.HasPrefix(id, "CVE-") || seen[id] || len(id) > 32 {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (d *Default) executeResearchCandidateReport(ctx context.Context, req Request, sanitized json.RawMessage) (Result, error) {
	var args struct {
		EngagementID string `json:"engagement_id"`
		Kind         string `json:"kind"`
		Limit        int    `json:"limit"`
	}
	if err := decodeStrict(sanitized, &args); err != nil {
		return Result{}, fmt.Errorf("researchtools: invalid arguments: %w", err)
	}
	engID, _, err := d.resolveAdditionalEngagement(ctx, req, args.EngagementID)
	if err != nil {
		return Result{}, err
	}
	if err := d.verifyOptionalToolRun(ctx, engID, req.RunID, false); err != nil {
		return Result{}, err
	}
	verifier, err := d.verifierService()
	if err != nil {
		return Result{}, err
	}
	st, err := d.resolveAdditionalStore()
	if err != nil {
		return Result{}, err
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 20 {
		limit = 20
	}
	kind := strings.ToLower(strings.TrimSpace(args.Kind))
	findings, err := st.ListFindingsByEngagement(ctx, engID)
	if err != nil {
		return Result{}, d.redactToolError(err)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if !findings[i].UpdatedAt.Equal(findings[j].UpdatedAt) {
			return findings[i].UpdatedAt.After(findings[j].UpdatedAt)
		}
		return findings[i].ID < findings[j].ID
	})
	kb := verifier.KB
	if kb == nil {
		kb = &research.StoreKBLookup{Store: st}
	}
	red := d.redactor()
	items := make([]map[string]any, 0, limit)
	for i := range findings {
		if len(items) >= limit {
			break
		}
		f := findings[i]
		if domain.EffectiveVerificationPolicy(f.VerificationPolicy) != domain.VerificationPolicyResearchRepro ||
			f.Status != domain.FindingStatusVerified {
			continue
		}
		evidence, eerr := st.ListEvidenceByFinding(ctx, f.ID)
		if eerr != nil {
			return Result{}, d.redactToolError(eerr)
		}
		var reportEv *domain.Evidence
		reportProv := map[string]any{}
		for j := range evidence {
			ev := evidence[j]
			citationMatch := strings.HasPrefix(strings.TrimSpace(ev.Citation), "research_cve_candidate:")
			provMatch := false
			if trimmed := strings.TrimSpace(ev.ProvenanceJSON); trimmed != "" && json.Valid([]byte(trimmed)) {
				var prov map[string]any
				if json.Unmarshal([]byte(trimmed), &prov) == nil {
					if kindVal, _ := prov["kind"].(string); kindVal == "research_cve_candidate" {
						provMatch = true
						reportProv = prov
					}
				}
			}
			if citationMatch || provMatch {
				if provMatch || len(reportProv) == 0 {
					e := ev
					reportEv = &e
					if !provMatch {
						if trimmed := strings.TrimSpace(ev.ProvenanceJSON); trimmed != "" && json.Valid([]byte(trimmed)) {
							_ = json.Unmarshal([]byte(trimmed), &reportProv)
						}
					}
				}
			}
		}
		cves := parseFindingCVEIDs(f.CVEIDsJSON)
		kevStatus := "unknown"
		if s, ok := reportProv["kev_status"].(string); ok && strings.TrimSpace(s) != "" {
			kevStatus = strings.TrimSpace(s)
		}
		if kind == "kev_candidate" {
			kev := kevStatus == "known_exploited"
			if !kev {
				for _, cve := range cves {
					entry, lerr := kb.LookupCVE(ctx, cve)
					if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
						return Result{}, d.redactToolError(lerr)
					}
					if entry != nil && entry.CISAKEV {
						kev = true
						break
					}
				}
			}
			if !kev {
				continue
			}
			kevStatus = "known_exploited"
		}
		view := map[string]any{
			"finding_id":          f.ID,
			"title":               red.RedactString(f.Title),
			"severity":            string(f.Severity),
			"status":              string(f.Status),
			"verification_policy": domain.EffectiveVerificationPolicy(f.VerificationPolicy),
			"cve_ids":             cves,
			"kev_status":          kevStatus,
			"report_available":    reportEv != nil,
			"updated_at":          f.UpdatedAt,
		}
		if reportEv != nil {
			view["evidence_id"] = reportEv.ID
			view["artifact_id"] = reportEv.ArtifactID
			view["artifact_sha256"] = reportEv.SHA256
			if s, ok := reportProv["status"].(string); ok && strings.TrimSpace(s) != "" {
				view["candidate_status"] = strings.TrimSpace(s)
			} else {
				view["candidate_status"] = "candidate_not_submitted"
			}
			if s, ok := reportProv["writeup_report_id"].(string); ok && strings.TrimSpace(s) != "" {
				view["writeup_report_id"] = strings.TrimSpace(s)
			}
		}
		items = append(items, view)
	}
	return d.encodeEnvelope(map[string]any{
		"kind": kind, "limit": limit, "candidates": items,
	})
}

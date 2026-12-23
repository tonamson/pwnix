package research

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// DefaultBuildTimeout bounds one isolated source build by default (120s).
	DefaultBuildTimeout = 120 * time.Second
	// MaxBuildTimeout caps any build/sandbox request (600s).
	MaxBuildTimeout = 600 * time.Second
	// DefaultBuildMemoryBytes is the default sandbox memory limit (512 MiB).
	DefaultBuildMemoryBytes int64 = 512 << 20
	// DefaultBuildPids is the default sandbox PID limit.
	DefaultBuildPids = 256
	// MaxBuildLogBytes caps stored/returned build logs (1 MiB).
	MaxBuildLogBytes = 1 << 20
	// MaxCCompileSources caps indexed C source files appended to c_compile.
	MaxCCompileSources = 64
)

// ErrBuildDisabled reports that the research build sandbox is disabled by
// configuration. Status is unchanged and no runner/cap side effect occurs.
var ErrBuildDisabled = errors.New("research: build disabled")

var buildProfileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// BuildProfile is a server-configured build recipe. Agent/API callers select a
// profile by name only and can never supply arbitrary commands or shell strings.
type BuildProfile struct {
	Name        string
	Language    string
	ImageEnv    string
	Argv        []string
	NetworkMode string
	Timeout     time.Duration
}

// BuildRequest selects one server-configured build profile for an indexed
// source asset belonging to the engagement.
type BuildRequest struct {
	EngagementID  string
	RunID         string
	NodeID        string
	SourceAssetID string
	Profile       string
	Timeout       time.Duration
	NetworkMode   string
}

// BuildResult is the honest outcome of a build sandbox run. Status is only
// build_ok for a real zero exit from the sandbox runner, build_failed for any
// nonzero exit, and errors leave the asset status unchanged.
type BuildResult struct {
	Status        string
	ExitCode      int
	LogArtifactID string
	ImageRef      string
	Duration      time.Duration
}

// BuildService runs bounded isolated source builds inside a SandboxRunner.
// Caps actions are consumed exactly once before the runner and availability is
// probed lazily per pinned image; unavailable/disabled builders never fake
// build_ok and never touch the asset status.
type BuildService struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Runner       SandboxRunner
	Availability ToolAvailability
	Caps         *Caps
	Profiles     map[string]BuildProfile
	Enabled      bool
	Now          func() time.Time
	// NetworkMode is the server-configured default sandbox network mode
	// ("none" or "internal-mirror") mirroring PWNIX_RESEARCH_SANDBOX_NETWORK.
	NetworkMode string
	// Getenv resolves image env vars; nil uses os.Getenv.
	Getenv func(string) string
}

// DefaultBuildProfiles returns fresh server-defined build profiles. Callers
// cannot inject commands: only these fixed argv templates (plus validated
// indexed C paths for c_compile) are ever executed.
func DefaultBuildProfiles() map[string]BuildProfile {
	return map[string]BuildProfile{
		"go_build": {
			Name: "go_build", Language: "go", ImageEnv: "PWNIX_BUILD_IMAGE_GO",
			Argv: []string{"go", "build", "./..."}, NetworkMode: "none", Timeout: DefaultBuildTimeout,
		},
		"go_test": {
			Name: "go_test", Language: "go", ImageEnv: "PWNIX_BUILD_IMAGE_GO",
			Argv: []string{"go", "test", "./..."}, NetworkMode: "none", Timeout: DefaultBuildTimeout,
		},
		"c_compile": {
			Name: "c_compile", Language: "c", ImageEnv: "PWNIX_BUILD_IMAGE_C",
			Argv: []string{"cc", "-O0", "-o", "/work/a.out"}, NetworkMode: "none", Timeout: DefaultBuildTimeout,
		},
		"python_compile": {
			Name: "python_compile", Language: "python", ImageEnv: "PWNIX_BUILD_IMAGE_PY",
			Argv: []string{"python3", "-m", "compileall", "-q", "/src"}, NetworkMode: "none", Timeout: DefaultBuildTimeout,
		},
	}
}

func (s *BuildService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *BuildService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *BuildService) getenv(key string) string {
	if s != nil && s.Getenv != nil {
		return s.Getenv(key)
	}
	return os.Getenv(key)
}

func buildProfileTimeout(requested, profile time.Duration) time.Duration {
	d := requested
	if d == 0 {
		d = profile
	}
	if d == 0 {
		d = DefaultBuildTimeout
	}
	return sandboxRunTimeout(d)
}

func validateBuildIDField(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("research: build %s is required", field)
		}
		return nil
	}
	if value != strings.TrimSpace(value) || len(value) > 256 || !utf8.ValidString(value) ||
		hasControlRune(value) || hasShellMetacharacters(value) || strings.HasPrefix(value, "-") {
		return fmt.Errorf("research: invalid build %s", field)
	}
	return nil
}

func validateBuildSourcePath(p string) error {
	if err := domain.ValidateSourcePath(p); err != nil {
		return err
	}
	if len(p) > DefaultMaxPathLen || strings.Contains(p, "..") || hasShellMetacharacters(p) ||
		strings.HasPrefix(p, "-") || strings.HasPrefix(p, "@") {
		return fmt.Errorf("research: unsafe build source path %q", p)
	}
	return nil
}

func validateBuildProfile(profile BuildProfile, requestedName string) error {
	name := profile.Name
	if name == "" {
		name = requestedName
	}
	if name != requestedName || !buildProfileNamePattern.MatchString(name) {
		return errors.New("research: invalid build profile name")
	}
	switch profile.Language {
	case "go", "c", "python":
	default:
		return fmt.Errorf("research: unsupported build language %q", profile.Language)
	}
	if profile.ImageEnv == "" || !validSandboxEnvName(profile.ImageEnv) {
		return errors.New("research: invalid build image env")
	}
	if len(profile.Argv) == 0 {
		return errors.New("research: build profile argv is required")
	}
	if isShellBinary(profile.Argv[0]) {
		return errors.New("research: shell interpreter build profiles are not allowed")
	}
	for _, arg := range profile.Argv {
		if arg == "" || !utf8.ValidString(arg) || hasControlRune(arg) || hasShellMetacharacters(arg) {
			return errors.New("research: build profile arguments contain forbidden characters")
		}
		if looksLikeSecret(arg) {
			return errors.New("research: build profile arguments must not contain secrets")
		}
	}
	if looksLikeSecret(strings.Join(profile.Argv, " ")) {
		return errors.New("research: build profile arguments must not contain secrets")
	}
	return nil
}

func composeBuildLog(stdout, stderr []byte, redactor *vault.Redactor, maxBytes int) []byte {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	if maxBytes <= 0 {
		maxBytes = MaxBuildLogBytes
	}
	redOut := redactor.RedactBytes(append([]byte(nil), stdout...))
	redErr := redactor.RedactBytes(append([]byte(nil), stderr...))
	redOut, redErr = boundSandboxOutput(redOut, redErr, maxBytes)
	out := make([]byte, 0, len(redOut)+len(redErr)+1)
	out = append(out, redOut...)
	if len(redErr) > 0 {
		if len(out) > 0 && len(out) < maxBytes {
			out = append(out, '\n')
		}
		out = append(out, redErr...)
	}
	if len(out) > maxBytes {
		out = out[:maxBytes]
	}
	return out
}

type sourceBuildEventPayload struct {
	EngagementID  string `json:"engagement_id"`
	SourceAssetID string `json:"source_asset_id"`
	RunID         string `json:"run_id,omitempty"`
	NodeID        string `json:"node_id,omitempty"`
	Profile       string `json:"profile"`
	Status        string `json:"status"`
	LogArtifactID string `json:"log_artifact_id"`
}

func (s *BuildService) appendBuildEvent(ctx context.Context, payload sourceBuildEventPayload) error {
	if s == nil || s.Store == nil {
		return errors.New("research: build store is not configured")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(payload.EngagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if payload.RunID != "" {
		run := payload.RunID
		runPtr = &run
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          s.nowUTC(),
		Kind:        "research_source_build",
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      payload.NodeID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append research_source_build event: %w", err)
	}
	return nil
}

func (s *BuildService) appendCapCounterError(ctx context.Context, engagementID, runID, nodeID, metric string) {
	if s == nil || s.Store == nil {
		return
	}
	encoded, _ := json.Marshal(map[string]any{
		"engagement_id": engagementID,
		"run_id":        runID,
		"node_id":       nodeID,
		"metric":        metric,
		"reason":        "counter_error",
	})
	actorID := strings.TrimSpace(engagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if runID != "" {
		run := runID
		runPtr = &run
	}
	_, _ = s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          s.nowUTC(),
		Kind:        "cap_counter_error",
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: string(encoded),
	})
}

func (s *BuildService) buildMetadataJSON(asset *domain.SourceAsset, profile BuildProfile, status domain.SourceAssetStatus, exitCode int, logArtifactID string) (string, error) {
	meta := map[string]any{}
	if strings.TrimSpace(asset.MetadataJSON) != "" {
		_ = json.Unmarshal([]byte(asset.MetadataJSON), &meta)
		if meta == nil {
			meta = map[string]any{}
		}
	}
	build := map[string]any{
		"profile":         profile.Name,
		"language":        profile.Language,
		"status":          string(status),
		"exit_code":       exitCode,
		"log_artifact_id": logArtifactID,
	}
	if status == domain.SourceStatusBuildFailed {
		warning := "build failed; static analysis may continue with heuristic/unverified results"
		build["warning"] = warning
		meta["build_warning"] = warning
	}
	meta["build"] = build
	encoded, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("research: encode source build metadata: %w", err)
	}
	return string(encoded), nil
}

// updateAssetBuildResult persists status + metadata in one conditional-ish
// UPDATE so a failure never leaves status updated without its warning metadata.
func (s *BuildService) updateAssetBuildResult(ctx context.Context, asset *domain.SourceAsset, profile BuildProfile, status domain.SourceAssetStatus, exitCode int, logArtifactID string, now time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("research: invalid source asset status %q", status)
	}
	metadataJSON, err := s.buildMetadataJSON(asset, profile, status, exitCode, logArtifactID)
	if err != nil {
		return err
	}
	res, err := s.Store.DB().ExecContext(ctx,
		`UPDATE source_assets SET status=?, metadata_json=?, updated_at=? WHERE id=?`,
		string(status), metadataJSON, now.UTC().Format("2006-01-02T15:04:05.000000000Z"), asset.ID)
	if err != nil {
		return fmt.Errorf("research: update source build result: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *BuildService) restoreAssetBuildState(ctx context.Context, asset *domain.SourceAsset) error {
	updatedAt := asset.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	}
	metadataJSON := asset.MetadataJSON
	if strings.TrimSpace(metadataJSON) == "" {
		metadataJSON = "{}"
	}
	res, err := s.Store.DB().ExecContext(ctx,
		`UPDATE source_assets SET status=?, metadata_json=?, updated_at=? WHERE id=?`,
		string(asset.Status), metadataJSON, updatedAt.UTC().Format("2006-01-02T15:04:05.000000000Z"), asset.ID)
	if err != nil {
		return fmt.Errorf("research: restore source asset state: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// Build validates the request/profile against the indexed asset, probes the
// pinned image lazily, consumes one actions cap, runs the isolated sandbox,
// stores redacted bounded logs, updates status, and appends the audit event.
func (s *BuildService) Build(ctx context.Context, req BuildRequest) (*BuildResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: build store is not configured")
	}
	if !s.Enabled {
		err := ErrBuildDisabled
		if eventErr := AppendToolUnavailableEvent(ctx, s.Store, req.EngagementID, req.RunID, "source_build", "build_disabled"); eventErr != nil {
			return nil, errors.Join(err, eventErr)
		}
		return nil, err
	}
	if s.Artifacts == nil {
		return nil, errors.New("research: build artifacts store is not configured")
	}
	if err := validateBuildIDField("engagement id", req.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateBuildIDField("run id", req.RunID, false); err != nil {
		return nil, err
	}
	if err := validateBuildIDField("node id", req.NodeID, false); err != nil {
		return nil, err
	}
	if err := validateBuildIDField("source asset id", req.SourceAssetID, true); err != nil {
		return nil, err
	}
	if !buildProfileNamePattern.MatchString(req.Profile) {
		return nil, errors.New("research: invalid build profile name")
	}
	now := s.nowUTC()
	eng, err := s.Store.GetEngagement(ctx, req.EngagementID)
	if err != nil || eng == nil || eng.Status != domain.EngagementActive || !eng.Authorized(now) {
		return nil, fmt.Errorf("%w: engagement unavailable for build", ErrEngagementNotAuthorized)
	}
	asset, err := s.Store.GetSourceAsset(ctx, req.SourceAssetID)
	if err != nil {
		return nil, fmt.Errorf("research: load source asset: %w", err)
	}
	if asset == nil || asset.EngagementID != req.EngagementID {
		return nil, fmt.Errorf("%w: source asset outside engagement", ErrEngagementNotAuthorized)
	}
	if asset.Status != domain.SourceStatusIndexed {
		return nil, fmt.Errorf("research: build requires indexed source asset (status %s)", asset.Status)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	profiles := s.Profiles
	if len(profiles) == 0 {
		profiles = DefaultBuildProfiles()
	}
	profile, ok := profiles[req.Profile]
	if !ok {
		return nil, fmt.Errorf("research: unknown build profile %q", req.Profile)
	}
	if profile.Name == "" {
		profile.Name = req.Profile
	}
	if err := validateBuildProfile(profile, req.Profile); err != nil {
		return nil, err
	}

	envKey := profile.ImageEnv
	imageRef := strings.TrimSpace(s.getenv(envKey))
	if imageRef == "" {
		err := fmt.Errorf("%w: %s is not configured", ErrToolUnavailable, envKey)
		if eventErr := AppendToolUnavailableEvent(ctx, s.Store, req.EngagementID, req.RunID, profile.Name, "image_env_unset"); eventErr != nil {
			return nil, errors.Join(err, eventErr)
		}
		return nil, err
	}
	if err := validateSandboxImageRef(imageRef); err != nil {
		err = fmt.Errorf("%w: %s is not a valid pinned image reference", ErrToolUnavailable, envKey)
		if eventErr := AppendToolUnavailableEvent(ctx, s.Store, req.EngagementID, req.RunID, profile.Name, "image_ref_invalid"); eventErr != nil {
			return nil, errors.Join(err, eventErr)
		}
		return nil, err
	}
	if err := (&s.Availability).Require(ctx, imageRef); err != nil {
		wrapped := fmt.Errorf("%w: image %q (%s) unavailable for profile %q", ErrToolUnavailable, imageRef, envKey, profile.Name)
		if eventErr := AppendToolUnavailableEvent(ctx, s.Store, req.EngagementID, req.RunID, profile.Name, "image_unavailable"); eventErr != nil {
			return nil, errors.Join(wrapped, eventErr)
		}
		return nil, wrapped
	}
	if s.Runner == nil {
		err := fmt.Errorf("%w: sandbox runner is not configured", ErrToolUnavailable)
		if eventErr := AppendToolUnavailableEvent(ctx, s.Store, req.EngagementID, req.RunID, profile.Name, "runner_unavailable"); eventErr != nil {
			return nil, errors.Join(err, eventErr)
		}
		return nil, err
	}
	networkMode := strings.TrimSpace(req.NetworkMode)
	if networkMode == "" {
		networkMode = strings.TrimSpace(s.NetworkMode)
	}
	if networkMode == "" {
		networkMode = strings.TrimSpace(profile.NetworkMode)
	}
	if networkMode == "" {
		networkMode = "none"
	}
	if networkMode != "none" && networkMode != "internal-mirror" {
		return nil, fmt.Errorf("research: unsupported build sandbox network mode %q", networkMode)
	}

	files, err := s.Store.ListSourceFilesByAsset(ctx, asset.ID)
	if err != nil {
		return nil, fmt.Errorf("research: list indexed source files: %w", err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("research: source asset %q has no indexed files for language %s", asset.ID, profile.Language)
	}
	if len(files) > MaxSandboxSourceFiles {
		return nil, fmt.Errorf("research: too many indexed source files for sandbox (%d exceeds %d)", len(files), MaxSandboxSourceFiles)
	}
	matching := make([]domain.SourceFile, 0, len(files))
	for _, f := range files {
		if err := validateBuildSourcePath(f.Path); err != nil {
			return nil, err
		}
		if f.Size > MaxSandboxSourceFileBytes {
			return nil, fmt.Errorf("research: indexed source file %q exceeds sandbox limit", f.Path)
		}
		if strings.ToLower(strings.TrimSpace(f.Language)) == profile.Language {
			matching = append(matching, f)
		}
	}
	if len(matching) == 0 {
		return nil, fmt.Errorf("research: build profile language %q does not match indexed source", profile.Language)
	}
	args := append([]string(nil), profile.Argv...)
	if profile.Language == "c" {
		if len(matching) > MaxCCompileSources {
			return nil, fmt.Errorf("research: too many C source files for c_compile (%d exceeds %d)", len(matching), MaxCCompileSources)
		}
		for _, f := range matching {
			if strings.HasPrefix(f.Path, "@") {
				return nil, errors.New("research: C source path must not start with @ (response files are not allowed)")
			}
			args = append(args, f.Path)
		}
	}

	redactor := s.redactor()
	sourceFiles := make([]SandboxFile, 0, len(files))
	var totalBytes int64
	for _, f := range files {
		if f.ArtifactID == "" {
			return nil, fmt.Errorf("research: indexed source file %q has no artifact", f.Path)
		}
		data, _, err := s.Artifacts.Read(ctx, f.ArtifactID, MaxSandboxSourceFileBytes+1)
		if err != nil {
			return nil, fmt.Errorf("research: read indexed source file %q: %w", f.Path, err)
		}
		if int64(len(data)) > MaxSandboxSourceFileBytes {
			return nil, fmt.Errorf("research: indexed source file %q exceeds sandbox limit", f.Path)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxSandboxSourceTotalBytes {
			return nil, fmt.Errorf("research: indexed source files exceed sandbox total limit")
		}
		content := redactor.RedactBytes(append([]byte(nil), data...))
		sourceFiles = append(sourceFiles, SandboxFile{Path: f.Path, Content: content, ReadOnly: true})
	}

	if s.Caps == nil {
		err := errors.New("research: build caps tracker is not configured")
		s.appendCapCounterError(ctx, req.EngagementID, req.RunID, req.NodeID, domain.CapMetricActions)
		return nil, err
	}
	if !capsAlreadyReserved(ctx, req.RunID, req.NodeID, domain.CapMetricActions) {
		if err := s.Caps.Consume(ctx, req.EngagementID, req.RunID, req.NodeID, domain.CapMetricActions, 1); err != nil {
			return nil, err
		}
	}

	env := map[string]string{"HOME": "/work", "TMPDIR": "/tmp"}
	switch profile.Language {
	case "go":
		env["GOCACHE"] = "/work/.cache/go-build"
		env["GOPATH"] = "/work/go"
		env["GOTMPDIR"] = "/work"
		env["GOTOOLCHAIN"] = "local"
		if profile.Name == "go_build" {
			// Direct compiled artifacts into the exec-capable /work tmpfs so
			// the read-only /src tree never needs writes.
			env["GOFLAGS"] = "-o=/work"
		}
	case "python":
		env["PYTHONPYCACHEPREFIX"] = "/work/pycache"
	}
	runReq := SandboxRunRequest{
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		Kind:         "build",
		ImageRef:     imageRef,
		NetworkMode:  networkMode,
		Args:         args,
		Env:          env,
		SourceFiles:  sourceFiles,
		Timeout:      buildProfileTimeout(req.Timeout, profile.Timeout),
		Limits: SandboxLimits{
			CPUS:        1,
			MemoryBytes: DefaultBuildMemoryBytes,
			PidsLimit:   DefaultBuildPids,
		},
		Labels: map[string]string{
			"research.profile":         profile.Name,
			"research.source_asset_id": asset.ID,
		},
	}
	started := time.Now()
	sandboxRes, err := s.Runner.Run(ctx, runReq)
	if err != nil {
		return nil, err
	}
	status := domain.SourceStatusBuildFailed
	if sandboxRes.ExitCode == 0 {
		status = domain.SourceStatusBuildOK
	}
	duration := sandboxRes.Duration
	if duration <= 0 {
		duration = time.Since(started)
	}

	logData := composeBuildLog(sandboxRes.Stdout, sandboxRes.Stderr, redactor, MaxBuildLogBytes)
	logArt, err := s.Artifacts.PutReader(ctx, req.RunID,
		"research_source_build:"+asset.ID+":"+profile.Name,
		domain.ArtifactUntrusted, "text/plain; charset=utf-8",
		bytes.NewReader(logData), MaxBuildLogBytes)
	if err != nil {
		return nil, fmt.Errorf("research: store build log artifact: %w", err)
	}
	if err := s.updateAssetBuildResult(ctx, asset, profile, status, sandboxRes.ExitCode, logArt.ID, now); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, _ = s.Artifacts.DeleteIfUnreferenced(cleanupCtx, logArt.ID)
		cancel()
		return nil, err
	}
	payload := sourceBuildEventPayload{
		EngagementID:  req.EngagementID,
		SourceAssetID: asset.ID,
		RunID:         req.RunID,
		NodeID:        req.NodeID,
		Profile:       profile.Name,
		Status:        string(status),
		LogArtifactID: logArt.ID,
	}
	if err := s.appendBuildEvent(ctx, payload); err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		restoreErr := s.restoreAssetBuildState(rollbackCtx, asset)
		_, _ = s.Artifacts.DeleteIfUnreferenced(rollbackCtx, logArt.ID)
		cancel()
		wrapped := fmt.Errorf("research: record source build event: %w", err)
		if restoreErr != nil {
			return nil, errors.Join(wrapped, restoreErr)
		}
		return nil, wrapped
	}
	return &BuildResult{
		Status:        string(status),
		ExitCode:      sandboxRes.ExitCode,
		LogArtifactID: logArt.ID,
		ImageRef:      imageRef,
		Duration:      duration,
	}, nil
}

package research

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type buildTestRunner struct {
	mu         sync.Mutex
	reqs       []SandboxRunRequest
	probeCalls []string
	probeErr   error
	result     SandboxRunResult
	runErr     error
	runFn      func(SandboxRunRequest) (SandboxRunResult, error)
}

func (r *buildTestRunner) Run(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.mu.Unlock()
	if r.runFn != nil {
		return r.runFn(req)
	}
	return r.result, r.runErr
}

func (r *buildTestRunner) ProbeImage(ctx context.Context, image string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probeCalls = append(r.probeCalls, image)
	return r.probeErr
}

func (r *buildTestRunner) requests() []SandboxRunRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]SandboxRunRequest(nil), r.reqs...)
}

func (r *buildTestRunner) probes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.probeCalls...)
}

type buildTestEnv struct {
	t        *testing.T
	ctx      context.Context
	root     string
	st       *store.Store
	arts     *artifacts.Store
	now      time.Time
	engID    string
	runner   *buildTestRunner
	caps     *Caps
	svc      *BuildService
	renamed  map[string]string
	dbPath   string
	artifact string
}

func buildTestImageRef(name string) string {
	sum := sha256.Sum256([]byte("u5-build-test-" + name))
	return name + "@sha256:" + fmt.Sprintf("%x", sum[:])
}

func newBuildTestEnv(t *testing.T, enabled bool) *buildTestEnv {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	engID := "eng-u5-build"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "research build", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	artDir := filepath.Join(root, "artifacts")
	arts := &artifacts.Store{Records: st, Dir: artDir, Now: func() time.Time { return now }}
	clock := func() time.Time { return now }
	runner := &buildTestRunner{result: SandboxRunResult{
		ExitCode: 0,
		Stdout:   []byte("build ok\n"),
		Stderr:   []byte("warning password=BUILDSECRET123\n"),
		Duration: 1500 * time.Millisecond,
	}}
	caps := &Caps{
		Tracker: &policy.CapTracker{Store: st, Now: clock},
		Store:   st,
		Now:     clock,
	}
	svc := &BuildService{
		Store:     st,
		Artifacts: arts,
		Redactor:  vault.NewRedactor(),
		Runner:    runner,
		Availability: ToolAvailability{
			Probe:    runner.ProbeImage,
			Now:      clock,
			CacheTTL: 30 * time.Second,
		},
		Caps:    caps,
		Enabled: enabled,
		Now:     clock,
		Getenv:  os.Getenv,
	}
	refs := map[string]string{
		"PWNIX_BUILD_IMAGE_C":  buildTestImageRef("gcc"),
		"PWNIX_BUILD_IMAGE_GO": buildTestImageRef("golang"),
		"PWNIX_BUILD_IMAGE_PY": buildTestImageRef("python"),
	}
	for key, value := range refs {
		t.Setenv(key, value)
	}
	return &buildTestEnv{
		t: t, ctx: ctx, root: root, st: st, arts: arts, now: now, engID: engID,
		runner: runner, caps: caps, svc: svc, renamed: map[string]string{},
		dbPath: dbPath, artifact: artDir,
	}
}

func (e *buildTestEnv) seedAsset(language string, status domain.SourceAssetStatus, files map[string]string) *domain.SourceAsset {
	e.t.Helper()
	assetID := "sa-" + uuid.NewString()
	asset := domain.SourceAsset{
		ID:           assetID,
		EngagementID: e.engID,
		Kind:         domain.SourceKindArchive,
		URI:          "archive:fixture.zip",
		Status:       status,
		MetadataJSON: "{}",
		CreatedAt:    e.now,
		UpdatedAt:    e.now,
	}
	require.NoError(e.t, e.st.CreateSourceAsset(e.ctx, asset))
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	rows := make([]domain.SourceFile, 0, len(paths))
	for _, p := range paths {
		content := files[p]
		art, err := e.arts.Put(e.ctx, "", "source:"+assetID+":"+p, domain.ArtifactUntrusted, "text/plain; charset=utf-8", []byte(content))
		require.NoError(e.t, err)
		rows = append(rows, domain.SourceFile{
			ID:            "f-" + uuid.NewString(),
			SourceAssetID: assetID,
			Path:          p,
			Language:      language,
			SHA256:        art.SHA256,
			ArtifactID:    art.ID,
			Size:          art.Size,
			IndexedAt:     e.now,
			Content:       domain.SanitizeSourceContent(content),
		})
	}
	require.NoError(e.t, e.st.ReplaceSourceIndex(e.ctx, assetID, rows, nil, nil, nil, nil, nil))
	got, err := e.st.GetSourceAsset(e.ctx, assetID)
	require.NoError(e.t, err)
	return got
}

func (e *buildTestEnv) events(kind string) []domain.Event {
	e.t.Helper()
	evs, err := e.st.ListEventsByKindAndActor(e.ctx, kind, e.engID)
	require.NoError(e.t, err)
	return evs
}

func (e *buildTestEnv) assetStatus(assetID string) domain.SourceAssetStatus {
	e.t.Helper()
	asset, err := e.st.GetSourceAsset(e.ctx, assetID)
	require.NoError(e.t, err)
	return asset.Status
}

func (e *buildTestEnv) actionsUsed(runID string) int {
	e.t.Helper()
	v, err := e.st.GetCapCounter(e.ctx, e.engID, runID, domain.CapMetricActions)
	require.NoError(e.t, err)
	return v
}

func (e *buildTestEnv) artifactCount() int {
	e.t.Helper()
	var n int
	require.NoError(e.t, e.st.DB().QueryRowContext(e.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&n))
	return n
}

func decodeEventPayload(t *testing.T, ev domain.Event) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &out))
	return out
}

func TestBuildSandboxHardeningAndAvailability(t *testing.T) {
	t.Run("go build success records hardened request redacts logs and audits ids only", func(t *testing.T) {
		env := newBuildTestEnv(t, true)
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{
			"main.go":     "package main\nfunc main() {}\n",
			"pkg/util.go": "package pkg\nfunc Util() {}\n",
		})
		env.runner.result = SandboxRunResult{
			ExitCode: 0,
			Stdout:   []byte("go build ok\n"),
			Stderr:   []byte("warning password=BUILDSECRET123\n"),
			Duration: 1500 * time.Millisecond,
		}
		req := BuildRequest{
			EngagementID:  env.engID,
			RunID:         "run-build-1",
			NodeID:        "node-build-1",
			SourceAssetID: asset.ID,
			Profile:       "go_build",
		}
		res, err := env.svc.Build(env.ctx, req)
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Equal(t, "build_ok", res.Status)
		require.Zero(t, res.ExitCode)
		require.NotEmpty(t, res.LogArtifactID)
		require.Equal(t, "golang@sha256:"+fmt.Sprintf("%x", sha256.Sum256([]byte("u5-build-test-golang"))), res.ImageRef)
		require.Equal(t, 1500*time.Millisecond, res.Duration)

		reqs := env.runner.requests()
		require.Len(t, reqs, 1)
		got := reqs[0]
		require.Equal(t, env.engID, got.EngagementID)
		require.Equal(t, "run-build-1", got.RunID)
		require.Equal(t, "node-build-1", got.NodeID)
		require.Equal(t, "build", got.Kind)
		require.Equal(t, res.ImageRef, got.ImageRef)
		require.Equal(t, []string{"go", "build", "./..."}, got.Args)
		require.Equal(t, DefaultBuildTimeout, got.Timeout)
		require.Equal(t, SandboxLimits{CPUS: 1, MemoryBytes: DefaultBuildMemoryBytes, PidsLimit: DefaultBuildPids}, got.Limits)
		require.Equal(t, "none", got.NetworkMode)
		require.Equal(t, "go_build", got.Labels["research.profile"])
		require.Equal(t, asset.ID, got.Labels["research.source_asset_id"])
		require.Equal(t, "/work", got.Env["HOME"])
		require.Equal(t, "/work/.cache/go-build", got.Env["GOCACHE"])
		require.Equal(t, "/work/go", got.Env["GOPATH"])
		require.Equal(t, "/work", got.Env["GOTMPDIR"])
		require.Equal(t, "local", got.Env["GOTOOLCHAIN"])
		require.Equal(t, "-o=/work", got.Env["GOFLAGS"])
		require.Len(t, got.SourceFiles, 2)
		require.Equal(t, "main.go", got.SourceFiles[0].Path)
		require.Equal(t, "pkg/util.go", got.SourceFiles[1].Path)
		for _, sf := range got.SourceFiles {
			require.True(t, sf.ReadOnly, sf.Path)
			require.LessOrEqual(t, int64(len(sf.Content)), MaxSandboxSourceFileBytes, sf.Path)
			require.NotContains(t, string(sf.Content), "BUILDSECRET123")
		}
		require.Equal(t, "package main\nfunc main() {}\n", string(got.SourceFiles[0].Content))
		require.Equal(t, []string{res.ImageRef}, env.runner.probes())
		require.Equal(t, 1, env.actionsUsed("run-build-1"))

		// Source asset status/metadata updated.
		assetAfter, err := env.st.GetSourceAsset(env.ctx, asset.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SourceStatusBuildOK, assetAfter.Status)

		// Log artifact is untrusted, redacted, bounded, and readable.
		logData, rec, err := env.arts.Read(env.ctx, res.LogArtifactID, MaxBuildLogBytes+1024)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
		require.Contains(t, rec.MediaType, "text/plain")
		require.Equal(t, "run-build-1", rec.RunID)
		require.Contains(t, string(logData), "go build ok")
		require.Contains(t, string(logData), "[REDACTED]")
		require.NotContains(t, string(logData), "BUILDSECRET123")
		require.LessOrEqual(t, len(logData), MaxBuildLogBytes)

		// Event carries IDs/status only; never source or log content.
		evs := env.events("research_source_build")
		require.Len(t, evs, 1)
		require.NotNil(t, evs[0].RunID)
		require.Equal(t, "run-build-1", *evs[0].RunID)
		require.Equal(t, "node-build-1", evs[0].NodeID)
		payload := decodeEventPayload(t, evs[0])
		allowed := map[string]bool{
			"engagement_id": true, "source_asset_id": true, "run_id": true, "node_id": true,
			"profile": true, "status": true, "log_artifact_id": true,
		}
		for key := range payload {
			require.True(t, allowed[key], "unexpected build event payload key %q", key)
		}
		require.Equal(t, "build_ok", payload["status"])
		require.Equal(t, asset.ID, payload["source_asset_id"])
		require.Equal(t, res.LogArtifactID, payload["log_artifact_id"])
		require.NotContains(t, evs[0].PayloadJSON, "BUILDSECRET123")
		require.NotContains(t, evs[0].PayloadJSON, "go build ok")
		require.NotContains(t, evs[0].PayloadJSON, "package main")
	})

	t.Run("non-zero build marks failed keeps source for static analysis and caps logs", func(t *testing.T) {
		env := newBuildTestEnv(t, true)
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{
			"main.go": "package main\nfunc main() { broken() }\n",
		})
		huge := bytes.Repeat([]byte("x"), MaxBuildLogBytes+250_000)
		env.runner.result = SandboxRunResult{
			ExitCode: 1,
			Stdout:   append([]byte("compile failed password=FAILSECRET456\n"), huge...),
			Stderr:   []byte("stderr token=ghp_abcdefghijklmnopqrstuvwxyz\n"),
			Duration: 2 * time.Second,
		}
		res, err := env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-fail-1", NodeID: "node-fail-1",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.NoError(t, err)
		require.Equal(t, "build_failed", res.Status)
		require.Equal(t, 1, res.ExitCode)
		require.NotEmpty(t, res.LogArtifactID)

		assetAfter, err := env.st.GetSourceAsset(env.ctx, asset.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SourceStatusBuildFailed, assetAfter.Status)
		var meta map[string]any
		require.NoError(t, json.Unmarshal([]byte(assetAfter.MetadataJSON), &meta))
		require.Contains(t, meta, "build_warning")
		require.NotEmpty(t, meta["build_warning"])
		mustNotContainSecrets := assetAfter.MetadataJSON
		require.NotContains(t, mustNotContainSecrets, "FAILSECRET456")

		// Source index/files remain intact so static analysis can proceed.
		files, err := env.st.ListSourceFilesByAsset(env.ctx, asset.ID)
		require.NoError(t, err)
		require.Len(t, files, 1)
		require.Equal(t, "main.go", files[0].Path)

		logData, rec, err := env.arts.Read(env.ctx, res.LogArtifactID, MaxBuildLogBytes+1024)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
		require.LessOrEqual(t, len(logData), MaxBuildLogBytes)
		require.LessOrEqual(t, rec.Size, int64(MaxBuildLogBytes))
		logText := string(logData)
		require.Contains(t, logText, "compile failed")
		require.Contains(t, logText, "[REDACTED]")
		require.NotContains(t, logText, "FAILSECRET456")
		require.NotContains(t, logText, "ghp_abcdefghijklmnopqrstuvwxyz")
		evs := env.events("research_source_build")
		require.Len(t, evs, 1)
		payload := decodeEventPayload(t, evs[0])
		require.Equal(t, "build_failed", payload["status"])
		require.Equal(t, asset.ID, payload["source_asset_id"])

		// Only indexed assets may be built; a failed build cannot be re-run.
		_, err = env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-fail-2", NodeID: "node-fail-2",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.Error(t, err)
		require.Len(t, env.runner.requests(), 1)
		require.Equal(t, 1, env.actionsUsed("run-fail-1"))
	})

	t.Run("disabled fails closed without runner or cap and leaves status", func(t *testing.T) {
		env := newBuildTestEnv(t, false)
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
		res, err := env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-disabled", NodeID: "node-disabled",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.Nil(t, res)
		require.ErrorIs(t, err, ErrBuildDisabled)
		require.Empty(t, env.runner.requests())
		require.Empty(t, env.runner.probes())
		require.Zero(t, env.actionsUsed("run-disabled"))
		require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		evs := env.events("research_tool_unavailable")
		require.Len(t, evs, 1)
		payload := decodeEventPayload(t, evs[0])
		require.Equal(t, "build_disabled", payload["reason"])
	})

	t.Run("unavailable image leaves status unchanged without runner or cap", func(t *testing.T) {
		env := newBuildTestEnv(t, true)
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
		env.runner.probeErr = errors.New("probe failed password=PROBESECRET789")
		res, err := env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-unavail", NodeID: "node-unavail",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.Nil(t, res)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Contains(t, err.Error(), "PWNIX_BUILD_IMAGE_GO")
		require.NotContains(t, err.Error(), "PROBESECRET789")
		require.Equal(t, []string{buildTestImageRef("golang")}, env.runner.probes())
		require.Empty(t, env.runner.requests())
		require.Zero(t, env.actionsUsed("run-unavail"))
		require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		require.Empty(t, env.events("research_source_build"))
		evs := env.events("research_tool_unavailable")
		require.Len(t, evs, 1)
		payload := decodeEventPayload(t, evs[0])
		require.Equal(t, "image_unavailable", payload["reason"])
		require.NotContains(t, evs[0].PayloadJSON, "PROBESECRET789")
	})

	t.Run("missing image env and missing runner fail closed", func(t *testing.T) {
		env := newBuildTestEnv(t, true)
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
		t.Setenv("PWNIX_BUILD_IMAGE_GO", "")
		_, err := env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-noenv", NodeID: "node-noenv",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Contains(t, err.Error(), "PWNIX_BUILD_IMAGE_GO")
		require.Empty(t, env.runner.requests())
		require.Empty(t, env.runner.probes())
		require.Zero(t, env.actionsUsed("run-noenv"))
		require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		require.Len(t, env.events("research_tool_unavailable"), 1)

		t.Setenv("PWNIX_BUILD_IMAGE_GO", "golang")
		_, err = env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-badref", NodeID: "node-badref",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Contains(t, err.Error(), "PWNIX_BUILD_IMAGE_GO")
		require.Empty(t, env.runner.requests())
		require.Empty(t, env.runner.probes())
		require.Zero(t, env.actionsUsed("run-badref"))
		require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		evs := env.events("research_tool_unavailable")
		require.Len(t, evs, 2)
		require.Equal(t, "image_ref_invalid", decodeEventPayload(t, evs[1])["reason"])

		env2 := newBuildTestEnv(t, true)
		asset2 := env2.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
		env2.svc.Runner = nil
		_, err = env2.svc.Build(env2.ctx, BuildRequest{
			EngagementID: env2.engID, RunID: "run-norunner", NodeID: "node-norunner",
			SourceAssetID: asset2.ID, Profile: "go_build",
		})
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Zero(t, env2.actionsUsed("run-norunner"))
		require.Equal(t, domain.SourceStatusIndexed, env2.assetStatus(asset2.ID))
		require.Len(t, env2.events("research_tool_unavailable"), 1)
	})

	t.Run("rejects arbitrary profiles commands and unsafe source paths", func(t *testing.T) {
		reject := func(t *testing.T, env *buildTestEnv, svc *BuildService, assetID, profile string) {
			t.Helper()
			beforeEvents := len(env.events("research_source_build"))
			_, err := svc.Build(env.ctx, BuildRequest{
				EngagementID: env.engID, RunID: "run-reject", NodeID: "node-reject",
				SourceAssetID: assetID, Profile: profile,
			})
			require.Error(t, err)
			require.NotErrorIs(t, err, ErrBuildDisabled)
			require.NotErrorIs(t, err, ErrToolUnavailable)
			require.Empty(t, env.runner.requests())
			require.Zero(t, env.actionsUsed("run-reject"))
			require.Equal(t, beforeEvents, len(env.events("research_source_build")))
		}

		for _, profile := range []string{
			"go_build;touch /tmp/x",
			"go_build && id",
			"$(id)",
			"sh -c id",
			"../go_build",
			"unknown_profile",
		} {
			t.Run("profile name "+profile, func(t *testing.T) {
				env := newBuildTestEnv(t, true)
				asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
				reject(t, env, env.svc, asset.ID, profile)
				require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
			})
		}

		t.Run("custom profile shell command", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			env.svc.Profiles = map[string]BuildProfile{
				"evil": {
					Name: "evil", Language: "go", ImageEnv: "PWNIX_BUILD_IMAGE_GO",
					Argv: []string{"sh", "-c", "echo pwned"},
				},
			}
			reject(t, env, env.svc, asset.ID, "evil")
			require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		})

		t.Run("custom profile metacharacter argument", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			for _, arg := range []string{"build;id", "build$(id)", "build>x", "build|id", "build&id", "build<x"} {
				env.svc.Profiles = map[string]BuildProfile{
					"go_build": {
						Name: "go_build", Language: "go", ImageEnv: "PWNIX_BUILD_IMAGE_GO",
						Argv: []string{"go", arg},
					},
				}
				reject(t, env, env.svc, asset.ID, "go_build")
			}
			require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		})

		t.Run("c source paths reject leading dash shell metacharacters traversal-like names and response files", func(t *testing.T) {
			for _, badPath := range []string{"-bad.c", "a;b.c", "a$b.c", "a|b.c", "a(b).c", "a<b.c", "a..b.c", "@bad.c"} {
				env := newBuildTestEnv(t, true)
				asset := env.seedAsset("c", domain.SourceStatusIndexed, map[string]string{badPath: "int main(){return 0;}\n"})
				reject(t, env, env.svc, asset.ID, "c_compile")
				require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID), badPath)
			}
		})

		t.Run("language mismatch rejected", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			goAsset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			reject(t, env, env.svc, goAsset.ID, "c_compile")
			require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(goAsset.ID))

			env2 := newBuildTestEnv(t, true)
			cAsset := env2.seedAsset("c", domain.SourceStatusIndexed, map[string]string{"main.c": "int main(){return 0;}\n"})
			_, err := env2.svc.Build(env2.ctx, BuildRequest{
				EngagementID: env2.engID, RunID: "run-mismatch", NodeID: "node-mismatch",
				SourceAssetID: cAsset.ID, Profile: "go_build",
			})
			require.Error(t, err)
			require.Empty(t, env2.runner.requests())
			require.Zero(t, env2.actionsUsed("run-mismatch"))
			require.Equal(t, domain.SourceStatusIndexed, env2.assetStatus(cAsset.ID))
		})
	})

	t.Run("default profiles args timeout clamp and network modes", func(t *testing.T) {
		t.Run("go_test", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{
				"main.go":      "package main\n",
				"main_test.go": "package main\n",
			})
			res, err := env.svc.Build(env.ctx, BuildRequest{
				EngagementID: env.engID, RunID: "run-gotest", NodeID: "node-gotest",
				SourceAssetID: asset.ID, Profile: "go_test", Timeout: 5 * time.Minute,
			})
			require.NoError(t, err)
			require.Equal(t, "build_ok", res.Status)
			req := env.runner.requests()[0]
			require.Equal(t, []string{"go", "test", "./..."}, req.Args)
			require.Equal(t, 5*time.Minute, req.Timeout)
			require.Equal(t, buildTestImageRef("golang"), req.ImageRef)
		})

		t.Run("c_compile", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			asset := env.seedAsset("c", domain.SourceStatusIndexed, map[string]string{
				"util.c": "int util(void){return 1;}\n",
				"main.c": "int util(void); int main(void){return util();}\n",
			})
			res, err := env.svc.Build(env.ctx, BuildRequest{
				EngagementID: env.engID, RunID: "run-ccompile", NodeID: "node-ccompile",
				SourceAssetID: asset.ID, Profile: "c_compile",
			})
			require.NoError(t, err)
			require.Equal(t, "build_ok", res.Status)
			req := env.runner.requests()[0]
			require.Equal(t, []string{"cc", "-O0", "-o", "/work/a.out", "main.c", "util.c"}, req.Args)
			require.Equal(t, buildTestImageRef("gcc"), req.ImageRef)
			require.Equal(t, "/work", req.Env["HOME"])
			require.Equal(t, "/tmp", req.Env["TMPDIR"])
		})

		t.Run("c_compile caps indexed source paths at 64", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			files := map[string]string{}
			for i := 0; i < 65; i++ {
				files[fmt.Sprintf("f%02d.c", i)] = "int x;\n"
			}
			asset := env.seedAsset("c", domain.SourceStatusIndexed, files)
			_, err := env.svc.Build(env.ctx, BuildRequest{
				EngagementID: env.engID, RunID: "run-toomanyc", NodeID: "node-toomanyc",
				SourceAssetID: asset.ID, Profile: "c_compile",
			})
			require.Error(t, err)
			require.Empty(t, env.runner.requests())
			require.Zero(t, env.actionsUsed("run-toomanyc"))
			require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		})

		t.Run("python_compile", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			asset := env.seedAsset("python", domain.SourceStatusIndexed, map[string]string{
				"app.py": "def main():\n    return 0\n",
			})
			res, err := env.svc.Build(env.ctx, BuildRequest{
				EngagementID: env.engID, RunID: "run-pycompile", NodeID: "node-pycompile",
				SourceAssetID: asset.ID, Profile: "python_compile",
			})
			require.NoError(t, err)
			require.Equal(t, "build_ok", res.Status)
			req := env.runner.requests()[0]
			require.Equal(t, []string{"python3", "-m", "compileall", "-q", "/src"}, req.Args)
			require.Equal(t, buildTestImageRef("python"), req.ImageRef)
			require.Equal(t, "/work/pycache", req.Env["PYTHONPYCACHEPREFIX"])
		})

		t.Run("timeout clamped", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			_, err := env.svc.Build(env.ctx, BuildRequest{
				EngagementID: env.engID, RunID: "run-clamp-hi", NodeID: "node-clamp",
				SourceAssetID: asset.ID, Profile: "go_build", Timeout: 9000 * time.Second,
			})
			require.NoError(t, err)
			require.Equal(t, MaxBuildTimeout, env.runner.requests()[0].Timeout)

			env2 := newBuildTestEnv(t, true)
			asset2 := env2.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			_, err = env2.svc.Build(env2.ctx, BuildRequest{
				EngagementID: env2.engID, RunID: "run-clamp-lo", NodeID: "node-clamp",
				SourceAssetID: asset2.ID, Profile: "go_build", Timeout: 100 * time.Millisecond,
			})
			require.NoError(t, err)
			require.Equal(t, time.Second, env2.runner.requests()[0].Timeout)

			env3 := newBuildTestEnv(t, true)
			asset3 := env3.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			_, err = env3.svc.Build(env3.ctx, BuildRequest{
				EngagementID: env3.engID, RunID: "run-clamp-neg", NodeID: "node-clamp",
				SourceAssetID: asset3.ID, Profile: "go_build", Timeout: -3 * time.Second,
			})
			require.NoError(t, err)
			require.Equal(t, time.Second, env3.runner.requests()[0].Timeout)
		})

		t.Run("network modes", func(t *testing.T) {
			env := newBuildTestEnv(t, true)
			asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			_, err := env.svc.Build(env.ctx, BuildRequest{
				EngagementID: env.engID, RunID: "run-mirror", NodeID: "node-mirror",
				SourceAssetID: asset.ID, Profile: "go_build", NetworkMode: "internal-mirror",
			})
			require.NoError(t, err)
			require.Equal(t, "internal-mirror", env.runner.requests()[0].NetworkMode)

			env2 := newBuildTestEnv(t, true)
			asset2 := env2.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			_, err = env2.svc.Build(env2.ctx, BuildRequest{
				EngagementID: env2.engID, RunID: "run-badnet", NodeID: "node-badnet",
				SourceAssetID: asset2.ID, Profile: "go_build", NetworkMode: "host",
			})
			require.Error(t, err)
			require.Empty(t, env2.runner.requests())
			require.Zero(t, env2.actionsUsed("run-badnet"))
			require.Equal(t, domain.SourceStatusIndexed, env2.assetStatus(asset2.ID))

			env3 := newBuildTestEnv(t, true)
			env3.svc.NetworkMode = "internal-mirror"
			asset3 := env3.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
			_, err = env3.svc.Build(env3.ctx, BuildRequest{
				EngagementID: env3.engID, RunID: "run-cfgn", NodeID: "node-cfgn",
				SourceAssetID: asset3.ID, Profile: "go_build",
			})
			require.NoError(t, err)
			require.Equal(t, "internal-mirror", env3.runner.requests()[0].NetworkMode)
		})
	})

	t.Run("caps consumed before runner and cap blocks side effect", func(t *testing.T) {
		env := newBuildTestEnv(t, true)
		require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
			EngagementID: env.engID,
			ApprovalMode: domain.ApprovalModeRiskBased,
			CapsJSON:     `{"max_actions":1}`,
			UpdatedAt:    env.now,
		}))
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
		require.NoError(t, env.caps.Consume(env.ctx, env.engID, "run-cap", "node-pre", domain.CapMetricActions, 1))
		res, err := env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-cap", NodeID: "node-cap",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.Nil(t, res)
		require.ErrorIs(t, err, ErrCapReached)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		require.Empty(t, env.runner.requests())
		require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		require.Empty(t, env.events("research_source_build"))
		require.Equal(t, 1, env.actionsUsed("run-cap"))
		require.Len(t, env.events("cap_reached"), 1)
	})

	t.Run("cleanup failure returns error and never fakes build_ok", func(t *testing.T) {
		env := newBuildTestEnv(t, true)
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
		beforeArtifacts := env.artifactCount()
		env.runner.runFn = func(req SandboxRunRequest) (SandboxRunResult, error) {
			return SandboxRunResult{ExitCode: 0, Stdout: []byte("looks ok\n"), Duration: time.Second}, errors.New("remove container failed")
		}
		res, err := env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-cleanup", NodeID: "node-cleanup",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.Nil(t, res)
		require.Error(t, err)
		require.ErrorContains(t, err, "remove container failed")
		require.Equal(t, domain.SourceStatusIndexed, env.assetStatus(asset.ID))
		require.Empty(t, env.events("research_source_build"))
		require.Equal(t, beforeArtifacts, env.artifactCount())
		require.Equal(t, 1, env.actionsUsed("run-cleanup"))
	})

	t.Run("audit event failure rolls back status metadata and log artifact", func(t *testing.T) {
		env := newBuildTestEnv(t, true)
		asset := env.seedAsset("go", domain.SourceStatusIndexed, map[string]string{"main.go": "package main\n"})
		beforeArtifacts := env.artifactCount()
		_, err := env.st.DB().ExecContext(env.ctx, `ALTER TABLE events RENAME TO events_unavailable`)
		require.NoError(t, err)
		res, err := env.svc.Build(env.ctx, BuildRequest{
			EngagementID: env.engID, RunID: "run-event-fail", NodeID: "node-event-fail",
			SourceAssetID: asset.ID, Profile: "go_build",
		})
		require.Nil(t, res)
		require.Error(t, err)
		require.ErrorContains(t, err, "record source build event")
		assetAfter, getErr := env.st.GetSourceAsset(env.ctx, asset.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.SourceStatusIndexed, assetAfter.Status)
		require.Equal(t, "{}", assetAfter.MetadataJSON)
		require.Equal(t, beforeArtifacts, env.artifactCount())
	})

	t.Run("dind sandbox runner hardening archive redaction cleanup and network", func(t *testing.T) {
		ctx := context.Background()
		imageRef := buildTestImageRef("golang")
		fake := newBuildTestDindServer(t)
		fake.state.imagePresent = true
		client, err := dind.New(fake.server.URL, fake.server.Client())
		require.NoError(t, err)
		red := vault.NewRedactor()
		red.AddSecret("TOPSECRET_OUT")
		runner := &DindSandboxRunner{Engine: client, Redactor: red}

		require.NoError(t, runner.ProbeImage(ctx, imageRef))
		fake.state.imagePresent = false
		require.ErrorIs(t, runner.ProbeImage(ctx, imageRef), ErrToolUnavailable)
		fake.state.imagePresent = true

		fake.state.logs = append(
			buildTestDockerFrame(1, []byte("ok TOPSECRET_OUT password=LOGPASS\n")),
			buildTestDockerFrame(2, []byte("err TOPSECRET_OUT\n"))...,
		)
		res, err := runner.Run(ctx, SandboxRunRequest{
			EngagementID: "eng-1",
			RunID:        "run-1",
			NodeID:       "node-1",
			Kind:         "build",
			ImageRef:     imageRef,
			Args:         []string{"go", "build", "./..."},
			Env:          map[string]string{"HOME": "/work"},
			SourceFiles: []SandboxFile{
				{Path: "main.go", Content: []byte("package main\n"), ReadOnly: true},
				{Path: "pkg/util.go", Content: []byte("package pkg\n"), ReadOnly: true},
			},
			Timeout: 9000 * time.Second,
			Labels:  map[string]string{"research.profile": "go_build"},
		})
		require.NoError(t, err)
		require.Equal(t, 0, res.ExitCode)
		require.Equal(t, "cid-u5-build", res.ContainerID)
		require.NotContains(t, string(res.Stdout), "TOPSECRET_OUT")
		require.NotContains(t, string(res.Stderr), "TOPSECRET_OUT")
		require.Contains(t, string(res.Stdout), "[REDACTED]")
		require.NotContains(t, string(res.Stdout), "LOGPASS")
		require.LessOrEqual(t, len(res.Stdout)+len(res.Stderr), MaxBuildLogBytes)

		fake.state.mu.Lock()
		require.Len(t, fake.state.createRaw, 1)
		createRaw := append([]byte(nil), fake.state.createRaw[0]...)
		srcArchives := append([][]byte(nil), fake.state.uploads["/src"]...)
		removeCalls := append([]buildTestRemoveCall(nil), fake.state.removes...)
		fake.state.mu.Unlock()

		var body map[string]any
		require.NoError(t, json.Unmarshal(createRaw, &body))
		require.Equal(t, imageRef, body["Image"])
		require.Equal(t, []any{"go", "build", "./..."}, body["Cmd"])
		require.Equal(t, "65532:65532", body["User"])
		require.Equal(t, "/src", body["WorkingDir"])
		_, hasEntrypoint := body["Entrypoint"]
		require.False(t, hasEntrypoint)
		envList := body["Env"].([]any)
		require.Contains(t, envList, "HOME=/work")
		require.NotContains(t, createRawString(createRaw), "TOPSECRET_OUT")

		labels := body["Labels"].(map[string]any)
		require.Equal(t, "eng-1", labels["rt.engagement"])
		require.Equal(t, "run-1", labels["rt.run"])
		require.Equal(t, "node-1", labels["rt.node"])
		require.Equal(t, "tool", labels["rt.kind"])
		require.Equal(t, "go_build", labels["research.profile"])

		hc := body["HostConfig"].(map[string]any)
		require.Equal(t, true, hc["ReadonlyRootfs"])
		require.Equal(t, []any{"ALL"}, hc["CapDrop"])
		_, hasCapAdd := hc["CapAdd"]
		require.False(t, hasCapAdd)
		require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
		_, hasPrivileged := hc["Privileged"]
		require.False(t, hasPrivileged)
		_, hasBinds := hc["Binds"]
		require.False(t, hasBinds)
		mounts, hasMounts := hc["Mounts"].([]any)
		require.True(t, hasMounts)
		require.Len(t, mounts, 1)
		srcMount, ok := mounts[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "volume", srcMount["Type"])
		require.Equal(t, "/src", srcMount["Target"])
		_, hasHostSource := srcMount["Source"]
		require.False(t, hasHostSource, "source tree volume must be anonymous (no host mount)")
		require.Equal(t, "none", hc["NetworkMode"])
		_, hasPorts := hc["PortBindings"]
		require.False(t, hasPorts)
		require.Equal(t, float64(DefaultBuildMemoryBytes), hc["Memory"])
		require.Equal(t, float64(DefaultBuildPids), hc["PidsLimit"])
		require.Equal(t, float64(1_000_000_000), hc["NanoCpus"])
		require.Equal(t, false, hc["AutoRemove"])

		tmpfs := hc["Tmpfs"].(map[string]any)
		tmpOpts, _ := tmpfs["/tmp"].(string)
		require.Contains(t, tmpOpts, "noexec")
		require.Contains(t, tmpOpts, "nosuid")
		require.Contains(t, tmpOpts, "nodev")
		require.Contains(t, tmpOpts, "1777")
		workOpts, _ := tmpfs["/work"].(string)
		require.Contains(t, workOpts, "rw")
		require.Contains(t, workOpts, "nosuid")
		require.Contains(t, workOpts, "nodev")
		require.NotContains(t, workOpts, "noexec")
		_, hasSrcTmpfs := tmpfs["/src"]
		require.False(t, hasSrcTmpfs, "source archive is staged into an anonymous volume, not a shadowing tmpfs")

		require.Len(t, srcArchives, 1)
		entries := buildTestTarEntries(t, srcArchives[0])
		require.Len(t, entries, 2)
		mainEntry, ok := entries["main.go"]
		require.True(t, ok)
		require.Equal(t, int64(0o444), mainEntry.Mode)
		require.Equal(t, 0, mainEntry.UID)
		require.Equal(t, 0, mainEntry.GID)
		require.Equal(t, "package main\n", string(mainEntry.Body))
		utilEntry, ok := entries["pkg/util.go"]
		require.True(t, ok)
		require.Equal(t, int64(0o444), utilEntry.Mode)
		require.Equal(t, 0, utilEntry.UID)
		require.Equal(t, 0, utilEntry.GID)
		require.Equal(t, "package pkg\n", string(utilEntry.Body))
		require.True(t, fake.state.removed)
		require.NotEmpty(t, removeCalls)
		require.True(t, removeCalls[len(removeCalls)-1].force)
		require.True(t, removeCalls[len(removeCalls)-1].removeVolumes)

		// Provider-wrapped DindRuntime resolves the same engine; nil provider
		// and missing engines fail closed as ErrToolUnavailable.
		nilRunner := &DindSandboxRunner{}
		_, err = nilRunner.Run(ctx, SandboxRunRequest{EngagementID: "eng-1", ImageRef: imageRef, Args: []string{"go"}})
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.ErrorIs(t, nilRunner.ProbeImage(ctx, imageRef), ErrToolUnavailable)
		providerRunner := &DindSandboxRunner{
			Provider: &runtime.DindRuntime{Engine: client, Redactor: red},
			Redactor: red,
		}
		require.NoError(t, providerRunner.ProbeImage(ctx, imageRef))
		require.ErrorIs(t, (&DindSandboxRunner{Provider: &runtime.DindRuntime{}}).ProbeImage(ctx, imageRef), ErrToolUnavailable)

		// Timeout normalization helper clamps to 1..600s.
		require.Equal(t, DefaultBuildTimeout, sandboxRunTimeout(0))
		require.Equal(t, time.Second, sandboxRunTimeout(10*time.Millisecond))
		require.Equal(t, time.Second, sandboxRunTimeout(-5*time.Second))
		require.Equal(t, 3*time.Minute, sandboxRunTimeout(3*time.Minute))
		require.Equal(t, MaxBuildTimeout, sandboxRunTimeout(24*time.Hour))
	})

	t.Run("dind runner rejects unsafe request inputs before create", func(t *testing.T) {
		ctx := context.Background()
		fake := newBuildTestDindServer(t)
		client, err := dind.New(fake.server.URL, fake.server.Client())
		require.NoError(t, err)
		runner := &DindSandboxRunner{Engine: client, Redactor: vault.NewRedactor()}
		imageRef := buildTestImageRef("golang")
		base := SandboxRunRequest{
			EngagementID: "eng-safety", ImageRef: imageRef, Args: []string{"go", "build", "./..."},
			SourceFiles: []SandboxFile{{Path: "main.go", Content: []byte("package main\n"), ReadOnly: true}},
		}

		cases := []struct {
			name   string
			mutate func(*SandboxRunRequest)
			secret string
		}{
			{"env secret", func(r *SandboxRunRequest) { r.Env = map[string]string{"TOKEN": "password=SECRETENV123"} }, "SECRETENV123"},
			{"arg secret", func(r *SandboxRunRequest) { r.Args = []string{"go", "test", "password=ARGSECRET123"} }, "ARGSECRET123"},
			{"arg shell metacharacter", func(r *SandboxRunRequest) { r.Args = []string{"go", "build;id"} }, ""},
			{"shell binary", func(r *SandboxRunRequest) { r.Args = []string{"sh", "-c", "id"} }, ""},
			{"reserved label", func(r *SandboxRunRequest) { r.Labels = map[string]string{"rt.kind": "session"} }, ""},
			{"unsafe source path", func(r *SandboxRunRequest) {
				r.SourceFiles = []SandboxFile{{Path: "../escape.go", Content: []byte("x"), ReadOnly: true}}
			}, ""},
			{"dotdot substring source path", func(r *SandboxRunRequest) {
				r.SourceFiles = []SandboxFile{{Path: "a..b.c", Content: []byte("x"), ReadOnly: true}}
			}, ""},
			{"response file source path", func(r *SandboxRunRequest) {
				r.SourceFiles = []SandboxFile{{Path: "@resp.c", Content: []byte("x"), ReadOnly: true}}
			}, ""},
			{"shell source path", func(r *SandboxRunRequest) {
				r.SourceFiles = []SandboxFile{{Path: "a;b.c", Content: []byte("x"), ReadOnly: true}}
			}, ""},
			{"oversized source file", func(r *SandboxRunRequest) {
				r.SourceFiles = []SandboxFile{{Path: "big.go", Content: bytes.Repeat([]byte("a"), int(MaxSandboxSourceFileBytes)+1), ReadOnly: true}}
			}, ""},
			{"too many source files", func(r *SandboxRunRequest) {
				files := make([]SandboxFile, 0, MaxSandboxSourceFiles+1)
				for i := 0; i <= MaxSandboxSourceFiles; i++ {
					files = append(files, SandboxFile{Path: fmt.Sprintf("f%d.go", i), Content: []byte("x"), ReadOnly: true})
				}
				r.SourceFiles = files
			}, ""},
			{"bridge network", func(r *SandboxRunRequest) { r.NetworkMode = "bridge" }, ""},
			{"internal mirror not configured", func(r *SandboxRunRequest) { r.NetworkMode = "internal-mirror" }, ""},
			{"invalid image ref", func(r *SandboxRunRequest) { r.ImageRef = "bad ref" }, ""},
			{"untagged image ref", func(r *SandboxRunRequest) { r.ImageRef = "golang" }, ""},
			{"malformed digest image ref", func(r *SandboxRunRequest) { r.ImageRef = "golang@sha256:abc" }, ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fake.state.mu.Lock()
				before := len(fake.state.createRaw)
				fake.state.mu.Unlock()
				req := base
				req.SourceFiles = append([]SandboxFile(nil), base.SourceFiles...)
				tc.mutate(&req)
				_, err := runner.Run(ctx, req)
				require.Error(t, err)
				if tc.secret != "" {
					require.NotContains(t, err.Error(), tc.secret)
				}
				fake.state.mu.Lock()
				require.Equal(t, before, len(fake.state.createRaw), "invalid request must not create a container")
				fake.state.mu.Unlock()
			})
		}
	})

	t.Run("dind runner enforces internal mirror network only when verified", func(t *testing.T) {
		ctx := context.Background()
		imageRef := buildTestImageRef("golang")

		fake := newBuildTestDindServer(t)
		fake.state.networks["pwnix-research-mirror"] = false
		client, err := dind.New(fake.server.URL, fake.server.Client())
		require.NoError(t, err)
		req := SandboxRunRequest{
			EngagementID: "eng-net", ImageRef: imageRef, Args: []string{"go", "build", "./..."},
			NetworkMode: "internal-mirror",
		}
		noGate := &DindSandboxRunner{Engine: client, Redactor: vault.NewRedactor()}
		_, err = noGate.Run(ctx, req)
		require.Error(t, err)
		require.Empty(t, fake.state.createRaw)

		gated := &DindSandboxRunner{
			Engine: client, Redactor: vault.NewRedactor(),
			AllowInternalMirror: true, MirrorNetwork: "pwnix-research-mirror",
		}
		// Non-internal Docker network is rejected.
		_, err = gated.Run(ctx, req)
		require.Error(t, err)
		require.Empty(t, fake.state.createRaw)

		fake.state.networks["pwnix-research-mirror"] = true
		res, err := gated.Run(ctx, req)
		require.NoError(t, err)
		require.Equal(t, 0, res.ExitCode)
		require.Len(t, fake.state.createRaw, 1)
		var body map[string]any
		require.NoError(t, json.Unmarshal(fake.state.createRaw[0], &body))
		require.Equal(t, "pwnix-research-mirror", body["HostConfig"].(map[string]any)["NetworkMode"])
	})

	t.Run("dind runner cleanup failures and upload errors return error", func(t *testing.T) {
		ctx := context.Background()
		imageRef := buildTestImageRef("golang")
		req := SandboxRunRequest{
			EngagementID: "eng-cleanup", ImageRef: imageRef, Args: []string{"go", "build", "./..."},
			SourceFiles: []SandboxFile{{Path: "main.go", Content: []byte("package main\n"), ReadOnly: true}},
		}

		fake := newBuildTestDindServer(t)
		fake.state.removeErr = true
		client, err := dind.New(fake.server.URL, fake.server.Client())
		require.NoError(t, err)
		runner := &DindSandboxRunner{Engine: client, Redactor: vault.NewRedactor()}
		_, err = runner.Run(ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "remove")

		fake2 := newBuildTestDindServer(t)
		fake2.state.stayAfterRemove = true
		client2, err := dind.New(fake2.server.URL, fake2.server.Client())
		require.NoError(t, err)
		_, err = (&DindSandboxRunner{Engine: client2, Redactor: vault.NewRedactor()}).Run(ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "still present")

		fake3 := newBuildTestDindServer(t)
		fake3.state.uploadStatus = http.StatusInternalServerError
		client3, err := dind.New(fake3.server.URL, fake3.server.Client())
		require.NoError(t, err)
		_, err = (&DindSandboxRunner{Engine: client3, Redactor: vault.NewRedactor()}).Run(ctx, req)
		require.Error(t, err)
		require.True(t, fake3.state.removed, "failed upload must still clean up the container")
	})

	t.Run("dind runner resolves secret bindings via vault and redacts output", func(t *testing.T) {
		ctx := context.Background()
		env := newBuildTestEnv(t, true)
		sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
		require.NoError(t, err)
		vaultSvc := &vault.Service{Store: env.st, Sealer: sealer}
		const secretValue = "binding-secret-value-42"
		cred, err := vaultSvc.AddCredential(ctx, vault.AddCredentialInput{
			EngagementID: env.engID, Kind: domain.CredentialPassword, Principal: "builder",
			Secret: []byte(secretValue),
		})
		require.NoError(t, err)

		fake := newBuildTestDindServer(t)
		fake.state.logs = buildTestDockerFrame(1, []byte("out "+secretValue+"\n"))
		client, err := dind.New(fake.server.URL, fake.server.Client())
		require.NoError(t, err)
		runner := &DindSandboxRunner{Engine: client, Vault: vaultSvc, Redactor: vault.NewRedactor()}
		res, err := runner.Run(ctx, SandboxRunRequest{
			EngagementID: env.engID,
			ImageRef:     buildTestImageRef("golang"),
			Args:         []string{"go", "build", "./..."},
			SecretBindings: []runtime.SecretBinding{{
				CredentialID: cred.ID, EnvVar: "BUILD_TOKEN",
			}},
		})
		require.NoError(t, err)
		require.NotContains(t, string(res.Stdout), secretValue)
		require.Contains(t, string(res.Stdout), "[REDACTED]")
		require.Len(t, fake.state.createRaw, 1)
		var body map[string]any
		require.NoError(t, json.Unmarshal(fake.state.createRaw[0], &body))
		require.Contains(t, body["Env"].([]any), "BUILD_TOKEN="+secretValue)

		// Missing vault or wrong-engagement credential fails before create.
		errRunner := &DindSandboxRunner{Engine: client, Redactor: vault.NewRedactor()}
		_, err = errRunner.Run(ctx, SandboxRunRequest{
			EngagementID: env.engID, ImageRef: buildTestImageRef("golang"), Args: []string{"go", "build"},
			SecretBindings: []runtime.SecretBinding{{CredentialID: cred.ID, EnvVar: "BUILD_TOKEN"}},
		})
		require.Error(t, err)
		require.NotContains(t, err.Error(), secretValue)
		require.Len(t, fake.state.createRaw, 1)
	})
}

func TestBuildLiveGoCompilerGated(t *testing.T) {
	if strings.TrimSpace(os.Getenv("PWNIX_LAB_RESEARCH")) != "1" {
		t.Skip("PWNIX_LAB_RESEARCH != 1: gated live dind Go compiler test skipped (no fake success)")
	}
	imageRef := strings.TrimSpace(os.Getenv("PWNIX_BUILD_IMAGE_GO"))
	if imageRef == "" {
		t.Skip("PWNIX_BUILD_IMAGE_GO is not configured: gated live dind Go compiler test skipped")
	}
	if err := validateSandboxImageRef(imageRef); err != nil {
		t.Skipf("PWNIX_BUILD_IMAGE_GO is not a valid pinned image ref: %v", err)
	}
	engine, err := dind.NewFromEnv()
	if err != nil {
		t.Skipf("dind client unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := engine.Ping(ctx); err != nil {
		t.Skipf("dind engine unavailable: %v", err)
	}
	runner := &DindSandboxRunner{Engine: engine, Redactor: vault.NewRedactor()}
	if err := runner.ProbeImage(ctx, imageRef); err != nil {
		t.Skipf("pinned Go build image %q unavailable in dind: %v", imageRef, err)
	}

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "live-build.db"))
	require.NoError(t, err)
	defer st.Close()
	now := time.Now().UTC()
	engID := "eng-u5-live-build"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "u5 live build", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileResearch,
		Environment: domain.EnvironmentLab, TestType: domain.TestWhitebox,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts")}
	svc := &BuildService{
		Store: st, Artifacts: arts, Redactor: vault.NewRedactor(), Runner: runner,
		Availability: ToolAvailability{Probe: runner.ProbeImage},
		Caps: &Caps{
			Tracker: &policy.CapTracker{Store: st},
			Store:   st,
		},
		Enabled: true, Getenv: func(key string) string {
			if key == "PWNIX_BUILD_IMAGE_GO" {
				return imageRef
			}
			return os.Getenv(key)
		},
	}
	asset := domain.SourceAsset{
		ID: "sa-u5-live", EngagementID: engID, Kind: domain.SourceKindArchive,
		URI: "archive:live.zip", Status: domain.SourceStatusIndexed, MetadataJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateSourceAsset(ctx, asset))
	liveFiles := map[string]string{
		"go.mod":  "module example.com/pwnix/livebuild\n\ngo 1.21\n",
		"main.go": "package main\n\nfunc main() {}\n",
	}
	paths := make([]string, 0, len(liveFiles))
	for p := range liveFiles {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	rows := make([]domain.SourceFile, 0, len(paths))
	for _, p := range paths {
		content := liveFiles[p]
		art, err := arts.Put(ctx, "", "source:sa-u5-live:"+p, domain.ArtifactUntrusted, "text/plain; charset=utf-8", []byte(content))
		require.NoError(t, err)
		rows = append(rows, domain.SourceFile{
			ID: "f-u5-live-" + p, SourceAssetID: asset.ID, Path: p, Language: "go",
			SHA256: art.SHA256, ArtifactID: art.ID, Size: art.Size, IndexedAt: now,
			Content: content,
		})
	}
	require.NoError(t, st.ReplaceSourceIndex(ctx, asset.ID, rows, nil, nil, nil, nil, nil))
	rowsBefore, err := st.ListSourceFilesByAsset(ctx, asset.ID)
	require.NoError(t, err)
	require.Len(t, rowsBefore, 2)
	res, err := svc.Build(ctx, BuildRequest{
		EngagementID: engID, RunID: "run-live-build", NodeID: "node-live-build",
		SourceAssetID: asset.ID, Profile: "go_build", Timeout: 2 * time.Minute,
	})
	require.NoError(t, err)
	require.Equal(t, "build_ok", res.Status)
	require.NotEmpty(t, res.LogArtifactID)
}

func createRawString(raw []byte) string { return string(raw) }

type buildTestRemoveCall struct {
	force         bool
	removeVolumes bool
}

type buildTestDindState struct {
	mu              sync.Mutex
	createRaw       [][]byte
	uploads         map[string][][]byte
	removes         []buildTestRemoveCall
	removed         bool
	removeErr       bool
	stayAfterRemove bool
	uploadStatus    int
	imagePresent    bool
	logs            []byte
	networks        map[string]bool
}

type buildTestDindServer struct {
	server *httptest.Server
	state  *buildTestDindState
}

const buildTestContainerID = "cid-u5-build"

func newBuildTestDindServer(t *testing.T) *buildTestDindServer {
	t.Helper()
	st := &buildTestDindState{uploads: map[string][][]byte{}, networks: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(st.handle))
	t.Cleanup(srv.Close)
	return &buildTestDindServer{server: srv, state: st}
}

func (s *buildTestDindState) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/containers/create":
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		s.createRaw = append(s.createRaw, raw)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"`+buildTestContainerID+`"}`)
	case strings.HasPrefix(p, "/containers/"+buildTestContainerID+"/archive"):
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		if s.uploadStatus != 0 && s.uploadStatus != http.StatusOK {
			w.WriteHeader(s.uploadStatus)
			_, _ = io.WriteString(w, `{"message":"upload failed"}`)
			return
		}
		s.uploads[r.URL.Query().Get("path")] = append(s.uploads[r.URL.Query().Get("path")], raw)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && p == "/containers/"+buildTestContainerID+"/start":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && p == "/containers/"+buildTestContainerID+"/wait":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"StatusCode":0}`)
	case r.Method == http.MethodGet && p == "/containers/"+buildTestContainerID+"/logs":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(s.logs)
	case r.Method == http.MethodDelete && p == "/containers/"+buildTestContainerID:
		q := r.URL.Query()
		s.removes = append(s.removes, buildTestRemoveCall{
			force: q.Get("force") == "1", removeVolumes: q.Get("v") == "1",
		})
		if s.removeErr {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"message":"remove failed"}`)
			return
		}
		if !s.stayAfterRemove {
			s.removed = true
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && p == "/containers/"+buildTestContainerID+"/json":
		if s.removed && !s.stayAfterRemove {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"no such container"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Id":"`+buildTestContainerID+`","Name":"/rt-research","State":{"Status":"running","Running":true,"ExitCode":0}}`)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
		if !s.imagePresent {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Id":"sha256:image"}`)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		name := strings.TrimPrefix(p, "/networks/")
		internal, ok := s.networks[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"network not found"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		internalJSON := "false"
		if internal {
			internalJSON = "true"
		}
		_, _ = io.WriteString(w, `{"Id":"net-1","Name":"`+name+`","Driver":"bridge","Internal":`+internalJSON+`,"Labels":{}}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"not found"}`)
	}
}

func buildTestDockerFrame(stream byte, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	out[0] = stream
	binary.BigEndian.PutUint32(out[4:8], uint32(len(payload)))
	copy(out[8:], payload)
	return out
}

type buildTestTarEntry struct {
	Mode int64
	UID  int
	GID  int
	Body []byte
}

func buildTestTarEntries(t *testing.T, data []byte) map[string]buildTestTarEntry {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(data))
	out := map[string]buildTestTarEntry{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		require.Equal(t, byte(tar.TypeReg), hdr.Typeflag, hdr.Name)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = buildTestTarEntry{Mode: hdr.Mode, UID: hdr.Uid, GID: hdr.Gid, Body: body}
	}
	return out
}

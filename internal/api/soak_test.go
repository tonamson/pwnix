package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/report"
)

func soakAPIIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
	t.Helper()
	full := strings.TrimSpace(os.Getenv("PWNIX_SOAK_FULL")) == "1"
	def, max := defQuick, maxQuick
	if full {
		def, max = defFull, maxFull
	}
	if raw := strings.TrimSpace(os.Getenv("PWNIX_SOAK_ITER")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > max {
				n = max
			}
			return n
		}
	}
	return def
}

func soakAPIRequest(method, rawURL, token string, body []byte) (int, []byte, http.Header, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, data, resp.Header, nil
}

func TestSoakAPIBodyPaginationArtifactAndReportBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	iter := soakAPIIterations(t, 3, 10, 10, 30)
	env := newV4TestEnv(t)

	// Oversized JSON bodies are rejected before decode/allocation grows.
	secret := "OVERSIZED_BODY_SENTINEL_VALUE"
	bigBody := []byte(`{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"pad":"` +
		strings.Repeat("x", 1<<20) + secret + `"}`)
	require.Greater(t, len(bigBody), 1<<20)
	status, data, _, err := soakAPIRequest(http.MethodPut, env.ts.URL+"/api/v1/settings/retention", env.token, bigBody)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, status, string(data))
	require.NotContains(t, string(data), secret)
	require.Contains(t, string(data), "invalid retention policy request body")

	providerBody := []byte(`{"name":"soak","protocol":"openai_chat","base_url":"https://example.invalid/v1","default_model":"m","pad":"` +
		strings.Repeat("y", 1<<20) + secret + `"}`)
	status, data, _, err = soakAPIRequest(http.MethodPost, env.ts.URL+"/api/v1/providers", env.token, providerBody)
	require.NoError(t, err)
	require.GreaterOrEqual(t, status, 400)
	require.Less(t, status, 500)
	require.NotContains(t, string(data), secret)

	// Pagination caps: strict limit/offset bounds are enforced before querying.
	for i := 0; i < iter; i++ {
		for _, tc := range []struct {
			query string
			want  int
		}{
			{"limit=101", http.StatusBadRequest},
			{"limit=0", http.StatusBadRequest},
			{"limit=-1", http.StatusBadRequest},
			{"offset=1000001", http.StatusBadRequest},
			{"limit=100&offset=1000000", http.StatusOK},
			{"limit=20&offset=0", http.StatusOK},
		} {
			status, body, _, err := soakAPIRequest(http.MethodGet, env.ts.URL+"/api/v1/reports?"+tc.query, env.token, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, status, "%s: %s", tc.query, string(body))
		}
	}

	// Artifact write and read caps: PutReader rejects streams over maxBytes and
	// the content endpoint serves at most 1 MiB.
	_, err = env.art.PutReader(ctx, "soak-run", "soak-write-cap", domain.ArtifactUntrusted, "application/octet-stream",
		strings.NewReader(strings.Repeat("z", 64)), 16)
	require.Error(t, err)
	require.ErrorIs(t, err, artifacts.ErrTooLarge)

	bigArtifact := make([]byte, (1<<20)+128)
	for i := range bigArtifact {
		bigArtifact[i] = 'a'
	}
	rec, err := env.art.Put(ctx, "soak-run", "soak-read-cap", domain.ArtifactUntrusted, "text/plain", bigArtifact)
	require.NoError(t, err)
	status, data, headers, err := soakAPIRequest(http.MethodGet, env.ts.URL+"/api/v1/artifacts/"+rec.ID+"/content", env.token, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, data, 1<<20)
	require.Equal(t, "text/plain; charset=utf-8", headers.Get("Content-Type"))
	require.Equal(t, "nosniff", headers.Get("X-Content-Type-Options"))

	// Report export caps: oversized referenced artifacts are skipped with a
	// bounded zip rather than packaged unboundedly.
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	ts2, st2, token2, art2 := newM2EnvWithClock(t, func() time.Time { return t0 })
	fx := seedRunExportFixture(t, st2, art2)
	oversizedBytes := bytes.Repeat([]byte{'L'}, int(report.MaxExportArtifactBytes)+1)
	oversized, err := art2.Put(ctx, fx.run.ID, "evidence:oversized", domain.ArtifactUntrusted, "application/octet-stream", oversizedBytes)
	require.NoError(t, err)
	refs, err := json.Marshal([]string{oversized.ID})
	require.NoError(t, err)
	require.NoError(t, st2.CreateCaseItem(ctx, domain.CaseItem{
		ID: "soak-oversized-obs", RunID: fx.run.ID, Kind: domain.CaseObservation,
		Trust: domain.CaseTrustDerived, Status: domain.CaseStatusOpen, Title: "Oversized reference",
		ContentJSON:     fmt.Sprintf(`{"text":"oversized artifact ref","artifact_ids":[%q]}`, oversized.ID),
		ProvenanceAgent: "recon", ProvenanceNode: "node-recon", ProvenanceSource: "agent_report",
		ArtifactRefsJSON: string(refs), CreatedAt: t0.Add(4 * time.Second), UpdatedAt: t0.Add(4 * time.Second),
	}))
	contentJSON, _ := apiTestReportContent(t, ctx, st2, art2, fx.run.ID, "Soak export narrative.")
	seedReportCaseItem(t, st2, "soak-report-export", fx.run.ID, contentJSON, t0.Add(10*time.Second), t0.Add(10*time.Second), "reporter", "reporter")
	status, data, headers, err = soakAPIRequest(http.MethodGet, ts2.URL+"/api/v1/runs/"+fx.run.ID+"/report/export?lang=en", token2, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status, string(data))
	require.Equal(t, "application/zip", headers.Get("Content-Type"))
	require.LessOrEqual(t, int64(len(data)), report.MaxExportZIPBytes)
	require.Equal(t, strconv.Itoa(len(data)), headers.Get("Content-Length"))
	z := readAPIExportZip(t, data)
	var manifest report.ExportManifest
	require.NoError(t, json.Unmarshal(z.files["manifest.json"], &manifest))
	skippedFound := false
	for _, skipped := range manifest.Skipped {
		if skipped.ArtifactID == oversized.ID {
			require.Equal(t, report.ExportSkipTooLarge, skipped.Reason)
			skippedFound = true
		}
	}
	require.True(t, skippedFound, "oversized artifact must be recorded as too_large skipped")
	require.NoError(t, st2.VerifyEventChain(ctx))

	// Metrics unknown-query rejection and bounded walk response.
	metricsEnv := newMetricsAPIEnv(t)
	metricsEnv.svc.MaxWalkEntries = 2
	require.NoError(t, os.MkdirAll(filepath.Join(metricsEnv.dir, "artifacts"), 0o700))
	for i := 0; i < 4; i++ {
		require.NoError(t, os.WriteFile(filepath.Join(metricsEnv.dir, "artifacts", fmt.Sprintf("soak-%d", i)), []byte("x"), 0o600))
	}
	status, data, _, err = soakAPIRequest(http.MethodGet, metricsEnv.ts.URL+"/api/v1/metrics/operational", metricsEnv.token, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status, string(data))
	var snapBody map[string]any
	require.NoError(t, json.Unmarshal(data, &snapBody))
	storage := snapBody["storage"].(map[string]any)
	require.Equal(t, true, storage["truncated"])
	require.NotContains(t, string(data), metricsEnv.token)
	require.NotContains(t, string(data), metricsEnv.dir)
	for _, query := range []string{"foo=bar", "limit=1", "foo=bar&foo=baz", "a=1&b=2"} {
		status, data, _, err = soakAPIRequest(http.MethodGet, metricsEnv.ts.URL+"/api/v1/metrics/operational?"+query, metricsEnv.token, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, status, "%s: %s", query, string(data))
		var body struct {
			Error string `json:"error"`
		}
		require.NoError(t, json.Unmarshal(data, &body))
		require.Equal(t, "unknown query parameter", body.Error)
		require.NotContains(t, string(data), query)
	}
	status, data, _, err = soakAPIRequest(http.MethodGet, metricsEnv.ts.URL+"/api/v1/metrics/operational?foo=bar", "", nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, status, string(data))
}

func TestChaosAPIConcurrentRetentionEnqueueMetricsAndBody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	workers := soakAPIIterations(t, 5, 20, 20, 60)
	env := newV4TestEnvWithMutate(t, func(deps *Deps) {
		deps.RetentionEnqueuer = deps.Engine.(*engine.Engine)
	})

	runWave := func(dryRun bool) string {
		t.Helper()
		var body []byte
		if dryRun {
			body = []byte(`{"dry_run":true}`)
		}
		statuses := make([]int, workers)
		responses := make([][]byte, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				b := body
				if b == nil {
					b = []byte(`{}`)
				}
				statuses[i], responses[i], _, errs[i] = soakAPIRequest(http.MethodPost, env.ts.URL+"/api/v1/retention/run", env.token, b)
			}()
		}
		close(start)
		wg.Wait()
		jobID := ""
		for i := 0; i < workers; i++ {
			require.NoError(t, errs[i], "worker %d", i)
			require.Equal(t, http.StatusAccepted, statuses[i], string(responses[i]))
			var obj map[string]any
			require.NoError(t, json.Unmarshal(responses[i], &obj))
			require.Equal(t, "queued", obj["status"])
			require.Equal(t, dryRun, obj["dry_run"])
			id, _ := obj["job_id"].(string)
			require.NotEmpty(t, id)
			if jobID == "" {
				jobID = id
			}
			require.Equal(t, jobID, id, "concurrent retention requests must coalesce")
		}
		return jobID
	}

	applyJobID := runWave(false)
	require.Equal(t, 1, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))
	require.True(t, env.st.HasJob(env.ctx, applyJobID))
	// Completing the active job allows a new wave; dry_run has its own coalescing key.
	_, err := env.st.DB().ExecContext(ctx, `UPDATE jobs SET status='done' WHERE id=?`, applyJobID)
	require.NoError(t, err)
	dryJobID := runWave(true)
	require.NotEqual(t, applyJobID, dryJobID)
	require.Equal(t, 2, env.st.JobCountByKind(env.ctx, engine.JobKindRetention))
	require.NoError(t, env.st.VerifyEventChain(ctx))

	// Concurrent oversized requests are all rejected and do not mutate state.
	big := []byte(`{"artifacts_orphan_days":30,"backup_keep_count":7,"backup_max_age_days":30,"logs_max_age_days":30,"kb_pending_days":0,"report_days":0,"schedule_enabled":true,"pad":"` +
		strings.Repeat("x", 1<<20) + `"}`)
	statuses := make([]int, 4)
	reqErrs := make([]error, 4)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			statuses[i], _, _, reqErrs[i] = soakAPIRequest(http.MethodPut, env.ts.URL+"/api/v1/settings/retention", env.token, big)
		}()
	}
	close(start)
	wg.Wait()
	for i := 0; i < 4; i++ {
		require.NoError(t, reqErrs[i])
		require.Equal(t, http.StatusBadRequest, statuses[i])
	}
	require.NoError(t, env.st.VerifyEventChain(ctx))

	// Metrics query validation is deterministic under repeated requests and
	// never leaks the auth token or data path.
	metricsEnv := newMetricsAPIEnv(t)
	for i := 0; i < 3; i++ {
		status, data, _, err := soakAPIRequest(http.MethodGet, metricsEnv.ts.URL+"/api/v1/metrics/operational?foo=bar", metricsEnv.token, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusBadRequest, status, string(data))
		require.NotContains(t, string(data), metricsEnv.token)
		require.NotContains(t, string(data), metricsEnv.dir)
	}
}

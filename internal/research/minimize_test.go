package research

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

type crashTestOracle struct {
	mu    sync.Mutex
	calls int
	fn    func(ctx context.Context, input []byte, call int) (bool, string, error)
}

func (o *crashTestOracle) Reproduces(ctx context.Context, input []byte) (bool, string, error) {
	o.mu.Lock()
	o.calls++
	call := o.calls
	fn := o.fn
	o.mu.Unlock()
	if fn != nil {
		return fn(ctx, append([]byte(nil), input...), call)
	}
	return false, "", nil
}

func (o *crashTestOracle) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

func TestCrashMinimizationBoundedAndCap(t *testing.T) {
	t.Run("ddmin_shrinks_magic_input_redacts_secrets_and_links_evidence", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			if err := ctx.Err(); err != nil {
				return false, "", err
			}
			if bytes.Contains(input, []byte("MAGIC")) {
				return true, crashTestStackA, nil
			}
			return false, "", nil
		}}
		svc.Oracle = oracle

		input := append(bytes.Repeat([]byte("A"), 300), []byte("MAGIC")...)
		input = append(input, bytes.Repeat([]byte("B"), 300)...)
		input = append(input, []byte(" token=MINIMIZEDSECRET123")...)
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: input, RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)

		originalData, originalRec, err := env.arts.Read(env.ctx, crash.CrashInputArtifactID, MaxCrashInputBytes)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, originalRec.Trust)
		require.NotContains(t, string(originalData), "MINIMIZEDSECRET123")

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.NoError(t, err)
		require.NotNil(t, result)
		require.True(t, result.Reproduced)
		require.Equal(t, "builtin", result.Minimizer)
		require.Equal(t, len(originalData), result.OriginalSize)
		require.Less(t, result.MinimizedSize, result.OriginalSize)
		require.Equal(t, result.MinimizedSize, len(mustReadArtifact(t, env, result.MinimizedInputArtifactID)))
		require.LessOrEqual(t, result.Trials, MaxMinimizeTrials)
		require.LessOrEqual(t, oracle.count(), MaxMinimizeTrials)
		require.Equal(t, crash.StackHash, result.StackHash)
		require.NotEmpty(t, result.MinimizedInputArtifactID)
		require.Empty(t, result.Reason)

		minData, minRec, err := env.arts.Read(env.ctx, result.MinimizedInputArtifactID, MaxCrashInputBytes)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, minRec.Trust)
		require.Equal(t, "fuzz:"+campaign.ID+":minimized", minRec.Provenance)
		require.Contains(t, string(minData), "MAGIC")
		require.NotContains(t, string(minData), "MINIMIZEDSECRET123")
		require.Equal(t, result.MinimizedSize, int(minRec.Size))

		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Equal(t, result.MinimizedInputArtifactID, reloaded.MinimizedInputArtifactID)
		require.Equal(t, domain.FuzzCrashStatusNew, reloaded.Status)
		require.NotContains(t, reloaded.TriageJSON, "MINIMIZEDSECRET123")
		var triage map[string]any
		require.NoError(t, json.Unmarshal([]byte(reloaded.TriageJSON), &triage))
		require.Equal(t, "builtin", triage["minimizer"])
		require.Equal(t, float64(result.OriginalSize), triage["original_size"])
		require.Equal(t, float64(result.MinimizedSize), triage["minimized_size"])
		require.Equal(t, true, triage["reproduced"])
		require.Equal(t, crash.StackHash, triage["stack_hash"])

		evs := env.eventsByKind("research_crash_triaged", env.engID)
		require.Len(t, evs, 1)
		payload := requireCrashEventKeys(t, evs[0], map[string]bool{
			"crash_id": true, "campaign_id": true, "engagement_id": true,
			"stack_hash": true, "status": true, "minimizer": true,
			"original_size": true, "minimized_size": true, "reproduced": true,
			"reason": true,
		})
		require.Equal(t, "builtin", payload["minimizer"])
		require.Equal(t, true, payload["reproduced"])
		require.NotContains(t, evs[0].PayloadJSON, "MINIMIZEDSECRET123")
		require.NotContains(t, evs[0].PayloadJSON, "MAGIC")

		// All persisted artifacts are free of the input secret.
		for _, rec := range env.artifactRecords() {
			data, _, readErr := env.arts.Read(env.ctx, rec.ID, MaxCrashInputBytes)
			require.NoError(t, readErr)
			require.NotContains(t, string(data), "MINIMIZEDSECRET123", rec.Provenance)
		}

		// Conversion links both the original and minimized crash artifacts.
		finding, err := svc.ConvertToFinding(env.ctx, crash.ID, ConvertRequest{FindingDraft: FindingDraft{
			Title:      "Minimized heap overflow",
			Severity:   domain.SeverityHigh,
			VulnClass:  "heap-buffer-overflow",
			Summary:    "minimized crash repro",
			Confidence: 0.7,
		}})
		require.NoError(t, err)
		require.Equal(t, domain.FindingStatusCandidate, finding.Status)
		require.Equal(t, domain.VerificationPolicyResearchRepro, finding.VerificationPolicy)
		evidence, err := env.st.ListEvidenceByFinding(env.ctx, finding.ID)
		require.NoError(t, err)
		require.Len(t, evidence, 2)
		artifactIDs := map[string]bool{}
		roles := map[string]bool{}
		for _, ev := range evidence {
			require.Equal(t, domain.EvidenceKindCrash, ev.Kind)
			artifactIDs[ev.ArtifactID] = true
			var prov map[string]any
			require.NoError(t, json.Unmarshal([]byte(ev.ProvenanceJSON), &prov))
			require.Equal(t, crash.StackHash, prov["stack_hash"])
			role, _ := prov["artifact_role"].(string)
			roles[role] = true
		}
		require.True(t, artifactIDs[crash.CrashInputArtifactID])
		require.True(t, artifactIDs[result.MinimizedInputArtifactID])
		require.True(t, roles["crash_input"])
		require.True(t, roles["minimized_input"])
		reloaded = findCrashRow(t, env, campaign.ID, crash.ID)
		require.Equal(t, domain.FuzzCrashStatusConvertedFinding, reloaded.Status)
		require.Equal(t, finding.ID, reloaded.FindingID)
	})

	t.Run("unreproducible_oracle_leaves_no_fake_artifact", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			return false, "", nil
		}}
		svc.Oracle = oracle
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("NO-MATCH-INPUT token=NOSECRET"), RawStack: crashTestStackA,
			FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		artifactCountBefore := len(env.artifactRecords())

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.NoError(t, err)
		require.NotNil(t, result)
		require.False(t, result.Reproduced)
		require.Equal(t, "not_reproducible", result.Reason)
		require.Empty(t, result.MinimizedInputArtifactID)
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))

		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Empty(t, reloaded.MinimizedInputArtifactID)
		require.Equal(t, domain.FuzzCrashStatusNew, reloaded.Status)
		var triage map[string]any
		require.NoError(t, json.Unmarshal([]byte(reloaded.TriageJSON), &triage))
		require.Equal(t, "not_reproducible", triage["reason"])
		require.Equal(t, false, triage["reproduced"])
		evs := env.eventsByKind("research_crash_triaged", env.engID)
		require.Len(t, evs, 1)
		payload := requireCrashEventKeys(t, evs[0], map[string]bool{
			"crash_id": true, "campaign_id": true, "engagement_id": true,
			"stack_hash": true, "status": true, "minimizer": true,
			"original_size": true, "minimized_size": true, "reproduced": true,
			"reason": true,
		})
		require.Equal(t, "not_reproducible", payload["reason"])
	})

	t.Run("oracle_unavailable_records_reason_and_no_artifact", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		svc.Oracle = nil
		svc.Runner = nil
		svc.Availability = nil
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		artifactCountBefore := len(env.artifactRecords())

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.NotNil(t, result)
		require.False(t, result.Reproduced)
		require.Equal(t, "oracle_unavailable", result.Reason)
		require.Empty(t, result.MinimizedInputArtifactID)
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))
		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Empty(t, reloaded.MinimizedInputArtifactID)
		require.Equal(t, domain.FuzzCrashStatusNew, reloaded.Status)
		require.Contains(t, reloaded.TriageJSON, `"reason":"oracle_unavailable"`)
		require.NotEmpty(t, env.eventsByKind("research_crash_triaged", env.engID))
		require.Len(t, env.eventsByKind("research_tool_unavailable", env.engID), 1)
	})

	t.Run("production_oracle_unavailable_emits_single_tool_event", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-min-unavail", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		campaign := domain.FuzzCampaign{
			ID: "campaign-prod-unavail", EngagementID: env.engID, NodeID: "node-prod-unavail",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID,
			Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusCompleted,
			BudgetJSON:   `{"fuzz_time_seconds":10,"cpus":1,"memory_bytes":67108864,"max_crashes":10,"max_input_bytes":1048576}`,
			CoverageJSON: "{}", CreatedAt: env.base.now, UpdatedAt: env.base.now,
		}
		require.NoError(t, env.st.CreateFuzzCampaign(env.ctx, campaign))
		seedFuzzRunForCampaign(t, env.st, env.ctx, env.engID, env.base.now, campaign.ID, "run-crash-test", campaign.NodeID)
		t.Setenv("PWNIX_FUZZ_IMAGE_GO", "")
		svc := &CrashService{
			Store: env.st, Artifacts: env.arts, Redactor: env.redactor,
			Runner: env.runner, Availability: env.avail, Caps: env.caps, Now: env.svc.Now,
		}
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.NotNil(t, result)
		require.Equal(t, "oracle_unavailable", result.Reason)
		require.Len(t, env.events("research_tool_unavailable"), 1)
	})

	t.Run("actions_cap_exceeded_returns_err_cap_reached_no_artifact", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":1}`)
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			return true, crashTestStackA, nil
		}}
		svc.Oracle = oracle
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		// Consume the single action for the same run ID Minimize derives
		// (campaign fallback when no fuzz_started run id exists).
		require.NoError(t, svc.Caps.Consume(env.ctx, env.engID, "run-crash-test", campaign.NodeID, domain.CapMetricActions, 1))
		artifactCountBefore := len(env.artifactRecords())

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.ErrorIs(t, err, ErrCapReached)
		require.Nil(t, result)
		require.Equal(t, 0, oracle.count())
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))
		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Empty(t, reloaded.MinimizedInputArtifactID)
		capEvents := env.eventsByKind("cap_reached", env.engID)
		require.Len(t, capEvents, 1)
		payload := decodeCrashEventPayload(t, capEvents[0])
		require.Equal(t, domain.CapMetricActions, payload["metric"])
	})

	t.Run("time_box_cap_exhausted_returns_err_cap_reached_no_artifact", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100,"time_box_minutes":1}`)
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			return true, crashTestStackA, nil
		}}
		svc.Oracle = oracle
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		require.NoError(t, svc.Caps.Consume(env.ctx, env.engID, "run-crash-test", campaign.NodeID, domain.CapMetricTimeBox, 1))
		artifactCountBefore := len(env.artifactRecords())

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.ErrorIs(t, err, ErrCapReached)
		require.Nil(t, result)
		require.Equal(t, 0, oracle.count())
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))
		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Empty(t, reloaded.MinimizedInputArtifactID)
		capEvents := env.eventsByKind("cap_reached", env.engID)
		require.NotEmpty(t, capEvents)
		var foundTimeBox bool
		for _, ev := range capEvents {
			payload := decodeCrashEventPayload(t, ev)
			if payload["metric"] == domain.CapMetricTimeBox {
				foundTimeBox = true
			}
		}
		require.True(t, foundTimeBox)
	})

	t.Run("deadline_during_oracle_trial_reports_internal_deadline_without_fake_cap", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			return false, "", context.DeadlineExceeded
		}}
		svc.Oracle = oracle
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		artifactCountBefore := len(env.artifactRecords())

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.ErrorIs(t, err, ErrCapReached)
		require.Nil(t, result)
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))
		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Empty(t, reloaded.MinimizedInputArtifactID)
		require.Contains(t, reloaded.TriageJSON, `"reason":"deadline"`)
		require.Empty(t, env.eventsByKind("cap_reached", env.engID), "no time_box cap configured: internal deadline must not fake cap_reached")
		evs := env.eventsByKind("research_crash_triaged", env.engID)
		require.Len(t, evs, 1)
		payload := decodeCrashEventPayload(t, evs[0])
		require.Equal(t, "deadline", payload["reason"])
	})

	t.Run("oracle_error_does_not_leak_secret_or_create_artifact", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			return false, "", errors.New("oracle failed token=ORACLESECRET555")
		}}
		svc.Oracle = oracle
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		artifactCountBefore := len(env.artifactRecords())

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.Error(t, err)
		require.NotNil(t, result)
		require.False(t, result.Reproduced)
		require.Equal(t, "oracle_error", result.Reason)
		require.NotContains(t, err.Error(), "ORACLESECRET555")
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))
		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.NotContains(t, reloaded.TriageJSON, "ORACLESECRET555")
		require.Equal(t, domain.FuzzCrashStatusNew, reloaded.Status)
	})

	t.Run("production_oracle_runs_hardened_network_off_sandbox", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-min-prod", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		campaign := domain.FuzzCampaign{
			ID: "campaign-prod-min", EngagementID: env.engID, NodeID: "node-prod-min",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID,
			Engine: domain.FuzzEngineGoFuzz, Status: domain.FuzzCampaignStatusCompleted,
			BudgetJSON:   `{"fuzz_time_seconds":10,"cpus":1,"memory_bytes":67108864,"max_crashes":10,"max_input_bytes":1048576}`,
			CoverageJSON: "{}", CreatedAt: env.base.now, UpdatedAt: env.base.now,
		}
		require.NoError(t, env.st.CreateFuzzCampaign(env.ctx, campaign))
		seedFuzzRunForCampaign(t, env.st, env.ctx, env.engID, env.base.now, campaign.ID, "run-crash-test", campaign.NodeID)
		var mu sync.Mutex
		var reqs []SandboxRunRequest
		env.runner.runFn = func(ctx context.Context, req SandboxRunRequest) (SandboxRunResult, error) {
			mu.Lock()
			reqs = append(reqs, req)
			mu.Unlock()
			return SandboxRunResult{ExitCode: 1, Stdout: []byte(crashTestStackA), Duration: time.Second}, nil
		}
		svc := &CrashService{
			Store: env.st, Artifacts: env.arts, Redactor: env.redactor,
			Runner: env.runner, Availability: env.avail, Caps: env.caps, Now: env.svc.Now,
		}
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: []byte("MAGIC-INPUT"), RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.NoError(t, err)
		require.NotNil(t, result)
		require.True(t, result.Reproduced)
		require.Equal(t, "builtin", result.Minimizer)
		require.Less(t, result.MinimizedSize, result.OriginalSize)

		mu.Lock()
		gotReqs := append([]SandboxRunRequest(nil), reqs...)
		mu.Unlock()
		require.NotEmpty(t, gotReqs)
		for _, req := range gotReqs {
			require.Equal(t, "fuzz_repro", req.Kind)
			require.Equal(t, "none", req.NetworkMode)
			require.Equal(t, fuzzTestImageRef("fuzz-go"), req.ImageRef)
			require.Contains(t, req.Args, "--repro-input=/src/pwnix-repro-input")
			require.Equal(t, "/src/pwnix-repro-input", req.Env["FUZZ_REPRO_INPUT"])
			require.Equal(t, "1", req.Env["FUZZ_REPRO_MODE"])
			require.Equal(t, crash.ID, req.Labels["research.crash_id"])
			require.Equal(t, campaign.ID, req.Labels["research.campaign_id"])
			require.Equal(t, DefaultBuildPids, req.Limits.PidsLimit)
			foundInput := false
			for _, f := range req.SourceFiles {
				if f.Path == "pwnix-repro-input" {
					foundInput = true
					require.True(t, f.ReadOnly)
				}
			}
			require.True(t, foundInput)
		}
	})

	t.Run("no_smaller_input_does_not_create_artifact", func(t *testing.T) {
		env, svc, campaign := newCrashTestEnv(t, `{"max_actions":100}`)
		originalInput := []byte("EXACT-INPUT")
		oracle := &crashTestOracle{fn: func(ctx context.Context, input []byte, call int) (bool, string, error) {
			if bytes.Equal(input, originalInput) {
				return true, crashTestStackA, nil
			}
			return false, "", nil
		}}
		svc.Oracle = oracle
		crash, created, err := svc.IngestCrash(env.ctx, CrashInput{
			CampaignID: campaign.ID, EngagementID: env.engID,
			Input: originalInput, RawStack: crashTestStackA, FaultType: "heap-buffer-overflow",
		})
		require.NoError(t, err)
		require.True(t, created)
		artifactCountBefore := len(env.artifactRecords())

		result, err := svc.Minimize(env.ctx, crash.ID)
		require.NoError(t, err)
		require.NotNil(t, result)
		require.False(t, result.Reproduced)
		require.Equal(t, "no_smaller_input", result.Reason)
		require.Empty(t, result.MinimizedInputArtifactID)
		require.Equal(t, artifactCountBefore, len(env.artifactRecords()))
		require.LessOrEqual(t, oracle.count(), MaxMinimizeTrials)
		reloaded := findCrashRow(t, env, campaign.ID, crash.ID)
		require.Empty(t, reloaded.MinimizedInputArtifactID)
	})
}

func mustReadArtifact(t *testing.T, env *ingestEnv, artifactID string) []byte {
	t.Helper()
	data, _, err := env.arts.Read(env.ctx, artifactID, MaxCrashInputBytes)
	require.NoError(t, err)
	return data
}

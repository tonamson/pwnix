package research

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func harnessFileContent(draft *HarnessDraft, path string) ([]byte, bool) {
	for _, f := range draft.Files {
		if f.Path == path {
			return append([]byte(nil), f.Content...), true
		}
	}
	return nil, false
}

func cloneHarnessDraft(draft *HarnessDraft) *HarnessDraft {
	clone := *draft
	clone.Files = make([]HarnessFile, len(draft.Files))
	for i, f := range draft.Files {
		clone.Files[i] = HarnessFile{
			Path: f.Path, Content: append([]byte(nil), f.Content...), ReadOnly: f.ReadOnly,
		}
	}
	return &clone
}

func TestHarnessGenerateValidateAndApprovalBinding(t *testing.T) {
	t.Run("generate_go_c_python_js_java_deterministic_and_untrusted", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		goAsset := env.seedFuzzAsset("harness-go", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		cAsset := env.seedFuzzAsset("harness-c", "parser.c", "int Parse(const unsigned char *data, size_t size) {\n    return (int)size;\n}\n")
		pyAsset := env.seedFuzzAsset("harness-py", "parser.py", "def parse(data):\n    return len(data)\n")
		jsAsset := env.seedFuzzAsset("harness-js", "parser.js", "function entry(data) { return data.length; }\n")
		javaAsset := env.seedFuzzAsset("harness-java", "Fixture.java", "public class Fixture {\n    public static void entry(byte[] data) {}\n}\n")

		goDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: goAsset.ID, Entrypoint: "Parse", Engine: "go_fuzz",
		})
		require.NoError(t, err)
		require.Equal(t, "go_fuzz", goDraft.Engine)
		require.Equal(t, "Parse", goDraft.Entrypoint)
		require.NotEmpty(t, goDraft.ArtifactID)
		require.Len(t, goDraft.SHA256, 64)
		require.NoError(t, ValidateHarness(goDraft))
		goFile, ok := harnessFileContent(goDraft, "fuzz_harness.go")
		require.True(t, ok)
		goText := string(goFile)
		require.Contains(t, goText, "func FuzzParse(f *testing.F)")
		require.Contains(t, goText, "func(t *testing.T, data []byte)")
		require.Contains(t, goText, "Parse(data)")
		harnessJSON, ok := harnessFileContent(goDraft, "harness.json")
		require.True(t, ok)
		require.JSONEq(t, goDraft.MetadataJSON, string(harnessJSON))
		require.NotContains(t, goText, "net/http")
		require.NotContains(t, goText, "http://")

		// Deterministic files/metadata/hash; artifact is untrusted and matches SHA.
		goDraft2, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: goAsset.ID, Entrypoint: "Parse", Engine: "go_fuzz",
		})
		require.NoError(t, err)
		require.Equal(t, goDraft.Files, goDraft2.Files)
		require.Equal(t, goDraft.MetadataJSON, goDraft2.MetadataJSON)
		require.Equal(t, goDraft.SHA256, goDraft2.SHA256)
		require.NotEqual(t, goDraft.ArtifactID, goDraft2.ArtifactID)
		bundleData, rec, err := env.arts.Read(env.ctx, goDraft.ArtifactID, 2<<20)
		require.NoError(t, err)
		require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
		require.Equal(t, goDraft.SHA256, rec.SHA256)
		require.Contains(t, string(bundleData), "fuzz_harness.go")

		cDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: cAsset.ID, Entrypoint: "Parse", Engine: "libfuzzer",
		})
		require.NoError(t, err)
		require.NoError(t, ValidateHarness(cDraft))
		cFile, ok := harnessFileContent(cDraft, "fuzz_harness.c")
		require.True(t, ok)
		require.Contains(t, string(cFile), "LLVMFuzzerTestOneInput")
		require.Contains(t, string(cFile), "Parse(data")
		buildFile, ok := harnessFileContent(cDraft, "build.sh")
		require.True(t, ok)
		var buildArgv []string
		require.NoError(t, json.Unmarshal(buildFile, &buildArgv))
		require.NotEmpty(t, buildArgv)
		require.Equal(t, "clang", buildArgv[0])
		require.Contains(t, buildArgv, "-fsanitize=fuzzer,address")

		aflDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: cAsset.ID, Entrypoint: "Parse", Engine: "aflpp",
		})
		require.NoError(t, err)
		require.NoError(t, ValidateHarness(aflDraft))
		aflHarness, _ := harnessFileContent(aflDraft, "fuzz_harness.c")
		require.Contains(t, string(aflHarness), "LLVMFuzzerTestOneInput")
		aflBuild, ok := harnessFileContent(aflDraft, "build.sh")
		require.True(t, ok)
		require.Contains(t, string(aflBuild), "afl-clang-fast")

		pyDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: pyAsset.ID, Entrypoint: "parse", Engine: "atheris",
		})
		require.NoError(t, err)
		require.NoError(t, ValidateHarness(pyDraft))
		pyFile, ok := harnessFileContent(pyDraft, "fuzz_harness.py")
		require.True(t, ok)
		require.Contains(t, string(pyFile), "atheris.Setup")
		require.Contains(t, string(pyFile), "parse(data)")

		jsDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: jsAsset.ID, Entrypoint: "entry", Engine: "jazzer",
		})
		require.NoError(t, err)
		require.NoError(t, ValidateHarness(jsDraft))
		jsFile, ok := harnessFileContent(jsDraft, "fuzz_harness.js")
		require.True(t, ok)
		require.Contains(t, string(jsFile), "@jazzer.js/core")

		javaDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: javaAsset.ID, Entrypoint: "entry", Engine: "jazzer",
		})
		require.NoError(t, err)
		require.NoError(t, ValidateHarness(javaDraft))
		javaFile, ok := harnessFileContent(javaDraft, "FuzzHarness.java")
		require.True(t, ok)
		javaText := string(javaFile)
		require.Contains(t, javaText, "public class FuzzHarness")
		require.Contains(t, javaText, "public static void fuzzerTestOneInput(FuzzedDataProvider data)")
		require.Contains(t, javaText, "Fixture.entry(data.consumeRemainingAsBytes());")
		require.Contains(t, javaDraft.MetadataJSON, `"harness_file":"FuzzHarness.java"`)
		javaJSON, ok := harnessFileContent(javaDraft, "harness.json")
		require.True(t, ok)
		require.Contains(t, string(javaJSON), `"harness_file":"FuzzHarness.java"`)

		instanceAsset := env.seedFuzzAsset("harness-java-instance", "Greeter.java",
			"public class Greeter {\n    public void greet(byte[] data) {}\n}\n")
		instanceDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: instanceAsset.ID, Entrypoint: "greet", Engine: "jazzer",
		})
		require.NoError(t, err)
		require.NoError(t, ValidateHarness(instanceDraft))
		instanceFile, ok := harnessFileContent(instanceDraft, "FuzzHarness.java")
		require.True(t, ok)
		require.Contains(t, string(instanceFile), "new Greeter().greet(data.consumeRemainingAsBytes());")

		// Indexed C source path socket.c must not trip harness metadata token
		// scans while executable code/build files stay scanned.
		socketAsset := env.seedFuzzAsset("harness-socket-c", "socket.c",
			"int Parse(const unsigned char *data, size_t size) {\n    return (int)size;\n}\n")
		socketDraft, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: socketAsset.ID, Entrypoint: "Parse", Engine: "libfuzzer",
		})
		require.NoError(t, err)
		require.NoError(t, ValidateHarness(socketDraft))
		require.Contains(t, socketDraft.MetadataJSON, `"symbol_path":"socket.c"`)
		socketJSON, ok := harnessFileContent(socketDraft, "harness.json")
		require.True(t, ok)
		require.Contains(t, string(socketJSON), `"symbol_path":"socket.c"`)

		// Engine/language mismatches and missing symbols fail closed.
		_, err = env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: goAsset.ID, Entrypoint: "Parse", Engine: "libfuzzer",
		})
		require.Error(t, err)
		_, err = env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: goAsset.ID, Entrypoint: "Missing", Engine: "go_fuzz",
		})
		require.Error(t, err)
		_, err = env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: goAsset.ID, Entrypoint: "Parse;rm -rf", Engine: "go_fuzz",
		})
		require.Error(t, err)
		_, err = env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: goAsset.ID, Entrypoint: "Parse", Engine: "afl",
		})
		require.Error(t, err)
		_, err = env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: javaAsset.ID, Entrypoint: "entry;rm -rf", Engine: "jazzer",
		})
		require.Error(t, err)
		// Cross-engagement source fails scope.
		otherEng := "eng-other"
		require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
			ID: otherEng, Name: "other", Status: domain.EngagementActive,
			Profile: domain.EngagementProfileResearch, Environment: domain.EnvironmentLab,
			ValidFrom: env.base.now.Add(-time.Hour), ValidTo: env.base.now.Add(time.Hour),
			CreatedAt: env.base.now, UpdatedAt: env.base.now,
		}))
		_, err = env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: otherEng, SourceAssetID: goAsset.ID, Entrypoint: "Parse", Engine: "go_fuzz",
		})
		require.Error(t, err)
	})

	t.Run("validate_harness_rejects_suspicious_content_paths_sizes_and_bad_build_argv", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("harness-reject", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		base, err := env.gen.Generate(env.ctx, HarnessRequest{
			EngagementID: env.engID, SourceAssetID: asset.ID, Entrypoint: "Parse", Engine: "go_fuzz",
		})
		require.NoError(t, err)

		forbidden := []string{
			"net/http", "socket", "curl", "wget", `exec.Command("sh"`, "os.system",
			"subprocess", "http://", "https://",
			`import "os/exec"`, `"net"`, "import socket", "import os", "from os",
			`require("child_process")`, `require('child_process')`, "import java.net",
			"ProcessBuilder", "#include <stdlib.h>", "system(", "subprocess.Popen",
			"password=HARNESSSECRET999", "token=ghp_abcdefghijklmnopqrstuvwxyz",
		}
		for i, token := range forbidden {
			draft := cloneHarnessDraft(base)
			draft.Files = append(draft.Files, HarnessFile{
				Path:     "extra.txt",
				Content:  []byte("harmless prefix " + token + " suffix"),
				ReadOnly: true,
			})
			err := ValidateHarness(draft)
			require.Error(t, err, "token %d %q must be rejected", i, token)
		}

		badPaths := []string{
			"../evil.go", "/abs.go", `a\b.go`, "a;b.go", "-flag.go", "@resp.go",
			"a b.go", "./x.go", "a//b.go", ".hidden", "fuzz_harness.go/..",
		}
		for _, p := range badPaths {
			draft := cloneHarnessDraft(base)
			draft.Files = append(draft.Files, HarnessFile{Path: p, Content: []byte("x"), ReadOnly: true})
			require.Error(t, ValidateHarness(draft), "path %q must be rejected", p)
		}

		// Duplicate path, missing files, oversize, too many files.
		dup := cloneHarnessDraft(base)
		dup.Files = append(dup.Files, HarnessFile{Path: "fuzz_harness.go", Content: []byte("x"), ReadOnly: true})
		require.Error(t, ValidateHarness(dup))
		empty := cloneHarnessDraft(base)
		empty.Files = nil
		require.Error(t, ValidateHarness(empty))
		require.Error(t, ValidateHarness(nil))

		oversize := cloneHarnessDraft(base)
		oversize.Files = []HarnessFile{{
			Path:     "fuzz_harness.go",
			Content:  bytes.Repeat([]byte("a"), MaxHarnessTotalBytes+1),
			ReadOnly: true,
		}}
		require.Error(t, ValidateHarness(oversize))

		tooMany := cloneHarnessDraft(base)
		for i := 0; i < MaxHarnessFiles; i++ {
			tooMany.Files = append(tooMany.Files, HarnessFile{
				Path: "extra" + itoa(i) + ".txt", Content: []byte("x"), ReadOnly: true,
			})
		}
		require.Error(t, ValidateHarness(tooMany))

		badMetadata := cloneHarnessDraft(base)
		badMetadata.MetadataJSON = "{not-json"
		require.Error(t, ValidateHarness(badMetadata))
		mismatch := cloneHarnessDraft(base)
		mismatch.MetadataJSON = strings.Replace(mismatch.MetadataJSON, `"engine":"go_fuzz"`, `"engine":"libfuzzer"`, 1)
		require.Error(t, ValidateHarness(mismatch))

		badSymbolPath := cloneHarnessDraft(base)
		badSymbolPath.MetadataJSON = strings.Replace(badSymbolPath.MetadataJSON,
			`"symbol_path":"parser.go"`, `"symbol_path":"../escape.c"`, 1)
		require.Error(t, ValidateHarness(badSymbolPath))

		incompleteMeta := cloneHarnessDraft(base)
		incompleteMeta.MetadataJSON = `{"engine":"go_fuzz","language":"go"}`
		require.Error(t, ValidateHarness(incompleteMeta))

		// With metadata omitted, engine/language pairing is inferred from the
		// harness file extension and mismatches are still rejected.
		goHarness, ok := harnessFileContent(base, "fuzz_harness.go")
		require.True(t, ok)
		noMetaMismatch := cloneHarnessDraft(base)
		noMetaMismatch.MetadataJSON = ""
		noMetaMismatch.Files = []HarnessFile{{
			Path: "fuzz_harness.py",
			Content: []byte("import sys\nimport atheris\n\n\n" +
				"def test_one_input(data):\n    pass\n\n\n" +
				"def main():\n    atheris.Setup(sys.argv, test_one_input)\n    atheris.Fuzz()\n"),
			ReadOnly: true,
		}}
		require.Error(t, ValidateHarness(noMetaMismatch))

		noMetaMatching := cloneHarnessDraft(base)
		noMetaMatching.MetadataJSON = ""
		noMetaMatching.Files = []HarnessFile{{Path: "fuzz_harness.go", Content: goHarness, ReadOnly: true}}
		require.NoError(t, ValidateHarness(noMetaMatching))

		// build.sh is strict JSON argv with no shell binary or metacharacters.
		badBuilds := []string{
			"",
			"not json",
			`{"argv":["cc"]}`,
			`["sh","-c","id"]`,
			`["bash","-c","id"]`,
			`["cc","-o","x;id"]`,
			`["cc","-o","$(id)"]`,
			`["cc","-o","x&id"]`,
			`["cc","http://evil"]`,
			`["cc","password=SECRET123"]`,
			`[]`,
		}
		for _, build := range badBuilds {
			draft := cloneHarnessDraft(base)
			draft.Files = append(draft.Files, HarnessFile{
				Path: "build.sh", Content: []byte(build), ReadOnly: true,
			})
			require.Error(t, ValidateHarness(draft), "build.sh %q must be rejected", build)
		}
		validBuild := cloneHarnessDraft(base)
		validBuild.Files = append(validBuild.Files, HarnessFile{
			Path: "build.sh", Content: []byte(`["clang","-O1","-o","/work/fuzz","fuzz_harness.go"]`), ReadOnly: true,
		})
		require.NoError(t, ValidateHarness(validBuild))
	})

	t.Run("strict_harness_and_campaign_request_json", func(t *testing.T) {
		validHarness := `{"engagement_id":"eng-1","source_asset_id":"src-1","entrypoint":"Parse","engine":"go_fuzz"}`
		req, err := ParseHarnessRequestJSON([]byte(validHarness))
		require.NoError(t, err)
		require.Equal(t, "Parse", req.Entrypoint)
		require.Equal(t, "go_fuzz", req.Engine)

		for _, bad := range []string{
			"", "{", "[]", "null",
			`{"engagement_id":"eng-1","source_asset_id":"src-1","entrypoint":"Parse","engine":"go_fuzz","extra":1}`,
			`{"engagement_id":"eng-1","source_asset_id":"src-1","entrypoint":"Parse"}`,
			`{"engagement_id":"eng-1","source_asset_id":"src-1","entrypoint":"parse;id","engine":"go_fuzz"}`,
			`{"engagement_id":"eng-1","source_asset_id":"src-1","entrypoint":"Parse","engine":"nope"}`,
			validHarness + `{"trailing":true}`,
			strings.Repeat(" ", 70<<10) + validHarness,
		} {
			_, err := ParseHarnessRequestJSON([]byte(bad))
			require.Error(t, err, "malformed harness request %q", bad)
		}

		validCampaign := `{"engagement_id":"eng-1","run_id":"run-1","node_id":"node-1","target_source_id":"src-1","harness_artifact_id":"art-1","engine":"go_fuzz","budget":{"fuzz_time_seconds":30,"cpus":2,"memory_bytes":134217728,"max_crashes":5,"max_input_bytes":4096},"approval_id":"","approval_hash":"","corpus_artifact_id":""}`
		creq, err := ParseCampaignRequestJSON([]byte(validCampaign))
		require.NoError(t, err)
		require.Equal(t, "go_fuzz", creq.Engine)
		require.Equal(t, 30, creq.Budget.FuzzTimeSeconds)
		require.Equal(t, 2, creq.Budget.CPUS)
		for _, bad := range []string{
			"", "{", "[]",
			`{"engagement_id":"eng-1","unknown":true}`,
			validCampaign + `{"extra":1}`,
			strings.Replace(validCampaign, `"cpus":2`, `"cpus":"two"`, 1),
		} {
			_, err := ParseCampaignRequestJSON([]byte(bad))
			require.Error(t, err, "malformed campaign request %q", bad)
		}
	})

	t.Run("budget_defaults_and_clamps", func(t *testing.T) {
		require.Equal(t, Budget{
			FuzzTimeSeconds: DefaultFuzzBudgetSeconds, CPUS: DefaultFuzzCPUs,
			MemoryBytes: DefaultFuzzMemoryBytes, MaxCrashes: DefaultFuzzMaxCrashes,
			MaxInputBytes: DefaultMaxInputBytes,
		}, DefaultBudget())
		require.Equal(t, DefaultBudget(), ClampBudget(Budget{}))
		require.Equal(t, Budget{FuzzTimeSeconds: MaxFuzzBudgetSeconds, CPUS: 4, MemoryBytes: 2 << 30, MaxCrashes: MaxFuzzMaxCrashes, MaxInputBytes: DefaultMaxInputBytes},
			ClampBudget(Budget{FuzzTimeSeconds: 99999, CPUS: 99, MemoryBytes: 1 << 40, MaxCrashes: 999, MaxInputBytes: 1 << 40}))
		require.Equal(t, Budget{FuzzTimeSeconds: 1, CPUS: 1, MemoryBytes: 64 << 20, MaxCrashes: DefaultFuzzMaxCrashes, MaxInputBytes: 1},
			ClampBudget(Budget{FuzzTimeSeconds: 1, CPUS: -4, MemoryBytes: 1, MaxCrashes: -2, MaxInputBytes: 1}))

		env := newFuzzTestEnv(t)
		env.svc.MaxBudgetSeconds = 7200
		require.Equal(t, MaxFuzzBudgetSeconds, env.svc.clampBudget(Budget{FuzzTimeSeconds: 99999}).FuzzTimeSeconds)
		env.svc.MaxBudgetSeconds = 120
		require.Equal(t, 120, env.svc.clampBudget(Budget{FuzzTimeSeconds: 99999}).FuzzTimeSeconds)
	})

	t.Run("start_campaign_approval_binding_tamper_replay_and_unavailable", func(t *testing.T) {
		env := newFuzzTestEnv(t)
		asset := env.seedFuzzAsset("fuzz-binding", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		otherHarness := env.generateHarness(asset.ID, "Parse", "go_fuzz")
		require.NotEqual(t, harness.ArtifactID, otherHarness.ArtifactID)
		otherAsset := env.seedFuzzAsset("fuzz-binding-other", "parser2.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		otherAssetHarness := env.generateHarness(otherAsset.ID, "Parse", "go_fuzz")
		baseReq := CampaignRequest{
			EngagementID: env.engID, RunID: "run-binding", NodeID: "node-binding",
			TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID, Engine: "go_fuzz",
			Budget: Budget{FuzzTimeSeconds: 30},
		}
		campaign, err := env.svc.StartCampaign(env.ctx, baseReq)
		require.Nil(t, campaign)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.NotEmpty(t, step.ApprovalID)
		require.NotEmpty(t, step.ApprovalHash)
		require.Equal(t, []string{"fuzz_run"}, step.RequiredClasses)
		require.Equal(t, 1, env.countRows("approvals"))
		require.Equal(t, 0, env.countRows("fuzz_campaigns"))
		require.Zero(t, env.actionsUsed("run-binding"))
		require.Empty(t, env.runner.requests())
		require.Len(t, env.runner.probes(), 1)

		// Partial credentials and wrong hash fail without consuming.
		_, err = env.svc.StartCampaign(env.ctx, withApproval(baseReq, step.ApprovalID, ""))
		require.ErrorIs(t, err, store.ErrApprovalInvalid)
		_, err = env.svc.StartCampaign(env.ctx, withApproval(baseReq, "", step.ApprovalHash))
		require.ErrorIs(t, err, store.ErrApprovalInvalid)
		_, err = env.svc.StartCampaign(env.ctx, withApproval(baseReq, step.ApprovalID, strings.Repeat("0", 64)))
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		pending, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.True(t, pending.ConsumedAt.IsZero())
		require.Equal(t, 0, env.countRows("fuzz_campaigns"))

		// Approval must be approved before consumption.
		_, err = env.svc.StartCampaign(env.ctx, withApproval(baseReq, step.ApprovalID, step.ApprovalHash))
		require.ErrorIs(t, err, store.ErrApprovalInvalid)
		_, err = env.approvalSvc.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)

		// Tampered budget, harness artifact, or target source all fail the
		// canonical binding and preserve the approval for the exact request.
		tamperedBudget := baseReq
		tamperedBudget.Budget = Budget{FuzzTimeSeconds: 60}
		_, err = env.svc.StartCampaign(env.ctx, withApproval(tamperedBudget, step.ApprovalID, step.ApprovalHash))
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		tamperedHarness := baseReq
		tamperedHarness.HarnessArtifactID = otherHarness.ArtifactID
		_, err = env.svc.StartCampaign(env.ctx, withApproval(tamperedHarness, step.ApprovalID, step.ApprovalHash))
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		tamperedSource := baseReq
		tamperedSource.TargetSourceID = otherAsset.ID
		tamperedSource.HarnessArtifactID = otherAssetHarness.ArtifactID
		_, err = env.svc.StartCampaign(env.ctx, withApproval(tamperedSource, step.ApprovalID, step.ApprovalHash))
		require.ErrorIs(t, err, store.ErrApprovalHashMismatch)
		still, err := env.st.GetApproval(env.ctx, step.ApprovalID)
		require.NoError(t, err)
		require.True(t, still.ConsumedAt.IsZero())
		require.Equal(t, 0, env.countRows("fuzz_campaigns"))

		approvedReq := withApproval(baseReq, step.ApprovalID, step.ApprovalHash)
		started, err := env.svc.StartCampaign(env.ctx, approvedReq)
		require.NoError(t, err)
		require.Equal(t, domain.FuzzCampaignStatusQueued, started.Status)
		require.Equal(t, "fuzz_campaign:"+started.ID, func() string {
			a, getErr := env.st.GetApproval(env.ctx, step.ApprovalID)
			require.NoError(t, getErr)
			return a.ConsumedRef
		}())
		require.Equal(t, 1, env.countRows("fuzz_campaigns"))
		require.Equal(t, 1, env.actionsUsed("run-binding"))
		require.Empty(t, env.runner.requests())

		// Replaying the consumed approval creates no second campaign.
		replay, err := env.svc.StartCampaign(env.ctx, approvedReq)
		require.Nil(t, replay)
		require.ErrorIs(t, err, store.ErrApprovalConsumed)
		require.Equal(t, 1, env.countRows("fuzz_campaigns"))
		require.Equal(t, 1, env.actionsUsed("run-binding"))

		// Missing harness artifact fails without consuming/creating anything.
		envMissing := newFuzzTestEnv(t)
		assetM := envMissing.seedFuzzAsset("fuzz-missing-harness", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		_, err = envMissing.svc.StartCampaign(envMissing.ctx, CampaignRequest{
			EngagementID: envMissing.engID, RunID: "run-missing-harness", NodeID: "node-missing-harness",
			TargetSourceID: assetM.ID, HarnessArtifactID: "missing-harness", Engine: "go_fuzz",
		})
		require.Error(t, err)
		require.Equal(t, 0, envMissing.countRows("fuzz_campaigns"))
		require.Equal(t, 0, envMissing.countRows("approvals"))

		// Unsupported engine fails validation before approval/caps.
		_, err = envMissing.svc.StartCampaign(envMissing.ctx, CampaignRequest{
			EngagementID: envMissing.engID, RunID: "run-bad-engine", NodeID: "node-bad-engine",
			TargetSourceID: assetM.ID, HarnessArtifactID: "missing-harness", Engine: "afl",
		})
		require.Error(t, err)
		require.Equal(t, 0, envMissing.countRows("fuzz_campaigns"))

		// Disabled service returns explicit unavailable + event and no side effects.
		envDisabled := newFuzzTestEnv(t)
		assetD := envDisabled.seedFuzzAsset("fuzz-harness-disabled", "parser.go", "package fixture\n\nfunc Parse(data []byte) int { return len(data) }\n")
		harnessD := envDisabled.generateHarness(assetD.ID, "Parse", "go_fuzz")
		envDisabled.svc.Enabled = false
		disabled, err := envDisabled.svc.StartCampaign(envDisabled.ctx, CampaignRequest{
			EngagementID: envDisabled.engID, RunID: "run-harness-disabled", NodeID: "node-harness-disabled",
			TargetSourceID: assetD.ID, HarnessArtifactID: harnessD.ArtifactID, Engine: "go_fuzz",
		})
		require.Nil(t, disabled)
		require.ErrorIs(t, err, ErrToolUnavailable)
		require.Equal(t, 0, envDisabled.countRows("fuzz_campaigns"))
		require.Equal(t, 0, envDisabled.countRows("approvals"))
		require.Empty(t, envDisabled.runner.requests())
		require.Len(t, envDisabled.events("research_tool_unavailable"), 1)
	})
}

func withApproval(req CampaignRequest, id, hash string) CampaignRequest {
	req.ApprovalID = id
	req.ApprovalHash = hash
	return req
}

func TestHarnessGenerateJavaCompileGated(t *testing.T) {
	javac, err := exec.LookPath("javac")
	if err != nil {
		t.Skip("javac is not available in this container: gated Java harness compile check skipped")
	}
	// macOS ships a /usr/bin/javac stub that exits 1 with "Unable to locate a
	// Java Runtime" when no JDK is installed, so LookPath alone is not proof
	// that javac can run. Probe it and skip when the toolchain is absent.
	if out, verr := exec.Command(javac, "-version").CombinedOutput(); verr != nil {
		t.Skipf("javac is present but not runnable (%v: %s): gated Java harness compile check skipped",
			verr, strings.TrimSpace(string(out)))
	}
	env := newFuzzTestEnv(t)
	fixture := "public class Fixture {\n    public static void entry(byte[] data) {}\n}\n"
	asset := env.seedFuzzAsset("harness-java-compile", "Fixture.java", fixture)
	draft := env.generateHarness(asset.ID, "entry", "jazzer")
	harnessFile, ok := harnessFileContent(draft, "FuzzHarness.java")
	require.True(t, ok)
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "Fixture.java")
	harnessPath := filepath.Join(dir, "FuzzHarness.java")
	stubDir := filepath.Join(dir, "com", "code_intelligence", "jazzer", "api")
	require.NoError(t, os.MkdirAll(stubDir, 0o700))
	stubPath := filepath.Join(stubDir, "FuzzedDataProvider.java")
	require.NoError(t, os.WriteFile(fixturePath, []byte(fixture), 0o600))
	require.NoError(t, os.WriteFile(harnessPath, harnessFile, 0o600))
	require.NoError(t, os.WriteFile(stubPath, []byte(
		"package com.code_intelligence.jazzer.api;\n"+
			"public class FuzzedDataProvider {\n"+
			"    public byte[] consumeRemainingAsBytes() { return new byte[0]; }\n"+
			"}\n"), 0o600))
	out, compileErr := exec.Command(javac, "-d", dir, fixturePath, harnessPath, stubPath).CombinedOutput()
	require.NoError(t, compileErr, string(out))
	_, statErr := os.Stat(filepath.Join(dir, "FuzzHarness.class"))
	require.NoError(t, statErr)
}

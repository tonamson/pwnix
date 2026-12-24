package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/evidence"
	"pwnix/internal/vault"
)

// TestBuildOptionsIncludeTargetEvidenceRequiresEngagement verifies the ATEC
// export flag is refused without an engagement scope, so raw target proof is
// never exported across unrelated engagements.
func TestBuildOptionsIncludeTargetEvidenceRequiresEngagement(t *testing.T) {
	getenv := func(string) string { return "" }
	_, err := buildOptions(getenv, flagInput{
		Out: "ds", Format: "sft", Split: splitAll, SchemaVersion: schemaVersionV1,
		IncludeTargetEvidence: true, Engagement: "",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "engagement")
}

// TestExportCleanPreservesExemptedTargetEvidence verifies that, on the
// authorized ATEC export path, exact target proof survives redaction while
// operator secrets are still redacted and counted for the manifest.
func TestExportCleanPreservesExemptedTargetEvidence(t *testing.T) {
	redactor := vault.NewRedactor()
	redactor.AddSecret("OPSECRET-TOKEN-XYZ")
	exemptor := evidence.NewExemptor(redactor)
	require.NoError(t, exemptor.AddScoped("eng-1", "ev-1", []byte("TARGET-PROOF-SENTINEL")))

	eng := &exportEngine{redactor: redactor, exemptor: exemptor, engagementID: "eng-1"}
	out, err := eng.clean("proof=TARGET-PROOF-SENTINEL secret=OPSECRET-TOKEN-XYZ")
	require.NoError(t, err)
	require.Contains(t, out, "TARGET-PROOF-SENTINEL")
	require.NotContains(t, out, "OPSECRET-TOKEN-XYZ")
	require.GreaterOrEqual(t, eng.operatorRedactions, 1)
}

// TestExportCleanWithoutExemptorRedactsEverything confirms the default path
// (no -include-target-evidence) redacts secrets via SanitizeForCapture and
// never preserves raw proof.
func TestExportCleanWithoutExemptorRedactsEverything(t *testing.T) {
	redactor := vault.NewRedactor()
	redactor.AddSecret("OPSECRET-TOKEN-XYZ")
	eng := &exportEngine{redactor: redactor}
	out, err := eng.clean("secret=OPSECRET-TOKEN-XYZ")
	require.NoError(t, err)
	require.NotContains(t, out, "OPSECRET-TOKEN-XYZ")
	require.Contains(t, out, vault.RedactionMarker)
	require.Zero(t, eng.operatorRedactions)
}

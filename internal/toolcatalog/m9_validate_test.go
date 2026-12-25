package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
)

func validM9Manifest() Manifest {
	return Manifest{
		Name:               "exfil_send",
		Description:        "M9 exfil sender manifest fixture",
		Pack:               policy.PackExfiltration,
		Class:              string(policy.ClassExfiltration),
		Image:              "pwnix-tools-exfil:local",
		Binary:             "/usr/local/bin/rt-exfil",
		ArgvPrefix:         []string{"/usr/local/bin/rt-exfil"},
		InputSchema:        json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"staged_artifact_id":{"type":"string"},"destination_id":{"type":"string"},"action":{"type":"string","enum":["http","dns","smb"]}},"required":["staged_artifact_id","destination_id","action"]}`),
		Risk:               "high",
		NetworkMode:        "proxy",
		OutputParser:       "exfil-json",
		AllowedRoles:       []string{"exploit"},
		TimeoutMaxS:        60,
		MaxOutputBytes:     65536,
		RequiresApproval:   true,
		Version:            "1",
		License:            "Apache-2.0",
		LicenseNote:        "internal M9 exfil wrapper",
		ApprovalClass:      policy.ApprovalClassExfiltration,
		ActionClasses:      map[string]string{"http": "exfiltration", "dns": "exfiltration", "smb": "exfiltration"},
		SandboxLimits:      &SandboxLimits{MemoryBytes: 128 << 20, NanoCPUs: 0.25, PidsLimit: 64},
		AttackTechniqueIDs: []string{"T1048", "T1567", "T1030"},
	}
}

func TestM9ValidateCollection(t *testing.T) {
	// M9 packs are new packs (strict metadata required).
	for _, pack := range []string{
		policy.PackCollection, policy.PackExfiltration, policy.PackDefenseImpairment,
		policy.PackAttackValidation, policy.PackImpact, policy.PackInitialAccess, policy.PackAPTCampaign,
	} {
		require.True(t, isNewPack(pack), pack)
	}
	// M9 classes are accepted by strict schema validation.
	for _, class := range []string{"collection", "exfiltration", "defense_impairment", "impact", "initial_access"} {
		require.True(t, validClasses[class], class)
	}
	// No M9 lab profile is added; the M6 lab profile set is unchanged.
	for _, profile := range []string{"lab-impact", "lab-collection", "lab-exfil"} {
		require.False(t, validLabProfiles[profile], profile)
	}
	require.Len(t, validLabProfiles, 4)

	m := validM9Manifest()
	require.NoError(t, Validate(m))

	missingLicense := m
	missingLicense.License = ""
	require.ErrorContains(t, Validate(missingLicense), "license is required")

	missingNote := m
	missingNote.LicenseNote = ""
	require.ErrorContains(t, Validate(missingNote), "license_note is required")

	missingApproval := m
	missingApproval.ApprovalClass = ""
	require.ErrorContains(t, Validate(missingApproval), "approval_class")

	unknownClass := m
	unknownClass.Class = "bogusclass"
	err := Validate(unknownClass)
	require.Error(t, err)
	require.Contains(t, err.Error(), "class must be one of")
	require.Contains(t, err.Error(), "bogusclass")

	unknownPack := validM9Manifest()
	unknownPack.Pack = "bogus-pack"
	err = Validate(unknownPack)
	require.Error(t, err)
	require.Contains(t, err.Error(), "pack must be a known policy pack")
	require.Contains(t, err.Error(), "bogus-pack")

	labProfile := m
	labProfile.LabProfile = "lab-impact"
	err = Validate(labProfile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "lab_profile must be empty or one of")
	require.Contains(t, err.Error(), "lab-impact")

	// All M9 classes pass schema validation on a valid manifest shape.
	for _, class := range []string{"collection", "exfiltration", "defense_impairment", "impact", "initial_access"} {
		c := validM9Manifest()
		c.Class = class
		require.NoError(t, Validate(c), class)
	}
	_ = strings.Contains
}

package toolcatalog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/cloudtools"
	"rtresearch/internal/sandbox"
)

func m7CloudManifestNames() []string {
	return []string{"prowler_scan", "scoutsuite_scan", "pacu_action", "stratus_run", "cloud_enum_scan"}
}

func m7CloudBuildContext() ArgBuildContext {
	return ArgBuildContext{
		CloudProvider:          "aws",
		CloudProviderAccountID: "123456789012",
		CloudAccountID:         "acct_abc123",
		Region:                 "us-east-1",
		Endpoint:               "https://cloud.example.test",
		CredentialRef:          "cred_abc123",
	}
}

func m7CloudSchemaTop(t *testing.T, m Manifest) map[string]any {
	t.Helper()
	value, err := decodeJSONValue(m.InputSchema)
	require.NoError(t, err)
	top, ok := value.(map[string]any)
	require.True(t, ok)
	return top
}

func m7CloudSchemaProperties(t *testing.T, m Manifest) map[string]any {
	t.Helper()
	top := m7CloudSchemaTop(t, m)
	props, ok := top["properties"].(map[string]any)
	require.True(t, ok)
	return props
}

func m7CloudRequiredSet(t *testing.T, m Manifest) map[string]bool {
	t.Helper()
	top := m7CloudSchemaTop(t, m)
	raw, ok := top["required"].([]any)
	require.True(t, ok)
	out := map[string]bool{}
	for _, item := range raw {
		s, ok := item.(string)
		require.True(t, ok)
		out[s] = true
	}
	return out
}

func TestM7CloudManifestsPresentFieldsAndLicenses(t *testing.T) {
	type wantFields struct {
		class       string
		risk        string
		network     string
		image       string
		binary      string
		parser      string
		roles       []string
		license     string
		licenseNote string
		usesCreds   bool
		approval    string
		labProfile  string
		labOnly     bool
	}
	cases := map[string]wantFields{
		"prowler_scan": {
			class: "cloud", risk: "medium", network: "cloud",
			image: "rt-cloud-tools:local", binary: "/usr/local/bin/rt-prowler",
			parser: "prowler-json", roles: []string{"recon", "analyst", "exploit", "verifier"},
			license: "Apache-2.0", licenseNote: "Prowler upstream prowler-cloud/prowler LICENSE (Apache-2.0); pinned release version recorded in image labels",
			usesCreds: true, approval: "cloud_read",
		},
		"scoutsuite_scan": {
			class: "cloud", risk: "medium", network: "cloud",
			image: "rt-cloud-scoutsuite:local", binary: "/usr/local/bin/rt-cloud-scoutsuite",
			parser: "scoutsuite-json", roles: []string{"recon", "analyst", "exploit", "verifier"},
			license: "GPL-2.0-only", licenseNote: "ScoutSuite upstream nccgroup/ScoutSuite LICENSE (GPL-2.0); internal-only, not redistributed; separate optional image; manifest present only when image pin/build verified, else omitted and documented skip",
			usesCreds: true, approval: "cloud_read",
		},
		"pacu_action": {
			class: "cloud", risk: "medium", network: "cloud_lab",
			image: "rt-cloud-tools:local", binary: "/usr/local/bin/rt-pacu",
			parser: "pacu-json", roles: []string{"exploit"},
			license: "BSD-3-Clause", licenseNote: "Pacu upstream RhinoSecurityLabs/pacu LICENSE (BSD-3-Clause); pinned release version recorded in image labels",
			usesCreds: true, approval: "cloud_read", labProfile: "lab-cloud", labOnly: true,
		},
		"stratus_run": {
			class: "cloud", risk: "high", network: "cloud_lab",
			image: "rt-cloud-tools:local", binary: "/usr/local/bin/rt-stratus",
			parser: "stratus-json", roles: []string{"exploit"},
			license: "Apache-2.0", licenseNote: "Stratus Red Team upstream DataDog/stratus-red-team LICENSE (Apache-2.0); pinned release version recorded in image labels",
			usesCreds: true, approval: "cloud_write", labProfile: "lab-cloud", labOnly: true,
		},
		"cloud_enum_scan": {
			class: "cloud_osint", risk: "medium", network: "research",
			image: "rt-cloud-tools:local", binary: "/usr/local/bin/rt-cloud-enum",
			parser: "cloud-enum-json", roles: []string{"recon", "analyst"},
			license: "MIT", licenseNote: "cloud_enum upstream initstring/cloud_enum LICENSE (MIT); pinned release version recorded in image labels",
			usesCreds: false, approval: "cloud_read",
		},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			m, ok := Get(name)
			require.True(t, ok, "cloud manifest %s must be embedded", name)
			require.NoError(t, Validate(m))
			require.Equal(t, "cloud", m.Pack)
			require.Equal(t, want.class, m.Class)
			require.Equal(t, want.risk, m.Risk)
			require.Equal(t, want.network, m.NetworkMode)
			require.Equal(t, want.image, m.Image)
			require.Equal(t, want.binary, m.Binary)
			require.Equal(t, []string{want.binary}, m.ArgvPrefix)
			require.Equal(t, want.parser, m.OutputParser)
			require.Equal(t, want.roles, m.AllowedRoles)
			require.Equal(t, want.license, m.License)
			require.Equal(t, want.licenseNote, m.LicenseNote)
			require.Equal(t, want.usesCreds, m.UsesCredentials)
			require.Equal(t, want.approval, m.ApprovalClass)
			require.True(t, m.RequiresApproval)
			require.Positive(t, m.TimeoutMaxS)
			require.Positive(t, m.MaxOutputBytes)
			require.Equal(t, "1", m.Version)
			require.Equal(t, want.labProfile, m.LabProfile)
			require.Equal(t, want.labOnly, m.LabOnly)
			require.NotNil(t, m.SandboxLimits)
			limits, err := EffectiveSandboxLimits(m)
			require.NoError(t, err)
			require.Equal(t, SandboxLimits{MemoryBytes: 512 << 20, NanoCPUs: 0.5, PidsLimit: 256}, limits)
			if name != "cloud_enum_scan" {
				top := m7CloudSchemaTop(t, m)
				require.Equal(t, false, top["additionalProperties"])
				req := m7CloudRequiredSet(t, m)
				require.True(t, req["cloud_account_id"])
				require.True(t, req["credential_ref"])
			}
		})
	}
}

func TestM7CloudScoutsuiteSeparateImageVerified(t *testing.T) {
	prowler, ok := Get("prowler_scan")
	require.True(t, ok)
	scout, ok := Get("scoutsuite_scan")
	require.True(t, ok)
	require.NotEqual(t, prowler.Image, scout.Image)
	require.Equal(t, "rt-cloud-scoutsuite:local", scout.Image)
	require.Equal(t, "GPL-2.0-only", scout.License)

	// The manifest must stay present only while the separate optional image is
	// actually pinned/registered by Task 5; fail closed if registry lookup is
	// absent or the image is listed as skipped.
	spec, found := sandbox.LookupToolImage(scout.Image)
	require.True(t, found, "rt-cloud-scoutsuite:local must be registered in the pinned lazy image registry")
	require.Equal(t, "rt-cloud-scoutsuite:local", spec.ImageRef)
	require.NotEmpty(t, spec.BaseImageRef)
	_, skipped := sandbox.CloudToolSkipForImage(scout.Image)
	require.False(t, skipped, "ScoutSuite manifest must be omitted if image is skipped")

	toolsSpec, found := sandbox.LookupToolImage("rt-cloud-tools:local")
	require.True(t, found, "rt-cloud-tools:local must be registered")
	require.Equal(t, "rt-cloud-tools:local", toolsSpec.ImageRef)
}

func TestM7CloudSchemaStrictAndCatalogBinding(t *testing.T) {
	prowler, _ := Get("prowler_scan")
	top := m7CloudSchemaTop(t, prowler)
	require.Equal(t, false, top["additionalProperties"])
	props := m7CloudSchemaProperties(t, prowler)
	require.ElementsMatch(t, []string{"cloud_account_id", "credential_ref", "services", "checks", "severity", "region", "timeout_s"}, mapKeys(props))

	servicesProp := props["services"].(map[string]any)
	svcMax, err := JSONIntValue(servicesProp["maxItems"])
	require.NoError(t, err)
	require.Equal(t, cloudtools.ProwlerMaxServices, svcMax)
	require.Equal(t, true, servicesProp["uniqueItems"])
	items := servicesProp["items"].(map[string]any)
	var serviceEnum []string
	for _, raw := range items["enum"].([]any) {
		serviceEnum = append(serviceEnum, raw.(string))
	}
	require.Equal(t, cloudtools.ProwlerServices(), serviceEnum)
	require.Len(t, serviceEnum, 30)

	checksProp := props["checks"].(map[string]any)
	chkMax, err := JSONIntValue(checksProp["maxItems"])
	require.NoError(t, err)
	require.Equal(t, cloudtools.ProwlerMaxChecks, chkMax)
	require.Equal(t, true, checksProp["uniqueItems"])
	checkItems := checksProp["items"].(map[string]any)
	require.Equal(t, cloudtools.ProwlerCheckPattern, checkItems["pattern"])

	severityProp := props["severity"].(map[string]any)
	var severities []string
	for _, raw := range severityProp["enum"].([]any) {
		severities = append(severities, raw.(string))
	}
	require.Equal(t, cloudtools.ProwlerSeverities(), severities)

	for _, name := range []string{"prowler_scan", "scoutsuite_scan", "pacu_action", "stratus_run"} {
		m, ok := Get(name)
		require.True(t, ok)
		regionProp, ok := m7CloudSchemaProperties(t, m)["region"].(map[string]any)
		require.True(t, ok, name)
		require.Equal(t, cloudtools.RegionPattern, regionProp["pattern"], name)
		timeoutProp := m7CloudSchemaProperties(t, m)["timeout_s"].(map[string]any)
		timeoutMax, err := JSONIntValue(timeoutProp["maximum"])
		require.NoError(t, err, name)
		require.Equal(t, m.TimeoutMaxS, timeoutMax, name)
	}

	// Pacu action enum and action_policy cover exactly the curated catalog.
	pacu, _ := Get("pacu_action")
	pacuProps := m7CloudSchemaProperties(t, pacu)
	actionProp := pacuProps["action"].(map[string]any)
	var actionEnum []string
	for _, raw := range actionProp["enum"].([]any) {
		actionEnum = append(actionEnum, raw.(string))
	}
	require.Equal(t, cloudtools.PacuActionNames(), actionEnum)
	require.Equal(t, len(cloudtools.PacuReadActions())+len(cloudtools.PacuMutatingActions()), len(actionEnum))
	require.Len(t, pacu.ActionPolicy, len(cloudtools.PacuMutatingActions()))
	for _, action := range cloudtools.PacuMutatingActions() {
		policy, ok := pacu.ActionPolicy[action]
		require.True(t, ok, action)
		require.Equal(t, "cloud_write", policy.ApprovalClass, action)
		require.Equal(t, "high", policy.Risk, action)
	}
	for _, action := range cloudtools.PacuReadActions() {
		_, overridden := pacu.ActionPolicy[action]
		require.False(t, overridden, action)
		require.False(t, cloudtools.IsPacuMutating(action), action)
	}
	require.True(t, m7CloudRequiredSet(t, pacu)["action"])

	// Stratus technique enum equals the curated provider-mapped catalog.
	stratus, _ := Get("stratus_run")
	stratusProps := m7CloudSchemaProperties(t, stratus)
	techniqueProp := stratusProps["technique_id"].(map[string]any)
	var techniqueEnum []string
	for _, raw := range techniqueProp["enum"].([]any) {
		techniqueEnum = append(techniqueEnum, raw.(string))
	}
	require.Equal(t, cloudtools.StratusTechniqueIDs(), techniqueEnum)
	require.True(t, m7CloudRequiredSet(t, stratus)["technique_id"])
	for _, id := range techniqueEnum {
		provider, ok := cloudtools.StratusProviderForTechnique(id)
		require.True(t, ok, id)
		require.NoError(t, cloudtools.ValidateStratusTechniqueProvider(id, provider))
	}

	// cloud_enum schema is credential-free and its research_hosts exactly
	// matches the declared cloud storage allowlist.
	enum, _ := Get("cloud_enum_scan")
	require.Equal(t, false, m7CloudSchemaTop(t, enum)["additionalProperties"])
	enumProps := m7CloudSchemaProperties(t, enum)
	require.ElementsMatch(t, []string{"keyword", "timeout_s"}, mapKeys(enumProps))
	keywordProp := enumProps["keyword"].(map[string]any)
	require.Equal(t, "^[a-z0-9][a-z0-9-]{1,62}$", keywordProp["pattern"])
	require.Equal(t, map[string]bool{"keyword": true}, m7CloudRequiredSet(t, enum))
	require.False(t, enum.UsesCredentials)
	require.Equal(t, cloudtools.ResearchCloudStorageHosts(), enum.ResearchHosts)
	require.Len(t, enum.ResearchHosts, 10)
	for _, host := range enum.ResearchHosts {
		if strings.HasPrefix(host, "*.") {
			require.True(t, cloudtools.MatchResearchCloudStorageHost("bucket."+strings.TrimPrefix(host, "*.")), host)
		} else {
			require.True(t, cloudtools.MatchResearchCloudStorageHost(host), host)
		}
	}
	require.False(t, cloudtools.MatchResearchCloudStorageHost("evil.example.com"))
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestM7CloudActionPolicyResolution(t *testing.T) {
	prowler, _ := Get("prowler_scan")
	pol, err := ActionPolicyForManifest(prowler, map[string]any{"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123"})
	require.NoError(t, err)
	require.Equal(t, "cloud_read", pol.ApprovalClass)
	require.Equal(t, "medium", pol.Risk)
	require.Equal(t, "cloud", pol.NetworkMode)
	require.Equal(t, "rt-cloud-tools:local", pol.ImageRef)
	require.True(t, pol.RequiresApproval)
	require.False(t, pol.LabOnly)
	require.Empty(t, pol.LabProfile)

	scout, _ := Get("scoutsuite_scan")
	pol, err = ActionPolicyForManifest(scout, map[string]any{"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123"})
	require.NoError(t, err)
	require.Equal(t, "cloud_read", pol.ApprovalClass)
	require.Equal(t, "medium", pol.Risk)
	require.Equal(t, "cloud", pol.NetworkMode)
	require.Equal(t, "rt-cloud-scoutsuite:local", pol.ImageRef)
	require.True(t, pol.RequiresApproval)

	pacu, _ := Get("pacu_action")
	for _, action := range cloudtools.PacuActionNames() {
		got, err := ActionPolicyForManifest(pacu, map[string]any{
			"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123", "action": action,
		})
		require.NoError(t, err, action)
		require.Equal(t, action, got.ActionKey)
		require.Equal(t, "cloud", got.Class)
		require.Equal(t, "lab-cloud", got.LabProfile, action)
		require.True(t, got.LabOnly, action)
		require.Equal(t, "cloud_lab", got.NetworkMode, action)
		require.Equal(t, "rt-cloud-tools:local", got.ImageRef, action)
		require.True(t, got.RequiresApproval, action)
		if cloudtools.IsPacuMutating(action) {
			require.Equal(t, "cloud_write", got.ApprovalClass, action)
			require.Equal(t, "high", got.Risk, action)
		} else {
			require.Equal(t, "cloud_read", got.ApprovalClass, action)
			require.Equal(t, "medium", got.Risk, action)
		}
	}

	stratus, _ := Get("stratus_run")
	for _, id := range cloudtools.StratusTechniqueIDs() {
		got, err := ActionPolicyForManifest(stratus, map[string]any{
			"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123", "technique_id": id,
		})
		require.NoError(t, err, id)
		require.Equal(t, "_default", got.ActionKey)
		require.Equal(t, "cloud_write", got.ApprovalClass)
		require.Equal(t, "high", got.Risk)
		require.Equal(t, "lab-cloud", got.LabProfile)
		require.True(t, got.LabOnly)
		require.Equal(t, "cloud_lab", got.NetworkMode)
		require.True(t, got.RequiresApproval)
	}

	enum, _ := Get("cloud_enum_scan")
	pol, err = ActionPolicyForManifest(enum, map[string]any{"keyword": "acme-corp"})
	require.NoError(t, err)
	require.Equal(t, "cloud_read", pol.ApprovalClass)
	require.Equal(t, "medium", pol.Risk)
	require.Equal(t, "research", pol.NetworkMode)
	require.Equal(t, "cloud_osint", pol.Class)
	require.Equal(t, "rt-cloud-tools:local", pol.ImageRef)
	require.True(t, pol.RequiresApproval)
	require.False(t, pol.LabOnly)
}

func cloudExpectedContextArgv(binary string, ctx ArgBuildContext) []string {
	return []string{
		binary,
		"--provider", ctx.CloudProvider,
		"--account-id", ctx.CloudProviderAccountID,
		"--account-ref", ctx.CloudAccountID,
		"--region", ctx.Region,
		"--endpoint", ctx.Endpoint,
		"--profile", "rt-cloud",
		"--output=json",
	}
}

func TestM7CloudBuildersExactArgv(t *testing.T) {
	ctx := m7CloudBuildContext()

	prowler, _ := Get("prowler_scan")
	got, err := prowler.BuildArgs(json.RawMessage(`{
		"cloud_account_id":"acct_abc123",
		"credential_ref":"cred_abc123",
		"services":["s3","iam"],
		"checks":["s3_bucket_public","iam_root_mfa"],
		"severity":"high",
		"region":"us-east-1",
		"timeout_s":600
	}`), ctx)
	require.NoError(t, err)
	want := append(cloudExpectedContextArgv("/usr/local/bin/rt-prowler", ctx),
		"--services", "iam,s3", "--checks", "iam_root_mfa,s3_bucket_public", "--severity", "high")
	require.Equal(t, want, got)

	scout, _ := Get("scoutsuite_scan")
	got, err = scout.BuildArgs(json.RawMessage(`{
		"cloud_account_id":"acct_abc123",
		"credential_ref":"cred_abc123",
		"region":"us-east-1",
		"timeout_s":900
	}`), ctx)
	require.NoError(t, err)
	want = append(cloudExpectedContextArgv("/usr/local/bin/rt-cloud-scoutsuite", ctx), "--output-dir", "/work/out")
	require.Equal(t, want, got)

	pacu, _ := Get("pacu_action")
	for _, action := range cloudtools.PacuActionNames() {
		raw, err := json.Marshal(map[string]any{
			"cloud_account_id": "acct_abc123",
			"credential_ref":   "cred_abc123",
			"action":           action,
			"region":           "us-east-1",
			"timeout_s":        300,
		})
		require.NoError(t, err)
		got, err := pacu.BuildArgs(raw, ctx)
		require.NoError(t, err, action)
		spec, ok := cloudtools.LookupPacuAction(action)
		require.True(t, ok)
		want := append(cloudExpectedContextArgv("/usr/local/bin/rt-pacu", ctx), spec.Argv...)
		require.Equal(t, want, got, action)
		// Deterministic repeat.
		again, err := pacu.BuildArgs(raw, ctx)
		require.NoError(t, err)
		require.Equal(t, got, again)
	}

	stratus, _ := Get("stratus_run")
	regions := map[string]string{"aws": "us-east-1", "azure": "eastus", "gcp": "us-central1"}
	for _, id := range cloudtools.StratusTechniqueIDs() {
		provider, ok := cloudtools.StratusProviderForTechnique(id)
		require.True(t, ok)
		techCtx := ctx
		techCtx.CloudProvider = provider
		techCtx.Region = regions[provider]
		raw, err := json.Marshal(map[string]any{
			"cloud_account_id": "acct_abc123",
			"credential_ref":   "cred_abc123",
			"technique_id":     id,
			"region":           regions[provider],
			"timeout_s":        300,
		})
		require.NoError(t, err)
		got, err := stratus.BuildArgs(raw, techCtx)
		require.NoError(t, err, id)
		tech, _ := cloudtools.LookupStratusTechnique(id)
		want := append(cloudExpectedContextArgv("/usr/local/bin/rt-stratus", techCtx), tech.Argv...)
		require.Equal(t, want, got, id)
	}

	enum, _ := Get("cloud_enum_scan")
	got, err = enum.BuildArgs(json.RawMessage(`{"keyword":"acme-corp","timeout_s":60}`))
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/local/bin/rt-cloud-enum", "--keyword", "acme-corp", "--output=json"}, got)
	// cloud_enum is credential-free and never emits account/provider flags.
	for _, arg := range got {
		require.NotContains(t, arg, "--provider")
		require.NotContains(t, arg, "--account")
		require.NotContains(t, arg, "--credential")
		require.NotContains(t, arg, "{{RT_")
	}

	// No cloud builder argv contains credential placeholders or raw secrets.
	for _, argv := range [][]string{
		mustBuildCloudArgv(t, prowler, json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`), ctx),
		mustBuildCloudArgv(t, scout, json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`), ctx),
		mustBuildCloudArgv(t, pacu, json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","action":"whoami"}`), ctx),
		mustBuildCloudArgv(t, stratus, json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","technique_id":"aws.defense-evasion.cloudtrail-stop"}`), ctx),
	} {
		for _, arg := range argv {
			require.NotContains(t, arg, "{{")
			require.NotContains(t, arg, "RT_CRED")
			require.NotContains(t, arg, "AKIA")
		}
	}
}

func mustBuildCloudArgv(t *testing.T, m Manifest, raw json.RawMessage, ctx ArgBuildContext) []string {
	t.Helper()
	argv, err := m.BuildArgs(raw, ctx)
	require.NoError(t, err)
	return argv
}

func TestM7CloudBuilderRejections(t *testing.T) {
	ctx := m7CloudBuildContext()
	prowler, _ := Get("prowler_scan")
	scout, _ := Get("scoutsuite_scan")
	pacu, _ := Get("pacu_action")
	stratus, _ := Get("stratus_run")
	enum, _ := Get("cloud_enum_scan")

	badBuilds := []struct {
		name string
		m    Manifest
		raw  string
		ctx  ArgBuildContext
	}{
		{"unknown field", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","extra":true}`, ctx},
		{"raw secret field", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","aws_secret_access_key":"AKIAIOSFODNN7EXAMPLE"}`, ctx},
		{"missing context", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, ArgBuildContext{}},
		{"invalid provider", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudProvider = "oracle"; return c }()},
		{"provider injection", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudProvider = "aws;id"; return c }()},
		{"missing provider account", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudProviderAccountID = ""; return c }()},
		{"provider account injection", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudProviderAccountID = "$(id)"; return c }()},
		{"provider account shell", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudProviderAccountID = "123;rm -rf /"; return c }()},
		{"provider account newline", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudProviderAccountID = "123\n456"; return c }()},
		{"provider account raw secret", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudProviderAccountID = "AKIAIOSFODNN7EXAMPLE"; return c }()},
		{"account mismatch", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CloudAccountID = "acct_other"; return c }()},
		{"account missing in args", prowler, `{"credential_ref":"cred_abc123"}`, ctx},
		{"account injection in args", prowler, `{"cloud_account_id":"acct;id","credential_ref":"cred_abc123"}`, ctx},
		{"account raw secret in args", prowler, `{"cloud_account_id":"AKIAIOSFODNN7EXAMPLE","credential_ref":"cred_abc123"}`, ctx},
		{"credential mismatch", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.CredentialRef = "cred_other"; return c }()},
		{"credential placeholder in args", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"{{RT_CRED_PASSWORD}}"}`, ctx},
		{"credential raw secret", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"AKIAIOSFODNN7EXAMPLE"}`, func() ArgBuildContext { c := ctx; c.CredentialRef = "AKIAIOSFODNN7EXAMPLE"; return c }()},
		{"missing region context", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Region = ""; return c }()},
		{"invalid region context", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Region = "us-east-1;id"; return c }()},
		{"region mismatch", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","region":"us-west-2"}`, ctx},
		{"region injection arg", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","region":"us-east-1;id"}`, ctx},
		{"missing endpoint", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Endpoint = ""; return c }()},
		{"ftp endpoint", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Endpoint = "ftp://cloud.example.test"; return c }()},
		{"endpoint userinfo", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Endpoint = "https://user:pass@cloud.example.test"; return c }()},
		{"endpoint query", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Endpoint = "https://cloud.example.test?token=x"; return c }()},
		{"endpoint shell", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Endpoint = "https://cloud.example.test;id"; return c }()},
		{"endpoint traversal", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Endpoint = "https://cloud.example.test/../x"; return c }()},
		{"endpoint placeholder", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123"}`, func() ArgBuildContext { c := ctx; c.Endpoint = "https://{{RT_CRED_PASSWORD}}.example.test"; return c }()},
		{"prowler unknown service", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","services":["not-a-service"]}`, ctx},
		{"prowler dangerous check", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","checks":["--debug"]}`, ctx},
		{"prowler check shell", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","checks":["ok;id"]}`, ctx},
		{"prowler duplicate services", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","services":["s3","s3"]}`, ctx},
		{"prowler empty services", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","services":[]}`, ctx},
		{"prowler bad severity", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","severity":"extreme"}`, ctx},
		{"prowler timeout low", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","timeout_s":0}`, ctx},
		{"prowler timeout high", prowler, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","timeout_s":1801}`, ctx},
		{"scoutsuite extra field", scout, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","extra":"x"}`, ctx},
		{"pacu unknown action", pacu, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","action":"unknown"}`, ctx},
		{"pacu arbitrary flag", pacu, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","action":"--exec"}`, ctx},
		{"pacu action injection", pacu, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","action":"whoami;id"}`, ctx},
		{"pacu extra argv", pacu, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","action":"whoami","argv":["--debug"]}`, ctx},
		{"stratus unknown technique", stratus, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","technique_id":"aws.unknown.technique"}`, ctx},
		{"stratus provider mismatch", stratus, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","technique_id":"azure.persistence.create-user-account"}`, ctx},
		{"stratus technique injection", stratus, `{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","technique_id":"aws.defense-evasion.cloudtrail-stop;id"}`, ctx},
		{"cloud_enum extra field", enum, `{"keyword":"acme-corp","provider":"aws"}`, ArgBuildContext{}},
		{"cloud_enum keyword upper", enum, `{"keyword":"Acme-Corp"}`, ArgBuildContext{}},
		{"cloud_enum keyword short", enum, `{"keyword":"a"}`, ArgBuildContext{}},
		{"cloud_enum keyword flag", enum, `{"keyword":"--acme"}`, ArgBuildContext{}},
		{"cloud_enum keyword injection", enum, `{"keyword":"acme;id"}`, ArgBuildContext{}},
		{"cloud_enum keyword newline", enum, `{"keyword":"acme-corp\nrm"}`, ArgBuildContext{}},
		{"cloud_enum timeout high", enum, `{"keyword":"acme-corp","timeout_s":301}`, ArgBuildContext{}},
	}
	for _, tc := range badBuilds {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.m.BuildArgs(json.RawMessage(tc.raw), tc.ctx)
			require.Error(t, err)
		})
	}

	// Too many services/checks beyond schema bounds fail closed.
	tooManyServices := make([]string, 0, 31)
	for i := 0; i < 31; i++ {
		tooManyServices = append(tooManyServices, cloudtools.ProwlerServices()[i%30])
	}
	raw, err := json.Marshal(map[string]any{
		"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123", "services": tooManyServices,
	})
	require.NoError(t, err)
	_, err = prowler.BuildArgs(raw, ctx)
	require.Error(t, err)

	tooManyChecks := make([]string, 0, 51)
	for i := 0; i < 51; i++ {
		tooManyChecks = append(tooManyChecks, fmt.Sprintf("check_%d", i))
	}
	raw, err = json.Marshal(map[string]any{
		"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123", "checks": tooManyChecks,
	})
	require.NoError(t, err)
	_, err = prowler.BuildArgs(raw, ctx)
	require.Error(t, err)

	// Non-string / malformed argument types are rejected.
	for _, raw := range []string{
		`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","timeout_s":"60"}`,
		`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","services":"s3"}`,
		`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","severity":123}`,
	} {
		_, err := prowler.BuildArgs(json.RawMessage(raw), ctx)
		require.Error(t, err, raw)
	}
}

func TestM7CloudBuildArgsRejectsPlaceholderInCloudFileCredentialArgv(t *testing.T) {
	name := "m7_test_cloud_placeholder_builder"
	require.NoError(t, RegisterArgBuilder(name, func(m Manifest, args map[string]any, ctx ArgBuildContext) ([]string, error) {
		return []string{m.Binary, "{{RT_CRED_PASSWORD}}"}, nil
	}))
	m := Manifest{
		Name: name, Description: "cloud placeholder test", Pack: "cloud", Class: "cloud",
		Image: "rt-cloud-tools:local", Binary: "/usr/local/bin/rt-cloud-fake",
		ArgvPrefix:  []string{"/usr/local/bin/rt-cloud-fake"},
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"credential_ref":{"type":"string"},"cloud_account_id":{"type":"string"}},"required":["credential_ref","cloud_account_id"]}`),
		Risk:        "medium", NetworkMode: "cloud", OutputParser: "prowler-json",
		AllowedRoles: []string{"exploit"}, TimeoutMaxS: 60, MaxOutputBytes: 1024,
		RequiresApproval: true, Version: "1", License: "MIT", LicenseNote: "test",
		UsesCredentials: true, ApprovalClass: "cloud_read",
	}
	_, err := BuildArgs(m, map[string]any{"credential_ref": "cred_abc123", "cloud_account_id": "acct_abc123"}, m7CloudBuildContext())
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "credential")
}

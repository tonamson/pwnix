package toolcatalog_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/approvalhash"
	"rtresearch/internal/toolcatalog"
)

func cloudHashBuildContext() toolcatalog.ArgBuildContext {
	return toolcatalog.ArgBuildContext{
		CloudProvider:          "aws",
		CloudProviderAccountID: "123456789012",
		CloudAccountID:         "acct_abc123",
		Region:                 "us-east-1",
		Endpoint:               "https://cloud.example.test",
		CredentialRef:          "cred_abc123",
	}
}

func TestM7CloudBuilderContextApprovalHashBinding(t *testing.T) {
	m, ok := toolcatalog.Get("prowler_scan")
	require.True(t, ok)
	baseCtx := cloudHashBuildContext()
	raw := json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","services":["s3"]}`)

	hashFor := func(ctx toolcatalog.ArgBuildContext) string {
		argv, err := m.BuildArgs(raw, ctx)
		require.NoError(t, err)
		var argsObj map[string]any
		require.NoError(t, json.Unmarshal(raw, &argsObj))
		effective, err := toolcatalog.ActionPolicyForManifest(m, argsObj)
		require.NoError(t, err)
		h, err := approvalhash.Compute(approvalhash.Binding{
			EngagementID:    "eng-1",
			ToolName:        m.Name,
			ValidatedArgs:   raw,
			EffectivePolicy: effective,
			ImageRef:        m.Image,
			ImageDigest:     "sha256:runtime-image",
			NetworkMode:     effective.NetworkMode,
			CredentialScope: ctx.CredentialRef,
			AccountScope:    ctx.CloudAccountID,
			ActionRefs:      []string{"scan"},
			Extra: map[string]string{
				"provider":            ctx.CloudProvider,
				"provider_account_id": ctx.CloudProviderAccountID,
				"region":              ctx.Region,
				"endpoint":            ctx.Endpoint,
				"argv":                strings.Join(argv, "\x00"),
			},
		})
		require.NoError(t, err)
		require.Len(t, h, 64)
		return h
	}
	base := hashFor(baseCtx)
	require.Equal(t, base, hashFor(baseCtx))

	providerMut := baseCtx
	providerMut.CloudProvider = "gcp"
	require.NotEqual(t, base, hashFor(providerMut))

	accountMut := baseCtx
	accountMut.CloudProviderAccountID = "999999999999"
	require.NotEqual(t, base, hashFor(accountMut))

	regionMut := baseCtx
	regionMut.Region = "us-west-2"
	require.NotEqual(t, base, hashFor(regionMut))

	endpointMut := baseCtx
	endpointMut.Endpoint = "https://other.example.test"
	require.NotEqual(t, base, hashFor(endpointMut))

	// Changing validated args/action policy also changes builder argv.
	pacu, ok := toolcatalog.Get("pacu_action")
	require.True(t, ok)
	readRaw := json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","action":"whoami"}`)
	writeRaw := json.RawMessage(`{"cloud_account_id":"acct_abc123","credential_ref":"cred_abc123","action":"iam_backdoor_users_keys"}`)
	readArgv, err := pacu.BuildArgs(readRaw, baseCtx)
	require.NoError(t, err)
	writeArgv, err := pacu.BuildArgs(writeRaw, baseCtx)
	require.NoError(t, err)
	require.NotEqual(t, strings.Join(readArgv, "\x00"), strings.Join(writeArgv, "\x00"))
}

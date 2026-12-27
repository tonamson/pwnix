package collection_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/collection"
)

func TestM12RealPathCollectionPolicyAndApproval(t *testing.T) {
	policy := collection.RealCollectionPolicy{
		ProfileAuthorized: true,
		AllowedRoots:      []string{"/var/log/app", "/opt/assigned/data/"},
		AllowedExtensions: []string{".TXT", ".json"},
	}
	require.NoError(t, policy.Validate())
	path, err := collection.ValidateRealRemotePath(collection.PlatformLinux, "/var/log/app/sub/a.TXT", policy)
	require.NoError(t, err)
	require.Equal(t, "/var/log/app/sub/a.TXT", path)
	path, err = collection.ValidateRealRemotePath(collection.PlatformLinux, "/opt/assigned/data/b.json", policy)
	require.NoError(t, err)
	require.NotEmpty(t, path)
	argv, err := collection.FixedRealInspectCommand(collection.PlatformLinux, path, policy)
	require.NoError(t, err)
	require.Equal(t, []string{"/usr/bin/stat", "-L", "-c", "%F %s", "--", path}, argv)

	winPolicy := collection.RealCollectionPolicy{
		ProfileAuthorized: true, AllowedRoots: []string{`C:\AssignedData\`},
		AllowedExtensions: []string{".log"},
	}
	wpath, err := collection.ValidateRealRemotePath(collection.PlatformWindows, `C:\AssignedData\app\a.log`, winPolicy)
	require.NoError(t, err)
	wargv, err := collection.FixedRealInspectCommand(collection.PlatformWindows, wpath, winPolicy)
	require.NoError(t, err)
	require.Equal(t, "powershell.exe", wargv[0])

	// Outside roots / traversal / glob / extension / profile auth failures.
	for _, bad := range []string{
		"/var/log/application/a.txt", "/var/log/app/../etc/passwd", "/var/log/app/*.txt",
		"/var/log/app/a.log", "/var/log/app/", "relative/a.txt", "/var/log/app/a.txt\n",
	} {
		_, err := collection.ValidateRealRemotePath(collection.PlatformLinux, bad, policy)
		require.Error(t, err, bad)
	}
	denied := policy
	denied.ProfileAuthorized = false
	_, err = collection.ValidateRealRemotePath(collection.PlatformLinux, "/var/log/app/a.txt", denied)
	require.ErrorContains(t, err, "profile authorization")
	badPolicy := policy
	badPolicy.AllowedRoots = nil
	require.Error(t, badPolicy.Validate())
	badPolicy = policy
	badPolicy.AllowedRoots = []string{"relative/root"}
	_, err = collection.ValidateRealRemotePath(collection.PlatformLinux, "relative/root/a.txt", badPolicy)
	require.Error(t, err)
	badPolicy = policy
	badPolicy.AllowedExtensions = []string{"txt"}
	require.Error(t, badPolicy.Validate())
	badPolicy = policy
	badPolicy.AllowedExtensions = []string{".txt", ".TXT"}
	require.Error(t, badPolicy.Validate())

	// Approval payload preserves M9 map when policy nil; M12 adds profile/root bindings.
	env := newCollectEnv(t, nil)
	m9Req := env.request("/tmp/rt-collect/a.txt")
	_, err = env.svc.CollectFile(env.ctx, m9Req)
	var m9Step *collection.StepUpRequiredError
	require.ErrorAs(t, err, &m9Step)
	var m9Payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(m9Step.Approval.ProposedActionJSON), &m9Payload))
	require.NotContains(t, m9Payload, "m12_real_collection")
	realReq := env.request("/var/log/app/real.txt")
	realReq.M12RealPolicy = &policy
	_, err = env.svc.CollectFile(env.ctx, realReq)
	var realStep *collection.StepUpRequiredError
	require.ErrorAs(t, err, &realStep)
	var realPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(realStep.Approval.ProposedActionJSON), &realPayload))
	require.Equal(t, true, realPayload["m12_real_collection"])
	require.Equal(t, true, realPayload["m12_profile_authorized"])
	roots, ok := realPayload["m12_allowed_roots"].([]any)
	require.True(t, ok)
	require.Len(t, roots, 2)
	exts, ok := realPayload["m12_allowed_extensions"].([]any)
	require.True(t, ok)
	require.Len(t, exts, 2)

	// Real CollectFile path uses the M12 approval binding and succeeds end-to-end.
	realReq = env.approveStepUp(realReq)
	res, err := env.svc.CollectFile(env.ctx, realReq)
	require.NoError(t, err)
	require.NotEmpty(t, res.ArtifactID)
	require.False(t, res.Truncated)

	// Without profile authorization real path fails before approval.
	unauth := env.request("/var/log/app/real.txt")
	badPolicyCopy := policy
	badPolicyCopy.ProfileAuthorized = false
	unauth.M12RealPolicy = &badPolicyCopy
	_, err = env.svc.CollectFile(env.ctx, unauth)
	require.Error(t, err)

	// M9 path still works with nil policy and existing prefix allowlist.
	env2 := newCollectEnv(t, nil)
	m9 := env2.approveStepUp(env2.request("/tmp/rt-collect/ok.txt"))
	m9Res, err := env2.svc.CollectFile(env2.ctx, m9)
	require.NoError(t, err)
	require.NotEmpty(t, m9Res.ArtifactID)
}

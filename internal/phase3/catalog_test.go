package phase3

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMSFCatalogStrictAllowlist(t *testing.T) {
	ids := MSFModuleIDs()
	require.NotEmpty(t, ids)
	require.Equal(t, ids, MSFModuleIDs(), "enum must be deterministic")
	for _, id := range ids {
		mod, ok := LookupMSFModule(id)
		require.True(t, ok, id)
		require.Equal(t, id, mod.ID)
		require.NotEmpty(t, mod.Title)
		require.NotEmpty(t, mod.AllowedOptions)
		require.NotContains(t, mod.AllowedOptions, "PAYLOAD")
		require.NotContains(t, mod.AllowedOptions, "LHOST")
		require.NotContains(t, mod.AllowedOptions, "LPORT")
		require.NotContains(t, mod.AllowedOptions, "EXITFUNC")
		require.NotContains(t, mod.AllowedOptions, "AutoRunScript")
	}
	require.Len(t, ids, 5)
	require.True(t, regexp.MustCompile(`^[a-z0-9_]+(?:/[a-z0-9_]+)+$`).MatchString(ids[0]))

	for _, bad := range []string{"", "exploit/multi/handler", "auxiliary/scanner/http/http_version;id", "-auxiliary/scanner/http/http_version", "auxiliary/scanner/http/../../x"} {
		_, ok := LookupMSFModule(bad)
		require.False(t, ok, bad)
	}

	// Deterministic sorted option mapping.
	opts, err := ValidateMSFOptions("auxiliary/scanner/http/http_version", map[string]any{
		"RPORT": float64(8080), "SSL": true, "VERBOSE": false,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"RPORT=8080", "SSL=true", "VERBOSE=false"}, opts)

	opts, err = ValidateMSFOptions("auxiliary/scanner/portscan/tcp", map[string]any{
		"PORTS": "22,80-90,443",
	})
	require.NoError(t, err)
	require.Equal(t, []string{"PORTS=22,80-90,443"}, opts)

	rejections := []struct {
		module  string
		options map[string]any
	}{
		{"auxiliary/scanner/http/http_version", map[string]any{"PAYLOAD": "x"}},
		{"auxiliary/scanner/http/http_version", map[string]any{"LHOST": "10.0.0.1"}},
		{"auxiliary/scanner/http/http_version", map[string]any{"RPORT": 0}},
		{"auxiliary/scanner/http/http_version", map[string]any{"RPORT": 65536}},
		{"auxiliary/scanner/http/http_version", map[string]any{"RPORT": "8080"}},
		{"auxiliary/scanner/http/http_version", map[string]any{"RPORT": 8080.5}},
		{"auxiliary/scanner/http/http_version", map[string]any{"THREADS": 17}},
		{"auxiliary/scanner/http/http_version", map[string]any{"SSL": "true"}},
		{"auxiliary/scanner/portscan/tcp", map[string]any{"PORTS": "22;id"}},
		{"auxiliary/scanner/portscan/tcp", map[string]any{"PORTS": "password=hunter2"}},
		{"auxiliary/scanner/portscan/tcp", map[string]any{"PORTS": "22 80"}},
		{"exploit/multi/handler", map[string]any{"RHOSTS": "10.0.0.5"}},
	}
	for _, tc := range rejections {
		_, err := ValidateMSFOptions(tc.module, tc.options)
		require.Error(t, err, "%s %v", tc.module, tc.options)
	}

	// Targets: private lab hosts/URLs allowed; metadata/loopback/shell/secret rejected.
	for _, good := range []string{"10.0.0.5", "192.168.1.20", "dc01.corp.example", "http://10.0.0.5:8080/path", "https://target.example.test/"} {
		got, err := ValidateTarget(good)
		require.NoError(t, err, good)
		require.NotEmpty(t, got)
	}
	for _, bad := range []string{
		"", " 10.0.0.5", "10.0.0.5;id", "10.0.0.5\n", "127.0.0.1", "169.254.169.254",
		"::1", "fe80::1", "localhost", "ftp://10.0.0.5", "http://user:pass@10.0.0.5", "password=hunter2",
	} {
		_, err := ValidateTarget(bad)
		require.Error(t, err, bad)
	}
}

func TestAtomicCatalogPinned(t *testing.T) {
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{40}$`), AtomicPinnedCommit)
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), AtomicPinnedTarballSHA256)
	require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), AtomicLicenseSHA256)

	ids := AtomicTechniqueIDs()
	require.NotEmpty(t, ids)
	require.Equal(t, ids, AtomicTechniqueIDs())
	require.Contains(t, ids, "T1016")
	require.Contains(t, ids, "T1082")
	for _, id := range ids {
		tech, ok := LookupAtomicTechnique(id)
		require.True(t, ok, id)
		require.Equal(t, id, tech.ID)
		require.NotEmpty(t, tech.Name)
		require.Regexp(t, regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`), tech.GUID)
		require.Contains(t, []string{"sh", "bash"}, tech.Executor)
	}
	_, ok := LookupAtomicTechnique("T1059.001")
	require.False(t, ok)
	_, ok = LookupAtomicTechnique("T1016;id")
	require.False(t, ok)

	for _, p := range []string{"linux", "windows_wine"} {
		got, err := ValidateAtomicTargetProfile(p)
		require.NoError(t, err)
		require.Equal(t, p, got)
	}
	_, err := ValidateAtomicTargetProfile("macos")
	require.Error(t, err)
}

func TestHashcatCatalogModesWordlistsAndMask(t *testing.T) {
	modes := HashcatModeIDs()
	require.NotEmpty(t, modes)
	require.Equal(t, modes, HashcatModeIDs())
	for _, id := range modes {
		mode, ok := LookupHashcatMode(id)
		require.True(t, ok, id)
		require.Equal(t, id, mode.ID)
		require.GreaterOrEqual(t, mode.Mode, 0)
		require.NotEmpty(t, mode.Name)
	}
	require.Equal(t, 1000, func() int { m, _ := LookupHashcatMode("ntlm"); return m.Mode }())
	_, ok := LookupHashcatMode("--help")
	require.False(t, ok)
	_, ok = LookupHashcatMode("unknown")
	require.False(t, ok)

	lists := HashcatWordlistIDs()
	require.NotEmpty(t, lists)
	for _, id := range lists {
		wl, ok := LookupHashcatWordlist(id)
		require.True(t, ok, id)
		require.True(t, strings.HasPrefix(wl.Path, "/opt/rt-hashlists/"))
	}
	_, ok = LookupHashcatWordlist("../etc/passwd")
	require.False(t, ok)
	require.NotEmpty(t, HashcatUnavailableReason)
	require.Contains(t, HashcatUnavailableReason, "hashcat_crack")

	for _, mask := range []string{"?d?d?d?d", "Pass?d?d", "?u?l?l?l?d?d", "A.b_c-1"} {
		got, err := ValidateHashcatMask(mask)
		require.NoError(t, err, mask)
		require.Equal(t, mask, got)
	}
	for _, mask := range []string{"", "?", "?x", "abcd$", "abc def", "password=hunter2", strings.Repeat("a", 33)} {
		_, err := ValidateHashcatMask(mask)
		require.Error(t, err, mask)
	}
}

type fakeRubeusResolver struct {
	material RubeusCredential
	err      error
	called   bool
}

func (f *fakeRubeusResolver) ResolveRubeusCredential(_ context.Context, engagementID, credentialRef string) (RubeusCredential, error) {
	f.called = true
	if engagementID == "" || credentialRef == "" {
		return RubeusCredential{}, errors.New("missing input")
	}
	if f.err != nil {
		return RubeusCredential{}, f.err
	}
	return f.material, nil
}

func TestRubeusCatalogAndCredentialFailClosed(t *testing.T) {
	actions := RubeusActions()
	require.Equal(t, []string{"asktgt", "kerberoast", "asreproast", "s4u", "ptt", "tgtdeleg", "dump"}, actions)
	classes := RubeusActionClasses()
	require.Len(t, classes, len(actions))
	for _, action := range actions {
		spec, ok := LookupRubeusAction(action)
		require.True(t, ok)
		require.Equal(t, "credential_dump", spec.ApprovalClass)
		require.Equal(t, "credential_dump", classes[action])
	}
	_, ok := LookupRubeusAction("asktgs")
	require.False(t, ok)

	// Credentialed action emits only allowlisted placeholders.
	argv, err := BuildRubeusArgv("asktgt", "corp.example", "dc01.corp.example", "cred-1")
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/rt-rubeus", "--action", "asktgt",
		"--domain", "corp.example", "--dc", "dc01.corp.example",
		"--credential-ref", "cred-1", "--user", "{{PWNIX_CRED_USER}}", "--password", "{{PWNIX_CRED_PASSWORD}}",
	}, argv)
	for _, token := range []string{"{{PWNIX_CRED_USER}}", "{{PWNIX_CRED_PASSWORD}}"} {
		require.Contains(t, argv, token)
	}

	// Non-credential action rejects credential_ref and emits no placeholder.
	argv, err = BuildRubeusArgv("asreproast", "corp.example", "10.0.0.10", "")
	require.NoError(t, err)
	require.Equal(t, []string{
		"/usr/local/bin/rt-rubeus", "--action", "asreproast",
		"--domain", "corp.example", "--dc", "10.0.0.10",
	}, argv)
	_, err = BuildRubeusArgv("asreproast", "corp.example", "10.0.0.10", "cred-1")
	require.Error(t, err)
	_, err = BuildRubeusArgv("asktgt", "corp.example", "10.0.0.10", "")
	require.Error(t, err)
	for _, action := range []string{"asktgt", "s4u", "ptt"} {
		spec, ok := LookupRubeusAction(action)
		require.True(t, ok)
		require.True(t, spec.RequiresCredentials, action)
	}
	for _, action := range []string{"kerberoast", "asreproast", "tgtdeleg", "dump"} {
		spec, ok := LookupRubeusAction(action)
		require.True(t, ok)
		require.False(t, spec.RequiresCredentials, action)
	}

	// Invalid domain/dc/action/credential ref fail closed.
	for _, tc := range []struct{ action, domain, dc, ref string }{
		{"unknown", "corp.example", "10.0.0.10", ""},
		{"asreproast", "corp;id", "10.0.0.10", ""},
		{"asreproast", "corp.example", "127.0.0.1", ""},
		{"asreproast", "corp.example", "dc.example;id", ""},
		{"asktgt", "corp.example", "10.0.0.10", "../cred"},
		{"asktgt", "corp.example", "10.0.0.10", "password=hunter2"},
	} {
		_, err := BuildRubeusArgv(tc.action, tc.domain, tc.dc, tc.ref)
		require.Error(t, err, "%+v", tc)
	}

	// Plaintext credential material in args rejected; resolver failures are
	// fail-closed with the sentinel.
	baseArgs := map[string]any{"action": "asktgt", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1"}
	plain := map[string]any{"action": "asktgt", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1", "password": "hunter2"}
	_, err = ResolveRubeusCredential(context.Background(), &fakeRubeusResolver{}, "eng-1", "asktgt", "cred-1", plain)
	require.ErrorIs(t, err, ErrPlaintextCredentialRejected)
	_, err = ResolveRubeusCredential(context.Background(), nil, "eng-1", "asktgt", "cred-1", baseArgs)
	require.ErrorIs(t, err, ErrCredentialResolverUnavailable)

	res := &fakeRubeusResolver{material: RubeusCredential{User: "alice", Domain: "corp.example", Password: "secretvalue"}}
	mat, err := ResolveRubeusCredential(context.Background(), res, "eng-1", "asktgt", "cred-1", baseArgs)
	require.NoError(t, err)
	require.True(t, res.called)
	require.Equal(t, "alice", mat.User)

	resErr := &fakeRubeusResolver{err: errors.New("vault leaked secretvalue")}
	_, err = ResolveRubeusCredential(context.Background(), resErr, "eng-1", "asktgt", "cred-1", baseArgs)
	require.ErrorIs(t, err, ErrCredentialResolverUnavailable)
	require.NotContains(t, err.Error(), "secretvalue")

	incomplete := &fakeRubeusResolver{material: RubeusCredential{User: "alice"}}
	_, err = ResolveRubeusCredential(context.Background(), incomplete, "eng-1", "asktgt", "cred-1", baseArgs)
	require.ErrorIs(t, err, ErrCredentialResolverUnavailable)

	// Nthash-only material is rejected because BuildRubeusArgv requires the
	// password placeholder for credentialed actions.
	hashOnly := &fakeRubeusResolver{material: RubeusCredential{User: "alice", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}}
	_, err = ResolveRubeusCredential(context.Background(), hashOnly, "eng-1", "asktgt", "cred-1", baseArgs)
	require.ErrorIs(t, err, ErrCredentialResolverUnavailable)
	require.Contains(t, err.Error(), "incomplete")

	// Non-credentialed action refuses credential_ref.
	_, err = ResolveRubeusCredential(context.Background(), res, "eng-1", "asreproast", "cred-1", map[string]any{
		"action": "asreproast", "domain": "corp.example", "dc": "dc01.corp.example", "credential_ref": "cred-1",
	})
	require.Error(t, err)

	// RejectSecretArgs catches secret-like values in arbitrary arguments.
	for _, args := range []map[string]any{
		{"target": "password=hunter2"},
		{"target": "AKIAIOSFODNN7EXAMPLE"},
		{"target": "-----BEGIN RSA PRIVATE KEY-----"},
		{"target": "0123456789abcdef0123456789abcdef"},
		{"credential_ref": "cred-1", "nthash": "x"},
		{"credential_ref": "bad ref"},
	} {
		require.Error(t, RejectSecretArgs(args), "%v", args)
	}
	require.NoError(t, RejectSecretArgs(map[string]any{"action": "asreproast", "credential_ref": "cred-1"}))
}

func TestMimikatzCatalog(t *testing.T) {
	want := []string{"sekurlsa_logonpasswords", "lsadump_sam", "lsadump_dcsync", "dpapi", "kerberos_tickets"}
	require.Equal(t, want, MimikatzCommandNames())
	for _, action := range want {
		cmd, ok := LookupMimikatzCommand(action)
		require.True(t, ok, action)
		require.Equal(t, action, cmd.Action)
		require.NotEmpty(t, cmd.Command)
		argv, err := BuildMimikatzArgv(action)
		require.NoError(t, err)
		require.Equal(t, []string{"/usr/local/bin/rt-mimikatz", "--action", action}, argv)
	}
	_, ok := LookupMimikatzCommand("privilege_debug")
	require.False(t, ok)
	_, ok = LookupMimikatzCommand("lsadump::sam")
	require.False(t, ok)
	_, err := BuildMimikatzArgv("unknown")
	require.Error(t, err)
}

func TestSkippedManifestsHaveReasonsAndDefensiveCopies(t *testing.T) {
	skips := SkippedManifests()
	require.NotEmpty(t, skips)
	byName := map[string]SkippedManifest{}
	for _, skip := range skips {
		require.NotEmpty(t, skip.Name)
		require.NotEmpty(t, skip.ImageRef)
		require.NotEmpty(t, skip.Reason)
		byName[skip.Name] = skip
		reason, ok := SkipReasonForManifest(skip.Name)
		require.True(t, ok)
		require.Equal(t, skip.Reason, reason)
	}
	_, ok := byName["hashcat_crack"]
	require.True(t, ok)
	require.Contains(t, byName["hashcat_crack"].Reason, "CPU-only")
	_, rubeusSkipped := byName["rubeus_action"]
	require.False(t, rubeusSkipped, "U3 windows-native manifests are available")
	_, mimikatzSkipped := byName["mimikatz_action"]
	require.False(t, mimikatzSkipped, "U3 windows-native manifests are available")
	require.Empty(t, ResponderUnavailableReason, "Responder is implemented by the real lab wrapper")
	require.Contains(t, CalderaUnavailableReason, "5.0.0")
	require.Contains(t, MythicUnavailableReason, "v3.4")
	require.Contains(t, EmpireUnavailableReason, "7.1.0")

	skips[0].Reason = "tampered"
	require.NotEqual(t, "tampered", SkippedManifests()[0].Reason)
	_, ok = SkipReasonForManifest("atomic_run")
	require.False(t, ok)
}

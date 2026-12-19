package credinject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
	"rtresearch/internal/toolexec"
	"rtresearch/internal/vault"
)

const (
	probePasswordHigh = "credinject_password_probe_high"
	probePasswordLow  = "credinject_password_probe_low"
	probeHash         = "credinject_hash_probe"
	probePrincipal    = "credinject_principal_probe"

	probeRunID  = "run-cred-exec"
	probeNodeID = "node-cred-exec"
	probeSessID = "sess-cred-exec"
)

var probeSchema = json.RawMessage(`{
  "type":"object",
  "properties":{
    "credential_ref":{"type":"string","minLength":1,"maxLength":128},
    "key_credential_ref":{"type":"string","minLength":1,"maxLength":128},
    "cert_password_credential_ref":{"type":"string","minLength":1,"maxLength":128}
  },
  "required":["credential_ref"],
  "additionalProperties":false
}`)

func init() {
	for name, argv := range map[string][]string{
		probePasswordHigh: {"{{RT_CRED_USER}}", "{{RT_CRED_PASSWORD}}"},
		probePasswordLow:  {"{{RT_CRED_USER}}", "{{RT_CRED_PASSWORD}}"},
		probeHash:         {"{{RT_CRED_USER}}", "{{RT_CRED_NTHASH}}"},
		probePrincipal:    {"{{RT_CRED_USER}}"},
	} {
		argv := argv
		if err := toolcatalog.RegisterArgBuilder(name, func(m toolcatalog.Manifest, _ map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
			return append([]string{m.Binary}, argv...), nil
		}); err != nil {
			panic(fmt.Sprintf("register probe builder %s: %v", name, err))
		}
	}
}

func probeManifest(name, risk, class string, requiresApproval bool) toolcatalog.Manifest {
	return toolcatalog.Manifest{
		Name: name, Description: "credential injection probe", Pack: "web-mvp",
		Class: class, Image: "rt-tools-apt:local", Binary: "/usr/bin/probe",
		ArgvPrefix: []string{"/usr/bin/probe"}, InputSchema: probeSchema,
		Risk: risk, NetworkMode: "offline", OutputParser: "fetch-json", AllowedRoles: []string{"analyst"},
		TimeoutMaxS: 30, MaxOutputBytes: 4096, RequiresApproval: requiresApproval,
		Version: "1", UsesCredentials: true,
	}
}

func probeManifests() map[string]toolcatalog.Manifest {
	out := map[string]toolcatalog.Manifest{}
	for _, m := range []toolcatalog.Manifest{
		probeManifest(probePasswordHigh, "high", "active", true),
		probeManifest(probePasswordLow, "low", "internal", false),
		probeManifest(probeHash, "low", "internal", false),
		probeManifest(probePrincipal, "low", "internal", false),
	} {
		out[m.Name] = m
	}
	return out
}

type captureSandbox struct {
	mu     sync.Mutex
	specs  []sandbox.ToolRunSpec
	result sandbox.ToolRunResult
	err    error
}

func (s *captureSandbox) ImageID(context.Context, string) (string, error) {
	return "sha256:apt-probe", nil
}

func (s *captureSandbox) EnsureEngagementNetwork(_ context.Context, id, _ string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-eng-" + id, ProxyURL: "http://guard:8080"}, nil
}

func (s *captureSandbox) EnsureResearchNetwork(_ context.Context, id, _ string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-research-" + id, ProxyURL: "http://guard:8080"}, nil
}

func (s *captureSandbox) EnsureOfflineNetwork(_ context.Context, id string) (sandbox.NetworkInfo, error) {
	return sandbox.NetworkInfo{Name: "rt-offline-" + id}, nil
}

func (s *captureSandbox) EnsureL3Network(_ context.Context, _ *store.Store, id, segmentID string) (sandbox.L3NetworkInfo, error) {
	return sandbox.L3NetworkInfo{EngagementID: id, Name: "rt-l3-" + id, SegmentCIDR: "10.20.30.0/24"}, nil
}

func (s *captureSandbox) ListL3Networks(context.Context) ([]sandbox.L3NetworkInfo, error) {
	return nil, nil
}

func (s *captureSandbox) RunTool(_ context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.specs = append(s.specs, spec)
	return s.result, s.err
}

func (s *captureSandbox) specsSnapshot() []sandbox.ToolRunSpec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sandbox.ToolRunSpec(nil), s.specs...)
}

type captureGuard struct{}

func (captureGuard) PushPolicy(context.Context, rtguard.PolicySnapshot) (int64, error) {
	return 1, nil
}

type execFixture struct {
	*injectorFixture
	ex  *toolexec.Executor
	sb  *captureSandbox
	art *artifacts.Store
	eng domain.Engagement
}

func newExecFixture(t *testing.T) *execFixture {
	t.Helper()
	base := newInjectorFixture(t)
	art := &artifacts.Store{
		Records: base.st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     func() time.Time { return base.now },
	}
	sb := &captureSandbox{result: sandbox.ToolRunResult{ContainerID: "cid-cred-exec", ExitCode: 0}}
	eng, err := base.st.GetEngagement(base.ctx, credTestEngagement)
	require.NoError(t, err)
	manifests := probeManifests()
	ex := &toolexec.Executor{
		Store: base.st, Artifacts: art, Sandbox: sb, Guard: captureGuard{},
		Now:          func() time.Time { return base.now },
		ProxySecret:  func(string) string { return "proxy-secret" },
		CredInjector: base.inj, Vault: base.vault, Redactor: vault.NewRedactor(),
		ManifestLookup: func(name string) (toolcatalog.Manifest, bool) {
			m, ok := manifests[name]
			return m, ok
		},
	}
	return &execFixture{injectorFixture: base, ex: ex, sb: sb, art: art, eng: *eng}
}

func (f *execFixture) request(t *testing.T, tool, args, approvalID string) toolexec.ExecuteRequest {
	t.Helper()
	return toolexec.ExecuteRequest{
		Engagement: f.eng,
		Policy: domain.EngagementPolicy{
			EngagementID: credTestEngagement, ApprovalMode: domain.ApprovalModeRiskBased,
			UpdatedAt: f.now,
		},
		RunID: probeRunID, NodeID: probeNodeID, SessionID: probeSessID,
		ToolName: tool, Args: json.RawMessage(args), ApprovalID: approvalID,
	}
}

func (f *execFixture) executeApproved(t *testing.T, tool, args string) toolexec.ExecuteResult {
	t.Helper()
	_, err := f.ex.Execute(f.ctx, f.request(t, tool, args, ""))
	var are *toolexec.ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	require.NotContains(t, are.Approval.ProposedActionJSON, credTestPassword)
	require.NoError(t, f.st.DecideApproval(f.ctx, are.ApprovalID, domain.ApprovalApproved, "approved", f.now))
	res, err := f.ex.Execute(f.ctx, f.request(t, tool, args, are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, are.Approval.ToolInvocationID, res.Invocation.ID)
	return res
}

func TestCredentialInjectionNeverLeaksPlaintext(t *testing.T) {
	f := newExecFixture(t)
	f.addCredential(t, "cred-pw", credTestEngagement, domain.CredentialPassword, []byte(credTestPassword))
	args := `{"credential_ref":"cred-pw"}`
	f.sb.result.Stdout = []byte("user=alice password=" + credTestPassword + " done\n")
	f.sb.result.Stderr = []byte("debug password=" + credTestPassword + "\n")

	res := f.executeApproved(t, probePasswordHigh, args)
	specs := f.sb.specsSnapshot()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Contains(t, string(spec.CredentialFiles["/work/.rt/cred.json"]), credTestPassword)
	require.Equal(t, "/work/.rt/cred.json", onlyCredentialFile(spec))
	require.Equal(t, []string{"/usr/bin/probe", "alice", credTestPassword}, spec.Cmd)
	require.Equal(t, "password", spec.Env["RT_CRED_KIND"])
	require.Equal(t, "alice", spec.Env["RT_CRED_USER"])
	for key, value := range spec.Env {
		require.NotContains(t, value, credTestPassword, "env %s must not contain secret", key)
	}

	storedInv, err := f.st.GetToolInvocation(f.ctx, res.Invocation.ID)
	require.NoError(t, err)
	require.NotContains(t, storedInv.ArgsJSON, credTestPassword)
	require.NotContains(t, storedInv.NormalizedArgvJSON, credTestPassword)
	require.NotContains(t, storedInv.NormalizedArgvJSON, "{{RT_CRED_")
	require.Contains(t, storedInv.ArgsJSON, `"credential_ref":"cred-pw"`)

	approval, err := f.st.GetApproval(f.ctx, storedInv.ApprovalID)
	require.NoError(t, err)
	require.NotContains(t, approval.ProposedActionJSON, credTestPassword)
	require.Contains(t, approval.ProposedActionJSON, "cred-pw")
	require.Contains(t, approval.ProposedActionJSON, `"kind":"password"`)
	require.Contains(t, approval.ProposedActionJSON, `"status":"active"`)

	require.NotContains(t, res.Output, credTestPassword)
	require.NotContains(t, res.Output, "alice")
	require.NotContains(t, string(mustReadArtifact(t, f, storedInv.StdoutArtifactID)), credTestPassword)
	if storedInv.StderrArtifactID != "" {
		require.NotContains(t, string(mustReadArtifact(t, f, storedInv.StderrArtifactID)), credTestPassword)
	}

	uses, err := f.st.ListSecretUses(f.ctx, "cred-pw")
	require.NoError(t, err)
	require.Len(t, uses, 1)
	use := uses[0]
	require.Equal(t, "cred-pw", use.CredentialID)
	require.Equal(t, credTestEngagement, use.EngagementID)
	require.Equal(t, probeRunID, use.RunID)
	require.Equal(t, probeNodeID, use.NodeID)
	require.Equal(t, probeSessID, use.SessionID)
	require.Equal(t, res.Invocation.ID, use.InvocationID)
	require.Equal(t, "tool:"+probePasswordHigh, use.Purpose)
	require.False(t, use.UsedAt.IsZero())

	events, err := f.st.ListEvents(f.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, credTestPassword)
	}
	assertDBHasNoPlaintext(t, f.dbPath, credTestPassword)
	assertSecretUsesHasNoActionID(t, f)
}

func onlyCredentialFile(spec sandbox.ToolRunSpec) string {
	if len(spec.CredentialFiles) != 1 {
		return ""
	}
	for path := range spec.CredentialFiles {
		return path
	}
	return ""
}

func mustReadArtifact(t *testing.T, f *execFixture, id string) []byte {
	t.Helper()
	if id == "" {
		return nil
	}
	data, _, err := f.art.Read(f.ctx, id, 0)
	require.NoError(t, err)
	return data
}

func assertDBHasNoPlaintext(t *testing.T, dbPath, secret string) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(dbPath + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		require.NotContains(t, string(data), secret, "database file %s must not contain plaintext", dbPath+suffix)
	}
}

func assertSecretUsesHasNoActionID(t *testing.T, f *execFixture) {
	t.Helper()
	rows, err := f.st.DB().QueryContext(f.ctx, `PRAGMA table_info(secret_uses)`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt any
		require.NoError(t, rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk))
		require.NotEqual(t, "action_id", name)
	}
	require.NoError(t, rows.Err())
}

func TestMissingOrRevokedCredentialFailsClosed(t *testing.T) {
	f := newExecFixture(t)
	f.addCredential(t, "cred-pw", credTestEngagement, domain.CredentialPassword, []byte(credTestPassword))
	f.addCredential(t, "cred-other", credTestOther, domain.CredentialPassword, []byte("OtherSecret!"))
	f.addCredential(t, "cred-revoked", credTestEngagement, domain.CredentialPassword, []byte("RevokedSecret!"))
	require.NoError(t, f.vault.Revoke(f.ctx, "cred-revoked"))
	f.addCredential(t, "cred-expired", credTestEngagement, domain.CredentialPassword, []byte("ExpiredSecret!"),
		func(in *vault.AddCredentialInput) { in.ValidUntil = f.now.Add(-time.Minute) })
	f.addCredential(t, "cred-aes", credTestEngagement, domain.CredentialAESKey, []byte("AES-SECRET"))

	cases := []struct {
		name string
		tool string
		args string
	}{
		{name: "unknown", tool: probePasswordLow, args: `{"credential_ref":"missing"}`},
		{name: "revoked", tool: probePasswordLow, args: `{"credential_ref":"cred-revoked"}`},
		{name: "expired", tool: probePasswordLow, args: `{"credential_ref":"cred-expired"}`},
		{name: "other engagement", tool: probePasswordLow, args: `{"credential_ref":"cred-other"}`},
		{name: "unsupported kind", tool: probePasswordLow, args: `{"credential_ref":"cred-aes"}`},
		{name: "missing key ref", tool: probePrincipal, args: `{"credential_ref":"cred-pw","key_credential_ref":"missing"}`},
		{name: "cross engagement key ref", tool: probePrincipal, args: `{"credential_ref":"cred-pw","key_credential_ref":"cred-other"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(f.sb.specsSnapshot())
			_, err := f.ex.Execute(f.ctx, f.request(t, tc.tool, tc.args, ""))
			require.Error(t, err)
			require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
			require.Len(t, f.sb.specsSnapshot(), before, "no container may be created")
			for _, secret := range []string{credTestPassword, "OtherSecret!", "RevokedSecret!", "ExpiredSecret!", "AES-SECRET"} {
				require.NotContains(t, err.Error(), secret)
			}
			events, err := f.st.ListEvents(f.ctx, nil, 0, 1000)
			require.NoError(t, err)
			denied := 0
			for _, ev := range events {
				if ev.Kind == "credential_denied" {
					denied++
					for _, secret := range []string{credTestPassword, "OtherSecret!", "RevokedSecret!", "ExpiredSecret!"} {
						require.NotContains(t, ev.PayloadJSON, secret)
					}
				}
			}
			require.Greater(t, denied, 0)
		})
	}

	invs, err := f.st.ListToolInvocationsByRun(f.ctx, probeRunID)
	require.NoError(t, err)
	require.NotEmpty(t, invs)
	for _, inv := range invs {
		require.Equal(t, domain.InvocationFailed, inv.Status)
	}
}

func TestHashOnlyCredentialFailsClosedForPasswordBuilder(t *testing.T) {
	f := newExecFixture(t)
	hash := "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
	f.addCredential(t, "cred-hash", credTestEngagement, domain.CredentialNTLMHash, []byte(hash))

	_, err := f.ex.Execute(f.ctx, f.request(t, probePasswordLow, `{"credential_ref":"cred-hash"}`, ""))
	require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
	require.Contains(t, err.Error(), "password_required_for_hash_only")
	require.Empty(t, f.sb.specsSnapshot(), "hash-only credential must not reach a password builder")

	res, err := f.ex.Execute(f.ctx, f.request(t, probeHash, `{"credential_ref":"cred-hash"}`, ""))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := f.sb.specsSnapshot()
	require.Len(t, specs, 1)
	require.Equal(t, []string{"/usr/bin/probe", "alice", hash}, specs[0].Cmd)
	require.NotContains(t, specs[0].Env["RT_CRED_KIND"], hash)
	stored, err := f.st.GetToolInvocation(f.ctx, res.Invocation.ID)
	require.NoError(t, err)
	require.NotContains(t, stored.NormalizedArgvJSON, hash)
	require.NotContains(t, stored.ArgsJSON, hash)

	f.addCredential(t, "cred-pw", credTestEngagement, domain.CredentialPassword, []byte(credTestPassword))
	_, err = f.ex.Execute(f.ctx, f.request(t, probeHash, `{"credential_ref":"cred-pw"}`, ""))
	require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
	require.Contains(t, err.Error(), "nthash_required_for_password_only")
}

func TestCredentialInjectionCcacheKeytabCertificateAndSecretUseCount(t *testing.T) {
	f := newExecFixture(t)
	f.addCredential(t, "cred-ccache", credTestEngagement, domain.CredentialCCache, []byte("CCACHE-BYTES"))
	f.addCredential(t, "cred-keytab", credTestEngagement, domain.CredentialKeytab, []byte("KEYTAB-BYTES"))
	f.addCredential(t, "cred-cert", credTestEngagement, domain.CredentialCertificate, []byte("PFX-BYTES"))
	f.addCredential(t, "cred-cert-pw", credTestEngagement, domain.CredentialPassword, []byte("CertPass!"))

	res, err := f.ex.Execute(f.ctx, f.request(t, probePrincipal, `{"credential_ref":"cred-ccache"}`, ""))
	require.NoError(t, err)
	specs := f.sb.specsSnapshot()
	require.Len(t, specs, 1)
	require.Equal(t, []byte("CCACHE-BYTES"), specs[0].CredentialFiles["/work/.rt/ccache"])
	require.Equal(t, "/work/.rt/ccache", specs[0].Env["KRB5CCNAME"])
	require.Equal(t, "ccache", specs[0].Env["RT_CRED_KIND"])
	uses, err := f.st.ListSecretUses(f.ctx, "cred-ccache")
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, res.Invocation.ID, uses[0].InvocationID)

	_, err = f.ex.Execute(f.ctx, f.request(t, probePrincipal, `{"credential_ref":"cred-keytab"}`, ""))
	require.NoError(t, err)
	specs = f.sb.specsSnapshot()
	require.Equal(t, []byte("KEYTAB-BYTES"), specs[1].CredentialFiles["/work/.rt/keytab"])
	require.Equal(t, "/work/.rt/keytab", specs[1].Env["KRB5_KTNAME"])

	res, err = f.ex.Execute(f.ctx, f.request(t, probePrincipal,
		`{"credential_ref":"cred-cert","cert_password_credential_ref":"cred-cert-pw"}`, ""))
	require.NoError(t, err)
	specs = f.sb.specsSnapshot()
	require.Equal(t, []byte("PFX-BYTES"), specs[2].CredentialFiles["/work/.rt/cert.pfx"])
	require.Contains(t, string(specs[2].CredentialFiles["/work/.rt/cred.json"]), `"cert_password":"CertPass!"`)
	for _, value := range specs[2].Env {
		require.NotContains(t, value, "CertPass!")
		require.NotContains(t, value, "PFX-BYTES")
	}
	uses, err = f.st.ListSecretUses(f.ctx, "cred-cert")
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, res.Invocation.ID, uses[0].InvocationID)
	passUses, err := f.st.ListSecretUses(f.ctx, "cred-cert-pw")
	require.NoError(t, err)
	require.Len(t, passUses, 1)
	require.Equal(t, res.Invocation.ID, passUses[0].InvocationID)
	require.NotContains(t, string(specs[2].CredentialFiles["/work/.rt/cred.json"]), "PFX-BYTES")
	require.False(t, strings.Contains(onlyCredentialFile(specs[0]), "/work/creds/"))
}

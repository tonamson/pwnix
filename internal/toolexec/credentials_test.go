package toolexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

type redactionTestError struct {
	message string
}

func (e *redactionTestError) Error() string {
	return e.message
}

const (
	packCredUser        = "packalice"
	packCredDomain      = "PACKCORP"
	packCredPassword    = "S3cr3t-P@ssw0rd-77"
	packCredNTHash      = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
	packCredFileContent = "PRIVATE-KEY-MATERIAL-998877"
)

type fakeCredentialResolver struct {
	mu        sync.Mutex
	materials map[string]CredentialMaterial
	err       error
	calls     []string
}

func (f *fakeCredentialResolver) ResolveCredential(_ context.Context, engagementID, credentialRef string) (CredentialMaterial, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, engagementID+":"+credentialRef)
	if f.err != nil {
		return CredentialMaterial{}, f.err
	}
	m, ok := f.materials[credentialRef]
	if !ok {
		return CredentialMaterial{}, ErrCredentialUnavailable
	}
	if m.Files != nil {
		files := make(map[string][]byte, len(m.Files))
		for k, v := range m.Files {
			files[k] = append([]byte(nil), v...)
		}
		m.Files = files
	}
	return m, nil
}

func (f *fakeCredentialResolver) callsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func credTestMaterial() CredentialMaterial {
	return CredentialMaterial{
		User:     packCredUser,
		Domain:   packCredDomain,
		Password: packCredPassword,
		NTHash:   packCredNTHash,
		Files:    map[string][]byte{"id_key": []byte(packCredFileContent)},
	}
}

func TestCredentialPlaceholderRuntimeSubstitutionAndRedaction(t *testing.T) {
	withPackManifest(t, packCredManifest(t))
	h := newHarness(t)
	resolver := &fakeCredentialResolver{materials: map[string]CredentialMaterial{"cred-1": credTestMaterial()}}
	h.ex.CredentialResolver = resolver

	req := packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, "")
	are := h.requireApproval(req)
	approval := are.Approval
	secrets := []string{packCredUser, packCredDomain, packCredPassword, packCredNTHash, packCredFileContent, "{{PWNIX_CRED_"}

	require.NotContains(t, approval.ProposedActionJSON, packCredPassword)
	require.NotContains(t, approval.ProposedActionJSON, packCredNTHash)
	require.NotContains(t, approval.ProposedActionJSON, "{{PWNIX_CRED_")
	require.Contains(t, approval.ProposedActionJSON, "<credential_ref>")

	inv, err := h.records.GetToolInvocation(h.ctx, approval.ToolInvocationID)
	require.NoError(t, err)
	require.NotContains(t, inv.NormalizedArgvJSON, "{{PWNIX_CRED_")
	require.NotContains(t, inv.NormalizedArgvJSON, packCredPassword)
	require.Contains(t, inv.NormalizedArgvJSON, "<credential_ref>")
	require.Contains(t, inv.ArgsJSON, `"credential_ref":"cred-1"`)
	require.Empty(t, resolver.callsSnapshot(), "resolver must not run before approved execution")

	h.approve(approval.ID)
	stdout := fmt.Sprintf(
		`{"user":"%s","domain":"%s","password":"%s","hash":"%s","file":"%s","token":"token=sk-live-abcdef123456","auth":"Bearer abc.def.ghi"}`,
		packCredUser, packCredDomain, packCredPassword, packCredNTHash, packCredFileContent,
	)
	stderr := fmt.Sprintf("stderr password=%s hash=%s", packCredPassword, packCredNTHash)
	collected := fmt.Sprintf(`{"user":"%s","password":"%s","file":"%s"}`, packCredUser, packCredPassword, packCredFileContent)
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-cred",
		ExitCode:    0,
		Stdout:      []byte(stdout),
		Stderr:      []byte(stderr),
		CollectedFiles: []sandbox.CollectedFile{
			{Path: "/work/out/report.json", Data: []byte(collected)},
		},
	})

	res, err := h.ex.Execute(h.ctx, packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, approval.ID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	require.Equal(t, []string{testEngagementID + ":cred-1"}, resolver.callsSnapshot())

	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	spec := specs[0]
	require.Equal(t, []string{
		"/usr/bin/packprobe",
		"-u", packCredUser,
		"-d", packCredDomain,
		"-p", packCredPassword,
		"-H", packCredNTHash,
	}, spec.Cmd)
	require.Len(t, spec.CredentialFiles, 1)
	for path, data := range spec.CredentialFiles {
		require.True(t, strings.HasPrefix(path, "/work/creds/"), "credential path %q must be under /work/creds", path)
		require.Greater(t, len(path), len("/work/creds/"))
		require.NotContains(t, path, "id_key")
		require.Equal(t, []byte(packCredFileContent), data)
	}
	require.Nil(t, spec.Files)
	require.Nil(t, spec.ReadOnlyFiles)

	// Stored invocation/approval/events/artifacts/outputs must be secret-free.
	storedInv, err := h.records.GetToolInvocation(h.ctx, res.Invocation.ID)
	require.NoError(t, err)
	require.NotContains(t, storedInv.NormalizedArgvJSON, "{{PWNIX_CRED_")
	require.NotContains(t, storedInv.NormalizedArgvJSON, packCredPassword)
	require.Contains(t, storedInv.NormalizedArgvJSON, "<credential_ref>")
	require.Contains(t, storedInv.ArgsJSON, `"credential_ref":"cred-1"`)

	storedApproval, err := h.records.GetApproval(h.ctx, approval.ID)
	require.NoError(t, err)
	require.NotContains(t, storedApproval.ProposedActionJSON, "{{PWNIX_CRED_")
	require.NotContains(t, storedApproval.ProposedActionJSON, packCredPassword)

	require.NotContains(t, res.Output, packCredPassword)
	require.NotContains(t, res.Output, packCredNTHash)
	require.NotContains(t, res.Output, packCredUser)
	require.NotContains(t, res.Output, "sk-live-abcdef123456")
	require.Contains(t, res.Output, "<redacted>")

	var collectedArt *domain.Artifact
	for i := range res.Artifacts {
		if res.Artifacts[i].Provenance == "tool:"+packCredTool+":out:report.json" {
			collectedArt = &res.Artifacts[i]
			break
		}
	}
	require.NotNil(t, collectedArt)
	require.Equal(t, domain.ArtifactUntrusted, collectedArt.Trust)
	collectedData, _, err := h.art.Read(h.ctx, collectedArt.ID, 0)
	require.NoError(t, err)
	require.NotContains(t, string(collectedData), packCredPassword)
	require.NotContains(t, string(collectedData), packCredUser)
	require.NotContains(t, string(collectedData), packCredFileContent)
	require.Contains(t, string(collectedData), "<redacted>")

	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		require.NotContains(t, storedInv.ArgsJSON, secret)
		require.NotContains(t, storedInv.NormalizedArgvJSON, secret)
		require.NotContains(t, storedApproval.ProposedActionJSON, secret)
		require.NotContains(t, res.Output, secret)
	}
	requireNoSecretAnywhere(t, h, packCredUser, packCredDomain, packCredPassword, packCredNTHash, packCredFileContent, "sk-live-abcdef123456", "abc.def.ghi")
}

func TestCredentialResolverUnavailableDeniesBeforeRun(t *testing.T) {
	withPackManifest(t, packCredManifest(t))
	h := newHarness(t)
	h.ex.CredentialResolver = nil

	_, err := h.ex.Execute(h.ctx, packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, ""))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Contains(t, err.Error(), "credential_unavailable")
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
	approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, aerr)
	require.Empty(t, approvals)
	invs, ierr := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, ierr)
	require.Empty(t, invs)

	evs := eventsOfKind(allRunEvents(t, h), "credential_unavailable")
	require.Len(t, evs, 1)
	require.Contains(t, evs[0].PayloadJSON, packCredTool)
	require.NotContains(t, evs[0].PayloadJSON, "resolver error")
}

func TestCredentialResolverErrorFailsClosedBeforeContainer(t *testing.T) {
	withPackManifest(t, packCredManifest(t))
	h := newHarness(t)
	h.ex.CredentialResolver = &fakeCredentialResolver{
		err: errors.New("vault backend exploded with password=resolver-secret-value"),
	}
	are := h.requireApproval(packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, ""))
	h.approve(are.ApprovalID)
	res, err := h.ex.Execute(h.ctx, packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, are.ApprovalID))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.NotContains(t, err.Error(), "resolver-secret-value")
	require.NotContains(t, err.Error(), "password=")
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())

	stored, serr := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
	require.NoError(t, serr)
	require.Equal(t, domain.InvocationFailed, stored.Status)
	evs := eventsOfKind(allRunEvents(t, h), "credential_unavailable")
	require.NotEmpty(t, evs)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "resolver-secret-value")
	}
}

func TestCredentialHashOnlyAndEmptyMaterialFailClosed(t *testing.T) {
	t.Run("hash-only fails when password placeholder required", func(t *testing.T) {
		withPackManifest(t, packCredManifest(t))
		h := newHarness(t)
		h.ex.CredentialResolver = &fakeCredentialResolver{
			materials: map[string]CredentialMaterial{
				"cred-1": {User: "hashuser", Domain: "HASHDOM", NTHash: packCredNTHash},
			},
		}
		are := h.requireApproval(packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Contains(t, strings.ToLower(err.Error()), "password")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Empty(t, h.sb.getNetworkCalls())
		require.NotEmpty(t, eventsOfKind(allRunEvents(t, h), "credential_unavailable"))
	})

	t.Run("empty material fails closed", func(t *testing.T) {
		withPackManifest(t, packCredManifest(t))
		h := newHarness(t)
		h.ex.CredentialResolver = &fakeCredentialResolver{
			materials: map[string]CredentialMaterial{"cred-1": {}},
		}
		are := h.requireApproval(packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, are.ApprovalID))
		require.Error(t, err)
		require.ErrorIs(t, err, ErrCredentialUnavailable)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})
}

func TestCredentialFilesBounds(t *testing.T) {
	tooMany := map[string][]byte{}
	for i := 0; i < 9; i++ {
		tooMany[fmt.Sprintf("f%d", i)] = []byte("x")
	}
	bigFile := map[string][]byte{"big": make([]byte, 1<<20+1)}
	tooBigTotal := map[string][]byte{}
	for i := 0; i < 5; i++ {
		tooBigTotal[fmt.Sprintf("f%d", i)] = make([]byte, 1<<20)
	}
	cases := []struct {
		name  string
		files map[string][]byte
	}{
		{name: "too many files", files: tooMany},
		{name: "per file over 1 MiB", files: bigFile},
		{name: "total over 4 MiB", files: tooBigTotal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withPackManifest(t, packCredManifest(t))
			h := newHarness(t)
			h.ex.CredentialResolver = &fakeCredentialResolver{
				materials: map[string]CredentialMaterial{
					"cred-1": {User: "u", Domain: "d", Password: "p", Files: tc.files},
				},
			}
			are := h.requireApproval(packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, ""))
			h.approve(are.ApprovalID)
			res, err := h.ex.Execute(h.ctx, packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, are.ApprovalID))
			require.Error(t, err)
			require.ErrorIs(t, err, ErrCredentialUnavailable)
			require.Contains(t, strings.ToLower(err.Error()), "credential")
			require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
			require.Empty(t, h.sb.getRunSpecs())
		})
	}
}

func TestProxyPlaceholderRuntimeOnlyAndRedacted(t *testing.T) {
	t.Run("proxy substitution and stored argv redaction", func(t *testing.T) {
		withPackManifest(t, packProxyManifest(t, "proxy"))
		h := newHarness(t)
		req := packRequest(h, packProxyTool, `{"target":"example.com"}`, "")
		are := h.requireApproval(req)
		require.NotContains(t, are.Approval.ProposedActionJSON, "{{PWNIX_PROXY_URL}}")
		require.NotContains(t, are.Approval.ProposedActionJSON, "proxy-secret")
		require.Contains(t, are.Approval.ProposedActionJSON, "<redacted>")
		inv, err := h.records.GetToolInvocation(h.ctx, are.Approval.ToolInvocationID)
		require.NoError(t, err)
		require.NotContains(t, inv.NormalizedArgvJSON, "{{PWNIX_PROXY_URL}}")
		require.NotContains(t, inv.NormalizedArgvJSON, "proxy-secret")
		require.Contains(t, inv.NormalizedArgvJSON, "<redacted>")

		h.approve(are.ApprovalID)
		proxyURL := "http://eng-1:proxy-secret-eng-1@rtguard:8080"
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-proxy",
			ExitCode:    0,
			Stdout:      []byte("proxy=" + proxyURL + " secret=proxy-secret-eng-1\n"),
		})
		res, err := h.ex.Execute(h.ctx, packRequest(h, packProxyTool, `{"target":"example.com"}`, are.ApprovalID))
		require.NoError(t, err)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, []string{
			"/usr/bin/packprobe", "--proxy", proxyURL, "--target", "example.com",
		}, specs[0].Cmd)
		require.NotContains(t, res.Output, "proxy-secret-eng-1")
		require.NotContains(t, res.Output, proxyURL)
		require.Contains(t, res.Output, "<redacted>")
		stdoutData, _, err := h.art.Read(h.ctx, res.Invocation.StdoutArtifactID, 0)
		require.NoError(t, err)
		require.NotContains(t, string(stdoutData), "proxy-secret-eng-1")
		require.NoError(t, err)
		requireNoSecretAnywhere(t, h, "proxy-secret-eng-1", proxyURL)
	})

	t.Run("proxy placeholder unavailable for offline fails before container", func(t *testing.T) {
		withPackManifest(t, packProxyManifest(t, "offline"))
		h := newHarness(t)
		are := h.requireApproval(packRequest(h, packProxyTool, `{"target":"example.com"}`, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packProxyTool, `{"target":"example.com"}`, are.ApprovalID))
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "proxy")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})
}

func TestCredentialApprovalHashBindsCredentialScopeAndLimitsProposal(t *testing.T) {
	m := packCredManifest(t)
	m.SandboxLimits = &toolcatalog.SandboxLimits{MemoryBytes: 512 << 20, NanoCPUs: 0.5, PidsLimit: 2048}
	withPackManifest(t, m)
	h := newHarness(t)
	h.ex.CredentialResolver = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
		"cred-1": credTestMaterial(),
		"cred-2": credTestMaterial(),
	}}
	are1 := h.requireApproval(packRequest(h, packCredTool, `{"credential_ref":"cred-1"}`, ""))
	are2 := h.requireApproval(packRequest(h, packCredTool, `{"credential_ref":"cred-2"}`, ""))
	require.NotEqual(t, are1.Approval.InvocationHash, are2.Approval.InvocationHash)
	require.Contains(t, are1.Approval.ProposedActionJSON, `"sandbox_limits"`)
	require.Contains(t, are1.Approval.ProposedActionJSON, `"pids_limit":1024`)
	require.Contains(t, are1.Approval.ProposedActionJSON, `"pids_limit_requested":2048`)
}

func jsonEscapedInteriorForTest(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(b), 2)
	return string(b[1 : len(b)-1])
}

func TestRunRedactorOneCharAndMarkerSubstringSecrets(t *testing.T) {
	t.Run("one char secret", func(t *testing.T) {
		r := newRunRedactor("x")
		out := r.RedactString("value=x xx <redacted> <credential_ref>")
		require.NotContains(t, out, "x")
		require.Contains(t, out, "<redacted>")
		require.Contains(t, out, "<credential_ref>")
	})

	t.Run("marker substring secret red", func(t *testing.T) {
		r := newRunRedactor("red")
		simple := r.RedactString("value=red")
		require.NotEqual(t, "value=red", simple)
		require.Contains(t, simple, "<hidden>")
		require.NotContains(t, strings.ToLower(simple), "red")

		out := r.RedactString("value=red marker=<redacted> ref=<credential_ref>")
		require.NotContains(t, out, "value=red")
		require.Contains(t, out, "marker=<redacted>")
		require.Contains(t, out, "ref=<credential_ref>")
		// Existing redaction marker is protected, not re-redacted/corrupted.
		require.Equal(t, "marker=<redacted>", strings.TrimSpace(r.RedactString("marker=<redacted>")))
	})

	t.Run("marker substring secret act", func(t *testing.T) {
		r := newRunRedactor("act")
		out := r.RedactString("value=act marker=<redacted> ref=<credential_ref>")
		require.NotContains(t, out, "value=act")
		require.Contains(t, out, "marker=<redacted>")
		require.Contains(t, out, "ref=<credential_ref>")
	})

	t.Run("secret equals marker", func(t *testing.T) {
		r := newRunRedactor("<redacted>")
		in := "value=<redacted> ref=<credential_ref>"
		out1 := r.RedactString(in)
		out2 := r.RedactString(in)
		require.Equal(t, out1, out2, "redaction must be deterministic")
		require.NotContains(t, out1, "<redacted>")
		require.Contains(t, out1, "<hidden>")
		require.Contains(t, out1, "ref=<credential_ref>")
	})
}

func TestRunRedactorProtectsJSONKeysAndStructuralMarkers(t *testing.T) {
	r := newRunRedactor("user", "cred")
	in := `{"users":[{"user":"user","label":"user account","ref":"<credential_ref>"}]} value=cred`
	out := r.RedactString(in)
	require.Contains(t, out, `"users":[{"user":"<redacted>","label":"<redacted> account","ref":"<credential_ref>"}]`)
	require.NotContains(t, out, `"<redacted>s"`)
	require.Contains(t, out, "value=<redacted>")
}

func TestRunRedactorEscapedQuotedAndNewlineSecrets(t *testing.T) {
	secret := "p\"a\\ss\nword<&>"
	r := newRunRedactor(secret)
	escaped := jsonEscapedInteriorForTest(t, secret)

	encoded, err := json.Marshal(map[string]string{"password": secret, "echo": secret})
	require.NoError(t, err)
	outJSON := r.RedactString(string(encoded))
	require.NotContains(t, outJSON, secret)
	require.NotContains(t, outJSON, escaped)
	require.NotContains(t, outJSON, `word<&>`)
	require.Contains(t, outJSON, "<redacted>")

	outRaw := r.RedactString("value=" + secret)
	require.NotContains(t, outRaw, secret)
	require.Contains(t, outRaw, "<redacted>")
}

func TestCredentialSecretValuesAndRedactionIncludeLargeAndBinaryFiles(t *testing.T) {
	bigText := "BIG_FILE_PREFIX_5e1" + strings.Repeat("A", 5000) + "\n\"quoted\"\\tail"
	binary := []byte{0x00, 0xff, 0xfe, 0x01, 'b', 'i', 'n', 's', 'e', 'c', 'r', 'e', 't', 0x80}
	material := CredentialMaterial{
		User:  "red",
		Files: map[string][]byte{"big": []byte(bigText), "bin": binary},
	}
	values := credentialSecretValues(material)
	require.Contains(t, values, "red")
	require.Contains(t, values, bigText)
	require.Contains(t, values, string(binary))

	r := newRunRedactor(values...)
	escapedBig := jsonEscapedInteriorForTest(t, bigText)
	out := r.RedactString("text=" + bigText + "\njson=" + escapedBig)
	require.NotContains(t, out, "BIG_FILE_PREFIX_5e1")
	require.NotContains(t, out, bigText)
	require.NotContains(t, out, escapedBig)

	rawOut := r.RedactBytes(append(append([]byte("pre"), binary...), []byte("post")...))
	require.False(t, bytes.Contains(rawOut, binary))
	require.True(t, bytes.Contains(rawOut, []byte("pre")))
	require.True(t, bytes.Contains(rawOut, []byte("post")))
}

func TestRedactErrorSanitizesWrappedChain(t *testing.T) {
	sentinel := errors.New("sentinel")
	secret := "SECRET-LEAK-123"
	original := fmt.Errorf("outer %w: %s", sentinel, &redactionTestError{message: "token=" + secret})
	r := newRunRedactor(secret)

	err := redactError(original, r)
	require.Error(t, err)
	require.ErrorIs(t, err, sentinel)
	require.NotContains(t, err.Error(), secret)
	unwrapped := errors.Unwrap(err)
	require.NotNil(t, unwrapped)
	require.NotContains(t, unwrapped.Error(), secret)
	var typed *redactionTestError
	require.False(t, errors.As(err, &typed))
	require.NotContains(t, fmt.Sprintf("%+v", err), secret)

	plain := &redactionTestError{message: "plain failure"}
	require.True(t, redactError(plain, r) == plain)
}

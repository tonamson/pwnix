package cryptotools

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/impactproof"
	"pwnix/internal/policy"
)

const testEVMPrivateKeySentinel = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"

func TestCryptoToolSpecsStrictAndRegistered(t *testing.T) {
	require.NoError(t, EnsureRegistered())
	require.NoError(t, EnsureRegistered(), "EnsureRegistered must be idempotent")

	expected := map[string]struct {
		roles      []string
		risk       string
		class      policy.ToolClass
		approval   bool
		approvalCl string
		required   []string
		props      []string
	}{
		ToolKeyScan: {
			roles:      []string{"exploit", "rea_analyst", "lab_replay", "verifier"},
			risk:       "medium",
			class:      policy.ClassCryptoDiscovery,
			approval:   false,
			approvalCl: policy.ApprovalClassCryptoDiscovery,
			required:   []string{"engagement_id", "source"},
			props:      []string{"engagement_id", "run_id", "node_id", "artifact_id", "source", "path", "kind_hint", "password_ref"},
		},
		ToolWalletInspect: {
			roles:      []string{"exploit", "verifier"},
			risk:       "low",
			class:      policy.ClassCryptoDiscovery,
			approval:   false,
			approvalCl: policy.ApprovalClassCryptoDiscovery,
			required:   []string{"proof_id"},
			props:      []string{"proof_id"},
		},
		ToolSweepPlan: {
			roles:      []string{"exploit"},
			risk:       "high",
			class:      policy.ClassCryptoTransfer,
			approval:   false,
			approvalCl: policy.ApprovalClassCryptoTransfer,
			required:   []string{"proof_id", "destination_id"},
			props:      []string{"proof_id", "destination_id", "token_allowlist"},
		},
		ToolSweepExecute: {
			roles:      []string{"exploit"},
			risk:       "critical",
			class:      policy.ClassCryptoTransfer,
			approval:   true,
			approvalCl: policy.ApprovalClassCryptoTransfer,
			required:   []string{"proof_id", "plan_id", "intent_hash", "approval_id", "approval_hash"},
			props:      []string{"proof_id", "plan_id", "intent_hash", "approval_id", "approval_hash", "confirmation_approval_id", "confirmation_hash", "dry_run"},
		},
		ToolSweepVerify: {
			roles:      []string{"verifier"},
			risk:       "low",
			class:      policy.ClassCryptoDiscovery,
			approval:   false,
			approvalCl: policy.ApprovalClassCryptoDiscovery,
			required:   []string{"proof_id"},
			props:      []string{"proof_id", "transfer_id"},
		},
		ToolCapabilityProbe: {
			roles:      []string{"recon", "exploit"},
			risk:       "low",
			class:      policy.ClassCryptoDiscovery,
			approval:   false,
			approvalCl: policy.ApprovalClassCryptoDiscovery,
			required:   []string{"engagement_id"},
			props:      []string{"engagement_id", "chain", "network"},
		},
	}

	names := make([]string, 0, len(expected))
	for name := range expected {
		names = append(names, name)
	}
	for _, name := range []string{ToolKeyScan, ToolWalletInspect, ToolSweepPlan, ToolSweepExecute, ToolSweepVerify, ToolCapabilityProbe} {
		want := expected[name]
		spec, ok := engine.LookupInternalTool(name)
		require.True(t, ok, "missing registered tool %s", name)
		require.False(t, spec.AdditionalProperties, "%s must keep additionalProperties=false", name)
		require.NotEmpty(t, spec.AllowedRoles)
		require.ElementsMatch(t, want.roles, spec.AllowedRoles)
		require.ElementsMatch(t, want.roles, spec.Roles)
		require.NotEmpty(t, spec.Description)
		require.NotNil(t, spec.Validate)
		require.NotNil(t, spec.Sanitize)
		require.NotNil(t, spec.PolicyMeta)
		require.NotNil(t, spec.Execute)

		meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
		require.NoError(t, err, name)
		require.Equal(t, name, meta.Name)
		require.Equal(t, policy.PackCrypto, meta.Pack)
		require.Equal(t, want.class, meta.Class)
		require.Equal(t, want.risk, meta.Risk)
		require.Equal(t, want.approval, meta.RequiresApproval)
		require.Equal(t, want.approvalCl, meta.ApprovalClass)
		require.Equal(t, "local", meta.NetworkMode)

		var schema map[string]any
		require.NoError(t, json.Unmarshal(spec.Schema, &schema), name)
		require.Equal(t, "object", schema["type"])
		require.Equal(t, false, schema["additionalProperties"], name)
		props, ok := schema["properties"].(map[string]any)
		require.True(t, ok, name)
		require.ElementsMatch(t, want.props, mapKeysOf(props), name)
		reqAny, ok := schema["required"].([]any)
		require.True(t, ok, name)
		var req []string
		for _, v := range reqAny {
			req = append(req, v.(string))
		}
		require.ElementsMatch(t, want.required, req, name)
	}

	exec, ok := engine.LookupInternalTool(ToolSweepExecute)
	require.True(t, ok)
	require.True(t, exec.RequiresApproval)
	execMeta, err := exec.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, policy.ToolClass("crypto_transfer"), execMeta.Class)
	require.NotContains(t, exec.AllowedRoles, "lab_replay")

	// No duplicate crypto names appear in the shared registry.
	seen := map[string]int{}
	for _, spec := range engine.ListInternalTools("") {
		if strings.HasPrefix(spec.Name, "crypto_") {
			seen[spec.Name]++
		}
	}
	for _, name := range names {
		require.Equal(t, 1, seen[name], "duplicate registry entry for %s", name)
	}
	require.Len(t, seen, 6)
}

func mapKeysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestDecodeStrictRejectsUnknownFields(t *testing.T) {
	var args KeyScanArgs
	require.ErrorContains(t, DecodeStrict(json.RawMessage(`{"engagement_id":"eng-1","source":"config","extra":true}`), &args), "unknown field")
	require.ErrorContains(t, DecodeStrict(json.RawMessage(`{"engagement_id":"eng-1","source":"config"} {"extra":1}`), &args), "trailing")
	require.Error(t, DecodeStrict(json.RawMessage(``), &args))
	require.Error(t, DecodeStrict(json.RawMessage(`null`), &args))
	require.NoError(t, DecodeStrict(json.RawMessage(`{"engagement_id":"eng-1","source":"config"}`), &args))

	require.NoError(t, EnsureRegistered())
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{ToolKeyScan, `{"engagement_id":"eng-1","source":"config","unknown":1}`},
		{ToolWalletInspect, `{"proof_id":"proof-1","rpc_url":"http://127.0.0.1:8545"}`},
		{ToolSweepPlan, `{"proof_id":"proof-1","destination_id":"dst-1","rpc_url":"http://127.0.0.1:8545"}`},
		{ToolSweepExecute, `{"proof_id":"proof-1","plan_id":"plan-1","intent_hash":"sha256:` + strings.Repeat("a", 64) + `","approval_id":"ap-1","approval_hash":"` + strings.Repeat("b", 64) + `","extra":"x"}`},
		{ToolSweepVerify, `{"proof_id":"proof-1","extra":true}`},
		{ToolCapabilityProbe, `{"engagement_id":"eng-1","command":"id"}`},
	} {
		spec, ok := engine.LookupInternalTool(tc.name)
		require.True(t, ok)
		_, err := spec.Validate(json.RawMessage(tc.raw))
		require.Error(t, err, tc.name)
		require.Contains(t, err.Error(), "unknown field", tc.name)
	}

	// Trailing content is rejected for every tool validator.
	spec, _ := engine.LookupInternalTool(ToolKeyScan)
	_, err := spec.Validate(json.RawMessage(`{"engagement_id":"eng-1","source":"config"} trailing`))
	require.Error(t, err)

	// Raw key material and passphrases are rejected without echoing the value.
	bareHex := strings.Repeat("ab", 32)
	solanaSecret := strings.Repeat("Base58", 16)
	solanaKeypair := "[" + strings.Repeat("1,", 63) + "1]"
	xprv := "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
	wif := "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	b64Key := base64.StdEncoding.EncodeToString(bytesOf(0x41, 32))
	require.Len(t, b64Key, 44)
	b64Key48 := base64.StdEncoding.EncodeToString(bytesOf(0x42, 36))
	require.Len(t, b64Key48, 48)
	b64Key52 := base64.StdEncoding.EncodeToString(bytesOf(0x43, 38))
	require.Len(t, b64Key52, 52)
	b64Key44Raw := base64.RawStdEncoding.EncodeToString(bytesOf(0x41, 33))
	require.Len(t, b64Key44Raw, 44)
	b64Key43RawURL := base64.RawURLEncoding.EncodeToString(bytesOf(0x41, 32))
	require.Len(t, b64Key43RawURL, 43)
	for _, tok := range []string{b64Key, b64Key48, b64Key52, b64Key44Raw, b64Key43RawURL} {
		require.True(t, isSecretLike(tok), "base64 secret %d chars must be detected", len(tok))
	}
	require.True(t, isSecretLike("password=hunter2"))
	require.True(t, isSecretLike("Authorization: Bearer bearer-secret-token"))
	sentinels := []string{
		testEVMPrivateKeySentinel, bareHex, solanaSecret, solanaKeypair, xprv, wif, mnemonic,
		b64Key, b64Key48, b64Key52, b64Key44Raw, b64Key43RawURL,
		"PROD{v5_t9_synthetic_product_flag}", "ACME{v5_t9_synthetic_hint_flag}", "127.0.0.1",
		"hunter2", "supersecret-value", "tok-abc123", "ak-123456", "bearer-secret-token",
		"suffix-token", "correct", "horse", "battery", "staple", "abc\\\"def", "abc\\'def",
	}
	for _, raw := range []string{
		`{"engagement_id":"eng-1","source":"config","path":"` + testEVMPrivateKeySentinel + `"}`,
		`{"engagement_id":"eng-1","source":"config","path":"config/` + bareHex + `"}`,
		`{"engagement_id":"eng-1","source":"config","password_ref":"` + solanaSecret + `"}`,
		`{"engagement_id":"eng-2","source":"config","password_ref":"` + xprv + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"` + solanaKeypair + `"}`,
		`{"engagement_id":"eng-1","source":"config","path":"` + wif + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"` + mnemonic + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"` + b64Key + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"` + b64Key48 + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"` + b64Key52 + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"` + b64Key44Raw + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"` + b64Key43RawURL + `"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"PROD{v5_t9_synthetic_product_flag}"}`,
		`{"engagement_id":"eng-1","source":"config","kind_hint":"ACME{v5_t9_synthetic_hint_flag}"}`,
		`{"engagement_id":"eng-1","source":"config","password_ref":"password=hunter2"}`,
		`{"engagement_id":"eng-1","source":"http://127.0.0.1:8545"}`,
	} {
		_, err := spec.Validate(json.RawMessage(raw))
		require.Error(t, err)
		for _, sentinel := range sentinels {
			require.NotContains(t, err.Error(), sentinel)
		}
	}
	// Product flag formats in any string field fail without echoing.
	for _, flag := range []string{"PROD{v5_t9_synthetic_product_flag}", "ACME{v5_t9_synthetic_hint_flag}"} {
		raw := `{"engagement_id":"eng-1","source":"` + flag + `"}`
		_, err := spec.Validate(json.RawMessage(raw))
		require.Error(t, err)
		require.NotContains(t, err.Error(), flag)
	}

	// sanitizeErrorText redacts all secret/flag classes from provider errors,
	// including whole assignment values (password=hunter2) and 44-char base64.
	dirty := strings.Join([]string{
		"evm=" + testEVMPrivateKeySentinel,
		"hex=" + bareHex,
		"solana=" + solanaSecret,
		"keypair=" + solanaKeypair,
		"xprv=" + xprv,
		"wif=" + wif,
		"mnemonic=" + mnemonic,
		"flag=PROD{v5_t9_synthetic_product_flag}",
		"hint=ACME{v5_t9_synthetic_hint_flag}",
		"blob=" + b64Key,
		"password=hunter2",
		"secret=supersecret-value",
		"token=tok-abc123",
		"api_key=ak-123456",
		"Authorization: Bearer bearer-secret-token",
		`{"password":"hunter2"}`,
	}, " ")
	clean := sanitizeErrorText(dirty)
	for _, sentinel := range sentinels {
		require.NotContains(t, clean, sentinel)
	}
	require.Contains(t, clean, "[REDACTED]")

	// Unquoted multi-word assignment values (including mnemonic suffixes) are
	// redacted completely up to newline/delimiter; quoted values and separate
	// standalone base64 secrets are also fully redacted.
	for _, tc := range []struct {
		name string
		in   string
		want []string
		keep string
	}{
		{
			name: "unquoted mnemonic suffix",
			in:   "provider error: mnemonic=" + mnemonic + " suffix-token\nnext line",
			want: []string{"abandon", "about", "suffix-token"},
			keep: "next line",
		},
		{
			name: "unquoted multiword password",
			in:   "login failed password=correct horse battery staple\nnext line",
			want: []string{"correct", "horse", "battery", "staple"},
			keep: "next line",
		},
		{
			name: "quoted multiword password",
			in:   `login failed password="correct horse battery staple"` + "\nnext line",
			want: []string{"correct", "horse", "battery", "staple"},
			keep: "next line",
		},
		{
			name: "standalone 48 char base64",
			in:   "blob " + b64Key48 + " end",
			want: []string{b64Key48},
			keep: "end",
		},
		{
			name: "standalone 52 char base64",
			in:   "blob " + b64Key52 + " end",
			want: []string{b64Key52},
			keep: "end",
		},
		{
			name: "standalone 44 char raw base64",
			in:   "blob " + b64Key44Raw + " end",
			want: []string{b64Key44Raw},
			keep: "end",
		},
		{
			name: "standalone 43 char raw base64url",
			in:   "blob " + b64Key43RawURL + " end",
			want: []string{b64Key43RawURL},
			keep: "end",
		},
		{
			name: "escaped quote in JSON assignment",
			in:   `provider error: {"password":"abc\"def"}` + "\nnext line",
			want: []string{`abc\"def`, `def"}`},
			keep: "next line",
		},
		{
			name: "escaped quote in single-quoted assignment",
			in:   `provider error: token='abc\'def'` + "\nnext line",
			want: []string{`abc\'def`, `def'`},
			keep: "next line",
		},
	} {
		got := sanitizeErrorText(tc.in)
		for _, secret := range tc.want {
			require.NotContains(t, got, secret, tc.name)
		}
		require.Contains(t, got, "[REDACTED]", tc.name)
		if tc.keep != "" {
			require.Contains(t, got, tc.keep, tc.name)
		}
	}

	// Sanity: ordinary long lowercase words are not treated as base64 secrets.
	require.False(t, isSecretLike("supercalifragilisticexpialidocious"))
	require.False(t, isSecretLike("So11111111111111111111111111111111111111112"))

	// The execute tool requires all approval and intent-hash bindings.
	execSpec, _ := engine.LookupInternalTool(ToolSweepExecute)
	valid := map[string]any{
		"proof_id":      "proof-1",
		"plan_id":       "plan-1",
		"intent_hash":   "sha256:" + strings.Repeat("a", 64),
		"approval_id":   "appr-1",
		"approval_hash": strings.Repeat("b", 64),
	}
	canonical, err := json.Marshal(valid)
	require.NoError(t, err)
	_, err = execSpec.Validate(canonical)
	require.NoError(t, err)
	for _, missing := range []string{"proof_id", "plan_id", "intent_hash", "approval_id", "approval_hash"} {
		clone := map[string]any{}
		for k, v := range valid {
			if k != missing {
				clone[k] = v
			}
		}
		raw, _ := json.Marshal(clone)
		_, err := execSpec.Validate(raw)
		require.Error(t, err, "missing %s must fail", missing)
	}
	// A confirmation id without a confirmation hash fails closed.
	oneSided := map[string]any{}
	for k, v := range valid {
		oneSided[k] = v
	}
	oneSided["confirmation_approval_id"] = "impact-1"
	raw, _ := json.Marshal(oneSided)
	_, err = execSpec.Validate(raw)
	require.Error(t, err)
}

func TestImagePinManifest(t *testing.T) {
	root := filepath.Join("..", "..")
	pins := ImagePins()
	require.NotEmpty(t, pins)

	digestRe := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	fromRe := regexp.MustCompile(`(?m)^FROM\s+(\S+)`)
	verifiedChains := map[impactproof.Chain]bool{}
	for _, pin := range pins {
		switch pin.Status {
		case "verified":
			require.Regexp(t, digestRe, pin.BaseImageRef, pin.Name)
			require.NotContains(t, strings.ToLower(pin.BaseImageRef), ":latest", pin.Name)
			require.NotEmpty(t, pin.Dockerfile, pin.Name)
			dfPath := filepath.Join(root, filepath.FromSlash(pin.Dockerfile))
			df, err := os.ReadFile(dfPath)
			require.NoError(t, err, pin.Dockerfile)
			body := string(df)
			require.NotContains(t, strings.ToLower(body), ":latest", pin.Dockerfile)
			require.NotContains(t, body, "docker.sock", pin.Dockerfile)
			require.Contains(t, body, pin.BaseImageRef, pin.Dockerfile)
			require.Contains(t, body, "USER 65532:65532", pin.Dockerfile)
			froms := fromRe.FindAllStringSubmatch(body, -1)
			require.NotEmpty(t, froms, pin.Dockerfile)
			for _, m := range froms {
				require.Regexp(t, digestRe, m[1], pin.Dockerfile+" FROM must be digest-pinned")
			}
			verifiedChains[pin.Chain] = true
		case "skipped":
			require.True(t, strings.HasPrefix(pin.SkipReason, "capability_unavailable:"), "%s must document an exact capability skip", pin.Name)
			require.NotEmpty(t, pin.SkipReason)
		default:
			t.Fatalf("image pin %s has unknown status %q", pin.Name, pin.Status)
		}
	}
	require.True(t, verifiedChains[impactproof.ChainEVM])
	require.True(t, verifiedChains[impactproof.ChainSolana])
	require.True(t, verifiedChains[impactproof.ChainBitcoin])
	require.Contains(t, string(mustReadFile(t, filepath.Join(root, "docker", "crypto-evm.Dockerfile"))), "capability_unavailable:hardhat_image_unavailable")

	// Compose profile is lazy and builds the local pinned images.
	compose := string(mustReadFile(t, filepath.Join(root, "compose.yaml")))
	// A moving tag is only acceptable when a digest pins the bytes — the
	// lab-bench targets use `:latest@sha256:…` on purpose. Bare `:latest`
	// without a digest is still rejected.
	for _, line := range strings.Split(compose, "\n") {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, ":latest") {
			continue
		}
		require.Regexp(t, `:latest@sha256:[0-9a-f]{64}`, lower, "compose :latest must be digest-pinned: %s", strings.TrimSpace(line))
	}
	for _, df := range []string{"docker/crypto-evm.Dockerfile", "docker/crypto-solana.Dockerfile", "docker/crypto-btc.Dockerfile"} {
		require.Contains(t, compose, df)
	}
	require.Contains(t, compose, "pwnix-tools-crypto-evm:local")
	require.Contains(t, compose, "pwnix-tools-crypto-solana:local")
	require.Contains(t, compose, "pwnix-tools-crypto-btc:local")

	scriptPath := filepath.Join(root, "scripts", "verify-crypto-images.sh")
	info, err := os.Stat(scriptPath)
	require.NoError(t, err)
	require.NotZero(t, info.Mode().Perm()&0o111, "verify-crypto-images.sh must be executable")
	script := string(mustReadFile(t, scriptPath))
	for _, pin := range pins {
		if pin.Status == "verified" {
			require.Contains(t, script, pin.BaseImageRef, "script must check pinned ref for "+pin.Name)
		} else {
			require.Contains(t, script, pin.SkipReason, "script must document skip "+pin.SkipReason)
		}
	}
	out, err := exec.Command("sh", "-n", scriptPath).CombinedOutput()
	require.NoError(t, err, "sh -n failed: %s", out)
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err, path)
	return data
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

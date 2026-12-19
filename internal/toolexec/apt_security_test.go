package toolexec

// V2 U2 Task 15 cross-cutting security matrix. Per-task tests already cover
// individual manifests/builders; this file adds the adversarial cases that
// must hold across every shipped APT tool plus the raw-persistence and
// canonical-approval-hash properties that unit tests can miss.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/approvalhash"
	"rtresearch/internal/domain"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
)

func aptSecurityManifests(t *testing.T) []toolcatalog.Manifest {
	t.Helper()
	var out []toolcatalog.Manifest
	for _, m := range toolcatalog.List() {
		if m.Pack == "apt-internal" {
			out = append(out, m)
		}
	}
	require.NotEmpty(t, out)
	return out
}

// aptSecurityPrimaryTarget returns the host/domain the baseline arguments
// address so scope rules can be built for the exact target.
func aptSecurityPrimaryTarget(t *testing.T, args map[string]any) (target, scopeType string) {
	t.Helper()
	pick := func(v any) string {
		s, _ := v.(string)
		return strings.TrimSpace(s)
	}
	for _, key := range []string{"target", "dc"} {
		if v := pick(args[key]); v != "" {
			if net.ParseIP(v) != nil {
				return v, string(domain.ScopeIP)
			}
			return v, string(domain.ScopeDomain)
		}
	}
	if arr, ok := args["targets"].([]any); ok && len(arr) > 0 {
		v := pick(arr[0])
		if net.ParseIP(v) != nil {
			return v, string(domain.ScopeIP)
		}
		return v, string(domain.ScopeDomain)
	}
	if v := pick(args["domain"]); v != "" {
		return v, string(domain.ScopeDomain)
	}
	t.Fatalf("no target in baseline args %#v", args)
	return "", ""
}

func aptSecurityRequest(h *harness, toolName string, args map[string]any, approvalID string) ExecuteRequest {
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     toolName,
		Args:         raw,
		ApprovalID:   approvalID,
	}
}

func aptSecurityNoSideEffects(t *testing.T, h *harness) {
	t.Helper()
	require.Empty(t, h.sb.getRunSpecs(), "no tool container may run")
	approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, approvals, "no approval row may be created")
	invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.Empty(t, invs, "no invocation row may be created")
}

func TestAPTSecurityOutOfScopeEveryToolDeniedBeforeApproval(t *testing.T) {
	for _, manifest := range aptSecurityManifests(t) {
		manifest := manifest
		t.Run(manifest.Name, func(t *testing.T) {
			h, guard, _, _ := setupGatewayHarness(t)
			h.ex.CredInjector = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
				"cred-1": {User: "operator", Domain: "CORP", Password: "OperatorPass!", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"},
			}}
			h.ex.DataStager = &fakeDataStager{data: map[string][]byte{
				"users-small":     []byte("alice\n"),
				"passwords-small": []byte("Summer2026!\n"),
			}}
			// Scope only an unrelated address so every APT target is out of scope.
			h.scopeRules = []domain.ScopeRule{{
				ID: "scope-unrelated", EngagementID: testEngagementID,
				Type: domain.ScopeIP, Value: "203.0.113.250", Ports: "80",
				CreatedAt: h.clock.Now(),
			}}

			_, err := h.ex.Execute(h.ctx, aptSecurityRequest(h, manifest.Name, m6BaseArgs(t, manifest.Name), ""))
			require.Error(t, err)
			require.True(t, errorsIsAny(err, ErrDenied, ErrScopeDenied), "unexpected error: %v", err)
			aptSecurityNoSideEffects(t, h)
			require.Empty(t, guard.getSnapshots())
		})
	}
}

func TestAPTSecurityMissingExplicitPortsEveryToolDenied(t *testing.T) {
	for _, manifest := range aptSecurityManifests(t) {
		manifest := manifest
		t.Run(manifest.Name, func(t *testing.T) {
			h, guard, _, _ := setupGatewayHarness(t)
			h.ex.CredInjector = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
				"cred-1": {User: "operator", Domain: "CORP", Password: "OperatorPass!", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"},
			}}
			h.ex.DataStager = &fakeDataStager{data: map[string][]byte{
				"users-small":     []byte("alice\n"),
				"passwords-small": []byte("Summer2026!\n"),
			}}
			args := m6BaseArgs(t, manifest.Name)
			target, scopeType := aptSecurityPrimaryTarget(t, args)
			h.scopeRules = []domain.ScopeRule{{
				ID: "scope-no-ports", EngagementID: testEngagementID,
				Type: domain.ScopeRuleType(scopeType), Value: target,
				CreatedAt: h.clock.Now(),
			}}

			_, err := h.ex.Execute(h.ctx, aptSecurityRequest(h, manifest.Name, args, ""))
			require.Error(t, err)
			require.True(t, errorsIsAny(err, ErrDenied, ErrScopeDenied), "unexpected error: %v", err)
			aptSecurityNoSideEffects(t, h)
			require.Empty(t, guard.getSnapshots())
		})
	}
}

func errorsIsAny(err error, targets ...error) bool {
	for _, target := range targets {
		if target != nil && errors.Is(err, target) {
			return true
		}
	}
	return false
}

func TestAPTSecurityActionAndFlagBypassRejected(t *testing.T) {
	injections := map[string]func(args map[string]any){
		"unknown action":    func(args map[string]any) { args["action"] = "__unknown__" },
		"extra flags field": func(args map[string]any) { args["flags"] = []any{"-hashes"} },
		"literal password field": func(args map[string]any) {
			args["password"] = "literal-secret"
		},
		"literal argv field": func(args map[string]any) { args["argv"] = []any{"-x"} },
	}
	for _, manifest := range aptSecurityManifests(t) {
		manifest := manifest
		for name, mutate := range injections {
			name, mutate := name, mutate
			t.Run(manifest.Name+"/"+name, func(t *testing.T) {
				h, guard, _, _ := setupGatewayHarness(t)
				h.ex.CredInjector = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
					"cred-1": {User: "operator", Domain: "CORP", Password: "OperatorPass!", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"},
				}}
				h.ex.DataStager = &fakeDataStager{data: map[string][]byte{
					"users-small":     []byte("alice\n"),
					"passwords-small": []byte("Summer2026!\n"),
				}}
				args := m6BaseArgs(t, manifest.Name)
				target, scopeType := aptSecurityPrimaryTarget(t, args)
				h.scopeRules = []domain.ScopeRule{{
					ID: "scope-target", EngagementID: testEngagementID,
					Type:  domain.ScopeRuleType(scopeType),
					Value: target, Ports: "53,88,135,139,389,445,464,636,3000,3268,3269,5985",
					CreatedAt: h.clock.Now(),
				}}
				mutate(args)

				_, err := h.ex.Execute(h.ctx, aptSecurityRequest(h, manifest.Name, args, ""))
				require.Error(t, err, "injection %q must be rejected", name)
				aptSecurityNoSideEffects(t, h)
				require.Empty(t, guard.getSnapshots())
			})
		}
	}

	t.Run("nmap NSE outside allowlist", func(t *testing.T) {
		h, _, _, _ := setupGatewayHarness(t)
		h.scopeRules = []domain.ScopeRule{{
			ID: "scope-nmap", EngagementID: testEngagementID, Type: domain.ScopeIP,
			Value: "10.20.30.40", Ports: "3000", CreatedAt: h.clock.Now(),
		}}
		args := map[string]any{
			"targets": []any{"10.20.30.40"}, "ports": "3000",
			"scripts_ids": []any{"http-shellshock"},
		}
		_, err := h.ex.Execute(h.ctx, aptSecurityRequest(h, "nmap_scan", args, ""))
		require.Error(t, err)
		aptSecurityNoSideEffects(t, h)
	})

	t.Run("impacket command cannot start with a flag", func(t *testing.T) {
		h, _, _, _ := setupGatewayHarness(t)
		h.ex.CredInjector = &fakeCredentialResolver{materials: map[string]CredentialMaterial{
			"cred-1": {User: "operator", Domain: "CORP", Password: "OperatorPass!"},
		}}
		h.scopeRules = []domain.ScopeRule{{
			ID: "scope-dc", EngagementID: testEngagementID, Type: domain.ScopeIP,
			Value: "10.20.30.40", Ports: "445,135", CreatedAt: h.clock.Now(),
		}}
		args := map[string]any{
			"action": "wmiexec", "target": "10.20.30.40", "credential_ref": "cred-1",
			"command": "-hashes aad3b435b51404eeaad3b435b51404ee",
		}
		_, err := h.ex.Execute(h.ctx, aptSecurityRequest(h, "impacket_action", args, ""))
		require.Error(t, err)
		aptSecurityNoSideEffects(t, h)
	})

	t.Run("kerbrute wordlist traversal rejected", func(t *testing.T) {
		h, _, _, _ := setupGatewayHarness(t)
		h.ex.DataStager = &fakeDataStager{data: map[string][]byte{"users-small": []byte("alice\n")}}
		h.scopeRules = []domain.ScopeRule{{
			ID: "scope-kerb", EngagementID: testEngagementID, Type: domain.ScopeIP,
			Value: "10.20.30.40", Ports: "88", CreatedAt: h.clock.Now(),
		}}
		args := map[string]any{
			"action": "userenum", "domain": "corp.example", "dc": "10.20.30.40",
			"wordlist_id": "../../etc/passwd",
		}
		_, err := h.ex.Execute(h.ctx, aptSecurityRequest(h, "kerbrute_enum", args, ""))
		require.Error(t, err)
		aptSecurityNoSideEffects(t, h)
	})
}

func TestAPTSecuritySecretsNeverPersistedOutsideVault(t *testing.T) {
	ih := newImpacketHarness(t, false)
	h := ih.h
	h.sb.setRunResult(sandbox.ToolRunResult{
		ContainerID: "cid-task15-secrets", ExitCode: 0,
		Stdout: readTestFixture(t, "impacket_secretsdump.txt"),
	})
	are := h.requireApproval(ih.request(""))
	h.approve(are.ApprovalID)
	res, err := h.ex.Execute(h.ctx, ih.request(are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	stored, err := h.records.GetApproval(h.ctx, are.ApprovalID)
	require.NoError(t, err)
	secrets := []string{
		"8846f7eaee8fb117ad06bdd830b7586c", "31d6cfe0d16ae931b73c59d7e0c089c0",
		"aad3b435b51404eeaad3b435b51404ee", "PlainFixturePassword123",
		"FixtureCleartextSecret", "ServiceClearText!", "UnknownClearText:With:Colons",
		"AspNetClearText", "SqsaAnswer", "1234:abcd:efgh", "OperatorPass!",
	}
	for _, secret := range secrets {
		require.NotContains(t, stored.ProposedActionJSON, secret, "approval preview leaked a secret")
		require.NotContains(t, res.Output, secret, "normalized output leaked a secret")
		require.NotContains(t, res.Invocation.ArgsJSON, secret)
		require.NotContains(t, res.Invocation.NormalizedArgvJSON, secret)
	}
	aptAssertNoPlaintextInDB(t, h.records.DB(), secrets...)
	aptAssertNoPlaintextInDBFiles(t, h.records.DB(), secrets...)
	require.NotEmpty(t, res.Invocation.StdoutArtifactID)
	artifactData, rec, err := h.art.Read(h.ctx, res.Invocation.StdoutArtifactID, 1<<20)
	require.NoError(t, err)
	require.NotNil(t, rec)
	for _, secret := range secrets {
		require.NotContains(t, string(artifactData), secret, "stdout artifact leaked a secret")
	}

	// secret_uses stays the U1 audit shape: IDs/metadata only, never plaintext.
	cols := aptTableColumns(t, h.records.DB(), "secret_uses")
	want := []string{"id", "credential_id", "engagement_id", "run_id", "node_id", "session_id", "invocation_id", "purpose", "used_at"}
	require.ElementsMatch(t, want, cols)
	for _, forbidden := range []string{"secret", "secret_encrypted", "plaintext", "password", "nthash"} {
		require.NotContains(t, cols, forbidden)
	}
}

// aptAssertNoPlaintextInDBFiles scans the raw SQLite database plus WAL/SHM
// bytes, mirroring the M7 cloud e2e helper. Table-level SELECTs cannot catch a
// secret left in an uncheckpointed page or rollback journal.
func aptAssertNoPlaintextInDBFiles(t *testing.T, db *sql.DB, secrets ...string) {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `PRAGMA database_list`)
	require.NoError(t, err)
	defer rows.Close()
	dbPath := ""
	for rows.Next() {
		var seq int
		var name, file string
		require.NoError(t, rows.Scan(&seq, &name, &file))
		if name == "main" {
			dbPath = file
		}
	}
	require.NoError(t, rows.Err())
	require.NotEmpty(t, dbPath, "sqlite main database path is empty")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(dbPath + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		for _, secret := range secrets {
			require.NotContains(t, string(raw), secret, "raw db file %s leaked a secret", filepath.Base(dbPath+suffix))
		}
	}
}

func aptTableColumns(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), fmt.Sprintf(`PRAGMA table_info(%q)`, table))
	require.NoError(t, err)
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var (
			cid     int
			name    string
			ctype   string
			notNull int
			dflt    any
			pk      int
		)
		require.NoError(t, rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk))
		cols = append(cols, name)
	}
	require.NoError(t, rows.Err())
	return cols
}

// aptAssertNoPlaintextInDB scans every user table except the documented
// encrypted vault columns. Secrets must exist only as ciphertext.
func aptAssertNoPlaintextInDB(t *testing.T, db *sql.DB, secrets ...string) {
	t.Helper()
	ctx := context.Background()
	tables, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'goose_%'`)
	require.NoError(t, err)
	var names []string
	for tables.Next() {
		var name string
		require.NoError(t, tables.Scan(&name))
		names = append(names, name)
	}
	require.NoError(t, tables.Err())
	require.NoError(t, tables.Close())
	require.NotEmpty(t, names)
	for _, table := range names {
		skipCols := map[string]bool{}
		if table == "credentials" || table == "loot_items" || table == "cloud_credentials" {
			skipCols["secret_encrypted"] = true
		}
		rows, err := db.QueryContext(ctx, fmt.Sprintf(`SELECT * FROM %q`, table))
		require.NoError(t, err)
		colTypes, err := rows.ColumnTypes()
		require.NoError(t, err)
		cols := make([]string, len(colTypes))
		for i, ct := range colTypes {
			cols[i] = ct.Name()
		}
		for rows.Next() {
			values := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range values {
				ptrs[i] = &values[i]
			}
			require.NoError(t, rows.Scan(ptrs...))
			for i, value := range values {
				if skipCols[cols[i]] {
					continue
				}
				var text string
				switch v := value.(type) {
				case nil:
					continue
				case []byte:
					text = string(v)
				case string:
					text = v
				default:
					text = fmt.Sprint(v)
				}
				for _, secret := range secrets {
					require.NotContains(t, text, secret, "table %s column %s leaked a secret", table, cols[i])
				}
			}
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())
	}
}

func TestAPTSecurityApprovalHashCanonicalNotConcatenation(t *testing.T) {
	base := approvalhash.Binding{
		EngagementID:  "eng-1",
		ToolName:      "nmap_scan",
		ValidatedArgs: json.RawMessage(`{"targets":["10.0.0.10"],"ports":"445"}`),
	}
	h1, err := approvalhash.Compute(base)
	require.NoError(t, err)

	// Reordered args and JSON whitespace canonicalize to the same digest.
	reordered := base
	reordered.ValidatedArgs = json.RawMessage("{\n  \"ports\": \"445\",\n  \"targets\": [\"10.0.0.10\"]\n}")
	h2, err := approvalhash.Compute(reordered)
	require.NoError(t, err)
	require.Equal(t, h1, h2)

	// Naive field concatenation ("eng-1"+"nmap_scan" == "eng-1nmap_scan")
	// cannot make two different bindings collide: each field is keyed in
	// canonical JSON.
	splitA := approvalhash.Binding{EngagementID: "eng-1n", ToolName: "map_scan"}
	splitB := approvalhash.Binding{EngagementID: "eng-1", ToolName: "nmap_scan"}
	ha, err := approvalhash.Compute(splitA)
	require.NoError(t, err)
	hb, err := approvalhash.Compute(splitB)
	require.NoError(t, err)
	require.NotEqual(t, ha, hb)

	// Action class, credential ref, L3 policy, segment-scoped account scope and
	// image digest are all distinct bindings.
	bindings := []approvalhash.Binding{
		base,
		func() approvalhash.Binding {
			b := base
			b.ValidatedArgs = json.RawMessage(`{"targets":["10.0.0.10"],"ports":"445","action":"x"}`)
			return b
		}(),
		func() approvalhash.Binding { b := base; b.EffectivePolicy.ApprovalClass = "destructive"; return b }(),
		func() approvalhash.Binding { b := base; b.CredentialScope = "cred-2"; return b }(),
		func() approvalhash.Binding { b := base; b.ImageDigest = "sha256:" + strings.Repeat("a", 64); return b }(),
		func() approvalhash.Binding {
			b := base
			b.L3PolicyJSON = json.RawMessage(`{"segment_id":"seg-1"}`)
			return b
		}(),
		func() approvalhash.Binding { b := base; b.AccountScope = "seg-2"; return b }(),
	}
	seen := map[string]bool{}
	for i, binding := range bindings {
		hash, herr := approvalhash.Compute(binding)
		require.NoError(t, herr)
		require.False(t, seen[hash], "binding %d collided with an earlier binding", i)
		seen[hash] = true
	}
}

func TestAPTSecurityKBFTSCorpusNeverSyntaxError(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "kb.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	_, err = st.UpsertTTPForce(ctx, domain.KB_TTP{
		TechniqueID: "T1046", Tactic: "discovery", Platform: "linux",
		Name: "Network Service Discovery", Description: "enumerate services in the lab",
		Source: "task15", SourceVersion: "1", License: "CC-BY-4.0",
		Trust: domain.PlaybookTrustUntrusted, ProvenanceJSON: `{"source":"task15"}`,
	}, true)
	require.NoError(t, err)
	_, err = st.UpsertDetectionRuleForce(ctx, domain.DetectionRule{
		TechniqueID: "T1046", Source: "task15", Name: "scan detection",
		Description: "detect service scanning", Content: "netstat",
		Trust: domain.PlaybookTrustUntrusted, ProvenanceJSON: `{"source":"task15"}`,
	}, true)
	require.NoError(t, err)
	_, err = st.UpsertPlaybook(ctx, domain.Playbook{
		ID: "pb-task15", Name: "task15-playbook", Version: "1",
		Profile: domain.PlaybookProfileAPT, Description: "network discovery playbook",
		SpecJSON: `{"name":"task15-playbook","version":"1","profile":"apt","description":"d","params":[],"techniques":[],"stop_conditions":[],"cleanup":[],"environment":"lab"}`,
		License:  "Apache-2.0", Trust: domain.PlaybookTrustDerived, Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	_, err = st.UpsertKBCVE(ctx, domain.KBCVE{
		CVEID: "CVE-2026-1500", Title: "network discovery flaw", Description: "test",
		Status: domain.KBStatusReady, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)

	corpus := []string{
		`"`, `'`, `AND`, `OR`, `NOT`, `NEAR/3`, `NEAR(a b)`, `*`, `foo*`, `-bar`,
		`(unbalanced`, `unbalanced)`, `"quoted`, `column:value`, `^caret`,
		"\x00", "\x1b[31m", "T1046 AND (scan OR discovery)", `'; DROP TABLE kb_ttps; --`,
		strings.Repeat("a", 512), strings.Repeat("term ", 80),
		"héllo 世界 🔎", `\`, "%", `_`,
	}
	for i, query := range corpus {
		ttp, err := st.SearchTTPs(ctx, query, 10)
		require.NoError(t, err, "TTP corpus %d %q", i, query)
		require.LessOrEqual(t, len(ttp), 10)
		det, err := st.SearchDetectionRules(ctx, query, 10)
		require.NoError(t, err, "detection corpus %d %q", i, query)
		require.LessOrEqual(t, len(det), 10)
		pb, err := st.SearchPlaybooks(ctx, query, 10)
		require.NoError(t, err, "playbook corpus %d %q", i, query)
		require.LessOrEqual(t, len(pb), 10)
		_, err = st.SearchKB(ctx, store.SearchQuery{Query: query, Limit: 10, Now: now})
		require.NoError(t, err, "kb corpus %d %q", i, query)
	}

	found, err := st.SearchTTPs(ctx, "network discovery", 10)
	require.NoError(t, err)
	require.Len(t, found, 1)
	require.Equal(t, "T1046", found[0].TechniqueID)
}

package toolexec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

func reconActiveMatcher(t *testing.T) *scope.Matcher {
	t.Helper()
	m, err := scope.Compile([]domain.ScopeRule{
		{ID: "allow-domain", Type: domain.ScopeDomain, Value: "example.com"},
		{ID: "allow-domain-53", Type: domain.ScopeDomain, Value: "example.com", Ports: "53"},
		{ID: "allow-ns-53", Type: domain.ScopeIP, Value: "198.51.100.53", Ports: "53"},
		{ID: "exclude-bad", Type: domain.ScopeExclude, Value: "bad.example.com"},
	})
	require.NoError(t, err)
	return m
}

func TestReconScopeAllTools(t *testing.T) {
	matcher := reconActiveMatcher(t)

	t.Run("ffuf template substitution", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "ffuf"}
		rec, err := checkReconScope(m, matcher, map[string]any{"url_template": "https://app.example.com/FUZZ"})
		require.NoError(t, err)
		require.True(t, rec.Allowed)
		require.Equal(t, "https://app.example.com/x", rec.TargetURL)
		_, err = checkReconScope(m, matcher, map[string]any{"url_template": "https://other.org/FUZZ"})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"url_template": "https://app.example.com/admin"})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"url_template": "https://user:pass@example.com/FUZZ"})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"url_template": "https://bad.example.com/FUZZ"})
		require.ErrorIs(t, err, ErrScopeDenied)
	})

	t.Run("nuclei targets", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "nuclei"}
		_, err := checkReconScope(m, matcher, map[string]any{"targets": []string{"https://app.example.com/", "www.example.com"}})
		require.NoError(t, err)
		_, err = checkReconScope(m, matcher, map[string]any{"targets": []string{"https://example.com/", "https://other.org/"}})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"targets": []string{"https://user@example.com/"}})
		require.ErrorIs(t, err, ErrScopeDenied)
	})

	t.Run("sqlmap url", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "sqlmap"}
		rec, err := checkReconScope(m, matcher, map[string]any{"url": "https://app.example.com/item?id=1"})
		require.NoError(t, err)
		require.True(t, rec.Allowed)
		_, err = checkReconScope(m, matcher, map[string]any{"url": "https://other.org/"})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"url": "http://127.0.0.1/"})
		require.ErrorIs(t, err, ErrScopeDenied)
	})

	t.Run("dns_axfr domain and nameserver", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "dns_axfr"}
		_, err := checkReconScope(m, matcher, map[string]any{"domain": "example.com", "nameserver": "198.51.100.53"})
		require.NoError(t, err)
		_, err = checkReconScope(m, matcher, map[string]any{"domain": "bad.example.com", "nameserver": "198.51.100.53"})
		require.ErrorIs(t, err, ErrScopeDenied)
		_, err = checkReconScope(m, matcher, map[string]any{"domain": "example.com", "nameserver": "203.0.113.99"})
		require.ErrorIs(t, err, ErrScopeDenied)
		// Explicit port 53 check: a domain rule without port 53 is denied.
		noPort, err := scope.Compile([]domain.ScopeRule{
			{ID: "d", Type: domain.ScopeDomain, Value: "example.com", Ports: "80"},
			{ID: "n", Type: domain.ScopeIP, Value: "198.51.100.53", Ports: "53"},
		})
		require.NoError(t, err)
		_, err = checkReconScope(m, noPort, map[string]any{"domain": "example.com", "nameserver": "198.51.100.53"})
		require.ErrorIs(t, err, ErrScopeDenied)
	})

	t.Run("pcap_analyze offline artifact only", func(t *testing.T) {
		m := toolcatalog.Manifest{Name: "pcap_analyze"}
		rec, err := checkReconScope(m, matcher, map[string]any{"input_artifact_id": "art-1"})
		require.NoError(t, err)
		require.True(t, rec.Allowed)
		_, err = checkReconScope(m, matcher, map[string]any{})
		require.ErrorIs(t, err, ErrScopeDenied)
	})

	// buildScopeCheck dispatches all recon tools through checkReconScope.
	raw, err := buildScopeCheck("ffuf", matcher, map[string]any{"url_template": "https://app.example.com/FUZZ"})
	require.NoError(t, err)
	require.Contains(t, raw, `"allowed":true`)
	_, err = buildScopeCheck("sqlmap", matcher, map[string]any{"url": "https://other.org/"})
	require.ErrorIs(t, err, ErrScopeDenied)
	for _, tool := range []string{"ffuf", "nuclei", "sqlmap", "dns_axfr", "pcap_analyze"} {
		require.True(t, isReconScopeTool(tool), "tool %s must be a recon scope tool", tool)
	}
}

func TestReconStagedNucleiAndPCAP(t *testing.T) {
	h := newHarness(t)
	inv := domain.ToolInvocation{ID: "inv-1", RunID: testRunID, NodeID: testNodeID}

	t.Run("nuclei targets staged read-only", func(t *testing.T) {
		m := reconManifestForTest(t, "nuclei")
		raw := json.RawMessage(`{"targets":["https://app.example.com/","www.example.com"],"template_group_ids":["takeover"]}`)
		argsObj, err := m.ValidateArgs(raw)
		require.NoError(t, err)
		argv, err := m.BuildArgs(raw)
		require.NoError(t, err)
		prep, err := h.ex.prepareRun(h.ctx, m, argsObj, argv, "", h.engagement.ID, inv, "")
		require.NoError(t, err)
		require.Equal(t, "https://app.example.com/\nwww.example.com\n", string(prep.readOnlyFiles[toolcatalog.ReconStagedTargetsPath]))
		require.Nil(t, prep.files, "nuclei targets must be read-only staged, never writable Files")

		// Reject control chars / leading dash in staged targets.
		_, err = reconStagedInputs(m, map[string]any{"targets": []any{"app.example.com\n-evil"}})
		require.Error(t, err)
		_, err = reconStagedInputs(m, map[string]any{"targets": []any{"-o"}})
		require.Error(t, err)
	})

	t.Run("pcap artifact staged read-only", func(t *testing.T) {
		pcapBytes := readTestFixture(t, "recon/sample.pcap")
		art, err := h.art.Put(h.ctx, testRunID, "recon-test:pcap", domain.ArtifactUntrusted, "application/vnd.tcpdump.pcap", pcapBytes)
		require.NoError(t, err)
		m := reconManifestForTest(t, "pcap_analyze")
		raw, err := json.Marshal(map[string]any{"input_artifact_id": art.ID, "max_packets": 50})
		require.NoError(t, err)
		argsObj, err := m.ValidateArgs(raw)
		require.NoError(t, err)
		argv, err := m.BuildArgs(raw)
		require.NoError(t, err)
		prep, err := h.ex.prepareRun(h.ctx, m, argsObj, argv, "", h.engagement.ID, inv, "")
		require.NoError(t, err)
		require.Equal(t, pcapBytes, prep.readOnlyFiles[toolcatalog.ReconPCAPInputPath])
		require.Nil(t, prep.files, "pcap artifact must be read-only staged, never writable Files")
		// Offline network mode means the executor sets Offline=true and no proxy.
		require.Equal(t, "offline", m.NetworkMode)
	})

	t.Run("pcap artifact over 8MiB rejected", func(t *testing.T) {
		big := make([]byte, maxPcapAnalyzeArtifactBytes+1)
		copy(big, readTestFixture(t, "recon/sample.pcap"))
		art, err := h.art.Put(h.ctx, testRunID, "recon-test:bigpcap", domain.ArtifactUntrusted, "application/vnd.tcpdump.pcap", big)
		require.NoError(t, err)
		m := reconManifestForTest(t, "pcap_analyze")
		raw, err := json.Marshal(map[string]any{"input_artifact_id": art.ID})
		require.NoError(t, err)
		argsObj, err := m.ValidateArgs(raw)
		require.NoError(t, err)
		argv, err := m.BuildArgs(raw)
		require.NoError(t, err)
		_, err = h.ex.prepareRun(h.ctx, m, argsObj, argv, "", h.engagement.ID, inv, "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "exceeds")
	})
}

func TestFileParserKeyFFUF(t *testing.T) {
	if _, ok := lookupFileParser("ffuf"); !ok {
		t.Fatal("ffuf file parser must be registered under the tool-name key")
	}
	collector, ok := lookupCollectFiles("ffuf")
	require.True(t, ok)
	paths, err := collector(toolcatalog.Manifest{Name: "ffuf"}, map[string]any{})
	require.NoError(t, err)
	require.Equal(t, []string{"/work/out/ffuf.json"}, paths)

	// Fixture is present and parseable through the registered file parser.
	_, err = ParseToolOutputFiles("ffuf", []CollectedFile{{Path: "/work/out/ffuf.json", Data: readTestFixture(t, "recon/ffuf.json")}})
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join("testdata", "recon", "ffuf.json"))
	require.NoError(t, err)
}

func TestFFUFBuilderAndFileParser(t *testing.T) {
	m, ok := toolcatalog.Get("ffuf")
	require.True(t, ok)
	argv, err := m.BuildArgs(json.RawMessage(`{"url_template":"https://app.example.com/FUZZ","wordlist_id":"dir-small"}`))
	require.NoError(t, err)
	require.Equal(t, "-o", argv[5])
	require.Equal(t, "/work/out/ffuf.json", argv[6])
	paths, err := ffufCollectFiles(m, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"/work/out/ffuf.json"}, paths)
	_, err = ParseToolOutputFiles("ffuf", []CollectedFile{{Path: "/work/out/ffuf.json", Data: readTestFixture(t, "recon/ffuf.json")}})
	require.NoError(t, err)
}

func TestNucleiBuilderAndParser(t *testing.T) {
	m, ok := toolcatalog.Get("nuclei")
	require.True(t, ok)
	argv, err := m.BuildArgs(json.RawMessage(`{"targets":["app.example.com"],"template_group_ids":["takeover"]}`))
	require.NoError(t, err)
	require.Contains(t, argv, "-no-interactsh")
	require.Contains(t, argv, "/opt/rt-nuclei-templates/takeover")
	_, ok = ParseToolOutput("nuclei-jsonl", readTestFixture(t, "recon/nuclei.jsonl"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
}

func TestDNSAXFRBuilderAndParser(t *testing.T) {
	m, ok := toolcatalog.Get("dns_axfr")
	require.True(t, ok)
	argv, err := m.BuildArgs(json.RawMessage(`{"domain":"example.com","nameserver":"198.51.100.53"}`))
	require.NoError(t, err)
	require.Contains(t, argv, "AXFR")
	require.Contains(t, argv, "@198.51.100.53")
	out, ok := ParseToolOutput("dig-axfr", readTestFixture(t, "recon/dig-axfr.txt"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.Contains(t, out, `"zone_transfer":true`)
}

func TestPCAPBuilderAndParser(t *testing.T) {
	m, ok := toolcatalog.Get("pcap_analyze")
	require.True(t, ok)
	require.Equal(t, "offline", m.NetworkMode)
	argv, err := m.BuildArgs(json.RawMessage(`{"input_artifact_id":"art-1"}`))
	require.NoError(t, err)
	require.Contains(t, argv, "-r")
	require.NotContains(t, argv, "-i")
	out, ok := ParseToolOutput("tshark-json", readTestFixture(t, "recon/tshark.json"), parsedOutputDefaultMaxBytes)
	require.True(t, ok)
	require.Contains(t, out, `"packet_count":4`)
}

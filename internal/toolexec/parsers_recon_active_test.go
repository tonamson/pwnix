package toolexec

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseReconActiveFixtures(t *testing.T) {
	t.Run("ffuf file parser", func(t *testing.T) {
		fixture := readTestFixture(t, "recon/ffuf.json")
		res, err := ParseToolOutputFiles("ffuf", []CollectedFile{{Path: "/work/out/ffuf.json", Data: fixture}})
		require.NoError(t, err)
		encoded, err := json.Marshal(res)
		require.NoError(t, err)
		var parsed ffufParserOutput
		require.NoError(t, json.Unmarshal(encoded, &parsed))
		require.Equal(t, reconParserFFUF, parsed.Parser)
		require.Equal(t, 3, parsed.Total)
		require.False(t, parsed.Truncated)
		require.Equal(t, []ffufHit{
			{URL: "https://app.example.com/admin", Status: 200, Length: 1234, Words: 56},
			{URL: "https://app.example.com/secret", Status: 403, Length: 512, Words: 20},
		}, parsed.Hits)

		// Stdout parser handles the same document.
		out, ok := ParseToolOutput(reconParserFFUF, fixture, parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var stdoutParsed ffufParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &stdoutParsed))
		require.Len(t, stdoutParsed.Hits, 2)

		// Missing collected file or malformed JSON fails closed.
		_, err = ParseToolOutputFiles("ffuf", []CollectedFile{{Path: "/work/out/other.json", Data: fixture}})
		require.Error(t, err)
		_, err = ParseToolOutputFiles("ffuf", []CollectedFile{{Path: "/work/out/ffuf.json", Data: []byte("{broken")}})
		require.Error(t, err)
	})

	t.Run("nuclei", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserNuclei, readTestFixture(t, "recon/nuclei.jsonl"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed nucleiParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserNuclei, parsed.Parser)
		require.Len(t, parsed.Findings, 2)
		require.Equal(t, nucleiFinding{
			TemplateID: "aftership-takeover", Type: "http", Severity: "high",
			Host: "app.example.com", URL: "https://app.example.com/",
			MatchedAt: "https://app.example.com/",
			Name:      "Aftership - Subdomain Takeover Detection",
			Tags:      []string{"takeover", "vuln"},
		}, parsed.Findings[0])
		require.Equal(t, "exposed-panel", parsed.Findings[1].TemplateID)
		require.Equal(t, "medium", parsed.Findings[1].Severity)
	})

	t.Run("sqlmap", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserSQLMap, readTestFixture(t, "recon/sqlmap.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed sqlmapParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserSQLMap, parsed.Parser)
		require.True(t, parsed.Vulnerable)
		require.Len(t, parsed.Findings, 2)
		require.Equal(t, sqlmapFinding{Parameter: "id", Type: "GET", Title: "AND boolean-based blind - WHERE or HAVING clause"}, parsed.Findings[0])
		require.Equal(t, sqlmapFinding{Parameter: "user", Type: "POST", Title: "parameter is vulnerable"}, parsed.Findings[1])

		// Recognizable clean sqlmap output parses to vulnerable=false.
		out, ok = ParseToolOutput(reconParserSQLMap, []byte("[00:00:00] [INFO] testing connection to the target URL\n[00:00:01] [WARNING] no injectable parameters found\n"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var clean sqlmapParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &clean))
		require.False(t, clean.Vulnerable)
		require.Empty(t, clean.Findings)

		// Unrelated text falls back to the raw snippet (not parsed).
		_, ok = ParseToolOutput(reconParserSQLMap, []byte("random unrelated output without markers"), parsedOutputDefaultMaxBytes)
		require.False(t, ok)
	})

	t.Run("dig-axfr", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserDigAXFR, readTestFixture(t, "recon/dig-axfr.txt"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed digAXFRParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserDigAXFR, parsed.Parser)
		require.True(t, parsed.ZoneTransfer)
		require.Equal(t, "example.com", parsed.Domain)
		require.Len(t, parsed.Records, 5)
		require.Equal(t, digAXFRRecord{
			Name: "example.com", TTL: 3600, Class: "IN", Type: "SOA",
			Data: "ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 3600",
		}, parsed.Records[0])
		require.Equal(t, "203.0.113.10", parsed.Records[3].Data)

		// Refused transfer (comment-only) parses as zone_transfer=false.
		out, ok = ParseToolOutput(reconParserDigAXFR, []byte("; Transfer failed.\n; Connection to 198.51.100.53#53 failed\n"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var refused digAXFRParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &refused))
		require.False(t, refused.ZoneTransfer)
		require.Empty(t, refused.Records)

		// Arbitrary text is not parsed.
		_, ok = ParseToolOutput(reconParserDigAXFR, []byte("garbage without record lines"), parsedOutputDefaultMaxBytes)
		require.False(t, ok)

		// Enrichment fills validated args into the parsed document.
		enriched := enrichDigAXFROutput(out, map[string]any{"domain": "example.com", "nameserver": "198.51.100.53"})
		var enrichedDoc digAXFRParserOutput
		require.NoError(t, json.Unmarshal([]byte(enriched), &enrichedDoc))
		require.Equal(t, "example.com", enrichedDoc.Domain)
		require.Equal(t, "198.51.100.53", enrichedDoc.Nameserver)
	})

	t.Run("tshark", func(t *testing.T) {
		out, ok := ParseToolOutput(reconParserTshark, readTestFixture(t, "recon/tshark.json"), parsedOutputDefaultMaxBytes)
		require.True(t, ok)
		var parsed tsharkParserOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, reconParserTshark, parsed.Parser)
		require.Equal(t, 4, parsed.PacketCount)
		require.Len(t, parsed.Packets, 4)
		require.Equal(t, tsharkPacket{
			SrcIP: "10.0.0.5", DstIP: "10.0.0.2", SrcPort: 53123, DstPort: 53,
			Protocols: []string{"eth", "ethertype", "ip", "udp", "dns"},
			DNSQuery:  "example.com",
		}, parsed.Packets[0])
		require.Equal(t, "example.com", parsed.Packets[1].DNSResponse)
		require.Equal(t, "app.example.com", parsed.Packets[2].TLSSNI)
		require.Equal(t, "app.example.com", parsed.Packets[3].HTTPHost)
		require.Equal(t, "GET", parsed.Packets[3].HTTPMethod)
		require.Equal(t, "/login", parsed.Packets[3].HTTPURI)

		// Malformed / non-array input falls back.
		_, ok = ParseToolOutput(reconParserTshark, []byte(`{"packets":[]}`), parsedOutputDefaultMaxBytes)
		require.False(t, ok)
		_, ok = ParseToolOutput(reconParserTshark, []byte(`[{"_source":{}}]`), parsedOutputDefaultMaxBytes)
		require.False(t, ok)
	})
}

func TestParseReconActiveFuzzSeedsNoPanic(t *testing.T) {
	seeds := [][]byte{
		[]byte(""),
		[]byte("null"),
		[]byte("[]"),
		[]byte("{}"),
		[]byte("{broken"),
		[]byte(`[{"_source":{"layers":{}}}]`),
		[]byte(`{"results":"not-array"}`),
		[]byte("; transfer failed\n"),
		[]byte("Parameter: id (GET)\nType: boolean\nTitle: blind\n"),
		[]byte(strings.Repeat("x", 8192)),
		{0xff, 0x00, 0x7b, 0x7d},
	}
	parsers := []string{reconParserFFUF, reconParserNuclei, reconParserSQLMap, reconParserDigAXFR, reconParserTshark}
	for _, name := range parsers {
		for i, seed := range seeds {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("parser %s panicked on seed %d: %v", name, i, r)
					}
				}()
				out, ok := ParseToolOutput(name, seed, parsedOutputDefaultMaxBytes)
				if ok {
					require.True(t, json.Valid([]byte(out)), "parser %s seed %d invalid JSON: %s", name, i, out)
				}
			}()
		}
	}

	// Oversize nuclei findings are bounded at 1000.
	var b strings.Builder
	for i := 0; i < 1001; i++ {
		fmt.Fprintf(&b, `{"template-id":"t%d","info":{"name":"n","severity":"low"},"type":"http","host":"h.example.com","matched-at":"https://h.example.com/%d"}`+"\n", i, i)
	}
	out, ok := ParseToolOutput(reconParserNuclei, []byte(b.String()), 1<<20)
	require.True(t, ok)
	var parsed nucleiParserOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.True(t, parsed.Truncated)
	require.Len(t, parsed.Findings, reconMaxNucleiFindings)
}

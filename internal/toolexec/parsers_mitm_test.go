package toolexec

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/toolcatalog"
)

func TestMITMOutputParserRegisteredAndNormalized(t *testing.T) {
	_, ok := lookupParser("mitm-json")
	require.True(t, ok, "mitm-json parser must be registered")
	m, ok := toolcatalog.Get("mitm_capture")
	require.True(t, ok)
	require.Equal(t, "mitm-json", outputParserForTool(m.Name))

	har := `{"log":{"version":"1.2","pwnix":{
		"engagement_id":"eng-1",
		"ca_ref":"ca_0123456789abcdef",
		"limitations":["capture_limit","token=mitm-secret-sentinel"]
	},"entries":[
		{"request":{"method":"GET","url":"https://app.example/public/api/me?token=query-secret","httpVersion":"HTTP/2","headers":[{"name":"Authorization","value":"Bearer target-secret-token"}],"postData":{"mimeType":"application/json","text":"{\"token\":\"body-secret\"}"}},
		 "response":{"status":200,"httpVersion":"HTTP/2","headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":10,"mimeType":"application/json","text":"{\"ok\":true}"}}},
		{"request":{"method":"POST","url":"https://app.example/game.Inventory/Get","httpVersion":"HTTP/2","headers":[{"name":"content-type","value":"application/grpc"},{"name":"x-api-key","value":"grpc-secret-key"}],"postData":{"mimeType":"application/grpc","text":""}},
		 "response":{"status":200,"httpVersion":"HTTP/2","headers":[{"name":"grpc-status","value":"0"}],"content":{"size":0,"mimeType":"application/grpc","text":""}}}
	]}}`
	out, ok := ParseToolOutput("mitm-json", []byte(har), 65536)
	require.True(t, ok)
	require.True(t, json.Valid([]byte(out)))
	require.LessOrEqual(t, len(out), 65536)
	for _, leaked := range []string{"target-secret-token", "grpc-secret-key", "query-secret", "body-secret", "mitm-secret-sentinel"} {
		require.NotContains(t, out, leaked)
	}
	var parsed MITMNormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	require.Equal(t, "mitm-json", parsed.Parser)
	require.Equal(t, "eng-1", parsed.EngagementID)
	require.Equal(t, "ca_0123456789abcdef", parsed.CARef)
	require.Equal(t, 1, parsed.HTTPCount)
	require.Equal(t, 1, parsed.GRPCCount)
	require.Equal(t, []string{"app.example"}, parsed.Hosts)
	require.ElementsMatch(t, []string{"GET"}, parsed.Methods)
	require.Contains(t, parsed.Limitations, "capture_limit")
	require.Contains(t, out, "[REDACTED]")

	// Direct Capture JSON is also accepted (bounded metadata counts only).
	captureJSON := `{"engagement_id":"eng-1","ca_ref":"ca_1","http":[{"method":"POST","url":"https://app.example/a","req_headers":{"X-Auth":["x-auth-secret"]},"resp_body":"token=body-secret"}],"ws":[{"url":"wss://ws.example/ws","payload":"secret"}],"grpc":[{"url":"https://grpc.example/pkg.Svc/M","method":"M"}],"limitations":["token=limit-secret"],"evidence_ids":["ev_1"]}`
	out2, ok := ParseToolOutput("mitm-json", []byte(captureJSON), 65536)
	require.True(t, ok)
	require.NotContains(t, out2, "x-auth-secret")
	require.NotContains(t, out2, "body-secret")
	require.NotContains(t, out2, "limit-secret")
	var parsed2 MITMNormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(out2), &parsed2))
	require.Equal(t, 1, parsed2.HTTPCount)
	require.Equal(t, 1, parsed2.WSCount)
	require.Equal(t, 1, parsed2.GRPCCount)
	require.ElementsMatch(t, []string{"app.example", "ws.example", "grpc.example"}, parsed2.Hosts)
	require.Contains(t, parsed2.EvidenceIDs, "ev_1")
}

func TestMITMOutputParserMalformedAndBounds(t *testing.T) {
	inputs := [][]byte{
		[]byte("{"),
		[]byte("not json"),
		[]byte(`{"log":{"entries":"bad"}}`),
		[]byte(`{"unexpected":["token=mitm-malformed-secret"]}`),
		[]byte(strings.Repeat("A", mitmParserMaxInputBytes+16)),
	}
	for i, input := range inputs {
		out, ok := ParseToolOutput("mitm-json", input, 512)
		require.True(t, ok, "input %d", i)
		require.LessOrEqual(t, len(out), 512, "input %d", i)
		require.True(t, json.Valid([]byte(out)), "input %d", i)
		require.NotContains(t, out, "mitm-malformed-secret", "input %d", i)
	}
	_, ok := ParseToolOutput("mitm-json", nil, 512)
	require.False(t, ok)
}

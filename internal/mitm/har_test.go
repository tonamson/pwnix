package mitm

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func harEntryJSON(method, rawURL, proto string, reqHeaders, respHeaders map[string]string, reqBody, respBody string) string {
	headerJSON := func(h map[string]string) string {
		parts := make([]string, 0, len(h))
		for name, value := range h {
			parts = append(parts, fmt.Sprintf(`{"name":%q,"value":%q}`, name, value))
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	return fmt.Sprintf(`{
		"startedDateTime":"2026-12-20T12:00:00Z",
		"time":12.5,
		"request":{
			"method":%q,
			"url":%q,
			"httpVersion":%q,
			"headers":%s,
			"postData":{"mimeType":"application/json","text":%q}
		},
		"response":{
			"status":200,
			"httpVersion":%q,
			"headers":%s,
			"content":{"size":%d,"mimeType":"application/json","text":%q}
		}
	}`, method, rawURL, proto, headerJSON(reqHeaders), reqBody, proto, headerJSON(respHeaders), len(respBody), respBody)
}

func harDocument(entries ...string) string {
	return fmt.Sprintf(`{"log":{"version":"1.2","entries":[%s]}}`, strings.Join(entries, ","))
}

func TestParseHARMalformedAndOversize(t *testing.T) {
	valid := harDocument(harEntryJSON("GET", "https://app.example/api/me", "HTTP/1.1", map[string]string{"Accept": "application/json"}, map[string]string{"Content-Type": "application/json"}, "", `{"ok":true}`))

	c, err := ParseHAR([]byte(valid), 1<<20)
	require.NoError(t, err)
	require.Len(t, c.HTTP, 1)
	rec := c.HTTP[0]
	require.Equal(t, "GET", rec.Method)
	require.Equal(t, "https://app.example/api/me", rec.URL)
	require.Equal(t, "HTTP/1.1", rec.Proto)
	require.Equal(t, 200, rec.Status)
	require.Equal(t, []string{"application/json"}, rec.ReqHeaders["Accept"])
	require.Equal(t, []string{"application/json"}, rec.RespHeaders["Content-Type"])
	require.Equal(t, `{"ok":true}`, rec.RespBody)
	require.Empty(t, c.WS)
	require.Empty(t, c.GRPC)
	require.Empty(t, c.Limitations)
	require.Empty(t, c.EvidenceIDs)

	// Empty/valid-but-empty HAR is a valid empty capture.
	empty, err := ParseHAR([]byte(`{"log":{"version":"1.2","entries":[]}}`), 1<<20)
	require.NoError(t, err)
	require.Empty(t, empty.HTTP)

	malformed := []struct {
		name string
		data string
	}{
		{"empty", ""},
		{"not json", "{"},
		{"trailing content", valid + `{}`},
		{"missing log", `{}`},
		{"null log", `{"log":null}`},
		{"entries wrong type", `{"log":{"entries":"nope"}}`},
		{"entry missing request", `{"log":{"entries":[{"response":{"status":200}}]}}`},
		{"entry missing url", harDocument(`{"request":{"method":"GET"},"response":{"status":200}}`)},
		{"entry invalid url", harDocument(harEntryJSON("GET", "ftp://app.example/file", "HTTP/1.1", nil, nil, "", ""))},
		{"entry missing method", harDocument(`{"request":{"method":"","url":"https://app.example/"},"response":{"status":200}}`)},
		{"entry headers wrong type", `{"log":{"entries":[{"request":{"method":"GET","url":"https://app.example/","headers":{}},"response":{"status":200}}]}}`},
		{"websocket messages wrong type", `{"log":{"entries":[{"request":{"method":"GET","url":"https://app.example/"},"response":{"status":200},"_webSocketMessages":{}}]}}`},
	}
	for _, tc := range malformed {
		t.Run("malformed_"+tc.name, func(t *testing.T) {
			_, err := ParseHAR([]byte(tc.data), 1<<20)
			require.Error(t, err)
			require.Equal(t, platform.CodeMITMCaptureUntrusted, platform.Code(err), err)
		})
	}

	// Oversized HAR is rejected with target_evidence_too_large before parsing.
	_, err = ParseHAR([]byte(valid), int64(len(valid)-1))
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceTooLarge, platform.Code(err), err)
	_, err = ParseHAR([]byte(valid), 1)
	require.Equal(t, platform.CodeTargetEvidenceTooLarge, platform.Code(err), err)

	// A zero/negative maxBytes uses the default bound.
	cDefault, err := ParseHAR([]byte(valid), 0)
	require.NoError(t, err)
	require.Len(t, cDefault.HTTP, 1)
}

func TestParseHARFieldAndRecordBounds(t *testing.T) {
	hugeHeader := strings.Repeat("h", MaxHeaderValueBytes+500)
	var headerParts []string
	// Put the oversized header first so it is deterministically within the
	// per-record header limit regardless of map iteration order.
	headerParts = append(headerParts, fmt.Sprintf(`{"name":"X-Huge","value":%q}`, hugeHeader))
	for i := 0; i < MaxHeadersPerRecord+20; i++ {
		headerParts = append(headerParts, fmt.Sprintf(`{"name":"X-H-%03d","value":"v"}`, i))
	}
	hugeBody := strings.Repeat("b", MaxBodyBytes+1024)
	entry := fmt.Sprintf(`{
		"startedDateTime":"2026-12-20T12:00:00Z",
		"time":12.5,
		"request":{
			"method":"POST",
			"url":"https://app.example/api/upload",
			"httpVersion":"HTTP/2",
			"headers":[%s],
			"postData":{"mimeType":"text/plain","text":%q}
		},
		"response":{
			"status":200,
			"httpVersion":"HTTP/2",
			"headers":[{"name":"Content-Type","value":"text/plain"}],
			"content":{"size":%d,"mimeType":"text/plain","text":%q}
		}
	}`, strings.Join(headerParts, ","), hugeBody, len(hugeBody), hugeBody)
	c, err := ParseHAR([]byte(harDocument(entry)), 4<<20)
	require.NoError(t, err)
	require.Len(t, c.HTTP, 1)
	rec := c.HTTP[0]
	require.LessOrEqual(t, len(rec.RespBody), MaxBodyBytes)
	require.LessOrEqual(t, len(rec.ReqBody), MaxBodyBytes)
	require.LessOrEqual(t, len(rec.RespHeaders), MaxHeadersPerRecord)
	require.LessOrEqual(t, len(rec.ReqHeaders), MaxHeadersPerRecord)
	require.True(t, rec.RespBodyTruncated)
	require.True(t, rec.ReqBodyTruncated)
	require.Contains(t, rec.ReqHeaders, "X-Huge")
	require.Len(t, rec.ReqHeaders["X-Huge"], 1)
	require.Len(t, rec.ReqHeaders["X-Huge"][0], MaxHeaderValueBytes)
	require.Equal(t, MaxHeaderValueBytes, len(rec.ReqHeaders["X-Huge"][0]))
	for name, values := range rec.ReqHeaders {
		require.LessOrEqual(t, len(name), MaxHeaderNameBytes)
		for _, value := range values {
			require.LessOrEqual(t, len(value), MaxHeaderValueBytes)
		}
	}
	require.NotEmpty(t, c.Limitations)
	require.Contains(t, strings.ToLower(strings.Join(c.Limitations, " ")), "truncated")

	// Entry count is bounded with an explicit limitation.
	entries := make([]string, 0, MaxHTTPRecords+7)
	one := harEntryJSON("GET", "https://app.example/item", "HTTP/1.1", nil, nil, "", "ok")
	for i := 0; i < MaxHTTPRecords+7; i++ {
		entries = append(entries, one)
	}
	cMany, err := ParseHAR([]byte(harDocument(entries...)), 16<<20)
	require.NoError(t, err)
	require.Len(t, cMany.HTTP, MaxHTTPRecords)
	require.Contains(t, strings.ToLower(strings.Join(cMany.Limitations, " ")), "limit")
}

func TestParseHARWebSocketAndBounds(t *testing.T) {
	wsMessages := make([]string, 0, MaxWSFrames+10)
	for i := 0; i < MaxWSFrames+10; i++ {
		data := "x"
		if i == 0 {
			data = strings.Repeat("w", MaxWSFrameBytes+512)
		}
		kind := "send"
		if i%2 == 1 {
			kind = "receive"
		}
		wsMessages = append(wsMessages, fmt.Sprintf(`{"type":%q,"opcode":1,"time":%d.5,"data":%q}`, kind, i, data))
	}
	entry := fmt.Sprintf(`{
		"startedDateTime":"2026-12-20T12:00:00Z",
		"request":{"method":"GET","url":"https://app.example/ws","httpVersion":"HTTP/1.1","headers":[{"name":"Upgrade","value":"websocket"}]},
		"response":{"status":101,"httpVersion":"HTTP/1.1","headers":[],"content":{"size":0,"mimeType":"","text":""}},
		"_webSocketMessages":[%s]
	}`, strings.Join(wsMessages, ","))
	c, err := ParseHAR([]byte(harDocument(entry)), 32<<20)
	require.NoError(t, err)
	require.Len(t, c.HTTP, 1)
	require.Len(t, c.WS, MaxWSFrames)
	for i, frame := range c.WS {
		require.LessOrEqual(t, len(frame.Payload), MaxWSFrameBytes)
		require.Equal(t, "https://app.example/ws", frame.URL)
		if i == 0 {
			require.True(t, frame.Truncated)
			require.Equal(t, "client_to_server", frame.Direction)
			require.Equal(t, "text", frame.Opcode)
		}
	}
	require.Contains(t, strings.ToLower(strings.Join(c.Limitations, " ")), "ws")
	require.Contains(t, strings.ToLower(strings.Join(c.Limitations, " ")), "truncated")
}

func TestParseHARAddonMetadata(t *testing.T) {
	doc := `{"log":{"version":"1.2","pwnix":{
		"engagement_id":"eng-1",
		"ca_ref":"ca_0123456789abcdef",
		"limitations":["capture_limit","scope_filtered: 1 record dropped"]
	},"entries":[]}}`
	c, err := ParseHAR([]byte(doc), 1<<20)
	require.NoError(t, err)
	require.Equal(t, "eng-1", c.EngagementID)
	require.Equal(t, "ca_0123456789abcdef", c.CARef)
	require.Contains(t, c.Limitations, "capture_limit")
	require.Contains(t, c.Limitations, "scope_filtered: 1 record dropped")

	// Metadata limitations are bounded.
	var many []string
	for i := 0; i < MaxLimitations+10; i++ {
		many = append(many, fmt.Sprintf("limit-%d", i))
	}
	raw, err := json.Marshal(map[string]any{"log": map[string]any{
		"version": "1.2",
		"pwnix":   map[string]any{"engagement_id": "eng-1", "limitations": many},
		"entries": []any{},
	}})
	require.NoError(t, err)
	bounded, err := ParseHAR(raw, 1<<20)
	require.NoError(t, err)
	require.Len(t, bounded.Limitations, MaxLimitations)

	// Control characters in metadata fail closed as untrusted.
	bad := strings.Replace(doc, `"eng-1"`, `"eng-1\ninjected"`, 1)
	_, err = ParseHAR([]byte(bad), 1<<20)
	require.Equal(t, platform.CodeMITMCaptureUntrusted, platform.Code(err))
}

func TestParseHARCredentialURLErrorDoesNotLeak(t *testing.T) {
	credURL := "https://user:supersecret@out-of-scope.example/%zz?token=querytoken"
	entry := fmt.Sprintf(`{"request":{"method":"GET","url":%q},"response":{"status":200}}`, credURL)
	_, err := ParseHAR([]byte(harDocument(entry)), 1<<20)
	require.Error(t, err)
	require.Equal(t, platform.CodeMITMCaptureUntrusted, platform.Code(err))
	for _, secret := range []string{"user", "supersecret", "querytoken", "%zz", "out-of-scope.example"} {
		require.NotContains(t, err.Error(), secret)
	}

	proxy := &Proxy{Scope: mustMatcher(t, mitmTestRules())}
	err = proxy.CheckURL("https://user:supersecret@out-of-scope.example/%zz?token=querytoken")
	require.Error(t, err)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	for _, secret := range []string{"user", "supersecret", "querytoken", "%zz", "out-of-scope.example"} {
		require.NotContains(t, err.Error(), secret)
	}
	_, err = proxy.Start(t.Context(), Session{
		EngagementID: "eng-1",
		TargetURL:    "https://user:supersecret@out-of-scope.example/path?token=querytoken",
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	for _, secret := range []string{"user", "supersecret", "querytoken", "out-of-scope.example"} {
		require.NotContains(t, err.Error(), secret)
	}
}

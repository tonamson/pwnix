package mitm

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/vault"
)

func TestWSFramesBounded(t *testing.T) {
	frames := make([]WSFrame, 0, MaxWSFrames+30)
	for i := 0; i < MaxWSFrames+30; i++ {
		frames = append(frames, WSFrame{
			URL:       "https://app.example/ws",
			Opcode:    "text",
			Direction: "server_to_client",
			Payload:   strings.Repeat("p", MaxWSFrameBytes+100),
		})
	}
	bounded, limitations := BoundWSFrames(frames)
	require.Len(t, bounded, MaxWSFrames)
	for _, frame := range bounded {
		require.LessOrEqual(t, len(frame.Payload), MaxWSFrameBytes)
		require.True(t, frame.Truncated)
	}
	require.NotEmpty(t, limitations)
	joined := strings.ToLower(strings.Join(limitations, " "))
	require.Contains(t, joined, "ws")
	require.Contains(t, joined, "truncated")

	// Empty frames are a no-op.
	empty, noLimits := BoundWSFrames(nil)
	require.Empty(t, empty)
	require.Empty(t, noLimits)

	// A small frame under both bounds is preserved unchanged.
	small, smallLimits := BoundWSFrames([]WSFrame{{URL: "https://app.example/ws", Opcode: "text", Payload: "hello"}})
	require.Equal(t, []WSFrame{{URL: "https://app.example/ws", Opcode: "text", Payload: "hello"}}, small)
	require.Empty(t, smallLimits)
}

func TestGRPCMetadataOnly(t *testing.T) {
	har := `{"log":{"version":"1.2","entries":[{
		"startedDateTime":"2026-12-20T12:00:00Z",
		"request":{
			"method":"POST",
			"url":"https://app.example/game.Inventory/GetBalance",
			"httpVersion":"HTTP/2",
			"headers":[
				{"name":"content-type","value":"application/grpc+proto"},
				{"name":"authorization","value":"Bearer grpc-target-token-77"},
				{"name":"grpc-timeout","value":"5S"},
				{"name":"x-trace-id","value":"trace-123"}
			],
			"postData":{"mimeType":"application/grpc","text":"AAECAwQFBgc="}
		},
		"response":{
			"status":200,
			"httpVersion":"HTTP/2",
			"headers":[
				{"name":"content-type","value":"application/grpc+proto"},
				{"name":"grpc-status","value":"0"},
				{"name":"x-server-meta","value":"meta-value"}
			],
			"content":{"size":8,"mimeType":"application/grpc","encoding":"base64","text":"CAkKCwwNDg=="}
		}
	}]}}`
	c, err := ParseHAR([]byte(har), 1<<20)
	require.NoError(t, err)
	require.Empty(t, c.HTTP, "gRPC entries are represented as metadata-only GRPC records")
	require.Len(t, c.GRPC, 1)
	call := c.GRPC[0]
	require.Equal(t, "https://app.example/game.Inventory/GetBalance", call.URL)
	require.Equal(t, "HTTP/2", call.Proto)
	require.Equal(t, "game.Inventory", call.Service)
	require.Equal(t, "GetBalance", call.Method)
	require.Equal(t, "/game.Inventory/GetBalance", call.FullMethod)
	require.Equal(t, "0", call.Status)
	require.True(t, call.BodyOmitted)
	require.Equal(t, "application/grpc+proto", call.RequestMetadata["Content-Type"][0])
	require.Equal(t, []string{"Bearer grpc-target-token-77"}, call.RequestMetadata["Authorization"])
	require.Equal(t, []string{"5S"}, call.RequestMetadata["Grpc-Timeout"])
	require.Equal(t, []string{"0"}, call.ResponseMetadata["Grpc-Status"])
	require.Equal(t, []string{"meta-value"}, call.ResponseMetadata["X-Server-Meta"])
	require.Contains(t, strings.ToLower(strings.Join(c.Limitations, " ")), "grpc_body_omitted")

	// No raw gRPC body is retained anywhere in the capture.
	encoded, err := json.Marshal(c)
	require.NoError(t, err)
	text := string(encoded)
	require.NotContains(t, text, "CAkKCwwNDg==")
	require.NotContains(t, text, "AAECAwQFBgc=")
	require.NotContains(t, text, "\x00\x01\x02\x03\x04\x05\x06\x07")
	require.NotContains(t, text, "\x08\x09\x0a\x0b\x0c\x0d\x0e")

	// Metadata is sanitized for report views.
	base := vault.NewRedactor()
	clean, err := SanitizeForReport(c, base, evidence.NewExemptor(base))
	require.NoError(t, err)
	require.Len(t, clean.GRPC, 1)
	cleanJSON, err := json.Marshal(clean)
	require.NoError(t, err)
	require.NotContains(t, string(cleanJSON), "grpc-target-token-77")
	require.Equal(t, []string{vault.RedactionMarker}, clean.GRPC[0].RequestMetadata["Authorization"])

	// Oversized/too-many gRPC metadata values are bounded and flagged.
	headers := []string{
		`{"name":"content-type","value":"application/grpc"}`,
		fmt.Sprintf(`{"name":"x-big","value":%q}`, strings.Repeat("m", MaxMetadataValueBytes+300)),
	}
	for i := 0; i < MaxMetadataEntries+10; i++ {
		headers = append(headers, fmt.Sprintf(`{"name":"x-m-%03d","value":"v"}`, i))
	}
	bigHAR := fmt.Sprintf(`{"log":{"version":"1.2","entries":[{
		"request":{"method":"POST","url":"https://app.example/pkg.Svc/Method","httpVersion":"HTTP/2","headers":[%s]},
		"response":{"status":200,"httpVersion":"HTTP/2","headers":[{"name":"grpc-status","value":"0"}],"content":{"size":0,"text":""}}
	}]}}`, strings.Join(headers, ","))
	big, err := ParseHAR([]byte(bigHAR), 2<<20)
	require.NoError(t, err)
	require.Len(t, big.GRPC, 1)
	require.LessOrEqual(t, len(big.GRPC[0].RequestMetadata), MaxMetadataEntries)
	for _, values := range big.GRPC[0].RequestMetadata {
		for _, value := range values {
			require.LessOrEqual(t, len(value), MaxMetadataValueBytes)
		}
	}
	require.Contains(t, strings.ToLower(strings.Join(big.Limitations, " ")), "metadata")

	// Malformed gRPC base64/content is still untrusted and rejected.
	badHAR := strings.Replace(har, `"encoding":"base64"`, `"encoding":"base64"`, 1)
	badHAR = strings.Replace(badHAR, `"text":"CAkKCwwNDg=="`, `"text":"!!!not-base64!!!"`, 1)
	_, err = ParseHAR([]byte(badHAR), 1<<20)
	require.Error(t, err)
	require.Equal(t, platform.CodeMITMCaptureUntrusted, platform.Code(err))
}

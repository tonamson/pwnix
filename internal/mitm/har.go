package mitm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"pwnix/internal/platform"
)

type harRoot struct {
	Log *harLog `json:"log"`
}

type harLog struct {
	Version string          `json:"version"`
	Entries json.RawMessage `json:"entries"`
	Pwnix   *harPwnix       `json:"pwnix"`
}

type harPwnix struct {
	EngagementID string   `json:"engagement_id"`
	CARef        string   `json:"ca_ref"`
	Limitations  []string `json:"limitations"`
}

type harEntry struct {
	Request           harRequest      `json:"request"`
	Response          harResponse     `json:"response"`
	WebSocketMessages json.RawMessage `json:"_webSocketMessages"`
	SNI               string          `json:"_sni"`
}

type harRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Headers     []harHeader  `json:"headers"`
	PostData    *harPostData `json:"postData"`
}

type harResponse struct {
	Status      *int        `json:"status"`
	HTTPVersion string      `json:"httpVersion"`
	Headers     []harHeader `json:"headers"`
	Content     *harContent `json:"content"`
}

type harHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
	Encoding string `json:"encoding"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
	Encoding string `json:"encoding"`
}

type harWSMessage struct {
	Type   string `json:"type"`
	Opcode any    `json:"opcode"`
	Time   any    `json:"time"`
	Data   string `json:"data"`
}

// ParseHAR parses a bounded HAR document into a Capture. Untrusted/malformed
// HAR returns mitm_capture_untrusted; an oversized document returns
// target_evidence_too_large. HTTP entries are bounded per field/record,
// WebSocket frames are count/byte bounded, and gRPC entries are reduced to
// metadata with bodies discarded.
func ParseHAR(data []byte, maxBytes int64) (Capture, error) {
	limit := effectiveMaxBytes(maxBytes)
	if int64(len(data)) > limit {
		return Capture{}, platform.Errorf(platform.CodeTargetEvidenceTooLarge,
			"HAR capture %d bytes exceeds limit %d", len(data), limit)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR capture is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var root harRoot
	if err := dec.Decode(&root); err != nil {
		return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR capture is not valid JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR capture has trailing content")
	}
	if root.Log == nil {
		return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR capture is missing log")
	}
	if len(bytes.TrimSpace(root.Log.Entries)) == 0 || string(bytes.TrimSpace(root.Log.Entries)) == "null" {
		return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR capture is missing entries")
	}
	var entries []harEntry
	if err := json.Unmarshal(root.Log.Entries, &entries); err != nil {
		return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR capture entries are malformed")
	}

	var cap Capture
	limSeen := map[string]struct{}{}
	if root.Log.Pwnix != nil {
		engagementID, ok := boundedHARMetadata(root.Log.Pwnix.EngagementID, 256)
		if !ok {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR log engagement metadata is invalid")
		}
		caRef, ok := boundedHARMetadata(root.Log.Pwnix.CARef, 256)
		if !ok {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR log CA metadata is invalid")
		}
		cap.EngagementID = engagementID
		cap.CARef = caRef
		for _, limitation := range root.Log.Pwnix.Limitations {
			safe, ok := boundedHARMetadata(limitation, MaxLimitationBytes)
			if !ok {
				return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR log metadata limitations are invalid")
			}
			if safe != "" {
				appendLimitation(&cap.Limitations, limSeen, safe)
			}
		}
	}
	var wsFrames []WSFrame
	httpLimited := false
	grpcLimited := false
	wsLimited := false

	for _, entry := range entries {
		entryURL := entry.Request.URL
		if entryURL == "" || strings.TrimSpace(entry.Request.Method) == "" || entry.Response.Status == nil {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR entry is missing request method/url or response status")
		}
		if strings.TrimSpace(entry.Request.Method) != entry.Request.Method || len(entry.Request.Method) > 32 {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR entry method is invalid")
		}
		if err := validateCaptureURL(entryURL, true); err != nil {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR entry url is invalid")
		}
		if *entry.Response.Status < 0 || *entry.Response.Status > 999 {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR entry response status is invalid")
		}
		if strings.ContainsAny(entry.SNI, "\x00\r\n") || len(entry.SNI) > 255 {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR entry SNI is invalid")
		}

		httpReqHeaders, err := parseHARHeaders(entry.Request.Headers, MaxHeadersPerRecord, MaxHeaderNameBytes, MaxHeaderValueBytes, "http_headers_truncated", &cap.Limitations, limSeen)
		if err != nil {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR request headers are invalid")
		}
		httpRespHeaders, err := parseHARHeaders(entry.Response.Headers, MaxHeadersPerRecord, MaxHeaderNameBytes, MaxHeaderValueBytes, "http_headers_truncated", &cap.Limitations, limSeen)
		if err != nil {
			return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR response headers are invalid")
		}

		var reqBody, respBody string
		var reqTruncated, respTruncated bool
		var reqSize, respSize int64
		if entry.Request.PostData != nil {
			reqBody, reqTruncated, err = decodeHARBody(entry.Request.PostData.Text, entry.Request.PostData.Encoding, "http_body_truncated", &cap.Limitations, limSeen)
			if err != nil {
				return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR request body encoding is invalid")
			}
			reqSize = int64(len(reqBody))
		}
		if entry.Response.Content != nil {
			respBody, respTruncated, err = decodeHARBody(entry.Response.Content.Text, entry.Response.Content.Encoding, "http_body_truncated", &cap.Limitations, limSeen)
			if err != nil {
				return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR response body encoding is invalid")
			}
			if entry.Response.Content.Size > 0 {
				respSize = entry.Response.Content.Size
			} else {
				respSize = int64(len(respBody))
			}
		}

		if isGRPCEntry(httpReqHeaders, httpRespHeaders) {
			// Metadata is separately bounded; bodies are validated then
			// discarded so raw protobuf/frames never enter the capture.
			reqMeta, err := parseHARHeaders(entry.Request.Headers, MaxMetadataEntries, MaxHeaderNameBytes, MaxMetadataValueBytes, "grpc_metadata_truncated", &cap.Limitations, limSeen)
			if err != nil {
				return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR gRPC request metadata is invalid")
			}
			respMeta, err := parseHARHeaders(entry.Response.Headers, MaxMetadataEntries, MaxHeaderNameBytes, MaxMetadataValueBytes, "grpc_metadata_truncated", &cap.Limitations, limSeen)
			if err != nil {
				return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR gRPC response metadata is invalid")
			}
			appendLimitation(&cap.Limitations, limSeen, "grpc_body_omitted: gRPC message bodies are metadata-only")
			if len(cap.GRPC) >= MaxGRPCCalls {
				if !grpcLimited {
					grpcLimited = true
					appendLimitation(&cap.Limitations, limSeen, fmt.Sprintf("grpc_record_limit: limit %d gRPC calls reached", MaxGRPCCalls))
				}
			} else {
				service, method, fullMethod := grpcMethodParts(entryURL)
				proto := entry.Request.HTTPVersion
				if proto == "" {
					proto = entry.Response.HTTPVersion
				}
				status := firstHeaderValue(respMeta, "Grpc-Status")
				call := GRPCall{
					URL:              entryURL,
					SNI:              entry.SNI,
					Proto:            proto,
					Service:          service,
					Method:           method,
					FullMethod:       fullMethod,
					Status:           status,
					HTTPStatus:       *entry.Response.Status,
					RequestMetadata:  reqMeta,
					ResponseMetadata: respMeta,
					BodyOmitted:      true,
					RequestSize:      reqSize,
					ResponseSize:     respSize,
				}
				cap.GRPC = append(cap.GRPC, call)
			}
		} else {
			if len(cap.HTTP) >= MaxHTTPRecords {
				if !httpLimited {
					httpLimited = true
					appendLimitation(&cap.Limitations, limSeen, fmt.Sprintf("http_record_limit: limit %d HTTP records reached", MaxHTTPRecords))
				}
			} else {
				proto := entry.Request.HTTPVersion
				if proto == "" {
					proto = entry.Response.HTTPVersion
				}
				cap.HTTP = append(cap.HTTP, HTTPRecord{
					Method:            entry.Request.Method,
					URL:               entryURL,
					SNI:               entry.SNI,
					Proto:             proto,
					Status:            *entry.Response.Status,
					ReqHeaders:        httpReqHeaders,
					RespHeaders:       httpRespHeaders,
					ReqBody:           reqBody,
					RespBody:          respBody,
					ReqBodyTruncated:  reqTruncated,
					RespBodyTruncated: respTruncated,
				})
			}
		}

		if len(bytes.TrimSpace(entry.WebSocketMessages)) > 0 && string(bytes.TrimSpace(entry.WebSocketMessages)) != "null" {
			var messages []harWSMessage
			if err := json.Unmarshal(entry.WebSocketMessages, &messages); err != nil {
				return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR websocket messages are malformed")
			}
			for _, msg := range messages {
				if len(wsFrames) >= MaxWSFrames {
					if !wsLimited {
						wsLimited = true
						appendLimitation(&cap.Limitations, limSeen, fmt.Sprintf("ws_frames_truncated: limit %d frames reached", MaxWSFrames))
					}
					break
				}
				opcode, err := opcodeName(msg.Opcode)
				if err != nil {
					return Capture{}, platform.Errorf(platform.CodeMITMCaptureUntrusted, "HAR websocket opcode is invalid")
				}
				oversized := len(msg.Data) > MaxWSFrameBytes
				if oversized {
					cut := MaxWSFrameBytes
					for cut > 0 && !utf8.ValidString(msg.Data[:cut]) {
						cut--
					}
					msg.Data = msg.Data[:cut]
					appendLimitation(&cap.Limitations, limSeen, fmt.Sprintf("ws_frame_truncated: frame exceeded %d bytes", MaxWSFrameBytes))
				}
				wsFrames = append(wsFrames, WSFrame{
					URL:       entryURL,
					SNI:       entry.SNI,
					Opcode:    opcode,
					Direction: wsDirection(msg.Type),
					Payload:   msg.Data,
					Truncated: oversized,
				})
			}
		}
	}

	if len(wsFrames) > 0 {
		cap.WS = wsFrames
	}

	// Ensure the total parsed capture remains inside the configured byte
	// budget in addition to field/record bounds. If a pathological HAR expands
	// beyond the bound, fail closed with target_evidence_too_large.
	if encoded, err := json.Marshal(cap); err == nil && int64(len(encoded)) > limit {
		return Capture{}, platform.Errorf(platform.CodeTargetEvidenceTooLarge,
			"parsed HAR capture %d bytes exceeds limit %d", len(encoded), limit)
	}
	return cap, nil
}

func boundedHARMetadata(raw string, max int) (string, bool) {
	if len(raw) > max || !utf8.ValidString(raw) {
		return "", false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return raw, true
}

// validateCaptureURL validates a capture URL without echoing the raw URL or
// its userinfo/query values in returned errors.
func validateCaptureURL(raw string, allowWebSocket bool) error {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\x00\r\n") {
		return fmt.Errorf("malformed URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("malformed URL")
	}
	scheme := strings.ToLower(u.Scheme)
	allowed := scheme == "http" || scheme == "https"
	if allowWebSocket && (scheme == "ws" || scheme == "wss") {
		allowed = true
	}
	if !allowed {
		return fmt.Errorf("unsupported URL scheme")
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("missing URL host")
	}
	if port := u.Port(); port != "" {
		for _, r := range port {
			if r < '0' || r > '9' {
				return fmt.Errorf("invalid URL port")
			}
		}
	}
	return nil
}

func parseHARHeaders(headers []harHeader, maxEntries, maxName, maxValue int, truncLabel string, limitations *[]string, seen map[string]struct{}) (map[string][]string, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	out := make(map[string][]string)
	count := 0
	for _, h := range headers {
		name := h.Name
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\x00\r\n") {
			return nil, fmt.Errorf("invalid header name")
		}
		if count >= maxEntries {
			appendLimitation(limitations, seen, fmt.Sprintf("%s: limit %d entries reached", truncLabel, maxEntries))
			break
		}
		safeName, nameTruncated := limitString(name, maxName)
		safeValue, valueTruncated := limitString(h.Value, maxValue)
		if nameTruncated || valueTruncated {
			appendLimitation(limitations, seen, fmt.Sprintf("%s: value truncated", truncLabel))
		}
		canonical := http.CanonicalHeaderKey(safeName)
		count++
		if len(out[canonical]) >= 16 {
			appendLimitation(limitations, seen, fmt.Sprintf("%s: per-name value limit reached", truncLabel))
			continue
		}
		out[canonical] = append(out[canonical], safeValue)
	}
	return out, nil
}

func decodeHARBody(text, encoding, truncLabel string, limitations *[]string, seen map[string]struct{}) (string, bool, error) {
	var data []byte
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		data = []byte(text)
	case "base64":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil {
			return "", false, err
		}
		data = decoded
	default:
		return "", false, fmt.Errorf("unsupported content encoding")
	}
	if len(data) > MaxBodyBytes {
		cut := MaxBodyBytes
		for cut > 0 && !utf8.Valid(data[:cut]) {
			cut--
		}
		appendLimitation(limitations, seen, fmt.Sprintf("%s: body exceeds %d bytes", truncLabel, MaxBodyBytes))
		return string(data[:cut]), true, nil
	}
	return string(data), false, nil
}

func isGRPCEntry(req, resp map[string][]string) bool {
	for _, headers := range []map[string][]string{req, resp} {
		for _, value := range headers["Content-Type"] {
			lower := strings.ToLower(value)
			if strings.Contains(lower, "application/grpc") {
				return true
			}
		}
	}
	return false
}

func firstHeaderValue(headers map[string][]string, name string) string {
	values := headers[http.CanonicalHeaderKey(name)]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func grpcMethodParts(rawURL string) (service, method, fullMethod string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", "", ""
	}
	path := u.Path
	if path == "" {
		return "", "", ""
	}
	fullMethod = path
	trimmed := strings.TrimPrefix(path, "/")
	if idx := strings.LastIndex(trimmed, "/"); idx >= 0 {
		service = trimmed[:idx]
		method = trimmed[idx+1:]
	} else {
		method = trimmed
	}
	return service, method, fullMethod
}

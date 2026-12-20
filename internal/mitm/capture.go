// Package mitm implements the scope-filtered lab MITM proxy session contract,
// bounded HTTP/WebSocket/gRPC capture parsing, report sanitization and
// authorized target-proof handoff to the V4 evidence store.
//
// Capture artifacts are untrusted input. Out-of-scope hosts are filtered before
// capture, fields are bounded, operator/system secrets are removed from report
// views, and raw target proof values are retained only as encrypted target
// evidence through internal/evidence.
package mitm

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/vault"
)

const (
	// DefaultMaxBytes is the default capture/HAR byte bound (8 MiB).
	DefaultMaxBytes int64 = 8 << 20

	MaxHTTPRecords        = 1024
	MaxGRPCCalls          = 1024
	MaxWSFrames           = 256
	MaxWSFrameBytes       = 16 << 10
	MaxHeadersPerRecord   = 64
	MaxHeaderNameBytes    = 256
	MaxHeaderValueBytes   = 4096
	MaxBodyBytes          = 32 << 10
	MaxMetadataEntries    = 32
	MaxMetadataValueBytes = 1024
	MaxLimitations        = 256
	MaxLimitationBytes    = 512
	MaxEvidenceIDs        = 256
)

// Capture is the bounded, structured traffic capture for one MITM session.
// HTTP holds HTTP/1.1 and HTTP/2 request/response records (bounded bodies),
// WS holds bounded WebSocket frames and GRPC holds metadata-only gRPC/HTTP2
// records. Limitations records truncation/filtering/threat notes. EvidenceIDs
// links target proof values captured through the V4 evidence store.
type Capture struct {
	EngagementID string       `json:"engagement_id,omitempty"`
	HTTP         []HTTPRecord `json:"http,omitempty"`
	WS           []WSFrame    `json:"ws,omitempty"`
	GRPC         []GRPCall    `json:"grpc,omitempty"`
	Limitations  []string     `json:"limitations,omitempty"`
	EvidenceIDs  []string     `json:"evidence_ids,omitempty"`
}

// HTTPRecord is one bounded HTTP request/response capture record.
type HTTPRecord struct {
	Method            string              `json:"method"`
	URL               string              `json:"url"`
	SNI               string              `json:"sni,omitempty"`
	Proto             string              `json:"proto,omitempty"`
	Status            int                 `json:"status,omitempty"`
	ReqHeaders        map[string][]string `json:"req_headers,omitempty"`
	RespHeaders       map[string][]string `json:"resp_headers,omitempty"`
	ReqBody           string              `json:"req_body,omitempty"`
	RespBody          string              `json:"resp_body,omitempty"`
	ReqBodyTruncated  bool                `json:"req_body_truncated,omitempty"`
	RespBodyTruncated bool                `json:"resp_body_truncated,omitempty"`
}

// GRPCall is one metadata-only HTTP/2 gRPC call. gRPC message bodies are
// deliberately never retained in a capture; only bounded metadata is stored.
type GRPCall struct {
	URL              string              `json:"url"`
	SNI              string              `json:"sni,omitempty"`
	Proto            string              `json:"proto,omitempty"`
	Service          string              `json:"service,omitempty"`
	Method           string              `json:"method,omitempty"`
	FullMethod       string              `json:"full_method,omitempty"`
	Status           string              `json:"grpc_status,omitempty"`
	HTTPStatus       int                 `json:"http_status,omitempty"`
	RequestMetadata  map[string][]string `json:"request_metadata,omitempty"`
	ResponseMetadata map[string][]string `json:"response_metadata,omitempty"`
	BodyOmitted      bool                `json:"body_omitted"`
	RequestSize      int64               `json:"request_size,omitempty"`
	ResponseSize     int64               `json:"response_size,omitempty"`
}

func effectiveMaxBytes(maxBytes int64) int64 {
	if maxBytes <= 0 {
		return DefaultMaxBytes
	}
	return maxBytes
}

func truncateBytesString(s string, max int) (string, bool) {
	if max <= 0 {
		if s == "" {
			return "", false
		}
		return "", true
	}
	if len(s) <= max {
		return s, false
	}
	cut := max
	// Keep the value valid UTF-8 when possible without exceeding the byte cap.
	for cut > 0 && !utf8.ValidString(s[:cut]) {
		cut--
	}
	if cut == 0 {
		cut = max
	}
	return s[:cut], true
}

func limitString(s string, max int) (string, bool) {
	if max <= 0 {
		return "", s != ""
	}
	if len(s) <= max {
		return s, false
	}
	return s[:max], true
}

func appendLimitation(limitations *[]string, seen map[string]struct{}, msg string) {
	if msg == "" || len(*limitations) >= MaxLimitations {
		return
	}
	if seen == nil {
		seen = map[string]struct{}{}
	}
	if _, exists := seen[msg]; exists {
		return
	}
	if len(msg) > MaxLimitationBytes {
		msg = msg[:MaxLimitationBytes]
	}
	seen[msg] = struct{}{}
	*limitations = append(*limitations, msg)
}

func copyLimitations(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for i, msg := range in {
		if i >= MaxLimitations {
			break
		}
		msg, _ = truncateBytesString(msg, MaxLimitationBytes)
		out = append(out, msg)
	}
	return out
}

func copyStringSets(in map[string][]string) map[string][]string {
	if in == nil {
		return nil
	}
	out := make(map[string][]string, len(in))
	for name, values := range in {
		cp := make([]string, len(values))
		copy(cp, values)
		out[name] = cp
	}
	return out
}

func copyHTTPRecord(in HTTPRecord) HTTPRecord {
	in.ReqHeaders = copyStringSets(in.ReqHeaders)
	in.RespHeaders = copyStringSets(in.RespHeaders)
	return in
}

func copyGRPCCall(in GRPCall) GRPCall {
	in.RequestMetadata = copyStringSets(in.RequestMetadata)
	in.ResponseMetadata = copyStringSets(in.ResponseMetadata)
	return in
}

// isSensitiveHeader reports whether a header carries credentials/session
// material that must never appear in a report summary view, even when a base
// pattern would not recognize the raw value.
func isSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "x-auth-token", "x-session-token", "x-access-token",
		"x-refresh-token", "x-csrf-token", "x-xsrf-token",
		"x-amz-security-token", "x-goog-api-key", "x-firebase-auth":
		return true
	}
	return strings.Contains(lower, "token") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "api-key") ||
		strings.Contains(lower, "apikey") ||
		strings.Contains(lower, "cookie") ||
		strings.Contains(lower, "authorization")
}

// SanitizeForReport returns a sanitized copy of a capture for non-evidence
// report/summary surfaces. Operator/system secrets are removed via the base
// redactor (or the scoped exemptor's base), only exact scoped-exempt target
// proof values for c.EngagementID are preserved, and credential headers are
// always masked so session/auth tokens remain only in the encrypted evidence
// store and report appendix. The input capture is never mutated.
func SanitizeForReport(c Capture, base *vault.Redactor, exempt evidence.Exemptor) (Capture, error) {
	if base == nil && exempt == nil {
		return Capture{}, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed,
			"report sanitization requires a base redactor or scoped exemptor")
	}
	engagementID := c.EngagementID

	text := func(s string) string {
		if s == "" {
			return s
		}
		var out string
		if exempt != nil {
			out = exempt.RedactExcept(engagementID, s)
			// Fail closed if the caller supplied a base redactor with exact
			// operator secrets that the exemptor's base did not redact.
			if base != nil && base.ContainsExactSecret(out) {
				out = base.RedactString(out)
			}
			return out
		}
		return base.RedactString(s)
	}
	urlText := func(raw string) string {
		if raw == "" {
			return raw
		}
		// Reject embedded userinfo with a fixed marker before base redaction.
		if idx := strings.Index(raw, "://"); idx >= 0 {
			rest := raw[idx+3:]
			if at := strings.Index(rest, "@"); at >= 0 {
				if slash := strings.IndexAny(rest, "/?#"); slash < 0 || at < slash {
					raw = raw[:idx+3] + vault.RedactionMarker + rest[at:]
				}
			}
		}
		return text(raw)
	}
	sanitizeHeaders := func(headers map[string][]string) map[string][]string {
		if headers == nil {
			return nil
		}
		out := make(map[string][]string, len(headers))
		for name, values := range headers {
			safeName := text(name)
			if isSensitiveHeader(name) {
				if len(values) == 0 {
					out[safeName] = nil
					continue
				}
				masked := make([]string, len(values))
				for i := range masked {
					masked[i] = vault.RedactionMarker
				}
				out[safeName] = masked
				continue
			}
			cp := make([]string, len(values))
			for i, value := range values {
				cp[i] = text(value)
			}
			out[safeName] = cp
		}
		return out
	}

	clean := Capture{
		EngagementID: c.EngagementID,
		Limitations:  make([]string, 0, len(c.Limitations)),
		EvidenceIDs:  append([]string(nil), c.EvidenceIDs...),
	}
	for _, msg := range c.Limitations {
		clean.Limitations = append(clean.Limitations, text(msg))
	}
	if len(c.HTTP) > 0 {
		clean.HTTP = make([]HTTPRecord, 0, len(c.HTTP))
		for _, rec := range c.HTTP {
			clean.HTTP = append(clean.HTTP, HTTPRecord{
				Method:            text(rec.Method),
				URL:               urlText(rec.URL),
				SNI:               text(rec.SNI),
				Proto:             text(rec.Proto),
				Status:            rec.Status,
				ReqHeaders:        sanitizeHeaders(rec.ReqHeaders),
				RespHeaders:       sanitizeHeaders(rec.RespHeaders),
				ReqBody:           text(rec.ReqBody),
				RespBody:          text(rec.RespBody),
				ReqBodyTruncated:  rec.ReqBodyTruncated,
				RespBodyTruncated: rec.RespBodyTruncated,
			})
		}
	}
	if len(c.WS) > 0 {
		clean.WS = make([]WSFrame, 0, len(c.WS))
		for _, frame := range c.WS {
			cf := frame
			cf.URL = urlText(frame.URL)
			cf.SNI = text(frame.SNI)
			cf.Opcode = text(frame.Opcode)
			cf.Direction = text(frame.Direction)
			cf.Payload = text(frame.Payload)
			clean.WS = append(clean.WS, cf)
		}
	}
	if len(c.GRPC) > 0 {
		clean.GRPC = make([]GRPCall, 0, len(c.GRPC))
		for _, call := range c.GRPC {
			cc := call
			cc.URL = urlText(call.URL)
			cc.SNI = text(call.SNI)
			cc.Proto = text(call.Proto)
			cc.Service = text(call.Service)
			cc.Method = text(call.Method)
			cc.FullMethod = text(call.FullMethod)
			cc.Status = text(call.Status)
			cc.RequestMetadata = sanitizeHeaders(call.RequestMetadata)
			cc.ResponseMetadata = sanitizeHeaders(call.ResponseMetadata)
			clean.GRPC = append(clean.GRPC, cc)
		}
	}
	return clean, nil
}

// EvidenceBinding binds MITM target-proof handoff to an engagement, report
// scope and U1 approval. Missing bindings fail closed in evidence.Store.
type EvidenceBinding struct {
	EngagementID  string
	RunID         string
	NodeID        string
	FindingID     string
	ArtifactID    string
	ScopeRef      string
	ApprovalID    string
	CaptureSource string
}

// EvidenceHandoff captures raw target proof values found in a MITM capture as
// encrypted SecretClassTargetEvidence records via the Task 5 evidence store.
type EvidenceHandoff struct {
	Store   *evidence.Store
	Binding EvidenceBinding
}

type proofCandidate struct {
	raw  string
	kind domain.EvidenceKind
}

func (h EvidenceHandoff) captureOne(ctx context.Context, candidate proofCandidate) (domain.TargetEvidence, error) {
	source := strings.TrimSpace(h.Binding.CaptureSource)
	if source == "" {
		source = "mitm_capture"
	}
	return h.Store.Capture(ctx, evidence.Capture{
		EngagementID:  h.Binding.EngagementID,
		RunID:         h.Binding.RunID,
		NodeID:        h.Binding.NodeID,
		FindingID:     h.Binding.FindingID,
		ArtifactID:    h.Binding.ArtifactID,
		CaptureSource: source,
		ScopeRef:      h.Binding.ScopeRef,
		ApprovalID:    h.Binding.ApprovalID,
		Class:         domain.SecretClassTargetEvidence,
		Kind:          candidate.kind,
		Encoding:      "utf-8",
		Raw:           []byte(candidate.raw),
	})
}

func headerProofKind(name string) domain.EvidenceKind {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "cookie") || strings.Contains(lower, "session") {
		return domain.EvidenceKindSessionToken
	}
	return domain.EvidenceKindAuthToken
}

func collectHeaderProofs(headers map[string][]string, out *[]proofCandidate) {
	if len(headers) == 0 {
		return
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !isSensitiveHeader(name) {
			continue
		}
		kind := headerProofKind(name)
		for _, value := range headers[name] {
			if strings.TrimSpace(value) == "" {
				continue
			}
			*out = append(*out, proofCandidate{raw: value, kind: kind})
		}
	}
}

func collectJSONProofs(body string, out *[]proofCandidate) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') || len(trimmed) > MaxBodyBytes {
		return
	}
	var value any
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		return
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 16 || len(*out) > MaxEvidenceIDs*4 {
			return
		}
		switch typed := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(typed))
			for key := range typed {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				lower := strings.ToLower(key)
				child := typed[key]
				if s, ok := child.(string); ok && strings.TrimSpace(s) != "" {
					switch {
					case strings.Contains(lower, "receipt"):
						*out = append(*out, proofCandidate{raw: s, kind: domain.EvidenceKindReceipt})
					case strings.Contains(lower, "session"):
						*out = append(*out, proofCandidate{raw: s, kind: domain.EvidenceKindSessionToken})
					case strings.Contains(lower, "token") || strings.Contains(lower, "auth") ||
						strings.Contains(lower, "apikey") || strings.Contains(lower, "api_key"):
						*out = append(*out, proofCandidate{raw: s, kind: domain.EvidenceKindAuthToken})
					}
				}
				walk(child, depth+1)
			}
		case []any:
			for _, item := range typed {
				walk(item, depth+1)
			}
		}
	}
	walk(value, 0)
}

// CaptureTargetProofs scans the capture for Authorization/Cookie/session/auth
// tokens and receipt values, captures each unique raw value through the Task 5
// evidence store (encrypted target evidence), appends the evidence IDs to c
// and returns the newly added IDs. On any capture failure the capture's
// EvidenceIDs is left unchanged and the typed error is returned.
func (h EvidenceHandoff) CaptureTargetProofs(ctx context.Context, c *Capture) ([]string, error) {
	if c == nil {
		return nil, platform.Errorf(platform.CodeTargetEvidenceMissing, "capture is required for evidence handoff")
	}
	if h.Store == nil {
		return nil, platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence store is not configured")
	}
	var candidates []proofCandidate
	for _, rec := range c.HTTP {
		collectHeaderProofs(rec.ReqHeaders, &candidates)
		collectHeaderProofs(rec.RespHeaders, &candidates)
		collectJSONProofs(rec.ReqBody, &candidates)
		collectJSONProofs(rec.RespBody, &candidates)
	}
	for _, frame := range c.WS {
		collectJSONProofs(frame.Payload, &candidates)
	}
	for _, call := range c.GRPC {
		collectHeaderProofs(call.RequestMetadata, &candidates)
		collectHeaderProofs(call.ResponseMetadata, &candidates)
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	seen := map[string]struct{}{}
	for _, id := range c.EvidenceIDs {
		seen["id:"+id] = struct{}{}
	}
	var added []string
	for _, candidate := range candidates {
		key := string(candidate.kind) + "\x00" + candidate.raw
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		ev, err := h.captureOne(ctx, candidate)
		if err != nil {
			return nil, err
		}
		if _, exists := seen["id:"+ev.ID]; exists {
			continue
		}
		if len(c.EvidenceIDs) >= MaxEvidenceIDs {
			if len(added) == 0 {
				return nil, platform.Errorf(platform.CodeTargetEvidenceTooLarge, "capture evidence id limit %d exceeded", MaxEvidenceIDs)
			}
			limSeen := map[string]struct{}{}
			for _, msg := range c.Limitations {
				limSeen[msg] = struct{}{}
			}
			appendLimitation(&c.Limitations, limSeen, "evidence_ids_truncated")
			break
		}
		seen["id:"+ev.ID] = struct{}{}
		c.EvidenceIDs = append(c.EvidenceIDs, ev.ID)
		added = append(added, ev.ID)
	}
	return added, nil
}

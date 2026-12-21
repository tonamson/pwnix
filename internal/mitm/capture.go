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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/scope"
	"pwnix/internal/store"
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
	CARef        string       `json:"ca_ref,omitempty"`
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

// tokenizeName lowercases a header/key name and splits it on separators and
// camelCase boundaries so credential words are matched on word boundaries
// ("author" is not "auth").
func tokenizeName(raw string) []string {
	var tokens []string
	var cur []rune
	var prev rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for _, r := range raw {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlnum {
			flush()
			prev = r
			continue
		}
		if r >= 'A' && r <= 'Z' && ((prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')) {
			flush()
		}
		cur = append(cur, r)
		prev = r
	}
	flush()
	return tokens
}

func hasCredentialTokenWord(tokens []string) bool {
	for _, token := range tokens {
		switch token {
		case "token", "tokens", "secret", "secrets", "password", "passwd", "pwd",
			"cookie", "cookies", "authorization", "authorisation", "credential",
			"credentials", "auth", "apikey", "jwt", "bearer":
			return true
		}
	}
	for i := 0; i+1 < len(tokens); i++ {
		a, b := tokens[i], tokens[i+1]
		if b != "key" && b != "keys" {
			continue
		}
		switch a {
		case "api", "private", "access", "secret", "client", "signing", "master":
			return true
		}
	}
	return false
}

// isSensitiveHeader reports whether a header carries credentials/session
// material that must never appear in a report summary view, even when a base
// pattern would not recognize the raw value. Matching is case-insensitive and
// normalized on word boundaries (X-Auth and X-Access-Key are sensitive;
// X-Author is not).
func isSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"www-authenticate", "proxy-authenticate", "x-auth", "x-key":
		return true
	}
	if strings.HasPrefix(lower, "x-auth-") || strings.HasPrefix(lower, "x-access-") ||
		strings.HasPrefix(lower, "x-private-") || strings.HasPrefix(lower, "x-secret-") ||
		strings.HasPrefix(lower, "x-api-") {
		return true
	}
	return hasCredentialTokenWord(tokenizeName(lower))
}

func jsonProofKind(key string) (domain.EvidenceKind, bool) {
	tokens := tokenizeName(key)
	has := func(word string) bool {
		for _, t := range tokens {
			if t == word {
				return true
			}
		}
		return false
	}
	if has("receipt") || has("receipts") {
		return domain.EvidenceKindReceipt, true
	}
	if has("session") || has("cookie") || has("cookies") {
		return domain.EvidenceKindSessionToken, true
	}
	if has("token") || has("tokens") || has("auth") || has("authorization") ||
		has("apikey") || has("jwt") || has("bearer") {
		return domain.EvidenceKindAuthToken, true
	}
	for i := 0; i+1 < len(tokens); i++ {
		a, b := tokens[i], tokens[i+1]
		if (a == "api" || a == "private" || a == "access" || a == "secret" || a == "client") && (b == "key" || b == "secret") {
			return domain.EvidenceKindAuthToken, true
		}
	}
	return "", false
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
		CARef:        text(c.CARef),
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

// SanitizeCaptureForStorage stages a bounded raw capture artifact for storage
// as untrusted data: base operator/system secrets are redacted and credential
// headers are masked unconditionally, without scoped exemptions. Callers must
// hand off raw target proof values to the encrypted evidence store first.
func SanitizeCaptureForStorage(c Capture, base *vault.Redactor) (Capture, error) {
	if base == nil {
		return Capture{}, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed,
			"storage sanitization requires a base redactor")
	}
	return SanitizeForReport(c, base, nil)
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
// Scope is required and enforces the same allowlist as Proxy.FilterCapture so
// out-of-scope records are never captured as evidence.
type EvidenceHandoff struct {
	Store   *evidence.Store
	Binding EvidenceBinding
	Scope   *scope.Matcher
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
	tokens := tokenizeName(name)
	for _, token := range tokens {
		if token == "cookie" || token == "cookies" || token == "session" {
			return domain.EvidenceKindSessionToken
		}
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
				child := typed[key]
				if s, ok := child.(string); ok && strings.TrimSpace(s) != "" {
					if kind, sensitive := jsonProofKind(key); sensitive {
						*out = append(*out, proofCandidate{raw: s, kind: kind})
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

func rawEvidenceKey(kind domain.EvidenceKind, raw []byte) string {
	sum := sha256.Sum256(raw)
	return string(kind) + "\x00sha256:" + hex.EncodeToString(sum[:])
}

// TrafficPayloadPair converts one bounded HTTP capture record into the exact
// request/response payload inputs accepted by
// evidence.Service.CaptureFindingTraffic. Header maps and bodies are copied so
// the caller's record is never mutated; operator secrets remain present in the
// payloads and are rejected fail-closed by the evidence service.
func TrafficPayloadPair(rec HTTPRecord) (evidence.TrafficPayload, evidence.TrafficPayload, error) {
	if strings.TrimSpace(rec.Method) == "" || strings.TrimSpace(rec.URL) == "" {
		return evidence.TrafficPayload{}, evidence.TrafficPayload{},
			platform.Errorf(platform.CodeMITMCaptureUntrusted, "HTTP record requires method and URL")
	}
	req := evidence.TrafficPayload{
		Method:  rec.Method,
		URL:     rec.URL,
		Headers: copyStringSets(rec.ReqHeaders),
		Body:    rec.ReqBody,
	}
	resp := evidence.TrafficPayload{
		Status:  rec.Status,
		Headers: copyStringSets(rec.RespHeaders),
		Body:    rec.RespBody,
	}
	return req, resp, nil
}

// CaptureTargetProofs scope-filters the capture, scans it for credential
// headers and token/session/receipt JSON values, and captures each unique raw
// value through the Task 5 evidence store (encrypted target evidence). The
// capture's EvidenceIDs is mutated only after every new capture succeeds; on
// any failure earlier captures from this call are rolled back with the
// evidence store's DeleteCapture helper and the typed error is returned.
// Repeated calls are idempotent: existing evidence IDs are matched by
// kind+plaintext SHA-256 so duplicate evidence is not created.
func (h EvidenceHandoff) CaptureTargetProofs(ctx context.Context, c *Capture) ([]string, error) {
	if c == nil {
		return nil, platform.Errorf(platform.CodeTargetEvidenceMissing, "capture is required for evidence handoff")
	}
	if h.Store == nil {
		return nil, platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence store is not configured")
	}
	if h.Scope == nil {
		return nil, platform.Errorf(platform.CodeScopeDenied, "mitm evidence handoff requires a scope matcher")
	}
	if h.Binding.EngagementID == "" || c.EngagementID == "" || c.EngagementID != h.Binding.EngagementID {
		return nil, platform.Errorf(platform.CodeTargetEvidenceScopeDenied,
			"capture engagement does not match the evidence binding")
	}
	filtered, err := (&Proxy{Scope: h.Scope}).FilterCapture(*c)
	if err != nil {
		return nil, err
	}
	var candidates []proofCandidate
	for _, rec := range filtered.HTTP {
		collectHeaderProofs(rec.ReqHeaders, &candidates)
		collectHeaderProofs(rec.RespHeaders, &candidates)
		collectJSONProofs(rec.ReqBody, &candidates)
		collectJSONProofs(rec.RespBody, &candidates)
	}
	for _, frame := range filtered.WS {
		collectJSONProofs(frame.Payload, &candidates)
	}
	for _, call := range filtered.GRPC {
		collectHeaderProofs(call.RequestMetadata, &candidates)
		collectHeaderProofs(call.ResponseMetadata, &candidates)
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	// Seed idempotency from the evidence already referenced by this capture.
	seenProof := map[string]struct{}{}
	for _, id := range c.EvidenceIDs {
		ev, err := h.Store.Records.GetTargetEvidence(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				// Preserve opaque pre-existing IDs for the limit count; do not
				// create duplicate evidence for them.
				continue
			}
			return nil, err
		}
		if ev.EngagementID != h.Binding.EngagementID {
			return nil, platform.Errorf(platform.CodeTargetEvidenceScopeDenied,
				"capture references evidence from another engagement")
		}
		seenProof[string(ev.Kind)+"\x00"+ev.PlaintextSHA256] = struct{}{}
	}

	var captured []string
	rollback := func() {
		for i := len(captured) - 1; i >= 0; i-- {
			_ = h.Store.DeleteCapture(ctx, captured[i])
		}
		captured = nil
	}
	for _, candidate := range candidates {
		key := rawEvidenceKey(candidate.kind, []byte(candidate.raw))
		if _, duplicate := seenProof[key]; duplicate {
			continue
		}
		if len(c.EvidenceIDs)+len(captured) >= MaxEvidenceIDs {
			rollback()
			return nil, platform.Errorf(platform.CodeTargetEvidenceTooLarge,
				"capture evidence id limit %d exceeded", MaxEvidenceIDs)
		}
		ev, err := h.captureOne(ctx, candidate)
		if err != nil {
			rollback()
			return nil, err
		}
		seenProof[key] = struct{}{}
		captured = append(captured, ev.ID)
	}
	if len(captured) > 0 {
		c.EvidenceIDs = append(c.EvidenceIDs, captured...)
	}
	return captured, nil
}

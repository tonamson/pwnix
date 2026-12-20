package cryptoproof

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

const (
	DefaultFridaMaxMemoryBytes    = 8 << 20
	DefaultFridaMaxClipboardBytes = 1 << 20
)

var (
	ErrFridaSessionNotApproved = errors.New("frida: session or pid is not approved")
	ErrFridaMemoryLimit        = errors.New("frida: memory span exceeds limit")
	ErrFridaClipboardLimit     = errors.New("frida: clipboard exceeds limit")
	ErrFridaUnavailable        = errors.New("frida: unavailable")
)

// MemorySource is an injected Frida/memory backend. Production wiring would
// back this with the approved lab/device session; tests inject a fake.
type MemorySource interface {
	Dump(ctx context.Context, sessionID string, req MemoryRequest) ([]byte, error)
	Clipboard(ctx context.Context, sessionID string) ([]byte, error)
}

// MemoryRequest describes one bounded memory span request.
type MemoryRequest struct {
	SessionID string
	PID       int
	Address   uint64
	Size      int
	MaxBytes  int
	Label     string
}

// FridaApprovedSession is one operator-approved session/PID allowlist entry.
type FridaApprovedSession struct {
	SessionID      string
	PID            int
	AllowClipboard bool
	MaxBytes       int
}

// FridaAdapter enforces the approved session/PID allowlist and bounded memory/
// clipboard sizes before delegating to the injected MemorySource.
type FridaAdapter struct {
	Source            MemorySource
	Approvals         []FridaApprovedSession
	MaxBytes          int
	ClipboardMaxBytes int
}

// NewFridaAdapter constructs a FridaAdapter with a copied allowlist.
func NewFridaAdapter(source MemorySource, approvals []FridaApprovedSession) *FridaAdapter {
	return &FridaAdapter{
		Source:    source,
		Approvals: append([]FridaApprovedSession(nil), approvals...),
	}
}

func (a *FridaAdapter) approvedSession(sessionID string) (FridaApprovedSession, bool) {
	if a == nil || strings.TrimSpace(sessionID) == "" {
		return FridaApprovedSession{}, false
	}
	for _, s := range a.Approvals {
		if s.SessionID == sessionID {
			return s, true
		}
	}
	return FridaApprovedSession{}, false
}

// DumpMemory validates the approved session/PID and effective max bytes, calls
// the source with bounded parameters and rejects oversized responses.
func (a *FridaAdapter) DumpMemory(ctx context.Context, sessionID string, req MemoryRequest) ([]byte, error) {
	if a == nil || a.Source == nil {
		return nil, fmt.Errorf("%w: memory source is not configured", ErrFridaUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sess, ok := a.approvedSession(sessionID)
	if !ok {
		return nil, fmt.Errorf("%w: session is not in the approved allowlist", ErrFridaSessionNotApproved)
	}
	if sess.PID <= 0 {
		return nil, fmt.Errorf("%w: approved session has no valid pid", ErrFridaSessionNotApproved)
	}
	if req.PID != 0 && req.PID != sess.PID {
		return nil, fmt.Errorf("%w: pid is not approved for this session", ErrFridaSessionNotApproved)
	}
	effective := a.MaxBytes
	if effective <= 0 {
		effective = DefaultFridaMaxMemoryBytes
	}
	if sess.MaxBytes > 0 && sess.MaxBytes < effective {
		effective = sess.MaxBytes
	}
	if req.MaxBytes > 0 && req.MaxBytes < effective {
		effective = req.MaxBytes
	}
	if effective <= 0 {
		return nil, fmt.Errorf("%w: invalid memory limit", ErrFridaMemoryLimit)
	}
	if req.Size > effective {
		return nil, fmt.Errorf("%w: requested span %d exceeds limit %d", ErrFridaMemoryLimit, req.Size, effective)
	}
	if req.Size <= 0 {
		req.Size = effective
	}
	req.MaxBytes = effective
	req.PID = sess.PID
	req.SessionID = sessionID
	data, err := a.Source.Dump(ctx, sessionID, req)
	if err != nil {
		return nil, err
	}
	if len(data) > effective {
		zeroBytes(data)
		return nil, fmt.Errorf("%w: source returned %d bytes, limit %d", ErrFridaMemoryLimit, len(data), effective)
	}
	return data, nil
}

// Clipboard validates the approved clipboard session and rejects oversized
// clipboard responses.
func (a *FridaAdapter) Clipboard(ctx context.Context, sessionID string) ([]byte, error) {
	if a == nil || a.Source == nil {
		return nil, fmt.Errorf("%w: memory source is not configured", ErrFridaUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sess, ok := a.approvedSession(sessionID)
	if !ok {
		return nil, fmt.Errorf("%w: session is not in the approved allowlist", ErrFridaSessionNotApproved)
	}
	if !sess.AllowClipboard {
		return nil, fmt.Errorf("%w: clipboard is not approved for this session", ErrFridaSessionNotApproved)
	}
	effective := a.ClipboardMaxBytes
	if effective <= 0 {
		effective = DefaultFridaMaxClipboardBytes
	}
	if sess.MaxBytes > 0 && sess.MaxBytes < effective {
		effective = sess.MaxBytes
	}
	data, err := a.Source.Clipboard(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if len(data) > effective {
		zeroBytes(data)
		return nil, fmt.Errorf("%w: clipboard returned %d bytes, limit %d", ErrFridaClipboardLimit, len(data), effective)
	}
	return data, nil
}

func fridaUnavailableSkip(detail string) ScanResult {
	return ScanResult{Skipped: []CapabilitySkip{{
		Name:   "frida",
		Reason: "capability_unavailable:frida_unavailable",
		Detail: detail,
	}}}
}

func isFridaUnavailable(err error) bool {
	return platform.IsCode(err, platform.CodeFridaUnavailable) || errors.Is(err, ErrFridaUnavailable)
}

// ScanFridaMemory reads one bounded memory span through the configured Frida
// adapter, redacts operator secrets before scanning, and captures validated
// candidates through the same evidence pipeline as ScanBytes.
func (s *Scanner) ScanFridaMemory(ctx context.Context, in ScanRequest, sessionID string, req MemoryRequest) (ScanResult, error) {
	if s == nil || s.Evidence == nil || s.Evidence.Store == nil {
		return ScanResult{}, errors.New("cryptoproof: evidence service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.Frida == nil || s.Frida.Source == nil {
		res := fridaUnavailableSkip("frida memory adapter is not configured")
		s.appendCapabilitySkipEvent(ctx, in, res.Skipped[0])
		return res, nil
	}
	data, err := s.Frida.DumpMemory(ctx, sessionID, req)
	if err != nil {
		if isFridaUnavailable(err) {
			res := fridaUnavailableSkip(safeErrorDetail(err))
			s.appendCapabilitySkipEvent(ctx, in, res.Skipped[0])
			return res, nil
		}
		return ScanResult{}, err
	}
	defer zeroBytes(data)
	redactor := s.redactorRef()
	if redactor == nil {
		return ScanResult{}, errors.New("cryptoproof: operator secret redactor is not configured")
	}
	redacted := redactor.RedactBytes(data)
	defer zeroBytes(redacted)
	inCopy := in
	if strings.TrimSpace(inCopy.Source) == "" {
		inCopy.Source = "frida_memory"
	}
	if inCopy.SourceKind == "" || !inCopy.SourceKind.Valid() {
		inCopy.SourceKind = domain.SourceMemory
	}
	if strings.TrimSpace(inCopy.Path) == "" {
		if strings.TrimSpace(req.Label) != "" {
			inCopy.Path = strings.TrimSpace(req.Label)
		} else {
			inCopy.Path = fmt.Sprintf("memory/pid-%d", req.PID)
		}
	}
	inCopy.Data = redacted
	return s.scanBytesInternal(ctx, inCopy, true)
}

// ScanFridaClipboard reads the bounded clipboard through the configured Frida
// adapter, redacts operator secrets before scanning and captures findings
// through the same pipeline.
func (s *Scanner) ScanFridaClipboard(ctx context.Context, in ScanRequest, sessionID string) (ScanResult, error) {
	if s == nil || s.Evidence == nil || s.Evidence.Store == nil {
		return ScanResult{}, errors.New("cryptoproof: evidence service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.Frida == nil || s.Frida.Source == nil {
		res := fridaUnavailableSkip("frida clipboard adapter is not configured")
		s.appendCapabilitySkipEvent(ctx, in, res.Skipped[0])
		return res, nil
	}
	data, err := s.Frida.Clipboard(ctx, sessionID)
	if err != nil {
		if isFridaUnavailable(err) {
			res := fridaUnavailableSkip(safeErrorDetail(err))
			s.appendCapabilitySkipEvent(ctx, in, res.Skipped[0])
			return res, nil
		}
		return ScanResult{}, err
	}
	defer zeroBytes(data)
	redactor := s.redactorRef()
	if redactor == nil {
		return ScanResult{}, errors.New("cryptoproof: operator secret redactor is not configured")
	}
	redacted := redactor.RedactBytes(data)
	defer zeroBytes(redacted)
	inCopy := in
	if strings.TrimSpace(inCopy.Source) == "" {
		inCopy.Source = "frida_clipboard"
	}
	if inCopy.SourceKind == "" || !inCopy.SourceKind.Valid() {
		inCopy.SourceKind = domain.SourceMemory
	}
	if strings.TrimSpace(inCopy.Path) == "" {
		inCopy.Path = "clipboard"
	}
	inCopy.Data = redacted
	return s.scanBytesInternal(ctx, inCopy, true)
}

package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// DefaultToolAvailabilityTTL is the default per-image probe cache lifetime.
const DefaultToolAvailabilityTTL = 30 * time.Second

// ErrToolUnavailable reports that a required pinned tool/image is disabled,
// unconfigured, missing, or failed its lazy availability probe. Callers must
// fail closed and never fake success or fall back to host tools.
var ErrToolUnavailable = errors.New("research: tool unavailable")

type toolAvailabilityEntry struct {
	err       error
	checkedAt time.Time
}

// ToolAvailability lazily probes pinned tool images. Probe failures are cached
// per image for CacheTTL (default 30s when <= 0) so repeated work does not
// hammer the runtime. Failures wrap ErrToolUnavailable naming only the image;
// raw probe errors (which might contain environment values) are never echoed.
// A missing Probe function fails closed.
type ToolAvailability struct {
	Probe    func(ctx context.Context, image string) error
	Now      func() time.Time
	CacheTTL time.Duration

	mu      sync.Mutex
	entries map[string]toolAvailabilityEntry
}

func (a *ToolAvailability) ttl() time.Duration {
	if a != nil && a.CacheTTL > 0 {
		return a.CacheTTL
	}
	return DefaultToolAvailabilityTTL
}

func (a *ToolAvailability) now() time.Time {
	if a != nil && a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

// Require verifies that image is available via Probe, reusing a cached probe
// result for CacheTTL. Missing/invalid images, a nil Probe, or a failing probe
// return an error wrapping ErrToolUnavailable.
func (a *ToolAvailability) Require(ctx context.Context, image string) error {
	if a == nil {
		return fmt.Errorf("%w: availability not configured", ErrToolUnavailable)
	}
	if image == "" || image != strings.TrimSpace(image) || len(image) > 512 ||
		strings.ContainsAny(image, " \t\r\n\x00") || strings.HasPrefix(image, "-") {
		return fmt.Errorf("%w: invalid image reference", ErrToolUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if a.Probe == nil {
		return fmt.Errorf("%w: image %q probe is not configured", ErrToolUnavailable, image)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.entries == nil {
		a.entries = map[string]toolAvailabilityEntry{}
	}
	now := a.now()
	if entry, ok := a.entries[image]; ok {
		elapsed := now.Sub(entry.checkedAt)
		if elapsed >= 0 && elapsed < a.ttl() {
			return entry.err
		}
	}
	var err error
	if probeErr := a.Probe(ctx, image); probeErr != nil {
		err = fmt.Errorf("%w: image %q unavailable", ErrToolUnavailable, image)
	}
	a.entries[image] = toolAvailabilityEntry{err: err, checkedAt: now}
	return err
}

type toolUnavailableEventPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	Tool         string `json:"tool"`
	Reason       string `json:"reason"`
}

func sanitizeResearchEventLabel(raw string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 200
	}
	s := strings.ToValidUTF8(raw, "")
	var b strings.Builder
	for _, r := range s {
		if r == 0 || r == 0x7f || r < 0x20 {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	out = vault.NewRedactor().RedactString(out)
	runes := []rune(out)
	if len(runes) > maxRunes {
		runes = runes[:maxRunes]
	}
	return string(runes)
}

// AppendToolUnavailableEvent records the shared research_tool_unavailable
// audit event. Payloads contain only engagement/run IDs plus sanitized
// tool/reason labels (bounded, control-stripped and redacted).
func AppendToolUnavailableEvent(ctx context.Context, st *store.Store, engagementID, runID, tool, reason string) error {
	if st == nil {
		return errors.New("research: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engID := strings.TrimSpace(engagementID)
	run := strings.TrimSpace(runID)
	payload := toolUnavailableEventPayload{
		EngagementID: engID,
		RunID:        run,
		Tool:         sanitizeResearchEventLabel(tool, 200),
		Reason:       sanitizeResearchEventLabel(reason, 200),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := engID
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if run != "" {
		runPtr = &run
	}
	_, err = st.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          time.Now().UTC(),
		Kind:        "research_tool_unavailable",
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append research_tool_unavailable event: %w", err)
	}
	return nil
}

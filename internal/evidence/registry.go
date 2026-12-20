package evidence

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type registryEntry struct {
	captureID string
	class     domain.SecretClass
	raw       string
	scopes    map[string]time.Time
}

type storeRegistryRuntime struct {
	artifacts *artifacts.Store
	sealer    *secrets.Sealer
	now       func() time.Time
}

// storeRuntimes remembers the artifact store/sealer/clock wired to a given
// store.Store so a fresh Registry constructed only with (Store, Redactor) can
// still reload sealed artifacts in-process; Service/Registry explicit fields
// always take precedence, and production wiring supplies them directly.
var storeRuntimes sync.Map

func rememberStoreRuntime(st *store.Store, art *artifacts.Store, sealer *secrets.Sealer, now func() time.Time) {
	if st == nil || art == nil || sealer == nil {
		return
	}
	storeRuntimes.Store(st, storeRegistryRuntime{artifacts: art, sealer: sealer, now: now})
}

func runtimeHint(st *store.Store) (storeRegistryRuntime, bool) {
	if st == nil {
		return storeRegistryRuntime{}, false
	}
	v, ok := storeRuntimes.Load(st)
	if !ok {
		return storeRegistryRuntime{}, false
	}
	rt, ok := v.(storeRegistryRuntime)
	return rt, ok
}

// Registry is the in-memory scoped raw-evidence registry. It stores raw
// strings only for authorized SecretClassTargetEvidence captures (and
// forbidden-only masked lab seed values); operator-class secrets are never
// registered. Raw values are never persisted in SQLite/registry storage:
// LoadExemptions rebuilds the in-memory registry from sealed artifacts.
type Registry struct {
	mu       sync.RWMutex
	entries  map[string]registryEntry
	masked   map[string]string
	store    *store.Store
	redactor *vault.Redactor

	// Additive runtime wiring for restart reload and Service binding.
	Store     *store.Store
	Artifacts *artifacts.Store
	Sealer    *secrets.Sealer
	Redactor  *vault.Redactor
	Now       func() time.Time
	Loader    func(ctx context.Context, captureID string) ([]byte, error)
}

// NewRegistry constructs an empty registry wired to a store and operator
// redactor. Service wires the artifact store, sealer and clock automatically;
// external callers can also set the additive Artifacts/Sealer/Now/Loader
// fields before LoadExemptions.
func NewRegistry(st *store.Store, redactor *vault.Redactor) *Registry {
	return &Registry{
		entries:  map[string]registryEntry{},
		masked:   map[string]string{},
		store:    st,
		redactor: redactor,
		Store:    st,
		Redactor: redactor,
	}
}

func (r *Registry) storeRef() *store.Store {
	if r == nil {
		return nil
	}
	if r.Store != nil {
		return r.Store
	}
	return r.store
}

func (r *Registry) redactorRef() *vault.Redactor {
	if r == nil {
		return nil
	}
	if r.Redactor != nil {
		return r.Redactor
	}
	return r.redactor
}

func (r *Registry) artifactsRef() *artifacts.Store {
	if r != nil && r.Artifacts != nil {
		return r.Artifacts
	}
	if r != nil {
		if rt, ok := runtimeHint(r.storeRef()); ok {
			return rt.artifacts
		}
	}
	return nil
}

func (r *Registry) sealerRef() *secrets.Sealer {
	if r != nil && r.Sealer != nil {
		return r.Sealer
	}
	if r != nil {
		if rt, ok := runtimeHint(r.storeRef()); ok {
			return rt.sealer
		}
	}
	return nil
}

func (r *Registry) nowRef() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	if r != nil {
		if rt, ok := runtimeHint(r.storeRef()); ok && rt.now != nil {
			return rt.now().UTC()
		}
	}
	return time.Now().UTC()
}

func (r *Registry) bindRuntime(st *store.Store, art *artifacts.Store, sealer *secrets.Sealer, redactor *vault.Redactor, now func() time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = map[string]registryEntry{}
	}
	if r.masked == nil {
		r.masked = map[string]string{}
	}
	if r.Store == nil && r.store == nil {
		r.Store = st
		r.store = st
	} else if r.Store == nil && r.store != nil {
		r.Store = r.store
	} else if r.Store != nil && r.store == nil {
		r.store = r.Store
	}
	if r.Redactor == nil && r.redactor == nil {
		r.Redactor = redactor
		r.redactor = redactor
	} else if r.Redactor == nil && r.redactor != nil {
		r.Redactor = r.redactor
	} else if r.Redactor != nil && r.redactor == nil {
		r.redactor = r.Redactor
	}
	if r.Artifacts == nil {
		r.Artifacts = art
	}
	if r.Sealer == nil {
		r.Sealer = sealer
	}
	if r.Now == nil {
		r.Now = now
	}
}

// Add registers a target-evidence raw value for scoped redaction. Operator
// class is rejected without storing the value. Lab seeds are rejected with
// ErrLabSeedNotPromoted and may only be retained in the fail-closed masked set
// (never restorable). Unpromoted lab seeds must be promoted through
// Service.PromoteLabSeed first.
func (r *Registry) Add(captureID string, class domain.SecretClass, raw []byte, exemptionScopes []string) error {
	if r == nil {
		return errors.New("evidence: registry is not configured")
	}
	if strings.TrimSpace(captureID) == "" || strings.TrimSpace(captureID) != captureID {
		return errors.New("evidence: registry capture id is required")
	}
	switch class {
	case domain.SecretClassOperator:
		return fmt.Errorf("%w: registry never stores operator-class secrets", ErrOperatorClassNotCapturable)
	case domain.SecretClassLabSeed:
		// Retain only a forbidden/masked form so the value stays redacted
		// even when base redaction does not know it; never restorable.
		r.addMasked(captureID, raw)
		return fmt.Errorf("%w: capture %s must be promoted before registry registration", ErrLabSeedNotPromoted, captureID)
	case domain.SecretClassTargetEvidence:
	default:
		return fmt.Errorf("evidence: unsupported registry secret class %q", class)
	}
	if len(raw) == 0 {
		return errors.New("evidence: registry requires a non-empty target evidence value")
	}
	scopes, err := normalizeRegistryScopes(exemptionScopes)
	if err != nil {
		return err
	}
	rawCopy := append([]byte(nil), raw...)
	rawString := string(rawCopy)
	zeroBytes(rawCopy)
	scopeMap := make(map[string]time.Time, len(scopes))
	for _, scope := range scopes {
		scopeMap[scope] = time.Time{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = map[string]registryEntry{}
	}
	if r.masked == nil {
		r.masked = map[string]string{}
	}
	delete(r.masked, captureID)
	r.entries[captureID] = registryEntry{
		captureID: captureID,
		class:     class,
		raw:       rawString,
		scopes:    scopeMap,
	}
	return nil
}

func (r *Registry) addMasked(captureID string, raw []byte) {
	if r == nil || strings.TrimSpace(captureID) == "" || len(raw) == 0 {
		return
	}
	copyBytes := append([]byte(nil), raw...)
	val := string(copyBytes)
	zeroBytes(copyBytes)
	r.mu.Lock()
	if r.masked == nil {
		r.masked = map[string]string{}
	}
	r.masked[captureID] = val
	r.mu.Unlock()
}

// AddMasked records a lab-seed raw value in the masked/forbidden-only set so
// RedactExcept/RedactAll always redact it. It never becomes restorable.
func (r *Registry) AddMasked(captureID string, raw []byte) {
	r.addMasked(captureID, raw)
}

// Remove drops a capture from the registry (used after purge).
func (r *Registry) Remove(captureID string) {
	if r == nil || captureID == "" {
		return
	}
	r.mu.Lock()
	delete(r.entries, captureID)
	delete(r.masked, captureID)
	r.mu.Unlock()
}

// Has reports whether a target-evidence capture is actively registered.
func (r *Registry) Has(captureID string) bool {
	if r == nil || captureID == "" {
		return false
	}
	r.mu.RLock()
	_, ok := r.entries[captureID]
	r.mu.RUnlock()
	return ok
}

// setExemptionScope adds/updates one active exemption scope for an already
// registered capture without persisting plaintext anywhere.
func (r *Registry) setExemptionScope(captureID, scope string, expiresAt time.Time) {
	if r == nil || captureID == "" || !isAllowedExemptionScope(scope) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.entries[captureID]; ok {
		if entry.scopes == nil {
			entry.scopes = map[string]time.Time{}
		}
		entry.scopes[scope] = expiresAt.UTC()
		if expiresAt.IsZero() {
			entry.scopes[scope] = time.Time{}
		}
		r.entries[captureID] = entry
	}
}

// rawForCapture returns registered raw target evidence for a capture when
// available. It is used internally by reader/report helpers.
func (r *Registry) rawForCapture(captureID string) ([]byte, bool) {
	if r == nil || captureID == "" {
		return nil, false
	}
	r.mu.RLock()
	entry, ok := r.entries[captureID]
	r.mu.RUnlock()
	if !ok || entry.raw == "" {
		return nil, false
	}
	return []byte(entry.raw), true
}

func (r *Registry) loadCaptureRaw(ctx context.Context, capture domain.EvidenceCapture) ([]byte, error) {
	if r.Loader != nil {
		raw, err := r.Loader(ctx, capture.ID)
		if err != nil {
			return nil, err
		}
		plainSum := sha256Ref(raw)
		if plainSum != capture.PlaintextSHA256 {
			zeroBytes(raw)
			return nil, fmt.Errorf("%w: loaded plaintext hash mismatch for capture %s", ErrEvidenceHashMismatch, capture.ID)
		}
		return raw, nil
	}
	return decryptCaptureArtifact(ctx, r.artifactsRef(), r.sealerRef(), capture)
}

// LoadExemptions reloads target evidence values and active exemptions from the
// store and sealed artifacts. It is store-backed and restart-safe: no
// plaintext is persisted in SQLite, and revoked/expired/hash-mismatched
// exemptions fail closed. Operator secrets are not captured rows; they remain
// governed by the base/operator redactor.
func (r *Registry) LoadExemptions(ctx context.Context) error {
	if r == nil {
		return errors.New("evidence: registry is not configured")
	}
	st := r.storeRef()
	if st == nil {
		return errors.New("evidence: registry store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := r.nowRef()
	engagements, err := st.ListEngagements(ctx)
	if err != nil {
		return err
	}
	newEntries := map[string]registryEntry{}
	newMasked := map[string]string{}
	for _, eng := range engagements {
		captures, err := st.ListEvidenceCaptures(ctx, eng.ID)
		if err != nil {
			return err
		}
		for _, capture := range captures {
			if !capture.PurgedAt.IsZero() || capture.Custody == domain.CustodyPurged {
				continue
			}
			switch capture.Class {
			case domain.SecretClassTargetEvidence:
				if !capture.RawReadable {
					continue
				}
				raw, err := r.loadCaptureRaw(ctx, capture)
				if err != nil {
					return fmt.Errorf("evidence: reload target capture %s: %w", capture.ID, err)
				}
				rawCopy := append([]byte(nil), raw...)
				zeroBytes(raw)
				rawString := string(rawCopy)
				zeroBytes(rawCopy)
				scopes := map[string]time.Time{}
				exemptions, err := st.ListEvidenceExemptions(ctx, capture.ID)
				if err != nil {
					return err
				}
				for _, ex := range exemptions {
					if !ex.ActiveAt(now) || !ex.RevokedAt.IsZero() {
						continue
					}
					if !isAllowedExemptionScope(ex.Scope) {
						continue
					}
					if ex.ContentSHA256 != capture.PlaintextSHA256 {
						continue
					}
					if ex.ArtifactID != "" && ex.ArtifactID != capture.ArtifactID {
						continue
					}
					if !ex.ExpiresAt.IsZero() && !now.Before(ex.ExpiresAt) {
						continue
					}
					scopes[ex.Scope] = ex.ExpiresAt.UTC()
					if ex.ExpiresAt.IsZero() {
						scopes[ex.Scope] = time.Time{}
					}
				}
				newEntries[capture.ID] = registryEntry{
					captureID: capture.ID,
					class:     capture.Class,
					raw:       rawString,
					scopes:    scopes,
				}
			case domain.SecretClassLabSeed:
				raw, err := r.loadCaptureRaw(ctx, capture)
				if err != nil {
					// Lab seeds are never restorable; failure to reload one
					// must not leak it and does not block target evidence.
					continue
				}
				rawCopy := append([]byte(nil), raw...)
				zeroBytes(raw)
				newMasked[capture.ID] = string(rawCopy)
				zeroBytes(rawCopy)
			default:
				// Operator class is never loaded or stored.
				continue
			}
		}
	}
	r.mu.Lock()
	r.entries = newEntries
	r.masked = newMasked
	r.mu.Unlock()
	return nil
}

func (r *Registry) redactionSnapshot(now time.Time) (restoreSet, forbiddenSet, allSet map[string]struct{}, redactor *vault.Redactor) {
	restoreSet = map[string]struct{}{}
	forbiddenSet = map[string]struct{}{}
	allSet = map[string]struct{}{}
	if r == nil {
		return
	}
	redactor = r.redactorRef()
	r.mu.RLock()
	entries := make([]registryEntry, 0, len(r.entries))
	for _, e := range r.entries {
		entries = append(entries, e)
	}
	masked := make([]string, 0, len(r.masked))
	for _, raw := range r.masked {
		masked = append(masked, raw)
	}
	r.mu.RUnlock()
	for _, entry := range entries {
		if entry.raw == "" {
			continue
		}
		allSet[entry.raw] = struct{}{}
		active := false
		for scope, expires := range entry.scopes {
			if !isAllowedExemptionScope(scope) {
				continue
			}
			if expires.IsZero() || now.Before(expires) {
				active = true
				break
			}
		}
		if !active {
			forbiddenSet[entry.raw] = struct{}{}
			continue
		}
		if redactor != nil && redactor.ContainsExactSecret(entry.raw) {
			// Operator exact secrets are never restorable, even if a target
			// value somehow contains one.
			forbiddenSet[entry.raw] = struct{}{}
			continue
		}
		restoreSet[entry.raw] = struct{}{}
	}
	for _, raw := range masked {
		if raw == "" {
			continue
		}
		allSet[raw] = struct{}{}
		forbiddenSet[raw] = struct{}{}
	}
	for raw := range forbiddenSet {
		delete(restoreSet, raw)
	}
	// Fail closed if a restorable target value contains a forbidden value
	// (for example an operator secret or a lab seed). The entire value must be
	// force-redacted rather than partially restored.
	for raw := range restoreSet {
		for bad := range forbiddenSet {
			if bad != "" && strings.Contains(raw, bad) {
				forbiddenSet[raw] = struct{}{}
				delete(restoreSet, raw)
				break
			}
		}
	}
	return restoreSet, forbiddenSet, allSet, redactor
}

func (r *Registry) resolveBase(base func(string) string, redactor *vault.Redactor) func(string) string {
	switch {
	case base == nil && redactor == nil:
		return nil
	case base == nil:
		return redactor.RedactString
	case redactor == nil:
		return base
	default:
		return func(s string) string {
			return redactor.RedactString(base(s))
		}
	}
}

// RedactExcept applies the base/operator redactor and then restores only
// registered SecretClassTargetEvidence values that have a valid active
// exemption scope. Operator and lab-seed values are never restored. A nil base
// redactor fails closed when no registry redactor is configured.
func (r *Registry) RedactExcept(s string, base func(string) string) string {
	if s == "" {
		return ""
	}
	restoreSet, forbiddenSet, _, redactor := r.redactionSnapshot(r.nowRef())
	redact := r.resolveBase(base, redactor)
	if redact == nil {
		return vault.RedactionMarker
	}
	restoreVals := copySortedLongestFirst(restoreSet)
	forbiddenVals := copySortedLongestFirst(forbiddenSet)
	exemptSpans := findMergedSpans(s, restoreVals)
	if len(exemptSpans) > 0 && len(forbiddenVals) > 0 {
		forbiddenSpans := findMergedSpans(s, forbiddenVals)
		exemptSpans = filterExemptSpans(exemptSpans, forbiddenSpans, nil)
	}
	if len(exemptSpans) == 0 {
		forced := s
		if len(forbiddenVals) > 0 {
			forced = forceRedactWithMarkers(s, forbiddenVals)
		}
		return redact(forced)
	}
	var b strings.Builder
	b.Grow(len(s))
	cursor := 0
	for _, sp := range exemptSpans {
		if sp.start > cursor {
			chunk := s[cursor:sp.start]
			if len(forbiddenVals) > 0 {
				chunk = forceRedactWithMarkers(chunk, forbiddenVals)
			}
			b.WriteString(redact(chunk))
		}
		b.WriteString(s[sp.start:sp.end])
		cursor = sp.end
	}
	if cursor < len(s) {
		chunk := s[cursor:]
		if len(forbiddenVals) > 0 {
			chunk = forceRedactWithMarkers(chunk, forbiddenVals)
		}
		b.WriteString(redact(chunk))
	}
	return b.String()
}

// RedactAll applies the base/operator redactor and redacts every registered
// value (all target evidence and masked lab seeds). Used for Telegram, events,
// prompts, list views and logs. A nil base fails closed when no registry
// redactor is configured.
func (r *Registry) RedactAll(s string, base func(string) string) string {
	if s == "" {
		return ""
	}
	_, _, allSet, redactor := r.redactionSnapshot(r.nowRef())
	redact := r.resolveBase(base, redactor)
	if redact == nil {
		return vault.RedactionMarker
	}
	forced := s
	if vals := copySortedLongestFirst(allSet); len(vals) > 0 {
		forced = forceRedactWithMarkers(s, vals)
	}
	return redact(forced)
}

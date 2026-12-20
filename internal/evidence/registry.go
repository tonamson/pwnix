package evidence

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type registryEntry struct {
	captureID    string
	engagementID string
	class        domain.SecretClass
	raw          string
	scopes       map[string]time.Time
}

// registryRuntime is immutable runtime wiring for a Registry. It is stored in
// an atomic.Pointer so bindRuntime and concurrent redaction/reload calls never
// race on Registry fields. Explicit public runtime fields are still honored
// (they are read-only configuration set by callers before use).
type registryRuntime struct {
	store        *store.Store
	artifacts    *artifacts.Store
	sealer       *secrets.Sealer
	redactor     *vault.Redactor
	baseRedactor *vault.Redactor
	now          func() time.Time
	loader       func(ctx context.Context, captureID string) ([]byte, error)
}

// Registry is the in-memory scoped raw-evidence registry. It stores raw
// strings only for authorized SecretClassTargetEvidence captures (and
// forbidden-only masked lab seed values); operator-class secrets are never
// registered. Raw values are never persisted in SQLite/registry storage:
// LoadExemptions rebuilds the in-memory registry from sealed artifacts.
//
// Entries are scoped by engagement_id and restore only for an explicit
// matching purpose/scope through RedactExceptFor. The plan compatibility
// signature RedactExcept(s, base) intentionally fails closed (it performs
// RedactAll, never restoring target evidence) because it has no engagement or
// purpose/scope context.
type Registry struct {
	// mutationMu serializes LoadExemptions with Add/Remove/scope mutations so
	// a reload can never drop a concurrent registration or grant.
	mutationMu sync.Mutex
	mu         sync.RWMutex
	entries    map[string]registryEntry
	masked     map[string]string
	degraded   bool
	runtime    atomic.Pointer[registryRuntime]

	// Explicit runtime wiring. Callers must set Artifacts+Sealer (or Loader)
	// and Redactor before LoadExemptions; a bare NewRegistry(store, redactor)
	// fails closed on reload.
	Store     *store.Store
	Artifacts *artifacts.Store
	Sealer    *secrets.Sealer
	Redactor  *vault.Redactor
	// BaseRedactor optionally exposes the caller's base redactor object so
	// exact-secret overlap checks can use its exact-secret matcher directly
	// in addition to the legacy base callback heuristic.
	BaseRedactor *vault.Redactor
	Now          func() time.Time
	Loader       func(ctx context.Context, captureID string) ([]byte, error)

	// Legacy private aliases kept for NewRegistry compatibility; never written
	// by Service after construction.
	store    *store.Store
	redactor *vault.Redactor
}

// NewRegistry constructs an empty registry wired to a store and operator
// redactor. Reload (LoadExemptions) additionally requires explicit runtime
// wiring: either a Loader, or Artifacts and Sealer fields (plus Redactor).
func NewRegistry(st *store.Store, redactor *vault.Redactor) *Registry {
	r := &Registry{
		entries:      map[string]registryEntry{},
		masked:       map[string]string{},
		Store:        st,
		Redactor:     redactor,
		BaseRedactor: redactor,
		store:        st,
		redactor:     redactor,
	}
	r.runtime.Store(&registryRuntime{store: st, redactor: redactor, baseRedactor: redactor})
	return r
}

func (r *Registry) runtimeRef() registryRuntime {
	if r == nil {
		return registryRuntime{}
	}
	var rt registryRuntime
	if v := r.runtime.Load(); v != nil {
		rt = *v
	}
	if r.Store != nil {
		rt.store = r.Store
	} else if rt.store == nil && r.store != nil {
		rt.store = r.store
	}
	if r.Artifacts != nil {
		rt.artifacts = r.Artifacts
	}
	if r.Sealer != nil {
		rt.sealer = r.Sealer
	}
	if r.Redactor != nil {
		rt.redactor = r.Redactor
	} else if rt.redactor == nil && r.redactor != nil {
		rt.redactor = r.redactor
	}
	if rt.baseRedactor == nil {
		if r.BaseRedactor != nil {
			rt.baseRedactor = r.BaseRedactor
		} else {
			rt.baseRedactor = rt.redactor
		}
	} else if r.BaseRedactor != nil && r.BaseRedactor != r.Redactor {
		// Explicit BaseRedactor customization wins over the auto-wired
		// Registry.Redactor/Service.Redactor matcher.
		rt.baseRedactor = r.BaseRedactor
	}
	if r.Now != nil {
		rt.now = r.Now
	}
	if r.Loader != nil {
		rt.loader = r.Loader
	}
	return rt
}

func (r *Registry) baseRedactorRef() *vault.Redactor {
	return r.runtimeRef().baseRedactor
}

func (r *Registry) storeRef() *store.Store {
	return r.runtimeRef().store
}

func (r *Registry) redactorRef() *vault.Redactor {
	return r.runtimeRef().redactor
}

func (r *Registry) artifactsRef() *artifacts.Store {
	return r.runtimeRef().artifacts
}

func (r *Registry) sealerRef() *secrets.Sealer {
	return r.runtimeRef().sealer
}

func (r *Registry) nowRef() time.Time {
	if now := r.runtimeRef().now; now != nil {
		return now().UTC()
	}
	return time.Now().UTC()
}

// bindRuntime atomically installs/updates explicit runtime wiring without
// mutating public Registry fields (which would race with concurrent readers).
func (r *Registry) bindRuntime(st *store.Store, art *artifacts.Store, sealer *secrets.Sealer, redactor *vault.Redactor, now func() time.Time) {
	if r == nil {
		return
	}
	rt := r.runtimeRef()
	if st != nil {
		rt.store = st
	}
	if art != nil {
		rt.artifacts = art
	}
	if sealer != nil {
		rt.sealer = sealer
	}
	if redactor != nil {
		oldBase := rt.baseRedactor
		rt.redactor = redactor
		explicitBase := r.BaseRedactor != nil && r.BaseRedactor != r.Redactor && r.BaseRedactor != oldBase
		if !explicitBase {
			rt.baseRedactor = redactor
		} else {
			rt.baseRedactor = r.BaseRedactor
		}
	}
	if now != nil {
		rt.now = now
	}
	copy := rt
	r.runtime.Store(&copy)
}

// ensureMapsLocked initializes registry maps; caller must hold r.mu (write).
func (r *Registry) ensureMapsLocked() {
	if r.entries == nil {
		r.entries = map[string]registryEntry{}
	}
	if r.masked == nil {
		r.masked = map[string]string{}
	}
}

// Add registers a target-evidence raw value for scoped redaction. Operator
// class is rejected without storing the value. Lab seeds are rejected with
// ErrLabSeedNotPromoted and may only be retained in the fail-closed masked set
// (never restorable). Unpromoted lab seeds must be promoted through
// Service.PromoteLabSeed first.
//
// The plan compatibility signature has no engagement argument, so Add resolves
// the capture's engagement from the store and fails closed when the capture
// row (and therefore engagement scope) is absent. Service callers use
// AddForEngagement directly.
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
	st := r.storeRef()
	if st == nil {
		return errors.New("evidence: registry store is not configured for engagement-scoped add")
	}
	cap, err := st.GetEvidenceCapture(context.Background(), captureID)
	if err != nil {
		return fmt.Errorf("evidence: registry add requires engagement-scoped capture %q: %w", captureID, err)
	}
	if strings.TrimSpace(cap.EngagementID) == "" {
		return fmt.Errorf("%w: capture %s has no engagement scope", ErrEvidenceScopeRequired, captureID)
	}
	return r.AddForEngagement(cap.EngagementID, captureID, class, raw, exemptionScopes)
}

// AddForEngagement registers a target-evidence value bound to one explicit
// engagement scope. It is the scoped API used by Service capture/promotion.
func (r *Registry) AddForEngagement(engagementID, captureID string, class domain.SecretClass, raw []byte, exemptionScopes []string) error {
	scopes := make(map[string]time.Time, len(exemptionScopes))
	for _, scope := range exemptionScopes {
		scopes[scope] = time.Time{}
	}
	return r.AddForEngagementWithScopes(engagementID, captureID, class, raw, scopes)
}

// AddForEngagementWithScopes is AddForEngagement with explicit per-scope
// expiry timestamps, preserving bounded exemptions (for example a pre-existing
// expiring exemption on a promoted lab seed) in the registry.
func (r *Registry) AddForEngagementWithScopes(engagementID, captureID string, class domain.SecretClass, raw []byte, exemptionScopes map[string]time.Time) error {
	if r == nil {
		return errors.New("evidence: registry is not configured")
	}
	if err := validateScopeID("engagement_id", engagementID); err != nil {
		return err
	}
	if strings.TrimSpace(captureID) == "" || strings.TrimSpace(captureID) != captureID {
		return errors.New("evidence: registry capture id is required")
	}
	switch class {
	case domain.SecretClassOperator:
		return fmt.Errorf("%w: registry never stores operator-class secrets", ErrOperatorClassNotCapturable)
	case domain.SecretClassLabSeed:
		r.addMasked(captureID, raw)
		return fmt.Errorf("%w: capture %s must be promoted before registry registration", ErrLabSeedNotPromoted, captureID)
	case domain.SecretClassTargetEvidence:
	default:
		return fmt.Errorf("evidence: unsupported registry secret class %q", class)
	}
	if len(raw) == 0 {
		return errors.New("evidence: registry requires a non-empty target evidence value")
	}
	scopeMap := make(map[string]time.Time, len(exemptionScopes))
	for scope, expires := range exemptionScopes {
		if !isAllowedExemptionScope(scope) {
			return fmt.Errorf("%w: invalid exemption scope %q", ErrEvidenceScopeRequired, scope)
		}
		if expires.IsZero() {
			scopeMap[scope] = time.Time{}
		} else {
			scopeMap[scope] = expires.UTC()
		}
	}
	rawCopy := append([]byte(nil), raw...)
	rawString := string(rawCopy)
	zeroBytes(rawCopy)
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	delete(r.masked, captureID)
	r.entries[captureID] = registryEntry{
		captureID:    captureID,
		engagementID: engagementID,
		class:        class,
		raw:          rawString,
		scopes:       scopeMap,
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
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	r.masked[captureID] = val
}

// AddMasked records a lab-seed raw value in the masked/forbidden-only set so
// RedactExceptFor/RedactAll always redact it. It never becomes restorable.
func (r *Registry) AddMasked(captureID string, raw []byte) {
	r.addMasked(captureID, raw)
}

// Remove drops a capture from the registry (used after purge or failed
// capture cleanup).
func (r *Registry) Remove(captureID string) {
	if r == nil || captureID == "" {
		return
	}
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	r.mu.Lock()
	delete(r.entries, captureID)
	delete(r.masked, captureID)
	r.mu.Unlock()
}

// Retire removes a capture's restorable entry while preserving its raw value
// in the forbidden-only masked set so it continues to be force-redacted after
// purge/revocation without ever being restorable again. Has reports false.
func (r *Registry) Retire(captureID string) {
	if r == nil || captureID == "" {
		return
	}
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureMapsLocked()
	if entry, ok := r.entries[captureID]; ok {
		if entry.raw != "" {
			r.masked[captureID] = entry.raw
		}
		delete(r.entries, captureID)
	}
}

// Has reports whether a target-evidence capture is actively registered.
func (r *Registry) Has(captureID string) bool {
	if r == nil || captureID == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.degraded {
		return false
	}
	_, ok := r.entries[captureID]
	return ok
}

// setExemptionScope adds/updates one active exemption scope for an already
// registered capture without persisting plaintext anywhere.
func (r *Registry) setExemptionScope(captureID, scope string, expiresAt time.Time) {
	if r == nil || captureID == "" || !isAllowedExemptionScope(scope) {
		return
	}
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.entries[captureID]
	if !ok {
		return
	}
	scopes := make(map[string]time.Time, len(entry.scopes)+1)
	for k, v := range entry.scopes {
		scopes[k] = v
	}
	if expiresAt.IsZero() {
		scopes[scope] = time.Time{}
	} else {
		scopes[scope] = expiresAt.UTC()
	}
	entry.scopes = scopes
	r.entries[captureID] = entry
}

// setEntryScopes replaces all active scopes for one capture (used after
// immediate revocation refresh). A nil map clears restorable scopes.
func (r *Registry) setEntryScopes(captureID string, scopes map[string]time.Time) {
	if r == nil || captureID == "" {
		return
	}
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.entries[captureID]
	if !ok {
		return
	}
	copyScopes := make(map[string]time.Time, len(scopes))
	for scope, expires := range scopes {
		if !isAllowedExemptionScope(scope) {
			continue
		}
		if expires.IsZero() {
			copyScopes[scope] = time.Time{}
		} else {
			copyScopes[scope] = expires.UTC()
		}
	}
	entry.scopes = copyScopes
	r.entries[captureID] = entry
}

func (r *Registry) clearEntryScopes(captureID string) {
	r.setEntryScopes(captureID, nil)
}

// rawForCapture returns registered raw target evidence for a capture when
// available. It is used internally by reader/report helpers.
func (r *Registry) rawForCapture(captureID string) ([]byte, bool) {
	if r == nil || captureID == "" {
		return nil, false
	}
	r.mu.RLock()
	if r.degraded {
		r.mu.RUnlock()
		return nil, false
	}
	entry, ok := r.entries[captureID]
	r.mu.RUnlock()
	if !ok || entry.raw == "" {
		return nil, false
	}
	return []byte(entry.raw), true
}

func (r *Registry) loadCaptureRaw(ctx context.Context, capture domain.EvidenceCapture) ([]byte, error) {
	rt := r.runtimeRef()
	if rt.loader != nil {
		raw, err := rt.loader(ctx, capture.ID)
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
	if rt.artifacts == nil || rt.sealer == nil {
		return nil, errors.New("evidence: registry reload requires explicit Artifacts and Sealer runtime configuration or a Loader")
	}
	return decryptCaptureArtifact(ctx, rt.artifacts, rt.sealer, capture)
}

// failClosed clears all restorable/masked state and marks the registry
// degraded so redaction/reload failures never leave stale values restorable
// or leak previously registered lab seeds.
func (r *Registry) failClosed(err error) error {
	r.mu.Lock()
	r.entries = map[string]registryEntry{}
	r.masked = map[string]string{}
	r.degraded = true
	r.mu.Unlock()
	return err
}

// LoadExemptions reloads target evidence values and active exemptions from the
// store and sealed artifacts. It is store-backed and restart-safe: no
// plaintext is persisted in SQLite, and revoked/expired/hash-mismatched/
// artifact-mismatched exemptions fail closed. Operator secrets are not
// captured rows; they remain governed by the base/operator redactor.
//
// Reload requires explicit runtime wiring (Loader, or Artifacts+Sealer) plus
// Redactor; there is no package-global runtime hint. On any error the registry
// degrades and clears all restorable state before returning the error.
func (r *Registry) LoadExemptions(ctx context.Context) error {
	if r == nil {
		return errors.New("evidence: registry is not configured")
	}
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	rt := r.runtimeRef()
	if rt.store == nil {
		return r.failClosed(errors.New("evidence: registry reload requires a configured store"))
	}
	if rt.redactor == nil {
		return r.failClosed(errors.New("evidence: registry reload requires an explicit Redactor"))
	}
	if rt.loader == nil && (rt.artifacts == nil || rt.sealer == nil) {
		return r.failClosed(errors.New("evidence: registry reload requires explicit Loader or both Artifacts and Sealer runtime fields"))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return r.failClosed(err)
	}

	now := r.nowRef()
	st := rt.store
	engagements, err := st.ListEngagements(ctx)
	if err != nil {
		return r.failClosed(err)
	}
	newEntries := map[string]registryEntry{}
	newMasked := map[string]string{}
	for _, eng := range engagements {
		captures, err := st.ListEvidenceCaptures(ctx, eng.ID)
		if err != nil {
			return r.failClosed(err)
		}
		for _, capture := range captures {
			if !capture.PurgedAt.IsZero() || capture.Custody == domain.CustodyPurged {
				continue
			}
			engagementID := capture.EngagementID
			if strings.TrimSpace(engagementID) == "" {
				engagementID = eng.ID
			}
			switch capture.Class {
			case domain.SecretClassTargetEvidence:
				if !capture.RawReadable {
					continue
				}
				raw, err := r.loadCaptureRaw(ctx, capture)
				if err != nil {
					return r.failClosed(fmt.Errorf("evidence: reload target capture %s: %w", capture.ID, err))
				}
				rawCopy := append([]byte(nil), raw...)
				zeroBytes(raw)
				rawString := string(rawCopy)
				zeroBytes(rawCopy)
				scopes := map[string]time.Time{}
				exemptions, err := st.ListEvidenceExemptions(ctx, capture.ID)
				if err != nil {
					return r.failClosed(err)
				}
				for _, ex := range exemptions {
					if !ex.RevokedAt.IsZero() || !ex.ActiveAt(now) {
						continue
					}
					if !isAllowedExemptionScope(ex.Scope) {
						continue
					}
					if ex.ContentSHA256 != capture.PlaintextSHA256 {
						continue
					}
					if ex.ArtifactID == "" || ex.ArtifactID != capture.ArtifactID {
						continue
					}
					if !ex.ExpiresAt.IsZero() && !now.Before(ex.ExpiresAt) {
						continue
					}
					if ex.ExpiresAt.IsZero() {
						scopes[ex.Scope] = time.Time{}
					} else {
						scopes[ex.Scope] = ex.ExpiresAt.UTC()
					}
				}
				newEntries[capture.ID] = registryEntry{
					captureID:    capture.ID,
					engagementID: engagementID,
					class:        capture.Class,
					raw:          rawString,
					scopes:       scopes,
				}
			case domain.SecretClassLabSeed:
				raw, err := r.loadCaptureRaw(ctx, capture)
				if err != nil {
					// Lab seeds are never restorable and must never be
					// silently dropped: fail the whole reload closed.
					return r.failClosed(fmt.Errorf("evidence: reload lab seed capture %s: %w", capture.ID, err))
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
	r.degraded = false
	r.mu.Unlock()
	return nil
}

type redactionView struct {
	restoreSet   map[string]struct{}
	forbiddenSet map[string]struct{}
	allSet       map[string]struct{}
	redactor     *vault.Redactor
	degraded     bool
}

// exactMatcherRefs returns the deduplicated explicit exact-secret redactor
// matchers configured on the registry (operator/registry redactor, auto-wired
// BaseRedactor and any caller-supplied redactor). Exact-secret overlap is
// determined ONLY through these vault.Redactor matchers; callback output is
// never inspected or guessed.
func (r *Registry) exactMatcherRefs(extra ...*vault.Redactor) []*vault.Redactor {
	var out []*vault.Redactor
	add := func(red *vault.Redactor) {
		if red == nil {
			return
		}
		for _, existing := range out {
			if existing == red {
				return
			}
		}
		out = append(out, red)
	}
	if r != nil {
		add(r.redactorRef())
		add(r.baseRedactorRef())
	}
	for _, red := range extra {
		add(red)
	}
	return out
}

// redactionSnapshot builds restore/forbidden/all sets for one scoped call.
// When scoped is false (plan compatibility RedactExcept without engagement/
// purpose, or invalid scope), nothing is restorable and every registered value
// is forbidden (force-redacted). When scoped is true, only entries matching the
// exact engagement and active purpose scope may be restored; all other
// registered values are forbidden. Candidate restore values are rejected if
// they contain a masked/forbidden value or an exact operator secret known to
// any explicit configured exact-secret matcher. If no exact-secret matcher is
// configured, scoped target restoration fails closed (nothing is restorable).
func (r *Registry) redactionSnapshot(now time.Time, engagementID, purposeScope string, scoped bool, matchers []*vault.Redactor) redactionView {
	view := redactionView{
		restoreSet:   map[string]struct{}{},
		forbiddenSet: map[string]struct{}{},
		allSet:       map[string]struct{}{},
	}
	if r == nil {
		return view
	}
	view.redactor = r.redactorRef()
	type snapEntry struct {
		captureID    string
		engagementID string
		raw          string
		scopes       map[string]time.Time
	}
	var entries []snapEntry
	var masked []string
	r.mu.RLock()
	view.degraded = r.degraded
	for _, e := range r.entries {
		scopes := make(map[string]time.Time, len(e.scopes))
		for scope, expires := range e.scopes {
			scopes[scope] = expires
		}
		entries = append(entries, snapEntry{
			captureID: e.captureID, engagementID: e.engagementID,
			raw: e.raw, scopes: scopes,
		})
	}
	for _, raw := range r.masked {
		masked = append(masked, raw)
	}
	r.mu.RUnlock()

	if view.degraded {
		view.forbiddenSet[vault.RedactionMarker] = struct{}{}
		return view
	}

	for _, raw := range masked {
		if raw == "" {
			continue
		}
		view.allSet[raw] = struct{}{}
		view.forbiddenSet[raw] = struct{}{}
	}

	scopeValid := scoped && engagementID != "" && validateScopeID("engagement_id", engagementID) == nil &&
		purposeScope != "" && isAllowedExemptionScope(purposeScope)
	eligible := map[string]struct{}{}
	if scopeValid && len(matchers) > 0 {
		for _, entry := range entries {
			if entry.raw == "" {
				continue
			}
			view.allSet[entry.raw] = struct{}{}
			if entry.engagementID != engagementID {
				continue
			}
			expires, ok := entry.scopes[purposeScope]
			if !ok {
				continue
			}
			if !expires.IsZero() && !now.Before(expires) {
				continue
			}
			eligible[entry.raw] = struct{}{}
		}
	} else {
		for _, entry := range entries {
			if entry.raw != "" {
				view.allSet[entry.raw] = struct{}{}
			}
		}
	}

	// Every registered value that is not an eligible restore value for this
	// exact engagement/purpose is forbidden and force-redacted.
	for _, entry := range entries {
		if entry.raw == "" {
			continue
		}
		if _, ok := eligible[entry.raw]; ok {
			continue
		}
		view.forbiddenSet[entry.raw] = struct{}{}
	}

	// Validate eligible values fail-closed against masked/forbidden values and
	// exact operator secrets known to configured exact-secret matchers.
	for raw := range eligible {
		blocked := false
		for bad := range view.forbiddenSet {
			if bad != "" && strings.Contains(raw, bad) {
				blocked = true
				break
			}
		}
		if !blocked {
			for _, red := range matchers {
				if red != nil && red.ContainsExactSecret(raw) {
					blocked = true
					break
				}
			}
		}
		if blocked {
			view.forbiddenSet[raw] = struct{}{}
			continue
		}
		view.restoreSet[raw] = struct{}{}
	}
	for raw := range view.forbiddenSet {
		delete(view.restoreSet, raw)
	}
	return view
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

// RedactExcept is the plan compatibility signature. It has no engagement or
// purpose/scope context, so it is fail-closed and behaves like RedactAll:
// base redaction runs and every registered target/lab-seed value is
// force-redacted with no target restoration. Use RedactExceptFor with an
// explicit engagement and purpose for scoped target-evidence restoration.
func (r *Registry) RedactExcept(s string, base func(string) string) string {
	return r.RedactAll(s, base)
}

// RedactExceptFor applies base/operator redaction and restores only registered
// SecretClassTargetEvidence values bound to engagementID whose active
// exemption matches the exact scope for purpose. Values from other
// engagements, other/expired/revoked scopes, lab seeds, and exact operator
// secrets known to the registry's configured exact-secret matchers fail closed
// to redaction; pattern-shaped target evidence is preserved for active
// exemptions (no output-equality heuristic is used).
//
// Exact-secret overlap is checked only with explicit vault.Redactor matchers
// (Registry.Redactor, auto-wired BaseRedactor, and Service.Redactor for the
// production path). A generic base callback cannot expose additional exact
// secrets; callers whose callback redactor carries extra exact secrets not
// configured on the registry must use RedactExceptForRedactor or set
// Registry.BaseRedactor so those secrets are checked explicitly.
func (r *Registry) RedactExceptFor(engagementID string, purpose Purpose, s string, base func(string) string) string {
	return r.redactExceptWithMatchers(engagementID, purpose, s, base, nil)
}

// RedactExceptForRedactor is the explicit-redactor form of RedactExceptFor:
// base supplies the redaction function (base.RedactString) and its
// exact-secret matcher, which is combined with the registry's configured
// matchers to block any target value containing an exact operator secret.
func (r *Registry) RedactExceptForRedactor(engagementID string, purpose Purpose, s string, base *vault.Redactor) string {
	var fn func(string) string
	if base != nil {
		fn = base.RedactString
	}
	return r.redactExceptWithMatchers(engagementID, purpose, s, fn, base)
}

func (r *Registry) redactExceptWithMatchers(engagementID string, purpose Purpose, s string, base func(string) string, explicitBase *vault.Redactor) string {
	if s == "" {
		return ""
	}
	scope, ok := ScopeForPurpose(purpose)
	scoped := ok && validateScopeID("engagement_id", engagementID) == nil
	var extra []*vault.Redactor
	if explicitBase != nil {
		extra = append(extra, explicitBase)
	}
	matchers := r.exactMatcherRefs(extra...)
	view := r.redactionSnapshot(r.nowRef(), engagementID, scope, scoped, matchers)
	if view.degraded {
		return vault.RedactionMarker
	}
	redact := r.resolveBase(base, view.redactor)
	if redact == nil {
		return vault.RedactionMarker
	}
	restoreVals := copySortedLongestFirst(view.restoreSet)
	forbiddenVals := copySortedLongestFirst(view.forbiddenSet)
	exemptSpans := findMergedSpans(s, restoreVals)
	if len(exemptSpans) > 0 {
		forbiddenSpans := findMergedSpans(s, forbiddenVals)
		var exactSpans [][2]int
		for _, red := range matchers {
			if red != nil {
				exactSpans = append(exactSpans, red.ExactSecretSpans(s)...)
			}
		}
		exemptSpans = filterExemptSpans(exemptSpans, forbiddenSpans, exactSpans)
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
// redactor is configured. A degraded registry fails closed with the marker.
func (r *Registry) RedactAll(s string, base func(string) string) string {
	if s == "" {
		return ""
	}
	view := r.redactionSnapshot(r.nowRef(), "", "", false, nil)
	if view.degraded {
		return vault.RedactionMarker
	}
	redact := r.resolveBase(base, view.redactor)
	if redact == nil {
		return vault.RedactionMarker
	}
	forced := s
	if vals := copySortedLongestFirst(view.allSet); len(vals) > 0 {
		forced = forceRedactWithMarkers(s, vals)
	}
	return redact(forced)
}

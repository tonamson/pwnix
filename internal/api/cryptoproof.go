package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/cryptoproof/bitcoin"
	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/cryptoproof/solana"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

const (
	cryptoMainnetConfirmPhrase = "I understand irreversible mainnet transfer"
	cryptoGlobalSettingsKey    = "v5_crypto_settings"
	cryptoMaxReasonBytes       = 1000
)

// CryptoSettings carries the API-level V5 crypto defaults wired from config.
// Per-request effective settings are persisted in the generic settings table;
// these defaults apply until the operator updates them. Nil fails closed.
type CryptoSettings struct {
	DefaultNetwork domain.Network
	MainnetEnabled bool
	Caps           policy.CryptoCaps
}

type cryptoSettingsRecord struct {
	DefaultNetwork domain.Network  `json:"default_network"`
	MainnetEnabled bool            `json:"mainnet_enabled"`
	CapsJSON       json.RawMessage `json:"caps_json"`
	UpdatedBy      string          `json:"updated_by"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

type cryptoGlobalState struct {
	DefaultNetwork domain.Network
	MainnetEnabled bool
	Caps           policy.CryptoCaps
	CapsJSON       string
	UpdatedBy      string
	UpdatedAt      time.Time
	Persisted      bool
}

// writeCryptoErr maps V5 crypto/approval/evidence errors to static HTTP error
// envelopes. It never echoes internal error strings (which may contain raw
// evidence or operator secrets).
func (s *Server) writeCryptoErr(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	var apiErr *httpStatusError
	if errors.As(err, &apiErr) {
		writeError(w, apiErr.status, apiErr.code, apiErr.message)
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, impactproof.ErrImpactConfirmationRequired):
		writeError(w, http.StatusConflict, "crypto_impact_confirmation_required", "impact_confirmation approval is required")
	case errors.Is(err, impactproof.ErrToolApprovalRequired):
		writeError(w, http.StatusConflict, "crypto_tool_approval_required", "tool_invocation approval is required")
	case errors.Is(err, impactproof.ErrApprovalConsumed):
		writeError(w, http.StatusConflict, "approval_consumed", "approval was already consumed")
	case errors.Is(err, impactproof.ErrApprovalExpired):
		writeError(w, http.StatusConflict, "approval_expired", "approval has expired")
	case errors.Is(err, impactproof.ErrApprovalHashMismatch):
		writeError(w, http.StatusConflict, "crypto_approval_hash_mismatch", "approval hash mismatch")
	case errors.Is(err, impactproof.ErrApprovalMismatch), errors.Is(err, impactproof.ErrApprovalInvalid),
		errors.Is(err, approval.ErrApprovalInvalid):
		writeError(w, http.StatusConflict, "crypto_approval_mismatch", "approval binding is invalid")
	case errors.Is(err, approval.ErrApprovalConsumed):
		writeError(w, http.StatusConflict, "approval_consumed", "approval was already consumed")
	case errors.Is(err, approval.ErrApprovalExpired):
		writeError(w, http.StatusConflict, "approval_expired", "approval has expired")
	case errors.Is(err, approval.ErrApprovalHashMismatch):
		writeError(w, http.StatusConflict, "crypto_approval_hash_mismatch", "approval hash mismatch")
	case errors.Is(err, impactproof.ErrDestinationNotRegistered):
		writeError(w, http.StatusConflict, "crypto_destination_not_registered", "destination is not registered")
	case errors.Is(err, impactproof.ErrDestinationMismatch):
		writeError(w, http.StatusConflict, "crypto_destination_mismatch", "destination does not match approved intent")
	case errors.Is(err, impactproof.ErrFromMismatch):
		writeError(w, http.StatusConflict, "crypto_from_mismatch", "source wallet does not match finding")
	case errors.Is(err, impactproof.ErrFindingRequired):
		writeError(w, http.StatusConflict, "crypto_finding_required", "validated key finding is required")
	case errors.Is(err, impactproof.ErrThirdPartyWallet):
		writeError(w, http.StatusConflict, "crypto_third_party_wallet", "wallet is not bound to the authorized target")
	case errors.Is(err, impactproof.ErrIntentMismatch):
		writeError(w, http.StatusConflict, "crypto_intent_mismatch", "intent or plan binding mismatch")
	case errors.Is(err, impactproof.ErrProofNotApproved):
		writeError(w, http.StatusConflict, "crypto_proof_not_approved", "proof is not approved")
	case errors.Is(err, impactproof.ErrProofMismatch):
		writeError(w, http.StatusNotFound, "crypto_proof_not_found", "crypto proof was not found")
	case errors.Is(err, impactproof.ErrCapsExceeded), errors.Is(err, policy.ErrCapExceeded):
		writeError(w, http.StatusConflict, "crypto_caps_exceeded", "crypto cap exceeded")
	case errors.Is(err, impactproof.ErrPolicyDenied):
		writeError(w, http.StatusConflict, "crypto_policy_denied", "engagement policy denied the action")
	case errors.Is(err, impactproof.ErrScopeDenied):
		writeError(w, http.StatusForbidden, "crypto_scope_denied", "engagement scope does not authorize the action")
	case errors.Is(err, impactproof.ErrMainnetDisabled), errors.Is(err, policy.ErrCryptoMainnetDisabled):
		writeError(w, http.StatusConflict, "crypto_mainnet_disabled", "mainnet is disabled")
	case errors.Is(err, impactproof.ErrLiveGateDenied):
		writeError(w, http.StatusConflict, "crypto_live_gate_denied", "live mainnet gate denied the action")
	case errors.Is(err, impactproof.ErrCustodyExemptionRequired), errors.Is(err, impactproof.ErrCustodyInvalid):
		writeError(w, http.StatusConflict, "crypto_custody_invalid", "evidence custody or exemption check failed")
	case errors.Is(err, evidence.ErrEvidenceScopeRequired),
		errors.Is(err, evidence.ErrLabSeedNotPromoted),
		errors.Is(err, evidence.ErrEvidenceHashMismatch):
		writeError(w, http.StatusForbidden, platform.CodeTargetEvidenceUnauthorized, "evidence access is not authorized")
	case errors.Is(err, evidence.ErrEvidencePurged):
		writeError(w, http.StatusConflict, "crypto_evidence_purged", "evidence has been purged")
	case errors.Is(err, evidence.ErrOperatorClassNotCapturable),
		errors.Is(err, evidence.ErrOperatorSecretInTarget):
		writeError(w, http.StatusBadRequest, platform.CodeOperatorSecretDetected, "operator secrets are never captured or accepted")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "resource conflict")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) cryptoRedactText(text string) string {
	if text == "" {
		return ""
	}
	r := s.v4Redactor()
	redacted := r.RedactString(text)
	if s.deps.Evidence != nil && s.deps.Evidence.Registry != nil {
		redacted = s.deps.Evidence.Registry.RedactAll(redacted, nil)
	}
	return redacted
}

func (s *Server) cryptoRedactAny(value any) any {
	switch v := value.(type) {
	case string:
		return s.cryptoRedactText(v)
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = s.cryptoRedactAny(v[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[s.cryptoRedactText(key)] = s.cryptoRedactAny(item)
		}
		return out
	default:
		return v
	}
}

func (s *Server) cryptoRedactJSONValue(raw string) any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}
	}
	var value any
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		return s.cryptoRedactText(trimmed)
	}
	return s.cryptoRedactAny(value)
}

func (s *Server) appendCryptoAuditEvent(r *http.Request, kind string, payload map[string]any) {
	if s == nil || s.deps.Store == nil {
		return
	}
	if payload == nil {
		payload = map[string]any{}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		Ts:          s.v4Now(),
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		ActorID:     requestActor(r),
		PayloadJSON: string(raw),
	})
}

func cryptoAddressHash(address string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(address)))
	return hex.EncodeToString(sum[:])
}

func cryptoReasonHash(reason string) string {
	sum := sha256.Sum256([]byte(reason))
	return hex.EncodeToString(sum[:])
}

func (s *Server) normalizedCryptoDefaults() (CryptoSettings, error) {
	if s == nil || s.deps.CryptoSettings == nil {
		return CryptoSettings{}, errors.New("crypto settings are not configured")
	}
	defaults := *s.deps.CryptoSettings
	if defaults.DefaultNetwork == "" {
		defaults.DefaultNetwork = domain.NetworkLabLocal
	}
	if defaults.DefaultNetwork != domain.NetworkLabLocal && defaults.DefaultNetwork != domain.NetworkTestnet {
		return CryptoSettings{}, errors.New("invalid crypto default network")
	}
	if defaults.Caps.MaxProofRunsPerDay == 0 && defaults.Caps.AmountCaps == nil && defaults.Caps.FeeCaps == nil {
		defaults.Caps = policy.DefaultCryptoCaps()
	}
	return defaults, nil
}

func (s *Server) loadCryptoGlobalState(ctx context.Context) (cryptoGlobalState, error) {
	defaults, err := s.normalizedCryptoDefaults()
	if err != nil {
		return cryptoGlobalState{}, err
	}
	state := cryptoGlobalState{
		DefaultNetwork: defaults.DefaultNetwork,
		MainnetEnabled: defaults.MainnetEnabled,
		Caps:           defaults.Caps,
		UpdatedBy:      "config",
		UpdatedAt:      s.v4Now(),
	}
	capsRaw, err := json.Marshal(state.Caps)
	if err == nil {
		state.CapsJSON = string(capsRaw)
	}
	if s.deps.Store == nil {
		return cryptoGlobalState{}, errors.New("store is not configured")
	}
	raw, err := s.deps.Store.GetSetting(ctx, cryptoGlobalSettingsKey)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return state, nil
		}
		return cryptoGlobalState{}, err
	}
	var rec cryptoSettingsRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return cryptoGlobalState{}, errors.New("stored crypto settings are malformed")
	}
	if rec.DefaultNetwork != domain.NetworkLabLocal && rec.DefaultNetwork != domain.NetworkTestnet {
		return cryptoGlobalState{}, errors.New("stored crypto default network is invalid")
	}
	capsText := strings.TrimSpace(string(rec.CapsJSON))
	if capsText == "" {
		capsText = "{}"
	}
	caps, err := policy.EffectiveCryptoCaps(domain.CryptoProofConfig{CapsJSON: capsText})
	if err != nil {
		return cryptoGlobalState{}, errors.New("stored crypto caps are invalid")
	}
	state.DefaultNetwork = rec.DefaultNetwork
	state.MainnetEnabled = rec.MainnetEnabled
	state.Caps = caps
	state.CapsJSON = capsText
	state.UpdatedBy = rec.UpdatedBy
	state.UpdatedAt = rec.UpdatedAt
	state.Persisted = true
	return state, nil
}

func (s *Server) saveCryptoGlobalState(ctx context.Context, state cryptoGlobalState, actor string, now time.Time) error {
	capsRaw, err := json.Marshal(state.Caps)
	if err != nil {
		return err
	}
	rec := cryptoSettingsRecord{
		DefaultNetwork: state.DefaultNetwork,
		MainnetEnabled: state.MainnetEnabled,
		CapsJSON:       capsRaw,
		UpdatedBy:      actor,
		UpdatedAt:      now,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.deps.Store.PutSetting(ctx, cryptoGlobalSettingsKey, string(data), now)
}

func (s *Server) snapshotEngagementCryptoConfigs(ctx context.Context) ([]domain.CryptoProofConfig, error) {
	if s.deps.Store == nil {
		return nil, errors.New("store is not configured")
	}
	engagements, err := s.deps.Store.ListEngagements(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.CryptoProofConfig, 0, len(engagements))
	for _, eng := range engagements {
		cfg, gerr := s.deps.Store.GetCryptoProofConfig(ctx, eng.ID)
		if gerr != nil {
			if errors.Is(gerr, store.ErrNotFound) {
				continue
			}
			return nil, gerr
		}
		out = append(out, *cfg)
	}
	return out, nil
}

func (s *Server) restoreEngagementCryptoConfigs(ctx context.Context, configs []domain.CryptoProofConfig) error {
	var firstErr error
	for _, cfg := range configs {
		if err := s.deps.Store.UpsertCryptoProofConfig(ctx, cfg); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) syncEngagementMainnetFlag(ctx context.Context, enabled bool, actor string, now time.Time) error {
	if s.deps.Store == nil {
		return errors.New("store is not configured")
	}
	engagements, err := s.deps.Store.ListEngagements(ctx)
	if err != nil {
		return err
	}
	for _, eng := range engagements {
		cfg, gerr := s.deps.Store.GetCryptoProofConfig(ctx, eng.ID)
		if gerr != nil {
			if errors.Is(gerr, store.ErrNotFound) {
				continue
			}
			return gerr
		}
		if cfg.MainnetEnabled == enabled {
			continue
		}
		updated := *cfg
		updated.MainnetEnabled = enabled
		updated.UpdatedBy = actor
		updated.UpdatedAt = now
		if err := s.deps.Store.UpsertCryptoProofConfig(ctx, updated); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) cryptoGlobalSettingsResponse(state cryptoGlobalState) map[string]any {
	return map[string]any{
		"default_network": state.DefaultNetwork,
		"mainnet_enabled": state.MainnetEnabled,
		"caps":            state.Caps,
		"updated_by":      state.UpdatedBy,
		"updated_at":      state.UpdatedAt,
	}
}

func (s *Server) getCryptoSettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.CryptoSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto settings are not configured")
		return
	}
	state, err := s.loadCryptoGlobalState(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto settings are unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.cryptoGlobalSettingsResponse(state))
}

type cryptoSettingsUpdateRequest struct {
	DefaultNetwork *string         `json:"default_network"`
	MainnetEnabled *bool           `json:"mainnet_enabled"`
	Caps           json.RawMessage `json:"caps"`
	ConfirmMainnet string          `json:"confirm_mainnet"`
}

func (s *Server) updateCryptoSettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.CryptoSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto settings are not configured")
		return
	}
	var req cryptoSettingsUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	state, err := s.loadCryptoGlobalState(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto settings are unavailable")
		return
	}
	if req.DefaultNetwork != nil {
		network := domain.Network(strings.ToLower(strings.TrimSpace(*req.DefaultNetwork)))
		if network != domain.NetworkLabLocal && network != domain.NetworkTestnet {
			writeError(w, http.StatusBadRequest, "bad_request", "default_network must be lab_local or testnet")
			return
		}
		state.DefaultNetwork = network
	}
	capsChanged := false
	if len(req.Caps) > 0 {
		trimmed := strings.TrimSpace(string(req.Caps))
		if trimmed == "" || trimmed == "null" || !strings.HasPrefix(trimmed, "{") {
			writeError(w, http.StatusBadRequest, "bad_request", "caps must be a JSON object")
			return
		}
		effective, cerr := policy.EffectiveCryptoCaps(domain.CryptoProofConfig{CapsJSON: trimmed})
		if cerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "caps are invalid")
			return
		}
		state.Caps = effective
		capsChanged = true
	}
	mainnetConfirmed := false
	if req.MainnetEnabled != nil {
		if *req.MainnetEnabled {
			if strings.TrimSpace(req.ConfirmMainnet) != cryptoMainnetConfirmPhrase {
				writeError(w, http.StatusBadRequest, "crypto_mainnet_confirmation_required", "explicit mainnet confirmation phrase is required")
				return
			}
			mainnetConfirmed = true
		}
		state.MainnetEnabled = *req.MainnetEnabled
	}
	now := s.v4Now()
	actor := requestActor(r)
	var configSnapshot []domain.CryptoProofConfig
	restoreConfigs := func() error {
		if len(configSnapshot) == 0 {
			return nil
		}
		return s.restoreEngagementCryptoConfigs(r.Context(), configSnapshot)
	}
	if req.MainnetEnabled != nil {
		snapshot, serr := s.snapshotEngagementCryptoConfigs(r.Context())
		if serr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to snapshot crypto mainnet state")
			return
		}
		configSnapshot = snapshot
		if err := s.syncEngagementMainnetFlag(r.Context(), state.MainnetEnabled, actor, now); err != nil {
			_ = restoreConfigs()
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to synchronize crypto mainnet state")
			return
		}
	}
	if err := s.saveCryptoGlobalState(r.Context(), state, actor, now); err != nil {
		_ = restoreConfigs()
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to store crypto settings")
		return
	}
	state.UpdatedBy = actor
	state.UpdatedAt = now
	s.appendCryptoAuditEvent(r, "crypto_settings_updated", map[string]any{
		"default_network":   string(state.DefaultNetwork),
		"mainnet_enabled":   state.MainnetEnabled,
		"mainnet_confirmed": mainnetConfirmed,
		"caps_updated":      capsChanged,
		"actor":             actor,
	})
	writeJSON(w, http.StatusOK, s.cryptoGlobalSettingsResponse(state))
}

// --- Engagement crypto config and destinations ---

func newCryptoFingerprintSalt() ([]byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// effectiveCryptoConfig returns the persisted engagement config if present,
// otherwise a synthetic config derived from global settings (configured=false).
func (s *Server) effectiveCryptoConfig(ctx context.Context, engagementID string) (*domain.CryptoProofConfig, policy.CryptoCaps, bool, error) {
	if s.deps.Store == nil {
		return nil, policy.CryptoCaps{}, false, errors.New("store is not configured")
	}
	cfg, err := s.deps.Store.GetCryptoProofConfig(ctx, engagementID)
	if err == nil {
		caps, cerr := policy.EffectiveCryptoCaps(*cfg)
		if cerr != nil {
			return nil, policy.CryptoCaps{}, true, cerr
		}
		return cfg, caps, true, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, policy.CryptoCaps{}, false, err
	}
	global, gerr := s.loadCryptoGlobalState(ctx)
	if gerr != nil {
		return nil, policy.CryptoCaps{}, false, gerr
	}
	capsRaw, _ := json.Marshal(global.Caps)
	cfg = &domain.CryptoProofConfig{
		EngagementID:       engagementID,
		DefaultNetwork:     global.DefaultNetwork,
		MainnetEnabled:     global.MainnetEnabled,
		TokenAllowlistJSON: "[]",
		CapsJSON:           string(capsRaw),
		UpdatedBy:          "config",
		UpdatedAt:          s.v4Now(),
	}
	return cfg, global.Caps, false, nil
}

func (s *Server) ensurePersistedCryptoConfig(ctx context.Context, cfg *domain.CryptoProofConfig, configured bool, actor string, now time.Time) (*domain.CryptoProofConfig, error) {
	if configured {
		return cfg, nil
	}
	cp := *cfg
	salt, err := newCryptoFingerprintSalt()
	if err != nil {
		return nil, err
	}
	cp.FingerprintSalt = salt
	if cp.TokenAllowlistJSON == "" {
		cp.TokenAllowlistJSON = "[]"
	}
	if cp.CapsJSON == "" {
		cp.CapsJSON = "{}"
	}
	if cp.UpdatedBy == "" {
		cp.UpdatedBy = actor
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = now
	}
	if err := s.deps.Store.UpsertCryptoProofConfig(ctx, cp); err != nil {
		return nil, err
	}
	loaded, err := s.deps.Store.GetCryptoProofConfig(ctx, cp.EngagementID)
	if err != nil {
		return nil, err
	}
	return loaded, nil
}

func maskCryptoRef(ref string) string {
	if strings.TrimSpace(ref) == "" {
		return ""
	}
	return "[MASKED]"
}

func (s *Server) cryptoRPCView(ep domain.CryptoRPCEndpoint) map[string]any {
	return map[string]any{
		"id":                ep.ID,
		"engagement_id":     ep.EngagementID,
		"chain":             string(ep.Chain),
		"network":           string(ep.Network),
		"kind":              string(ep.Kind),
		"url_ref":           maskCryptoRef(ep.URLRef),
		"url_ref_masked":    maskCryptoRef(ep.URLRef),
		"expected_chain_id": s.cryptoRedactText(ep.ExpectedChainID),
		"enabled":           ep.Enabled,
		"created_at":        ep.CreatedAt,
		"updated_at":        ep.UpdatedAt,
	}
}

func (s *Server) cryptoDestinationView(d domain.CryptoDestination) map[string]any {
	return map[string]any{
		"id":            d.ID,
		"engagement_id": d.EngagementID,
		"chain":         string(d.Chain),
		"address":       s.cryptoRedactText(d.Address),
		"label":         s.cryptoRedactText(d.Label),
		"registered_by": s.cryptoRedactText(d.RegisteredBy),
		"created_at":    d.CreatedAt,
		"revoked_at":    d.RevokedAt,
	}
}

func (s *Server) cryptoConfigResponse(ctx context.Context, engagementID string, cfg *domain.CryptoProofConfig, caps policy.CryptoCaps, configured bool) (map[string]any, error) {
	endpoints, err := s.deps.Store.ListCryptoRPCEndpoints(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	rpcs := make([]map[string]any, 0, len(endpoints))
	for _, ep := range endpoints {
		rpcs = append(rpcs, s.cryptoRPCView(ep))
	}
	destinations, err := s.deps.Store.ListCryptoDestinations(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	dests := make([]map[string]any, 0, len(destinations))
	for _, d := range destinations {
		if !d.RevokedAt.IsZero() {
			continue
		}
		dests = append(dests, s.cryptoDestinationView(d))
	}
	allowlist := []string{}
	if trimmed := strings.TrimSpace(cfg.TokenAllowlistJSON); trimmed != "" {
		var parsed []string
		if json.Unmarshal([]byte(trimmed), &parsed) == nil && parsed != nil {
			allowlist = make([]string, 0, len(parsed))
			for _, item := range parsed {
				allowlist = append(allowlist, s.cryptoRedactText(item))
			}
		}
	}
	return map[string]any{
		"engagement_id":   engagementID,
		"configured":      configured,
		"default_network": cfg.DefaultNetwork,
		"mainnet_enabled": cfg.MainnetEnabled,
		"token_allowlist": allowlist,
		"caps":            caps,
		"rpc_endpoints":   rpcs,
		"destinations":    dests,
		"updated_by":      s.cryptoRedactText(cfg.UpdatedBy),
		"updated_at":      cfg.UpdatedAt,
	}, nil
}

func (s *Server) getCryptoConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.CryptoSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto settings are not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	cfg, caps, configured, err := s.effectiveCryptoConfig(r.Context(), engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	out, err := s.cryptoConfigResponse(r.Context(), engagementID, cfg, caps, configured)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type cryptoRPCConfigInput struct {
	Chain           string `json:"chain"`
	Network         string `json:"network"`
	Kind            string `json:"kind"`
	URLRef          string `json:"url_ref"`
	ExpectedChainID string `json:"expected_chain_id,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
}

type cryptoConfigUpdateRequest struct {
	DefaultNetwork *string                 `json:"default_network"`
	TokenAllowlist *[]string               `json:"token_allowlist"`
	Caps           json.RawMessage         `json:"caps"`
	RPCEndpoints   *[]cryptoRPCConfigInput `json:"rpc_endpoints"`
	RPCRefs        *[]cryptoRPCConfigInput `json:"rpc_refs"`
	MainnetEnabled *bool                   `json:"mainnet_enabled"`
	ConfirmMainnet string                  `json:"confirm_mainnet"`
}

func validateCryptoURLRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" || len(ref) > 256 || !utf8.ValidString(ref) {
		return errors.New("invalid rpc reference")
	}
	lower := strings.ToLower(ref)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		return errors.New("rpc reference must be a vault reference, not a URL")
	}
	for _, ch := range ref {
		if ch < 0x20 || ch == 0x7f {
			return errors.New("invalid rpc reference")
		}
	}
	return nil
}

func (s *Server) updateCryptoConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.CryptoSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto settings are not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	var req cryptoConfigUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	cfg, _, configured, err := s.effectiveCryptoConfig(r.Context(), engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	updated := *cfg
	now := s.v4Now()
	actor := requestActor(r)
	redactor := s.v4Redactor()
	if req.MainnetEnabled != nil {
		if *req.MainnetEnabled {
			if strings.TrimSpace(req.ConfirmMainnet) != cryptoMainnetConfirmPhrase {
				writeError(w, http.StatusBadRequest, "crypto_mainnet_confirmation_required", "explicit mainnet confirmation phrase is required")
				return
			}
		}
		updated.MainnetEnabled = *req.MainnetEnabled
	}
	if req.RPCEndpoints != nil && req.RPCRefs != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "provide either rpc_endpoints or rpc_refs, not both")
		return
	}
	rpcInput := req.RPCEndpoints
	if req.RPCRefs != nil {
		rpcInput = req.RPCRefs
	}
	if req.DefaultNetwork != nil {
		network := domain.Network(strings.ToLower(strings.TrimSpace(*req.DefaultNetwork)))
		if network != domain.NetworkLabLocal && network != domain.NetworkTestnet {
			writeError(w, http.StatusBadRequest, "bad_request", "default_network must be lab_local or testnet")
			return
		}
		updated.DefaultNetwork = network
	}
	if updated.DefaultNetwork == "" {
		updated.DefaultNetwork = domain.NetworkLabLocal
	}
	if req.TokenAllowlist != nil {
		seen := map[string]bool{}
		clean := make([]string, 0, len(*req.TokenAllowlist))
		for _, raw := range *req.TokenAllowlist {
			item := strings.TrimSpace(raw)
			if item == "" || len(item) > 256 || !utf8.ValidString(item) || containsCryptoControl(item) {
				writeError(w, http.StatusBadRequest, "bad_request", "token_allowlist entries must be 1-256 valid characters")
				return
			}
			if seen[item] {
				continue
			}
			seen[item] = true
			clean = append(clean, item)
		}
		if len(clean) > 1024 {
			writeError(w, http.StatusBadRequest, "bad_request", "token_allowlist exceeds 1024 entries")
			return
		}
		data, _ := json.Marshal(clean)
		updated.TokenAllowlistJSON = string(data)
	}
	if updated.TokenAllowlistJSON == "" {
		updated.TokenAllowlistJSON = "[]"
	}
	if len(req.Caps) > 0 {
		trimmed := strings.TrimSpace(string(req.Caps))
		if trimmed == "" || trimmed == "null" || !strings.HasPrefix(trimmed, "{") {
			writeError(w, http.StatusBadRequest, "bad_request", "caps must be a JSON object")
			return
		}
		if _, cerr := policy.EffectiveCryptoCaps(domain.CryptoProofConfig{CapsJSON: trimmed}); cerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "caps are invalid")
			return
		}
		updated.CapsJSON = trimmed
	}
	if updated.CapsJSON == "" || strings.TrimSpace(updated.CapsJSON) == "{}" {
		// Keep defaults resolved by EffectiveCryptoCaps.
		updated.CapsJSON = "{}"
	}
	var desiredEndpoints []domain.CryptoRPCEndpoint
	if rpcInput != nil {
		seen := map[string]bool{}
		for _, in := range *rpcInput {
			chain := domain.Chain(strings.ToLower(strings.TrimSpace(in.Chain)))
			network := domain.Network(strings.ToLower(strings.TrimSpace(in.Network)))
			kind := domain.RPCEndpointKind(strings.ToLower(strings.TrimSpace(in.Kind)))
			if !chain.Valid() || !network.Valid() || !kind.Valid() {
				writeError(w, http.StatusBadRequest, "bad_request", "rpc endpoint chain/network/kind is invalid")
				return
			}
			if network == domain.NetworkMainnet && !updated.MainnetEnabled {
				writeError(w, http.StatusConflict, "crypto_mainnet_disabled", "mainnet RPC references require confirmed mainnet enablement")
				return
			}
			ref := strings.TrimSpace(in.URLRef)
			if err := validateCryptoURLRef(ref); err != nil || redactor.ContainsExactSecret(ref) {
				writeError(w, http.StatusBadRequest, "crypto_rpc_ref_invalid", "rpc reference is invalid")
				return
			}
			expected := strings.TrimSpace(in.ExpectedChainID)
			if len(expected) > 128 || !utf8.ValidString(expected) || containsCryptoControl(expected) {
				writeError(w, http.StatusBadRequest, "bad_request", "expected_chain_id is invalid")
				return
			}
			key := string(chain) + "|" + string(network) + "|" + string(kind)
			if seen[key] {
				writeError(w, http.StatusBadRequest, "bad_request", "duplicate rpc endpoint tuple")
				return
			}
			seen[key] = true
			enabled := true
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			desiredEndpoints = append(desiredEndpoints, domain.CryptoRPCEndpoint{
				EngagementID: engagementID, Chain: chain, Network: network, Kind: kind,
				URLRef: ref, ExpectedChainID: expected, Enabled: enabled,
				CreatedAt: now, UpdatedAt: now,
			})
		}
	}
	updated.UpdatedBy = actor
	updated.UpdatedAt = now
	persisted, err := s.ensurePersistedCryptoConfig(r.Context(), &updated, configured, actor, now)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	persisted.UpdatedBy = actor
	persisted.UpdatedAt = now
	if err := s.deps.Store.UpsertCryptoProofConfig(r.Context(), *persisted); err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	if rpcInput != nil {
		if err := s.applyCryptoRPCEndpoints(r.Context(), engagementID, desiredEndpoints, now); err != nil {
			s.writeCryptoErr(w, err)
			return
		}
	}
	effectiveCaps, err := policy.EffectiveCryptoCaps(*persisted)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "caps are invalid")
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_config_updated", map[string]any{
		"engagement_id":         engagementID,
		"default_network":       string(persisted.DefaultNetwork),
		"token_allowlist_count": tokenAllowlistCount(persisted.TokenAllowlistJSON),
		"caps_updated":          len(req.Caps) > 0,
		"rpc_updated":           rpcInput != nil,
		"mainnet_updated":       req.MainnetEnabled != nil,
		"actor":                 actor,
	})
	out, err := s.cryptoConfigResponse(r.Context(), engagementID, persisted, effectiveCaps, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func containsCryptoControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func tokenAllowlistCount(raw string) int {
	var items []string
	if json.Unmarshal([]byte(raw), &items) != nil {
		return 0
	}
	return len(items)
}

func (s *Server) applyCryptoRPCEndpoints(ctx context.Context, engagementID string, desired []domain.CryptoRPCEndpoint, now time.Time) error {
	existing, err := s.deps.Store.ListCryptoRPCEndpoints(ctx, engagementID)
	if err != nil {
		return err
	}
	keyOf := func(chain domain.Chain, network domain.Network, kind domain.RPCEndpointKind) string {
		return string(chain) + "|" + string(network) + "|" + string(kind)
	}
	existingMap := make(map[string]domain.CryptoRPCEndpoint, len(existing))
	for _, ep := range existing {
		existingMap[keyOf(ep.Chain, ep.Network, ep.Kind)] = ep
	}
	desiredKeys := map[string]bool{}
	for _, ep := range desired {
		key := keyOf(ep.Chain, ep.Network, ep.Kind)
		desiredKeys[key] = true
		if cur, ok := existingMap[key]; ok {
			updated := cur
			updated.URLRef = ep.URLRef
			updated.ExpectedChainID = ep.ExpectedChainID
			updated.Enabled = ep.Enabled
			updated.UpdatedAt = now
			if err := s.deps.Store.UpdateCryptoRPCEndpoint(ctx, updated); err != nil {
				return err
			}
			continue
		}
		created := ep
		created.ID = "rpc_" + uuid.NewString()
		created.EngagementID = engagementID
		created.CreatedAt = now
		created.UpdatedAt = now
		if err := s.deps.Store.CreateCryptoRPCEndpoint(ctx, created); err != nil {
			return err
		}
	}
	for _, ep := range existing {
		key := keyOf(ep.Chain, ep.Network, ep.Kind)
		if desiredKeys[key] {
			continue
		}
		if err := s.deps.Store.DeleteCryptoRPCEndpoint(ctx, ep.ID); err != nil {
			return err
		}
	}
	return nil
}

func validateCryptoDestinationAddress(chain domain.Chain, address string) error {
	address = strings.TrimSpace(address)
	if address == "" || len(address) > 256 || containsCryptoControl(address) {
		return errors.New("invalid address")
	}
	switch chain {
	case domain.ChainEVM:
		return evm.ValidateAddress(address)
	case domain.ChainSolana:
		return solana.ValidateAddress(address)
	case domain.ChainBitcoin:
		return bitcoin.ValidateDestinationAddress(address)
	default:
		return errors.New("invalid chain")
	}
}

func (s *Server) activeCryptoDestinations(ctx context.Context, engagementID string) ([]domain.CryptoDestination, error) {
	rows, err := s.deps.Store.ListCryptoDestinations(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.CryptoDestination, 0, len(rows))
	for _, d := range rows {
		if d.RevokedAt.IsZero() {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *Server) listCryptoDestinations(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	rows, err := s.activeCryptoDestinations(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "destinations not found")
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, d := range rows {
		out = append(out, s.cryptoDestinationView(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type cryptoDestinationCreateRequest struct {
	Chain   string `json:"chain"`
	Address string `json:"address"`
	Label   string `json:"label,omitempty"`
}

func (s *Server) createCryptoDestination(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.CryptoSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto settings are not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	var req cryptoDestinationCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	chain := domain.Chain(strings.ToLower(strings.TrimSpace(req.Chain)))
	if !chain.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "chain must be evm, solana or bitcoin")
		return
	}
	address := strings.TrimSpace(req.Address)
	if err := validateCryptoDestinationAddress(chain, address); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "address is invalid for the selected chain")
		return
	}
	label := strings.TrimSpace(req.Label)
	if len(label) > 128 || !utf8.ValidString(label) || containsCryptoControl(label) {
		writeError(w, http.StatusBadRequest, "bad_request", "label is invalid")
		return
	}
	_, caps, _, err := s.effectiveCryptoConfig(r.Context(), engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	active, err := s.activeCryptoDestinations(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "destinations not found")
		return
	}
	if caps.MaxDestinations > 0 && len(active) >= caps.MaxDestinations {
		writeError(w, http.StatusConflict, "crypto_caps_exceeded", "destination cap reached")
		return
	}
	now := s.v4Now()
	dest := domain.CryptoDestination{
		ID: "dst_" + uuid.NewString(), EngagementID: engagementID,
		Chain: chain, Address: address, Label: s.cryptoRedactText(label),
		RegisteredBy: requestActor(r), CreatedAt: now,
	}
	if err := s.deps.Store.CreateCryptoDestination(r.Context(), dest); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "destination already registered")
			return
		}
		s.writeCryptoErr(w, err)
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_destination_registered", map[string]any{
		"engagement_id":  engagementID,
		"destination_id": dest.ID,
		"chain":          string(chain),
		"address_sha256": cryptoAddressHash(address),
	})
	writeJSON(w, http.StatusCreated, s.cryptoDestinationView(dest))
}

type cryptoDestinationDeleteRequest struct {
	ID            string `json:"id"`
	DestinationID string `json:"destination_id"`
}

func (s *Server) deleteCryptoDestination(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	destID := strings.TrimSpace(chi.URLParam(r, "destID"))
	if destID == "" {
		destID = strings.TrimSpace(r.URL.Query().Get("destination_id"))
	}
	if destID == "" {
		destID = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	if destID == "" {
		var req cryptoDestinationDeleteRequest
		if err := decodeOptionalJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
			return
		}
		destID = strings.TrimSpace(req.DestinationID)
		if destID == "" {
			destID = strings.TrimSpace(req.ID)
		}
	}
	if destID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "destination_id is required")
		return
	}
	dest, err := s.deps.Store.GetCryptoDestination(r.Context(), destID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "destination not found")
			return
		}
		writeV4Err(w, err, "destination not found")
		return
	}
	if dest.EngagementID != engagementID {
		writeError(w, http.StatusForbidden, "crypto_scope_denied", "destination belongs to another engagement")
		return
	}
	if dest.RevokedAt.IsZero() {
		now := s.v4Now()
		if err := s.deps.Store.RevokeCryptoDestination(r.Context(), dest.ID, now); err != nil {
			writeV4Err(w, err, "destination not found")
			return
		}
		dest.RevokedAt = now
		s.appendCryptoAuditEvent(r, "crypto_destination_revoked", map[string]any{
			"engagement_id":  engagementID,
			"destination_id": dest.ID,
			"chain":          string(dest.Chain),
			"address_sha256": cryptoAddressHash(dest.Address),
		})
	}
	writeJSON(w, http.StatusOK, s.cryptoDestinationView(*dest))
}

// --- Proof runs ---

func (s *Server) loadCryptoProof(w http.ResponseWriter, r *http.Request) (*domain.CryptoProofRun, bool) {
	proofID := strings.TrimSpace(chi.URLParam(r, "proofID"))
	if proofID == "" {
		writeError(w, http.StatusNotFound, "crypto_proof_not_found", "crypto proof was not found")
		return nil, false
	}
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return nil, false
	}
	proof, err := s.deps.Store.GetCryptoProofRun(r.Context(), proofID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "crypto_proof_not_found", "crypto proof was not found")
			return nil, false
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto proof is unavailable")
		return nil, false
	}
	return proof, true
}

func parseJSONStringArray(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func (s *Server) cryptoProofViewOf(proof *domain.CryptoProofRun) map[string]any {
	refs := parseJSONStringArray(proof.EvidenceRefsJSON)
	cleanRefs := make([]string, 0, len(refs))
	for _, ref := range refs {
		cleanRefs = append(cleanRefs, s.cryptoRedactText(ref))
	}
	return map[string]any{
		"id":                  proof.ID,
		"proof_id":            proof.ID,
		"engagement_id":       proof.EngagementID,
		"run_id":              proof.RunID,
		"node_id":             proof.NodeID,
		"kind":                string(proof.Kind),
		"status":              string(proof.Status),
		"state":               string(proof.Status),
		"chain":               string(proof.Chain),
		"network":             string(proof.Network),
		"source_kind":         string(proof.SourceKind),
		"source_ref":          s.cryptoRedactText(proof.SourceRef),
		"key_finding_id":      proof.KeyFindingID,
		"wallet_address":      s.cryptoRedactText(proof.WalletAddress),
		"destination_id":      proof.DestinationID,
		"destination_address": s.cryptoRedactText(proof.DestinationAddress),
		"lab_proof_run_id":    proof.LabProofRunID,
		"intent_hash":         proof.IntentHash,
		"plan_hash":           proof.PlanHash,
		"capability_json":     s.cryptoRedactJSONValue(proof.CapabilityJSON),
		"caps_json":           s.cryptoRedactJSONValue(proof.CapsJSON),
		"result_json":         s.cryptoRedactJSONValue(proof.ResultJSON),
		"evidence_refs_json":  cleanRefs,
		"verifier_status":     s.cryptoRedactText(proof.VerifierStatus),
		"skip_reason":         s.cryptoRedactText(proof.SkipReason),
		"created_by":          s.cryptoRedactText(proof.CreatedBy),
		"approved_by":         s.cryptoRedactText(proof.ApprovedBy),
		"created_at":          proof.CreatedAt,
		"updated_at":          proof.UpdatedAt,
	}
}

func (s *Server) listEngagementCryptoProofs(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	proofs, err := s.deps.Store.ListCryptoProofRuns(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "crypto proofs not found")
		return
	}
	out := make([]map[string]any, 0, len(proofs))
	for i := range proofs {
		out = append(out, s.cryptoProofViewOf(&proofs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getCryptoProof(w http.ResponseWriter, r *http.Request) {
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.cryptoProofViewOf(proof))
}

type cryptoProofCreateRequest struct {
	Kind          string `json:"kind"`
	Chain         string `json:"chain"`
	Network       string `json:"network,omitempty"`
	SourceKind    string `json:"source_kind"`
	SourceRef     string `json:"source_ref,omitempty"`
	KeyFindingID  string `json:"key_finding_id,omitempty"`
	DestinationID string `json:"destination_id,omitempty"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

func (s *Server) createCryptoProof(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.CryptoSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto settings are not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	eng, err := s.deps.Store.GetEngagement(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	if !eng.Authorized(s.v4Now()) {
		writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorization is invalid")
		return
	}
	var req cryptoProofCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	kind := domain.ProofKind(strings.ToLower(strings.TrimSpace(req.Kind)))
	if !kind.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be key_discovery, wallet_inspection, lab_sweep or live_sweep")
		return
	}
	chain := domain.Chain(strings.ToLower(strings.TrimSpace(req.Chain)))
	if !chain.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "chain must be evm, solana or bitcoin")
		return
	}
	network := domain.Network(strings.ToLower(strings.TrimSpace(req.Network)))
	if network == "" {
		network = domain.NetworkLabLocal
	}
	if !network.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "network must be lab_local, testnet or mainnet")
		return
	}
	sourceKind := domain.KeySourceKind(strings.ToLower(strings.TrimSpace(req.SourceKind)))
	if !sourceKind.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "source_kind is invalid")
		return
	}
	sourceRef := strings.TrimSpace(req.SourceRef)
	if len(sourceRef) > 512 || !utf8.ValidString(sourceRef) || containsCryptoControl(sourceRef) {
		writeError(w, http.StatusBadRequest, "bad_request", "source_ref is invalid")
		return
	}
	keyFindingID := strings.TrimSpace(req.KeyFindingID)
	walletAddress := ""
	if keyFindingID != "" {
		finding, ferr := s.deps.Store.GetCryptoWalletFinding(r.Context(), keyFindingID)
		if ferr != nil {
			if errors.Is(ferr, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "key finding not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "key finding is unavailable")
			return
		}
		if finding.EngagementID != engagementID {
			writeError(w, http.StatusForbidden, "crypto_scope_denied", "key finding belongs to another engagement")
			return
		}
		if finding.Chain != "" && finding.Chain != chain {
			writeError(w, http.StatusBadRequest, "bad_request", "key finding chain does not match proof chain")
			return
		}
		walletAddress = finding.Address
	}
	destinationID := strings.TrimSpace(req.DestinationID)
	destinationAddress := ""
	if destinationID != "" {
		dest, derr := s.deps.Store.GetCryptoDestination(r.Context(), destinationID)
		if derr != nil {
			if errors.Is(derr, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "destination not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "destination is unavailable")
			return
		}
		if dest.EngagementID != engagementID {
			writeError(w, http.StatusForbidden, "crypto_scope_denied", "destination belongs to another engagement")
			return
		}
		if dest.Chain != chain {
			writeError(w, http.StatusBadRequest, "bad_request", "destination chain does not match proof chain")
			return
		}
		if !dest.RevokedAt.IsZero() {
			writeError(w, http.StatusConflict, "crypto_destination_mismatch", "destination is revoked")
			return
		}
		destinationAddress = dest.Address
	}
	cfg, caps, configured, err := s.effectiveCryptoConfig(r.Context(), engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	if network == domain.NetworkMainnet {
		if !cfg.MainnetEnabled {
			writeError(w, http.StatusConflict, "crypto_mainnet_disabled", "mainnet is disabled")
			return
		}
		if !configured {
			now := s.v4Now()
			if cfg, err = s.ensurePersistedCryptoConfig(r.Context(), cfg, false, requestActor(r), now); err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "failed to initialize crypto config")
				return
			}
			if caps, err = policy.EffectiveCryptoCaps(*cfg); err != nil {
				writeError(w, http.StatusConflict, "crypto_caps_exceeded", "crypto caps are invalid")
				return
			}
		}
	}
	capsRaw, _ := json.Marshal(caps)
	now := s.v4Now()
	resultJSON := "{}"
	if req.DryRun {
		resultJSON = `{"dry_run":true}`
	}
	proof := domain.CryptoProofRun{
		ID: "proof_" + uuid.NewString(), EngagementID: engagementID,
		Kind: kind, Status: domain.ProofRequested, Chain: chain, Network: network,
		SourceKind: sourceKind, SourceRef: sourceRef, KeyFindingID: keyFindingID,
		WalletAddress: walletAddress, DestinationID: destinationID,
		DestinationAddress: destinationAddress,
		CapabilityJSON:     "{}", CapsJSON: string(capsRaw), ResultJSON: resultJSON,
		EvidenceRefsJSON: "[]", CreatedBy: requestActor(r), CreatedAt: now, UpdatedAt: now,
	}
	if err := proof.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "proof request is invalid")
		return
	}
	if err := s.deps.Store.CreateCryptoProofRun(r.Context(), proof); err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_proof_requested", map[string]any{
		"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
		"chain": string(proof.Chain), "network": string(proof.Network),
		"kind": string(proof.Kind), "source_kind": string(proof.SourceKind),
		"dry_run": req.DryRun,
	})
	writeJSON(w, http.StatusCreated, s.cryptoProofViewOf(&proof))
}

func (s *Server) cryptoFindingViewOf(f domain.CryptoWalletFinding) map[string]any {
	return map[string]any{
		"id":               f.ID,
		"engagement_id":    f.EngagementID,
		"proof_run_id":     f.ProofRunID,
		"node_id":          f.NodeID,
		"evidence_id":      f.EvidenceID,
		"source_kind":      string(f.SourceKind),
		"source_ref":       s.cryptoRedactText(f.SourceRef),
		"artifact_id":      f.ArtifactID,
		"path":             s.cryptoRedactText(f.Path),
		"line":             f.Line,
		"format":           string(f.Format),
		"chain":            string(f.Chain),
		"address":          s.cryptoRedactText(f.Address),
		"derivation_path":  s.cryptoRedactText(f.DerivationPath),
		"key_fingerprint":  f.KeyFingerprint,
		"raw_sha256":       f.RawSHA256,
		"masked_preview":   s.cryptoRedactText(f.MaskedPreview),
		"confidence":       f.Confidence,
		"validated":        f.Validated,
		"validation_error": s.cryptoRedactText(f.ValidationError),
		"provenance_json":  s.cryptoRedactJSONValue(f.ProvenanceJSON),
		"created_at":       f.CreatedAt,
		"purged_at":        f.PurgedAt,
	}
}

func (s *Server) listCryptoProofFindings(w http.ResponseWriter, r *http.Request) {
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	findings, err := s.deps.Store.ListCryptoWalletFindings(r.Context(), proof.EngagementID)
	if err != nil {
		writeV4Err(w, err, "findings not found")
		return
	}
	out := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		if f.ProofRunID != proof.ID && f.ID != proof.KeyFindingID {
			continue
		}
		out = append(out, s.cryptoFindingViewOf(f))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) listCryptoProofPlans(w http.ResponseWriter, r *http.Request) {
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	plans, err := s.deps.Store.ListCryptoSweepPlansByProofRun(r.Context(), proof.ID)
	if err != nil {
		writeV4Err(w, err, "plans not found")
		return
	}
	out := make([]map[string]any, 0, len(plans))
	for _, plan := range plans {
		items, ierr := s.deps.Store.ListCryptoSweepPlanItems(r.Context(), plan.ID)
		if ierr != nil {
			writeV4Err(w, ierr, "plan items not found")
			return
		}
		itemViews := make([]map[string]any, 0, len(items))
		for _, item := range items {
			itemViews = append(itemViews, map[string]any{
				"id":                    item.ID,
				"plan_id":               item.PlanID,
				"asset_kind":            string(item.AssetKind),
				"asset_id":              s.cryptoRedactText(item.AssetID),
				"symbol":                s.cryptoRedactText(item.Symbol),
				"decimals":              item.Decimals,
				"amount_atomic":         item.AmountAtomic,
				"balance_before_atomic": item.BalanceBeforeAtomic,
				"transferable":          item.Transferable,
				"skip_reason":           s.cryptoRedactText(item.SkipReason),
				"created_at":            item.CreatedAt,
			})
		}
		out = append(out, map[string]any{
			"id":                     plan.ID,
			"proof_run_id":           plan.ProofRunID,
			"engagement_id":          plan.EngagementID,
			"chain":                  string(plan.Chain),
			"network":                string(plan.Network),
			"from_address":           s.cryptoRedactText(plan.FromAddress),
			"destination_address":    s.cryptoRedactText(plan.DestinationAddress),
			"token_scope_json":       s.cryptoRedactJSONValue(plan.TokenScopeJSON),
			"discovered_tokens_json": s.cryptoRedactJSONValue(plan.DiscoveredTokensJSON),
			"fee_policy_json":        s.cryptoRedactJSONValue(plan.FeePolicyJSON),
			"gas_policy_json":        s.cryptoRedactJSONValue(plan.GasPolicyJSON),
			"plan_json":              s.cryptoRedactJSONValue(plan.PlanJSON),
			"intent_hash":            plan.IntentHash,
			"plan_hash":              plan.PlanHash,
			"status":                 string(plan.Status),
			"skip_reason":            s.cryptoRedactText(plan.SkipReason),
			"items":                  itemViews,
			"created_at":             plan.CreatedAt,
			"updated_at":             plan.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) listCryptoProofTransfers(w http.ResponseWriter, r *http.Request) {
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	transfers, err := s.deps.Store.ListCryptoTransfersByProofRun(r.Context(), proof.ID)
	if err != nil {
		writeV4Err(w, err, "transfers not found")
		return
	}
	out := make([]map[string]any, 0, len(transfers))
	for _, tr := range transfers {
		txEvs, terr := s.deps.Store.ListCryptoTxEvidence(r.Context(), tr.ID)
		if terr != nil {
			writeV4Err(w, terr, "tx evidence not found")
			return
		}
		txViews := make([]map[string]any, 0, len(txEvs))
		for _, ev := range txEvs {
			txViews = append(txViews, map[string]any{
				"id":                  ev.ID,
				"transfer_id":         ev.TransferID,
				"proof_run_id":        ev.ProofRunID,
				"chain":               string(ev.Chain),
				"network":             string(ev.Network),
				"tx_hash":             s.cryptoRedactText(ev.TxHash),
				"block_number":        ev.BlockNumber,
				"block_hash":          s.cryptoRedactText(ev.BlockHash),
				"confirmations":       ev.Confirmations,
				"receipt_json":        s.cryptoRedactJSONValue(ev.ReceiptJSON),
				"before_balances":     s.cryptoRedactJSONValue(ev.BeforeBalancesJSON),
				"after_balances":      s.cryptoRedactJSONValue(ev.AfterBalancesJSON),
				"raw_response_sha256": ev.RawResponseSHA256,
				"verification_mode":   string(ev.VerificationMode),
				"verifier_actor":      s.cryptoRedactText(ev.VerifierActor),
				"verified_at":         ev.VerifiedAt,
				"evidence_id":         ev.EvidenceID,
				"created_at":          ev.CreatedAt,
			})
		}
		out = append(out, map[string]any{
			"id":                       tr.ID,
			"plan_id":                  tr.PlanID,
			"proof_run_id":             tr.ProofRunID,
			"engagement_id":            tr.EngagementID,
			"chain":                    string(tr.Chain),
			"network":                  string(tr.Network),
			"from_address":             s.cryptoRedactText(tr.FromAddress),
			"to_address":               s.cryptoRedactText(tr.ToAddress),
			"asset_kind":               string(tr.AssetKind),
			"asset_id":                 s.cryptoRedactText(tr.AssetID),
			"asset_ids_json":           s.cryptoRedactJSONValue(tr.AssetIDsJSON),
			"amount_atomic":            tr.AmountAtomic,
			"decimals":                 tr.Decimals,
			"fee_amount_atomic":        tr.FeeAmountAtomic,
			"fee_asset":                s.cryptoRedactText(tr.FeeAsset),
			"nonce_or_blockhash":       s.cryptoRedactText(tr.NonceOrBlockhash),
			"raw_signed_artifact_id":   tr.RawSignedArtifactID,
			"signed_tx_sha256":         tr.SignedTxSHA256,
			"tx_hash":                  s.cryptoRedactText(tr.TxHash),
			"status":                   string(tr.Status),
			"block_number":             tr.BlockNumber,
			"confirmations":            tr.Confirmations,
			"idempotency_key":          tr.IdempotencyKey,
			"attempt":                  tr.Attempt,
			"approval_confirmation_id": tr.ApprovalConfirmationID,
			"approval_tool_id":         tr.ApprovalToolID,
			"evidence_id":              tr.EvidenceID,
			"skip_reason":              s.cryptoRedactText(tr.SkipReason),
			"tx_evidence":              txViews,
			"created_at":               tr.CreatedAt,
			"updated_at":               tr.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getCryptoProofStatus(w http.ResponseWriter, r *http.Request) {
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	plans, _ := s.deps.Store.ListCryptoSweepPlansByProofRun(r.Context(), proof.ID)
	transfers, _ := s.deps.Store.ListCryptoTransfersByProofRun(r.Context(), proof.ID)
	broadcast, confirmed, failed := 0, 0, 0
	for _, tr := range transfers {
		switch tr.Status {
		case domain.TransferBroadcast:
			broadcast++
		case domain.TransferConfirmed:
			confirmed++
		case domain.TransferFailed, domain.TransferReverted:
			failed++
		}
	}
	latestPlanID := ""
	if len(plans) > 0 {
		latestPlanID = plans[len(plans)-1].ID
	}
	evidenceRefs := parseJSONStringArray(proof.EvidenceRefsJSON)
	cleanRefs := make([]string, 0, len(evidenceRefs))
	for _, ref := range evidenceRefs {
		cleanRefs = append(cleanRefs, s.cryptoRedactText(ref))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proof_id":        proof.ID,
		"engagement_id":   proof.EngagementID,
		"status":          string(proof.Status),
		"chain":           string(proof.Chain),
		"network":         string(proof.Network),
		"intent_hash":     proof.IntentHash,
		"plan_hash":       proof.PlanHash,
		"latest_plan_id":  latestPlanID,
		"plan_count":      len(plans),
		"transfer_count":  len(transfers),
		"broadcast_count": broadcast,
		"confirmed_count": confirmed,
		"failed_count":    failed,
		"verifier_status": s.cryptoRedactText(proof.VerifierStatus),
		"skip_reason":     s.cryptoRedactText(proof.SkipReason),
		"evidence_refs":   cleanRefs,
		"approved_by":     s.cryptoRedactText(proof.ApprovedBy),
		"created_by":      s.cryptoRedactText(proof.CreatedBy),
		"created_at":      proof.CreatedAt,
		"updated_at":      proof.UpdatedAt,
	})
}

func mergeCryptoResultJSON(raw string, fields map[string]any) string {
	obj := map[string]any{}
	if trimmed := strings.TrimSpace(raw); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
			obj = map[string]any{}
		}
	}
	for k, v := range fields {
		obj[k] = v
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return "{}"
	}
	return string(data)
}

func proofResultField(raw, key string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return ""
	}
	if value, ok := obj[key].(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func parseTokenAllowlistJSON(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, err
	}
	for _, item := range out {
		if strings.TrimSpace(item) == "" || len(item) > 256 {
			return nil, errors.New("invalid token allowlist entry")
		}
	}
	return out, nil
}

func (s *Server) cryptoFeePolicy(caps policy.CryptoCaps, chain domain.Chain, network domain.Network) (impactproof.FeePolicy, error) {
	entry, ok := caps.FeeCaps[string(chain)][string(network)]
	if !ok {
		return impactproof.FeePolicy{}, errors.New("missing fee cap")
	}
	return impactproof.FeePolicy{
		MaxFeeAtomic:         entry.MaxFeeAtomic,
		MaxPriorityFeeAtomic: entry.MaxPriorityFeeAtomic,
		MaxTotalFeeAtomic:    entry.MaxTotalFeeAtomic,
		MaxFeePercent:        entry.MaxFeePercent,
		MaxSatPerVbyte:       entry.MaxSatPerVbyte,
	}, nil
}

type cryptoProofPreviewRequest struct {
	SignOnly bool `json:"sign_only,omitempty"`
}

func (s *Server) previewCryptoProof(w http.ResponseWriter, r *http.Request) {
	var req cryptoProofPreviewRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	if req.SignOnly {
		s.runCryptoSignOnlyPreview(w, r, proof)
		return
	}
	switch proof.Status {
	case domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned, domain.ProofPreviewed:
	default:
		writeError(w, http.StatusConflict, "crypto_proof_not_editable", "proof status cannot be previewed")
		return
	}
	if s.deps.ImpactProof == nil || s.deps.ImpactProof.Executor == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact proof engine is not configured")
		return
	}
	eng, err := s.deps.Store.GetEngagement(r.Context(), proof.EngagementID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "engagement not found")
		return
	}
	if !eng.Authorized(s.v4Now()) {
		writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorization is invalid")
		return
	}
	cfg, caps, _, err := s.effectiveCryptoConfig(r.Context(), proof.EngagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	if proof.Network == domain.NetworkMainnet && !cfg.MainnetEnabled {
		writeError(w, http.StatusConflict, "crypto_mainnet_disabled", "mainnet is disabled")
		return
	}
	walletAddress := strings.TrimSpace(proof.WalletAddress)
	if strings.TrimSpace(proof.KeyFindingID) != "" {
		finding, ferr := s.deps.Store.GetCryptoWalletFinding(r.Context(), proof.KeyFindingID)
		if ferr != nil {
			if errors.Is(ferr, store.ErrNotFound) {
				writeError(w, http.StatusConflict, "crypto_finding_required", "validated key finding is required")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "key finding is unavailable")
			return
		}
		if finding.EngagementID != proof.EngagementID {
			writeError(w, http.StatusForbidden, "crypto_scope_denied", "key finding belongs to another engagement")
			return
		}
		if !finding.Validated || strings.TrimSpace(finding.Address) == "" {
			writeError(w, http.StatusConflict, "crypto_finding_required", "validated key finding is required")
			return
		}
		if finding.Chain != proof.Chain {
			writeError(w, http.StatusConflict, "crypto_from_mismatch", "key finding chain does not match proof")
			return
		}
		if walletAddress != "" && !strings.EqualFold(walletAddress, finding.Address) {
			writeError(w, http.StatusConflict, "crypto_from_mismatch", "proof wallet does not match finding")
			return
		}
		walletAddress = finding.Address
	}
	if walletAddress == "" {
		writeError(w, http.StatusConflict, "crypto_finding_required", "validated key finding is required")
		return
	}
	if strings.TrimSpace(proof.DestinationID) == "" {
		writeError(w, http.StatusConflict, "crypto_destination_not_registered", "destination is not registered")
		return
	}
	dest, derr := s.deps.Store.GetCryptoDestination(r.Context(), proof.DestinationID)
	if derr != nil {
		if errors.Is(derr, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "crypto_destination_not_registered", "destination is not registered")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "destination is unavailable")
		return
	}
	if dest.EngagementID != proof.EngagementID || dest.Chain != proof.Chain || !dest.RevokedAt.IsZero() {
		writeError(w, http.StatusConflict, "crypto_destination_not_registered", "destination is not registered")
		return
	}
	if proof.DestinationAddress != "" && !strings.EqualFold(proof.DestinationAddress, dest.Address) {
		writeError(w, http.StatusConflict, "crypto_destination_mismatch", "proof destination address mismatch")
		return
	}
	adapter := s.deps.ImpactProof.Executor.Adapters[impactproof.Chain(proof.Chain)]
	if adapter == nil {
		writeError(w, http.StatusConflict, "crypto_capability_unavailable", "chain capability is unavailable: rpc_not_configured")
		return
	}
	allowlist, err := parseTokenAllowlistJSON(cfg.TokenAllowlistJSON)
	if err != nil {
		writeError(w, http.StatusConflict, "crypto_caps_exceeded", "crypto token allowlist is malformed")
		return
	}
	feePolicy, err := s.cryptoFeePolicy(caps, proof.Chain, proof.Network)
	if err != nil {
		writeError(w, http.StatusConflict, "crypto_caps_exceeded", "crypto fee cap is not configured")
		return
	}
	chain := impactproof.Chain(proof.Chain)
	network := impactproof.Network(proof.Network)
	snapshot, inspectErr := adapter.Inspect(cryptoproof.WithEngagementID(r.Context(), proof.EngagementID), impactproof.InspectRequest{
		EngagementID: proof.EngagementID, Address: walletAddress, Chain: chain, Network: network,
		TokenAllowlist: allowlist,
	})
	if inspectErr != nil {
		if errors.Is(inspectErr, cryptoproof.ErrRPCNotConfigured) || strings.Contains(strings.ToLower(inspectErr.Error()), "capability_unavailable") {
			s.appendCryptoAuditEvent(r, "crypto_capability_skip", map[string]any{
				"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
				"chain": string(proof.Chain), "network": string(proof.Network),
				"capability": "rpc", "reason": "capability_unavailable:rpc_not_configured",
			})
			writeError(w, http.StatusConflict, "crypto_capability_unavailable", "chain capability is unavailable: rpc_not_configured")
			return
		}
		s.writeCryptoErr(w, inspectErr)
		return
	}
	if err := snapshot.Validate(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "invalid wallet snapshot")
		return
	}
	plan, planErr := s.deps.ImpactProof.Executor.Plan(r.Context(), impactproof.PlanRequest{
		EngagementID: proof.EngagementID, ProofRunID: proof.ID,
		Chain: chain, Network: network, From: walletAddress, To: dest.Address,
		Snapshot: snapshot, FeePolicy: feePolicy, TokenAllowlist: allowlist, DryRun: true,
	})
	if planErr != nil {
		s.writeCryptoErr(w, planErr)
		return
	}
	fresh, err := s.deps.Store.GetCryptoProofRun(r.Context(), proof.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto proof is unavailable")
		return
	}
	now := s.v4Now()
	fresh.DestinationID = dest.ID
	fresh.DestinationAddress = dest.Address
	fresh.WalletAddress = walletAddress
	fresh.IntentHash = plan.IntentHash
	fresh.PlanHash = plan.PlanHash
	fresh.Status = domain.ProofPreviewed
	fresh.ResultJSON = mergeCryptoResultJSON(fresh.ResultJSON, map[string]any{
		"plan_id": plan.ID, "intent_hash": plan.IntentHash, "plan_hash": plan.PlanHash,
		"dry_run": true,
	})
	fresh.UpdatedAt = now
	updated, uerr := s.deps.Store.UpdateCryptoProofRunIfStatus(r.Context(), *fresh,
		domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned, domain.ProofPreviewed)
	if uerr != nil {
		s.writeCryptoErr(w, uerr)
		return
	}
	if !updated {
		writeError(w, http.StatusConflict, "crypto_proof_not_editable", "proof status cannot be previewed")
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_proof_previewed", map[string]any{
		"proof_run_id": fresh.ID, "engagement_id": fresh.EngagementID,
		"plan_id": plan.ID, "intent_hash": plan.IntentHash, "plan_hash": plan.PlanHash,
		"chain": string(fresh.Chain), "network": string(fresh.Network),
	})
	findings, _ := s.deps.Store.ListCryptoWalletFindings(r.Context(), fresh.EngagementID)
	findingViews := make([]map[string]any, 0)
	for _, f := range findings {
		if f.ProofRunID == fresh.ID || f.ID == fresh.KeyFindingID {
			findingViews = append(findingViews, s.cryptoFindingViewOf(f))
		}
	}
	assetViews := make([]map[string]any, 0, len(plan.Items))
	skipViews := make([]map[string]any, 0)
	for _, item := range plan.Items {
		view := map[string]any{
			"asset_kind":            string(item.AssetKind),
			"asset_id":              s.cryptoRedactText(item.AssetID),
			"symbol":                s.cryptoRedactText(item.Symbol),
			"decimals":              item.Decimals,
			"amount_atomic":         item.AmountAtomic,
			"balance_before_atomic": item.BalanceBeforeAtomic,
			"transferable":          item.Transferable,
			"skip_reason":           s.cryptoRedactText(item.SkipReason),
		}
		assetViews = append(assetViews, view)
		if !item.Transferable {
			skipViews = append(skipViews, map[string]any{
				"asset_kind": string(item.AssetKind), "asset_id": s.cryptoRedactText(item.AssetID),
				"symbol": s.cryptoRedactText(item.Symbol), "reason": s.cryptoRedactText(item.SkipReason),
			})
		}
	}
	for _, skip := range snapshot.Skipped {
		skipViews = append(skipViews, map[string]any{
			"capability": s.cryptoRedactText(skip.Capability), "reason": s.cryptoRedactText(skip.Reason),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proof_id":       fresh.ID,
		"engagement_id":  fresh.EngagementID,
		"status":         string(fresh.Status),
		"plan_id":        plan.ID,
		"chain":          string(plan.Chain),
		"network":        string(plan.Network),
		"from_address":   s.cryptoRedactText(plan.FromAddress),
		"to_address":     s.cryptoRedactText(plan.ToAddress),
		"destination_id": dest.ID,
		"findings":       findingViews,
		"assets":         assetViews,
		"items":          assetViews,
		"fees":           plan.FeePolicy,
		"fee_policy":     plan.FeePolicy,
		"skips":          skipViews,
		"intent_hash":    plan.IntentHash,
		"plan_hash":      plan.PlanHash,
		"dry_run":        true,
	})
}

// signPreviewCryptoProof creates a sign-only dry-run preview transfer for the
// proof's existing plan without broadcasting. It is additive to POST preview
// (which remains read-only plan inspection), and is required before live
// mainnet approval finalization can satisfy CheckLiveGate's dry-run preview
// check. Signed raw bytes remain sealed evidence (only IDs/hashes are returned).
func (s *Server) signPreviewCryptoProof(w http.ResponseWriter, r *http.Request) {
	var empty struct{}
	if err := decodeOptionalJSON(w, r, &empty); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	s.runCryptoSignOnlyPreview(w, r, proof)
}

func (s *Server) runCryptoSignOnlyPreview(w http.ResponseWriter, r *http.Request, proof *domain.CryptoProofRun) {
	switch proof.Status {
	case domain.ProofPlanned, domain.ProofPreviewed, domain.ProofApprovalPending:
	default:
		writeError(w, http.StatusConflict, "crypto_proof_not_ready", "proof status cannot be sign-previewed")
		return
	}
	if strings.TrimSpace(proof.IntentHash) == "" || strings.TrimSpace(proof.PlanHash) == "" {
		writeError(w, http.StatusConflict, "crypto_proof_not_ready", "preview a sweep plan before sign-only preview")
		return
	}
	if s.deps.ImpactProof == nil || s.deps.ImpactProof.Executor == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact proof engine is not configured")
		return
	}
	if s.deps.ImpactProof.KeyProvider == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto signing key provider is not configured")
		return
	}
	svc := *s.deps.ImpactProof
	svc.Actor = requestActor(r)
	state, err := svc.Preview(r.Context(), proof.ID)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_proof_sign_preview", map[string]any{
		"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
		"intent_hash": proof.IntentHash, "plan_hash": proof.PlanHash,
		"transfer_id": state.TransferID, "status": state.Status,
		"dry_run": true,
	})
	transferResp := map[string]any{
		"transfer_id":            state.TransferID,
		"status":                 state.Status,
		"tx_hash":                state.TxHash,
		"raw_signed_artifact_id": state.RawSignedArtifactID,
		"confirmations":          state.Confirmations,
		"skip_reason":            state.SkipReason,
		"dry_run":                true,
	}
	if tr, terr := s.deps.Store.GetCryptoTransfer(r.Context(), state.TransferID); terr == nil && tr != nil {
		transferResp["signed_tx_sha256"] = tr.SignedTxSHA256
		transferResp["evidence_id"] = tr.EvidenceID
		transferResp["amount_atomic"] = tr.AmountAtomic
		transferResp["fee_amount_atomic"] = tr.FeeAmountAtomic
		transferResp["asset_kind"] = string(tr.AssetKind)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proof_id":       proof.ID,
		"engagement_id":  proof.EngagementID,
		"status":         string(proof.Status),
		"plan_hash":      proof.PlanHash,
		"intent_hash":    proof.IntentHash,
		"sign_only":      true,
		"dry_run":        true,
		"transfer_id":    state.TransferID,
		"transfer_state": transferResp,
		"tx_hash":        state.TxHash,
	})
}

type cryptoProofApprovalsRequest struct {
	PlanID     string `json:"plan_id,omitempty"`
	IntentHash string `json:"intent_hash,omitempty"`
	PlanHash   string `json:"plan_hash,omitempty"`
}

func (s *Server) requestCryptoProofApprovals(w http.ResponseWriter, r *http.Request) {
	var req cryptoProofApprovalsRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	if s.deps.ImpactProof == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact proof service is not configured")
		return
	}
	if strings.TrimSpace(proof.IntentHash) == "" || strings.TrimSpace(proof.PlanHash) == "" {
		writeError(w, http.StatusConflict, "crypto_proof_not_ready", "preview a sweep plan before requesting approvals")
		return
	}
	if req.IntentHash != "" && strings.TrimSpace(req.IntentHash) != proof.IntentHash {
		writeError(w, http.StatusConflict, "crypto_intent_mismatch", "intent hash does not match proof plan")
		return
	}
	if req.PlanHash != "" && strings.TrimSpace(req.PlanHash) != proof.PlanHash {
		writeError(w, http.StatusConflict, "crypto_intent_mismatch", "plan hash does not match proof plan")
		return
	}
	if req.PlanID != "" {
		plans, _ := s.deps.Store.ListCryptoSweepPlansByProofRun(r.Context(), proof.ID)
		latest := ""
		if len(plans) > 0 {
			latest = plans[len(plans)-1].ID
		}
		if latest == "" {
			latest = proofResultField(proof.ResultJSON, "plan_id")
		}
		if latest != "" && strings.TrimSpace(req.PlanID) != latest {
			writeError(w, http.StatusConflict, "crypto_intent_mismatch", "plan id does not match current plan")
			return
		}
	}
	svc := *s.deps.ImpactProof
	svc.Actor = requestActor(r)
	result, err := svc.RequestApprovals(r.Context(), proof.ID, impactproof.ApprovalBinding{
		IntentHash: proof.IntentHash, PlanHash: proof.PlanHash,
		Mainnet: proof.Network == domain.NetworkMainnet,
	})
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_sweep_approvals_requested", map[string]any{
		"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
		"plan_id": result.PlanID, "intent_hash": result.IntentHash, "plan_hash": result.PlanHash,
		"tool_approval_id": result.ToolApprovalID, "tool_hash": result.ToolHash,
		"impact_approval_id": result.ImpactApprovalID, "impact_hash": result.ImpactHash,
		"mainnet": result.Mainnet,
	})
	approvalIDs := map[string]string{"tool_invocation": result.ToolApprovalID}
	hashes := map[string]string{"tool_invocation": result.ToolHash}
	if result.Mainnet {
		approvalIDs["impact_confirmation"] = result.ImpactApprovalID
		hashes["impact_confirmation"] = result.ImpactHash
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"proof_run_id":       result.ProofRunID,
		"engagement_id":      result.EngagementID,
		"plan_id":            result.PlanID,
		"intent_hash":        result.IntentHash,
		"plan_hash":          result.PlanHash,
		"chain":              result.Chain,
		"network":            result.Network,
		"mainnet":            result.Mainnet,
		"approval_ids":       approvalIDs,
		"hashes":             hashes,
		"impact_approval_id": result.ImpactApprovalID,
		"impact_hash":        result.ImpactHash,
		"tool_approval_id":   result.ToolApprovalID,
		"tool_hash":          result.ToolHash,
		"pending":            result.Pending,
		"expires_at":         result.ExpiresAt,
	})
}

type cryptoProofApproveRequest struct {
	ImpactApprovalID string `json:"impact_approval_id,omitempty"`
	ImpactHash       string `json:"impact_hash,omitempty"`
	ToolApprovalID   string `json:"tool_approval_id"`
	ToolHash         string `json:"tool_hash"`
	IntentHash       string `json:"intent_hash"`
}

func (s *Server) approveCryptoProof(w http.ResponseWriter, r *http.Request) {
	var req cryptoProofApproveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	req.ToolApprovalID = strings.TrimSpace(req.ToolApprovalID)
	req.ToolHash = strings.TrimSpace(req.ToolHash)
	req.IntentHash = strings.TrimSpace(req.IntentHash)
	req.ImpactApprovalID = strings.TrimSpace(req.ImpactApprovalID)
	req.ImpactHash = strings.TrimSpace(req.ImpactHash)
	if req.ToolApprovalID == "" || req.ToolHash == "" || req.IntentHash == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "tool_approval_id, tool_hash and intent_hash are required")
		return
	}
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	if s.deps.ImpactProof == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "impact proof service is not configured")
		return
	}
	svc := *s.deps.ImpactProof
	svc.Actor = requestActor(r)
	updated, err := svc.FinalizeApproval(r.Context(), proof.ID, impactproof.ApprovalBinding{
		IntentHash: req.IntentHash, ImpactApprovalID: req.ImpactApprovalID,
		ImpactHash: req.ImpactHash, ToolApprovalID: req.ToolApprovalID,
		ToolHash: req.ToolHash, Mainnet: proof.Network == domain.NetworkMainnet,
	})
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.cryptoProofViewOf(&updated))
}

func (s *Server) validateCryptoApprovalRecord(ctx context.Context, proof *domain.CryptoProofRun, id, hash string, kind domain.ApprovalKind) error {
	if id == "" || hash == "" {
		if kind == domain.ApprovalKindImpactConfirmation {
			return impactproof.ErrImpactConfirmationRequired
		}
		return impactproof.ErrToolApprovalRequired
	}
	a, err := s.deps.Store.GetApproval(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: approval record %s not found", impactproof.ErrApprovalMismatch, impactproof.ErrApprovalInvalid, id)
		}
		return err
	}
	if a.EngagementID != proof.EngagementID || a.ApprovalKind != kind ||
		a.InvocationHash != hash || a.Status != domain.ApprovalApproved {
		return impactproof.ErrApprovalMismatch
	}
	if a.ConsumedAt.IsZero() || strings.TrimSpace(a.ConsumedRef) == "" {
		return fmt.Errorf("%w: approval %s was not consumed by final authorization", impactproof.ErrApprovalInvalid, id)
	}
	return nil
}

type cryptoProofExecuteRequest struct {
	Action           string `json:"action,omitempty"`
	DryRun           bool   `json:"dry_run,omitempty"`
	PlanID           string `json:"plan_id,omitempty"`
	IntentHash       string `json:"intent_hash,omitempty"`
	PlanHash         string `json:"plan_hash,omitempty"`
	ImpactApprovalID string `json:"impact_approval_id,omitempty"`
	ImpactHash       string `json:"impact_hash,omitempty"`
	ToolApprovalID   string `json:"tool_approval_id,omitempty"`
	ToolHash         string `json:"tool_hash,omitempty"`
}

func (s *Server) executeCryptoProof(w http.ResponseWriter, r *http.Request) {
	var req cryptoProofExecuteRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	if req.Action != "" && !strings.EqualFold(strings.TrimSpace(req.Action), "execute") {
		writeError(w, http.StatusBadRequest, "bad_request", "action must be execute")
		return
	}
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	if s.deps.CryptoEngine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto job enqueuer is not configured")
		return
	}
	switch proof.Status {
	case domain.ProofApproved, domain.ProofExecuting, domain.ProofBroadcast, domain.ProofVerified:
	default:
		writeError(w, http.StatusConflict, "crypto_proof_not_approved", "proof must be approved before execution")
		return
	}
	plans, _ := s.deps.Store.ListCryptoSweepPlansByProofRun(r.Context(), proof.ID)
	planID := proofResultField(proof.ResultJSON, "plan_id")
	if len(plans) > 0 {
		planID = plans[len(plans)-1].ID
	}
	if req.PlanID != "" && planID != "" && strings.TrimSpace(req.PlanID) != planID {
		writeError(w, http.StatusConflict, "crypto_intent_mismatch", "plan_id does not match the approved plan")
		return
	}
	if req.IntentHash != "" && strings.TrimSpace(req.IntentHash) != proof.IntentHash {
		writeError(w, http.StatusConflict, "crypto_intent_mismatch", "intent_hash does not match the approved intent")
		return
	}
	if req.PlanHash != "" && strings.TrimSpace(req.PlanHash) != proof.PlanHash {
		writeError(w, http.StatusConflict, "crypto_intent_mismatch", "plan_hash does not match the approved plan")
		return
	}
	toolID := proofResultField(proof.ResultJSON, "approval_tool_id")
	toolHash := proofResultField(proof.ResultJSON, "tool_approval_hash")
	if req.ToolApprovalID != "" && strings.TrimSpace(req.ToolApprovalID) != toolID {
		writeError(w, http.StatusConflict, "crypto_approval_mismatch", "tool approval id does not match finalized approval")
		return
	}
	if req.ToolHash != "" && strings.TrimSpace(req.ToolHash) != toolHash {
		writeError(w, http.StatusConflict, "crypto_approval_hash_mismatch", "tool approval hash does not match finalized approval")
		return
	}
	if err := s.validateCryptoApprovalRecord(r.Context(), proof, toolID, toolHash, domain.ApprovalKindToolInvocation); err != nil {
		s.writeCryptoErr(w, fmt.Errorf("%w: %w", impactproof.ErrToolApprovalRequired, err))
		return
	}
	if proof.Network == domain.NetworkMainnet {
		impactID := proofResultField(proof.ResultJSON, "approval_confirmation_id")
		impactHash := proofResultField(proof.ResultJSON, "impact_approval_hash")
		if req.ImpactApprovalID != "" && strings.TrimSpace(req.ImpactApprovalID) != impactID {
			writeError(w, http.StatusConflict, "crypto_approval_mismatch", "impact approval id does not match finalized approval")
			return
		}
		if req.ImpactHash != "" && strings.TrimSpace(req.ImpactHash) != impactHash {
			writeError(w, http.StatusConflict, "crypto_approval_hash_mismatch", "impact approval hash does not match finalized approval")
			return
		}
		if impactID == "" || impactHash == "" {
			writeError(w, http.StatusConflict, "crypto_impact_confirmation_required", "mainnet execution requires impact_confirmation approval")
			return
		}
		if impactID == toolID {
			writeError(w, http.StatusConflict, "crypto_approval_mismatch", "impact_confirmation and tool_invocation approvals must be distinct")
			return
		}
		if err := s.validateCryptoApprovalRecord(r.Context(), proof, impactID, impactHash, domain.ApprovalKindImpactConfirmation); err != nil {
			s.writeCryptoErr(w, fmt.Errorf("%w: %w", impactproof.ErrImpactConfirmationRequired, err))
			return
		}
	}
	jobID, err := s.deps.CryptoEngine.EnqueueCryptoProof(r.Context(), proof.ID, "execute", req.DryRun)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "crypto_proof_not_found", "crypto proof was not found")
			return
		}
		writeError(w, http.StatusConflict, "crypto_enqueue_failed", "crypto execution job could not be queued")
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_sweep_execute_enqueued", map[string]any{
		"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
		"plan_id": planID, "intent_hash": proof.IntentHash,
		"tool_approval_id": toolID, "job_id": jobID,
		"dry_run": req.DryRun, "mainnet": proof.Network == domain.NetworkMainnet,
	})
	transfers, _ := s.deps.Store.ListCryptoTransfersByProofRun(r.Context(), proof.ID)
	transferViews := make([]map[string]any, 0, len(transfers))
	for _, tr := range transfers {
		transferViews = append(transferViews, map[string]any{
			"id": tr.ID, "plan_id": tr.PlanID, "proof_run_id": tr.ProofRunID,
			"asset_kind": string(tr.AssetKind), "asset_id": s.cryptoRedactText(tr.AssetID),
			"amount_atomic": tr.AmountAtomic, "status": string(tr.Status),
			"tx_hash": s.cryptoRedactText(tr.TxHash), "confirmations": tr.Confirmations,
			"skip_reason": s.cryptoRedactText(tr.SkipReason),
		})
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"proof_id": proof.ID, "engagement_id": proof.EngagementID,
		"status": string(proof.Status), "action": "execute", "job_id": jobID,
		"dry_run": req.DryRun, "plan_id": planID,
		"intent_hash": proof.IntentHash, "plan_hash": proof.PlanHash,
		"transfers": transferViews,
	})
}

func (s *Server) verifyCryptoProof(w http.ResponseWriter, r *http.Request) {
	var empty struct{}
	if err := decodeOptionalJSON(w, r, &empty); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	if s.deps.CryptoEngine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto job enqueuer is not configured")
		return
	}
	if proof.Status != domain.ProofBroadcast && proof.Status != domain.ProofVerified {
		writeError(w, http.StatusConflict, "crypto_verify_status_invalid", "proof must be broadcast before verification")
		return
	}
	jobID, err := s.deps.CryptoEngine.EnqueueCryptoProof(r.Context(), proof.ID, "verify", false)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "crypto_proof_not_found", "crypto proof was not found")
			return
		}
		writeError(w, http.StatusConflict, "crypto_enqueue_failed", "crypto verify job could not be queued")
		return
	}
	s.appendCryptoAuditEvent(r, "crypto_proof_verify_enqueued", map[string]any{
		"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
		"job_id": jobID, "intent_hash": proof.IntentHash, "plan_hash": proof.PlanHash,
	})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"proof_id": proof.ID, "engagement_id": proof.EngagementID,
		"status": string(proof.Status), "job_id": jobID,
		"action": "verify", "verifier_status": s.cryptoRedactText(proof.VerifierStatus),
	})
}

type cryptoProofWaiverRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) waiveCryptoProof(w http.ResponseWriter, r *http.Request) {
	var req cryptoProofWaiverRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) < 10 {
		writeError(w, http.StatusBadRequest, "bad_request", "reason must be at least 10 characters")
		return
	}
	if len(reason) > cryptoMaxReasonBytes || containsCryptoControl(reason) {
		writeError(w, http.StatusBadRequest, "bad_request", "reason is invalid or too long")
		return
	}
	if s.v4Redactor().ContainsExactSecret(reason) {
		writeError(w, http.StatusBadRequest, platform.CodeOperatorSecretDetected, "operator secrets are never accepted in waivers")
		return
	}
	proof, ok := s.loadCryptoProof(w, r)
	if !ok {
		return
	}
	sanitized := s.cryptoRedactText(reason)
	now := s.v4Now()
	updated := *proof
	updated.Status = domain.ProofWaived
	updated.SkipReason = sanitized
	updated.UpdatedAt = now
	changed, err := s.deps.Store.UpdateCryptoProofRunIfStatus(r.Context(), updated,
		domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned,
		domain.ProofPreviewed, domain.ProofApprovalPending, domain.ProofBlocked,
		domain.ProofSkipped, domain.ProofFailed)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	if !changed {
		writeError(w, http.StatusConflict, "crypto_proof_not_waivable", "proof status cannot be waived")
		return
	}
	proof = &updated
	s.appendCryptoAuditEvent(r, "crypto_sweep_skipped", map[string]any{
		"proof_run_id": proof.ID, "engagement_id": proof.EngagementID,
		"chain": string(proof.Chain), "network": string(proof.Network),
		"reason": "owner_waived", "waiver_reason_sha256": cryptoReasonHash(sanitized),
		"status": string(proof.Status),
	})
	writeJSON(w, http.StatusOK, s.cryptoProofViewOf(proof))
}

// --- Capability registry ---

var cryptoCapabilityRegistryNames = []string{
	"rpc", "signer", "token_enum", "keystore_decrypt", "frida",
	"anvil", "hardhat", "solana_validator", "bitcoind",
	"verifier", "independent_rpc", "token2022", "wallet_dat_parser",
}

func (s *Server) listCryptoCapabilities(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.CryptoSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "crypto settings are not configured")
		return
	}
	engagementID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	chain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("chain")))
	if chain != "" && !domain.Chain(chain).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "chain is invalid")
		return
	}
	network := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("network")))
	if network != "" && !domain.Network(network).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "network is invalid")
		return
	}
	rows, err := s.deps.Store.ListCryptoCapabilities(r.Context(), engagementID, chain, network)
	if err != nil {
		writeV4Err(w, err, "capabilities not found")
		return
	}
	data := make([]map[string]any, 0, len(rows))
	skipped := make([]map[string]any, 0)
	for _, row := range rows {
		view := map[string]any{
			"id":            row.ID,
			"engagement_id": row.EngagementID,
			"chain":         string(row.Chain),
			"network":       string(row.Network),
			"capability":    s.cryptoRedactText(row.Capability),
			"status":        string(row.Status),
			"reason":        s.cryptoRedactText(row.Reason),
			"detail_json":   s.cryptoRedactJSONValue(row.DetailJSON),
			"checked_at":    row.CheckedAt,
		}
		data = append(data, view)
		if row.Status != domain.CapabilityAvailable {
			skipped = append(skipped, view)
		}
	}
	cfg, _, _, cerr := s.effectiveCryptoConfig(r.Context(), engagementID)
	mainnetEnabled := false
	if cerr == nil && cfg != nil {
		mainnetEnabled = cfg.MainnetEnabled
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id":   engagementID,
		"chain":           chain,
		"network":         network,
		"mainnet_enabled": mainnetEnabled,
		"data":            data,
		"capabilities":    data,
		"skipped":         skipped,
		"skips":           skipped,
		"registry":        append([]string(nil), cryptoCapabilityRegistryNames...),
	})
}

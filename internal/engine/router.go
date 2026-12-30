package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

// StoreRouter resolves a run/role route from the run's ModelRoutingJSON against
// provider profiles stored in SQLite, decrypting credentials with Sealer.
//
// ModelRoutingJSON is a strict JSON object mapping a role name (or "default")
// to {"provider_profile_id": "...", "model": "..."}. Missing routing or an
// unmatched role falls back to the first active provider profile; the model
// falls back to the profile default model.
type StoreRouter struct {
	Store  *store.Store
	Sealer *secrets.Sealer
}

type routeEntry struct {
	ProviderProfileID string `json:"provider_profile_id"`
	Model             string `json:"model"`
}

func parseModelRouting(raw string) (map[string]routeEntry, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return map[string]routeEntry{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var entries map[string]routeEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode model routing: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("decode model routing: unexpected trailing JSON")
		}
		return nil, fmt.Errorf("decode model routing: unexpected trailing data: %w", err)
	}
	if entries == nil {
		entries = map[string]routeEntry{}
	}
	return entries, nil
}

func lookupRouteEntry(entries map[string]routeEntry, role string) (routeEntry, bool) {
	if e, ok := entries[strings.TrimSpace(role)]; ok && (strings.TrimSpace(e.ProviderProfileID) != "" || strings.TrimSpace(e.Model) != "") {
		return e, true
	}
	if e, ok := entries["default"]; ok && (strings.TrimSpace(e.ProviderProfileID) != "" || strings.TrimSpace(e.Model) != "") {
		return e, true
	}
	return routeEntry{}, false
}

// Route implements Router.
func (r *StoreRouter) Route(ctx context.Context, run domain.Run, role string) (RouteResult, error) {
	var res RouteResult
	if r == nil || r.Store == nil {
		return res, errors.New("engine: router store is not configured")
	}
	entries, err := parseModelRouting(run.ModelRoutingJSON)
	if err != nil {
		return res, fmt.Errorf("engine: run %s: %w", run.ID, err)
	}
	entry, hasEntry := lookupRouteEntry(entries, role)

	var profile *domain.ProviderProfile
	if hasEntry && strings.TrimSpace(entry.ProviderProfileID) != "" {
		id := strings.TrimSpace(entry.ProviderProfileID)
		p, err := r.Store.GetProviderProfile(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return res, fmt.Errorf("engine: provider profile %q for role %q not found", id, role)
		}
		if err != nil {
			return res, fmt.Errorf("engine: load provider profile %q: %w", id, err)
		}
		if !strings.EqualFold(strings.TrimSpace(p.Status), "active") {
			return res, fmt.Errorf("engine: provider profile %q for role %q is not active", id, role)
		}
		profile = p
	} else {
		profiles, err := r.Store.ListProviderProfiles(ctx)
		if err != nil {
			return res, fmt.Errorf("engine: list provider profiles: %w", err)
		}
		for i := range profiles {
			if strings.EqualFold(strings.TrimSpace(profiles[i].Status), "active") {
				p := profiles[i]
				profile = &p
				break
			}
		}
		if profile == nil {
			return res, errors.New("engine: no active provider profile is configured")
		}
	}

	model := strings.TrimSpace(profile.DefaultModel)
	if hasEntry && strings.TrimSpace(entry.Model) != "" {
		model = strings.TrimSpace(entry.Model)
	}
	if model == "" {
		return res, fmt.Errorf("engine: provider profile %q has no model configured for role %q", profile.ID, role)
	}

	creds, err := r.decryptCredentials(*profile)
	if err != nil {
		return res, err
	}
	res.Profile = *profile
	res.Creds = creds
	res.Model = model
	return res, nil
}

// FallbackRoutes returns the active provider profiles usable as failover
// targets for role, in store order, excluding excludeProfileID (the one that
// just failed). Each fallback uses that profile's default model, since model
// routing is keyed per profile and a generic fallback to a different provider
// cannot assume the primary's model exists there. Profiles with no default
// model or undecryptable credentials are skipped. An empty slice (one provider
// configured, or none left) means no failover is possible.
func (r *StoreRouter) FallbackRoutes(ctx context.Context, run domain.Run, role, excludeProfileID string) ([]RouteResult, error) {
	if r == nil || r.Store == nil {
		return nil, errors.New("engine: router store is not configured")
	}
	profiles, err := r.Store.ListProviderProfiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("engine: list provider profiles: %w", err)
	}
	exclude := strings.TrimSpace(excludeProfileID)
	var out []RouteResult
	for i := range profiles {
		p := profiles[i]
		if p.ID == exclude {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(p.Status), "active") {
			continue
		}
		model := strings.TrimSpace(p.DefaultModel)
		if model == "" {
			continue
		}
		creds, err := r.decryptCredentials(p)
		if err != nil {
			continue // a broken profile must not block the others
		}
		out = append(out, RouteResult{Profile: p, Creds: creds, Model: model})
	}
	return out, nil
}

func (r *StoreRouter) decryptCredentials(profile domain.ProviderProfile) (providers.Credentials, error) {
	var creds providers.Credentials
	if len(profile.APIKeyEncrypted) > 0 {
		if r.Sealer == nil {
			return creds, fmt.Errorf("engine: sealer is not configured to decrypt provider profile %q", profile.ID)
		}
		b, err := r.Sealer.Open(profile.APIKeyEncrypted)
		if err != nil {
			return creds, fmt.Errorf("engine: decrypt provider profile %q credentials: %w", profile.ID, err)
		}
		creds.APIKey = string(b)
	}
	if len(profile.ExtraHeadersEncrypted) > 0 {
		if r.Sealer == nil {
			return creds, fmt.Errorf("engine: sealer is not configured to decrypt provider profile %q", profile.ID)
		}
		b, err := r.Sealer.Open(profile.ExtraHeadersEncrypted)
		if err != nil {
			return creds, fmt.Errorf("engine: decrypt provider profile %q extra headers: %w", profile.ID, err)
		}
		if len(strings.TrimSpace(string(b))) > 0 {
			var headers map[string]string
			if err := json.Unmarshal(b, &headers); err != nil {
				return creds, fmt.Errorf("engine: provider profile %q extra headers are not a valid string map", profile.ID)
			}
			creds.ExtraHeaders = headers
		}
	}
	return creds, nil
}

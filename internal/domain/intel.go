package domain

import "time"

type IntelProviderKind string

const (
	IntelProviderNVD          IntelProviderKind = "nvd"
	IntelProviderOSV          IntelProviderKind = "osv"
	IntelProviderGitHub       IntelProviderKind = "github"
	IntelProviderKEV          IntelProviderKind = "kev"
	IntelProviderEPSS         IntelProviderKind = "epss"
	IntelProviderExploitDB    IntelProviderKind = "exploitdb"
	IntelProviderSearchBrave  IntelProviderKind = "search:brave"
	IntelProviderSearchTavily IntelProviderKind = "search:tavily"
	IntelProviderSearchSerper IntelProviderKind = "search:serper"
	IntelProviderSearchSearx  IntelProviderKind = "search:searxng"

	// M8 OSINT passive recon providers (no migration; intel_providers.kind is
	// free-form TEXT and these kinds share the existing encrypted key/cache/
	// quota tables).
	IntelProviderCRTSh          IntelProviderKind = "crtsh"
	IntelProviderURLScan        IntelProviderKind = "urlscan"
	IntelProviderShodan         IntelProviderKind = "shodan"
	IntelProviderCensys         IntelProviderKind = "censys"
	IntelProviderSecurityTrails IntelProviderKind = "securitytrails"
)

// IsOSINTProviderKind reports whether kind is one of the M8 OSINT passive
// recon provider kinds.
func (k IntelProviderKind) IsOSINT() bool {
	switch k {
	case IntelProviderCRTSh, IntelProviderURLScan, IntelProviderShodan,
		IntelProviderCensys, IntelProviderSecurityTrails:
		return true
	}
	return false
}

func (k IntelProviderKind) Valid() bool {
	switch k {
	case IntelProviderNVD, IntelProviderOSV, IntelProviderGitHub, IntelProviderKEV,
		IntelProviderEPSS, IntelProviderExploitDB, IntelProviderSearchBrave,
		IntelProviderSearchTavily, IntelProviderSearchSerper, IntelProviderSearchSearx,
		IntelProviderCRTSh, IntelProviderURLScan, IntelProviderShodan,
		IntelProviderCensys, IntelProviderSecurityTrails:
		return true
	}
	return false
}

type IntelSettings struct {
	EnabledSourcesJSON    string    `json:"enabled_sources_json"`
	CacheTTLSec           int       `json:"cache_ttl_sec"`
	FreshSinceDays        int       `json:"fresh_since_days"`
	AutoWebResearch       bool      `json:"auto_web_research"`
	WatchIntervalHours    int       `json:"watch_interval_hours"`
	ResearchAllowlistJSON string    `json:"research_allowlist_json"`
	DefaultQuotaPerMinute int       `json:"default_quota_per_minute"`
	UpdatedAt             time.Time `json:"updated_at"`
}

type IntelProvider struct {
	ID              string
	Kind            IntelProviderKind
	BaseURL         string
	APIKeyEncrypted []byte
	Enabled         bool
	ConfigJSON      string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// MaskedIntelProvider is the safe view of an intel provider: the encrypted
// API key never leaves the store layer in this shape, only whether one is set.
type MaskedIntelProvider struct {
	ID           string            `json:"id"`
	Kind         IntelProviderKind `json:"kind"`
	BaseURL      string            `json:"base_url"`
	APIKeySet    bool              `json:"api_key_set"`
	APIKeyMasked string            `json:"api_key_masked"`
	Enabled      bool              `json:"enabled"`
	ConfigJSON   string            `json:"config_json"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

func MaskIntelProvider(p IntelProvider) MaskedIntelProvider {
	m := MaskedIntelProvider{
		ID:         p.ID,
		Kind:       p.Kind,
		BaseURL:    p.BaseURL,
		APIKeySet:  len(p.APIKeyEncrypted) > 0,
		Enabled:    p.Enabled,
		ConfigJSON: p.ConfigJSON,
		UpdatedAt:  p.UpdatedAt,
	}
	if m.APIKeySet {
		m.APIKeyMasked = "****"
	}
	return m
}

type IntelCacheEntry struct {
	Source      string
	CacheKey    string
	PayloadJSON string
	FetchedAt   time.Time
	ExpiresAt   time.Time
}

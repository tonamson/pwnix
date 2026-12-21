package emulation

import (
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/cloudtools"
)

// StratusPinnedVersion is the Stratus Red Team release baked into the
// pwnix-cloud-tools:local image (kept in sync with sandbox.CloudToolVersions).
const StratusPinnedVersion = "2.39.0"

// StratusTechnique is one curated Stratus Red Team technique entry re-exported
// from the single M7 cloudtools catalog (no duplicate technique allowlist).
type StratusTechnique struct {
	ID       string
	Provider string
	Argv     []string
}

// StratusCatalog is a thin read-only view over the single cloudtools curated
// Stratus catalog. It is registered once in the phase3 emulation catalog
// registry.
type StratusCatalog struct{}

// Stratus is the default registered Stratus catalog.
var Stratus = &StratusCatalog{}

// DefaultStratusCatalog returns the single curated Stratus catalog.
func DefaultStratusCatalog() *StratusCatalog { return Stratus }

// NewStratusCatalog returns the single curated Stratus catalog.
func NewStratusCatalog() *StratusCatalog { return Stratus }

// TechniqueIDs returns the curated Stratus technique IDs sorted.
func (c *StratusCatalog) TechniqueIDs() []string {
	ids := append([]string(nil), cloudtools.StratusTechniqueIDs()...)
	sort.Strings(ids)
	return ids
}

// Techniques returns defensive copies of every curated Stratus technique.
func (c *StratusCatalog) Techniques() []StratusTechnique {
	ids := c.TechniqueIDs()
	out := make([]StratusTechnique, 0, len(ids))
	for _, id := range ids {
		if tech, ok := c.Lookup(id); ok {
			out = append(out, tech)
		}
	}
	return out
}

// Lookup resolves one curated Stratus technique by ID.
func (c *StratusCatalog) Lookup(id string) (StratusTechnique, bool) {
	tech, ok := cloudtools.LookupStratusTechnique(strings.TrimSpace(id))
	if !ok {
		return StratusTechnique{}, false
	}
	return StratusTechnique{
		ID:       tech.ID,
		Provider: tech.Provider,
		Argv:     append([]string(nil), tech.Argv...),
	}, true
}

// ProviderFor returns the provider (aws/azure/gcp) for a curated technique.
func (c *StratusCatalog) ProviderFor(id string) (string, bool) {
	return cloudtools.StratusProviderForTechnique(id)
}

// ValidateProvider enforces the curated technique/provider pairing.
func (c *StratusCatalog) ValidateProvider(id, provider string) error {
	if err := cloudtools.ValidateStratusTechniqueProvider(id, provider); err != nil {
		return fmt.Errorf("emulation: %w", err)
	}
	return nil
}

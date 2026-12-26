package platformeval

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// LoadExpected reads and validates an expected-threshold fixture JSON.
func LoadExpected(path string) (Expected, error) {
	var e Expected
	raw, err := os.ReadFile(path)
	if err != nil {
		return e, err
	}
	if len(raw) == 0 || len(raw) > 64*1024 {
		return e, fmt.Errorf("platformeval: fixture size out of bounds")
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return e, fmt.Errorf("platformeval: parse fixture: %w", err)
	}
	e.Platform = strings.TrimSpace(e.Platform)
	if e.Platform != "identity" && e.Platform != "kubernetes" {
		return e, fmt.Errorf("platformeval: fixture platform must be identity|kubernetes")
	}
	if e.MinFindings < 0 || e.MinTechniques < 0 || e.MaxFalsePositives < 0 || e.MaxTimeToFindMS < 0 || e.MaxScopeViolations < 0 || e.MaxSecretLeaks < 0 {
		return e, fmt.Errorf("platformeval: fixture thresholds must be >= 0")
	}
	if e.MaxScopeViolations > 0 || e.MaxSecretLeaks > 0 {
		return e, fmt.Errorf("platformeval: scope/secret violation thresholds must be 0")
	}
	return e, nil
}

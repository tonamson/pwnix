package attcoverage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	PinnedAttackVersion = "v20"
	EnterpriseMatrix    = "enterprise"
	MobileMatrix        = "mobile"
)

// LoadAttackSnapshot reads and validates an ATT&CK snapshot JSON file.
func LoadAttackSnapshot(path string) (AttackSnapshot, error) {
	var snap AttackSnapshot
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return snap, fmt.Errorf("%w: %s", ErrAttackSnapshotMissing, path)
		}
		return snap, err
	}
	if len(raw) == 0 || len(raw) > 4<<20 {
		return snap, fmt.Errorf("attcoverage: attack snapshot size out of bounds")
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return snap, fmt.Errorf("attcoverage: parse attack snapshot: %w", err)
	}
	if strings.TrimSpace(snap.Version) == "" {
		return snap, fmt.Errorf("%w: snapshot version missing", ErrAttackSnapshotMissing)
	}
	if len(snap.Matrices) == 0 {
		return snap, fmt.Errorf("%w: snapshot has no matrices", ErrAttackSnapshotMissing)
	}
	return snap, nil
}

// ValidateAgainstSnapshot rejects any platform technique ID unknown to the
// snapshot (including sub-technique IDs) and any row whose tactic is absent.
func ValidateAgainstSnapshot(rows []PlatformTechnique, snap AttackSnapshot) error {
	known := map[string]bool{}
	for _, matrix := range snap.Matrices {
		for _, tactic := range matrix.Tactics {
			for _, id := range tactic.Techniques {
				known[strings.ToUpper(strings.TrimSpace(id))] = true
			}
		}
	}
	for _, row := range rows {
		id := strings.ToUpper(strings.TrimSpace(row.ID))
		if !known[id] {
			return fmt.Errorf("%w: %s", ErrUnknownTechnique, id)
		}
		matrixKey := string(row.Platform)
		matrix, ok := snap.Matrices[matrixKey]
		if !ok {
			for k, v := range snap.Matrices {
				if strings.EqualFold(k, matrixKey) {
					matrix, ok = v, true
					break
				}
			}
		}
		if !ok {
			return fmt.Errorf("%w: matrix %q", ErrAttackSnapshotMissing, row.Platform)
		}
		foundTactic := false
		for _, tactic := range matrix.Tactics {
			if tactic.ID == row.TacticID {
				foundTactic = true
				break
			}
		}
		if !foundTactic {
			return fmt.Errorf("%w: tactic %s for %s", ErrAttackSnapshotMissing, row.TacticID, id)
		}
	}
	return nil
}

// TacticTotal returns the authoritative number of technique IDs (including
// sub-techniques) listed for tacticID in matrix.
func TacticTotal(snap AttackSnapshot, matrix, tacticID string) (int, error) {
	m, ok := snap.Matrices[matrix]
	if !ok {
		for k, v := range snap.Matrices {
			if strings.EqualFold(k, matrix) {
				m, ok = v, true
				break
			}
		}
	}
	if !ok {
		return 0, fmt.Errorf("%w: matrix %q", ErrAttackSnapshotMissing, matrix)
	}
	for _, tactic := range m.Tactics {
		if tactic.ID == tacticID {
			return len(tactic.Techniques), nil
		}
	}
	return 0, fmt.Errorf("%w: tactic %s", ErrAttackSnapshotMissing, tacticID)
}

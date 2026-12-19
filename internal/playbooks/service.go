package playbooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

// Sentinels returned by the playbook service and mapped from store misses.
var (
	ErrPlaybookNotFound = errors.New("playbook not found")
	ErrPlaybookDisabled = errors.New("playbook disabled")
	// ErrInvalidRunParams marks caller-supplied parameter/compile failures so
	// transports can return 400 instead of a generic conflict.
	ErrInvalidRunParams = errors.New("playbooks: invalid run params")
)

// Service owns the embedded catalog sync and run preparation over the store.
type Service struct {
	Store *store.Store
	Now   func() time.Time
}

// NewService builds a playbook service. A nil clock falls back to time.Now.
func NewService(st *store.Store, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{Store: st, Now: now}
}

// SyncResult reports idempotent catalog sync counts.
type SyncResult struct {
	Created   int
	Updated   int
	Unchanged int
}

func (s *Service) now() time.Time {
	if s == nil || s.Now == nil {
		return time.Now().UTC()
	}
	return s.Now().UTC()
}

// SyncCatalog inserts or updates every embedded catalog row. Existing
// operator enabled toggles and verified trust are preserved; new rows are
// enabled with derived trust. Content hashes cover the canonical spec JSON.
func (s *Service) SyncCatalog(ctx context.Context) (SyncResult, error) {
	var result SyncResult
	if s == nil || s.Store == nil {
		return result, errors.New("playbooks: store is nil")
	}
	specs, err := LoadCatalog()
	if err != nil {
		return result, err
	}
	now := s.now()
	for _, spec := range specs {
		specJSON, err := MarshalSpec(spec)
		if err != nil {
			return result, fmt.Errorf("marshal playbook %s v%s: %w", spec.Name, spec.Version, err)
		}
		sum := sha256.Sum256(specJSON)
		hash := hex.EncodeToString(sum[:])
		provenance, err := json.Marshal(struct {
			Source        string `json:"source"`
			SourceVersion string `json:"source_version"`
		}{Source: CatalogSource, SourceVersion: spec.Version})
		if err != nil {
			return result, err
		}
		existing, err := s.Store.GetPlaybookByNameVersion(ctx, spec.Name, spec.Version)
		switch {
		case errors.Is(err, store.ErrNotFound):
			row := domain.Playbook{
				ID:             uuid.NewString(),
				Name:           spec.Name,
				Version:        spec.Version,
				Profile:        domain.PlaybookProfile(spec.Profile),
				Description:    spec.Description,
				SpecJSON:       string(specJSON),
				License:        spec.License,
				LicenseNote:    spec.LicenseNote,
				Trust:          domain.PlaybookTrustDerived,
				ProvenanceJSON: string(provenance),
				ContentHash:    hash,
				Enabled:        true,
				CreatedAt:      now,
				UpdatedAt:      now,
			}
			if _, err := s.Store.UpsertPlaybook(ctx, row); err != nil {
				return result, fmt.Errorf("insert playbook %s v%s: %w", spec.Name, spec.Version, err)
			}
			result.Created++
		case err != nil:
			return result, err
		default:
			updated := *existing
			updated.Description = spec.Description
			updated.SpecJSON = string(specJSON)
			updated.License = spec.License
			updated.LicenseNote = spec.LicenseNote
			updated.ProvenanceJSON = string(provenance)
			updated.ContentHash = hash
			updated.UpdatedAt = now
			// Preserve operator enablement. Verified trust survives only while
			// the content hash is unchanged; changed content must be re-verified.
			updated.Enabled = existing.Enabled
			if existing.ContentHash == hash {
				updated.Trust = existing.Trust
			} else {
				updated.Trust = domain.PlaybookTrustDerived
			}
			if existing.ContentHash == hash &&
				existing.Description == spec.Description &&
				existing.License == spec.License &&
				existing.LicenseNote == spec.LicenseNote &&
				existing.ProvenanceJSON == string(provenance) {
				result.Unchanged++
				continue
			}
			if _, err := s.Store.UpsertPlaybook(ctx, updated); err != nil {
				return result, fmt.Errorf("update playbook %s v%s: %w", spec.Name, spec.Version, err)
			}
			result.Updated++
		}
	}
	return result, nil
}

// GetEnabled resolves one playbook by name and optional version. With an empty
// version the highest enabled version is selected deterministically.
func (s *Service) GetEnabled(ctx context.Context, name, version string) (domain.Playbook, error) {
	if s == nil || s.Store == nil {
		return domain.Playbook{}, errors.New("playbooks: store is nil")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return domain.Playbook{}, fmt.Errorf("%w: empty name", ErrPlaybookNotFound)
	}
	if version != "" {
		p, err := s.Store.GetPlaybookByNameVersion(ctx, name, version)
		if errors.Is(err, store.ErrNotFound) {
			return domain.Playbook{}, fmt.Errorf("%w: %s v%s", ErrPlaybookNotFound, name, version)
		}
		if err != nil {
			return domain.Playbook{}, err
		}
		if !p.Enabled {
			return domain.Playbook{}, fmt.Errorf("%w: %s v%s", ErrPlaybookDisabled, name, version)
		}
		return *p, nil
	}
	rows, err := s.Store.ListPlaybooks(ctx, "", nil)
	if err != nil {
		return domain.Playbook{}, err
	}
	var candidates []domain.Playbook
	for _, p := range rows {
		if p.Name == name {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return domain.Playbook{}, fmt.Errorf("%w: %s", ErrPlaybookNotFound, name)
	}
	enabled := make([]domain.Playbook, 0, len(candidates))
	for _, p := range candidates {
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}
	if len(enabled) == 0 {
		return domain.Playbook{}, fmt.Errorf("%w: %s", ErrPlaybookDisabled, name)
	}
	sort.SliceStable(enabled, func(i, j int) bool {
		if c := compareVersions(enabled[i].Version, enabled[j].Version); c != 0 {
			return c > 0
		}
		if !enabled[i].UpdatedAt.Equal(enabled[j].UpdatedAt) {
			return enabled[i].UpdatedAt.After(enabled[j].UpdatedAt)
		}
		return enabled[i].ID < enabled[j].ID
	})
	return enabled[0], nil
}

// List lists playbooks with optional profile and enabled filters.
func (s *Service) List(ctx context.Context, profile string, enabled *bool) ([]domain.Playbook, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("playbooks: store is nil")
	}
	if profile != "" && !validProfiles[profile] {
		return nil, fmt.Errorf("invalid playbook profile %q", profile)
	}
	return s.Store.ListPlaybooks(ctx, profile, enabled)
}

// Get resolves one playbook by row ID.
func (s *Service) Get(ctx context.Context, id string) (domain.Playbook, error) {
	if s == nil || s.Store == nil {
		return domain.Playbook{}, errors.New("playbooks: store is nil")
	}
	p, err := s.Store.GetPlaybook(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Playbook{}, fmt.Errorf("%w: %s", ErrPlaybookNotFound, id)
	}
	if err != nil {
		return domain.Playbook{}, err
	}
	return *p, nil
}

// SetEnabled toggles operator enablement and persists across catalog syncs.
func (s *Service) SetEnabled(ctx context.Context, id string, enabled bool) error {
	if s == nil || s.Store == nil {
		return errors.New("playbooks: store is nil")
	}
	err := s.Store.SetPlaybookEnabled(ctx, id, enabled)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%w: %s", ErrPlaybookNotFound, id)
	}
	return err
}

// PreparedRun is a compiled playbook ready for engine run creation.
type PreparedRun struct {
	Playbook         domain.Playbook
	Plan             agents.PlanResult
	TechniqueContext []map[string]string
}

// PrepareRun resolves the enabled playbook version (highest when version is
// empty), parses strict params and compiles the deterministic plan.
func (s *Service) PrepareRun(ctx context.Context, name, version, paramsJSON string) (PreparedRun, error) {
	p, err := s.GetEnabled(ctx, name, version)
	if err != nil {
		return PreparedRun{}, err
	}
	spec, err := ParseSpec([]byte(p.SpecJSON))
	if err != nil {
		return PreparedRun{}, fmt.Errorf("stored playbook %s v%s is invalid: %w", p.Name, p.Version, err)
	}
	params, err := parseParamsJSON(paramsJSON)
	if err != nil {
		return PreparedRun{}, fmt.Errorf("%w: %v", ErrInvalidRunParams, err)
	}
	compiled, err := CompileWithContext(spec, params, p.ID)
	if err != nil {
		return PreparedRun{}, fmt.Errorf("%w: %v", ErrInvalidRunParams, err)
	}
	return PreparedRun{Playbook: p, Plan: compiled.Plan, TechniqueContext: compiled.TechniqueContext}, nil
}

// MarkRunStatus updates one playbook run's lifecycle. started_at is set on the
// first running/terminal transition and ended_at on terminal states. Terminal
// states are immutable except for idempotent repeats.
func (s *Service) MarkRunStatus(ctx context.Context, playbookRunID, runID, status, errMsg string) error {
	if s == nil || s.Store == nil {
		return errors.New("playbooks: store is nil")
	}
	next := domain.PlaybookRunStatus(strings.TrimSpace(status))
	if !next.Valid() {
		return fmt.Errorf("unknown playbook run status %q", status)
	}
	errMsg = truncate(errMsg, 4096)
	current, err := s.Store.GetPlaybookRun(ctx, playbookRunID)
	if err != nil {
		return err
	}
	if runID != "" && current.RunID != "" && current.RunID != runID {
		return fmt.Errorf("%w: playbook run %s belongs to run %s, not %s", store.ErrConflict, playbookRunID, current.RunID, runID)
	}
	if current.Status.Terminal() {
		if current.Status == next && current.Error == errMsg {
			return nil
		}
		return fmt.Errorf("%w: playbook run %s is already %s and terminal states are immutable", store.ErrConflict, playbookRunID, current.Status)
	}
	if current.Status == next {
		if current.Error == errMsg {
			return nil
		}
	} else if !validRunTransition(current.Status, next) {
		return fmt.Errorf("%w: playbook run %s cannot transition %s -> %s", store.ErrConflict, playbookRunID, current.Status, next)
	}
	now := s.now()
	started := current.StartedAt
	if started.IsZero() && (next == domain.PlaybookRunRunning || next.Terminal()) {
		started = now
	}
	ended := current.EndedAt
	if next.Terminal() {
		ended = now
	}
	return s.Store.UpdatePlaybookRunStatus(ctx, playbookRunID, string(next), errMsg, started, ended)
}

// OnRunTerminal finalizes every non-terminal playbook run attached to runID
// using the engine run outcome. It is idempotent and safe to call repeatedly.
func (s *Service) OnRunTerminal(ctx context.Context, runID string) error {
	if s == nil || s.Store == nil {
		return errors.New("playbooks: store is nil")
	}
	run, err := s.Store.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	var target domain.PlaybookRunStatus
	switch run.Status {
	case domain.RunCompleted:
		target = domain.PlaybookRunCompleted
	case domain.RunFailed:
		target = domain.PlaybookRunFailed
	case domain.RunStopped:
		target = domain.PlaybookRunStopped
	default:
		return fmt.Errorf("run %s is not terminal (status %s)", runID, run.Status)
	}
	runs, err := s.Store.ListPlaybookRunsByRun(ctx, runID)
	if err != nil {
		return err
	}
	now := s.now()
	errMsg := ""
	if target == domain.PlaybookRunFailed {
		errMsg = truncate(run.Error, 4096)
	}
	for _, pr := range runs {
		if pr.Status.Terminal() {
			continue
		}
		started := pr.StartedAt
		if started.IsZero() {
			started = now
		}
		if err := s.Store.UpdatePlaybookRunStatus(ctx, pr.ID, string(target), errMsg, started, now); err != nil {
			return err
		}
	}
	return nil
}

func validRunTransition(from, to domain.PlaybookRunStatus) bool {
	switch from {
	case domain.PlaybookRunPending:
		return to == domain.PlaybookRunRunning || to == domain.PlaybookRunCompleted ||
			to == domain.PlaybookRunFailed || to == domain.PlaybookRunStopped
	case domain.PlaybookRunRunning:
		return to == domain.PlaybookRunCompleted || to == domain.PlaybookRunFailed || to == domain.PlaybookRunStopped
	default:
		return false
	}
}

func parseParamsJSON(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]string{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	var params map[string]string
	if err := dec.Decode(&params); err != nil {
		return nil, fmt.Errorf("invalid playbook params JSON: %w", err)
	}
	if params == nil {
		return nil, errors.New("invalid playbook params JSON: expected an object of string values")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("invalid playbook params JSON: trailing data")
		}
		return nil, fmt.Errorf("invalid playbook params JSON: %w", err)
	}
	return params, nil
}

// compareVersions compares dotted numeric/lexical versions. Numeric segments
// compare numerically so "10" sorts above "9"; the result is deterministic.
func compareVersions(a, b string) int {
	as := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	bs := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aerr := strconv.Atoi(as[i])
		bn, berr := strconv.Atoi(bs[i])
		if aerr == nil && berr == nil {
			if an != bn {
				if an > bn {
					return 1
				}
				return -1
			}
			continue
		}
		if as[i] != bs[i] {
			if as[i] > bs[i] {
				return 1
			}
			return -1
		}
	}
	switch {
	case len(as) > len(bs):
		return 1
	case len(as) < len(bs):
		return -1
	}
	return strings.Compare(a, b)
}

func truncate(v string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(v) <= max {
		return v
	}
	b := []byte(v[:max])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

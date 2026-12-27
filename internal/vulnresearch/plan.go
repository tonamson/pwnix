package vulnresearch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"pwnix/internal/domain"
)

var (
	ErrInvalidRequest     = errors.New("vulnresearch: invalid request")
	ErrBudgetExceeded     = errors.New("vulnresearch: budget exceeded")
	ErrSandboxUnavailable = errors.New("vulnresearch: sandbox is unavailable")
	ErrRunStopped         = errors.New("vulnresearch: run stopped")
	ErrInvalidState       = errors.New("vulnresearch: invalid state")
	ErrUnsupportedEngine  = errors.New("vulnresearch: unsupported engine or language")
	ErrMinimizeFailed     = errors.New("vulnresearch: crash minimization failed")
	ErrValidationFailed   = errors.New("vulnresearch: validation failed")
)

// Request starts one L5 autonomous vulnerability research run for an
// authorized engagement target and bounded source snapshot.
type Request struct {
	RunID        string            `json:"run_id,omitempty"`
	EngagementID string            `json:"engagement_id"`
	CampaignID   string            `json:"campaign_id,omitempty"`
	TargetID     string            `json:"target_id"`
	Goal         string            `json:"goal"`
	Engine       domain.FuzzEngine `json:"engine"`
	Language     string            `json:"language"`
	Entrypoint   string            `json:"entrypoint"`
	SourceFiles  []SourceFile      `json:"source_files"`
	Budget       Budget            `json:"budget"`
}

func (r *Request) Normalize() {
	r.RunID = strings.TrimSpace(r.RunID)
	r.EngagementID = strings.TrimSpace(r.EngagementID)
	r.CampaignID = strings.TrimSpace(r.CampaignID)
	r.TargetID = strings.TrimSpace(r.TargetID)
	r.Goal = strings.TrimSpace(r.Goal)
	r.Engine = domain.FuzzEngine(strings.ToLower(strings.TrimSpace(string(r.Engine))))
	r.Language = normalizeLanguage(r.Language)
	r.Entrypoint = strings.TrimSpace(r.Entrypoint)
	r.Budget = r.Budget.Normalize()
}

func normalizeLanguage(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "c":
		return "c"
	case "c++", "cpp", "cxx":
		return "cpp"
	case "go", "golang":
		return "go"
	case "java":
		return "java"
	case "py", "python", "python3":
		return "python"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func (r Request) Validate() error {
	if (r.RunID != "" && !validID(r.RunID)) || !validID(r.EngagementID) || (r.CampaignID != "" && !validID(r.CampaignID)) {
		return fmt.Errorf("%w: run/engagement/campaign id is invalid", ErrInvalidRequest)
	}
	if !validID(r.TargetID) {
		return fmt.Errorf("%w: target_id is invalid", ErrInvalidRequest)
	}
	if r.Goal == "" || len(r.Goal) > 2000 || strings.ContainsRune(r.Goal, 0) {
		return fmt.Errorf("%w: goal must be 1..2000 bytes without NUL", ErrInvalidRequest)
	}
	if !r.Engine.Valid() {
		return fmt.Errorf("%w: engine %q", ErrUnsupportedEngine, r.Engine)
	}
	if err := validateEngineLanguage(r.Engine, r.Language); err != nil {
		return err
	}
	if !entrypointRE.MatchString(r.Entrypoint) {
		return fmt.Errorf("%w: entrypoint is invalid", ErrInvalidRequest)
	}
	if err := r.Budget.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if err := validateSourceFiles(r.SourceFiles); err != nil {
		return err
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validateSourceFiles(files []SourceFile) error {
	if len(files) == 0 || len(files) > MaxSourceFiles {
		return fmt.Errorf("%w: source_files must contain 1..%d files", ErrInvalidRequest, MaxSourceFiles)
	}
	seen := map[string]bool{}
	total := 0
	for i := range files {
		p := strings.TrimSpace(files[i].Path)
		if err := domain.ValidateSourcePath(p); err != nil {
			return fmt.Errorf("%w: source file path: %v", ErrInvalidRequest, err)
		}
		if seen[p] {
			return fmt.Errorf("%w: duplicate source path %q", ErrInvalidRequest, p)
		}
		seen[p] = true
		if len(files[i].Content) == 0 || len(files[i].Content) > MaxSourceFileBytes {
			return fmt.Errorf("%w: source file %q is empty or exceeds %d bytes", ErrInvalidRequest, p, MaxSourceFileBytes)
		}
		if !utf8.ValidString(files[i].Content) || strings.IndexByte(files[i].Content, 0) >= 0 {
			return fmt.Errorf("%w: source file %q must be valid UTF-8 text without NUL", ErrInvalidRequest, p)
		}
		total += len(files[i].Content)
		if total > MaxSourceTotal {
			return fmt.Errorf("%w: source snapshot exceeds %d bytes", ErrInvalidRequest, MaxSourceTotal)
		}
		lang := normalizeLanguage(files[i].Language)
		if files[i].Language != "" && lang == "" {
			return fmt.Errorf("%w: source file %q language is invalid", ErrInvalidRequest, p)
		}
	}
	return nil
}

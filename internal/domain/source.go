package domain

import (
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// V2 U5 source asset/index domain types (migration 00029_v2_u5_research).
// SourceFile.Content is bounded sanitized input used only to populate
// source_fts; source findings are metadata-only.

// MaxSourceContentBytes caps sanitized source text indexed into FTS (512 KiB).
const MaxSourceContentBytes = 512 << 10

// MaxSourceLineRunes caps each indexed source line (400 runes) so FTS snippets
// stay bounded and deterministic.
const MaxSourceLineRunes = 400

type SourceAssetKind string

const (
	SourceKindRepo    SourceAssetKind = "repo"
	SourceKindArchive SourceAssetKind = "archive"
)

func (k SourceAssetKind) Valid() bool {
	switch k {
	case SourceKindRepo, SourceKindArchive:
		return true
	}
	return false
}

type SourceAssetStatus string

const (
	SourceStatusUploaded    SourceAssetStatus = "uploaded"
	SourceStatusIndexed     SourceAssetStatus = "indexed"
	SourceStatusBuildOK     SourceAssetStatus = "build_ok"
	SourceStatusBuildFailed SourceAssetStatus = "build_failed"
)

func (s SourceAssetStatus) Valid() bool {
	switch s {
	case SourceStatusUploaded, SourceStatusIndexed, SourceStatusBuildOK, SourceStatusBuildFailed:
		return true
	}
	return false
}

type SourceFindingStatus string

const (
	SourceFindingStatusNew              SourceFindingStatus = "new"
	SourceFindingStatusTriaged          SourceFindingStatus = "triaged"
	SourceFindingStatusDuplicate        SourceFindingStatus = "duplicate"
	SourceFindingStatusConvertedFinding SourceFindingStatus = "converted_finding"
	SourceFindingStatusRejected         SourceFindingStatus = "rejected"
)

func (s SourceFindingStatus) Valid() bool {
	switch s {
	case SourceFindingStatusNew, SourceFindingStatusTriaged, SourceFindingStatusDuplicate,
		SourceFindingStatusConvertedFinding, SourceFindingStatusRejected:
		return true
	}
	return false
}

var sourceFindingTransitions = map[SourceFindingStatus][]SourceFindingStatus{
	SourceFindingStatusNew: {
		SourceFindingStatusTriaged, SourceFindingStatusDuplicate,
		SourceFindingStatusConvertedFinding, SourceFindingStatusRejected,
	},
	SourceFindingStatusTriaged: {
		SourceFindingStatusDuplicate, SourceFindingStatusConvertedFinding, SourceFindingStatusRejected,
	},
	SourceFindingStatusDuplicate:        {},
	SourceFindingStatusConvertedFinding: {},
	SourceFindingStatusRejected:         {},
}

// CanTransitionTo reports whether next is a legal source-finding status change;
// remaining in the same status is idempotent.
func (s SourceFindingStatus) CanTransitionTo(next SourceFindingStatus) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next {
		return true
	}
	for _, allowed := range sourceFindingTransitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

type SourceAsset struct {
	ID                string            `json:"id"`
	EngagementID      string            `json:"engagement_id"`
	Kind              SourceAssetKind   `json:"kind"`
	URI               string            `json:"uri"`
	ArtifactID        string            `json:"artifact_id"`
	RefCommit         string            `json:"ref_commit"`
	License           string            `json:"license"`
	AuthorizationNote string            `json:"authorization_note"`
	Status            SourceAssetStatus `json:"status"`
	MetadataJSON      string            `json:"metadata_json"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

func (a SourceAsset) Validate() error {
	if strings.TrimSpace(a.ID) == "" {
		return fmt.Errorf("source asset id is required")
	}
	if strings.TrimSpace(a.EngagementID) == "" {
		return fmt.Errorf("source asset engagement_id is required")
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("unknown source asset kind %q", a.Kind)
	}
	if !a.Status.Valid() {
		return fmt.Errorf("unknown source asset status %q", a.Status)
	}
	return nil
}

// SourceFile is one indexed file metadata row. Content is sanitized input-only
// text (<= MaxSourceContentBytes) used by ReplaceSourceIndex to populate
// source_fts; it is never stored in source_files and reads return it empty.
type SourceFile struct {
	ID            string    `json:"id"`
	SourceAssetID string    `json:"source_asset_id"`
	Path          string    `json:"path"`
	Language      string    `json:"language"`
	SHA256        string    `json:"sha256"`
	ArtifactID    string    `json:"artifact_id"`
	Size          int64     `json:"size"`
	IndexedAt     time.Time `json:"indexed_at"`
	Content       string    `json:"-"`
}

// ValidateSourcePath rejects empty, absolute, traversal, backslash and
// control-character paths, accepting only clean relative slash paths.
func ValidateSourcePath(p string) error {
	if p == "" {
		return fmt.Errorf("source file path is required")
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("source file path is not valid UTF-8")
	}
	for _, r := range p {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return fmt.Errorf("source file path contains a control character")
		}
	}
	if strings.Contains(p, `\`) {
		return fmt.Errorf("source file path must use forward slashes")
	}
	if strings.HasPrefix(p, "/") || path.IsAbs(p) {
		return fmt.Errorf("source file path must be relative")
	}
	if p == "." || p == ".." {
		return fmt.Errorf("source file path is not a file")
	}
	if path.Clean(p) != p {
		return fmt.Errorf("source file path must be clean")
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("source file path contains an unsafe segment")
		}
	}
	return nil
}

// NormalizeSourceSHA256 validates a 64-character hexadecimal SHA-256 digest
// and returns its lowercase canonical form.
func NormalizeSourceSHA256(sum string) (string, error) {
	if len(sum) != 64 {
		return "", fmt.Errorf("source file sha256 must be 64 hex characters")
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", fmt.Errorf("source file sha256 must be hexadecimal")
	}
	return strings.ToLower(sum), nil
}

// SanitizeSourceContent converts source text into valid UTF-8, replaces NUL
// and control characters (except tab/newline/carriage return) with spaces, and
// caps each line at MaxSourceLineRunes. It returns bounded plain text that is
// stored only in the FTS table.
func SanitizeSourceContent(content string) string {
	valid := strings.ToValidUTF8(content, " ")
	var b strings.Builder
	b.Grow(len(valid))
	for _, r := range valid {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	lines := strings.Split(b.String(), "\n")
	for i, line := range lines {
		runes := []rune(line)
		if len(runes) > MaxSourceLineRunes {
			lines[i] = string(runes[:MaxSourceLineRunes])
		}
	}
	return strings.Join(lines, "\n")
}

func (f SourceFile) Validate() error {
	if strings.TrimSpace(f.ID) == "" {
		return fmt.Errorf("source file id is required")
	}
	if strings.TrimSpace(f.SourceAssetID) == "" {
		return fmt.Errorf("source file source_asset_id is required")
	}
	if err := ValidateSourcePath(f.Path); err != nil {
		return err
	}
	if _, err := NormalizeSourceSHA256(f.SHA256); err != nil {
		return err
	}
	if f.Size < 0 {
		return fmt.Errorf("source file size must be non-negative")
	}
	if len(f.Content) > MaxSourceContentBytes {
		return fmt.Errorf("source file content exceeds %d bytes", MaxSourceContentBytes)
	}
	return nil
}

type SourceSearchHit struct {
	SourceFileID string  `json:"source_file_id"`
	Path         string  `json:"path"`
	Snippet      string  `json:"snippet"`
	Score        float64 `json:"score"`
}

type SourceSymbol struct {
	ID            string `json:"id"`
	SourceAssetID string `json:"source_asset_id"`
	SourceFileID  string `json:"source_file_id"`
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Signature     string `json:"signature"`
	Language      string `json:"language"`
	MetadataJSON  string `json:"metadata_json"`
	Line          int    `json:"line"`
	Col           int    `json:"col"`
}

func (s SourceSymbol) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("source symbol id is required")
	}
	if strings.TrimSpace(s.SourceAssetID) == "" {
		return fmt.Errorf("source symbol source_asset_id is required")
	}
	if strings.TrimSpace(s.SourceFileID) == "" {
		return fmt.Errorf("source symbol source_file_id is required")
	}
	if strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.Kind) == "" {
		return fmt.Errorf("source symbol name and kind are required")
	}
	if s.Line < 0 || s.Col < 0 {
		return fmt.Errorf("source symbol line and col must be non-negative")
	}
	return nil
}

type SourceEdge struct {
	ID            string `json:"id"`
	SourceAssetID string `json:"source_asset_id"`
	FromSymbolID  string `json:"from_symbol_id"`
	ToSymbolID    string `json:"to_symbol_id"`
	Kind          string `json:"kind"`
	FileID        string `json:"file_id"`
	Confidence    string `json:"confidence"`
	Line          int    `json:"line"`
}

func (e SourceEdge) Validate() error {
	if strings.TrimSpace(e.ID) == "" {
		return fmt.Errorf("source edge id is required")
	}
	if strings.TrimSpace(e.SourceAssetID) == "" {
		return fmt.Errorf("source edge source_asset_id is required")
	}
	if e.Line < 0 {
		return fmt.Errorf("source edge line must be non-negative")
	}
	return nil
}

type SourceRoute struct {
	ID            string `json:"id"`
	SourceAssetID string `json:"source_asset_id"`
	SourceFileID  string `json:"source_file_id"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Handler       string `json:"handler"`
	MetadataJSON  string `json:"metadata_json"`
	AuthRequired  bool   `json:"auth_required"`
	Line          int    `json:"line"`
}

func (r SourceRoute) Validate() error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("source route id is required")
	}
	if strings.TrimSpace(r.SourceAssetID) == "" {
		return fmt.Errorf("source route source_asset_id is required")
	}
	if r.Line < 0 {
		return fmt.Errorf("source route line must be non-negative")
	}
	return nil
}

type SourceSink struct {
	ID            string `json:"id"`
	SourceAssetID string `json:"source_asset_id"`
	SourceFileID  string `json:"source_file_id"`
	Kind          string `json:"kind"`
	SnippetHash   string `json:"snippet_hash"`
	Confidence    string `json:"confidence"`
	Analyzer      string `json:"analyzer"`
	MetadataJSON  string `json:"metadata_json"`
	Line          int    `json:"line"`
}

func (s SourceSink) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("source sink id is required")
	}
	if strings.TrimSpace(s.SourceAssetID) == "" {
		return fmt.Errorf("source sink source_asset_id is required")
	}
	if strings.TrimSpace(s.Kind) == "" {
		return fmt.Errorf("source sink kind is required")
	}
	if s.Line < 0 {
		return fmt.Errorf("source sink line must be non-negative")
	}
	return nil
}

type SourceDep struct {
	ID               string `json:"id"`
	SourceAssetID    string `json:"source_asset_id"`
	Ecosystem        string `json:"ecosystem"`
	Name             string `json:"name"`
	Version          string `json:"version"`
	License          string `json:"license"`
	AdvisoryRefsJSON string `json:"advisory_refs_json"`
	Direct           bool   `json:"direct"`
}

func (d SourceDep) Validate() error {
	if strings.TrimSpace(d.ID) == "" {
		return fmt.Errorf("source dep id is required")
	}
	if strings.TrimSpace(d.SourceAssetID) == "" {
		return fmt.Errorf("source dep source_asset_id is required")
	}
	if strings.TrimSpace(d.Name) == "" {
		return fmt.Errorf("source dep name is required")
	}
	return nil
}

type SourceFinding struct {
	ID             string              `json:"id"`
	SourceAssetID  string              `json:"source_asset_id"`
	FindingID      string              `json:"finding_id"`
	FileID         string              `json:"file_id"`
	Path           string              `json:"path"`
	Kind           string              `json:"kind"`
	Severity       string              `json:"severity"`
	Title          string              `json:"title"`
	Description    string              `json:"description"`
	Confidence     string              `json:"confidence"`
	Status         SourceFindingStatus `json:"status"`
	ProvenanceJSON string              `json:"provenance_json"`
	Line           int                 `json:"line"`
	CreatedAt      time.Time           `json:"created_at"`
	UpdatedAt      time.Time           `json:"updated_at"`
}

func (f SourceFinding) Validate() error {
	if strings.TrimSpace(f.ID) == "" {
		return fmt.Errorf("source finding id is required")
	}
	if strings.TrimSpace(f.SourceAssetID) == "" {
		return fmt.Errorf("source finding source_asset_id is required")
	}
	if !f.Status.Valid() {
		return fmt.Errorf("unknown source finding status %q", f.Status)
	}
	if f.Line < 0 {
		return fmt.Errorf("source finding line must be non-negative")
	}
	return nil
}

type TargetBinding struct {
	ID            string    `json:"id"`
	EngagementID  string    `json:"engagement_id"`
	SourceAssetID string    `json:"source_asset_id"`
	AssetID       string    `json:"asset_id"`
	URL           string    `json:"url"`
	Version       string    `json:"version"`
	Ref           string    `json:"ref"`
	Note          string    `json:"note"`
	CreatedAt     time.Time `json:"created_at"`
}

func (b TargetBinding) Validate() error {
	if strings.TrimSpace(b.ID) == "" {
		return fmt.Errorf("target binding id is required")
	}
	if strings.TrimSpace(b.EngagementID) == "" {
		return fmt.Errorf("target binding engagement_id is required")
	}
	return nil
}

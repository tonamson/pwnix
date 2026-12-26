package partner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/research"
)

var (
	ErrIngestArchiveTooLarge = errors.New("partner: ingest archive too large")
	ErrIngestMetadataTooLong = errors.New("partner: ingest metadata too long")
)

type WhiteboxRequest struct {
	EngagementID      string
	OperationID       string
	SourceAssetName   string
	ArchiveName       string
	License           string
	AuthorizationNote string
	Provenance        string
	ArchivePath       string
}

type HandoffResult struct {
	SourceAssetID   string `json:"source_asset_id"`
	Status          string `json:"status"`
	IndexError      string `json:"index_error,omitempty"`
	IndexedFiles    int    `json:"indexed_files"`
	SkippedFiles    int    `json:"skipped_files"`
	ScannerFindings int    `json:"scanner_findings"`
}

type WhiteboxIngestor interface {
	IngestSanitizedSource(ctx context.Context, req WhiteboxRequest) (HandoffResult, error)
}

type IngestStore interface {
	IngestArchive(ctx context.Context, req research.IngestArchiveRequest) (*domain.SourceAsset, error)
}

type U5IndexService interface {
	IndexSource(ctx context.Context, assetID string) (research.IndexStats, error)
}

type U5Ingestor struct {
	Service         IngestStore
	Index           U5IndexService
	UploadDir       string
	MaxArchiveBytes int64
	Now             func() time.Time
}

var _ IngestStore = (*research.IngestService)(nil)
var _ U5IndexService = (*research.IndexService)(nil)

func (u *U5Ingestor) IngestSanitizedSource(ctx context.Context, req WhiteboxRequest) (HandoffResult, error) {
	if u == nil || u.Service == nil {
		return HandoffResult{}, errors.New("partner: U5 ingest service is not configured")
	}
	license := strings.TrimSpace(req.License)
	if license == "" {
		return HandoffResult{}, errors.New("partner: license is required")
	}
	note := strings.TrimSpace(req.AuthorizationNote)
	suffix := "operation_id=" + req.OperationID + "; source_asset_name=" + req.SourceAssetName + "; provenance=" + req.Provenance
	if note != "" {
		note += "; " + suffix
	} else {
		note = suffix
	}
	if utf8.RuneCountInString(note) > 2000 {
		return HandoffResult{}, ErrIngestMetadataTooLong
	}
	archivePath := strings.TrimSpace(req.ArchivePath)
	if archivePath == "" || !strings.HasSuffix(strings.ToLower(archivePath), ".zip") {
		return HandoffResult{}, errors.New("partner: sanitized ZIP archive is required")
	}
	info, err := os.Stat(archivePath)
	if err != nil || info.IsDir() {
		return HandoffResult{}, errors.New("partner: archive is not readable")
	}
	max := u.MaxArchiveBytes
	if max <= 0 {
		max = 64 << 20
	}
	if info.Size() > max {
		return HandoffResult{}, ErrIngestArchiveTooLarge
	}
	// Copy into the verified U5 UploadTmpDir with 0600 and clean it up after.
	uploadDir := strings.TrimSpace(u.UploadDir)
	if uploadDir == "" {
		return HandoffResult{}, errors.New("partner: U5 upload directory is not configured")
	}
	if err := os.MkdirAll(uploadDir, 0o700); err != nil {
		return HandoffResult{}, err
	}
	name := strings.TrimSpace(req.ArchiveName)
	if name == "" {
		name = strings.TrimSpace(req.SourceAssetName) + ".zip"
	}
	if name == "" || name == ".zip" {
		name = filepath.Base(archivePath)
	}
	tmp, err := os.CreateTemp(uploadDir, "partner-src-*.zip")
	if err != nil {
		return HandoffResult{}, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	data, err := os.ReadFile(archivePath)
	if err != nil {
		_ = tmp.Close()
		return HandoffResult{}, err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return HandoffResult{}, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return HandoffResult{}, err
	}
	if err := tmp.Close(); err != nil {
		return HandoffResult{}, err
	}
	asset, err := u.Service.IngestArchive(ctx, research.IngestArchiveRequest{
		EngagementID: req.EngagementID, ArchivePath: tmpPath, ArchiveName: name,
		License: license, AuthorizationNote: note,
	})
	if err != nil {
		return HandoffResult{}, err
	}
	result := HandoffResult{SourceAssetID: asset.ID, Status: "uploaded"}
	if u.Index != nil {
		stats, ierr := u.Index.IndexSource(ctx, asset.ID)
		if ierr != nil {
			result.IndexError = ierr.Error()
			result.Status = "uploaded"
			return result, nil
		}
		result.Status = "indexed"
		result.IndexedFiles = stats.Files
	}
	return result, nil
}

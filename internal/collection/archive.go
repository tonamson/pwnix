package collection

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
)

const (
	StageDefaultMaxTotalBytes = int64(8 << 20)  // 8 MiB
	StageMinMaxTotalBytes     = int64(1 << 20)  // 1 MiB
	StageMaxMaxTotalBytes     = int64(32 << 20) // 32 MiB
	StageMaxArtifacts         = 64
	StageMaxEntries           = 256
)

// StageRequest describes one bounded staging/archive request.
type StageRequest struct {
	EngagementID  string
	RunID         string
	ArtifactIDs   []string
	Format        string
	MaxTotalBytes int64
}

// StageResult is the bounded outcome of staging.
type StageResult struct {
	ArtifactID         string
	ManifestArtifactID string
	Entries            int
	TotalBytes         int64
	SHA256             string
}

type stagedEntry struct {
	Name       string `json:"name"`
	ArtifactID string `json:"artifact_id"`
	SHA256     string `json:"sha256"`
	Bytes      int64  `json:"bytes"`
	Redacted   bool   `json:"redacted"`
}

func sanitizeEntryBase(provenance, id string) string {
	var b strings.Builder
	for _, r := range provenance {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	base := strings.Trim(b.String(), "._-")
	if base == "" {
		base = "artifact"
	}
	if len(base) > 120 {
		base = base[:120]
	}
	return base + "_" + id
}

func buildTarGz(entries []stagedEntry, data map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	gw.Header.ModTime = time.Time{}
	tw := tar.NewWriter(gw)
	for _, entry := range entries {
		body := data[entry.Name]
		hdr := &tar.Header{
			Name:     entry.Name,
			Mode:     0o644,
			Size:     int64(len(body)),
			ModTime:  time.Time{},
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(body); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildZip(entries []stagedEntry, data map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		body := data[entry.Name]
		hdr := &zip.FileHeader{Name: entry.Name, Method: zip.Deflate, Modified: time.Time{}}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(body); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// StageData reads up to 64 existing artifacts, verifies their hashes, applies
// byte+pattern redaction to every entry (text and binary), and writes a
// deterministic archive artifact plus a per-entry SHA-256 manifest artifact.
// It performs no network access and never reads a host file path.
func (s *Service) StageData(ctx context.Context, req StageRequest) (StageResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return StageResult{}, errors.New("collection: staging service is not configured")
	}
	if strings.TrimSpace(req.EngagementID) == "" || strings.TrimSpace(req.RunID) == "" {
		return StageResult{}, errors.New("collection: engagement_id and run_id are required for staging")
	}
	if len(req.ArtifactIDs) == 0 || len(req.ArtifactIDs) > StageMaxArtifacts {
		return StageResult{}, fmt.Errorf("collection: artifact_ids must contain between 1 and %d entries", StageMaxArtifacts)
	}
	format := strings.TrimSpace(req.Format)
	if format == "" {
		format = "tar.gz"
	}
	if format != "tar.gz" && format != "zip" {
		return StageResult{}, fmt.Errorf("collection: format must be tar.gz or zip, got %q", format)
	}
	maxTotal := req.MaxTotalBytes
	if maxTotal == 0 {
		maxTotal = StageDefaultMaxTotalBytes
	}
	if maxTotal < StageMinMaxTotalBytes || maxTotal > StageMaxMaxTotalBytes {
		return StageResult{}, fmt.Errorf("collection: max_total_bytes must be between %d and %d", StageMinMaxTotalBytes, StageMaxMaxTotalBytes)
	}
	seenIDs := map[string]bool{}
	ids := make([]string, 0, len(req.ArtifactIDs))
	for _, raw := range req.ArtifactIDs {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > 128 {
			return StageResult{}, errors.New("collection: artifact id is invalid")
		}
		if seenIDs[id] {
			return StageResult{}, fmt.Errorf("collection: duplicate artifact id %q", id)
		}
		seenIDs[id] = true
		ids = append(ids, id)
	}
	sort.Strings(ids)

	redactor := s.redactor()
	entries := make([]stagedEntry, 0, len(ids))
	entryData := make(map[string][]byte, len(ids))
	var totalBytes int64
	for _, id := range ids {
		data, rec, err := s.Artifacts.Read(ctx, id, maxTotal+1)
		if err != nil {
			return StageResult{}, fmt.Errorf("collection: read artifact %q: %w", id, err)
		}
		if rec == nil {
			return StageResult{}, fmt.Errorf("collection: artifact %q record is missing", id)
		}
		if int64(len(data)) > maxTotal || totalBytes+int64(len(data)) > maxTotal {
			return StageResult{}, fmt.Errorf("collection: staged data exceeds max_total_bytes %d", maxTotal)
		}
		sum := sha256.Sum256(data)
		inputSHA := hex.EncodeToString(sum[:])
		recordSHA := strings.TrimPrefix(strings.TrimSpace(rec.SHA256), "sha256:")
		if recordSHA != "" && !strings.EqualFold(recordSHA, inputSHA) {
			return StageResult{}, fmt.Errorf("collection: artifact %q hash mismatch", id)
		}
		redactedBytes, redacted := RedactBytes(redactor, data)
		entryName := sanitizeEntryBase(rec.Provenance, id)
		if _, exists := entryData[entryName]; exists {
			return StageResult{}, fmt.Errorf("collection: duplicate staged entry name %q", entryName)
		}
		sumRedacted := sha256.Sum256(redactedBytes)
		entries = append(entries, stagedEntry{
			Name: entryName, ArtifactID: id, SHA256: hex.EncodeToString(sumRedacted[:]),
			Bytes: int64(len(redactedBytes)), Redacted: redacted,
		})
		entryData[entryName] = redactedBytes
		totalBytes += int64(len(redactedBytes))
	}
	if len(entries) > StageMaxEntries {
		return StageResult{}, fmt.Errorf("collection: staged entries exceed %d", StageMaxEntries)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

	var archiveBytes []byte
	var err error
	mediaType := "application/gzip"
	if format == "zip" {
		archiveBytes, err = buildZip(entries, entryData)
		mediaType = "application/zip"
	} else {
		archiveBytes, err = buildTarGz(entries, entryData)
	}
	if err != nil {
		return StageResult{}, fmt.Errorf("collection: build %s archive: %w", format, err)
	}
	if int64(len(archiveBytes)) > maxTotal+StageMaxEntries*1024 {
		return StageResult{}, fmt.Errorf("collection: staged archive exceeds max_total_bytes %d", maxTotal)
	}
	archiveArt, err := s.Artifacts.Put(ctx, req.RunID, "stage_data:"+format, domain.ArtifactGenerated, mediaType, archiveBytes)
	if err != nil {
		return StageResult{}, fmt.Errorf("collection: store staged archive: %w", err)
	}
	manifestDoc := map[string]any{
		"schema_version": 1,
		"format":         format,
		"entries":        entries,
		"total_bytes":    totalBytes,
	}
	manifestBytes, err := json.Marshal(manifestDoc)
	if err != nil {
		return StageResult{}, err
	}
	manifestArt, err := s.Artifacts.Put(ctx, req.RunID, "stage_data_manifest:"+format, domain.ArtifactGenerated, "application/json", manifestBytes)
	if err != nil {
		return StageResult{}, fmt.Errorf("collection: store staged manifest: %w", err)
	}
	payload, err := json.Marshal(map[string]any{
		"artifact_id":          archiveArt.ID,
		"manifest_artifact_id": manifestArt.ID,
		"entries":              len(entries),
		"total_bytes":          totalBytes,
		"format":               format,
		"status":               "staged",
	})
	if err != nil {
		return StageResult{}, err
	}
	runID := req.RunID
	if _, err := s.Store.AppendEvent(ctx, domain.Event{
		RunID: &runID, Ts: s.now(), Kind: "data_staged", ActorType: domain.EventActorTool,
		ActorID: "stage_data", PayloadJSON: string(payload),
	}); err != nil {
		return StageResult{}, fmt.Errorf("collection: append data_staged event: %w", err)
	}
	return StageResult{
		ArtifactID: archiveArt.ID, ManifestArtifactID: manifestArt.ID,
		Entries: len(entries), TotalBytes: totalBytes, SHA256: archiveArt.SHA256,
	}, nil
}

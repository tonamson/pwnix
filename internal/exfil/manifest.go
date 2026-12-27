package exfil

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const (
	StagedManifestSchemaVersion = 1
	maxStagedManifestBytes      = 4 << 20
)

// ChunkManifest is the exact per-chunk manifest descriptor required by the M12
// real-exfil contract. It contains no ciphertext or plaintext bytes.
type ChunkManifest struct {
	Path            string `json:"path"`
	Offset          int64  `json:"offset"`
	Length          int64  `json:"length"`
	SHA256          string `json:"sha256"`
	EncryptedSHA256 string `json:"encrypted_sha256"`
	KeyID           string `json:"key_id"`
}

// CollectedFileMeta preserves non-content metadata/hash for one collected file.
type CollectedFileMeta struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	Mode    uint32    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
	SHA256  string    `json:"sha256"`
}

// StagedManifest is the encrypted real-exfil job manifest artifact body. It
// never contains plaintext file bytes or key material.
type StagedManifest struct {
	SchemaVersion int                 `json:"schema_version"`
	JobID         string              `json:"job_id"`
	EngagementID  string              `json:"engagement_id"`
	RunID         string              `json:"run_id"`
	OperationID   string              `json:"operation_id,omitempty"`
	TargetID      string              `json:"target_id"`
	ImplantID     string              `json:"implant_id,omitempty"`
	DestinationID string              `json:"destination_id"`
	KeyID         string              `json:"key_id"`
	TotalBytes    int64               `json:"total_bytes"`
	ChunkCount    int                 `json:"chunk_count"`
	ChunkSize     int                 `json:"chunk_size"`
	Files         []CollectedFileMeta `json:"files"`
	Chunks        []ChunkManifest     `json:"chunks"`
	CreatedAt     time.Time           `json:"created_at"`
	ExpiresAt     time.Time           `json:"expires_at"`
}

func isHexSHA256Real(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// ValidateStagedManifest checks fields, chunk continuity per file and no
// plaintext/key material presence.
func (m StagedManifest) Validate() error {
	if m.SchemaVersion != StagedManifestSchemaVersion {
		return errors.New("exfil: unsupported staged manifest schema version")
	}
	for _, id := range []string{m.JobID, m.EngagementID, m.RunID, m.TargetID, m.DestinationID, m.KeyID} {
		if id == "" || id != strings.TrimSpace(id) || len(id) > 128 || strings.ContainsAny(id, " \t\r\n\x00") {
			return errors.New("exfil: staged manifest id/key_id is invalid")
		}
	}
	if m.ChunkCount <= 0 || m.ChunkCount > MaxRealChunks || len(m.Chunks) != m.ChunkCount {
		return errors.New("exfil: staged manifest chunk count mismatch")
	}
	if m.TotalBytes <= 0 || m.TotalBytes > MaxRealTotalBytes || m.ChunkSize <= 0 || m.ChunkSize > MaxChunkBytesReal {
		return errors.New("exfil: staged manifest size bounds invalid")
	}
	if m.CreatedAt.IsZero() || m.ExpiresAt.IsZero() || !m.ExpiresAt.After(m.CreatedAt) {
		return errors.New("exfil: staged manifest timestamps invalid")
	}
	if len(m.Files) == 0 || len(m.Files) > MaxRealCollectionFiles {
		return errors.New("exfil: staged manifest files invalid")
	}
	fileByPath := map[string]CollectedFileMeta{}
	fileOrder := make([]string, 0, len(m.Files))
	for i, f := range m.Files {
		if err := validateManifestPath(f.Path); err != nil {
			return err
		}
		if _, dup := fileByPath[f.Path]; dup {
			return errors.New("exfil: duplicate staged manifest file")
		}
		if i > 0 && m.Files[i-1].Path >= f.Path {
			return errors.New("exfil: staged manifest files not deterministically sorted")
		}
		if f.Size <= 0 || f.Size > MaxRealFileBytes || !isHexSHA256Real(f.SHA256) {
			return errors.New("exfil: staged manifest file metadata invalid")
		}
		fileByPath[f.Path] = f
		fileOrder = append(fileOrder, f.Path)
	}
	var total int64
	offsetByPath := map[string]int64{}
	chunksByPath := map[string][]ChunkManifest{}
	lastPath := ""
	for _, c := range m.Chunks {
		if err := validateManifestPath(c.Path); err != nil {
			return err
		}
		if _, ok := fileByPath[c.Path]; !ok {
			return errors.New("exfil: chunk path not in staged manifest files")
		}
		if lastPath != "" && c.Path < lastPath {
			return errors.New("exfil: chunk paths not deterministically sorted")
		}
		lastPath = c.Path
		if c.Length <= 0 || c.Length > int64(m.ChunkSize) || c.Offset != offsetByPath[c.Path] {
			return errors.New("exfil: chunk offset/length gap or overlap")
		}
		if !isHexSHA256Real(c.SHA256) || !isHexSHA256Real(c.EncryptedSHA256) {
			return errors.New("exfil: chunk hashes invalid")
		}
		if c.KeyID != m.KeyID {
			return errors.New("exfil: chunk key_id mismatch")
		}
		offsetByPath[c.Path] = c.Offset + c.Length
		chunksByPath[c.Path] = append(chunksByPath[c.Path], c)
		total += c.Length
	}
	if total != m.TotalBytes {
		return errors.New("exfil: staged manifest total bytes mismatch")
	}
	for _, path := range fileOrder {
		f := fileByPath[path]
		if offsetByPath[path] != f.Size || len(chunksByPath[path]) == 0 {
			return errors.New("exfil: staged manifest file chunks do not cover file size")
		}
	}
	return nil
}

func (m StagedManifest) JSON() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(m, "", "  ")
}

func (m StagedManifest) SHA256() (string, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// DecodeStagedManifest strictly decodes a bounded manifest artifact.
func DecodeStagedManifest(raw []byte) (StagedManifest, error) {
	var m StagedManifest
	if len(raw) == 0 || len(raw) > maxStagedManifestBytes {
		return m, errors.New("exfil: staged manifest empty or exceeds bound")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("exfil: staged manifest decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return m, errors.New("exfil: staged manifest trailing data")
	}
	if err := m.Validate(); err != nil {
		return m, err
	}
	return m, nil
}

// BuildStagedManifest builds and validates a deterministic manifest from
// collected file metadata and staged chunk descriptors.
func BuildStagedManifest(req StageJobRequest, jobID, keyID string, files []CollectedFileMeta, chunks []StagedChunk, chunkSize int, createdAt, expiresAt time.Time) (StagedManifest, error) {
	sortedFiles := append([]CollectedFileMeta(nil), files...)
	sort.Slice(sortedFiles, func(i, j int) bool { return sortedFiles[i].Path < sortedFiles[j].Path })
	sortedChunks := append([]StagedChunk(nil), chunks...)
	sort.Slice(sortedChunks, func(i, j int) bool {
		if sortedChunks[i].Path != sortedChunks[j].Path {
			return sortedChunks[i].Path < sortedChunks[j].Path
		}
		return sortedChunks[i].Offset < sortedChunks[j].Offset
	})
	manifestChunks := make([]ChunkManifest, 0, len(sortedChunks))
	var total int64
	for _, c := range sortedChunks {
		manifestChunks = append(manifestChunks, c.ManifestChunk())
		total += c.Length
	}
	m := StagedManifest{
		SchemaVersion: StagedManifestSchemaVersion, JobID: jobID,
		EngagementID: req.EngagementID, RunID: req.RunID, OperationID: req.OperationID,
		TargetID: req.TargetID, ImplantID: req.ImplantID, DestinationID: req.DestinationID,
		KeyID: keyID, TotalBytes: total, ChunkCount: len(sortedChunks), ChunkSize: chunkSize,
		Files: sortedFiles, Chunks: manifestChunks, CreatedAt: createdAt.UTC(), ExpiresAt: expiresAt.UTC(),
	}
	if err := m.Validate(); err != nil {
		return StagedManifest{}, err
	}
	return m, nil
}

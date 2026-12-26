package partner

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
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

var (
	ErrSourceSessionInvalid = errors.New("partner: source session invalid")
	ErrSourceChunkMismatch  = errors.New("partner: source chunk mismatch")
)

type SourceCaps struct {
	ChunkBytes    int64
	MaxTotalBytes int64
	MaxFiles      int
	MaxPathBytes  int
}

type SourceEntry struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	SHA256  string `json:"sha256"`
	Symlink bool   `json:"symlink"`
}

type SourceManifest struct {
	Entries        []SourceEntry `json:"entries"`
	TotalBytes     int64         `json:"total_bytes"`
	EntryCount     int           `json:"entry_count"`
	ManifestSHA256 string        `json:"manifest_sha256"`
}

type SourceChunk = domain.SourceChunk

type SourceTransfer = domain.SourceTransfer

type FileLister interface {
	List(ctx context.Context, sessionID, root string) ([]SourceEntry, error)
}

type SourceRead struct {
	Data        []byte
	ChunkSHA256 string
}

type ChunkReader interface {
	ReadChunk(ctx context.Context, sessionID, path string, offset, length int64) (SourceRead, error)
}

type SourceSession interface {
	FileLister
	ChunkReader
}

type SourceActionAuth struct {
	RunID, NodeID, ApprovalID, ApprovalHash string
}

type sourceAuthKey struct{}

func WithSourceActionAuth(ctx context.Context, auth SourceActionAuth) context.Context {
	return context.WithValue(ctx, sourceAuthKey{}, auth)
}

func SourceActionAuthFromContext(ctx context.Context) (SourceActionAuth, bool) {
	a, ok := ctx.Value(sourceAuthKey{}).(SourceActionAuth)
	return a, ok
}

type SourceSessionService interface {
	GetSession(ctx context.Context, id string) (*domain.Session, error)
}

type SourceService struct {
	Store     *store.Store
	Session   SourceSession
	Sessions  SourceSessionService
	Evidence  *EvidenceVault
	Artifacts *artifacts.Store
	Whitebox  WhiteboxIngestor
	Caps      SourceCaps
	Now       func() time.Time
}

type SourceCaptureRequest struct {
	EngagementID string
	OperationID  string
	RunID        string
	NodeID       string
	TargetID     string
	EndpointRef  string
	SessionID    string
	RootPath     string
	Format       string
	ApprovalID   string
	ApprovalHash string
}

type TransferRequest struct {
	EngagementID          string
	OperationID           string
	TransferID            string
	SessionID             string
	Path                  string
	Index                 int
	Offset                int64
	Length                int64
	ExpectedPrevChainHash string
	ChunkSHA256           string
	ApprovalID            string
	ApprovalHash          string
}

type HandoffRequest struct {
	License           string
	AuthorizationNote string
	SourceAssetName   string
}

type SourceArchive struct {
	Format              string `json:"format"`
	SHA256              string `json:"sha256"`
	ManifestSHA256      string `json:"manifest_sha256"`
	ArchiveEvidenceRef  string `json:"archive_evidence_ref"`
	ManifestEvidenceRef string `json:"manifest_evidence_ref"`
	ArtifactID          string `json:"artifact_id"`
	Size                int64  `json:"size"`
	EntryCount          int    `json:"entry_count"`
}

func (a SourceArchive) Validate() error {
	if a.Format != "zip" {
		return errors.New("partner: source archive format must be zip")
	}
	isHex64 := func(v string) bool {
		if len(v) != 64 {
			return false
		}
		for _, c := range v {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	if !isHex64(a.SHA256) || !isHex64(a.ManifestSHA256) {
		return errors.New("partner: source archive hashes must be 64 lowercase hex")
	}
	if strings.TrimSpace(a.ArchiveEvidenceRef) == "" || strings.TrimSpace(a.ManifestEvidenceRef) == "" || strings.TrimSpace(a.ArtifactID) == "" {
		return errors.New("partner: source archive refs are required")
	}
	if a.Size <= 0 || a.EntryCount <= 0 {
		return errors.New("partner: source archive size and entry count must be positive")
	}
	return nil
}

func (s *SourceService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func cleanSourcePath(p string) error {
	if p == "" || len(p) > 4096 || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
		return errors.New("partner: invalid source path")
	}
	if strings.Contains(p, "\\") || strings.HasSuffix(p, "/") || path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return errors.New("partner: invalid source path")
	}
	if strings.Count(p, "/") > 64 {
		return errors.New("partner: source path too deep")
	}
	return nil
}

func BuildSourceManifest(entries []SourceEntry, caps SourceCaps) (SourceManifest, error) {
	if caps.MaxFiles > 0 && len(entries) > caps.MaxFiles {
		return SourceManifest{}, errors.New("partner: source manifest exceeds max files")
	}
	maxPath := caps.MaxPathBytes
	if maxPath <= 0 {
		maxPath = 4096
	}
	seen := map[string]bool{}
	clean := make([]SourceEntry, 0, len(entries))
	var total int64
	for _, e := range entries {
		if e.Symlink {
			return SourceManifest{}, errors.New("partner: symlinks are not allowed in source capture")
		}
		if err := cleanSourcePath(e.Path); err != nil {
			return SourceManifest{}, err
		}
		if len(e.Path) > maxPath {
			return SourceManifest{}, errors.New("partner: source path exceeds max length")
		}
		if seen[e.Path] {
			return SourceManifest{}, errors.New("partner: duplicate source path")
		}
		seen[e.Path] = true
		if e.Size < 0 || e.Size > 512<<20 {
			return SourceManifest{}, errors.New("partner: invalid source file size")
		}
		if e.Mode&0o6000 != 0 {
			return SourceManifest{}, errors.New("partner: setuid/setgid/sticky modes are rejected")
		}
		total += e.Size
		if caps.MaxTotalBytes > 0 && total > caps.MaxTotalBytes {
			return SourceManifest{}, errors.New("partner: source exceeds max total bytes")
		}
		clean = append(clean, e)
	}
	sort.Slice(clean, func(i, j int) bool { return clean[i].Path < clean[j].Path })
	m := SourceManifest{Entries: clean, TotalBytes: total, EntryCount: len(clean)}
	raw, err := json.Marshal(struct {
		Entries    []SourceEntry `json:"entries"`
		TotalBytes int64         `json:"total_bytes"`
		EntryCount int           `json:"entry_count"`
	}{clean, total, len(clean)})
	if err != nil {
		return SourceManifest{}, err
	}
	sum := sha256.Sum256(raw)
	m.ManifestSHA256 = hex.EncodeToString(sum[:])
	return m, nil
}

func EnumerateSource(ctx context.Context, lister FileLister, sessionID, root string, caps SourceCaps) (SourceManifest, error) {
	if lister == nil || strings.TrimSpace(sessionID) == "" {
		return SourceManifest{}, ErrSourceSessionInvalid
	}
	root = path.Clean(strings.TrimSpace(root))
	if root == "." || root == "" || !strings.HasPrefix(root, "/") {
		return SourceManifest{}, errors.New("partner: source root must be an absolute path")
	}
	entries, err := lister.List(ctx, sessionID, root)
	if err != nil {
		return SourceManifest{}, err
	}
	return BuildSourceManifest(entries, caps)
}

func ValidateSourceArchive(r io.ReaderAt, size int64, format string, caps SourceCaps) (SourceManifest, error) {
	if r == nil || size <= 0 {
		return SourceManifest{}, errors.New("partner: empty source archive")
	}
	var entries []SourceEntry
	switch format {
	case "zip":
		zr, err := zip.NewReader(r, size)
		if err != nil {
			return SourceManifest{}, errors.New("partner: invalid zip archive")
		}
		var uncompressed int64
		for _, f := range zr.File {
			name := strings.TrimSuffix(f.Name, "/")
			if name == "" {
				continue
			}
			if err := cleanSourcePath(name); err != nil {
				return SourceManifest{}, err
			}
			if f.FileInfo().IsDir() {
				continue
			}
			if f.FileInfo().Mode()&os.ModeSymlink != 0 {
				return SourceManifest{}, errors.New("partner: archive symlink rejected")
			}
			if f.UncompressedSize64 > 512<<20 {
				return SourceManifest{}, errors.New("partner: archive entry too large")
			}
			if f.CompressedSize64 > 0 && f.UncompressedSize64/f.CompressedSize64 > 100 {
				return SourceManifest{}, errors.New("partner: zip compression ratio exceeds 100:1")
			}
			rc, err := f.Open()
			if err != nil {
				return SourceManifest{}, err
			}
			h := sha256.New()
			n, copyErr := io.CopyN(h, rc, 512<<20+1)
			_ = rc.Close()
			if copyErr != nil && !errors.Is(copyErr, io.EOF) {
				return SourceManifest{}, copyErr
			}
			if n > 512<<20 {
				return SourceManifest{}, errors.New("partner: archive entry too large")
			}
			uncompressed += n
			if caps.MaxTotalBytes > 0 && uncompressed > caps.MaxTotalBytes {
				return SourceManifest{}, errors.New("partner: archive exceeds max total bytes")
			}
			entries = append(entries, SourceEntry{Path: name, Size: n, Mode: uint32(f.Mode().Perm()), SHA256: hex.EncodeToString(h.Sum(nil))})
		}
	case "tar.gz":
		gz, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
		if err != nil {
			return SourceManifest{}, errors.New("partner: invalid tar.gz archive")
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return SourceManifest{}, err
			}
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				return SourceManifest{}, errors.New("partner: non-regular archive entry rejected")
			}
			if err := cleanSourcePath(hdr.Name); err != nil {
				return SourceManifest{}, err
			}
			if hdr.Size < 0 || hdr.Size > 512<<20 {
				return SourceManifest{}, errors.New("partner: archive entry too large")
			}
			h := sha256.New()
			n, copyErr := io.CopyN(h, tr, 512<<20+1)
			if copyErr != nil && !errors.Is(copyErr, io.EOF) {
				return SourceManifest{}, copyErr
			}
			entries = append(entries, SourceEntry{Path: hdr.Name, Size: n, Mode: uint32(hdr.Mode & 0o777), SHA256: hex.EncodeToString(h.Sum(nil))})
		}
	default:
		return SourceManifest{}, errors.New("partner: source format must be zip|tar.gz")
	}
	return BuildSourceManifest(entries, caps)
}

func PlanSourceChunks(m SourceManifest, chunkBytes int64) ([]SourceChunk, error) {
	if chunkBytes <= 0 {
		return nil, errors.New("partner: chunk size must be positive")
	}
	var out []SourceChunk
	var global int64
	idx := 0
	for _, e := range m.Entries {
		if e.Size == 0 {
			continue
		}
		var fileOffset int64
		for fileOffset < e.Size {
			length := chunkBytes
			if e.Size-fileOffset < length {
				length = e.Size - fileOffset
			}
			out = append(out, SourceChunk{
				Index: idx, Path: e.Path, FileOffset: fileOffset, Offset: global,
				Length: length, FileSHA256: e.SHA256,
			})
			idx++
			global += length
			fileOffset += length
		}
	}
	return out, nil
}

func SourceGenesisHash(manifestSHA256 string) string {
	sum := sha256.Sum256([]byte("rt-m11-source-v1\n" + manifestSHA256))
	return hex.EncodeToString(sum[:])
}

func SourceChainNext(prevChain, chunkSHA256 string, offset int64) string {
	sum := sha256.Sum256([]byte(prevChain + "\n" + chunkSHA256 + "\n" + strconv.FormatInt(offset, 10)))
	return hex.EncodeToString(sum[:])
}

func (s *SourceService) resolveCaps(ctx context.Context, engagementID string) (SourceCaps, error) {
	if s == nil || s.Store == nil {
		return SourceCaps{}, errors.New("partner: source service is not configured")
	}
	row, err := s.Store.GetPartnerEngagement(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return SourceCaps{}, err
	}
	if row.SourceChunkBytes < minSourceChunkBytes || row.SourceChunkBytes > maxSourceChunkBytes ||
		row.SourceMaxTotalBytes < minSourceTotalBytes || row.SourceMaxTotalBytes > maxSourceTotalBytes ||
		row.SourceMaxFiles < minSourceMaxFiles || row.SourceMaxFiles > maxSourceMaxFiles ||
		row.SourceChunkBytes > row.SourceMaxTotalBytes {
		return SourceCaps{}, errors.New("partner: source caps are missing or out of range")
	}
	maxPath := s.Caps.MaxPathBytes
	if maxPath <= 0 {
		maxPath = 4096
	}
	return SourceCaps{ChunkBytes: row.SourceChunkBytes, MaxTotalBytes: row.SourceMaxTotalBytes, MaxFiles: row.SourceMaxFiles, MaxPathBytes: maxPath}, nil
}

func (s *SourceService) validateSession(ctx context.Context, engagementID, runID, nodeID, sessionID string) (*domain.Session, error) {
	if s.Sessions == nil || strings.TrimSpace(sessionID) == "" {
		return nil, ErrSourceSessionInvalid
	}
	sess, err := s.Sessions.GetSession(ctx, sessionID)
	if err != nil || sess == nil {
		return nil, ErrSourceSessionInvalid
	}
	if sess.EngagementID != engagementID || sess.Status != domain.SessionStatusRunning {
		return nil, ErrSourceSessionInvalid
	}
	if runID != "" && sess.RunID != "" && sess.RunID != runID {
		return nil, ErrSourceSessionInvalid
	}
	if nodeID != "" && sess.NodeID != "" && sess.NodeID != nodeID {
		return nil, ErrSourceSessionInvalid
	}
	return sess, nil
}

func (s *SourceService) Capture(ctx context.Context, req SourceCaptureRequest) (domain.SourceTransfer, error) {
	if s == nil || s.Store == nil || s.Evidence == nil || s.Session == nil || s.Sessions == nil {
		return domain.SourceTransfer{}, errors.New("partner: source service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.OperationID = strings.TrimSpace(req.OperationID)
	req.SessionID = strings.TrimSpace(req.SessionID)
	req.RootPath = strings.TrimSpace(req.RootPath)
	if req.EngagementID == "" || req.OperationID == "" || req.SessionID == "" || req.RootPath == "" {
		return domain.SourceTransfer{}, errors.New("partner: engagement_id, operation_id, session_id and root_path are required")
	}
	if strings.ToLower(strings.TrimSpace(req.Format)) != "zip" {
		return domain.SourceTransfer{}, errors.New("partner: capture format must be zip")
	}
	op, err := s.Store.GetPartnerOperation(ctx, req.OperationID)
	if err != nil || op.EngagementID != req.EngagementID {
		return domain.SourceTransfer{}, errors.New("partner: operation not found for engagement")
	}
	if op.Status != "running" && op.Status != "pending" && op.Status != "preflight" {
		return domain.SourceTransfer{}, errors.New("partner: operation is not active")
	}
	sess, err := s.validateSession(ctx, req.EngagementID, req.RunID, req.NodeID, req.SessionID)
	if err != nil {
		return domain.SourceTransfer{}, err
	}
	caps, err := s.resolveCaps(ctx, req.EngagementID)
	if err != nil {
		return domain.SourceTransfer{}, err
	}
	authCtx := WithSourceActionAuth(ctx, SourceActionAuth{
		RunID: req.RunID, NodeID: req.NodeID, ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
	})
	manifest, err := EnumerateSource(authCtx, s.Session, req.SessionID, req.RootPath, caps)
	if err != nil {
		return domain.SourceTransfer{}, err
	}
	plan, err := PlanSourceChunks(manifest, caps.ChunkBytes)
	if err != nil {
		return domain.SourceTransfer{}, err
	}
	planJSON, _ := json.Marshal(plan)
	manifestJSON, _ := json.Marshal(manifest)
	manifestRef, err := s.Evidence.Put(ctx, req.EngagementID, "source_manifest", manifestJSON)
	if err != nil {
		return domain.SourceTransfer{}, err
	}
	now := s.now()
	row := domain.SourceTransfer{
		ID: uuid.NewString(), EngagementID: req.EngagementID, OperationID: req.OperationID,
		SessionID: req.SessionID, RootPath: req.RootPath, ManifestSHA256: manifest.ManifestSHA256,
		TotalBytes: manifest.TotalBytes, TransferredBytes: 0, NextOffset: 0,
		ChunkChainHash: SourceGenesisHash(manifest.ManifestSHA256), ChunkPlanJSON: string(planJSON),
		Status: "pending", ManifestEvidenceRef: manifestRef.ID, UpdatedAt: now,
	}
	_ = sess
	if err := s.Store.CreatePartnerSourceTransfer(ctx, row); err != nil {
		return domain.SourceTransfer{}, err
	}
	return row, nil
}

func (s *SourceService) getTransfer(ctx context.Context, id string) (*domain.SourceTransfer, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partner: source service is not configured")
	}
	return s.Store.GetPartnerSourceTransfer(ctx, strings.TrimSpace(id))
}

func (s *SourceService) TransferChunk(ctx context.Context, req TransferRequest) (domain.SourceTransfer, error) {
	if s == nil || s.Store == nil || s.Session == nil {
		return domain.SourceTransfer{}, errors.New("partner: source service is not configured")
	}
	tr, err := s.getTransfer(ctx, req.TransferID)
	if err != nil {
		return domain.SourceTransfer{}, err
	}
	if strings.TrimSpace(req.SessionID) == "" || req.SessionID != tr.SessionID {
		return domain.SourceTransfer{}, ErrSourceSessionInvalid
	}
	var plan []domain.SourceChunk
	if err := json.Unmarshal([]byte(tr.ChunkPlanJSON), &plan); err != nil {
		return domain.SourceTransfer{}, err
	}
	mismatch := func() (domain.SourceTransfer, error) {
		tr.NextOffset = 0
		tr.TransferredBytes = 0
		tr.ChunkChainHash = SourceGenesisHash(tr.ManifestSHA256)
		tr.Attempts++
		tr.UpdatedAt = s.now()
		_ = s.Store.UpdatePartnerSourceTransfer(ctx, *tr)
		return *tr, ErrSourceChunkMismatch
	}
	if strings.TrimSpace(req.ExpectedPrevChainHash) != tr.ChunkChainHash {
		return mismatch()
	}
	var current *domain.SourceChunk
	for i := range plan {
		if plan[i].Offset == tr.NextOffset && (req.Index == 0 || plan[i].Index == req.Index) {
			current = &plan[i]
			break
		}
	}
	if current == nil || current.Offset != req.Offset || current.Length != req.Length {
		return mismatch()
	}
	read, err := s.Session.ReadChunk(WithSourceActionAuth(ctx, SourceActionAuth{ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash}), tr.SessionID, current.Path, current.FileOffset, current.Length)
	if err != nil {
		return *tr, err
	}
	sum := sha256.Sum256(read.Data)
	actual := hex.EncodeToString(sum[:])
	if len(read.Data) != int(current.Length) || (req.ChunkSHA256 != "" && req.ChunkSHA256 != actual) ||
		(current.ExpectedChunkSHA256 != "" && current.ExpectedChunkSHA256 != actual) {
		return mismatch()
	}
	if read.ChunkSHA256 != "" && read.ChunkSHA256 != actual {
		return mismatch()
	}
	current.ExpectedChunkSHA256 = actual
	planJSON, _ := json.Marshal(plan)
	tr.ChunkPlanJSON = string(planJSON)
	tr.ChunkChainHash = SourceChainNext(tr.ChunkChainHash, actual, tr.NextOffset)
	tr.NextOffset += current.Length
	tr.TransferredBytes += current.Length
	tr.UpdatedAt = s.now()
	tr.Status = "transferring"
	if tr.NextOffset >= tr.TotalBytes {
		tr.Status = "verified"
	}
	if err := s.Store.UpdatePartnerSourceTransfer(ctx, *tr); err != nil {
		return domain.SourceTransfer{}, err
	}
	return *tr, nil
}

func (s *SourceService) Resume(ctx context.Context, transferID string) (domain.SourceTransfer, error) {
	if s == nil || s.Store == nil || s.Session == nil || s.Sessions == nil {
		return domain.SourceTransfer{}, errors.New("partner: source service is not configured")
	}
	tr, err := s.getTransfer(ctx, transferID)
	if err != nil {
		return domain.SourceTransfer{}, err
	}
	if _, err := s.validateSession(ctx, tr.EngagementID, "", "", tr.SessionID); err != nil {
		return domain.SourceTransfer{}, err
	}
	mismatch := func() (domain.SourceTransfer, error) {
		tr.NextOffset = 0
		tr.TransferredBytes = 0
		tr.ChunkChainHash = SourceGenesisHash(tr.ManifestSHA256)
		tr.Attempts++
		tr.UpdatedAt = s.now()
		_ = s.Store.UpdatePartnerSourceTransfer(ctx, *tr)
		return *tr, ErrSourceChunkMismatch
	}
	for tr.NextOffset < tr.TotalBytes {
		var plan []domain.SourceChunk
		if err := json.Unmarshal([]byte(tr.ChunkPlanJSON), &plan); err != nil {
			return domain.SourceTransfer{}, err
		}
		var current *domain.SourceChunk
		for i := range plan {
			if plan[i].Offset == tr.NextOffset {
				current = &plan[i]
				break
			}
		}
		if current == nil {
			return mismatch()
		}
		read, rerr := s.Session.ReadChunk(ctx, tr.SessionID, current.Path, current.FileOffset, current.Length)
		if rerr != nil {
			return *tr, rerr
		}
		sum := sha256.Sum256(read.Data)
		actual := hex.EncodeToString(sum[:])
		if int64(len(read.Data)) != current.Length {
			return mismatch()
		}
		if current.ExpectedChunkSHA256 != "" && current.ExpectedChunkSHA256 != actual {
			return mismatch()
		}
		if read.ChunkSHA256 != "" && read.ChunkSHA256 != actual {
			return mismatch()
		}
		current.ExpectedChunkSHA256 = actual
		planJSON, _ := json.Marshal(plan)
		tr.ChunkPlanJSON = string(planJSON)
		tr.ChunkChainHash = SourceChainNext(tr.ChunkChainHash, actual, tr.NextOffset)
		tr.NextOffset += current.Length
		tr.TransferredBytes += current.Length
		tr.Status = "transferring"
		if tr.NextOffset >= tr.TotalBytes {
			tr.Status = "verified"
		}
		tr.UpdatedAt = s.now()
		if err := s.Store.UpdatePartnerSourceTransfer(ctx, *tr); err != nil {
			return domain.SourceTransfer{}, err
		}
	}
	return *tr, nil
}

func (s *SourceService) evidenceRefFor(id string) EvidenceRef {
	if s.Evidence == nil || strings.TrimSpace(id) == "" {
		return EvidenceRef{}
	}
	return EvidenceRef{ID: id, Path: filepath.Join(s.Evidence.Dir, id+".sealed")}
}

func (s *SourceService) readManifest(ctx context.Context, id string) (SourceManifest, error) {
	plain, err := s.Evidence.Open(ctx, s.evidenceRefFor(id))
	if err != nil {
		return SourceManifest{}, err
	}
	var m SourceManifest
	if err := json.Unmarshal(plain, &m); err != nil {
		return SourceManifest{}, err
	}
	if m.ManifestSHA256 == "" {
		return SourceManifest{}, errors.New("partner: source manifest hash missing")
	}
	return m, nil
}

func buildDeterministicSourceZIP(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		if err := cleanSourcePath(name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		hdr.SetModTime(time.Unix(0, 0).UTC())
		hdr.SetMode(0o600)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *SourceService) Finalize(ctx context.Context, transferID string) (SourceArchive, error) {
	if s == nil || s.Store == nil || s.Session == nil || s.Evidence == nil || s.Artifacts == nil {
		return SourceArchive{}, errors.New("partner: source service is not configured")
	}
	tr, err := s.getTransfer(ctx, transferID)
	if err != nil {
		return SourceArchive{}, err
	}
	manifest, err := s.readManifest(ctx, tr.ManifestEvidenceRef)
	if err != nil {
		return SourceArchive{}, err
	}
	// Verify manifest canonical hash.
	rebuilt, err := BuildSourceManifest(manifest.Entries, SourceCaps{MaxPathBytes: 4096})
	if err != nil {
		return SourceArchive{}, err
	}
	if rebuilt.ManifestSHA256 != tr.ManifestSHA256 || manifest.ManifestSHA256 != tr.ManifestSHA256 {
		return SourceArchive{}, ErrSourceChunkMismatch
	}
	files := map[string][]byte{}
	chunkOffset := map[string]int64{}
	for _, e := range manifest.Entries {
		if e.Size == 0 {
			files[e.Path] = []byte{}
			continue
		}
		var assembled bytes.Buffer
		var off int64
		for off < e.Size {
			length := int64(1 << 20)
			if e.Size-off < length {
				length = e.Size - off
			}
			read, rerr := s.Session.ReadChunk(ctx, tr.SessionID, e.Path, off, length)
			if rerr != nil {
				return SourceArchive{}, rerr
			}
			if int64(len(read.Data)) != length {
				return SourceArchive{}, ErrSourceChunkMismatch
			}
			assembled.Write(read.Data)
			off += length
		}
		sum := sha256.Sum256(assembled.Bytes())
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			return SourceArchive{}, ErrSourceChunkMismatch
		}
		files[e.Path] = assembled.Bytes()
		chunkOffset[e.Path] = e.Size
	}
	_ = chunkOffset
	archiveBytes, err := buildDeterministicSourceZIP(files)
	if err != nil {
		return SourceArchive{}, err
	}
	archiveSum := sha256.Sum256(archiveBytes)
	archiveSHA := hex.EncodeToString(archiveSum[:])
	archRef, err := s.Evidence.Put(ctx, tr.EngagementID, "source_archive", archiveBytes)
	if err != nil {
		return SourceArchive{}, err
	}
	// Re-persist manifest evidence reference id if needed.
	art, err := s.Artifacts.Put(ctx, "", "partner_source_archive:"+tr.ID, domain.ArtifactUntrusted, "application/zip", archiveBytes)
	if err != nil {
		return SourceArchive{}, err
	}
	if archRef.SHA256 != archiveSHA {
		return SourceArchive{}, ErrSourceChunkMismatch
	}
	archive := SourceArchive{
		Format: "zip", SHA256: archiveSHA, ManifestSHA256: manifest.ManifestSHA256,
		ArchiveEvidenceRef: archRef.ID, ManifestEvidenceRef: tr.ManifestEvidenceRef,
		ArtifactID: art.ID, Size: int64(len(archiveBytes)), EntryCount: manifest.EntryCount,
	}
	if err := archive.Validate(); err != nil {
		return SourceArchive{}, err
	}
	tr.ArchiveEvidenceRef = archRef.ID
	tr.ManifestEvidenceRef = archive.ManifestEvidenceRef
	tr.ArchiveArtifactID = art.ID
	tr.Status = "verified"
	tr.UpdatedAt = s.now()
	if err := s.Store.UpdatePartnerSourceTransfer(ctx, *tr); err != nil {
		return SourceArchive{}, err
	}
	return archive, nil
}

func (s *SourceService) Summary(ctx context.Context, transferID string) (SourceSummary, error) {
	if s == nil || s.Store == nil {
		return SourceSummary{}, errors.New("partner: source service is not configured")
	}
	tr, err := s.getTransfer(ctx, transferID)
	if err != nil {
		return SourceSummary{}, err
	}
	var manifest SourceManifest
	if s.Evidence != nil && tr.ManifestEvidenceRef != "" {
		manifest, _ = s.readManifest(ctx, tr.ManifestEvidenceRef)
	}
	findings, _ := s.Store.ListSourceFindingsByOperation(ctx, tr.OperationID)
	return SourceSummary{
		Files: manifest.EntryCount, Bytes: tr.TotalBytes, Languages: []string{},
		ManifestSHA256: tr.ManifestSHA256, Findings: len(findings),
	}, nil
}

func (s *SourceService) ManifestForOperation(ctx context.Context, operationID string) (SourceSummary, []domain.SourceFinding, []string, error) {
	if s == nil || s.Store == nil {
		return SourceSummary{}, nil, nil, errors.New("partner: source service is not configured")
	}
	transfers, err := s.Store.ListSourceTransfersByOperation(ctx, strings.TrimSpace(operationID))
	if err != nil {
		return SourceSummary{}, nil, nil, err
	}
	findings, err := s.Store.ListSourceFindingsByOperation(ctx, strings.TrimSpace(operationID))
	if err != nil {
		return SourceSummary{}, nil, nil, err
	}
	summary := SourceSummary{Languages: []string{}, Findings: len(findings)}
	var artifactIDs []string
	for i, tr := range transfers {
		if i == 0 {
			summary.ManifestSHA256 = tr.ManifestSHA256
			summary.Bytes = tr.TotalBytes
		}
		if tr.ManifestEvidenceRef != "" {
			artifactIDs = append(artifactIDs, tr.ManifestEvidenceRef)
		}
		if tr.ArchiveEvidenceRef != "" {
			artifactIDs = append(artifactIDs, tr.ArchiveEvidenceRef)
		}
		if tr.ArchiveArtifactID != "" {
			artifactIDs = append(artifactIDs, tr.ArchiveArtifactID)
		}
	}
	if len(transfers) > 0 && s.Evidence != nil && transfers[0].ManifestEvidenceRef != "" {
		if m, merr := s.readManifest(ctx, transfers[0].ManifestEvidenceRef); merr == nil {
			summary.Files = m.EntryCount
		}
	}
	return summary, findings, artifactIDs, nil
}

func (s *SourceService) Handoff(ctx context.Context, transferID string, req HandoffRequest) (HandoffResult, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Whitebox == nil {
		return HandoffResult{}, errors.New("partner: source service is not configured")
	}
	tr, err := s.getTransfer(ctx, transferID)
	if err != nil {
		return HandoffResult{}, err
	}
	if tr.Status != "verified" || strings.TrimSpace(tr.ArchiveArtifactID) == "" || strings.TrimSpace(tr.ArchiveEvidenceRef) == "" {
		return HandoffResult{}, errors.New("partner: source transfer is not finalized")
	}
	caps, err := s.resolveCaps(ctx, tr.EngagementID)
	if err != nil {
		return HandoffResult{}, err
	}
	data, _, err := s.Artifacts.Read(ctx, tr.ArchiveArtifactID, caps.MaxTotalBytes+1)
	if err != nil {
		return HandoffResult{}, err
	}
	if int64(len(data)) > caps.MaxTotalBytes {
		return HandoffResult{}, ErrIngestArchiveTooLarge
	}
	tmpDir, err := os.MkdirTemp("", "pwnix-whitebox-*")
	if err != nil {
		return HandoffResult{}, err
	}
	defer os.RemoveAll(tmpDir)
	archivePath := filepath.Join(tmpDir, "source.zip")
	if err := os.WriteFile(archivePath, data, 0o600); err != nil {
		return HandoffResult{}, err
	}
	license := strings.TrimSpace(req.License)
	note := strings.TrimSpace(req.AuthorizationNote)
	assetName := strings.TrimSpace(req.SourceAssetName)
	if assetName == "" {
		assetName = tr.ID
	}
	res, err := s.Whitebox.IngestSanitizedSource(ctx, WhiteboxRequest{
		EngagementID: tr.EngagementID, OperationID: tr.OperationID,
		SourceAssetName: assetName, ArchiveName: assetName + ".zip",
		License: license, AuthorizationNote: note, Provenance: tr.ID, ArchivePath: archivePath,
	})
	if err != nil {
		tr.HandoffStatus = "failed"
		tr.HandoffError = err.Error()
		tr.UpdatedAt = s.now()
		_ = s.Store.UpdatePartnerSourceTransfer(ctx, *tr)
		return HandoffResult{}, err
	}
	meta, _ := json.Marshal(map[string]any{"operation_id": tr.OperationID, "source_asset_name": assetName, "provenance": tr.ID})
	tr.License = license
	tr.AuthorizationNote = note
	tr.SourceAssetID = res.SourceAssetID
	tr.HandoffStatus = res.Status
	tr.HandoffIndexedFiles = res.IndexedFiles
	tr.HandoffSkippedFiles = res.SkippedFiles
	tr.HandoffScannerFindings = res.ScannerFindings
	tr.HandoffError = res.IndexError
	tr.HandoffMetadataJSON = string(meta)
	tr.UpdatedAt = s.now()
	if err := s.Store.UpdatePartnerSourceTransfer(ctx, *tr); err != nil {
		return HandoffResult{}, err
	}
	return res, nil
}

package exfil

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

const (
	JobKeyMediaType          = "application/json"
	JobChunkMediaType        = "application/vnd.pwnix.m12-exfil+encrypted"
	JobManifestMediaType     = "application/json"
	defaultJobTTL            = 30 * time.Minute
	maxJobTTL                = 30 * 24 * time.Hour
	provenanceKeyPrefix      = "m12_exfil_job_key:"
	provenanceChunkPrefix    = "m12_exfil_chunk:"
	provenanceManifestPrefix = "m12_exfil_manifest:"
)

var (
	ErrNotOperator = errors.New("exfil: operator-only decrypt path")
	ErrJobState    = errors.New("exfil: invalid job state")
	ErrJobExpired  = errors.New("exfil: job expired")
	ErrJobNotEmpty = errors.New("exfil: job already exists")
)

// StageJobRequest describes one bounded real-file collection + encrypted
// staging job. PauseAfterChunks is used for resumable bounded staging; 0
// stages all chunks and finalizes the manifest.
type StageJobRequest struct {
	JobID            string
	EngagementID     string
	RunID            string
	OperationID      string
	TargetID         string
	ImplantID        string
	DestinationID    string
	Source           FileSource
	Policy           RealCollectionPolicy
	ChunkSize        int
	MaxChunks        int
	TTL              time.Duration
	PauseAfterChunks int
}

type ResumeOptions struct {
	ChunkSize        int
	MaxChunks        int
	PauseAfterChunks int
}

type StagedJob struct {
	JobID              string              `json:"job_id"`
	EngagementID       string              `json:"engagement_id"`
	RunID              string              `json:"run_id"`
	KeyID              string              `json:"key_id"`
	ManifestArtifactID string              `json:"manifest_artifact_id,omitempty"`
	ManifestSHA256     string              `json:"manifest_sha256,omitempty"`
	TotalBytes         int64               `json:"total_bytes"`
	ChunkCount         int                 `json:"chunk_count"`
	Files              []CollectedFileMeta `json:"files,omitempty"`
	Chunks             []ChunkManifest     `json:"chunks,omitempty"`
	ExpiresAt          time.Time           `json:"expires_at"`
	Status             string              `json:"status"`
	Resumed            bool                `json:"resumed,omitempty"`
}

type DecryptedFile struct {
	Path string
	Data []byte
}

type OperatorDecryptResult struct {
	JobID string
	Files []DecryptedFile
}

// JobService owns per-job sealed keys, encrypted chunk artifacts, chunk
// manifests, resumable staging and the operator-only decrypt path.
type JobService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Sealer    *secrets.Sealer
	Now       func() time.Time
}

func NewJobService(st *store.Store, arts *artifacts.Store, sealer *secrets.Sealer, now func() time.Time) (*JobService, error) {
	if st == nil || arts == nil || sealer == nil {
		return nil, errors.New("exfil: job service store/artifacts/sealer are required")
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &JobService{Store: st, Artifacts: arts, Sealer: sealer, Now: now}, nil
}

func (s *JobService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func validateJobRequest(req StageJobRequest) error {
	for _, pair := range []struct{ name, value string }{
		{"engagement_id", req.EngagementID}, {"run_id", req.RunID}, {"target_id", req.TargetID},
		{"destination_id", req.DestinationID},
	} {
		if err := validateStageID(pair.name, pair.value); err != nil {
			return err
		}
	}
	for _, optional := range []string{req.JobID, req.OperationID, req.ImplantID} {
		if optional != "" {
			if err := validateStageID("id", optional); err != nil {
				return err
			}
		}
	}
	if _, ok := LookupDestination(req.DestinationID); !ok {
		return fmt.Errorf("%w: %q", ErrUnknownDestination, req.DestinationID)
	}
	if req.Source == nil {
		return errors.New("exfil: file source is required")
	}
	if err := req.Policy.Validate(); err != nil {
		return err
	}
	if req.PauseAfterChunks < 0 {
		return errors.New("exfil: pause_after_chunks must be non-negative")
	}
	return nil
}

func normalizeChunkSize(v int) (int, error) {
	if v == 0 {
		return DefaultChunkBytes, nil
	}
	if v < 1024 || v > MaxChunkBytesReal {
		return 0, errors.New("exfil: chunk size must be in [1024,262144]")
	}
	return v, nil
}

func newJobID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "exfiljob_" + hex.EncodeToString(buf), nil
}

func (s *JobService) appendEvent(ctx context.Context, req StageJobRequest, jobID, kind string, extra map[string]any) error {
	payload := map[string]any{
		"job_id": jobID, "engagement_id": req.EngagementID, "run_id": req.RunID,
		"target_id": req.TargetID, "destination_id": req.DestinationID,
	}
	for k, v := range extra {
		payload[k] = v
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID: &req.RunID, Ts: s.now(), Kind: kind, ActorType: "operator", ActorID: "m12-exfil",
		NodeID: req.TargetID, PayloadJSON: string(raw),
	})
	return err
}

func (s *JobService) keyArtifact(ctx context.Context, jobID string) (*domain.Artifact, error) {
	list, err := s.Store.ListArtifactsByProvenancePrefix(ctx, provenanceKeyPrefix+jobID)
	if err != nil {
		return nil, err
	}
	if len(list) != 1 {
		return nil, fmt.Errorf("%w: expected one sealed job key artifact", ErrJobState)
	}
	return &list[0], nil
}

func (s *JobService) manifestArtifact(ctx context.Context, jobID string) (*domain.Artifact, error) {
	list, err := s.Store.ListArtifactsByProvenancePrefix(ctx, provenanceManifestPrefix+jobID)
	if err != nil {
		return nil, err
	}
	if len(list) != 1 {
		return nil, fmt.Errorf("%w: expected one staged manifest artifact", ErrJobState)
	}
	return &list[0], nil
}

func (s *JobService) loadSealedKey(ctx context.Context, job *domain.APTExfilJob) (JobKeyEnvelope, error) {
	raw, _, err := s.Artifacts.Read(ctx, job.EncryptionKeyRef, 64<<10)
	if err != nil {
		return JobKeyEnvelope{}, fmt.Errorf("%w: read sealed key: %v", ErrJobState, err)
	}
	env, err := UnmarshalJobKeyEnvelope(raw)
	if err != nil {
		return JobKeyEnvelope{}, err
	}
	if env.JobID != job.ID || env.EngagementID != job.EngagementID {
		return JobKeyEnvelope{}, fmt.Errorf("%w: sealed key binding mismatch", ErrJobState)
	}
	return env, nil
}

func plannedChunksForFiles(key []byte, keyID string, files []CollectedFile, chunkSize, maxChunks int) ([]StagedChunk, error) {
	var planned []StagedChunk
	for _, f := range files {
		chunks, err := EncryptFileChunks(key, keyID, f.Path, f.Data, chunkSize, maxChunks-len(planned))
		if err != nil {
			return nil, err
		}
		for _, c := range chunks {
			c.Index = len(planned)
			planned = append(planned, c)
		}
	}
	if len(planned) == 0 || len(planned) > MaxRealChunks {
		return nil, ErrExfilSize
	}
	return planned, nil
}

// stage implements both fresh staging and resume with the same deterministic
// plan. Existing chunk rows are validated and skipped; missing chunks are
// staged. PauseAfterChunks>0 leaves the job paused for a later ResumeStage.
func (s *JobService) stage(ctx context.Context, req StageJobRequest, existingJob *domain.APTExfilJob, chunkSize, maxChunks int, resumed bool) (StagedJob, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Sealer == nil {
		return StagedJob{}, errors.New("exfil: job service is not configured")
	}
	if err := req.Policy.Validate(); err != nil {
		return StagedJob{}, err
	}
	files, err := CollectReal(ctx, req.Source, req.Policy)
	if err != nil {
		return StagedJob{}, err
	}
	if len(files) == 0 {
		return StagedJob{}, errors.New("exfil: no files matched collection policy")
	}
	var totalBytes int64
	fileMeta := make([]CollectedFileMeta, 0, len(files))
	for _, f := range files {
		totalBytes += int64(len(f.Data))
		if totalBytes > MaxRealTotalBytes {
			return StagedJob{}, ErrExfilSize
		}
		fileMeta = append(fileMeta, f.Meta())
	}
	now := s.now()
	ttl := req.TTL
	if ttl == 0 {
		ttl = defaultJobTTL
	}
	if ttl < time.Minute || ttl > maxJobTTL {
		return StagedJob{}, errors.New("exfil: job ttl must be between 1m and 30d")
	}
	var jobID string
	var key []byte
	var keyID string
	var createdAt, expiresAt time.Time
	var existingChunks []domain.APTExfilChunk
	if existingJob != nil {
		jobID = existingJob.ID
		if existingJob.Status == "aborted" || existingJob.Status == "failed" {
			return StagedJob{}, fmt.Errorf("%w: job is %s", ErrJobState, existingJob.Status)
		}
		env, err := s.loadSealedKey(ctx, existingJob)
		if err != nil {
			return StagedJob{}, err
		}
		key, err = OpenJobKey(s.Sealer, env, now)
		if err != nil {
			if errors.Is(err, ErrJobExpired) || errors.Is(err, ErrExfilKeyExpired) {
				return StagedJob{}, ErrJobExpired
			}
			return StagedJob{}, err
		}
		defer zeroExfilBytes(key)
		keyID = env.KeyID
		createdAt = env.CreatedAt
		expiresAt = env.ExpiresAt
		existingChunks, err = s.Store.ListAPTExfilChunks(ctx, jobID)
		if err != nil {
			return StagedJob{}, err
		}
	} else {
		if req.JobID == "" {
			id, err := newJobID()
			if err != nil {
				return StagedJob{}, err
			}
			jobID = id
		} else {
			jobID = req.JobID
		}
		if _, err := s.Store.GetAPTExfilJob(ctx, jobID); err == nil {
			return StagedJob{}, ErrJobNotEmpty
		} else if !errors.Is(err, store.ErrNotFound) {
			return StagedJob{}, err
		}
		var env JobKeyEnvelope
		key, env, err = GenerateJobKey(s.Sealer, req.EngagementID, jobID, now, ttl)
		if err != nil {
			return StagedJob{}, err
		}
		defer zeroExfilBytes(key)
		keyID = env.KeyID
		createdAt = env.CreatedAt
		expiresAt = env.ExpiresAt
		envBytes, err := MarshalJobKeyEnvelope(env)
		if err != nil {
			return StagedJob{}, err
		}
		keyArt, err := s.Artifacts.Put(ctx, req.RunID, provenanceKeyPrefix+jobID, domain.ArtifactGenerated, JobKeyMediaType, envBytes)
		if err != nil {
			return StagedJob{}, err
		}
		jobRow := domain.APTExfilJob{
			ID: jobID, EngagementID: req.EngagementID, RunID: req.RunID, TargetID: req.TargetID,
			ImplantID: req.ImplantID, DestinationID: req.DestinationID, Status: "running",
			EncryptionKeyRef: keyArt.ID, CreatedAt: now, UpdatedAt: now,
		}
		if err := s.Store.CreateAPTExfilJob(ctx, jobRow); err != nil {
			_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, keyArt.ID)
			return StagedJob{}, err
		}
	}
	planned, err := plannedChunksForFiles(key, keyID, files, chunkSize, maxChunks)
	if err != nil {
		return StagedJob{}, err
	}
	// Validate already-staged chunks and identify satisfied indexes.
	satisfied := map[int]bool{}
	for _, row := range existingChunks {
		idx := int(row.ChunkIndex)
		if idx < 0 || idx >= len(planned) {
			return StagedJob{}, fmt.Errorf("%w: unexpected existing chunk index %d", ErrExfilTamper, idx)
		}
		p := planned[idx]
		if row.SHA256 != p.SHA256 || row.CiphertextSHA256 == "" || !isHexSHA256Real(row.CiphertextSHA256) {
			return StagedJob{}, fmt.Errorf("%w: existing chunk %d plaintext metadata mismatch", ErrExfilTamper, idx)
		}
		data, _, rerr := s.Artifacts.Read(ctx, row.ArtifactID, int64(MaxChunkBytesReal*2))
		if rerr != nil {
			return StagedJob{}, fmt.Errorf("%w: existing chunk artifact %d unavailable", ErrJobState, idx)
		}
		sum := sha256.Sum256(data)
		if !stringsEqualHex(hex.EncodeToString(sum[:]), row.CiphertextSHA256) {
			return StagedJob{}, fmt.Errorf("%w: existing chunk artifact %d tampered", ErrExfilTamper, idx)
		}
		// Existing chunk ciphertext is preserved as-is (random AEAD nonce);
		// only its manifest descriptor is bound to the stored ciphertext hash.
		planned[idx].EncryptedSHA256 = row.CiphertextSHA256
		planned[idx].Encrypted = data
		satisfied[idx] = true
	}
	if err := s.Store.UpdateAPTExfilJobProgress(ctx, jobID, "running", totalBytes, int64(len(satisfied)), "", now); err != nil {
		return StagedJob{}, err
	}
	stagedNow := 0
	for i, p := range planned {
		if satisfied[i] {
			continue
		}
		if req.PauseAfterChunks > 0 && stagedNow >= req.PauseAfterChunks {
			// Pause before staging the next chunk; resume later.
			break
		}
		if err := ctx.Err(); err != nil {
			return StagedJob{}, err
		}
		prov := provenanceChunkPrefix + jobID + ":" + strconv.Itoa(i)
		art, err := s.Artifacts.Put(ctx, req.RunID, prov, domain.ArtifactGenerated, JobChunkMediaType, p.Encrypted)
		if err != nil {
			return StagedJob{}, err
		}
		row := domain.APTExfilChunk{
			ID: "chunk_" + jobID + "_" + strconv.Itoa(i), JobID: jobID, ChunkIndex: int64(i),
			SizeBytes: int64(len(p.Encrypted)), SHA256: p.SHA256,
			CiphertextSHA256: p.EncryptedSHA256, ArtifactID: art.ID, Status: "pending",
			CreatedAt: now, UpdatedAt: now,
		}
		if err := s.Store.CreateAPTExfilChunk(ctx, row); err != nil {
			_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
			return StagedJob{}, err
		}
		satisfied[i] = true
		stagedNow++
	}
	// Compute staged counts/bytes.
	stagedCount := len(satisfied)
	var stagedBytes int64
	for i := range planned {
		if satisfied[i] {
			stagedBytes += planned[i].Length
		}
	}
	if stagedCount < len(planned) {
		if err := s.Store.UpdateAPTExfilJobProgress(ctx, jobID, "paused", stagedBytes, int64(stagedCount), "", now); err != nil {
			return StagedJob{}, err
		}
		_ = s.appendEvent(ctx, req, jobID, "m12_exfil_job_paused", map[string]any{
			"staged_chunks": stagedCount, "total_chunks": len(planned), "key_id": keyID,
		})
		return StagedJob{
			JobID: jobID, EngagementID: req.EngagementID, RunID: req.RunID, KeyID: keyID,
			TotalBytes: stagedBytes, ChunkCount: stagedCount, Files: fileMeta,
			ExpiresAt: expiresAt, Status: "paused", Resumed: resumed,
		}, nil
	}
	manifest, err := BuildStagedManifest(req, jobID, keyID, fileMeta, planned, chunkSize, createdAt, expiresAt)
	if err != nil {
		return StagedJob{}, err
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return StagedJob{}, err
	}
	sum := sha256.Sum256(manifestRaw)
	manifestSHA := hex.EncodeToString(sum[:])
	manifestArt, err := s.Artifacts.Put(ctx, req.RunID, provenanceManifestPrefix+jobID, domain.ArtifactGenerated, JobManifestMediaType, manifestRaw)
	if err != nil {
		return StagedJob{}, err
	}
	if err := s.Store.UpdateAPTExfilJobProgress(ctx, jobID, "completed", manifest.TotalBytes, int64(manifest.ChunkCount), manifestSHA, now); err != nil {
		return StagedJob{}, err
	}
	eventKind := "m12_exfil_job_staged"
	if resumed {
		eventKind = "m12_exfil_job_resumed"
	}
	_ = s.appendEvent(ctx, req, jobID, eventKind, map[string]any{
		"key_id": keyID, "manifest_artifact_id": manifestArt.ID, "manifest_sha256": manifestSHA,
		"chunk_count": manifest.ChunkCount, "total_bytes": manifest.TotalBytes,
	})
	return StagedJob{
		JobID: jobID, EngagementID: req.EngagementID, RunID: req.RunID, KeyID: keyID,
		ManifestArtifactID: manifestArt.ID, ManifestSHA256: manifestSHA,
		TotalBytes: manifest.TotalBytes, ChunkCount: manifest.ChunkCount, Files: manifest.Files,
		Chunks: manifest.Chunks, ExpiresAt: expiresAt, Status: "completed", Resumed: resumed,
	}, nil
}

// Stage collects real files, encrypts compressed chunks with a sealed per-job
// key, persists chunk artifacts/rows and finalizes the staged manifest. With
// PauseAfterChunks>0 it persists a paused resumable job state.
func (s *JobService) Stage(ctx context.Context, req StageJobRequest) (StagedJob, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateJobRequest(req); err != nil {
		return StagedJob{}, err
	}
	chunkSize, err := normalizeChunkSize(req.ChunkSize)
	if err != nil {
		return StagedJob{}, err
	}
	maxChunks := req.MaxChunks
	if maxChunks <= 0 || maxChunks > MaxRealChunks {
		maxChunks = MaxRealChunks
	}
	return s.stage(ctx, req, nil, chunkSize, maxChunks, false)
}

// ResumeStage resumes a paused/partially staged job using the same sealed job
// key, validates existing chunk artifacts, stages missing chunks and finalizes
// the manifest when complete.
func (s *JobService) ResumeStage(ctx context.Context, jobID string, req StageJobRequest, opts ResumeOptions) (StagedJob, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateStageID("job_id", jobID); err != nil {
		return StagedJob{}, err
	}
	job, err := s.Store.GetAPTExfilJob(ctx, jobID)
	if err != nil {
		return StagedJob{}, err
	}
	if job.Status == "completed" {
		art, err := s.manifestArtifact(ctx, jobID)
		if err != nil {
			return StagedJob{}, err
		}
		raw, _, err := s.Artifacts.Read(ctx, art.ID, maxStagedManifestBytes)
		if err != nil {
			return StagedJob{}, err
		}
		sum := sha256.Sum256(raw)
		if !stringsEqualHex(hex.EncodeToString(sum[:]), job.ManifestSHA256) {
			return StagedJob{}, fmt.Errorf("%w: manifest artifact hash mismatch", ErrExfilTamper)
		}
		m, err := DecodeStagedManifest(raw)
		if err != nil {
			return StagedJob{}, err
		}
		env, err := s.loadSealedKey(ctx, job)
		if err != nil {
			return StagedJob{}, err
		}
		return StagedJob{
			JobID: job.ID, EngagementID: job.EngagementID, RunID: job.RunID, KeyID: env.KeyID,
			ManifestArtifactID: art.ID, ManifestSHA256: job.ManifestSHA256,
			TotalBytes: m.TotalBytes, ChunkCount: m.ChunkCount, Files: m.Files, Chunks: m.Chunks,
			ExpiresAt: m.ExpiresAt, Status: "completed", Resumed: true,
		}, nil
	}
	// Use persisted job identity to prevent cross-job/cross-engagement drift.
	req.JobID = job.ID
	req.EngagementID = job.EngagementID
	req.RunID = job.RunID
	req.TargetID = job.TargetID
	req.ImplantID = job.ImplantID
	req.DestinationID = job.DestinationID
	req.PauseAfterChunks = opts.PauseAfterChunks
	if err := validateJobRequest(req); err != nil {
		return StagedJob{}, err
	}
	chunkSize, err := normalizeChunkSize(opts.ChunkSize)
	if err != nil {
		return StagedJob{}, err
	}
	maxChunks := opts.MaxChunks
	if maxChunks <= 0 || maxChunks > MaxRealChunks {
		maxChunks = MaxRealChunks
	}
	return s.stage(ctx, req, job, chunkSize, maxChunks, true)
}

// DecryptOperator is the operator-only decrypt path. It requires actor
// exactly "operator", validates manifest/chunk hashes and AEAD authentication,
// and emits metadata-only audit events (never plaintext or key material).
func (s *JobService) DecryptOperator(ctx context.Context, jobID, actor string) (OperatorDecryptResult, error) {
	var zero OperatorDecryptResult
	if ctx == nil {
		ctx = context.Background()
	}
	if actor != "operator" {
		return zero, ErrNotOperator
	}
	if err := validateStageID("job_id", jobID); err != nil {
		return zero, err
	}
	job, err := s.Store.GetAPTExfilJob(ctx, jobID)
	if err != nil {
		return zero, err
	}
	if job.Status != "completed" {
		return zero, fmt.Errorf("%w: job status is %s", ErrJobState, job.Status)
	}
	art, err := s.manifestArtifact(ctx, jobID)
	if err != nil {
		return zero, err
	}
	raw, _, err := s.Artifacts.Read(ctx, art.ID, maxStagedManifestBytes)
	if err != nil {
		return zero, err
	}
	sum := sha256.Sum256(raw)
	if !stringsEqualHex(hex.EncodeToString(sum[:]), job.ManifestSHA256) {
		return zero, fmt.Errorf("%w: manifest hash mismatch", ErrExfilTamper)
	}
	manifest, err := DecodeStagedManifest(raw)
	if err != nil {
		return zero, err
	}
	if manifest.JobID != job.ID || manifest.EngagementID != job.EngagementID || manifest.KeyID == "" {
		return zero, fmt.Errorf("%w: manifest job binding mismatch", ErrExfilTamper)
	}
	env, err := s.loadSealedKey(ctx, job)
	if err != nil {
		return zero, err
	}
	if env.KeyID != manifest.KeyID {
		return zero, fmt.Errorf("%w: manifest key_id mismatch", ErrExfilTamper)
	}
	key, err := OpenJobKey(s.Sealer, env, s.now())
	if err != nil {
		if errors.Is(err, ErrJobExpired) || errors.Is(err, ErrExfilKeyExpired) {
			return zero, ErrJobExpired
		}
		return zero, err
	}
	defer zeroExfilBytes(key)
	rows, err := s.Store.ListAPTExfilChunks(ctx, jobID)
	if err != nil {
		return zero, err
	}
	if len(rows) != manifest.ChunkCount {
		return zero, fmt.Errorf("%w: chunk row count mismatch", ErrExfilTamper)
	}
	byPath := map[string][]byte{}
	for i, mc := range manifest.Chunks {
		row := rows[i]
		if row.ChunkIndex != int64(i) || row.SHA256 != mc.SHA256 || row.CiphertextSHA256 != mc.EncryptedSHA256 {
			return zero, fmt.Errorf("%w: chunk row %d does not match manifest", ErrExfilTamper, i)
		}
		data, _, aerr := s.Artifacts.Read(ctx, row.ArtifactID, int64(MaxChunkBytesReal*2))
		if aerr != nil {
			return zero, fmt.Errorf("%w: chunk artifact %d unavailable", ErrExfilTamper, i)
		}
		ctSum := sha256.Sum256(data)
		if !stringsEqualHex(hex.EncodeToString(ctSum[:]), mc.EncryptedSHA256) {
			return zero, fmt.Errorf("%w: chunk artifact %d hash mismatch", ErrExfilTamper, i)
		}
		plain, derr := DecryptBlob(key, mc.KeyID, data, mc.SHA256, MaxRealFileBytes)
		if derr != nil {
			return zero, derr
		}
		if int64(len(plain)) != mc.Length {
			return zero, fmt.Errorf("%w: chunk length mismatch", ErrExfilTamper)
		}
		byPath[mc.Path] = append(byPath[mc.Path], plain...)
	}
	files := make([]DecryptedFile, 0, len(manifest.Files))
	var total int64
	for _, fm := range manifest.Files {
		data, ok := byPath[fm.Path]
		if !ok {
			return zero, fmt.Errorf("%w: missing reconstructed file", ErrExfilTamper)
		}
		if int64(len(data)) != fm.Size {
			return zero, fmt.Errorf("%w: reconstructed file size mismatch", ErrExfilTamper)
		}
		fs := sha256.Sum256(data)
		if !stringsEqualHex(hex.EncodeToString(fs[:]), fm.SHA256) {
			return zero, fmt.Errorf("%w: reconstructed file sha mismatch", ErrExfilTamper)
		}
		total += int64(len(data))
		files = append(files, DecryptedFile{Path: fm.Path, Data: data})
	}
	req := StageJobRequest{EngagementID: job.EngagementID, RunID: job.RunID, TargetID: job.TargetID, DestinationID: job.DestinationID}
	_ = s.appendEvent(ctx, req, job.ID, "m12_exfil_job_decrypted", map[string]any{
		"key_id": manifest.KeyID, "file_count": len(files), "total_bytes": total,
		"manifest_sha256": job.ManifestSHA256,
	})
	return OperatorDecryptResult{JobID: job.ID, Files: files}, nil
}

// PurgeExpired removes artifacts for expired jobs and marks them aborted.
func (s *JobService) PurgeExpired(ctx context.Context, engagementID string, now time.Time) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = s.now()
	}
	jobs, err := s.Store.ListAPTExfilJobsByEngagement(ctx, engagementID)
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, job := range jobs {
		if job.Status == "aborted" {
			continue
		}
		env, err := s.loadSealedKey(ctx, &job)
		if err != nil {
			return purged, err
		}
		if now.UTC().Before(env.ExpiresAt) {
			continue
		}
		rows, err := s.Store.ListAPTExfilChunks(ctx, job.ID)
		if err != nil {
			return purged, err
		}
		// Detach chunk artifact references before unreferenced-artifact deletion
		// so the retention-reference registry does not preserve ciphertext rows.
		if err := s.Store.ClearAPTExfilChunkArtifacts(ctx, job.ID); err != nil {
			return purged, err
		}
		for _, row := range rows {
			_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, row.ArtifactID)
		}
		if arts, err := s.Store.ListArtifactsByProvenancePrefix(ctx, provenanceManifestPrefix+job.ID); err == nil {
			for _, a := range arts {
				_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, a.ID)
			}
		}
		if arts, err := s.Store.ListArtifactsByProvenancePrefix(ctx, provenanceKeyPrefix+job.ID); err == nil {
			for _, a := range arts {
				_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, a.ID)
			}
		}
		if err := s.Store.UpdateAPTExfilJobProgress(ctx, job.ID, "aborted", job.TotalBytes, job.ChunkCount, job.ManifestSHA256, now); err != nil {
			return purged, err
		}
		req := StageJobRequest{EngagementID: job.EngagementID, RunID: job.RunID, TargetID: job.TargetID, DestinationID: job.DestinationID}
		_ = s.appendEvent(ctx, req, job.ID, "m12_exfil_job_expired", map[string]any{"key_id": env.KeyID})
		purged++
	}
	return purged, nil
}

var _ = strings.TrimSpace

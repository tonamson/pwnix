// Package metrics builds a read-only operational health snapshot from
// aggregate store counters and bounded filesystem metadata scans. It never
// calls the network, reads file contents, or emits paths, identifiers,
// payloads, or secrets.
package metrics

import (
	"context"
	"errors"
	"sync"
	"time"

	"pwnix/internal/store"
)

const (
	// DefaultVerifyCacheTTL bounds how often Snapshot re-verifies the event
	// hash chain when VerifyCacheTTL is unset.
	DefaultVerifyCacheTTL = 15 * time.Second
	// DefaultMaxWalkEntries bounds total regular-file entries inspected by
	// the storage scan when MaxWalkEntries is unset.
	DefaultMaxWalkEntries = 100000

	chainVerificationFailedMessage = "event chain verification failed"
)

type WorkersMetrics struct {
	ActiveLeaseOwners int64 `json:"active_lease_owners"`
	ExpiredLeases     int64 `json:"expired_leases"`
}

type DatasetBlobMetrics struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
}

type CaptureMetrics struct {
	LLMCalls       store.LLMCallOperationalCounts       `json:"llm_calls"`
	Trajectories   int64                                `json:"trajectories"`
	Steps          int64                                `json:"steps"`
	Knowledge      store.KnowledgeOperationalCounts     `json:"knowledge"`
	DatasetExports store.DatasetExportOperationalCounts `json:"dataset_exports"`
	DatasetBlobs   DatasetBlobMetrics                   `json:"dataset_blobs"`
}

type EventsMetrics struct {
	Total      int64  `json:"total"`
	LastSeq    int64  `json:"last_seq"`
	ChainOK    bool   `json:"chain_ok"`
	ChainError string `json:"chain_error"`
}

type StorageMetrics struct {
	DBBytes           int64 `json:"db_bytes"`
	WALBytes          int64 `json:"wal_bytes"`
	SHMBytes          int64 `json:"shm_bytes"`
	LogsBytes         int64 `json:"logs_bytes"`
	LogFiles          int64 `json:"log_files"`
	ArtifactsBytes    int64 `json:"artifacts_bytes"`
	ArtifactsFiles    int64 `json:"artifacts_files"`
	BackupsBytes      int64 `json:"backups_bytes"`
	BackupsFiles      int64 `json:"backups_files"`
	DatasetBlobsBytes int64 `json:"dataset_blobs_bytes"`
	DatasetBlobsFiles int64 `json:"dataset_blobs_files"`
	DataDirBytes      int64 `json:"data_dir_bytes"`
	DiskTotalBytes    int64 `json:"disk_total_bytes"`
	DiskFreeBytes     int64 `json:"disk_free_bytes"`
	DiskSupported     bool  `json:"disk_supported"`
	Truncated         bool  `json:"truncated"`
}

// Snapshot is the JSON payload returned by GET /api/v1/metrics/operational.
// It contains only aggregate counters, fixed status maps, and filesystem byte
// totals. No absolute paths, row/worker IDs, event payloads, log/artifact
// contents, provider keys, Telegram tokens, cloud account names/endpoints, or
// raw database errors are ever included.
type Snapshot struct {
	GeneratedAt   time.Time                            `json:"generated_at"`
	Runs          store.RunOperationalCounts           `json:"runs"`
	Jobs          store.JobOperationalCounts           `json:"jobs"`
	Workers       WorkersMetrics                       `json:"workers"`
	Approvals     store.ApprovalOperationalCounts      `json:"approvals"`
	Usage         store.UsageOperationalCounts         `json:"usage"`
	KB            store.KBOperationalCounts            `json:"kb"`
	Curator       store.CuratorOperationalCounts       `json:"curator"`
	Reports       store.ReportsOperationalCounts       `json:"reports"`
	Research      store.ResearchOperationalCounts      `json:"research"`
	Capture       CaptureMetrics                       `json:"capture"`
	Notifications store.NotificationsOperationalCounts `json:"notifications"`
	L3            store.L3OperationalCounts            `json:"l3"`
	CloudLab      store.CloudLabOperationalCounts      `json:"cloud_lab"`
	Events        EventsMetrics                        `json:"events"`
	Security      map[string]int64                     `json:"security"`
	Storage       StorageMetrics                       `json:"storage"`
}

// Service builds operational snapshots. DataDir/LogDir/BackupDir/
// ArtifactsDir/DatasetDir identify managed directories; empty subdirs default
// under DataDir. The service holds only aggregate metadata in memory.
type Service struct {
	Store          *store.Store
	DataDir        string
	LogDir         string
	BackupDir      string
	ArtifactsDir   string
	DatasetDir     string
	Now            func() time.Time
	VerifyCacheTTL time.Duration
	MaxWalkEntries int

	chainMu        sync.Mutex
	chainChecked   bool
	chainCheckedAt time.Time
	chainOK        bool
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) verifyCacheTTL() time.Duration {
	if s != nil && s.VerifyCacheTTL > 0 {
		return s.VerifyCacheTTL
	}
	return DefaultVerifyCacheTTL
}

func (s *Service) maxWalkEntries() int {
	if s != nil && s.MaxWalkEntries > 0 {
		return s.MaxWalkEntries
	}
	return DefaultMaxWalkEntries
}

func (s *Service) verifyChain(ctx context.Context, now time.Time) (bool, string, error) {
	ttl := s.verifyCacheTTL()

	s.chainMu.Lock()
	defer s.chainMu.Unlock()

	if s.chainChecked && !now.Before(s.chainCheckedAt) && now.Sub(s.chainCheckedAt) < ttl {
		if s.chainOK {
			return true, "", nil
		}
		return false, chainVerificationFailedMessage, nil
	}
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	if err := s.Store.VerifyEventChain(ctx); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, "", ctxErr
		}
		s.chainChecked = true
		s.chainCheckedAt = now
		s.chainOK = false
		return false, chainVerificationFailedMessage, nil
	}
	s.chainChecked = true
	s.chainCheckedAt = now
	s.chainOK = true
	return true, "", nil
}

// Snapshot returns one operational health snapshot. A missing phase schema is
// propagated as store.ErrMetricsSchemaMissing (no partial/fabricated zeros).
// Event chain verification failures are reported as chain_ok=false with a
// sanitized chain_error and never leak raw hashes, payloads, or DB errors.
func (s *Service) Snapshot(ctx context.Context) (Snapshot, error) {
	var out Snapshot
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return out, errors.New("metrics: store is not configured")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	now := s.nowUTC()
	counts, err := s.Store.OperationalCounts(ctx, now)
	if err != nil {
		return out, err
	}
	chainOK, chainErr, err := s.verifyChain(ctx, now)
	if err != nil {
		return out, err
	}
	storage, err := s.scanStorage(ctx)
	if err != nil {
		return out, err
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}

	out = Snapshot{
		GeneratedAt: now,
		Runs:        counts.Runs,
		Jobs:        counts.Jobs,
		Workers: WorkersMetrics{
			ActiveLeaseOwners: counts.Jobs.ActiveLeaseOwners,
			ExpiredLeases:     counts.Jobs.ExpiredLeases,
		},
		Approvals:     counts.Approvals,
		Usage:         counts.Usage,
		KB:            counts.KB,
		Curator:       counts.Curator,
		Reports:       counts.Reports,
		Research:      counts.Research,
		Notifications: counts.Notifications,
		L3:            counts.L3,
		CloudLab:      counts.CloudLab,
		Capture: CaptureMetrics{
			LLMCalls:       counts.Capture.LLMCalls,
			Trajectories:   counts.Capture.Trajectories,
			Steps:          counts.Capture.Steps,
			Knowledge:      counts.Capture.Knowledge,
			DatasetExports: counts.Capture.DatasetExports,
			DatasetBlobs: DatasetBlobMetrics{
				Files: storage.DatasetBlobsFiles,
				Bytes: storage.DatasetBlobsBytes,
			},
		},
		Events: EventsMetrics{
			Total:      counts.Events.Total,
			LastSeq:    counts.Events.LastSeq,
			ChainOK:    chainOK,
			ChainError: chainErr,
		},
		Security: counts.Security,
		Storage:  storage,
	}
	if out.Security == nil {
		out.Security = map[string]int64{}
	}
	return out, nil
}

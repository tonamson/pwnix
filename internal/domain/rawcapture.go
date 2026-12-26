package domain

import "context"

// RawCaptureSink is the neutral M11 hook placed before M9 redaction/artifact
// storage. RawFlagRef.ArtifactID is the M11 raw-capture evidence artifact ID,
// distinct from M9's redacted CollectResult.ArtifactID.
type RawFlagRef struct {
	ArtifactID string
	SHA256     string
	SizeBytes  int64
}

type RawCaptureRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	OperationID  string
	CollectionID string
	Path         string
	Data         []byte
}

type RawCaptureSink interface {
	CaptureRaw(ctx context.Context, req RawCaptureRequest) (RawFlagRef, error)
}

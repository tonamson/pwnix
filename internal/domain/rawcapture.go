package domain

import "context"

type RawFlagRef struct {
	FlagID     string
	ArtifactID string
	SHA256     string
	Size       int64
	SizeBytes  int64
}

type RawCaptureRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	OperationID  string
	CollectionID string
	RemotePath   string
	Path         string
	MaxBytes     int64
	Purpose      string
	Data         []byte
}

type RawCaptureSink interface {
	CaptureRaw(ctx context.Context, req RawCaptureRequest) (RawFlagRef, error)
}

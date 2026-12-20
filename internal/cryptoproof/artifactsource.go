package cryptoproof

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/platformapp"
	"pwnix/internal/store"
)

// ArtifactSource resolves an engagement's artifacts to bounded bytes.
type ArtifactSource interface {
	List(ctx context.Context, engagementID string) ([]ArtifactRef, error)
	Open(ctx context.Context, artifactID string) ([]byte, error)
}

// KeySource lists and opens key/config/dump artifacts by source kind.
type KeySource interface {
	List(ctx context.Context, engagementID, sourceKind string) ([]ArtifactRef, error)
	Open(ctx context.Context, ref ArtifactRef) ([]byte, error)
}

// ArtifactRef identifies one source artifact without exposing host paths.
type ArtifactRef struct {
	ID         string
	SourceKind string
	SourceRef  string
	Path       string
	MediaType  string
}

// V4ArtifactSource adapts V4 validated app artifacts + artifacts.Store.Read to
// ArtifactSource. Only same-engagement validated app artifacts are listed and
// opened; content is re-hashed before returning bytes and nothing is executed.
type V4ArtifactSource struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Service   *platformapp.ArtifactService
	MaxBytes  int64
}

// NewV4ArtifactSource constructs a V4 app-artifact adapter.
func NewV4ArtifactSource(st *store.Store, art *artifacts.Store, svc *platformapp.ArtifactService) *V4ArtifactSource {
	return &V4ArtifactSource{Store: st, Artifacts: art, Service: svc}
}

func appArtifactMediaType(app domain.AppArtifact) string {
	var meta struct {
		MediaType string `json:"media_type"`
	}
	if strings.TrimSpace(app.MetadataJSON) != "" {
		if err := json.Unmarshal([]byte(app.MetadataJSON), &meta); err == nil {
			if strings.TrimSpace(meta.MediaType) != "" {
				return meta.MediaType
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(app.Kind)) {
	case "apk":
		return "application/vnd.android.package-archive"
	case "zip":
		return "application/zip"
	case "asar":
		return "application/x-electron-asar"
	default:
		return "application/octet-stream"
	}
}

func (s *V4ArtifactSource) List(ctx context.Context, engagementID string) ([]ArtifactRef, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return nil, errors.New("cryptoproof: v4 artifact source is not configured")
	}
	if strings.TrimSpace(engagementID) == "" {
		return nil, errors.New("cryptoproof: engagement_id is required")
	}
	apps, err := s.Store.ListAppArtifacts(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	refs := make([]ArtifactRef, 0, len(apps))
	for _, app := range apps {
		if app.EngagementID != engagementID || app.Status != domain.AppArtifactValidated {
			continue
		}
		if strings.TrimSpace(app.ArtifactID) == "" {
			continue
		}
		sourceRef := app.ArtifactID
		if strings.TrimSpace(sourceRef) == "" {
			sourceRef = app.Filename
		}
		refs = append(refs, ArtifactRef{
			ID:         app.ID,
			SourceKind: string(domain.SourceAppArtifact),
			SourceRef:  sourceRef,
			Path:       app.Filename,
			MediaType:  appArtifactMediaType(app),
		})
	}
	return refs, nil
}

// OpenForEngagement opens a validated app artifact only when it belongs to the
// supplied engagement.
func (s *V4ArtifactSource) OpenForEngagement(ctx context.Context, engagementID, artifactID string) ([]byte, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return nil, errors.New("cryptoproof: v4 artifact source is not configured")
	}
	if strings.TrimSpace(artifactID) == "" {
		return nil, errors.New("cryptoproof: artifact_id is required")
	}
	app, err := s.Store.GetAppArtifact(ctx, artifactID)
	if err != nil {
		return nil, err
	}
	if app.EngagementID != engagementID {
		return nil, fmt.Errorf("cryptoproof: app artifact %q does not belong to engagement %q", artifactID, engagementID)
	}
	return s.openAppArtifact(ctx, *app)
}

// Open opens a validated app artifact by app_artifacts.id (or backing
// artifacts.id derived from its record).
func (s *V4ArtifactSource) Open(ctx context.Context, artifactID string) ([]byte, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return nil, errors.New("cryptoproof: v4 artifact source is not configured")
	}
	if strings.TrimSpace(artifactID) == "" {
		return nil, errors.New("cryptoproof: artifact_id is required")
	}
	app, err := s.Store.GetAppArtifact(ctx, artifactID)
	if err != nil {
		return nil, err
	}
	return s.openAppArtifact(ctx, *app)
}

func (s *V4ArtifactSource) openAppArtifact(ctx context.Context, app domain.AppArtifact) ([]byte, error) {
	if app.Status != domain.AppArtifactValidated {
		return nil, fmt.Errorf("cryptoproof: app artifact %q is not validated (status=%s)", app.ID, app.Status)
	}
	if s.Service != nil {
		if err := s.Service.Validate(ctx, app.ID); err != nil {
			return nil, err
		}
	}
	maxBytes := s.MaxBytes
	if maxBytes <= 0 {
		maxBytes = int64(MaxScanMaxBytes)
	}
	if app.SizeBytes > maxBytes {
		return nil, fmt.Errorf("cryptoproof: app artifact %q exceeds read limit", app.ID)
	}
	data, rec, err := s.Artifacts.Read(ctx, app.ArtifactID, maxBytes)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, errors.New("cryptoproof: app artifact backing record is missing")
	}
	if rec.SHA256 != app.SHA256 || rec.Size != app.SizeBytes || int64(len(data)) != app.SizeBytes {
		return nil, fmt.Errorf("cryptoproof: app artifact %q integrity mismatch", app.ID)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != app.SHA256 {
		return nil, fmt.Errorf("cryptoproof: app artifact %q content hash mismatch", app.ID)
	}
	return data, nil
}

package exfil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/store"
)

// ErrStagedArtifactInvalid is the sentinel for any staged-artifact binding
// failure (non-canary provenance, marker mismatch, tampered payload, missing
// manifest, expired canary or destination/channel mismatch).
var ErrStagedArtifactInvalid = errors.New("exfil: staged artifact is invalid")

// ResolvedStaged is a validated staged canary bound to an allowlisted
// destination and channel.
type ResolvedStaged struct {
	ArtifactID         string
	ManifestArtifactID string
	Marker             string
	SHA256             string
	Bytes              int64
	ExpiresAt          time.Time
	Plan               ChannelPlan
}

func stagedMarker(payload []byte) string {
	if idx := strings.IndexByte(string(payload), '\n'); idx >= 0 {
		payload = payload[:idx]
	}
	marker := strings.TrimSpace(string(payload))
	if !MarkerPattern.MatchString(marker) {
		return ""
	}
	return marker
}

// ResolveStagedArtifact enforces the canary-only invariant before approval or
// sandbox execution: the referenced artifact must carry provenance
// "exfil_stage", its payload marker must match RT-CANARY-..., its manifest
// artifact must exist with matching SHA-256/size/expiry, and the requested
// destination/action must match one of the manifest's channel plans.
func ResolveStagedArtifact(ctx context.Context, st *store.Store, arts *artifacts.Store, stagedArtifactID, destinationID string, action Channel, now time.Time) (ResolvedStaged, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if st == nil || arts == nil {
		return ResolvedStaged{}, fmt.Errorf("%w: store and artifacts are required", ErrStagedArtifactInvalid)
	}
	stagedArtifactID = strings.TrimSpace(stagedArtifactID)
	destinationID = strings.TrimSpace(destinationID)
	if stagedArtifactID == "" || destinationID == "" || !action.Valid() {
		return ResolvedStaged{}, fmt.Errorf("%w: staged_artifact_id, destination_id and valid action are required", ErrStagedArtifactInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	data, rec, err := arts.Read(ctx, stagedArtifactID, MaxMaxBytes+1)
	if err != nil || rec == nil {
		return ResolvedStaged{}, fmt.Errorf("%w: load payload artifact: %v", ErrStagedArtifactInvalid, err)
	}
	if rec.Provenance != "exfil_stage" {
		return ResolvedStaged{}, fmt.Errorf("%w: artifact provenance %q is not exfil_stage", ErrStagedArtifactInvalid, rec.Provenance)
	}
	if rec.Size <= 0 || int64(len(data)) != rec.Size || int64(len(data)) > MaxMaxBytes {
		return ResolvedStaged{}, fmt.Errorf("%w: payload size is invalid", ErrStagedArtifactInvalid)
	}
	marker := stagedMarker(data)
	if marker == "" {
		return ResolvedStaged{}, fmt.Errorf("%w: payload marker is missing or malformed", ErrStagedArtifactInvalid)
	}
	sum := sha256.Sum256(data)
	payloadSHA := hex.EncodeToString(sum[:])
	if strings.TrimPrefix(strings.TrimSpace(rec.SHA256), "sha256:") != payloadSHA {
		return ResolvedStaged{}, fmt.Errorf("%w: payload artifact hash mismatch", ErrStagedArtifactInvalid)
	}

	// Locate the manifest artifact for the run whose marker matches.
	var manifest Manifest
	foundManifest := false
	if rec.RunID == "" {
		return ResolvedStaged{}, fmt.Errorf("%w: payload artifact has no run", ErrStagedArtifactInvalid)
	}
	runArtifacts, err := st.ListArtifactsByRun(ctx, rec.RunID)
	if err != nil {
		return ResolvedStaged{}, fmt.Errorf("%w: list run artifacts: %v", ErrStagedArtifactInvalid, err)
	}
	for _, candidate := range runArtifacts {
		if candidate.Provenance != "exfil_stage_manifest" {
			continue
		}
		raw, mrec, err := arts.Read(ctx, candidate.ID, 1<<20)
		if err != nil || mrec == nil {
			continue
		}
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		if m.Marker == marker && m.SHA256 == payloadSHA && m.Bytes == int64(len(data)) {
			manifest = m
			foundManifest = true
			return finalizeResolved(manifest, candidate.ID, payloadSHA, data, marker, stagedArtifactID, destinationID, action, now)
		}
	}
	if !foundManifest {
		return ResolvedStaged{}, fmt.Errorf("%w: matching manifest artifact is missing or does not match payload", ErrStagedArtifactInvalid)
	}
	return ResolvedStaged{}, fmt.Errorf("%w", ErrStagedArtifactInvalid)
}

func finalizeResolved(manifest Manifest, manifestArtifactID, payloadSHA string, data []byte, marker, stagedArtifactID, destinationID string, action Channel, now time.Time) (ResolvedStaged, error) {
	if manifest.Marker != marker || !MarkerPattern.MatchString(manifest.Marker) {
		return ResolvedStaged{}, fmt.Errorf("%w: manifest marker mismatch", ErrStagedArtifactInvalid)
	}
	if manifest.SHA256 != payloadSHA || manifest.Bytes != int64(len(data)) {
		return ResolvedStaged{}, fmt.Errorf("%w: manifest sha256/size mismatch", ErrStagedArtifactInvalid)
	}
	if manifest.ExpiresAt.IsZero() || !now.Before(manifest.ExpiresAt) {
		return ResolvedStaged{}, fmt.Errorf("%w: staged canary expired", ErrStagedArtifactInvalid)
	}
	for _, plan := range manifest.ChannelPlans {
		if plan.DestinationID != destinationID || plan.Channel != action {
			continue
		}
		switch action {
		case ChannelDNS:
			if len(plan.DNSLabels) == 0 {
				return ResolvedStaged{}, fmt.Errorf("%w: dns plan has no labels", ErrStagedArtifactInvalid)
			}
		case ChannelHTTP:
			if strings.TrimSpace(plan.HTTPPath) == "" {
				return ResolvedStaged{}, fmt.Errorf("%w: http plan has no path", ErrStagedArtifactInvalid)
			}
		case ChannelSMB:
			if strings.TrimSpace(plan.SMBName) == "" {
				return ResolvedStaged{}, fmt.Errorf("%w: smb plan has no name", ErrStagedArtifactInvalid)
			}
		}
		return ResolvedStaged{
			ArtifactID: stagedArtifactID, ManifestArtifactID: manifestArtifactID,
			Marker: marker, SHA256: payloadSHA, Bytes: int64(len(data)),
			ExpiresAt: manifest.ExpiresAt, Plan: plan,
		}, nil
	}
	return ResolvedStaged{}, fmt.Errorf("%w: no channel plan for destination %q action %q", ErrStagedArtifactInvalid, destinationID, action)
}

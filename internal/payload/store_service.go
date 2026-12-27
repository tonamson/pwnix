//go:build !payload_builder

package payload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// StoredBuild is one artifact-backed build record (metadata only in events).
type StoredBuild struct {
	BuildOutput
	PayloadArtifactID  string `json:"payload_artifact_id"`
	MetadataArtifactID string `json:"metadata_artifact_id"`
}

// StoreService stores built payloads as untrusted artifacts plus generated
// metadata artifacts and metadata-only events. It never logs secrets/seeds or
// plaintext config.
type StoreService struct {
	Builder   *Builder
	Store     *store.Store
	Artifacts *artifacts.Store
	Now       func() time.Time
}

func NewStoreService(builder *Builder, st *store.Store, arts *artifacts.Store, now ...func() time.Time) (*StoreService, error) {
	if builder == nil || builder.Sealer == nil {
		return nil, ErrBuilderUnavailable
	}
	if st == nil || arts == nil {
		return nil, errors.New("payload: store and artifacts are required")
	}
	svc := &StoreService{Builder: builder, Store: st, Artifacts: arts}
	if len(now) > 0 && now[0] != nil {
		svc.Now = now[0]
	}
	return svc, nil
}

func (s *StoreService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *StoreService) BuildAndStore(ctx context.Context, runID string, req BuildRequest) (StoredBuild, error) {
	var zero StoredBuild
	if s == nil || s.Builder == nil || s.Store == nil || s.Artifacts == nil {
		return zero, errors.New("payload: store service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(runID) == "" || len(runID) > 128 {
		return zero, fmt.Errorf("%w: run_id is invalid", ErrOutputInvalid)
	}
	out, err := s.Builder.Build(req)
	if err != nil {
		return zero, err
	}
	payloadArt, err := s.Artifacts.Put(ctx, runID, "m12_payload:payload:"+out.ID, domain.ArtifactUntrusted, "application/octet-stream", out.Output)
	if err != nil {
		return zero, err
	}
	meta := map[string]any{
		"build_id": out.ID, "profile": out.Profile, "profile_hash": out.ProfileHash,
		"config_sha256": out.ConfigSHA256, "sealed_config_sha256": out.SealedConfigSHA256,
		"source_sha256": out.SourceSHA256, "payload_sha256": out.PayloadSHA256,
		"output_sha256": out.OutputSHA256, "output_size": out.OutputSize,
		"encoder": out.Encoder, "obfuscation": out.Obfuscation,
		"loader_action": out.LoaderAction, "payload_artifact_id": payloadArt.ID,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return zero, err
	}
	metaArt, err := s.Artifacts.Put(ctx, runID, "m12_payload:metadata:"+out.ID, domain.ArtifactGenerated, "application/json", raw)
	if err != nil {
		return zero, err
	}
	evRaw, err := json.Marshal(map[string]any{
		"build_id": out.ID, "profile_name": out.Profile.Name, "variety": out.Profile.Variety,
		"platform": out.Profile.Platform, "arch": out.Profile.Arch,
		"encoder": out.Encoder, "obfuscation": out.Obfuscation,
		"loader_action": out.LoaderAction, "output_sha256": out.OutputSHA256,
		"output_size": out.OutputSize, "payload_artifact_id": payloadArt.ID,
		"metadata_artifact_id": metaArt.ID,
	})
	if err != nil {
		return zero, err
	}
	rid := runID
	_, _ = s.Store.AppendEvent(ctx, domain.Event{
		RunID: &rid, Ts: s.now(), Kind: "m12_payload_built", ActorType: domain.EventActorTool,
		ActorID: "m12_payload_builder", NodeID: out.Profile.Platform, PayloadJSON: string(evRaw),
	})
	return StoredBuild{BuildOutput: out, PayloadArtifactID: payloadArt.ID, MetadataArtifactID: metaArt.ID}, nil
}

// VerifyStored validates that the stored payload artifact matches the
// reported deterministic build hashes.
func (s *StoreService) VerifyStored(ctx context.Context, build StoredBuild) error {
	if s == nil || s.Artifacts == nil {
		return errors.New("payload: store service is not configured")
	}
	if build.BuildOutput.OutputSHA256 == "" || build.PayloadArtifactID == "" {
		return fmt.Errorf("%w: stored build metadata incomplete", ErrOutputInvalid)
	}
	data, _, err := s.Artifacts.Read(ctx, build.PayloadArtifactID, MaxEncodedBytes+outputHeaderSize)
	if err != nil {
		return err
	}
	if sha256Hex(data) != build.OutputSHA256 || len(data) != build.OutputSize {
		return fmt.Errorf("%w: stored payload hash mismatch", ErrOutputInvalid)
	}
	return nil
}

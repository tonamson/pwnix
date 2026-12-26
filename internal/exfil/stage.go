package exfil

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	StageDefaultMaxBytes = DefaultMaxBytes
	StageMaxBytes        = MaxMaxBytes
	StageDefaultTTL      = 30 * time.Minute
	StageMaxTTL          = 120 * time.Minute
	stageDNSChunkBytes   = 39 // 39 bytes -> 63 base32 chars (no padding)
	stageMaxDNSLabels    = 4096
)

// MarkerPattern is the canary marker grammar enforced at staging and, later,
// at send-time staged-artifact binding.
var MarkerPattern = regexp.MustCompile(`^RT-CANARY-[a-z0-9]{1,12}-[a-z0-9]{1,12}-[0-9a-f]{16}$`)

// ChannelPlan is the precomputed per-channel staging plan. No free-form host,
// URL or label is ever accepted from a caller; senders issue exactly this plan.
type ChannelPlan struct {
	Channel       Channel  `json:"channel"`
	DestinationID string   `json:"destination_id"`
	DNSLabels     []string `json:"dns_labels,omitempty"`
	HTTPPath      string   `json:"http_path,omitempty"`
	SMBName       string   `json:"smb_name,omitempty"`
}

// Manifest is the canary staging manifest artifact body.
type Manifest struct {
	SchemaVersion int           `json:"schema_version"`
	EngagementID  string        `json:"engagement_id"`
	RunID         string        `json:"run_id"`
	Marker        string        `json:"marker"`
	SHA256        string        `json:"sha256"`
	Bytes         int64         `json:"bytes"`
	ChannelPlans  []ChannelPlan `json:"channel_plans"`
	ExpiresAt     time.Time     `json:"expires_at"`
}

// StageRequest describes one bounded local canary staging request.
type StageRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	MaxBytes     int64
	Channels     []Channel
	TTL          time.Duration
}

// Staged is the outcome of local canary staging.
type Staged struct {
	ArtifactID         string
	ManifestArtifactID string
	Marker             string
	SHA256             string
	Bytes              int64
	ExpiresAt          time.Time
	Plans              []ChannelPlan
}

func encodeDNSLabels(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, errors.New("exfil: dns channel requires non-empty payload")
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	labels := make([]string, 0, (len(data)+stageDNSChunkBytes-1)/stageDNSChunkBytes)
	for off := 0; off < len(data); off += stageDNSChunkBytes {
		end := off + stageDNSChunkBytes
		if end > len(data) {
			end = len(data)
		}
		label := strings.ToLower(enc.EncodeToString(data[off:end]))
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("exfil: dns label length %d is outside 1..63", len(label))
		}
		labels = append(labels, label)
	}
	if len(labels) > stageMaxDNSLabels {
		return nil, fmt.Errorf("exfil: dns plan exceeds %d labels", stageMaxDNSLabels)
	}
	return labels, nil
}

func validateStageID(field, value string) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return fmt.Errorf("exfil: %s must be a bounded non-empty id", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return fmt.Errorf("exfil: %s contains an invalid character", field)
		}
	}
	return nil
}

func buildPlan(ch Channel, marker string, payload []byte) (ChannelPlan, error) {
	dest, ok := LookupDestination(destinationForChannel(ch))
	if !ok {
		return ChannelPlan{}, fmt.Errorf("%w: channel %q", ErrUnknownDestination, ch)
	}
	plan := ChannelPlan{Channel: ch, DestinationID: dest.ID}
	switch ch {
	case ChannelHTTP:
		plan.HTTPPath = dest.Path + "/" + marker
	case ChannelDNS:
		labels, err := encodeDNSLabels(payload)
		if err != nil {
			return ChannelPlan{}, err
		}
		plan.DNSLabels = labels
	case ChannelSMB:
		plan.SMBName = dest.Path
	case ChannelC2:
	default:
		return ChannelPlan{}, fmt.Errorf("exfil: unsupported channel %q", ch)
	}
	return plan, nil
}

func destinationForChannel(ch Channel) string {
	switch ch {
	case ChannelHTTP:
		return DestinationOASTHTTP
	case ChannelDNS:
		return DestinationOASTDNS
	case ChannelSMB:
		return DestinationTargetSMB
	case ChannelC2:
		return DestinationTargetC2
	}
	return ""
}

// Stage generates a synthetic canary, its per-channel plans and stores the
// payload plus manifest artifacts together with the exfil_staged event. It
// performs no network access and never persists secrets.
func Stage(ctx context.Context, st *store.Store, arts *artifacts.Store, req StageRequest) (Staged, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if st == nil || arts == nil {
		return Staged{}, errors.New("exfil: staging store and artifacts are required")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	if err := validateStageID("engagement_id", req.EngagementID); err != nil {
		return Staged{}, err
	}
	if err := validateStageID("run_id", req.RunID); err != nil {
		return Staged{}, err
	}
	if len(req.Channels) == 0 || len(req.Channels) > 4 {
		return Staged{}, errors.New("exfil: channels must contain between 1 and 4 entries")
	}
	seen := map[Channel]bool{}
	hasDNS := false
	channels := make([]Channel, 0, len(req.Channels))
	for _, ch := range req.Channels {
		if !ch.Valid() {
			return Staged{}, fmt.Errorf("exfil: unsupported channel %q", ch)
		}
		if seen[ch] {
			return Staged{}, fmt.Errorf("exfil: duplicate channel %q", ch)
		}
		seen[ch] = true
		if ch == ChannelDNS {
			hasDNS = true
		}
		channels = append(channels, ch)
	}
	maxBytes := req.MaxBytes
	if maxBytes == 0 {
		maxBytes = StageDefaultMaxBytes
	}
	if maxBytes < MinCanaryBytes || maxBytes > StageMaxBytes {
		return Staged{}, fmt.Errorf("exfil: max_bytes must be between %d and %d", MinCanaryBytes, StageMaxBytes)
	}
	if hasDNS && maxBytes > MaxDNSBytes {
		return Staged{}, fmt.Errorf("exfil: %w: dns channel payload %d exceeds %d bytes", ErrDNSChannelTooLarge, maxBytes, MaxDNSBytes)
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = StageDefaultTTL
	}
	if ttl < time.Minute || ttl > StageMaxTTL {
		return Staged{}, fmt.Errorf("exfil: ttl must be between 1m and %s", StageMaxTTL)
	}
	canary, err := GenerateCanary(req.EngagementID, req.RunID, maxBytes)
	if err != nil {
		return Staged{}, err
	}
	plans := make([]ChannelPlan, 0, len(channels))
	for _, ch := range channels {
		plan, err := buildPlan(ch, canary.Marker, canary.Data)
		if err != nil {
			return Staged{}, err
		}
		plans = append(plans, plan)
	}
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	payloadArt, err := arts.Put(ctx, req.RunID, "exfil_stage", domain.ArtifactGenerated, "application/octet-stream", canary.Data)
	if err != nil {
		return Staged{}, fmt.Errorf("exfil: store canary payload: %w", err)
	}
	manifest := Manifest{
		SchemaVersion: 1,
		EngagementID:  req.EngagementID,
		RunID:         req.RunID,
		Marker:        canary.Marker,
		SHA256:        canary.SHA256,
		Bytes:         int64(len(canary.Data)),
		ChannelPlans:  plans,
		ExpiresAt:     expiresAt,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return Staged{}, err
	}
	manifestArt, err := arts.Put(ctx, req.RunID, "exfil_stage_manifest", domain.ArtifactGenerated, "application/json", manifestBytes)
	if err != nil {
		return Staged{}, fmt.Errorf("exfil: store canary manifest: %w", err)
	}
	channelNames := make([]string, 0, len(channels))
	destIDs := make([]string, 0, len(plans))
	for i, p := range plans {
		channelNames = append(channelNames, string(channels[i]))
		destIDs = append(destIDs, p.DestinationID)
	}
	eventBody, err := json.Marshal(map[string]any{
		"artifact_id":          payloadArt.ID,
		"manifest_artifact_id": manifestArt.ID,
		"marker":               canary.Marker,
		"sha256":               canary.SHA256,
		"bytes":                manifest.Bytes,
		"channels":             channelNames,
		"destination_ids":      destIDs,
		"expires_at":           expiresAt.Format(time.RFC3339),
		"status":               "staged",
	})
	if err != nil {
		return Staged{}, err
	}
	runID := req.RunID
	if _, err := st.AppendEvent(ctx, domain.Event{
		RunID: &runID, Ts: now, Kind: "exfil_staged", ActorType: domain.EventActorTool,
		ActorID: "exfil_stage", NodeID: req.NodeID, PayloadJSON: string(eventBody),
	}); err != nil {
		return Staged{}, fmt.Errorf("exfil: append exfil_staged event: %w", err)
	}
	return Staged{
		ArtifactID:         payloadArt.ID,
		ManifestArtifactID: manifestArt.ID,
		Marker:             canary.Marker,
		SHA256:             canary.SHA256,
		Bytes:              manifest.Bytes,
		ExpiresAt:          expiresAt,
		Plans:              plans,
	}, nil
}

// ErrDNSChannelTooLarge is returned when a DNS channel request exceeds the
// 64 KiB per-plan cap.
var ErrDNSChannelTooLarge = errors.New("exfil: dns channel exceeds 64 KiB")

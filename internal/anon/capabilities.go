package anon

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type CapabilityStatus string

const (
	CapabilityAvailable  CapabilityStatus = "available"
	CapabilitySkipped    CapabilityStatus = "skipped"
	CapabilityUnverified CapabilityStatus = "unverified"
)

type CapabilityRecord struct {
	ID          string           `json:"id"`
	Capability  string           `json:"capability"`
	Status      CapabilityStatus `json:"status"`
	Reason      string           `json:"reason"`
	ImageDigest string           `json:"image_digest,omitempty"`
	CheckedAt   string           `json:"checked_at,omitempty"`
}

func NewCapabilityRecord(id, capability string, status CapabilityStatus, reason, imageDigest string) (CapabilityRecord, error) {
	r := CapabilityRecord{ID: strings.TrimSpace(id), Capability: strings.TrimSpace(capability), Status: status, Reason: strings.TrimSpace(reason), ImageDigest: strings.TrimSpace(imageDigest)}
	if err := r.Validate(); err != nil {
		return CapabilityRecord{}, err
	}
	return r, nil
}

func (r CapabilityRecord) Validate() error {
	if r.ID == "" || strings.ContainsAny(r.ID, " \t\r\n") || len(r.ID) > 128 {
		return errors.New("anon: invalid capability id")
	}
	if r.Capability == "" || len(r.Capability) > 128 {
		return errors.New("anon: invalid capability")
	}
	switch r.Status {
	case CapabilityAvailable, CapabilitySkipped, CapabilityUnverified:
	default:
		return fmt.Errorf("anon: invalid capability status %q", r.Status)
	}
	if r.Status != CapabilityAvailable && r.Status != CapabilityUnverified && r.Reason == "" {
		return errors.New("anon: skipped capability requires reason")
	}
	if len(r.Reason) > 1024 || strings.ContainsAny(r.Reason, "\x00\r\n") {
		return errors.New("anon: invalid capability reason")
	}
	if r.ImageDigest != "" && !strings.HasPrefix(r.ImageDigest, "sha256:") {
		return errors.New("anon: image digest must be sha256:")
	}
	if r.Status == CapabilityAvailable && r.ImageDigest == "" {
		return errors.New("anon: available capability requires verified image digest")
	}
	return nil
}

func (r CapabilityRecord) JSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

var documentedCapabilities = []CapabilityRecord{
	{ID: "tor.e2e", Capability: "tor", Status: CapabilitySkipped, Reason: "Tor container/image build not verified in this environment; Tor-only egress fails closed with tor_unavailable until pinned image is built"},
}

func DocumentedCapabilities() []CapabilityRecord {
	return append([]CapabilityRecord(nil), documentedCapabilities...)
}

func LookupCapability(id string) (CapabilityRecord, bool) {
	for _, r := range documentedCapabilities {
		if r.ID == id {
			return r, true
		}
	}
	return CapabilityRecord{}, false
}

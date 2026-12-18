package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

type assetCreateRequest struct {
	Kind              domain.AssetKind `json:"kind"`
	Name              string           `json:"name"`
	IP                string           `json:"ip"`
	Hostname          string           `json:"hostname"`
	PortsServicesJSON json.RawMessage  `json:"ports_services_json"`
	TechJSON          json.RawMessage  `json:"tech_json"`
	OS                string           `json:"os"`
	SegmentID         string           `json:"segment_id"`
	Status            string           `json:"status"`
	Source            string           `json:"source"`
	FirstSeen         string           `json:"first_seen"`
	LastSeen          string           `json:"last_seen"`
	AttributesJSON    json.RawMessage  `json:"attributes_json"`
}

type segmentCreateRequest struct {
	Name              string                `json:"name"`
	Zone              domain.SegmentZone    `json:"zone"`
	CIDR              string                `json:"cidr"`
	Profile           domain.SegmentProfile `json:"profile"`
	PivotViaSessionID string                `json:"pivot_via_session_id"`
	AttributesJSON    json.RawMessage       `json:"attributes_json"`
}

func normalizeOptionalJSON(raw json.RawMessage, field, want, fallback string) (string, error) {
	s, err := rawJSONOrString(raw, field)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(s) == "" {
		return fallback, nil
	}
	return normalizeJSONField(json.RawMessage(s), field, want)
}

func (s *Server) requireEngagement(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), id); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return "", false
	}
	return id, true
}

func (s *Server) getTopology(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireEngagement(w, r)
	if !ok {
		return
	}
	topo, err := s.deps.Store.GetTopology(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if topo.Segments == nil {
		topo.Segments = []domain.Segment{}
	}
	if topo.Assets == nil {
		topo.Assets = []domain.Asset{}
	}
	if topo.Edges == nil {
		topo.Edges = []domain.AssetEdge{}
	}
	if topo.ServicesByAsset == nil {
		topo.ServicesByAsset = map[string][]domain.Service{}
	}
	writeJSON(w, http.StatusOK, topo)
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireEngagement(w, r)
	if !ok {
		return
	}
	assets, err := s.deps.Store.ListAssetsByEngagement(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if assets == nil {
		assets = []domain.Asset{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": assets})
}

func (s *Server) createAsset(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireEngagement(w, r)
	if !ok {
		return
	}
	var req assetCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	ports, err := normalizeOptionalJSON(req.PortsServicesJSON, "ports_services_json", "array", "[]")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	tech, err := normalizeOptionalJSON(req.TechJSON, "tech_json", "array", "[]")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	attrs, err := normalizeOptionalJSON(req.AttributesJSON, "attributes_json", "object", "{}")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	firstSeen := now
	if strings.TrimSpace(req.FirstSeen) != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.FirstSeen))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "first_seen must be RFC3339")
			return
		}
		firstSeen = t.UTC()
	}
	lastSeen := firstSeen
	if strings.TrimSpace(req.LastSeen) != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.LastSeen))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "last_seen must be RFC3339")
			return
		}
		lastSeen = t.UTC()
	}
	segmentID := strings.TrimSpace(req.SegmentID)
	if segmentID != "" {
		seg, serr := s.deps.Store.GetSegment(r.Context(), segmentID)
		if serr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "segment_id references an unknown segment")
			return
		}
		if seg.EngagementID != engagementID {
			writeError(w, http.StatusBadRequest, "bad_request", "segment_id belongs to another engagement")
			return
		}
	}
	asset := domain.Asset{
		ID:                uuid.NewString(),
		EngagementID:      engagementID,
		Kind:              req.Kind,
		Name:              strings.TrimSpace(req.Name),
		IP:                strings.TrimSpace(req.IP),
		Hostname:          strings.TrimSpace(req.Hostname),
		PortsServicesJSON: ports,
		TechJSON:          tech,
		OS:                strings.TrimSpace(req.OS),
		SegmentID:         segmentID,
		Status:            strings.TrimSpace(req.Status),
		Source:            strings.TrimSpace(req.Source),
		FirstSeen:         firstSeen,
		LastSeen:          lastSeen,
		AttributesJSON:    attrs,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := asset.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	metric := ""
	switch asset.Kind {
	case domain.AssetHost:
		metric = domain.CapMetricHosts
	case domain.AssetCloudResource:
		metric = domain.CapMetricCloudResource
	}
	if metric != "" && !s.enforceCap(w, r, engagementID, metric) {
		return
	}
	if err := s.deps.Store.CreateAsset(r.Context(), asset); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, asset)
}

func (s *Server) listSegments(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireEngagement(w, r)
	if !ok {
		return
	}
	segments, err := s.deps.Store.ListSegmentsByEngagement(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if segments == nil {
		segments = []domain.Segment{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": segments})
}

func (s *Server) createSegment(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireEngagement(w, r)
	if !ok {
		return
	}
	var req segmentCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	attrs, err := normalizeOptionalJSON(req.AttributesJSON, "attributes_json", "object", "{}")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	seg := domain.Segment{
		ID:                uuid.NewString(),
		EngagementID:      engagementID,
		Name:              strings.TrimSpace(req.Name),
		Zone:              req.Zone,
		CIDR:              strings.TrimSpace(req.CIDR),
		Profile:           req.Profile,
		PivotViaSessionID: strings.TrimSpace(req.PivotViaSessionID),
		AttributesJSON:    attrs,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := seg.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := s.deps.Store.CreateSegment(r.Context(), seg); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "segment already exists")
			return
		}
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusCreated, seg)
}

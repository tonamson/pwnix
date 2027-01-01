package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"pwnix/internal/domain"
)

// Topology persistence (V2 U1). The store normalizes empty JSON columns and
// zero timestamps to their documented defaults before validating with the
// domain rules; it never normalizes enum fields other than through
// domain.Valid-style checks. Missing rows map to ErrNotFound.

const segmentCols = `id, engagement_id, name, zone, cidr, profile, pivot_via_session_id, attributes_json, created_at, updated_at`

const assetCols = `id, engagement_id, kind, name, ip, hostname, ports_services_json, tech_json, os, segment_id, status, source, first_seen, last_seen, attributes_json, created_at, updated_at`

const serviceCols = `id, asset_id, port, protocol, banner, tech, tls_json, created_at, updated_at`

const assetEdgeCols = `id, engagement_id, from_asset_id, to_asset_id, kind, evidence_ref, created_at`

func normalizeCreatedUpdated(createdAt, updatedAt time.Time) (time.Time, time.Time) {
	now := time.Now().UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	return createdAt, updatedAt
}

func normalizeSegment(seg domain.Segment) domain.Segment {
	if seg.AttributesJSON == "" {
		seg.AttributesJSON = "{}"
	}
	seg.CreatedAt, seg.UpdatedAt = normalizeCreatedUpdated(seg.CreatedAt, seg.UpdatedAt)
	return seg
}

func normalizeAsset(a domain.Asset) domain.Asset {
	if a.PortsServicesJSON == "" {
		a.PortsServicesJSON = "[]"
	}
	if a.TechJSON == "" {
		a.TechJSON = "[]"
	}
	if a.AttributesJSON == "" {
		a.AttributesJSON = "{}"
	}
	if a.Status == "" {
		a.Status = domain.AssetStatusObserved
	}
	a.CreatedAt, a.UpdatedAt = normalizeCreatedUpdated(a.CreatedAt, a.UpdatedAt)
	return a
}

func normalizeService(svc domain.Service) domain.Service {
	if svc.TLSJSON == "" {
		svc.TLSJSON = "{}"
	}
	svc.CreatedAt, svc.UpdatedAt = normalizeCreatedUpdated(svc.CreatedAt, svc.UpdatedAt)
	return svc
}

func normalizeAssetEdge(edge domain.AssetEdge) domain.AssetEdge {
	if edge.CreatedAt.IsZero() {
		edge.CreatedAt = time.Now().UTC()
	}
	return edge
}

// --- Segments ---

func (s *Store) CreateSegment(ctx context.Context, seg domain.Segment) error {
	seg = normalizeSegment(seg)
	if err := seg.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO segments (`+segmentCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		seg.ID, seg.EngagementID, seg.Name, string(seg.Zone), seg.CIDR, string(seg.Profile),
		seg.PivotViaSessionID, seg.AttributesJSON, formatTime(seg.CreatedAt), formatTime(seg.UpdatedAt))
	return mapConstraintErr(err)
}

func scanSegment(sc scanner) (domain.Segment, error) {
	var seg domain.Segment
	var zone, profile, attributesJSON, createdAt, updatedAt string
	if err := sc.Scan(&seg.ID, &seg.EngagementID, &seg.Name, &zone, &seg.CIDR, &profile,
		&seg.PivotViaSessionID, &attributesJSON, &createdAt, &updatedAt); err != nil {
		return seg, err
	}
	seg.Zone = domain.SegmentZone(zone)
	if !seg.Zone.Valid() {
		return domain.Segment{}, fmt.Errorf("stored segment %s has invalid zone %q", seg.ID, zone)
	}
	seg.Profile = domain.SegmentProfile(profile)
	if !seg.Profile.Valid() {
		return domain.Segment{}, fmt.Errorf("stored segment %s has invalid profile %q", seg.ID, profile)
	}
	seg.AttributesJSON = attributesJSON
	seg.CreatedAt = parseTime(createdAt)
	seg.UpdatedAt = parseTime(updatedAt)
	return seg, nil
}

func (s *Store) GetSegment(ctx context.Context, id string) (*domain.Segment, error) {
	seg, err := scanSegment(s.db.QueryRowContext(ctx, `SELECT `+segmentCols+` FROM segments WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &seg, nil
}

func (s *Store) DeleteSegment(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM segments WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListSegmentsByEngagement(ctx context.Context, engagementID string) ([]domain.Segment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+segmentCols+` FROM segments WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Segment{}
	for rows.Next() {
		seg, err := scanSegment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, seg)
	}
	return out, rows.Err()
}

// --- Assets ---

func (s *Store) CreateAsset(ctx context.Context, a domain.Asset) error {
	a = normalizeAsset(a)
	if err := a.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO assets (`+assetCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.EngagementID, string(a.Kind), a.Name, a.IP, a.Hostname,
		a.PortsServicesJSON, a.TechJSON, a.OS, a.SegmentID, a.Status, a.Source,
		formatOptionalTime(a.FirstSeen), formatOptionalTime(a.LastSeen), a.AttributesJSON,
		formatTime(a.CreatedAt), formatTime(a.UpdatedAt))
	return mapConstraintErr(err)
}

func scanAsset(sc scanner) (domain.Asset, error) {
	var a domain.Asset
	var kind, firstSeen, lastSeen, createdAt, updatedAt string
	if err := sc.Scan(&a.ID, &a.EngagementID, &kind, &a.Name, &a.IP, &a.Hostname,
		&a.PortsServicesJSON, &a.TechJSON, &a.OS, &a.SegmentID, &a.Status, &a.Source,
		&firstSeen, &lastSeen, &a.AttributesJSON, &createdAt, &updatedAt); err != nil {
		return a, err
	}
	a.Kind = domain.AssetKind(kind)
	if !a.Kind.Valid() {
		return domain.Asset{}, fmt.Errorf("stored asset %s has invalid kind %q", a.ID, kind)
	}
	a.FirstSeen = parseOptionalTime(firstSeen)
	a.LastSeen = parseOptionalTime(lastSeen)
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

func (s *Store) GetAsset(ctx context.Context, id string) (*domain.Asset, error) {
	a, err := scanAsset(s.db.QueryRowContext(ctx, `SELECT `+assetCols+` FROM assets WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) UpdateAsset(ctx context.Context, a domain.Asset) error {
	if a.AttributesJSON == "" {
		a.AttributesJSON = "{}"
	}
	if a.PortsServicesJSON == "" {
		a.PortsServicesJSON = "[]"
	}
	if a.TechJSON == "" {
		a.TechJSON = "[]"
	}
	if a.Status == "" {
		a.Status = domain.AssetStatusObserved
	}
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = time.Now().UTC()
	}
	if err := a.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE assets SET kind=?, name=?, ip=?, hostname=?, ports_services_json=?, tech_json=?, os=?, segment_id=?, status=?, source=?, first_seen=?, last_seen=?, attributes_json=?, updated_at=? WHERE id=?`,
		string(a.Kind), a.Name, a.IP, a.Hostname, a.PortsServicesJSON, a.TechJSON, a.OS,
		a.SegmentID, a.Status, a.Source, formatOptionalTime(a.FirstSeen), formatOptionalTime(a.LastSeen),
		a.AttributesJSON, formatTime(a.UpdatedAt), a.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteAsset(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM assets WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListAssetsByEngagement(ctx context.Context, engagementID string) ([]domain.Asset, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+assetCols+` FROM assets WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Asset{}
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// --- Services ---

func (s *Store) CreateService(ctx context.Context, svc domain.Service) error {
	svc = normalizeService(svc)
	if err := svc.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO services (`+serviceCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		svc.ID, svc.AssetID, svc.Port, svc.Protocol, svc.Banner, svc.Tech, svc.TLSJSON,
		formatTime(svc.CreatedAt), formatTime(svc.UpdatedAt))
	return mapConstraintErr(err)
}

func scanService(sc scanner) (domain.Service, error) {
	var svc domain.Service
	var createdAt, updatedAt string
	if err := sc.Scan(&svc.ID, &svc.AssetID, &svc.Port, &svc.Protocol, &svc.Banner, &svc.Tech,
		&svc.TLSJSON, &createdAt, &updatedAt); err != nil {
		return svc, err
	}
	svc.CreatedAt = parseTime(createdAt)
	svc.UpdatedAt = parseTime(updatedAt)
	return svc, nil
}

func (s *Store) ListServicesByAsset(ctx context.Context, assetID string) ([]domain.Service, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+serviceCols+` FROM services WHERE asset_id=? ORDER BY port, protocol, id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Service{}
	for rows.Next() {
		svc, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	return out, rows.Err()
}

// --- Asset edges ---

func (s *Store) CreateAssetEdge(ctx context.Context, edge domain.AssetEdge) error {
	edge = normalizeAssetEdge(edge)
	if err := edge.Validate(); err != nil {
		return err
	}
	// Both endpoint assets must belong to the edge's engagement: the FK on
	// asset_edges only proves the assets exist, not that they are in the same
	// engagement, which would let GetTopology(A) surface B's asset IDs.
	var owned int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM assets WHERE id IN (?,?) AND engagement_id=?`,
		edge.FromAssetID, edge.ToAssetID, edge.EngagementID).Scan(&owned); err != nil {
		return err
	}
	want := 2
	if edge.FromAssetID == edge.ToAssetID {
		want = 1
	}
	if owned != want {
		return fmt.Errorf("asset edge %s: from_asset_id %s and to_asset_id %s must both belong to engagement %s",
			edge.ID, edge.FromAssetID, edge.ToAssetID, edge.EngagementID)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO asset_edges (`+assetEdgeCols+`) VALUES (?,?,?,?,?,?,?)`,
		edge.ID, edge.EngagementID, edge.FromAssetID, edge.ToAssetID, edge.Kind,
		edge.EvidenceRef, formatTime(edge.CreatedAt))
	return mapConstraintErr(err)
}

func scanAssetEdge(sc scanner) (domain.AssetEdge, error) {
	var edge domain.AssetEdge
	var createdAt string
	if err := sc.Scan(&edge.ID, &edge.EngagementID, &edge.FromAssetID, &edge.ToAssetID,
		&edge.Kind, &edge.EvidenceRef, &createdAt); err != nil {
		return edge, err
	}
	edge.CreatedAt = parseTime(createdAt)
	return edge, nil
}

func (s *Store) ListAssetEdgesByEngagement(ctx context.Context, engagementID string) ([]domain.AssetEdge, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+assetEdgeCols+` FROM asset_edges WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AssetEdge{}
	for rows.Next() {
		edge, err := scanAssetEdge(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, edge)
	}
	return out, rows.Err()
}

// --- Aggregate ---

// GetTopology returns the full topology of an engagement: ordered segments,
// assets and edges, plus services grouped by asset ID (every asset has an
// entry, possibly an empty slice). A missing engagement maps to ErrNotFound.
func (s *Store) GetTopology(ctx context.Context, engagementID string) (domain.Topology, error) {
	topo := domain.Topology{
		Segments:        []domain.Segment{},
		Assets:          []domain.Asset{},
		ServicesByAsset: map[string][]domain.Service{},
		Edges:           []domain.AssetEdge{},
	}
	if _, err := s.GetEngagement(ctx, engagementID); err != nil {
		return topo, err
	}
	segments, err := s.ListSegmentsByEngagement(ctx, engagementID)
	if err != nil {
		return topo, err
	}
	topo.Segments = segments
	assets, err := s.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return topo, err
	}
	topo.Assets = assets
	for _, a := range assets {
		topo.ServicesByAsset[a.ID] = []domain.Service{}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+serviceCols+` FROM services WHERE asset_id IN (SELECT id FROM assets WHERE engagement_id=?) ORDER BY asset_id, port, protocol, id`, engagementID)
	if err != nil {
		return topo, err
	}
	defer rows.Close()
	for rows.Next() {
		svc, err := scanService(rows)
		if err != nil {
			return topo, err
		}
		topo.ServicesByAsset[svc.AssetID] = append(topo.ServicesByAsset[svc.AssetID], svc)
	}
	if err := rows.Err(); err != nil {
		return topo, err
	}
	edges, err := s.ListAssetEdgesByEngagement(ctx, engagementID)
	if err != nil {
		return topo, err
	}
	topo.Edges = edges
	return topo, nil
}

// --- Recon observations (Lát 2) ---

const assetSightingCols = `id, engagement_id, asset_id, run_id, at`

// CreateAssetSighting appends one asset sighting to the engagement's
// append-only recon log. Duplicate ids map to ErrConflict.
func (s *Store) CreateAssetSighting(ctx context.Context, sight domain.AssetSighting) error {
	if sight.At.IsZero() {
		sight.At = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO asset_sightings (`+assetSightingCols+`) VALUES (?,?,?,?,?)`,
		sight.ID, sight.EngagementID, sight.AssetID, sight.RunID, formatTime(sight.At))
	return mapConstraintErr(err)
}

func scanAssetSighting(sc scanner) (domain.AssetSighting, error) {
	var sight domain.AssetSighting
	var at string
	if err := sc.Scan(&sight.ID, &sight.EngagementID, &sight.AssetID, &sight.RunID, &at); err != nil {
		return sight, err
	}
	sight.At = parseTime(at)
	return sight, nil
}

// ListAssetSightingsByEngagement lists an engagement's asset sightings ordered
// by at ascending (then id for determinism on equal timestamps).
func (s *Store) ListAssetSightingsByEngagement(ctx context.Context, engagementID string) ([]domain.AssetSighting, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+assetSightingCols+` FROM asset_sightings WHERE engagement_id=? ORDER BY at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.AssetSighting{}
	for rows.Next() {
		sight, err := scanAssetSighting(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sight)
	}
	return out, rows.Err()
}

const reconCoverageCols = `id, engagement_id, run_id, scope, at`

// CreateReconCoverage appends one recon-coverage marker to the engagement's
// append-only log. Duplicate ids map to ErrConflict.
func (s *Store) CreateReconCoverage(ctx context.Context, cov domain.ReconCoverage) error {
	if cov.At.IsZero() {
		cov.At = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO recon_coverage (`+reconCoverageCols+`) VALUES (?,?,?,?,?)`,
		cov.ID, cov.EngagementID, cov.RunID, cov.Scope, formatTime(cov.At))
	return mapConstraintErr(err)
}

func scanReconCoverage(sc scanner) (domain.ReconCoverage, error) {
	var cov domain.ReconCoverage
	var at string
	if err := sc.Scan(&cov.ID, &cov.EngagementID, &cov.RunID, &cov.Scope, &at); err != nil {
		return cov, err
	}
	cov.At = parseTime(at)
	return cov, nil
}

// ListReconCoverageByEngagement lists an engagement's recon-coverage markers
// ordered by at ascending (then id for determinism on equal timestamps).
func (s *Store) ListReconCoverageByEngagement(ctx context.Context, engagementID string) ([]domain.ReconCoverage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+reconCoverageCols+` FROM recon_coverage WHERE engagement_id=? ORDER BY at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ReconCoverage{}
	for rows.Next() {
		cov, err := scanReconCoverage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cov)
	}
	return out, rows.Err()
}

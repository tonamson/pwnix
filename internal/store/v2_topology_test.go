package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

// seedV2Engagement inserts an active engagement with valid dates and returns
// its ID. Shared by later V2 store tests (sessions, vault, ...).
func seedV2Engagement(t *testing.T, st *Store) string {
	t.Helper()
	now := time.Now().UTC()
	id := uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "v2-test", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func TestTopologyRoundTripAndCascade(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	seg := domain.Segment{ID: "seg-1", EngagementID: engID, Name: "internal", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3}
	require.NoError(t, st.CreateSegment(ctx, seg))
	a := domain.Asset{ID: "a-1", EngagementID: engID, Kind: domain.AssetHost, Name: "dc01", IP: "10.10.0.5", SegmentID: seg.ID, AttributesJSON: `{"os":"windows"}`}
	require.NoError(t, st.CreateAsset(ctx, a))
	require.NoError(t, st.CreateService(ctx, domain.Service{ID: "s-1", AssetID: a.ID, Port: 445, Protocol: "tcp", Banner: "SMB"}))
	require.NoError(t, st.CreateAssetEdge(ctx, domain.AssetEdge{ID: "e-1", EngagementID: engID, FromAssetID: a.ID, ToAssetID: a.ID, Kind: "reachable"}))
	topo, err := st.GetTopology(ctx, engID)
	require.NoError(t, err)
	require.Len(t, topo.Assets, 1)
	require.Len(t, topo.ServicesByAsset[a.ID], 1)
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	_, err = st.GetAsset(ctx, a.ID)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestEngagementProfileDefaults(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC()

	// Empty Profile/Environment normalize to web/production on write and read.
	e := domain.Engagement{ID: "eng-defaults", Name: "Defaults", Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, st.CreateEngagement(ctx, e))
	got, err := st.GetEngagement(ctx, e.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementProfileWeb, got.Profile)
	require.Equal(t, domain.EnvironmentProduction, got.Environment)

	// Explicit values round-trip.
	e = domain.Engagement{
		ID: "eng-explicit", Name: "Explicit", Status: domain.EngagementDraft,
		Profile: domain.EngagementProfileResearch, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, e))
	got, err = st.GetEngagement(ctx, e.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementProfileResearch, got.Profile)
	require.Equal(t, domain.EnvironmentLab, got.Environment)

	// UpdateEngagement persists a changed valid profile/environment.
	got.Profile = domain.EngagementProfileAPTInternal
	got.Environment = domain.EnvironmentLab
	require.NoError(t, st.UpdateEngagement(ctx, *got))
	got, err = st.GetEngagement(ctx, e.ID)
	require.NoError(t, err)
	require.Equal(t, domain.EngagementProfileAPTInternal, got.Profile)
	require.Equal(t, domain.EnvironmentLab, got.Environment)

	// Invalid enums are rejected on create and update.
	bad := domain.Engagement{ID: "eng-bad", Name: "Bad", Status: domain.EngagementDraft, Profile: "bogus", CreatedAt: now, UpdatedAt: now}
	require.Error(t, st.CreateEngagement(ctx, bad))
	bad = domain.Engagement{ID: "eng-bad", Name: "Bad", Status: domain.EngagementDraft, Environment: "staging", CreatedAt: now, UpdatedAt: now}
	require.Error(t, st.CreateEngagement(ctx, bad))
	got, err = st.GetEngagement(ctx, "eng-explicit")
	require.NoError(t, err)
	got.Profile = "bogus"
	require.Error(t, st.UpdateEngagement(ctx, *got))

	// A raw empty value (legacy writer bypassing the store) reads as the default.
	_, err = st.DB().ExecContext(ctx, `UPDATE engagements SET profile='', environment='' WHERE id=?`, "eng-explicit")
	require.NoError(t, err)
	got, err = st.GetEngagement(ctx, "eng-explicit")
	require.NoError(t, err)
	require.Equal(t, domain.EngagementProfileWeb, got.Profile)
	require.Equal(t, domain.EnvironmentProduction, got.Environment)

	// List surfaces normalized values too.
	all, err := st.ListEngagements(ctx)
	require.NoError(t, err)
	require.Len(t, all, 2)
	for _, eng := range all {
		require.True(t, eng.Profile.Valid())
		require.True(t, eng.Environment.Valid())
	}
}

func TestAssetCRUDAndValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)

	a := domain.Asset{
		ID: "a-1", EngagementID: engID, Kind: domain.AssetHost, Name: "dc01", IP: "10.10.0.5",
		CreatedAt: t0, UpdatedAt: t0,
	}
	require.NoError(t, st.CreateAsset(ctx, a))
	got, err := st.GetAsset(ctx, a.ID)
	require.NoError(t, err)
	require.Equal(t, "[]", got.PortsServicesJSON)
	require.Equal(t, "[]", got.TechJSON)
	require.Equal(t, "{}", got.AttributesJSON)
	require.Equal(t, domain.AssetStatusObserved, got.Status)
	require.False(t, got.CreatedAt.IsZero())
	require.Equal(t, got.CreatedAt, got.UpdatedAt)

	// Deterministic list ordering by created_at then id.
	b := domain.Asset{ID: "a-2", EngagementID: engID, Kind: domain.AssetDomain, Name: "example.test", CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute)}
	require.NoError(t, st.CreateAsset(ctx, b))
	list, err := st.ListAssetsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, []string{"a-1", "a-2"}, []string{list[0].ID, list[1].ID})

	// Update mutates all mutable fields.
	got.Name = "dc01-renamed"
	got.Kind = domain.AssetIP
	got.IP = "10.10.0.6"
	got.Hostname = "dc01.corp.test"
	got.Status = "active"
	got.Source = "nmap"
	got.FirstSeen = t0
	got.LastSeen = t0.Add(time.Hour)
	got.AttributesJSON = `{"role":"dc"}`
	got.UpdatedAt = t0.Add(2 * time.Hour)
	require.NoError(t, st.UpdateAsset(ctx, *got))
	updated, err := st.GetAsset(ctx, a.ID)
	require.NoError(t, err)
	require.Equal(t, "dc01-renamed", updated.Name)
	require.Equal(t, domain.AssetIP, updated.Kind)
	require.Equal(t, "10.10.0.6", updated.IP)
	require.Equal(t, "dc01.corp.test", updated.Hostname)
	require.Equal(t, "active", updated.Status)
	require.Equal(t, "nmap", updated.Source)
	require.Equal(t, t0.Add(time.Hour), updated.LastSeen)
	require.Equal(t, `{"role":"dc"}`, updated.AttributesJSON)

	// Invalid values are rejected.
	invalid := *updated
	invalid.Kind = "mobile"
	require.Error(t, st.CreateAsset(ctx, invalid))
	invalid = *updated
	invalid.IP = "not-an-ip"
	require.Error(t, st.UpdateAsset(ctx, invalid))
	invalid = *updated
	invalid.AttributesJSON = `[1]`
	require.Error(t, st.UpdateAsset(ctx, invalid))

	// Update/delete of missing rows map to ErrNotFound.
	missing := *updated
	missing.ID = "a-missing"
	require.ErrorIs(t, st.UpdateAsset(ctx, missing), ErrNotFound)
	require.ErrorIs(t, st.DeleteAsset(ctx, "a-missing"), ErrNotFound)
	require.NoError(t, st.DeleteAsset(ctx, a.ID))
	_, err = st.GetAsset(ctx, a.ID)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestSegmentServiceAndEdgeCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

	seg := domain.Segment{ID: "seg-1", EngagementID: engID, Name: "dmz", Zone: domain.ZoneDMZ, CIDR: "192.168.10.0/24", Profile: domain.SegmentProfileProxy, AttributesJSON: "{}", CreatedAt: t0, UpdatedAt: t0}
	require.NoError(t, st.CreateSegment(ctx, seg))
	gotSeg, err := st.GetSegment(ctx, seg.ID)
	require.NoError(t, err)
	require.Equal(t, seg, *gotSeg)

	seg2 := domain.Segment{ID: "seg-2", EngagementID: engID, Name: "lab", Zone: domain.ZoneLab, CIDR: "10.20.0.0/16", Profile: domain.SegmentProfileL2, CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute)}
	require.NoError(t, st.CreateSegment(ctx, seg2))
	segments, err := st.ListSegmentsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, []string{"seg-1", "seg-2"}, []string{segments[0].ID, segments[1].ID})

	// Invalid zone/profile rejected.
	badSeg := seg
	badSeg.ID = "seg-bad"
	badSeg.Zone = "wan"
	require.Error(t, st.CreateSegment(ctx, badSeg))

	a := domain.Asset{ID: "a-1", EngagementID: engID, Kind: domain.AssetHost, Name: "web01", CreatedAt: t0, UpdatedAt: t0}
	require.NoError(t, st.CreateAsset(ctx, a))
	require.NoError(t, st.CreateService(ctx, domain.Service{ID: "s-445", AssetID: a.ID, Port: 445, Protocol: "tcp"}))
	require.NoError(t, st.CreateService(ctx, domain.Service{ID: "s-80", AssetID: a.ID, Port: 80, Protocol: "tcp", Banner: "http"}))
	// Invalid port/protocol rejected.
	require.Error(t, st.CreateService(ctx, domain.Service{ID: "s-bad", AssetID: a.ID, Port: 0, Protocol: "tcp"}))
	require.Error(t, st.CreateService(ctx, domain.Service{ID: "s-bad", AssetID: a.ID, Port: 1, Protocol: ""}))

	services, err := st.ListServicesByAsset(ctx, a.ID)
	require.NoError(t, err)
	require.Len(t, services, 2)
	require.Equal(t, []int{80, 445}, []int{services[0].Port, services[1].Port})

	// Deleting the asset cascades its services.
	require.NoError(t, st.DeleteAsset(ctx, a.ID))
	services, err = st.ListServicesByAsset(ctx, a.ID)
	require.NoError(t, err)
	require.Empty(t, services)

	// Edge CRUD + cascade on asset delete.
	a1 := domain.Asset{ID: "a-10", EngagementID: engID, Kind: domain.AssetHost, Name: "pivot", CreatedAt: t0, UpdatedAt: t0}
	a2 := domain.Asset{ID: "a-11", EngagementID: engID, Kind: domain.AssetHost, Name: "target", CreatedAt: t0, UpdatedAt: t0}
	require.NoError(t, st.CreateAsset(ctx, a1))
	require.NoError(t, st.CreateAsset(ctx, a2))
	edge := domain.AssetEdge{ID: "e-1", EngagementID: engID, FromAssetID: a1.ID, ToAssetID: a2.ID, Kind: "pivot", EvidenceRef: "inv-1", CreatedAt: t0}
	require.NoError(t, st.CreateAssetEdge(ctx, edge))
	edges, err := st.ListAssetEdgesByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, edges, 1)
	require.Equal(t, edge.FromAssetID, edges[0].FromAssetID)
	require.Equal(t, t0, edges[0].CreatedAt)

	require.NoError(t, st.DeleteAsset(ctx, a2.ID))
	edges, err = st.ListAssetEdgesByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Empty(t, edges)

	// Segment delete/not-found.
	require.NoError(t, st.DeleteSegment(ctx, seg.ID))
	_, err = st.GetSegment(ctx, seg.ID)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteSegment(ctx, seg.ID), ErrNotFound)
}

func TestCreateAssetEdgeEnforcesEngagementOwnership(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engA := seedV2Engagement(t, st)
	engB := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)

	// An edge may not reference an asset of another engagement: the asset FKs
	// alone would let GetTopology(A) surface B's asset IDs.
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{ID: "a-a", EngagementID: engA, Kind: domain.AssetHost, Name: "a", CreatedAt: t0, UpdatedAt: t0}))
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{ID: "a-b", EngagementID: engB, Kind: domain.AssetHost, Name: "b", CreatedAt: t0, UpdatedAt: t0}))
	err := st.CreateAssetEdge(ctx, domain.AssetEdge{ID: "e-cross", EngagementID: engA, FromAssetID: "a-a", ToAssetID: "a-b", Kind: "reachable"})
	require.Error(t, err)
	edges, err := st.ListAssetEdgesByEngagement(ctx, engA)
	require.NoError(t, err)
	require.Empty(t, edges)

	// Same-engagement edges (including self-edges) are accepted.
	require.NoError(t, st.CreateAssetEdge(ctx, domain.AssetEdge{ID: "e-same", EngagementID: engA, FromAssetID: "a-a", ToAssetID: "a-a", Kind: "reachable"}))
	edges, err = st.ListAssetEdgesByEngagement(ctx, engA)
	require.NoError(t, err)
	require.Len(t, edges, 1)
	require.Equal(t, "e-same", edges[0].ID)
}

func TestGetTopologyAggregate(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	require.NoError(t, st.CreateSegment(ctx, domain.Segment{ID: "seg-1", EngagementID: engID, Name: "internal", Zone: domain.ZoneInternal, CIDR: "10.0.0.0/24", Profile: domain.SegmentProfileL3, CreatedAt: t0, UpdatedAt: t0}))
	require.NoError(t, st.CreateSegment(ctx, domain.Segment{ID: "seg-2", EngagementID: engID, Name: "dmz", Zone: domain.ZoneDMZ, CIDR: "10.0.1.0/24", Profile: domain.SegmentProfileProxy, CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute)}))
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{ID: "a-1", EngagementID: engID, Kind: domain.AssetHost, Name: "dc01", SegmentID: "seg-1", CreatedAt: t0, UpdatedAt: t0}))
	require.NoError(t, st.CreateAsset(ctx, domain.Asset{ID: "a-2", EngagementID: engID, Kind: domain.AssetDomain, Name: "example.test", CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(time.Minute)}))
	require.NoError(t, st.CreateService(ctx, domain.Service{ID: "s-2", AssetID: "a-1", Port: 445, Protocol: "tcp"}))
	require.NoError(t, st.CreateService(ctx, domain.Service{ID: "s-1", AssetID: "a-1", Port: 80, Protocol: "tcp"}))
	require.NoError(t, st.CreateAssetEdge(ctx, domain.AssetEdge{ID: "e-1", EngagementID: engID, FromAssetID: "a-1", ToAssetID: "a-2", Kind: "reachable", CreatedAt: t0}))

	topo, err := st.GetTopology(ctx, engID)
	require.NoError(t, err)
	require.NoError(t, topo.Validate())
	require.Len(t, topo.Segments, 2)
	require.Equal(t, []string{"seg-1", "seg-2"}, []string{topo.Segments[0].ID, topo.Segments[1].ID})
	require.Len(t, topo.Assets, 2)
	require.Equal(t, []string{"a-1", "a-2"}, []string{topo.Assets[0].ID, topo.Assets[1].ID})
	require.Len(t, topo.ServicesByAsset["a-1"], 2)
	require.Equal(t, []int{80, 445}, []int{topo.ServicesByAsset["a-1"][0].Port, topo.ServicesByAsset["a-1"][1].Port})
	require.NotNil(t, topo.ServicesByAsset["a-2"])
	require.Empty(t, topo.ServicesByAsset["a-2"])
	require.Len(t, topo.Edges, 1)

	// Empty engagement aggregate returns empty (not nil) collections.
	emptyEng := seedV2Engagement(t, st)
	empty, err := st.GetTopology(ctx, emptyEng)
	require.NoError(t, err)
	require.Empty(t, empty.Segments)
	require.Empty(t, empty.Assets)
	require.Empty(t, empty.Edges)
	require.NotNil(t, empty.ServicesByAsset)

	// Missing engagement maps to ErrNotFound.
	_, err = st.GetTopology(ctx, "missing-engagement")
	require.ErrorIs(t, err, ErrNotFound)
}

// --- Migration tests ---

func TestV2TopologyMigrationFreshUpAndCascade(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{"segments", "assets", "services", "asset_edges"} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	engCols := tableColumns(t, db, "engagements")
	require.True(t, engCols["profile"])
	require.True(t, engCols["environment"])

	ts := formatTime(time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-v2', 'V2', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Legacy rows get the documented defaults.
	var profile, environment string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT profile, environment FROM engagements WHERE id='eng-v2'`).Scan(&profile, &environment))
	require.Equal(t, "web", profile)
	require.Equal(t, "production", environment)

	// Enum CHECK constraints.
	_, err = db.ExecContext(ctx, `INSERT INTO segments (id, engagement_id, name, zone, cidr, profile, created_at, updated_at) VALUES ('seg-bad', 'eng-v2', 'x', 'wan', '10.0.0.0/24', 'l3', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO segments (id, engagement_id, name, zone, cidr, profile, created_at, updated_at) VALUES ('seg-bad', 'eng-v2', 'x', 'internal', '10.0.0.0/24', 'l4', ?, ?)`, ts, ts)
	require.Error(t, err)

	_, err = db.ExecContext(ctx, `INSERT INTO segments (id, engagement_id, name, zone, cidr, profile, created_at, updated_at) VALUES ('seg-1', 'eng-v2', 'internal', 'internal', '10.0.0.0/24', 'l3', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO assets (id, engagement_id, kind, name, segment_id, created_at, updated_at) VALUES ('a-1', 'eng-v2', 'host', 'dc01', 'seg-1', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO assets (id, engagement_id, kind, name, created_at, updated_at) VALUES ('a-bad', 'eng-v2', 'mobile', 'x', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO services (id, asset_id, port, protocol, created_at, updated_at) VALUES ('s-1', 'a-1', 445, 'tcp', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO services (id, asset_id, port, protocol, created_at, updated_at) VALUES ('s-bad', 'a-1', 0, 'tcp', ?, ?)`, ts, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO asset_edges (id, engagement_id, from_asset_id, to_asset_id, kind, created_at) VALUES ('e-1', 'eng-v2', 'a-1', 'a-1', 'reachable', ?)`, ts)
	require.NoError(t, err)

	// Engagement delete cascades segments/assets/services/edges.
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-v2'`)
	require.NoError(t, err)
	for _, table := range []string{"segments", "assets", "services", "asset_edges"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on engagement delete", table)
	}

	// Asset delete cascades services and edges.
	_, err = db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-v2b', 'V2b', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO assets (id, engagement_id, kind, name, created_at, updated_at) VALUES ('a-b', 'eng-v2b', 'host', 'web', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO services (id, asset_id, port, protocol, created_at, updated_at) VALUES ('s-b', 'a-b', 80, 'tcp', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO asset_edges (id, engagement_id, from_asset_id, to_asset_id, kind, created_at) VALUES ('e-b', 'eng-v2b', 'a-b', 'a-b', 'reachable', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM assets WHERE id='a-b'`)
	require.NoError(t, err)
	var services, edges int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM services`).Scan(&services))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM asset_edges`).Scan(&edges))
	require.Equal(t, []int{0, 0}, []int{services, edges})
}

func TestV2TopologyMigrationUpgradeFromM7(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 8))

	ts := formatTime(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, client, status, created_at, updated_at) VALUES ('eng-existing', 'Existing', 'Acme', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	// Existing rows are preserved and get the defaults.
	var name, client, profile, environment string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name, client, profile, environment FROM engagements WHERE id='eng-existing'`).Scan(&name, &client, &profile, &environment))
	require.Equal(t, "Existing", name)
	require.Equal(t, "Acme", client)
	require.Equal(t, "web", profile)
	require.Equal(t, "production", environment)

	// New tables are usable after the upgrade.
	_, err = db.ExecContext(ctx, `INSERT INTO segments (id, engagement_id, name, zone, cidr, profile, created_at, updated_at) VALUES ('seg-up', 'eng-existing', 'lab', 'lab', '10.30.0.0/24', 'l2', ?, ?)`, ts, ts)
	require.NoError(t, err)
}

func TestV2TopologyMigrationDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	ts := formatTime(time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, profile, environment, created_at, updated_at) VALUES ('eng-down', 'Down', 'active', 'apt_internal', 'lab', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO segments (id, engagement_id, name, zone, cidr, profile, created_at, updated_at) VALUES ('seg-down', 'eng-down', 'internal', 'internal', '10.40.0.0/24', 'l3', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO assets (id, engagement_id, kind, name, created_at, updated_at) VALUES ('a-down', 'eng-down', 'host', 'dc', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO services (id, asset_id, port, protocol, created_at, updated_at) VALUES ('s-down', 'a-down', 445, 'tcp', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO asset_edges (id, engagement_id, from_asset_id, to_asset_id, kind, created_at) VALUES ('e-down', 'eng-down', 'a-down', 'a-down', 'reachable', ?)`, ts)
	require.NoError(t, err)

	// Roll back past the topology migration specifically: later migrations
	// (vault, ...) sit above it, so a single DownContext would only revert the
	// newest one.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 8))
	for _, table := range []string{"segments", "assets", "services", "asset_edges"} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	engCols := tableColumns(t, db, "engagements")
	require.False(t, engCols["profile"])
	require.False(t, engCols["environment"])
	// The engagement row itself survives (only the V2 tables/columns are reverted).
	var name string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-down'`).Scan(&name))
	require.Equal(t, "Down", name)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "segments"))
	require.True(t, tableExists(t, db, "assets"))
	var profile, environment string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT profile, environment FROM engagements WHERE id='eng-down'`).Scan(&profile, &environment))
	require.Equal(t, "web", profile)
	require.Equal(t, "production", environment)
	var assetCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM assets`).Scan(&assetCount))
	require.Equal(t, 0, assetCount)
}

func TestReconObservationStoreOrderAndScoping(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	t0 := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)

	// Asset sightings: insert out of At order, engagement-scoped.
	require.NoError(t, st.CreateAssetSighting(ctx, domain.AssetSighting{
		ID: "sg-3", EngagementID: engID, AssetID: "a-1", RunID: "run-1", At: t0.Add(3 * time.Minute)}))
	require.NoError(t, st.CreateAssetSighting(ctx, domain.AssetSighting{
		ID: "sg-1", EngagementID: engID, AssetID: "a-1", RunID: "run-1", At: t0.Add(1 * time.Minute)}))
	require.NoError(t, st.CreateAssetSighting(ctx, domain.AssetSighting{
		ID: "sg-2", EngagementID: engID, AssetID: "a-2", RunID: "run-1", At: t0.Add(2 * time.Minute)}))
	require.NoError(t, st.CreateAssetSighting(ctx, domain.AssetSighting{
		ID: "sg-x", EngagementID: otherEng, AssetID: "a-9", RunID: "run-2", At: t0.Add(1 * time.Minute)}))

	gotS, err := st.ListAssetSightingsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, []string{"sg-1", "sg-2", "sg-3"}, []string{gotS[0].ID, gotS[1].ID, gotS[2].ID})
	require.Equal(t, "a-1", gotS[0].AssetID)
	require.Equal(t, "run-1", gotS[0].RunID)
	require.True(t, gotS[0].At.Equal(t0.Add(1*time.Minute)))

	otherS, err := st.ListAssetSightingsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.Len(t, otherS, 1)
	require.Equal(t, "sg-x", otherS[0].ID)

	emptyS, err := st.ListAssetSightingsByEngagement(ctx, "eng-missing")
	require.NoError(t, err)
	require.NotNil(t, emptyS)
	require.Empty(t, emptyS)

	// Recon coverage: Scope is the segment key the run covered.
	require.NoError(t, st.CreateReconCoverage(ctx, domain.ReconCoverage{
		ID: "cv-2", EngagementID: engID, RunID: "run-1", Scope: "seg-b", At: t0.Add(2 * time.Minute)}))
	require.NoError(t, st.CreateReconCoverage(ctx, domain.ReconCoverage{
		ID: "cv-1", EngagementID: engID, RunID: "run-1", Scope: "seg-a", At: t0.Add(1 * time.Minute)}))
	require.NoError(t, st.CreateReconCoverage(ctx, domain.ReconCoverage{
		ID: "cv-x", EngagementID: otherEng, RunID: "run-2", Scope: "seg-a", At: t0.Add(1 * time.Minute)}))

	gotC, err := st.ListReconCoverageByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Equal(t, []string{"cv-1", "cv-2"}, []string{gotC[0].ID, gotC[1].ID})
	require.Equal(t, []string{"seg-a", "seg-b"}, []string{gotC[0].Scope, gotC[1].Scope})
	require.Equal(t, "run-1", gotC[0].RunID)
	require.True(t, gotC[0].At.Equal(t0.Add(1*time.Minute)))

	emptyC, err := st.ListReconCoverageByEngagement(ctx, "eng-missing")
	require.NoError(t, err)
	require.NotNil(t, emptyC)
	require.Empty(t, emptyC)
}

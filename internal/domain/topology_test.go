package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTopologyEnums(t *testing.T) {
	profiles := []EngagementProfile{
		EngagementProfileWeb, EngagementProfileAPTInternal, EngagementProfileCloud, EngagementProfileResearch,
	}
	for _, p := range profiles {
		require.True(t, p.Valid(), string(p))
	}
	require.False(t, EngagementProfile("").Valid())
	require.False(t, EngagementProfile("bogus").Valid())

	require.Equal(t, EngagementProfileWeb, EngagementProfile("").Effective())
	require.Equal(t, EngagementProfileCloud, EngagementProfileCloud.Effective())

	environments := []Environment{EnvironmentLab, EnvironmentProduction}
	for _, e := range environments {
		require.True(t, e.Valid(), string(e))
	}
	require.False(t, Environment("").Valid())
	require.False(t, Environment("staging").Valid())
	require.Equal(t, EnvironmentProduction, Environment("").Effective())
	require.Equal(t, EnvironmentLab, EnvironmentLab.Effective())

	for _, z := range []SegmentZone{ZoneInternet, ZoneInternal, ZoneDMZ, ZoneLab} {
		require.True(t, z.Valid(), string(z))
	}
	require.False(t, SegmentZone("").Valid())
	require.False(t, SegmentZone("wan").Valid())

	for _, p := range []SegmentProfile{SegmentProfileInternal, SegmentProfileProxy, SegmentProfileL3, SegmentProfileL2} {
		require.True(t, p.Valid(), string(p))
	}
	require.False(t, SegmentProfile("").Valid())
	require.False(t, SegmentProfile("l4").Valid())

	for _, k := range []AssetKind{AssetHost, AssetDomain, AssetURL, AssetIP, AssetCIDR, AssetCloudResource, AssetRepo} {
		require.True(t, k.Valid(), string(k))
	}
	require.False(t, AssetKind("").Valid())
	require.False(t, AssetKind("mobile").Valid())
}

func TestEngagementNormalizeAndValidate(t *testing.T) {
	var zero Engagement
	normalized := zero.Normalize()
	require.Equal(t, EngagementProfileWeb, normalized.Profile)
	require.Equal(t, EnvironmentProduction, normalized.Environment)
	require.Equal(t, TestBlackbox, normalized.TestType)
	require.Equal(t, EngagementProfile(""), zero.Profile, "Normalize must not mutate the receiver")
	require.NoError(t, zero.Validate(), "zero values are valid through normalization")
	require.NoError(t, normalized.Validate())

	e := Engagement{Profile: EngagementProfileResearch, Environment: EnvironmentLab, TestType: TestBlackbox}
	require.Equal(t, e, e.Normalize())
	require.NoError(t, e.Validate())

	require.Error(t, Engagement{Profile: EngagementProfile("bogus")}.Validate())
	require.Error(t, Engagement{Environment: Environment("staging")}.Validate())
}

func TestSegmentValidate(t *testing.T) {
	valid := Segment{
		ID: "seg-1", EngagementID: "eng-1", Name: "internal", Zone: ZoneInternal,
		CIDR: "10.10.0.0/24", Profile: SegmentProfileL3, AttributesJSON: `{"vlan":10}`,
	}
	require.NoError(t, valid.Validate())

	cases := []struct {
		name string
		mut  func(*Segment)
	}{
		{"missing id", func(s *Segment) { s.ID = "" }},
		{"missing engagement", func(s *Segment) { s.EngagementID = "" }},
		{"missing name", func(s *Segment) { s.Name = "  " }},
		{"invalid zone", func(s *Segment) { s.Zone = "wan" }},
		{"invalid profile", func(s *Segment) { s.Profile = "l4" }},
		{"invalid cidr", func(s *Segment) { s.CIDR = "10.10.0.0" }},
		{"empty cidr", func(s *Segment) { s.CIDR = "" }},
		{"attributes not object", func(s *Segment) { s.AttributesJSON = `[1]` }},
		{"attributes invalid json", func(s *Segment) { s.AttributesJSON = `{` }},
		{"control char", func(s *Segment) { s.Name = "bad\x00name" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seg := valid
			tc.mut(&seg)
			require.Error(t, seg.Validate())
		})
	}
}

func TestAssetValidate(t *testing.T) {
	valid := Asset{
		ID: "a-1", EngagementID: "eng-1", Kind: AssetHost, Name: "dc01",
		IP: "10.10.0.5", SegmentID: "seg-1",
		PortsServicesJSON: `[{"port":445}]`, TechJSON: `["smb"]`,
		AttributesJSON: `{"os":"windows"}`, Status: AssetStatusObserved,
	}
	require.NoError(t, valid.Validate())

	cases := []struct {
		name string
		mut  func(*Asset)
	}{
		{"missing id", func(a *Asset) { a.ID = "" }},
		{"missing engagement", func(a *Asset) { a.EngagementID = "" }},
		{"invalid kind", func(a *Asset) { a.Kind = "mobile" }},
		{"missing name", func(a *Asset) { a.Name = "" }},
		{"invalid ip", func(a *Asset) { a.IP = "999.1.1.1" }},
		{"ports not array", func(a *Asset) { a.PortsServicesJSON = `{"port":445}` }},
		{"tech not array", func(a *Asset) { a.TechJSON = `"smb"` }},
		{"attributes not object", func(a *Asset) { a.AttributesJSON = `[]` }},
		{"attributes invalid json", func(a *Asset) { a.AttributesJSON = `{"os":` }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := valid
			tc.mut(&a)
			require.Error(t, a.Validate())
		})
	}
}

func TestServiceValidate(t *testing.T) {
	valid := Service{ID: "s-1", AssetID: "a-1", Port: 445, Protocol: "tcp", Banner: "SMB", TLSJSON: `{}`}
	require.NoError(t, valid.Validate())

	cases := []struct {
		name string
		mut  func(*Service)
	}{
		{"missing id", func(s *Service) { s.ID = "" }},
		{"missing asset", func(s *Service) { s.AssetID = "" }},
		{"port zero", func(s *Service) { s.Port = 0 }},
		{"port too high", func(s *Service) { s.Port = 65536 }},
		{"missing protocol", func(s *Service) { s.Protocol = "" }},
		{"tls not object", func(s *Service) { s.TLSJSON = `[]` }},
		{"tls invalid json", func(s *Service) { s.TLSJSON = `{` }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := valid
			tc.mut(&svc)
			require.Error(t, svc.Validate())
		})
	}
}

func TestAssetEdgeValidate(t *testing.T) {
	valid := AssetEdge{
		ID: "e-1", EngagementID: "eng-1", FromAssetID: "a-1", ToAssetID: "a-2",
		Kind: "reachable", EvidenceRef: "inv-1",
	}
	require.NoError(t, valid.Validate())

	cases := []struct {
		name string
		mut  func(*AssetEdge)
	}{
		{"missing id", func(e *AssetEdge) { e.ID = "" }},
		{"missing engagement", func(e *AssetEdge) { e.EngagementID = "" }},
		{"missing from", func(e *AssetEdge) { e.FromAssetID = "" }},
		{"missing to", func(e *AssetEdge) { e.ToAssetID = "" }},
		{"missing kind", func(e *AssetEdge) { e.Kind = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			edge := valid
			tc.mut(&edge)
			require.Error(t, edge.Validate())
		})
	}
}

func TestTopologyAggregateValidate(t *testing.T) {
	seg := Segment{ID: "seg-1", EngagementID: "eng-1", Name: "internal", Zone: ZoneInternal, CIDR: "10.10.0.0/24", Profile: SegmentProfileL3}
	a := Asset{ID: "a-1", EngagementID: "eng-1", Kind: AssetHost, Name: "dc01", SegmentID: seg.ID}
	b := Asset{ID: "a-2", EngagementID: "eng-1", Kind: AssetHost, Name: "dc02"}
	topo := Topology{
		Segments: []Segment{seg},
		Assets:   []Asset{a, b},
		ServicesByAsset: map[string][]Service{
			a.ID: {{ID: "s-1", AssetID: a.ID, Port: 445, Protocol: "tcp"}},
			b.ID: {},
		},
		Edges: []AssetEdge{{ID: "e-1", EngagementID: "eng-1", FromAssetID: a.ID, ToAssetID: b.ID, Kind: "reachable"}},
	}
	require.NoError(t, topo.Validate())

	bad := topo
	bad.ServicesByAsset = map[string][]Service{"missing": {{ID: "s-2", AssetID: "missing", Port: 1, Protocol: "tcp"}}}
	require.Error(t, bad.Validate())

	bad = topo
	bad.Edges = []AssetEdge{{ID: "e-2", EngagementID: "eng-1", FromAssetID: a.ID, ToAssetID: "missing", Kind: "reachable"}}
	require.Error(t, bad.Validate())

	bad = topo
	bad.Assets = []Asset{{ID: "a-3", EngagementID: "eng-1", Kind: AssetHost, Name: "dc03", SegmentID: "missing"}}
	bad.ServicesByAsset = map[string][]Service{}
	bad.Edges = []AssetEdge{}
	require.Error(t, bad.Validate())

	// A dangling segment reference is rejected even when no segments exist.
	bad = topo
	bad.Segments = []Segment{}
	bad.Assets = []Asset{{ID: "a-4", EngagementID: "eng-1", Kind: AssetHost, Name: "dc04", SegmentID: "missing"}}
	bad.ServicesByAsset = map[string][]Service{}
	bad.Edges = []AssetEdge{}
	require.Error(t, bad.Validate())
}

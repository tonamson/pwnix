package domain

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

// Topology domain types (V2 U1). Enum zero values are NOT meaningful: only
// EngagementProfile and Environment normalize their zero value (to web and
// production respectively) because pre-V2 engagement rows predate the
// columns. Every other enum (zone, segment profile, asset kind) rejects the
// empty string via Valid, and the store validates before writing.

const (
	maxTopologyIDLen   = 128
	maxTopologyNameLen = 255
	maxTopologyTextLen = 1024
	maxTopologyJSON    = 64 * 1024
)

// --- Engagements ---

type EngagementProfile string

const (
	EngagementProfileWeb         EngagementProfile = "web"
	EngagementProfileAPTInternal EngagementProfile = "apt_internal"
	EngagementProfileCloud       EngagementProfile = "cloud"
	EngagementProfileResearch    EngagementProfile = "research"
)

func (p EngagementProfile) Valid() bool {
	switch p {
	case EngagementProfileWeb, EngagementProfileAPTInternal, EngagementProfileCloud, EngagementProfileResearch:
		return true
	}
	return false
}

// Effective normalizes the zero value (legacy rows, empty request fields) to
// web. Non-zero values are returned unchanged; callers validate with Valid.
func (p EngagementProfile) Effective() EngagementProfile {
	if p == "" {
		return EngagementProfileWeb
	}
	return p
}

type Environment string

const (
	EnvironmentLab        Environment = "lab"
	EnvironmentProduction Environment = "production"
)

func (e Environment) Valid() bool {
	switch e {
	case EnvironmentLab, EnvironmentProduction:
		return true
	}
	return false
}

// Effective normalizes the zero value to production: production is the
// fail-closed default because lab policy is more permissive.
func (e Environment) Effective() Environment {
	if e == "" {
		return EnvironmentProduction
	}
	return e
}

// --- Segments ---

type SegmentZone string

const (
	ZoneInternet SegmentZone = "internet"
	ZoneInternal SegmentZone = "internal"
	ZoneDMZ      SegmentZone = "dmz"
	ZoneLab      SegmentZone = "lab"
)

func (z SegmentZone) Valid() bool {
	switch z {
	case ZoneInternet, ZoneInternal, ZoneDMZ, ZoneLab:
		return true
	}
	return false
}

type SegmentProfile string

const (
	SegmentProfileInternal   SegmentProfile = "internal"
	SegmentProfileProxy      SegmentProfile = "proxy"
	SegmentProfileL3         SegmentProfile = "l3"
	SegmentProfileL2         SegmentProfile = "l2"
	SegmentProfileLabWindows SegmentProfile = "lab-windows"
)

func (p SegmentProfile) Valid() bool {
	switch p {
	case SegmentProfileInternal, SegmentProfileProxy, SegmentProfileL3, SegmentProfileL2, SegmentProfileLabWindows:
		return true
	}
	return false
}

type Segment struct {
	ID                string         `json:"id"`
	EngagementID      string         `json:"engagement_id"`
	Name              string         `json:"name"`
	Zone              SegmentZone    `json:"zone"`
	CIDR              string         `json:"cidr"`
	Profile           SegmentProfile `json:"profile"`
	PivotViaSessionID string         `json:"pivot_via_session_id"`
	AttributesJSON    string         `json:"attributes_json"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

func (s Segment) Validate() error {
	if err := validateTopologyID("segment id", s.ID); err != nil {
		return err
	}
	if err := validateTopologyID("segment engagement_id", s.EngagementID); err != nil {
		return err
	}
	if err := validateTopologyName("segment name", s.Name); err != nil {
		return err
	}
	if !s.Zone.Valid() {
		return fmt.Errorf("unknown segment zone %q", s.Zone)
	}
	if !s.Profile.Valid() {
		return fmt.Errorf("unknown segment profile %q", s.Profile)
	}
	if _, _, err := net.ParseCIDR(s.CIDR); err != nil {
		return fmt.Errorf("segment cidr %q is invalid", s.CIDR)
	}
	if s.PivotViaSessionID != "" {
		if err := validateTopologyID("segment pivot_via_session_id", s.PivotViaSessionID); err != nil {
			return err
		}
	}
	if err := validateTopologyJSON("segment attributes_json", s.AttributesJSON, "object"); err != nil {
		return err
	}
	return nil
}

// --- Assets ---

type AssetKind string

const (
	AssetHost          AssetKind = "host"
	AssetDomain        AssetKind = "domain"
	AssetURL           AssetKind = "url"
	AssetIP            AssetKind = "ip"
	AssetCIDR          AssetKind = "cidr"
	AssetCloudResource AssetKind = "cloud_resource"
	AssetRepo          AssetKind = "repo"
	// AssetVM identifies a VM-backed lab asset (for example the U3 QEMU
	// Windows VM registered on the isolated lab-windows segment).
	AssetVM AssetKind = "vm"
)

func (k AssetKind) Valid() bool {
	switch k {
	case AssetHost, AssetDomain, AssetURL, AssetIP, AssetCIDR, AssetCloudResource, AssetRepo, AssetVM:
		return true
	}
	return false
}

// AssetStatusObserved is the documented default written by the store when
// Asset.Status is empty. Status itself is free-form metadata (no enum) so later
// tasks can add lifecycle states without a migration.
const AssetStatusObserved = "observed"

type Asset struct {
	ID                string    `json:"id"`
	EngagementID      string    `json:"engagement_id"`
	Kind              AssetKind `json:"kind"`
	Name              string    `json:"name"`
	IP                string    `json:"ip"`
	Hostname          string    `json:"hostname"`
	PortsServicesJSON string    `json:"ports_services_json"`
	TechJSON          string    `json:"tech_json"`
	OS                string    `json:"os"`
	SegmentID         string    `json:"segment_id"`
	Status            string    `json:"status"`
	Source            string    `json:"source"`
	FirstSeen         time.Time `json:"first_seen"`
	LastSeen          time.Time `json:"last_seen"`
	AttributesJSON    string    `json:"attributes_json"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func (a Asset) Validate() error {
	if err := validateTopologyID("asset id", a.ID); err != nil {
		return err
	}
	if err := validateTopologyID("asset engagement_id", a.EngagementID); err != nil {
		return err
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("unknown asset kind %q", a.Kind)
	}
	if err := validateTopologyName("asset name", a.Name); err != nil {
		return err
	}
	if a.IP != "" {
		if net.ParseIP(a.IP) == nil {
			return fmt.Errorf("asset ip %q is invalid", a.IP)
		}
	}
	if a.Hostname != "" {
		if err := validateTopologyText("asset hostname", a.Hostname); err != nil {
			return err
		}
	}
	if a.SegmentID != "" {
		if err := validateTopologyID("asset segment_id", a.SegmentID); err != nil {
			return err
		}
	}
	if a.Status != "" {
		if err := validateTopologyText("asset status", a.Status); err != nil {
			return err
		}
	}
	if a.Source != "" {
		if err := validateTopologyText("asset source", a.Source); err != nil {
			return err
		}
	}
	if err := validateTopologyJSON("asset ports_services_json", a.PortsServicesJSON, "array"); err != nil {
		return err
	}
	if err := validateTopologyJSON("asset tech_json", a.TechJSON, "array"); err != nil {
		return err
	}
	if err := validateTopologyJSON("asset attributes_json", a.AttributesJSON, "object"); err != nil {
		return err
	}
	return nil
}

// --- Services ---

type Service struct {
	ID        string    `json:"id"`
	AssetID   string    `json:"asset_id"`
	Port      int       `json:"port"`
	Protocol  string    `json:"protocol"`
	Banner    string    `json:"banner"`
	Tech      string    `json:"tech"`
	TLSJSON   string    `json:"tls_json"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s Service) Validate() error {
	if err := validateTopologyID("service id", s.ID); err != nil {
		return err
	}
	if err := validateTopologyID("service asset_id", s.AssetID); err != nil {
		return err
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("service port %d is outside 1-65535", s.Port)
	}
	if s.Protocol == "" {
		return fmt.Errorf("service protocol is required")
	}
	if err := validateTopologyText("service protocol", s.Protocol); err != nil {
		return err
	}
	if s.Banner != "" {
		if err := validateTopologyText("service banner", s.Banner); err != nil {
			return err
		}
	}
	if s.Tech != "" {
		if err := validateTopologyText("service tech", s.Tech); err != nil {
			return err
		}
	}
	return validateTopologyJSON("service tls_json", s.TLSJSON, "object")
}

// --- Asset edges ---

type AssetEdge struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	FromAssetID  string    `json:"from_asset_id"`
	ToAssetID    string    `json:"to_asset_id"`
	Kind         string    `json:"kind"`
	EvidenceRef  string    `json:"evidence_ref"`
	CreatedAt    time.Time `json:"created_at"`
}

func (e AssetEdge) Validate() error {
	if err := validateTopologyID("asset edge id", e.ID); err != nil {
		return err
	}
	if err := validateTopologyID("asset edge engagement_id", e.EngagementID); err != nil {
		return err
	}
	if err := validateTopologyID("asset edge from_asset_id", e.FromAssetID); err != nil {
		return err
	}
	if err := validateTopologyID("asset edge to_asset_id", e.ToAssetID); err != nil {
		return err
	}
	if e.Kind == "" {
		return fmt.Errorf("asset edge kind is required")
	}
	if err := validateTopologyText("asset edge kind", e.Kind); err != nil {
		return err
	}
	if e.EvidenceRef != "" {
		if err := validateTopologyText("asset edge evidence_ref", e.EvidenceRef); err != nil {
			return err
		}
	}
	return nil
}

// --- Recon observations (Lát 2) ---

// AssetSighting is one append-only record that recon observed an asset in a
// run. The lifecycle derivation reads the engagement tail (ordered by At) to
// count how many runs saw an asset. Nothing consumes it yet.
type AssetSighting struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	AssetID      string    `json:"asset_id"`
	RunID        string    `json:"run_id"`
	At           time.Time `json:"at"`
}

// ReconCoverage is one append-only record that a run actually covered a recon
// scope. Scope is the segment key a recon pass covers (an asset's SegmentID);
// an asset is "covered" by a run when a coverage row exists with that run's id
// and Scope == asset.SegmentID. This lets the derivation mark an asset absent
// only across runs that truly scanned its segment, never runs that skipped it.
type ReconCoverage struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	RunID        string    `json:"run_id"`
	Scope        string    `json:"scope"`
	At           time.Time `json:"at"`
}

// --- Aggregate ---

// Topology is the read model returned by Store.GetTopology: every segment and
// asset of one engagement, services grouped by asset ID (every asset has an
// entry, possibly empty), and asset edges.
type Topology struct {
	Segments        []Segment            `json:"segments"`
	Assets          []Asset              `json:"assets"`
	ServicesByAsset map[string][]Service `json:"services_by_asset"`
	Edges           []AssetEdge          `json:"edges"`
}

func (t Topology) Validate() error {
	segments := map[string]bool{}
	for _, seg := range t.Segments {
		if err := seg.Validate(); err != nil {
			return err
		}
		segments[seg.ID] = true
	}
	assets := map[string]bool{}
	for _, a := range t.Assets {
		if err := a.Validate(); err != nil {
			return err
		}
		if a.SegmentID != "" && !segments[a.SegmentID] {
			return fmt.Errorf("asset %s references unknown segment %s", a.ID, a.SegmentID)
		}
		assets[a.ID] = true
	}
	for assetID, services := range t.ServicesByAsset {
		if !assets[assetID] {
			return fmt.Errorf("services reference unknown asset %s", assetID)
		}
		for _, svc := range services {
			if err := svc.Validate(); err != nil {
				return err
			}
			if svc.AssetID != assetID {
				return fmt.Errorf("service %s asset_id %s does not match group %s", svc.ID, svc.AssetID, assetID)
			}
		}
	}
	for _, edge := range t.Edges {
		if err := edge.Validate(); err != nil {
			return err
		}
		if !assets[edge.FromAssetID] || !assets[edge.ToAssetID] {
			return fmt.Errorf("asset edge %s references unknown asset", edge.ID)
		}
	}
	return nil
}

// --- Validation helpers ---

func validateTopologyID(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(v) > maxTopologyIDLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxTopologyIDLen)
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return validateTopologyText(field, v)
}

func validateTopologyName(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(v) > maxTopologyNameLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxTopologyNameLen)
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return validateTopologyText(field, v)
}

// validateTopologyText rejects invalid UTF-8, NUL and other control
// characters (tab/newline/CR are allowed in free text).
func validateTopologyText(field, v string) error {
	if len(v) > maxTopologyTextLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxTopologyTextLen)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range v {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

// validateTopologyJSON accepts an empty string (the store normalizes it to the
// column default) or a bounded JSON value whose top level is want ("object" or
// "array").
func validateTopologyJSON(field, raw, want string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > maxTopologyJSON {
		return fmt.Errorf("%s exceeds %d bytes", field, maxTopologyJSON)
	}
	if !json.Valid([]byte(trimmed)) {
		return fmt.Errorf("%s is not valid JSON", field)
	}
	switch want {
	case "object":
		if trimmed[0] != '{' {
			return fmt.Errorf("%s must be a JSON object", field)
		}
	case "array":
		if trimmed[0] != '[' {
			return fmt.Errorf("%s must be a JSON array", field)
		}
	}
	return nil
}

// NodeIdentityOverrideKind is the operator's manual identity decision on map
// nodes.
type NodeIdentityOverrideKind string

const (
	NodeIdentityOverrideMerge NodeIdentityOverrideKind = "merge"
	NodeIdentityOverrideSplit NodeIdentityOverrideKind = "split"
)

// NodeIdentityOverride is one persisted merge/split decision. NodeB is the
// second node of a merge and empty for a split.
type NodeIdentityOverride struct {
	ID           string                   `json:"id"`
	EngagementID string                   `json:"engagement_id"`
	Kind         NodeIdentityOverrideKind `json:"kind"`
	NodeA        string                   `json:"node_a"`
	NodeB        string                   `json:"node_b,omitempty"`
	At           time.Time                `json:"at"`
}

// Validate checks required fields and the per-kind NodeB rule.
func (o NodeIdentityOverride) Validate() error {
	if o.ID == "" || o.EngagementID == "" || o.NodeA == "" {
		return fmt.Errorf("node identity override requires id, engagement_id and node_a")
	}
	switch o.Kind {
	case NodeIdentityOverrideMerge:
		if o.NodeB == "" || o.NodeB == o.NodeA {
			return fmt.Errorf("merge override requires a node_b different from node_a")
		}
	case NodeIdentityOverrideSplit:
		if o.NodeB != "" {
			return fmt.Errorf("split override takes no node_b")
		}
	default:
		return fmt.Errorf("unknown node identity override kind %q", o.Kind)
	}
	return nil
}

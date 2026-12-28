// Package attackpaths turns a discovered network topology (segments, assets,
// services and edges) into a bounded, deterministic set of suggested next
// attack directions: exploitable services, credential-access targets, pivot
// opportunities between network segments, lateral movement within a segment,
// and undiscovered segments to expand into.
//
// It is pure analysis over already-collected reconnaissance data. It performs
// no network activity, executes nothing, reads no secrets and reaches no
// sandbox. Every suggestion is advisory: it names a MITRE ATT&CK technique and
// a human-readable next step so the autonomous agent (or an operator) can
// decide whether to pursue it. Output is deterministic for a given topology so
// it is safe to unit-test and cache.
package attackpaths

import (
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/domain"
)

// Suggestion categories.
const (
	CategoryServiceExploit   = "service_exploit"
	CategoryCredentialAccess = "credential_access"
	CategoryPivot            = "pivot"
	CategoryLateralMovement  = "lateral_movement"
	CategorySegmentExpansion = "segment_expansion"
)

// Priority levels, highest first.
const (
	PriorityHigh   = "high"
	PriorityMedium = "medium"
	PriorityLow    = "low"
)

// Suggestion is one advisory attack direction derived from the topology.
type Suggestion struct {
	Category     string   `json:"category"`
	Priority     string   `json:"priority"`
	Title        string   `json:"title"`
	Rationale    string   `json:"rationale"`
	NextStep     string   `json:"next_step"`
	TechniqueIDs []string `json:"technique_ids"`
	Tactic       string   `json:"tactic"`
	AssetID      string   `json:"asset_id,omitempty"`
	AssetName    string   `json:"asset_name,omitempty"`
	Target       string   `json:"target,omitempty"`
	Zone         string   `json:"zone,omitempty"`
	Segment      string   `json:"segment,omitempty"`
	Port         int      `json:"port,omitempty"`
	Protocol     string   `json:"protocol,omitempty"`
	Service      string   `json:"service,omitempty"`
	Toward       string   `json:"toward,omitempty"`
}

// Report is the bounded analysis result.
type Report struct {
	Suggestions  []Suggestion `json:"suggestions"`
	AssetCount   int          `json:"asset_count"`
	ServiceCount int          `json:"service_count"`
	SegmentCount int          `json:"segment_count"`
	EdgeCount    int          `json:"edge_count"`
	Total        int          `json:"total"`
	Truncated    bool         `json:"truncated"`
}

// Options tunes the analysis.
type Options struct {
	// FocusAssetID, when set, keeps only suggestions that concern that asset
	// (including pivots or lateral moves that involve it).
	FocusAssetID string
	// FocusSegmentID, when set, restricts analysis to assets in that segment
	// (and expansion/pivot suggestions that target it).
	FocusSegmentID string
	// Limit caps returned suggestions. <=0 uses DefaultLimit; values above
	// MaxLimit are clamped.
	Limit int
}

// Limits for returned suggestions.
const (
	DefaultLimit = 25
	MaxLimit     = 100
)

// zoneRank orders segments outside-in so externally reachable targets sort
// first. Unknown zones sort last.
func zoneRank(zone string) int {
	switch strings.ToLower(strings.TrimSpace(zone)) {
	case "internet":
		return 0
	case "dmz":
		return 1
	case "internal":
		return 2
	case "lab":
		return 3
	default:
		return 4
	}
}

func categoryRank(category string) int {
	switch category {
	case CategoryServiceExploit:
		return 0
	case CategoryCredentialAccess:
		return 1
	case CategoryPivot:
		return 2
	case CategoryLateralMovement:
		return 3
	case CategorySegmentExpansion:
		return 4
	default:
		return 5
	}
}

func priorityRank(priority string) int {
	switch priority {
	case PriorityHigh:
		return 0
	case PriorityMedium:
		return 1
	default:
		return 2
	}
}

// serviceProfile is the curated attack framing for a well-known port.
type serviceProfile struct {
	label      string
	category   string
	priority   string
	tactic     string
	techniques []string
	nextStep   string
}

// portProfiles maps a listening port to its attack framing. Ports not listed
// still surface through tech-keyword matching and the generic HTTP/DB buckets.
var portProfiles = map[int]serviceProfile{
	21:    {"FTP", CategoryServiceExploit, PriorityMedium, "Initial Access", []string{"T1190", "T1110"}, "Test anonymous login and known FTP daemon CVEs; harvest files if reachable."},
	22:    {"SSH", CategoryServiceExploit, PriorityMedium, "Lateral Movement", []string{"T1021.004", "T1110"}, "Attempt key- or password-based SSH access with harvested or sprayed credentials."},
	23:    {"Telnet", CategoryServiceExploit, PriorityMedium, "Initial Access", []string{"T1021", "T1110"}, "Attempt default/weak credentials over Telnet (cleartext)."},
	25:    {"SMTP", CategoryServiceExploit, PriorityLow, "Discovery", []string{"T1087.003", "T1190"}, "Enumerate users via VRFY/RCPT and check the MTA for known CVEs."},
	53:    {"DNS", CategoryServiceExploit, PriorityLow, "Reconnaissance", []string{"T1590.002"}, "Attempt a zone transfer (AXFR) and map internal names."},
	110:   {"POP3", CategoryServiceExploit, PriorityLow, "Credential Access", []string{"T1110"}, "Spray harvested mailbox credentials."},
	111:   {"RPC/NFS", CategoryServiceExploit, PriorityMedium, "Collection", []string{"T1210", "T1039"}, "Enumerate RPC/NFS exports and mount readable shares."},
	135:   {"MSRPC", CategoryServiceExploit, PriorityMedium, "Lateral Movement", []string{"T1021.003", "T1047"}, "Enumerate DCOM/WMI endpoints for remote execution."},
	139:   {"NetBIOS/SMB", CategoryServiceExploit, PriorityMedium, "Lateral Movement", []string{"T1021.002"}, "Enumerate shares and test SMB relay / null sessions."},
	143:   {"IMAP", CategoryServiceExploit, PriorityLow, "Credential Access", []string{"T1110"}, "Spray harvested mailbox credentials."},
	161:   {"SNMP", CategoryServiceExploit, PriorityMedium, "Discovery", []string{"T1046", "T1602.001"}, "Try default community strings (public/private) and dump device config."},
	389:   {"LDAP", CategoryCredentialAccess, PriorityHigh, "Discovery", []string{"T1087.002", "T1558"}, "Enumerate the directory (users, groups, SPNs) for the domain."},
	445:   {"SMB", CategoryServiceExploit, PriorityHigh, "Lateral Movement", []string{"T1021.002", "T1210", "T1187"}, "Enumerate shares, test SMB signing/relay and known SMB CVEs; use for lateral execution once creds exist."},
	636:   {"LDAPS", CategoryCredentialAccess, PriorityHigh, "Discovery", []string{"T1087.002", "T1558"}, "Enumerate the directory over LDAPS and look for roastable accounts."},
	1433:  {"MSSQL", CategoryServiceExploit, PriorityHigh, "Execution", []string{"T1210", "T1505.001"}, "Attempt auth, then xp_cmdshell / linked-server abuse for code execution."},
	1521:  {"Oracle DB", CategoryServiceExploit, PriorityMedium, "Collection", []string{"T1210", "T1005"}, "Enumerate SIDs, test default accounts and access data."},
	2049:  {"NFS", CategoryServiceExploit, PriorityMedium, "Collection", []string{"T1039"}, "Mount exported shares and read sensitive files."},
	3306:  {"MySQL", CategoryServiceExploit, PriorityMedium, "Collection", []string{"T1210", "T1005"}, "Attempt auth with sprayed creds and read databases."},
	3389:  {"RDP", CategoryServiceExploit, PriorityHigh, "Lateral Movement", []string{"T1021.001", "T1110"}, "Attempt RDP with harvested credentials or known CVEs (e.g. BlueKeep)."},
	5432:  {"PostgreSQL", CategoryServiceExploit, PriorityMedium, "Collection", []string{"T1210", "T1005"}, "Attempt auth and read databases; check for COPY TO PROGRAM execution."},
	5900:  {"VNC", CategoryServiceExploit, PriorityMedium, "Lateral Movement", []string{"T1021.005"}, "Test for no-auth / weak-password VNC."},
	5985:  {"WinRM", CategoryServiceExploit, PriorityHigh, "Lateral Movement", []string{"T1021.006"}, "Use harvested credentials for remote PowerShell execution over WinRM."},
	5986:  {"WinRM (TLS)", CategoryServiceExploit, PriorityHigh, "Lateral Movement", []string{"T1021.006"}, "Use harvested credentials for remote PowerShell execution over WinRM/TLS."},
	6379:  {"Redis", CategoryServiceExploit, PriorityMedium, "Execution", []string{"T1210"}, "Test for unauthenticated access and module/RCE abuse."},
	9200:  {"Elasticsearch", CategoryServiceExploit, PriorityMedium, "Collection", []string{"T1210", "T1005"}, "Query indices for exposed data and check for known CVEs."},
	27017: {"MongoDB", CategoryServiceExploit, PriorityMedium, "Collection", []string{"T1210", "T1005"}, "Test for unauthenticated access and dump collections."},
}

// httpPorts get a web-exploitation framing.
var httpPorts = map[int]bool{80: true, 443: true, 591: true, 2480: true, 7001: true, 8000: true, 8008: true, 8080: true, 8443: true, 8888: true, 9000: true, 9443: true}

// techExploitKeywords map a product fingerprint to a high-value exploitation
// hint (known-CVE heavy stacks and edge appliances).
var techExploitKeywords = []struct {
	key  string
	note string
}{
	{"jenkins", "Jenkins"}, {"gitlab", "GitLab"}, {"tomcat", "Apache Tomcat"},
	{"weblogic", "Oracle WebLogic"}, {"jboss", "JBoss"}, {"struts", "Apache Struts"},
	{"wordpress", "WordPress"}, {"drupal", "Drupal"}, {"joomla", "Joomla"},
	{"confluence", "Atlassian Confluence"}, {"jira", "Atlassian Jira"},
	{"exchange", "Microsoft Exchange"}, {"sharepoint", "SharePoint"},
	{"citrix", "Citrix"}, {"fortinet", "Fortinet"}, {"fortigate", "FortiGate"},
	{"pulse secure", "Pulse Secure"}, {"globalprotect", "Palo Alto GlobalProtect"},
	{"vcenter", "VMware vCenter"}, {"solarwinds", "SolarWinds"},
	{"zimbra", "Zimbra"}, {"openfire", "Openfire"}, {"grafana", "Grafana"},
}

type analyzer struct {
	topo        domain.Topology
	opts        Options
	segByID     map[string]domain.Segment
	assetByID   map[string]domain.Asset
	zoneOfAsset map[string]string
	segNameOf   map[string]string
	services    map[string][]domain.Service
	assetsBySeg map[string][]domain.Asset
	suggestions []Suggestion
	seen        map[string]bool
}

// Analyze produces a deterministic Report of suggested attack directions.
func Analyze(topo domain.Topology, opts Options) Report {
	a := &analyzer{
		topo:        topo,
		opts:        opts,
		segByID:     make(map[string]domain.Segment),
		assetByID:   make(map[string]domain.Asset),
		zoneOfAsset: make(map[string]string),
		segNameOf:   make(map[string]string),
		services:    topo.ServicesByAsset,
		assetsBySeg: make(map[string][]domain.Asset),
		seen:        make(map[string]bool),
	}
	if a.services == nil {
		a.services = map[string][]domain.Service{}
	}
	for _, seg := range topo.Segments {
		a.segByID[seg.ID] = seg
		a.segNameOf[seg.ID] = seg.Name
	}
	serviceCount := 0
	for _, asset := range topo.Assets {
		a.assetByID[asset.ID] = asset
		a.zoneOfAsset[asset.ID] = string(a.segByID[asset.SegmentID].Zone)
		a.assetsBySeg[asset.SegmentID] = append(a.assetsBySeg[asset.SegmentID], asset)
		serviceCount += len(a.services[asset.ID])
	}

	a.analyzeServices()
	a.analyzeHighValueTargets()
	a.analyzePivots()
	a.analyzeLateralMovement()
	a.analyzeSegmentExpansion()

	a.sortSuggestions()

	total := len(a.suggestions)
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	truncated := false
	if len(a.suggestions) > limit {
		a.suggestions = a.suggestions[:limit]
		truncated = true
	}
	if a.suggestions == nil {
		a.suggestions = []Suggestion{}
	}
	return Report{
		Suggestions:  a.suggestions,
		AssetCount:   len(topo.Assets),
		ServiceCount: serviceCount,
		SegmentCount: len(topo.Segments),
		EdgeCount:    len(topo.Edges),
		Total:        total,
		Truncated:    truncated,
	}
}

func (a *analyzer) inScopeAsset(asset domain.Asset) bool {
	if a.opts.FocusSegmentID != "" && asset.SegmentID != a.opts.FocusSegmentID {
		return false
	}
	if a.opts.FocusAssetID != "" && asset.ID != a.opts.FocusAssetID {
		return false
	}
	return true
}

func (a *analyzer) add(s Suggestion) {
	key := s.Category + "|" + s.AssetID + "|" + fmt.Sprint(s.Port) + "|" + s.Toward + "|" + s.Service
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	if len(s.TechniqueIDs) == 0 {
		s.TechniqueIDs = []string{}
	}
	a.suggestions = append(a.suggestions, s)
}

func (a *analyzer) targetOf(asset domain.Asset) string {
	if strings.TrimSpace(asset.IP) != "" {
		return asset.IP
	}
	return asset.Hostname
}

func (a *analyzer) analyzeServices() {
	for _, asset := range a.topo.Assets {
		if !a.inScopeAsset(asset) {
			continue
		}
		zone := a.zoneOfAsset[asset.ID]
		segName := a.segNameOf[asset.SegmentID]
		for _, svc := range a.services[asset.ID] {
			prof, ok := portProfiles[svc.Port]
			switch {
			case ok:
			case httpPorts[svc.Port]:
				prof = serviceProfile{
					label:      "HTTP",
					category:   CategoryServiceExploit,
					priority:   PriorityMedium,
					tactic:     "Initial Access",
					techniques: []string{"T1190"},
					nextStep:   "Fingerprint the web app, run a vulnerability scan and fuzz for injection/auth flaws.",
				}
			default:
				continue
			}
			priority := prof.priority
			// Externally reachable services are higher-value.
			if zoneRank(zone) <= 1 && priority == PriorityMedium {
				priority = PriorityHigh
			}
			label := prof.label
			if tech := strings.TrimSpace(svc.Tech); tech != "" {
				label = fmt.Sprintf("%s (%s)", prof.label, tech)
			}
			a.add(Suggestion{
				Category:     prof.category,
				Priority:     priority,
				Title:        fmt.Sprintf("%s on %s:%d — %s", prof.label, displayName(asset), svc.Port, prof.tactic),
				Rationale:    fmt.Sprintf("%s exposes %s (%d/%s) in the %s zone.", displayName(asset), prof.label, svc.Port, protoOf(svc), zoneLabel(zone)),
				NextStep:     prof.nextStep,
				TechniqueIDs: prof.techniques,
				Tactic:       prof.tactic,
				AssetID:      asset.ID,
				AssetName:    displayName(asset),
				Target:       a.targetOf(asset),
				Zone:         zone,
				Segment:      segName,
				Port:         svc.Port,
				Protocol:     protoOf(svc),
				Service:      label,
			})

			// Known-vulnerable stack fingerprints get a dedicated high hint.
			a.techExploitHint(asset, svc, zone, segName)
		}
	}
}

func (a *analyzer) techExploitHint(asset domain.Asset, svc domain.Service, zone, segName string) {
	hay := strings.ToLower(svc.Tech + " " + svc.Banner)
	for _, kw := range techExploitKeywords {
		if !strings.Contains(hay, kw.key) {
			continue
		}
		a.add(Suggestion{
			Category:     CategoryServiceExploit,
			Priority:     PriorityHigh,
			Title:        fmt.Sprintf("%s detected on %s — check for known CVEs", kw.note, displayName(asset)),
			Rationale:    fmt.Sprintf("%s fingerprinted as %s on port %d; this stack has a history of high-impact RCE/auth-bypass CVEs.", displayName(asset), kw.note, svc.Port),
			NextStep:     fmt.Sprintf("Identify the exact %s version and match it against known exploits (tech_to_cve / cve_search).", kw.note),
			TechniqueIDs: []string{"T1190", "T1203"},
			Tactic:       "Initial Access",
			AssetID:      asset.ID,
			AssetName:    displayName(asset),
			Target:       a.targetOf(asset),
			Zone:         zone,
			Segment:      segName,
			Port:         svc.Port,
			Protocol:     protoOf(svc),
			Service:      kw.note,
		})
		return
	}
}

// analyzeHighValueTargets flags likely domain controllers and database hosts.
func (a *analyzer) analyzeHighValueTargets() {
	for _, asset := range a.topo.Assets {
		if !a.inScopeAsset(asset) {
			continue
		}
		ports := map[int]bool{}
		for _, svc := range a.services[asset.ID] {
			ports[svc.Port] = true
		}
		zone := a.zoneOfAsset[asset.ID]
		segName := a.segNameOf[asset.SegmentID]
		// Domain controller signature: Kerberos + LDAP (and usually SMB).
		if ports[88] && (ports[389] || ports[636] || ports[445]) {
			a.add(Suggestion{
				Category:     CategoryCredentialAccess,
				Priority:     PriorityHigh,
				Title:        fmt.Sprintf("Likely Domain Controller: %s", displayName(asset)),
				Rationale:    fmt.Sprintf("%s exposes Kerberos (88) and LDAP/SMB — the signature of an Active Directory domain controller, a top-priority objective.", displayName(asset)),
				NextStep:     "After a domain foothold, attempt Kerberoasting / AS-REP roasting, then DCSync to dump credentials.",
				TechniqueIDs: []string{"T1558.003", "T1558.004", "T1003.006"},
				Tactic:       "Credential Access",
				AssetID:      asset.ID,
				AssetName:    displayName(asset),
				Target:       a.targetOf(asset),
				Zone:         zone,
				Segment:      segName,
			})
		}
	}
}

// analyzePivots finds assets whose edges cross segment boundaries: footholds
// that unlock an otherwise unreachable zone.
func (a *analyzer) analyzePivots() {
	for _, edge := range a.topo.Edges {
		from, okF := a.assetByID[edge.FromAssetID]
		to, okT := a.assetByID[edge.ToAssetID]
		if !okF || !okT {
			continue
		}
		if from.SegmentID == to.SegmentID || from.SegmentID == "" || to.SegmentID == "" {
			continue
		}
		// Keep the suggestion if either endpoint is in scope.
		if !a.inScopeAsset(from) && !a.inScopeAsset(to) {
			continue
		}
		fromZone := a.zoneOfAsset[from.ID]
		toZone := a.zoneOfAsset[to.ID]
		// A pivot toward a more internal zone is higher value.
		priority := PriorityMedium
		if zoneRank(toZone) > zoneRank(fromZone) {
			priority = PriorityHigh
		}
		a.add(Suggestion{
			Category:     CategoryPivot,
			Priority:     priority,
			Title:        fmt.Sprintf("Pivot: %s (%s) → %s (%s)", displayName(from), zoneLabel(fromZone), displayName(to), zoneLabel(toZone)),
			Rationale:    fmt.Sprintf("%s bridges the %s and %s segments (edge kind %q); compromising it opens access to the %s zone.", displayName(from), zoneLabel(fromZone), zoneLabel(toZone), edge.Kind, zoneLabel(toZone)),
			NextStep:     fmt.Sprintf("Establish a foothold on %s, then tunnel/route through it to reach %s.", displayName(from), zoneLabel(toZone)),
			TechniqueIDs: []string{"T1090", "T1021"},
			Tactic:       "Lateral Movement",
			AssetID:      from.ID,
			AssetName:    displayName(from),
			Target:       a.targetOf(from),
			Zone:         fromZone,
			Segment:      a.segNameOf[from.SegmentID],
			Toward:       zoneLabel(toZone),
		})
	}
}

// analyzeLateralMovement emits one suggestion per segment where multiple hosts
// share a segment and at least one exposes an admin protocol.
func (a *analyzer) analyzeLateralMovement() {
	adminPorts := []int{445, 3389, 22, 5985, 5986, 135, 5900}
	segIDs := make([]string, 0, len(a.assetsBySeg))
	for segID := range a.assetsBySeg {
		segIDs = append(segIDs, segID)
	}
	sort.Strings(segIDs)
	for _, segID := range segIDs {
		if segID == "" {
			continue
		}
		if a.opts.FocusSegmentID != "" && segID != a.opts.FocusSegmentID {
			continue
		}
		assets := a.assetsBySeg[segID]
		if len(assets) < 2 {
			continue
		}
		var proto string
		var protoPort int
		for _, asset := range assets {
			for _, p := range adminPorts {
				for _, svc := range a.services[asset.ID] {
					if svc.Port == p {
						proto = adminProtoName(p)
						protoPort = p
						break
					}
				}
				if proto != "" {
					break
				}
			}
			if proto != "" {
				break
			}
		}
		if proto == "" {
			continue
		}
		if a.opts.FocusAssetID != "" {
			inSeg := false
			for _, asset := range assets {
				if asset.ID == a.opts.FocusAssetID {
					inSeg = true
					break
				}
			}
			if !inSeg {
				continue
			}
		}
		zone := string(a.segByID[segID].Zone)
		a.add(Suggestion{
			Category:     CategoryLateralMovement,
			Priority:     PriorityMedium,
			Title:        fmt.Sprintf("Lateral movement in %s (%d hosts)", zoneLabel(zone), len(assets)),
			Rationale:    fmt.Sprintf("%d hosts share the %s segment and %s is exposed; reused credentials likely move between them.", len(assets), zoneLabel(zone), proto),
			NextStep:     fmt.Sprintf("Spray harvested credentials and reuse tickets/hashes over %s across the segment's hosts.", proto),
			TechniqueIDs: []string{"T1021", "T1550"},
			Tactic:       "Lateral Movement",
			Zone:         zone,
			Segment:      a.segNameOf[segID],
			Port:         protoPort,
		})
	}
}

// analyzeSegmentExpansion flags defined segments that have no discovered hosts.
func (a *analyzer) analyzeSegmentExpansion() {
	segs := append([]domain.Segment(nil), a.topo.Segments...)
	sort.Slice(segs, func(i, j int) bool {
		if zoneRank(string(segs[i].Zone)) != zoneRank(string(segs[j].Zone)) {
			return zoneRank(string(segs[i].Zone)) < zoneRank(string(segs[j].Zone))
		}
		return segs[i].ID < segs[j].ID
	})
	for _, seg := range segs {
		if a.opts.FocusSegmentID != "" && seg.ID != a.opts.FocusSegmentID {
			continue
		}
		if a.opts.FocusAssetID != "" {
			continue
		}
		if len(a.assetsBySeg[seg.ID]) > 0 {
			continue
		}
		pivotNote := ""
		if strings.TrimSpace(seg.PivotViaSessionID) != "" {
			pivotNote = " (reachable via an existing pivot session)"
		}
		a.add(Suggestion{
			Category:     CategorySegmentExpansion,
			Priority:     PriorityMedium,
			Title:        fmt.Sprintf("Expand into %s segment %s", zoneLabel(string(seg.Zone)), segLabel(seg)),
			Rationale:    fmt.Sprintf("Segment %s (%s, %s zone) is defined in scope but has no discovered hosts yet%s.", segLabel(seg), seg.CIDR, zoneLabel(string(seg.Zone)), pivotNote),
			NextStep:     fmt.Sprintf("Run host discovery and a port sweep across %s to map new targets.", seg.CIDR),
			TechniqueIDs: []string{"T1046", "T1595.001"},
			Tactic:       "Discovery",
			Zone:         string(seg.Zone),
			Segment:      seg.Name,
			Toward:       seg.CIDR,
		})
	}
}

func (a *analyzer) sortSuggestions() {
	sort.SliceStable(a.suggestions, func(i, j int) bool {
		x, y := a.suggestions[i], a.suggestions[j]
		if priorityRank(x.Priority) != priorityRank(y.Priority) {
			return priorityRank(x.Priority) < priorityRank(y.Priority)
		}
		if zoneRank(x.Zone) != zoneRank(y.Zone) {
			return zoneRank(x.Zone) < zoneRank(y.Zone)
		}
		if categoryRank(x.Category) != categoryRank(y.Category) {
			return categoryRank(x.Category) < categoryRank(y.Category)
		}
		if x.AssetName != y.AssetName {
			return x.AssetName < y.AssetName
		}
		if x.Port != y.Port {
			return x.Port < y.Port
		}
		return x.Title < y.Title
	})
}

// --- small helpers --------------------------------------------------------

func displayName(asset domain.Asset) string {
	if n := strings.TrimSpace(asset.Name); n != "" {
		return n
	}
	if h := strings.TrimSpace(asset.Hostname); h != "" {
		return h
	}
	if ip := strings.TrimSpace(asset.IP); ip != "" {
		return ip
	}
	return asset.ID
}

func protoOf(svc domain.Service) string {
	if p := strings.TrimSpace(svc.Protocol); p != "" {
		return p
	}
	return "tcp"
}

func zoneLabel(zone string) string {
	z := strings.TrimSpace(zone)
	if z == "" {
		return "ungrouped"
	}
	switch strings.ToLower(z) {
	case "dmz":
		return "DMZ"
	default:
		return z
	}
}

func segLabel(seg domain.Segment) string {
	if n := strings.TrimSpace(seg.Name); n != "" {
		return n
	}
	return seg.ID
}

func adminProtoName(port int) string {
	switch port {
	case 445:
		return "SMB"
	case 3389:
		return "RDP"
	case 22:
		return "SSH"
	case 5985, 5986:
		return "WinRM"
	case 135:
		return "WMI/DCOM"
	case 5900:
		return "VNC"
	default:
		return "an admin protocol"
	}
}

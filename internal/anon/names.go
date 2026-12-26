package anon

import (
	"net/netip"
)

const (
	ApprovalClassPartnerOperation = "partner_operation"
	ApprovalClassPartnerAction    = "partner_action"
	ApprovalClassAnonymity        = "anonymity"

	ToolOperationStart   = "partner_operation_start"
	ToolAnonymityCheck   = "partner_anonymity_check"
	ToolEvidenceManifest = "partner_evidence_manifest"
	ToolSourceManifest   = "partner_source_manifest"
	ToolDevReport        = "partner_dev_report"

	ImageTor = "pwnix-tor:local"
)

type AddressClass string

const (
	AddressPublic    AddressClass = "public"
	AddressPrivate   AddressClass = "private"
	AddressForbidden AddressClass = "forbidden"
)

var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("fd00:ec2::254"),
}

// ClassifyAddress classifies an IP for the global Tor-only egress contract:
// loopback/unspecified/multicast/metadata are forbidden; RFC1918/ULA/link-local
// are private; public global unicast is public.
func ClassifyAddress(ip netip.Addr) AddressClass {
	if !ip.IsValid() {
		return AddressForbidden
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.Is4() && ip == netip.MustParseAddr("255.255.255.255") {
		return AddressForbidden
	}
	for _, m := range metadataAddrs {
		if ip == m {
			return AddressForbidden
		}
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return AddressPrivate
	}
	// IPv4-mapped IPv6 addresses were unmapped above; treat explicit mapped
	// prefixes and non-global as forbidden.
	if ip.Is6() && !ip.IsGlobalUnicast() {
		return AddressForbidden
	}
	if !ip.IsGlobalUnicast() {
		return AddressForbidden
	}
	return AddressPublic
}

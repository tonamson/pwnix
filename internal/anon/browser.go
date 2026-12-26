package anon

const (
	BrowserFlagForceWebRTC  = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
	BrowserFlagWebRTC       = "--webrtc-ip-handling-policy=disable_non_proxied_udp"
	BrowserFlagHostResolver = "--host-resolver-rules=MAP * ~NOTFOUND"
	BrowserFlagProxy        = "--proxy-server={rtguard}"
)

// BrowserProfile is the launch hardening applied to browser tool containers.
// Unverified browser images are denied with an explicit skip reason.
type BrowserProfile struct {
	Flags      []string
	Allowed    bool
	SkipReason string
}

func BrowserProfileFor(browserImageVerified bool) BrowserProfile {
	if !browserImageVerified {
		return BrowserProfile{
			Allowed:    false,
			SkipReason: "verified browser image unavailable; browser egress skipped",
		}
	}
	return BrowserProfile{
		Allowed: true,
		Flags: []string{
			BrowserFlagForceWebRTC,
			BrowserFlagWebRTC,
			BrowserFlagHostResolver,
			BrowserFlagProxy,
		},
	}
}

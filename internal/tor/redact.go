package tor

import "regexp"

var (
	redactBridge   = regexp.MustCompile(`(?m)^\s*Bridge\s+.*$`)
	redactObfs     = regexp.MustCompile(`(obfs4|meek)[=:][^\s]+`)
	redactSocks    = regexp.MustCompile(`(?i)(socks[_-]?(username|password)|PWNIX_TOR_CONTROL_PASSWORD|HashedControlPassword|ControlPort auth)\s*[=:]?\s*\S*`)
	redactPassLine = regexp.MustCompile(`(?mi)^.*(password|controlport auth).*$`)
)

// RedactLog strips Tor bridge/control/SOCKS credential material while keeping
// bootstrap percentages and non-secret status lines.
func RedactLog(raw []byte) []byte {
	out := redactBridge.ReplaceAll(raw, []byte("[REDACTED-BRIDGE]"))
	out = redactObfs.ReplaceAll(out, []byte("[REDACTED-OBFS4]"))
	out = redactSocks.ReplaceAll(out, []byte("[REDACTED-SECRET]"))
	out = redactPassLine.ReplaceAll(out, []byte("[REDACTED-SECRET]"))
	return out
}

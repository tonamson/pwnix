package tor

import (
	"crypto/sha256"
	"encoding/binary"
)

var (
	uaList = []struct{ UA, Lang string }{
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "en-US,en;q=0.9"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "en-US,en;q=0.9"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "en-US,en;q=0.9"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "en-US,en;q=0.9"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "en-US,en;q=0.9"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "en-US,en;q=0.9"},
	}
)

// UserAgentFor deterministically selects one of six curated browser UAs from
// sha256(engagementID); no engagement/target/IP data is included.
func UserAgentFor(engagementID string) (string, string) {
	sum := sha256.Sum256([]byte(engagementID))
	idx := int(binary.BigEndian.Uint32(sum[:4]) % uint32(len(uaList)))
	return uaList[idx].UA, uaList[idx].Lang
}

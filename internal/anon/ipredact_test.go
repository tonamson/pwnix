package anon

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIPRedactor(t *testing.T) {
	r := NewIPRedactor([]net.Addr{
		&net.IPAddr{IP: net.ParseIP("192.168.77.10")},
		&net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)},
		&net.IPAddr{IP: net.ParseIP("192.168.77.10")},
	})
	out := r.Redact("local 192.168.77.10 and [2001:db8::10] target 93.184.216.34")
	require.Equal(t, "local [REDACTED-IP] and [[REDACTED-IP]] target 93.184.216.34", out)
	require.Equal(t, out, r.Redact(out), "redaction must be idempotent")
	require.Equal(t, []byte(out), r.RedactBytes([]byte("local 192.168.77.10 and [2001:db8::10] target 93.184.216.34")))

	var nilRedactor *IPRedactor
	require.Equal(t, "unchanged", nilRedactor.Redact("unchanged"))
	require.Equal(t, []byte("unchanged"), nilRedactor.RedactBytes([]byte("unchanged")))

	var buf bytes.Buffer
	w := NewRedactingWriter(&buf,
		r.RedactBytes,
		func(p []byte) []byte { return []byte(strings.ReplaceAll(string(p), "SECRET", "***")) },
	)
	n, err := w.Write([]byte("ip=192.168.77.10 SECRET value=192.168.77.10"))
	require.NoError(t, err)
	require.Equal(t, len("ip=192.168.77.10 SECRET value=192.168.77.10"), n)
	require.Equal(t, "ip=[REDACTED-IP] *** value=[REDACTED-IP]", buf.String())

	// Redactors are applied in order.
	buf.Reset()
	w2 := NewRedactingWriter(&buf,
		func(p []byte) []byte { return []byte(strings.ReplaceAll(string(p), "a", "b")) },
		func(p []byte) []byte { return []byte(strings.ReplaceAll(string(p), "b", "c")) },
	)
	_, err = w2.Write([]byte("a"))
	require.NoError(t, err)
	require.Equal(t, "c", buf.String())
}

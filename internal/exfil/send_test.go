package exfil_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/exfil"
)

func TestExfilSendMetrics(t *testing.T) {
	m, err := exfil.ParseSendMetrics([]byte(`{"channel":"http","destination_id":"oast-http","bytes_sent":4096,"chunks":1,"marker":"RT-CANARY-eng-run-0123456789abcdef","status":"sent_confirmed"}`))
	require.NoError(t, err)
	require.Equal(t, exfil.ChannelHTTP, m.Channel)
	require.Equal(t, int64(4096), m.BytesSent)

	for _, raw := range []string{
		`{"channel":"http","destination_id":"evil.example","bytes_sent":1,"chunks":1,"status":"sent_confirmed"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"sent_confirmed","extra":1}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"recv"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"marker":"bad","status":"sent_confirmed"}`,
		`{"channel":"ftp","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"sent_confirmed"}`,
	} {
		_, err := exfil.ParseSendMetrics([]byte(raw))
		require.Error(t, err, raw)
	}
}

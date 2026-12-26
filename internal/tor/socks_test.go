package tor

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSOCKS5Rejections(t *testing.T) {
	d := &Dialer{SocksAddr: "127.0.0.1:1", Timeout: 100 * time.Millisecond}
	creds := Credentials{Username: "u", Password: "p"}
	_, err := d.Dial(context.Background(), creds, "udp", "93.184.216.34:53")
	require.Error(t, err)
	_, err = d.Dial(context.Background(), creds, "tcp", "example.com:80")
	require.ErrorIs(t, err, ErrHostnameRequiresResolution)
	_, err = d.DialHost(context.Background(), creds, "tcp", "example.com", 443)
	require.ErrorIs(t, err, ErrUnsupportedHost)
	_, err = d.DialHost(context.Background(), creds, "tcp", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", 443)
	require.ErrorIs(t, err, ErrTorUnavailable)
}
func TestClassifyExitError(t *testing.T) {
	require.ErrorIs(t, ClassifyExitError(5, io.EOF), ErrTorExitBlocked)
	require.ErrorIs(t, ClassifyExitError(0, ErrTorUnavailable), ErrTorUnavailable)
	_ = bufio.NewReader
	_ = binary.BigEndian
}

package tor

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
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

func TestSOCKS5AuthSuccessAndATYP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	done := make(chan string, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		var head [2]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		_, _ = io.ReadFull(conn, make([]byte, head[1]))
		_, _ = conn.Write([]byte{5, 2})
		var b [2]byte
		_, _ = io.ReadFull(conn, b[:])
		user := make([]byte, b[1])
		_, _ = io.ReadFull(conn, user)
		var bl [1]byte
		_, _ = io.ReadFull(conn, bl[:])
		pass := make([]byte, bl[0])
		_, _ = io.ReadFull(conn, pass)
		_, _ = conn.Write([]byte{1, 0})
		var req [4]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil {
			done <- "reqerr"
			return
		}
		var rest []byte
		switch req[3] {
		case 1:
			rest = make([]byte, 6)
		case 3:
			var l [1]byte
			_, _ = io.ReadFull(conn, l[:])
			rest = make([]byte, int(l[0])+2)
		case 4:
			rest = make([]byte, 18)
		}
		_, _ = io.ReadFull(conn, rest)
		_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
		done <- string(user) + ":" + string(pass) + ":atyp=" + string(rune('0'+req[3]))
	}()
	d := &Dialer{SocksAddr: ln.Addr().String(), Timeout: 2 * time.Second}
	conn, err := d.Dial(context.Background(), Credentials{Username: "u", Password: "p"}, "tcp4", "93.184.216.34:80")
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, "u:p:atyp=1", <-done)
}

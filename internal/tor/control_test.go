package tor

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func fakeControl(t *testing.T, replies map[string][]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				if !sc.Scan() {
					return
				}
				auth := sc.Text()
				if strings.Contains(auth, `"wrong"`) {
					_, _ = c.Write([]byte("515 Authentication failed\r\n"))
					return
				}
				_, _ = c.Write([]byte("250 OK\r\n"))
				if !sc.Scan() {
					return
				}
				for _, l := range replies[sc.Text()] {
					_, _ = c.Write([]byte(l + "\r\n"))
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestControlClientProtocol(t *testing.T) {
	addr := fakeControl(t, map[string][]string{
		"GETINFO status/bootstrap-phase": {"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n250 OK"},
		"GETINFO circuit-status":         {"250+circuit-status=\r\n0 BUILT $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=exit\r\n.\r\n250 OK"},
		"SIGNAL NEWNYM":                  {"250 OK"},
	})
	cc := &ControlClient{Addr: addr, Password: "secret", Timeout: 2 * time.Second}
	st, err := cc.BootstrapPhase(context.Background())
	require.NoError(t, err)
	require.Equal(t, 100, st.Progress)
	require.Equal(t, "done", st.Tag)
	circs, err := cc.CircuitStatus(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, circs)
	require.NoError(t, cc.NewNYM(context.Background()))

	bad := &ControlClient{Addr: addr, Password: "wrong", Timeout: 2 * time.Second}
	_, err = bad.BootstrapPhase(context.Background())
	require.Error(t, err)
	require.NotContains(t, err.Error(), "wrong")
}

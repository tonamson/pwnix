package assignedtarget_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func listenTCP(t *testing.T, handle func(conn net.Conn)) (string, int) {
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
			go handle(conn)
		}
	}()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

func serverHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	host, portStr, err := net.SplitHostPort(u.Host)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

func endpoint(host string, port int, protocol string, kind domain.FingerprintKind) domain.AssignedTargetEndpoint {
	return domain.AssignedTargetEndpoint{
		Ref: "ep-1", Host: host, Port: port, Protocol: protocol,
		FingerprintKind: kind, ExpectedFingerprint: strings.Repeat("0", 64),
	}
}

func TestM9FingerprintTLSAndHTTPBanners(t *testing.T) {
	ctx := context.Background()
	resolver := &assignedtarget.Resolver{}

	t.Run("https tls_cert_sha256", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		defer srv.Close()
		host, port := serverHostPort(t, srv.URL)
		ep := endpoint(host, port, "https", domain.FingerprintTLSCertSHA256)
		observed, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, domain.FingerprintTLSCertSHA256, observed.Kind)
		require.Equal(t, sha256Hex(srv.Certificate().Raw), observed.SHA256)
		ep.ExpectedFingerprint = observed.SHA256
		require.NoError(t, resolver.Pin(ctx, ep, observed))
		// Mismatch and kind mismatch fail closed.
		other := ep
		other.ExpectedFingerprint = strings.Repeat("a", 64)
		require.ErrorIs(t, resolver.Pin(ctx, other, observed), assignedtarget.ErrTargetIdentityMismatch)
		require.ErrorIs(t, resolver.Pin(ctx, ep, assignedtarget.ObservedFingerprint{Kind: domain.FingerprintHTTPBannerSHA256, SHA256: observed.SHA256}), assignedtarget.ErrTargetIdentityMismatch)
	})

	t.Run("https http_banner_sha256 deterministic and volatile headers excluded", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/", r.URL.Path)
			w.Header().Set("Server", "pwnix-test")
			w.Header().Set("X-Powered-By", "fixture")
			w.Header().Set("Set-Cookie", fmt.Sprintf("volatile=%d", time.Now().UnixNano()))
			_, _ = io.WriteString(w, "hello banner")
		}))
		defer srv.Close()
		host, port := serverHostPort(t, srv.URL)
		ep := endpoint(host, port, "https", domain.FingerprintHTTPBannerSHA256)
		first, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		second, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, first.SHA256, second.SHA256)
		ep.ExpectedFingerprint = first.SHA256
		require.NoError(t, resolver.Pin(ctx, ep, first))
	})

	t.Run("http and package_registry banner at root", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/", r.URL.Path)
			_, _ = io.WriteString(w, "root banner")
		}))
		defer srv.Close()
		host, port := serverHostPort(t, srv.URL)
		for _, protocol := range []string{"http", "package_registry"} {
			ep := endpoint(host, port, protocol, domain.FingerprintHTTPBannerSHA256)
			observed, err := resolver.ObserveFingerprint(ctx, ep)
			require.NoError(t, err, protocol)
			require.Len(t, observed.SHA256, 64)
		}
	})

	t.Run("winrm port 5985 banner uses /wsman", func(t *testing.T) {
		var path, hostHeader string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			hostHeader = r.Host
			_, _ = io.WriteString(w, "wsman banner")
		}))
		defer srv.Close()
		host, port := serverHostPort(t, srv.URL)
		ep := endpoint(host, port, "winrm", domain.FingerprintHTTPBannerSHA256)
		_, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, "/wsman", path)
		require.Equal(t, host, hostHeader)
	})

	t.Run("winrm tls_cert_sha256 on direct TLS", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer srv.Close()
		host, port := serverHostPort(t, srv.URL)
		ep := endpoint(host, port, "winrm", domain.FingerprintTLSCertSHA256)
		observed, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, sha256Hex(srv.Certificate().Raw), observed.SHA256)
	})
}

func TestM9FingerprintSSHBannerAndHostkey(t *testing.T) {
	ctx := context.Background()
	resolver := &assignedtarget.Resolver{}

	t.Run("ssh_banner_sha256 skips pre-banner lines", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			_, _ = io.WriteString(conn, "pre-banner-line\r\nSSH-2.0-pwnix-test\r\n")
			time.Sleep(50 * time.Millisecond)
		})
		ep := endpoint(host, port, "ssh", domain.FingerprintSSHBannerSHA256)
		observed, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, sha256Hex([]byte("SSH-2.0-pwnix-test")), observed.SHA256)
	})

	t.Run("ssh_hostkey_sha256 without session metadata", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		signer, err := ssh.NewSignerFromKey(priv)
		require.NoError(t, err)
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(signer)
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			_, _, _, _ = ssh.NewServerConn(conn, cfg)
		})
		ep := endpoint(host, port, "ssh", domain.FingerprintSSHHostkeySHA256)
		observed, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, sha256Hex(signer.PublicKey().Marshal()), observed.SHA256)
		ep.ExpectedFingerprint = observed.SHA256
		require.NoError(t, resolver.Pin(ctx, ep, observed))
	})
}

func TestM9FingerprintProtocolBanners(t *testing.T) {
	ctx := context.Background()
	resolver := &assignedtarget.Resolver{}

	t.Run("smtp 220 greeting", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			_, _ = io.WriteString(conn, "220 mail.example.test ESMTP ready\r\n")
		})
		ep := endpoint(host, port, "smtp", domain.FingerprintProtocolBannerSHA256)
		observed, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, sha256Hex([]byte("220 mail.example.test ESMTP ready")), observed.SHA256)
	})

	t.Run("smtp bad greeting fails closed", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			_, _ = io.WriteString(conn, "500 go away\r\n")
		})
		ep := endpoint(host, port, "smtp", domain.FingerprintProtocolBannerSHA256)
		_, err := resolver.ObserveFingerprint(ctx, ep)
		require.ErrorIs(t, err, assignedtarget.ErrFingerprintUnavailable)
	})

	t.Run("tcp generic banner", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			_, _ = io.WriteString(conn, "PWNIX-TCP-BANNER\r\n")
		})
		ep := endpoint(host, port, "tcp", domain.FingerprintProtocolBannerSHA256)
		observed, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, sha256Hex([]byte("PWNIX-TCP-BANNER")), observed.SHA256)
	})

	t.Run("smb2 negotiate stable fields", func(t *testing.T) {
		guid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			var hdr [4]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			length := binary.BigEndian.Uint32(hdr[:])
			if length > 0 && length < 4096 {
				_, _ = io.CopyN(io.Discard, conn, int64(length))
			}
			resp := make([]byte, 128)
			copy(resp[:4], []byte{0xFE, 'S', 'M', 'B'})
			binary.LittleEndian.PutUint16(resp[64:66], 65)
			binary.LittleEndian.PutUint16(resp[66:68], 1)
			binary.LittleEndian.PutUint16(resp[68:70], 0x0210)
			copy(resp[72:88], guid)
			frame := make([]byte, 4+len(resp))
			binary.BigEndian.PutUint32(frame[:4], uint32(len(resp)))
			copy(frame[4:], resp)
			_, _ = conn.Write(frame)
		})
		ep := endpoint(host, port, "smb", domain.FingerprintProtocolBannerSHA256)
		observed, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		want := fmt.Sprintf("smb2_negotiate_v1\nstatus=00000000\ndialect=0210\nsecurity_mode=0001\nserver_guid=%s", hex.EncodeToString(guid))
		require.Equal(t, sha256Hex([]byte(want)), observed.SHA256)
	})

	t.Run("smb malformed response fails closed", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			var hdr [4]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			length := binary.BigEndian.Uint32(hdr[:])
			_, _ = io.CopyN(io.Discard, conn, int64(length))
			frame := make([]byte, 4+16)
			binary.BigEndian.PutUint32(frame[:4], 16)
			_, _ = conn.Write(frame)
		})
		ep := endpoint(host, port, "smb", domain.FingerprintProtocolBannerSHA256)
		_, err := resolver.ObserveFingerprint(ctx, ep)
		require.ErrorIs(t, err, assignedtarget.ErrFingerprintUnavailable)
	})

	t.Run("rdp x224 response ignores per-connection refs", func(t *testing.T) {
		var counter int32
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			buf := make([]byte, 19)
			if _, err := io.ReadFull(conn, buf); err != nil {
				return
			}
			n := atomic.AddInt32(&counter, 1)
			payload := []byte{
				0x0E, 0xD0,
				byte(n), byte(n >> 8), 0x00, 0x00,
				0x00,
				0x02, 0x00, 0x08, 0x00,
				0x03, 0x00, 0x00, 0x00,
			}
			frame := make([]byte, 4+len(payload))
			frame[0] = 0x03
			binary.BigEndian.PutUint16(frame[2:4], uint16(len(frame)))
			copy(frame[4:], payload)
			_, _ = conn.Write(frame)
		})
		ep := endpoint(host, port, "rdp", domain.FingerprintProtocolBannerSHA256)
		first, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		second, err := resolver.ObserveFingerprint(ctx, ep)
		require.NoError(t, err)
		require.Equal(t, first.SHA256, second.SHA256, "transaction identifiers must not affect the hash")
		want := sha256Hex([]byte("rdp_x224_v1\noutcome=rsp\nneg_type=02\nflags=00\nselected_protocol=00000003"))
		require.Equal(t, want, first.SHA256)
	})

	t.Run("rdp malformed response fails closed", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			buf := make([]byte, 19)
			_, _ = io.ReadFull(conn, buf)
			_, _ = conn.Write([]byte{0x03, 0x00, 0x00, 0x0B, 0x0E, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00})
		})
		ep := endpoint(host, port, "rdp", domain.FingerprintProtocolBannerSHA256)
		_, err := resolver.ObserveFingerprint(ctx, ep)
		require.ErrorIs(t, err, assignedtarget.ErrFingerprintUnavailable)
	})
}

func TestM9FingerprintUnobservableTimeoutFailsClosed(t *testing.T) {
	resolver := &assignedtarget.Resolver{}

	t.Run("tcp timeout", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			time.Sleep(2 * time.Second)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		ep := endpoint(host, port, "tcp", domain.FingerprintProtocolBannerSHA256)
		_, err := resolver.ObserveFingerprint(ctx, ep)
		require.ErrorIs(t, err, assignedtarget.ErrFingerprintUnavailable)
	})

	t.Run("ssh timeout", func(t *testing.T) {
		host, port := listenTCP(t, func(conn net.Conn) {
			defer conn.Close()
			time.Sleep(2 * time.Second)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		ep := endpoint(host, port, "ssh", domain.FingerprintSSHBannerSHA256)
		_, err := resolver.ObserveFingerprint(ctx, ep)
		require.ErrorIs(t, err, assignedtarget.ErrFingerprintUnavailable)
	})

	t.Run("connection refused fails closed", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		require.NoError(t, ln.Close())
		ep := endpoint(host, port, "http", domain.FingerprintHTTPBannerSHA256)
		_, err = resolver.ObserveFingerprint(context.Background(), ep)
		require.ErrorIs(t, err, assignedtarget.ErrFingerprintUnavailable)
	})

	t.Run("unsupported protocol banner fails closed", func(t *testing.T) {
		ep := endpoint("127.0.0.1", 1, "https", domain.FingerprintProtocolBannerSHA256)
		_, err := resolver.ObserveFingerprint(context.Background(), ep)
		require.ErrorIs(t, err, assignedtarget.ErrFingerprintUnavailable)
	})
}

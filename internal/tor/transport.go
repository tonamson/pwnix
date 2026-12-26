package tor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type CredentialsProvider func(ctx context.Context) (Credentials, error)

type TorRoundTripper struct {
	Dialer        *Dialer
	Creds         CredentialsProvider
	Timeout       time.Duration
	AllowClearnet bool
}

func NewTorRoundTripper(d *Dialer, creds CredentialsProvider, timeout time.Duration) *TorRoundTripper {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &TorRoundTripper{Dialer: d, Creds: creds, Timeout: timeout}
}

func (t *TorRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, ErrUnsupportedHost
	}
	if t == nil || t.Dialer == nil {
		return nil, ErrTorUnavailable
	}
	host := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	if host == "" {
		return nil, ErrUnsupportedHost
	}
	onion := strings.HasSuffix(host, ".onion")
	if !onion && !t.AllowClearnet {
		return nil, ErrUnsupportedHost
	}
	if onion && !validV3Onion(host) {
		return nil, ErrUnsupportedHost
	}
	if t.Creds == nil {
		return nil, ErrTorProfileRequired
	}
	creds, err := t.Creds(req.Context())
	if err != nil || (creds.Username == "" && creds.Password == "") {
		return nil, ErrTorProfileRequired
	}

	port := 443
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if onion {
				return t.Dialer.DialHost(ctx, creds, "tcp", host, port)
			}
			ips, rerr := t.Dialer.Resolve(ctx, host)
			if rerr != nil {
				return nil, rerr
			}
			if len(ips) == 0 {
				return nil, ErrTorUnavailable
			}
			return t.Dialer.Dial(ctx, creds, "tcp4", net.JoinHostPort(ips[0].String(), fmt.Sprintf("%d", port)))
		},
	}
	clone := req.Clone(req.Context())
	clone.Header.Set("User-Agent", "") // caller supplies deterministic UA from UserAgentFor
	if req.URL.Port() != "" {
		fmt.Sscanf(req.URL.Port(), "%d", &port)
	}
	resp, err := tr.RoundTrip(clone)
	if err != nil {
		if errors.Is(err, ErrTorExitBlocked) || errors.Is(err, ErrTorUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrTorUnavailable, err)
	}
	return resp, nil
}

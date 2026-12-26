package partnerwiring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/tor"
)

var allowedRPCMethods = map[string]bool{
	"eth_chainId": true, "eth_blockNumber": true, "eth_getBalance": true,
	"eth_getLogs": true, "eth_getTransactionCount": true, "eth_call": true,
	"eth_sendRawTransaction": true, "eth_getTransactionReceipt": true,
	"eth_gasPrice": true, "eth_estimateGas": true, "eth_feeHistory": true,
	"net_version": true, "getBalance": true, "getSlot": true, "getTokenAccountsByOwner": true,
	"getRecentBlockhash": true, "sendTransaction": true, "getSignatureStatuses": true,
	"getVersion": true, "getBlockHeight": true,
}

// TorOnlyTransport is an http.RoundTripper that routes every V5 cryptoproof
// JSON-RPC request through the per-engagement Tor SOCKS/DNS path with a fixed
// method allowlist and no direct dial or system resolver fallback.
type TorOnlyTransport struct {
	Profiles *tor.ProfileService
	Dialer   *tor.Dialer
	Timeout  time.Duration
}

func (t *TorOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("partnerwiring: nil RPC request")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, errors.New("partnerwiring: RPC endpoint must use https")
	}
	if t == nil || t.Profiles == nil || t.Dialer == nil {
		return nil, errors.New("partnerwiring: Tor RPC transport is not configured")
	}
	engagementID := cryptoproof.EngagementIDFromContext(req.Context())
	if strings.TrimSpace(engagementID) == "" {
		return nil, errors.New("partnerwiring: RPC request requires engagement context")
	}
	creds, err := t.Profiles.Resolve(req.Context(), engagementID)
	if err != nil {
		return nil, tor.ErrTorProfileRequired
	}
	if req.Body != nil {
		body, rerr := io.ReadAll(io.LimitReader(req.Body, 1<<20))
		_ = req.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		var single struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(body, &single) != nil || !allowedRPCMethods[single.Method] {
			// Allow JSON-RPC batch only when every method is allowlisted.
			var batch []struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &batch) != nil || len(batch) == 0 {
				return nil, errors.New("partnerwiring: RPC method not allowed")
			}
			for _, item := range batch {
				if !allowedRPCMethods[item.Method] {
					return nil, errors.New("partnerwiring: RPC method not allowed")
				}
			}
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	rt := tor.NewTorRoundTripper(t.Dialer, func(context.Context) (tor.Credentials, error) {
		return creds, nil
	}, timeout)
	rt.AllowClearnet = true
	return rt.RoundTrip(req)
}

func NewTorOnlyHTTPClient(profiles *tor.ProfileService, dialer *tor.Dialer, timeout time.Duration) *http.Client {
	return &http.Client{Transport: &TorOnlyTransport{Profiles: profiles, Dialer: dialer, Timeout: timeout}, Timeout: timeout}
}

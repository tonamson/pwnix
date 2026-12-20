package cryptoproof_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/impactproof"
)

type testEndpointProvider struct {
	endpoint    cryptoproof.Endpoint
	err         error
	engagement  string
	chain       impactproof.Chain
	network     impactproof.Network
	kind        cryptoproof.EndpointKind
	resolveCall int
}

func (p *testEndpointProvider) Resolve(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network, kind cryptoproof.EndpointKind) (cryptoproof.Endpoint, error) {
	p.resolveCall++
	p.engagement = engagementID
	p.chain = chain
	p.network = network
	p.kind = kind
	if p.err != nil {
		return cryptoproof.Endpoint{}, p.err
	}
	return p.endpoint, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonRPCResponseForRequest(req *http.Request, result any) *http.Response {
	var parsed struct {
		ID json.RawMessage `json:"id"`
	}
	data, _ := io.ReadAll(req.Body)
	_ = json.Unmarshal(data, &parsed)
	id := parsed.ID
	if len(id) == 0 {
		id = json.RawMessage("1")
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

type observedRPCRequest struct {
	method      string
	contentType string
	jsonrpc     string
	httpMethod  string
}

func TestRPCFactoryEndpointResolutionAndValidation(t *testing.T) {
	observed := make(chan observedRPCRequest, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string `json:"jsonrpc"`
			ID      any    `json:"id"`
			Method  string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		observed <- observedRPCRequest{method: req.Method, contentType: r.Header.Get("Content-Type"), jsonrpc: req.JSONRPC, httpMethod: r.Method}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": "0x7a69"})
	}))
	defer srv.Close()

	provider := &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: srv.URL, ChainID: "31337", Ref: "lab-evm"}}
	factory := &cryptoproof.Factory{Endpoints: provider, HTTPClient: srv.Client()}
	ctx := cryptoproof.WithEngagementID(context.Background(), "eng-123")
	require.Equal(t, "eng-123", cryptoproof.EngagementIDFromContext(ctx))
	require.Equal(t, "", cryptoproof.EngagementIDFromContext(context.Background()))

	rpc, err := factory.Client(ctx, impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	require.Equal(t, "eng-123", provider.engagement)
	require.Equal(t, impactproof.ChainEVM, provider.chain)
	require.Equal(t, impactproof.NetworkLabLocal, provider.network)
	require.Equal(t, cryptoproof.EndpointExecution, provider.kind)
	require.Equal(t, "lab-evm", cryptoproof.EndpointRef(rpc))

	var chainID string
	require.NoError(t, rpc.Call(ctx, "eth_chainId", nil, &chainID))
	require.Equal(t, "0x7a69", chainID)
	got := <-observed
	require.Equal(t, http.MethodPost, got.httpMethod)
	require.Equal(t, "application/json", got.contentType)
	require.Equal(t, "2.0", got.jsonrpc)
	require.Equal(t, "eth_chainId", got.method)
	require.NoError(t, rpc.Close())
	var after string
	require.Error(t, rpc.Call(ctx, "eth_chainId", nil, &after), "closed client fails closed")
	require.NoError(t, rpc.Close(), "close is idempotent")

	// Missing provider and provider errors fail closed.
	_, err = (&cryptoproof.Factory{}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.Error(t, err)
	providerErr := &testEndpointProvider{err: errors.New("not found")}
	_, err = (&cryptoproof.Factory{Endpoints: providerErr}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.Error(t, err)
	_, err = (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "", Ref: "empty"}}}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.Error(t, err)
	require.Contains(t, err.Error(), "rpc_not_configured")

	// Credentials in URLs are rejected and never echoed.
	_, err = (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "http://user:secretpass@127.0.0.1:8545", Ref: "creds"}}}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secretpass")
	require.NotContains(t, err.Error(), "user:")

	// Scheme policy: lab_local allows loopback/private HTTP only; testnet and
	// mainnet require HTTPS; no public HTTP and no leaked URL secrets in errors.
	_, err = (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "http://example.com/rpc?apikey=super-secret", Ref: "bad-public"}}}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "super-secret")
	_, err = (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: srv.URL, Ref: "testnet-http"}}}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.Error(t, err)
	_, err = (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: srv.URL, Ref: "mainnet-http"}}}).Client(ctx, impactproof.ChainBitcoin, impactproof.NetworkMainnet, cryptoproof.EndpointExecution)
	require.Error(t, err)
	_, err = (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "http://10.0.0.5:8545", Ref: "lab-private"}}}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	failingRPC, err := (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://rpc.example.test/v2/very-secret-key", Ref: "testnet-tls"}}, HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("transport failure for https://rpc.example.test/v2/very-secret-key")
	})}}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	var failOut string
	err = failingRPC.Call(ctx, "eth_chainId", nil, &failOut)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "very-secret-key")
	require.Contains(t, err.Error(), "testnet-tls")

	notJSON := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewBufferString("not json"))}, nil
	})}
	rpcBad, err := (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://rpc.example.test/v2/very-secret-key", Ref: "bad-json"}}, HTTPClient: notJSON}).Client(ctx, impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	var res string
	err = rpcBad.Call(ctx, "eth_chainId", nil, &res)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "very-secret-key")
	require.Contains(t, err.Error(), "bad-json")
}

func TestRPCTimeoutNoDirectDial(t *testing.T) {
	// The injected transport blocks until the request context expires; no
	// socket is dialed and the timeout is honored.
	var calls atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	provider := &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://rpc.example.test", Ref: "injected"}}
	factory := &cryptoproof.Factory{Endpoints: provider, HTTPClient: &http.Client{Transport: transport}}
	ctx, cancel := context.WithTimeout(cryptoproof.WithEngagementID(context.Background(), "eng-1"), 60*time.Millisecond)
	defer cancel()
	rpc, err := factory.Client(ctx, impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	start := time.Now()
	var out string
	err = rpc.Call(ctx, "eth_chainId", nil, &out)
	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 2*time.Second)
	require.Equal(t, int32(1), calls.Load(), "context deadline is not retried")

	// Redirects to another configured host are blocked and never followed.
	var redirected atomic.Int32
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer dest.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL+"/rpc", http.StatusFound)
	}))
	defer src.Close()
	rpcRedirect, err := (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: src.URL, Ref: "redirect-src"}}, HTTPClient: src.Client()}).Client(context.Background(), impactproof.ChainEVM, impactproof.NetworkLabLocal, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	err = rpcRedirect.Call(context.Background(), "eth_chainId", nil, &out)
	require.Error(t, err)
	require.Equal(t, int32(0), redirected.Load(), "cross-host redirect must not be followed")

	// Transport errors are retried at most twice (3 attempts total).
	var attempts atomic.Int32
	retryTransport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts.Add(1)
		return nil, errors.New("synthetic network failure")
	})
	rpcRetry, err := (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://rpc.example.test", Ref: "retry"}}, HTTPClient: &http.Client{Transport: retryTransport}}).Client(context.Background(), impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	err = rpcRetry.Call(context.Background(), "eth_chainId", nil, &out)
	require.Error(t, err)
	require.Equal(t, int32(3), attempts.Load())

	// JSON-RPC errors are never retried and decode to RPCError.
	var rpcErrCalls atomic.Int32
	rpcErrTransport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		n := rpcErrCalls.Add(1)
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"error":{"code":-32000,"message":"backend unavailable"}}`, n)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewBufferString(body))}, nil
	})
	rpcErrClient, err := (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://rpc.example.test", Ref: "rpc-error"}}, HTTPClient: &http.Client{Transport: rpcErrTransport}}).Client(context.Background(), impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	err = rpcErrClient.Call(context.Background(), "eth_getBalance", []any{"0xabc", "latest"}, &out)
	require.Error(t, err)
	require.Equal(t, int32(1), rpcErrCalls.Load(), "JSON-RPC errors are not retried")
	var rpcErr *cryptoproof.RPCError
	require.ErrorAs(t, err, &rpcErr)
	require.Equal(t, -32000, rpcErr.Code)

	// JSON-RPC error messages containing URLs are redacted.
	secretURLTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var parsed struct {
			ID json.RawMessage `json:"id"`
		}
		data, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(data, &parsed)
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      parsed.ID,
			"error":   map[string]any{"code": -32000, "message": "upstream https://rpc.example.test/v2/very-secret-key unavailable"},
		})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	rpcSecretErr, err := (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://rpc.example.test", Ref: "secret-error"}}, HTTPClient: &http.Client{Transport: secretURLTransport}}).Client(context.Background(), impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	err = rpcSecretErr.Call(context.Background(), "eth_chainId", nil, &out)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "very-secret-key")
	require.Contains(t, err.Error(), "redacted-url")

	// Response size is bounded.
	oversized := roundTripFunc(func(*http.Request) (*http.Response, error) {
		body := bytes.Repeat([]byte("a"), cryptoproof.MaxRPCResponseBytes+16)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	rpcBig, err := (&cryptoproof.Factory{Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://rpc.example.test", Ref: "oversized"}}, HTTPClient: &http.Client{Transport: oversized}}).Client(context.Background(), impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	err = rpcBig.Call(context.Background(), "eth_chainId", nil, &out)
	require.Error(t, err)
}

func TestRPCFactoryBasicAuthAndRedaction(t *testing.T) {
	var gotAuth string
	var transportCalls atomic.Int32
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		transportCalls.Add(1)
		gotAuth = req.Header.Get("Authorization")
		return jsonRPCResponseForRequest(req, "0x1"), nil
	})
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("rpcuser:s3cr3t-pass"))
	authCalls := 0
	rpc, err := (&cryptoproof.Factory{
		Endpoints:  &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://bitcoind.example.test", Ref: "btc-main"}},
		HTTPClient: &http.Client{Transport: transport},
		BasicAuth: func(context.Context) (string, string, error) {
			authCalls++
			return "rpcuser", "s3cr3t-pass", nil
		},
	}).Client(context.Background(), impactproof.ChainBitcoin, impactproof.NetworkMainnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	var out string
	require.NoError(t, rpc.Call(context.Background(), "getblockcount", nil, &out))
	require.Equal(t, expectedAuth, gotAuth)
	require.Equal(t, 1, authCalls)
	require.Equal(t, int32(1), transportCalls.Load())

	// A failing credential provider never leaks its error text and does not
	// dial the endpoint.
	var failCalls atomic.Int32
	rpcAuthFail, err := (&cryptoproof.Factory{
		Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://bitcoind.example.test", Ref: "btc-auth-fail"}},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			failCalls.Add(1)
			return nil, errors.New("should not be called")
		})},
		BasicAuth: func(context.Context) (string, string, error) {
			return "", "", errors.New("vault failed with s3cr3t-pass")
		},
	}).Client(context.Background(), impactproof.ChainBitcoin, impactproof.NetworkMainnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	err = rpcAuthFail.Call(context.Background(), "getblockcount", nil, &out)
	require.Error(t, err)
	require.Contains(t, err.Error(), "basic auth unavailable")
	require.NotContains(t, err.Error(), "s3cr3t-pass")
	require.Equal(t, int32(0), failCalls.Load())

	// Provider errors wrapping context sentinels return the canonical sentinel
	// and never leak secret-bearing provider error text or URLs.
	for _, tc := range []struct {
		name     string
		sentinel error
	}{
		{name: "canceled", sentinel: context.Canceled},
		{name: "deadline", sentinel: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var called atomic.Int32
			rpcCtxFail, err := (&cryptoproof.Factory{
				Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://bitcoind.example.test", Ref: "btc-ctx-fail"}},
				HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					called.Add(1)
					return nil, errors.New("should not be called")
				})},
				BasicAuth: func(context.Context) (string, string, error) {
					return "", "", fmt.Errorf("vault https://rpcuser:s3cr3t-pass@vault.example.test failed: %w", tc.sentinel)
				},
			}).Client(context.Background(), impactproof.ChainBitcoin, impactproof.NetworkMainnet, cryptoproof.EndpointExecution)
			require.NoError(t, err)
			err = rpcCtxFail.Call(context.Background(), "getblockcount", nil, &out)
			require.Error(t, err)
			require.ErrorIs(t, err, tc.sentinel)
			require.Equal(t, tc.sentinel, err)
			require.NotContains(t, err.Error(), "s3cr3t-pass")
			require.NotContains(t, err.Error(), "rpcuser")
			require.NotContains(t, err.Error(), "vault.example.test")
			require.Equal(t, int32(0), called.Load())
		})
	}

	// Transport errors with Basic Auth active never echo URL credentials.
	rpcTransportFail, err := (&cryptoproof.Factory{
		Endpoints: &testEndpointProvider{endpoint: cryptoproof.Endpoint{URL: "https://bitcoind.example.test/secret-path", Ref: "btc-transport-fail"}},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial https://rpcuser:s3cr3t-pass@bitcoind.example.test/secret-path failed")
		})},
		BasicAuth: func(context.Context) (string, string, error) {
			return "rpcuser", "s3cr3t-pass", nil
		},
	}).Client(context.Background(), impactproof.ChainBitcoin, impactproof.NetworkMainnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	err = rpcTransportFail.Call(context.Background(), "getblockcount", nil, &out)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "s3cr3t-pass")
	require.NotContains(t, err.Error(), "secret-path")
	require.Contains(t, err.Error(), "btc-transport-fail")
}

func TestRPCCallBudgetDigest(t *testing.T) {
	provider := &testEndpointProvider{}
	factory := &cryptoproof.Factory{Endpoints: provider, HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonRPCResponseForRequest(req, "0x1"), nil
	})}}
	baseCtx := cryptoproof.WithEngagementID(context.Background(), "eng-1")
	provider.endpoint = cryptoproof.Endpoint{URL: "https://rpc.example.test", Ref: "budget"}
	rpc, err := factory.Client(baseCtx, impactproof.ChainEVM, impactproof.NetworkTestnet, cryptoproof.EndpointExecution)
	require.NoError(t, err)
	budget := cryptoproof.NewCallBudget(rpc, 2)
	var out string
	require.NoError(t, budget.Call(baseCtx, "eth_chainId", nil, &out))
	require.Equal(t, 1, budget.Used())
	d1 := budget.Digest()
	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, d1)
	require.NoError(t, budget.Call(baseCtx, "eth_blockNumber", nil, &out))
	require.Equal(t, 2, budget.Used())
	require.NotEqual(t, d1, budget.Digest())
	err = budget.Call(baseCtx, "eth_chainId", nil, &out)
	require.ErrorIs(t, err, cryptoproof.ErrMaxCallsExceeded)
	require.Equal(t, 2, budget.Used())
}

package cryptoproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pwnix/internal/impactproof"
)

// RPC factory contract shared by EVM, Solana and Bitcoin adapters. No adapter
// dials a URL directly: every endpoint is resolved by the injected
// EndpointProvider and every HTTP request goes through the injected
// HTTPClient/transport (M11 injects a Tor-only transport here).

const (
	// MaxRPCResponseBytes bounds a single JSON-RPC response body (8 MiB).
	MaxRPCResponseBytes = 8 << 20
	// DefaultRPCCallTimeout bounds one JSON-RPC request when the caller has
	// not set an earlier context deadline.
	DefaultRPCCallTimeout = 15 * time.Second
	maxRPCReadRetries     = 2
	maxRPCErrorMessage    = 256
	maxEndpointURLLen     = 2048
)

var (
	// ErrRPCNotConfigured fails closed when no provider/endpoint/valid URL is
	// configured.
	ErrRPCNotConfigured = errors.New("cryptoproof: rpc_not_configured")
	// ErrRPCClosed is returned after a JSON-RPC client has been closed.
	ErrRPCClosed = errors.New("cryptoproof: rpc_closed")
	// ErrMaxCallsExceeded is returned when an inspection exceeds its RPC call
	// budget.
	ErrMaxCallsExceeded = errors.New("cryptoproof: max_rpc_calls_exceeded")

	errRPCRedirectBlocked = errors.New("cryptoproof: rpc redirects are not permitted")
)

type EndpointKind string

const (
	EndpointExecution EndpointKind = "execution"
	EndpointVerifier  EndpointKind = "verifier"
)

func (k EndpointKind) Valid() bool {
	return k == EndpointExecution || k == EndpointVerifier
}

// Endpoint is a resolved RPC endpoint. URL is only used to dial through the
// factory and must never appear in snapshots/logs/errors; Ref is the
// non-secret endpoint reference recorded on snapshots.
type Endpoint struct {
	URL           string `json:"url"`
	ChainID       string `json:"chain_id,omitempty"`
	GenesisHash   string `json:"genesis_hash,omitempty"`
	ExpectedChain string `json:"expected_chain,omitempty"`
	Ref           string `json:"ref,omitempty"`
}

// EndpointProvider resolves an engagement/chain/network/kind endpoint. The
// engagement ID is carried in ctx by Factory.Client via WithEngagementID, or
// passed explicitly when callers resolve outside the factory.
type EndpointProvider interface {
	Resolve(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network, kind EndpointKind) (Endpoint, error)
}

// StaticEndpointProvider serves one explicitly configured endpoint. It is
// used for adapter Config.RPC (lab/test fixtures and explicitly configured
// operator endpoints); it never supplies a default public RPC.
type StaticEndpointProvider struct {
	Endpoint
}

func (p StaticEndpointProvider) Resolve(context.Context, string, impactproof.Chain, impactproof.Network, EndpointKind) (Endpoint, error) {
	return p.Endpoint, nil
}

// ResolveProviderEndpoint resolves an engagement/chain/network/kind endpoint
// from provider, deriving the engagement ID from ctx or AdapterContext when not
// passed explicitly. Missing provider/engagement/endpoint fails closed with
// ErrRPCNotConfigured and never returns a fabricated default endpoint.
func ResolveProviderEndpoint(ctx context.Context, provider EndpointProvider, engagementID string, chain impactproof.Chain, network impactproof.Network, kind EndpointKind) (Endpoint, error) {
	if provider == nil {
		return Endpoint{}, fmt.Errorf("%w: endpoint provider is not configured", ErrRPCNotConfigured)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		engagementID = EngagementIDFromContext(ctx)
	}
	if engagementID == "" {
		if ac, ok := impactproof.AdapterContextFromContext(ctx); ok {
			engagementID = strings.TrimSpace(ac.EngagementID)
		}
	}
	if engagementID != "" && EngagementIDFromContext(ctx) == "" {
		ctx = WithEngagementID(ctx, engagementID)
	}
	if err := ctx.Err(); err != nil {
		return Endpoint{}, err
	}
	ep, err := provider.Resolve(ctx, engagementID, chain, network, kind)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: endpoint resolution failed", ErrRPCNotConfigured)
	}
	return ep, nil
}

// JSONRPC is the minimal JSON-RPC 2.0 client contract used by inspectors.
type JSONRPC interface {
	Call(ctx context.Context, method string, params any, out any) error
	Close() error
}

// RPCError is a JSON-RPC application error. It is never retried.
type RPCError struct {
	Method  string
	Code    int
	Message string
}

func (e *RPCError) Error() string {
	if e == nil {
		return "cryptoproof: rpc error"
	}
	return fmt.Sprintf("cryptoproof: rpc %s error %d: %s", e.Method, e.Code, e.Message)
}

// IsExecutionReverted reports whether err is a JSON-RPC revert error from an
// eth_call (used to distinguish unsupported token standards from RPC outages).
func IsExecutionReverted(err error) bool {
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) {
		return false
	}
	if rpcErr.Code == 3 {
		return true
	}
	msg := strings.ToLower(rpcErr.Message)
	return strings.Contains(msg, "execution reverted") || strings.Contains(msg, "revert")
}

type engagementIDContextKey struct{}

// WithEngagementID attaches the engagement ID used by Factory.Client when
// resolving endpoints.
func WithEngagementID(ctx context.Context, engagementID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, engagementIDContextKey{}, strings.TrimSpace(engagementID))
}

// EngagementIDFromContext returns the engagement ID attached by
// WithEngagementID, or "" when absent.
func EngagementIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(engagementIDContextKey{}).(string)
	return id
}

// BasicAuthFunc resolves HTTP Basic credentials at request time. Credentials
// are attached only via the Authorization header and never placed in URLs,
// endpoint refs, snapshots, logs or error messages.
type BasicAuthFunc func(ctx context.Context) (username, password string, err error)

// Factory creates JSON-RPC clients only from resolved endpoints and injected
// HTTP clients/transports. It never uses package-level HTTP helpers or default
// client shortcuts. BasicAuth is optional and used for bitcoind RPC auth.
type Factory struct {
	Endpoints  EndpointProvider
	HTTPClient *http.Client
	Now        func() time.Time
	BasicAuth  BasicAuthFunc
}

type rpcTransportError struct {
	msg       string
	retryable bool
}

func (e *rpcTransportError) Error() string { return e.msg }

// Client resolves the endpoint for chain/network/kind and returns a bounded
// JSON-RPC 2.0 HTTP client. Missing/empty/insecure endpoints fail closed.
func (f *Factory) Client(ctx context.Context, chain impactproof.Chain, network impactproof.Network, kind EndpointKind) (JSONRPC, error) {
	if !chain.Valid() {
		return nil, fmt.Errorf("cryptoproof: unknown chain %q", chain)
	}
	if !network.Valid() {
		return nil, fmt.Errorf("cryptoproof: unknown network %q", network)
	}
	if !kind.Valid() {
		return nil, fmt.Errorf("cryptoproof: unknown endpoint kind %q", kind)
	}
	if f == nil || f.Endpoints == nil {
		return nil, fmt.Errorf("%w: no endpoint provider configured", ErrRPCNotConfigured)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := f.Endpoints.Resolve(ctx, EngagementIDFromContext(ctx), chain, network, kind)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve endpoint %s/%s/%s failed", ErrRPCNotConfigured, chain, network, kind)
	}
	if strings.TrimSpace(endpoint.URL) == "" {
		return nil, fmt.Errorf("%w: endpoint %s has empty url", ErrRPCNotConfigured, sanitizeRef(endpoint.Ref))
	}
	ref := sanitizeRef(endpoint.Ref)
	if err := validateEndpointURL(endpoint.URL, network); err != nil {
		return nil, fmt.Errorf("%w: endpoint %s: %v", ErrRPCNotConfigured, ref, err)
	}
	return &httpJSONRPC{
		url:       endpoint.URL,
		ref:       ref,
		client:    f.httpClient(),
		basicAuth: f.BasicAuth,
	}, nil
}

func sanitizeRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "configured"
	}
	if len(ref) > 256 {
		ref = ref[:256]
	}
	// Never allow a raw HTTP(S) URL to be used as the recorded reference.
	lower := strings.ToLower(ref)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return "configured"
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f {
			return "configured"
		}
	}
	return ref
}

func validateEndpointURL(raw string, network impactproof.Network) error {
	if raw != strings.TrimSpace(raw) || len(raw) > maxEndpointURLLen {
		return errors.New("endpoint url is malformed")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return errors.New("endpoint url is not parseable")
	}
	if u.User != nil {
		return errors.New("endpoint url must not embed credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("endpoint url must use http or https")
	}
	host := u.Hostname()
	if host == "" || u.Host == "" {
		return errors.New("endpoint url requires a host")
	}
	if network == impactproof.NetworkTestnet || network == impactproof.NetworkMainnet {
		if scheme != "https" {
			return errors.New("testnet and mainnet endpoints require https")
		}
		return nil
	}
	// lab_local: HTTPS is always allowed; plain HTTP is limited to loopback,
	// private addresses, or single-label/internal lab hostnames. Public HTTP
	// hosts are rejected.
	if scheme == "https" {
		return nil
	}
	if labHTTPHostAllowed(host) {
		return nil
	}
	return errors.New("lab_local plain http is only allowed for loopback, private or internal lab hosts")
}

func labHTTPHostAllowed(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	// Docker compose/internal lab service names are single-label hostnames
	// (no public DNS suffix). Public-looking domains are rejected.
	if !strings.Contains(host, ".") && !strings.Contains(host, ":") {
		return true
	}
	return strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal")
}

func (f *Factory) httpClient() *http.Client {
	var clientCopy http.Client
	if f != nil && f.HTTPClient != nil {
		clientCopy = *f.HTTPClient
	}
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errRPCRedirectBlocked
	}
	if clientCopy.Timeout <= 0 {
		clientCopy.Timeout = DefaultRPCCallTimeout
	}
	if clientCopy.Transport == nil {
		clientCopy.Transport = &http.Transport{
			Proxy:                 nil,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: DefaultRPCCallTimeout,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
		}
	}
	return &clientCopy
}

type httpJSONRPC struct {
	url       string
	ref       string
	client    *http.Client
	basicAuth BasicAuthFunc
	nextID    atomic.Int64
	closed    atomic.Bool
}

func (c *httpJSONRPC) EndpointRef() string {
	if c == nil {
		return ""
	}
	return c.ref
}

// EndpointRef returns the non-secret endpoint reference of a JSONRPC client
// when it exposes one. Callers must not fall back to the endpoint URL.
func EndpointRef(rpc JSONRPC) string {
	if rpc == nil {
		return ""
	}
	if p, ok := rpc.(interface{ EndpointRef() string }); ok {
		return sanitizeRef(p.EndpointRef())
	}
	return ""
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcErrorObject `json:"error"`
}

type rpcErrorObject struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *httpJSONRPC) Call(ctx context.Context, method string, params any, out any) error {
	if c == nil {
		return ErrRPCNotConfigured
	}
	if c.closed.Load() {
		return ErrRPCClosed
	}
	if strings.TrimSpace(method) == "" {
		return errors.New("cryptoproof: rpc method is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	id := c.nextID.Add(1)
	payload, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("cryptoproof: encode rpc %s request for %s", method, c.ref)
	}
	var authUser, authPass string
	if c.basicAuth != nil {
		user, pass, authErr := c.basicAuth(ctx)
		if authErr != nil {
			// Never include provider error text: it may wrap credentials or a
			// URL. Map wrapped context errors to the canonical sentinels.
			if errors.Is(authErr, context.DeadlineExceeded) {
				return context.DeadlineExceeded
			}
			if errors.Is(authErr, context.Canceled) {
				return context.Canceled
			}
			return fmt.Errorf("cryptoproof: rpc %s basic auth unavailable for %s", method, c.ref)
		}
		authUser, authPass = user, pass
	}
	attempts := 1
	if isIdempotentReadMethod(method) {
		attempts += maxRPCReadRetries
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * 25 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, status, doErr := c.doOnce(ctx, method, payload, authUser, authPass)
		if doErr != nil {
			if errors.Is(doErr, context.DeadlineExceeded) || errors.Is(doErr, context.Canceled) {
				return doErr
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			lastErr = doErr
			var te *rpcTransportError
			if errors.As(doErr, &te) && te.retryable && attempt < attempts-1 {
				continue
			}
			return doErr
		}
		if status < 200 || status >= 300 {
			lastErr = fmt.Errorf("cryptoproof: rpc %s returned http status %d for %s", method, status, c.ref)
			if status >= 500 && attempt < attempts-1 {
				continue
			}
			return lastErr
		}
		resp, parseErr := c.parseResponse(raw, id, method)
		if parseErr != nil {
			return parseErr
		}
		if out != nil {
			if len(resp.Result) == 0 {
				return fmt.Errorf("cryptoproof: rpc %s response missing result for %s", method, c.ref)
			}
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return fmt.Errorf("cryptoproof: decode rpc %s result for %s", method, c.ref)
			}
		}
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("cryptoproof: rpc %s failed for %s", method, c.ref)
}

func (c *httpJSONRPC) doOnce(ctx context.Context, method string, payload []byte, authUser, authPass string) ([]byte, int, error) {
	callCtx := ctx
	cancel := func() {}
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > DefaultRPCCallTimeout {
		callCtx, cancel = context.WithTimeout(ctx, DefaultRPCCallTimeout)
	}
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, &rpcTransportError{msg: fmt.Sprintf("cryptoproof: build rpc %s request for %s failed", method, c.ref), retryable: false}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if authUser != "" || authPass != "" {
		req.SetBasicAuth(authUser, authPass)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, 0, context.DeadlineExceeded
		}
		if errors.Is(err, context.Canceled) {
			return nil, 0, context.Canceled
		}
		if ctxErr := callCtx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		if errors.Is(err, errRPCRedirectBlocked) {
			return nil, 0, &rpcTransportError{msg: fmt.Sprintf("cryptoproof: rpc %s redirect blocked for %s", method, c.ref), retryable: false}
		}
		// Do not include the transport error text: *url.Error embeds the URL
		// (which may contain an API key). Report only method/ref.
		return nil, 0, &rpcTransportError{msg: fmt.Sprintf("cryptoproof: rpc %s request failed for %s", method, c.ref), retryable: true}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, resp.StatusCode, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxRPCResponseBytes+1))
	if err != nil {
		if ctxErr := callCtx.Err(); ctxErr != nil {
			return nil, 0, ctxErr
		}
		return nil, 0, &rpcTransportError{msg: fmt.Sprintf("cryptoproof: rpc %s response read failed for %s", method, c.ref), retryable: true}
	}
	if len(body) > MaxRPCResponseBytes {
		return nil, 0, &rpcTransportError{msg: fmt.Sprintf("cryptoproof: rpc %s response exceeds maximum size for %s", method, c.ref), retryable: false}
	}
	return body, resp.StatusCode, nil
}

func (c *httpJSONRPC) parseResponse(raw []byte, id int64, method string) (*rpcResponse, error) {
	var resp rpcResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("cryptoproof: rpc %s returned malformed json for %s", method, c.ref)
	}
	if resp.JSONRPC != "2.0" && resp.JSONRPC != "1.0" {
		return nil, fmt.Errorf("cryptoproof: rpc %s returned unsupported jsonrpc version for %s", method, c.ref)
	}
	if strings.TrimSpace(string(resp.ID)) != strconv.FormatInt(id, 10) {
		return nil, fmt.Errorf("cryptoproof: rpc %s response id mismatch for %s", method, c.ref)
	}
	if resp.Error != nil {
		msg := sanitizeRPCMessage(resp.Error.Message)
		return nil, &RPCError{Method: method, Code: resp.Error.Code, Message: msg}
	}
	return &resp, nil
}

func sanitizeRPCMessage(msg string) string {
	msg = strings.TrimSpace(msg)
	fields := strings.Fields(msg)
	for i, field := range fields {
		lower := strings.ToLower(field)
		if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
			fields[i] = "[redacted-url]"
		}
	}
	msg = strings.Join(fields, " ")
	if len(msg) > maxRPCErrorMessage {
		msg = msg[:maxRPCErrorMessage]
	}
	for _, r := range msg {
		if r < 0x20 || r == 0x7f {
			return "rpc error"
		}
	}
	return msg
}

func (c *httpJSONRPC) Close() error {
	if c == nil {
		return nil
	}
	c.closed.Store(true)
	return nil
}

func isIdempotentReadMethod(method string) bool {
	switch method {
	case "eth_chainId", "eth_blockNumber", "eth_getBalance", "eth_getLogs",
		"eth_call", "eth_getTransactionCount", "eth_getCode", "eth_getStorageAt",
		"eth_feeHistory", "eth_gasPrice", "eth_maxPriorityFeePerGas",
		"getBalance", "getGenesisHash", "getSlot", "getBlockHeight",
		"getTokenAccountsByOwner", "getAccountInfo", "getSupply", "getVersion",
		"getblockchaininfo", "getblockcount", "listunspent", "estimatesmartfee",
		"getnetworkinfo", "getblockhash", "getrawtransaction", "gettransaction":
		return true
	}
	return false
}

// CallBudget wraps a JSONRPC client, enforces an RPC call bound and records a
// deterministic digest ("sha256:" + hex) of method names and canonical decoded
// responses for WalletSnapshot.RawResponseSHA256.
type CallBudget struct {
	rpc  JSONRPC
	max  int
	mu   sync.Mutex
	used int
	h    hash.Hash
}

func NewCallBudget(rpc JSONRPC, maxCalls int) *CallBudget {
	if maxCalls < 0 {
		maxCalls = 0
	}
	return &CallBudget{rpc: rpc, max: maxCalls, h: sha256.New()}
}

func (b *CallBudget) Call(ctx context.Context, method string, params any, out any) error {
	if b == nil || b.rpc == nil {
		return ErrRPCNotConfigured
	}
	b.mu.Lock()
	if b.used >= b.max {
		max := b.max
		b.mu.Unlock()
		return fmt.Errorf("%w: max_calls=%d", ErrMaxCallsExceeded, max)
	}
	b.used++
	b.mu.Unlock()
	if err := b.rpc.Call(ctx, method, params, out); err != nil {
		return err
	}
	canonical, err := json.Marshal(out)
	if err != nil {
		canonical = []byte("null")
	}
	b.mu.Lock()
	_, _ = b.h.Write([]byte(method))
	_, _ = b.h.Write([]byte{0})
	_, _ = b.h.Write(canonical)
	_, _ = b.h.Write([]byte{'\n'})
	b.mu.Unlock()
	return nil
}

func (b *CallBudget) Used() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

func (b *CallBudget) Digest() string {
	if b == nil {
		return "sha256:" + hex.EncodeToString(make([]byte, 32))
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return "sha256:" + hex.EncodeToString(b.h.Sum(nil))
}

// InspectionContext combines an optional adapter timeout and request
// deadline. A deadline that is already in the past fails immediately with
// context.DeadlineExceeded before any RPC dial.
func InspectionContext(ctx context.Context, timeout time.Duration, deadline time.Time) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ctx, func() {}, err
	}
	if !deadline.IsZero() && !deadline.After(time.Now()) {
		return ctx, func() {}, context.DeadlineExceeded
	}
	if timeout > 0 {
		timeoutCtx, cancelTimeout := context.WithTimeout(ctx, timeout)
		if !deadline.IsZero() {
			deadlineCtx, cancelDeadline := context.WithDeadline(timeoutCtx, deadline)
			return deadlineCtx, func() { cancelDeadline(); cancelTimeout() }, nil
		}
		return timeoutCtx, cancelTimeout, nil
	}
	if !deadline.IsZero() {
		deadlineCtx, cancel := context.WithDeadline(ctx, deadline)
		return deadlineCtx, cancel, nil
	}
	return ctx, func() {}, nil
}

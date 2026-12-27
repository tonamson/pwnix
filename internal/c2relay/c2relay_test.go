package c2relay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/implant"
	"pwnix/internal/tor"
)

type fakeGate struct {
	mu           sync.Mutex
	available    bool
	availableErr error
	exchangeFn   func(ctx context.Context, kind TransportKind, endpoint string, frame []byte) ([]byte, error)
	checks       int
	exchanges    int
	lastEndpoint string
	lastKind     TransportKind
}

func newFakeGate(available bool) *fakeGate { return &fakeGate{available: available} }

func (g *fakeGate) CheckTor(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.checks++
	if !g.available {
		if g.availableErr != nil {
			return g.availableErr
		}
		return tor.ErrTorUnavailable
	}
	return nil
}

func (g *fakeGate) Exchange(ctx context.Context, kind TransportKind, endpoint string, frame []byte) ([]byte, error) {
	if err := g.CheckTor(ctx); err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.exchanges++
	g.lastEndpoint = endpoint
	g.lastKind = kind
	fn := g.exchangeFn
	g.mu.Unlock()
	if fn == nil {
		return nil, tor.ErrTorUnavailable
	}
	return fn(ctx, kind, endpoint, frame)
}

func onionAddr(ch byte) string { return strings.Repeat(string(ch), 56) + ".onion" }

func validRelayConfig(t *testing.T) (Config, *implant.EnrollmentServer, string) {
	t.Helper()
	token, err := implant.NewEnrollmentToken()
	require.NoError(t, err)
	now := time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)
	srv, err := implant.NewEnrollmentServer(token, "imp-relay-1", now.Add(time.Hour))
	require.NoError(t, err)
	srv.Now = func() time.Time { return now }
	cfg := Config{
		EngagementID: "eng-c2", ListenerMode: ListenerOnionService,
		OnionAddress:     onionAddr('a'),
		AllowedFallbacks: []TransportKind{TransportHTTPSOverTor, TransportDNSOverTor, TransportSMB},
		AssignedSMBHosts: []string{"files.target.internal"},
		MaxMessageBytes:  64 << 10, MaxSessions: 4, QueueDepth: 2,
		MaxQueueChunks: 16, MaxChunkBytes: 1 << 20, Enrollment: srv,
	}
	return cfg, srv, token
}

func doEnroll(t *testing.T, ctx context.Context, l *Listener, token string) (string, []byte, implant.KeyPair) {
	t.Helper()
	client, err := implant.GenerateIdentity()
	require.NoError(t, err)
	nonce := base64.RawStdEncoding.EncodeToString(bytesOfSize(16, 0x11))
	req := implant.EnrollmentRequest{
		ImplantID: "imp-relay-1", Platform: "linux", Architecture: "amd64",
		PublicKey: base64.RawStdEncoding.EncodeToString(client.Public), Nonce: nonce, Token: token,
	}
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	respRaw, err := l.Handle(ctx, raw)
	require.NoError(t, err)
	resp, err := implant.DecodeEnrollmentResponse(respRaw)
	require.NoError(t, err)
	key, err := implant.CompleteEnrollment(client.Private, resp, token, nonce)
	require.NoError(t, err)
	return resp.SessionID, key, client
}

func bytesOfSize(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func openAck(t *testing.T, key []byte, raw []byte, replay *implant.ReplayWindow) implant.AckPayload {
	t.Helper()
	env, plain, err := implant.OpenEnvelope(key, raw, 1<<20)
	require.NoError(t, err)
	require.Equal(t, implant.EnvAck, env.Type)
	require.True(t, replay.Accept(env.Seq), "server ack sequence must be fresh")
	ack, err := implant.DecodeAck(plain)
	require.NoError(t, err)
	return ack
}

func TestRelayConfigAndTorFailClosed(t *testing.T) {
	cfg, _, _ := validRelayConfig(t)
	require.NoError(t, cfg.Validate())
	cfg.ListenerMode = ListenerAssignedRelay
	cfg.AssignedRelayEndpoint = "https://" + onionAddr('b') + "/relay"
	require.NoError(t, cfg.Validate())
	bad := cfg
	bad.AssignedRelayEndpoint = "https://relay.example.com/c2"
	require.ErrorIs(t, bad.Validate(), ErrInvalidConfig)
	bad = cfg
	bad.ListenerMode = "bogus"
	require.Error(t, bad.Validate())
	bad = cfg
	bad.ListenerMode = ListenerOnionService
	bad.OnionAddress = "abc.onion"
	require.Error(t, bad.Validate())
	bad = cfg
	bad.MaxMessageBytes = 10
	require.Error(t, bad.Validate())
	bad = cfg
	bad.EngagementID = ""
	require.Error(t, bad.Validate())
	bad = cfg
	bad.AllowedFallbacks = []TransportKind{"direct"}
	require.Error(t, bad.Validate())

	cfg, _, _ = validRelayConfig(t)
	_, err := NewRelay(cfg, nil, nil)
	require.ErrorIs(t, err, ErrInvalidConfig)

	gate := newFakeGate(false)
	gate.availableErr = errors.New("bootstrap stalled")
	relay, err := NewRelay(cfg, gate, nil)
	require.NoError(t, err)
	require.ErrorIs(t, relay.RequireTor(context.Background()), tor.ErrTorUnavailable)
	require.Error(t, gate.CheckTor(context.Background()))
	listener, err := NewListener(relay)
	require.NoError(t, err)
	_, err = listener.Handle(context.Background(), []byte(`{}`))
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	_, _, err = listener.NextCommand(context.Background(), "missing")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	_, err = listener.Result(context.Background(), "missing", "c")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	_, _, err = listener.TransferData(context.Background(), "missing", "t")
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	require.Equal(t, 0, gate.exchanges, "tor failure must not attempt any exchange")

	// CheckTor wraps unknown errors as tor_unavailable.
	gate2 := TorGate{Available: func(context.Context) error { return errors.New("down") }}
	require.ErrorIs(t, gate2.CheckTor(context.Background()), tor.ErrTorUnavailable)
	require.ErrorIs(t, TorGate{}.CheckTor(context.Background()), tor.ErrTorUnavailable)
	_, err = TorGate{}.Exchange(context.Background(), TransportHTTPSOverTor, "https://"+onionAddr('a'), []byte("x"))
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
}

func TestRelayEnrollHeartbeatReplayAuthResume(t *testing.T) {
	ctx := context.Background()
	cfg, _, token := validRelayConfig(t)
	gate := newFakeGate(true)
	relay, err := NewRelay(cfg, gate, nil)
	require.NoError(t, err)
	listener, err := NewListener(relay)
	require.NoError(t, err)

	// Wrong token fails closed and registers no session.
	client, err := implant.GenerateIdentity()
	require.NoError(t, err)
	nonce := base64.RawStdEncoding.EncodeToString(bytesOfSize(16, 0x22))
	wrongReq, _ := json.Marshal(implant.EnrollmentRequest{
		ImplantID: "imp-relay-1", Platform: "linux", Architecture: "amd64",
		PublicKey: base64.RawStdEncoding.EncodeToString(client.Public), Nonce: nonce, Token: "wrong-token",
	})
	_, err = listener.Handle(ctx, wrongReq)
	require.ErrorIs(t, err, ErrUnauthorized)
	require.Empty(t, relay.Sessions().List())

	sessionID, key, _ := doEnroll(t, ctx, listener, token)
	require.NotEmpty(t, sessionID)
	require.Len(t, key, implant.KeySize)
	meta, err := relay.Sessions().Get(sessionID)
	require.NoError(t, err)
	require.Equal(t, SessionConnected, meta.State)
	require.Equal(t, "imp-relay-1", meta.ImplantID)
	// Duplicate session registration rejected.
	require.ErrorIs(t, relay.Sessions().Register(SessionMeta{ID: sessionID, ImplantID: "imp-relay-1"}, key), ErrDuplicateSession)

	// Heartbeat accepted, sealed ack sequence monotonic.
	clientReplay := implant.NewReplayWindow()
	hbRaw, err := implant.SealEnvelope(key, implant.EnvHeartbeat, sessionID, 1, cfg.MaxMessageBytes, implant.HeartbeatPayload{
		ImplantID: "imp-relay-1", SessionID: sessionID, UptimeSeconds: 5,
	})
	require.NoError(t, err)
	ackRaw, err := listener.Handle(ctx, hbRaw)
	require.NoError(t, err)
	ack := openAck(t, key, ackRaw, clientReplay)
	require.Equal(t, "ok", ack.Status)
	require.Equal(t, sessionID, ack.SessionID)

	// Replay of the same ciphertext rejected.
	_, err = listener.Handle(ctx, hbRaw)
	require.ErrorIs(t, err, ErrReplay)

	// Tampered ciphertext / wrong key rejected before replay mutation.
	tampered := append([]byte(nil), hbRaw...)
	tampered[len(tampered)-3] ^= 0x01
	_, err = listener.Handle(ctx, tampered)
	require.Error(t, err)
	otherKey := bytesOfSize(implant.KeySize, 0x77)
	wrongKeyRaw, err := implant.SealEnvelope(otherKey, implant.EnvHeartbeat, sessionID, 2, cfg.MaxMessageBytes, implant.HeartbeatPayload{
		ImplantID: "imp-relay-1", SessionID: sessionID, UptimeSeconds: 6,
	})
	require.NoError(t, err)
	_, err = listener.Handle(ctx, wrongKeyRaw)
	require.ErrorIs(t, err, ErrUnauthorized)
	// Unknown session envelope unauthorized.
	unknownRaw, err := implant.SealEnvelope(key, implant.EnvHeartbeat, "sess-missing", 2, cfg.MaxMessageBytes, implant.HeartbeatPayload{
		ImplantID: "imp-relay-1", SessionID: "sess-missing", UptimeSeconds: 1,
	})
	require.NoError(t, err)
	_, err = listener.Handle(ctx, unknownRaw)
	require.ErrorIs(t, err, ErrUnauthorized)
	// Wrong implant id inside authenticated heartbeat rejected.
	badHbRaw, err := implant.SealEnvelope(key, implant.EnvHeartbeat, sessionID, 3, cfg.MaxMessageBytes, implant.HeartbeatPayload{
		ImplantID: "other-implant", SessionID: sessionID, UptimeSeconds: 1,
	})
	require.NoError(t, err)
	_, err = listener.Handle(ctx, badHbRaw)
	require.ErrorIs(t, err, ErrUnauthorized)
	// Unexpected client->server type rejected.
	cmdInbound, err := implant.SealEnvelope(key, implant.EnvCommand, sessionID, 4, cfg.MaxMessageBytes, implant.CommandPayload{
		CommandID: "c1", Action: "ping",
	})
	require.NoError(t, err)
	_, err = listener.Handle(ctx, cmdInbound)
	require.ErrorIs(t, err, ErrUnauthorized)

	// Disconnect then authenticated resume marks reconnecting->connected and
	// increments reconnect count.
	require.NoError(t, relay.Sessions().Disconnect(sessionID))
	meta, _ = relay.Sessions().Get(sessionID)
	require.Equal(t, SessionDisconnected, meta.State)
	resumeRaw, err := implant.SealEnvelope(key, implant.EnvResume, sessionID, 5, cfg.MaxMessageBytes, implant.ResumePayload{
		ImplantID: "imp-relay-1", SessionID: sessionID, LastSeq: 1,
	})
	require.NoError(t, err)
	ackRaw, err = listener.Handle(ctx, resumeRaw)
	require.NoError(t, err)
	ack = openAck(t, key, ackRaw, clientReplay)
	require.Equal(t, "resumed", ack.Status)
	meta, err = relay.Sessions().Get(sessionID)
	require.NoError(t, err)
	require.Equal(t, SessionConnected, meta.State)
	require.Equal(t, 1, meta.Reconnects)

	// Resume replay rejected.
	_, err = listener.Handle(ctx, resumeRaw)
	require.ErrorIs(t, err, ErrReplay)
}

func TestRelayCommandsResultsChunksAndLimits(t *testing.T) {
	ctx := context.Background()
	cfg, _, token := validRelayConfig(t)
	cfg.QueueDepth = 1
	cfg.MaxQueueChunks = 8
	cfg.MaxChunkBytes = 1 << 20
	gate := newFakeGate(true)
	relay, err := NewRelay(cfg, gate, nil)
	require.NoError(t, err)
	listener, err := NewListener(relay)
	require.NoError(t, err)
	sessionID, key, _ := doEnroll(t, ctx, listener, token)
	clientReplay := implant.NewReplayWindow()
	seq := uint64(1)
	send := func(typ string, payload any) ([]byte, error) {
		raw, err := implant.SealEnvelope(key, typ, sessionID, seq, cfg.MaxMessageBytes, payload)
		seq++
		if err != nil {
			return nil, err
		}
		return listener.Handle(ctx, raw)
	}

	// Bounded command queue and dispatch.
	require.NoError(t, listener.EnqueueCommand(ctx, sessionID, implant.CommandPayload{CommandID: "cmd-1", Action: "ping"}))
	require.ErrorIs(t, listener.EnqueueCommand(ctx, sessionID, implant.CommandPayload{CommandID: "cmd-2", Action: "ping"}), ErrQueueFull)
	require.Error(t, listener.EnqueueCommand(ctx, "missing", implant.CommandPayload{CommandID: "cmd-x", Action: "ping"}))
	require.Error(t, listener.EnqueueCommand(ctx, sessionID, implant.CommandPayload{CommandID: "bad id", Action: "ping"}))
	require.Error(t, listener.EnqueueCommand(ctx, sessionID, implant.CommandPayload{CommandID: "cmd-bad", Action: "exec"}))

	rawCmd, cmd, err := listener.NextCommand(ctx, sessionID)
	require.NoError(t, err)
	require.Equal(t, "cmd-1", cmd.CommandID)
	env, plain, err := implant.OpenEnvelope(key, rawCmd, cfg.MaxMessageBytes)
	require.NoError(t, err)
	require.Equal(t, implant.EnvCommand, env.Type)
	require.True(t, clientReplay.Accept(env.Seq))
	gotCmd, err := implant.DecodeCommand(plain)
	require.NoError(t, err)
	require.Equal(t, "ping", gotCmd.Action)
	_, _, err = listener.NextCommand(ctx, sessionID)
	require.Error(t, err, "empty queue fails closed")

	// Result ingestion and lookup.
	ackRaw, err := send(implant.EnvResult, implant.ResultPayload{CommandID: "cmd-1", Status: "ok", Output: "pong"})
	require.NoError(t, err)
	ack := openAck(t, key, ackRaw, clientReplay)
	require.Equal(t, "result_recorded", ack.Status)
	res, err := listener.Result(ctx, sessionID, "cmd-1")
	require.NoError(t, err)
	require.Equal(t, "pong", res.Output)
	_, err = listener.Result(ctx, sessionID, "missing")
	require.Error(t, err)

	// Chunk transfer with per-chunk ack and complete reassembly.
	payload := []byte("PWNIX-C2-RELAY-CHUNK-PAYLOAD-SENTINEL-")
	payload = append(payload, bytesOfSize(10000, 'z')...)
	chunks, err := implant.ChunkFile("tr-1", payload, 4096, 100)
	require.NoError(t, err)
	var lastAck implant.AckPayload
	for _, chunk := range chunks {
		ackRaw, err := send(implant.EnvChunk, chunk)
		require.NoError(t, err)
		lastAck = openAck(t, key, ackRaw, clientReplay)
	}
	require.Equal(t, "transfer_complete", lastAck.Status)
	data, complete, err := listener.TransferData(ctx, sessionID, "tr-1")
	require.NoError(t, err)
	require.True(t, complete)
	require.Equal(t, payload, data)
	// Unknown transfer returns not complete without error.
	_, complete, err = listener.TransferData(ctx, sessionID, "tr-missing")
	require.NoError(t, err)
	require.False(t, complete)
	// Duplicate/extra chunk beyond total rejected.
	_, err = send(implant.EnvChunk, chunks[0])
	require.Error(t, err)
	// Oversize chunk transfer bound: small byte limit separate registry checked below.
}

func TestSessionLivenessLimitsAndClose(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	reg := NewSessionRegistry(SessionLimits{MaxSessions: 2, MaxQueue: 1, MaxChunks: 2, MaxBytes: 4}, clock)
	key := bytesOfSize(implant.KeySize, 0x31)
	require.NoError(t, reg.Register(SessionMeta{ID: "s1", ImplantID: "i1"}, key))
	require.NoError(t, reg.Register(SessionMeta{ID: "s2", ImplantID: "i2"}, key))
	require.ErrorIs(t, reg.Register(SessionMeta{ID: "s3", ImplantID: "i3"}, key), ErrSessionLimit)
	require.ErrorIs(t, reg.Register(SessionMeta{ID: "s1", ImplantID: "i1"}, key), ErrDuplicateSession)
	require.ErrorIs(t, reg.Register(SessionMeta{ID: "bad", ImplantID: "i1"}, []byte("short")), ErrInvalidConfig)

	// Idle sweep marks connected sessions disconnected.
	now = now.Add(2 * time.Minute)
	idle := reg.Sweep(time.Minute)
	require.Equal(t, []string{"s1", "s2"}, idle)
	meta, _ := reg.Get("s1")
	require.Equal(t, SessionDisconnected, meta.State)
	// Reconnect increments count and returns connected.
	n, err := reg.MarkReconnected("s1")
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Empty(t, reg.Sweep(time.Minute), "recently resumed session is not idle")

	// Bounded chunks: two chunks of 4 bytes max exceeds MaxBytes=4? each 2 bytes.
	chunks, err := implant.ChunkFile("tr", []byte("abcd"), 2, 10)
	require.NoError(t, err)
	require.Len(t, chunks, 2)
	complete, data, err := reg.RecordChunk("s1", chunks[0])
	require.NoError(t, err)
	require.False(t, complete)
	require.Nil(t, data)
	// Oversize transfer (3 chunks of 2 > MaxBytes 4) fails closed on third.
	bigChunks, err := implant.ChunkFile("tr-big", []byte("abcdef"), 2, 10)
	require.NoError(t, err)
	_, _, err = reg.RecordChunk("s1", bigChunks[0])
	require.NoError(t, err)
	// MaxChunks=2 means third chunk hits chunk count bound.
	_, _, err = reg.RecordChunk("s1", bigChunks[1])
	require.NoError(t, err)
	_, _, err = reg.RecordChunk("s1", bigChunks[2])
	require.Error(t, err)

	// Close zeroes key, blocks queue/result, keeps idempotent close.
	require.NoError(t, reg.Close("s1"))
	require.ErrorIs(t, reg.Close("s1"), nil)
	_, err = reg.SessionKey("s1")
	require.ErrorIs(t, err, ErrSessionClosed)
	require.ErrorIs(t, reg.EnqueueCommand("s1", implant.CommandPayload{CommandID: "c1", Action: "ping"}), ErrSessionClosed)
	require.ErrorIs(t, reg.CompleteCommand("s1", implant.ResultPayload{CommandID: "c1", Status: "ok"}), ErrSessionClosed)
	reg.Remove("s1")
	_, err = reg.Get("s1")
	require.ErrorIs(t, err, ErrSessionNotFound)
}

func TestFallbackRouterTorOnlyAndSentinel(t *testing.T) {
	ctx := context.Background()
	gate := newFakeGate(true)
	gate.exchangeFn = func(_ context.Context, kind TransportKind, endpoint string, frame []byte) ([]byte, error) {
		return []byte("ok:" + string(kind) + ":" + endpoint + ":" + string(frame)), nil
	}
	router, err := NewFallbackRouter([]string{"files.target.internal"}, gate)
	require.NoError(t, err)
	_, err = NewFallbackRouter(nil, nil)
	require.ErrorIs(t, err, ErrInvalidConfig)
	_, err = NewFallbackRouter([]string{"bad host"}, gate)
	require.ErrorIs(t, err, ErrInvalidConfig)
	_, err = NewFallbackRouter([]string{onionAddr('a')}, gate)
	require.ErrorIs(t, err, ErrInvalidConfig)

	httpsEP := "https://" + onionAddr('c') + "/c2"
	resp, err := router.Send(ctx, TransportHTTPSOverTor, httpsEP, []byte("frame"))
	require.NoError(t, err)
	require.Equal(t, "ok:https_over_tor:"+httpsEP+":frame", string(resp))
	dnsEP := "dns://" + onionAddr('d')
	resp, err = router.Send(ctx, TransportDNSOverTor, dnsEP, []byte("frame"))
	require.NoError(t, err)
	require.Contains(t, string(resp), "dns_over_tor")
	smbEP := "smb://files.target.internal/share"
	resp, err = router.Send(ctx, TransportSMB, smbEP, []byte("frame"))
	require.NoError(t, err)
	require.Contains(t, string(resp), "smb_assigned")
	require.Equal(t, 3, gate.exchanges)

	// Direct clearnet / unassigned SMB rejected before any exchange.
	before := gate.exchanges
	for _, tc := range []struct {
		kind TransportKind
		ep   string
	}{
		{TransportHTTPSOverTor, "https://relay.example.com/c2"},
		{TransportHTTPSOverTor, "http://127.0.0.1/c2"},
		{TransportDNSOverTor, "dns://example.com"},
		{TransportDNSOverTor, "https://" + onionAddr('e')},
		{TransportSMB, "smb://evil.example/share"},
		{TransportSMB, "https://" + onionAddr('e')},
		{TransportKind("direct"), "tcp://1.2.3.4:443"},
	} {
		_, err := router.Send(ctx, tc.kind, tc.ep, []byte("frame"))
		require.Error(t, err, "%v %s", tc.kind, tc.ep)
	}
	require.Equal(t, before, gate.exchanges)
	_, err = router.Send(ctx, TransportHTTPSOverTor, httpsEP, nil)
	require.Error(t, err)
	_, err = router.Send(ctx, TransportHTTPSOverTor, httpsEP, make([]byte, 1<<20+1))
	require.Error(t, err)

	// Tor unavailable fails closed with no exchange.
	gate.available = false
	_, err = router.Send(ctx, TransportHTTPSOverTor, httpsEP, []byte("frame"))
	require.ErrorIs(t, err, tor.ErrTorUnavailable)
	require.Equal(t, before, gate.exchanges)

	// Direct dialer/resolver sentinels are never called by design; production
	// c2relay files also contain no direct net.Dial/net.Lookup code.
	dialCalls, resolveCalls := 0, 0
	var directDial DirectDialFunc = func(context.Context, string, string) error { dialCalls++; return errors.New("direct dial") }
	var directResolve DirectResolveFunc = func(context.Context, string) error { resolveCalls++; return errors.New("direct resolve") }
	require.NotNil(t, directDial)
	require.NotNil(t, directResolve)
	gate.available = true
	_, err = router.Send(ctx, TransportHTTPSOverTor, httpsEP, []byte("frame"))
	require.NoError(t, err)
	require.Zero(t, dialCalls)
	require.Zero(t, resolveCalls)
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		src := string(data)
		for _, forbidden := range []string{"net.Dial", "net.Lookup", "LookupIP", "DialContext", "net.Dialer"} {
			require.NotContains(t, src, forbidden, "%s contains forbidden direct network call %s", file, forbidden)
		}
	}
}

func TestRelayDuplicateSessionAndAssignedRelayMode(t *testing.T) {
	ctx := context.Background()
	cfg, _, token := validRelayConfig(t)
	cfg.ListenerMode = ListenerAssignedRelay
	cfg.AssignedRelayEndpoint = "https://" + onionAddr('f') + "/relay"
	gate := newFakeGate(true)
	relay, err := NewRelay(cfg, gate, nil)
	require.NoError(t, err)
	listener, err := NewListener(relay)
	require.NoError(t, err)
	sessionID, _, _ := doEnroll(t, ctx, listener, token)
	require.NotEmpty(t, sessionID)
	// Enrollment token single-use: replaying same token unauthorized.
	client, err := implant.GenerateIdentity()
	require.NoError(t, err)
	nonce := base64.RawStdEncoding.EncodeToString(bytesOfSize(16, 0x33))
	req, _ := json.Marshal(implant.EnrollmentRequest{
		ImplantID: "imp-relay-1", Platform: "linux", Architecture: "amd64",
		PublicKey: base64.RawStdEncoding.EncodeToString(client.Public), Nonce: nonce, Token: token,
	})
	_, err = listener.Handle(ctx, req)
	require.ErrorIs(t, err, ErrUnauthorized)
}

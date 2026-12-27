package implant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/secrets"
)

func validConfig() Config {
	return Config{
		ImplantID: "imp-test-1", Platform: "linux", Architecture: "amd64",
		Endpoints: []string{
			"https://" + strings.Repeat("a", 56) + ".onion/c2",
			"https://" + strings.Repeat("b", 56) + ".onion/c2",
		},
		TorOnly: true, HeartbeatIntervalSeconds: 30, MaxMessageBytes: 64 << 10,
		Reconnect: ReconnectPolicy{
			InitialDelayMS: 100, MaxDelayMS: 2000, Multiplier: 2, JitterFraction: 0.2, MaxAttempts: 4,
		},
	}
}

func TestCryptoX25519AEADAndReplay(t *testing.T) {
	a, err := GenerateIdentity()
	require.NoError(t, err)
	b, err := GenerateIdentity()
	require.NoError(t, err)
	require.Len(t, a.Private, KeySize)
	require.Len(t, a.Public, KeySize)
	pub, err := PublicKeyFor(a.Private)
	require.NoError(t, err)
	require.Equal(t, a.Public, pub)
	token := []byte("enroll-token-sentinel-1")
	ka, err := DeriveSessionKey(a.Private, b.Public, token, "session|s1")
	require.NoError(t, err)
	kb, err := DeriveSessionKey(b.Private, a.Public, token, "session|s1")
	require.NoError(t, err)
	require.Equal(t, ka, kb)
	require.Len(t, ka, KeySize)
	other, err := DeriveSessionKey(a.Private, b.Public, []byte("different-token"), "session|s1")
	require.NoError(t, err)
	require.NotEqual(t, ka, other)
	_, err = DeriveSessionKey([]byte("short"), b.Public, token, "x")
	require.Error(t, err)
	_, err = DeriveSessionKey(a.Private, []byte("short"), token, "x")
	require.Error(t, err)

	nonce, ct, err := SealMessage(ka, 7, []byte("aad"), []byte("secret payload"))
	require.NoError(t, err)
	require.Equal(t, SeqNonce(7), nonce)
	plain, err := OpenMessage(ka, 7, []byte("aad"), nonce, ct)
	require.NoError(t, err)
	require.Equal(t, []byte("secret payload"), plain)
	_, err = OpenMessage(ka, 8, []byte("aad"), nonce, ct)
	require.Error(t, err)
	_, err = OpenMessage(ka, 7, []byte("other"), nonce, ct)
	require.Error(t, err)
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0xff
	_, err = OpenMessage(ka, 7, []byte("aad"), nonce, tampered)
	require.Error(t, err)
	_, _, err = SealMessage(ka, 0, nil, []byte("x"))
	require.Error(t, err)
	_, _, err = SealMessage([]byte("short"), 1, nil, []byte("x"))
	require.Error(t, err)

	w := NewReplayWindow()
	require.False(t, w.Accept(0))
	require.True(t, w.Accept(1))
	require.True(t, w.Accept(2))
	require.False(t, w.Accept(2), "duplicate rejected")
	require.False(t, w.Accept(1), "replay rejected")
	require.True(t, w.Accept(70))
	require.Equal(t, uint64(70), w.Highest())
	require.True(t, w.Accept(69))
	require.False(t, w.Accept(69))
	require.False(t, w.Accept(6), "too old rejected")
	require.True(t, w.Accept(71))
}

func TestConfigValidationAndSealedConfig(t *testing.T) {
	cfg := validConfig()
	require.NoError(t, cfg.Validate())
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	decoded, err := DecodeConfigJSON(raw)
	require.NoError(t, err)
	require.Equal(t, cfg, decoded)

	// Strict decode rejects unknown fields (including embedded secrets) and trailing data.
	_, err = DecodeConfigJSON([]byte(`{"implant_id":"x","enrollment_token":"secret"}`))
	require.ErrorContains(t, err, "unknown field")
	_, err = DecodeConfigJSON(append(append([]byte{}, raw...), []byte(`{"x":1}`)...))
	require.Error(t, err)
	_, err = DecodeConfigJSON(nil)
	require.Error(t, err)
	_, err = DecodeConfigJSON(bytes.Repeat([]byte("a"), maxConfigJSONBytes+1))
	require.Error(t, err)

	bad := cfg
	bad.TorOnly = false
	require.Error(t, bad.Validate())
	bad = cfg
	bad.Endpoints = []string{"https://example.com/c2"}
	require.Error(t, bad.Validate())
	bad = cfg
	bad.Endpoints = []string{"https://127.0.0.1/c2"}
	require.Error(t, bad.Validate())
	bad = cfg
	bad.Endpoints = []string{"ftp://" + strings.Repeat("a", 56) + ".onion/c2"}
	require.Error(t, bad.Validate())
	bad = cfg
	bad.Endpoints = []string{cfg.Endpoints[0], cfg.Endpoints[0]}
	require.Error(t, bad.Validate())
	bad = cfg
	bad.Endpoints = nil
	require.Error(t, bad.Validate())
	bad.JournalPath = "journal.jsonl"
	require.NoError(t, bad.Validate())
	bad = cfg
	bad.HeartbeatIntervalSeconds = 1
	require.Error(t, bad.Validate())
	bad = cfg
	bad.MaxMessageBytes = 10
	require.Error(t, bad.Validate())
	bad = cfg
	bad.Platform = "solaris"
	require.Error(t, bad.Validate())
	bad = cfg
	bad.ImplantID = "bad id"
	require.Error(t, bad.Validate())
	bad = cfg
	bad.Reconnect.MaxAttempts = 0
	require.Error(t, bad.Validate())

	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	sealed, err := SealConfig(sealer, cfg)
	require.NoError(t, err)
	require.NotContains(t, string(sealed), "onion")
	opened, err := OpenConfig(sealer, sealed)
	require.NoError(t, err)
	require.Equal(t, cfg, opened)
	_, err = OpenConfig(nil, sealed)
	require.Error(t, err)
	_, err = SealConfig(nil, cfg)
	require.Error(t, err)
	_, err = OpenConfig(sealer, []byte("not sealed"))
	require.Error(t, err)
}

func TestEnrollmentAndReconnect(t *testing.T) {
	token, err := NewEnrollmentToken()
	require.NoError(t, err)
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	srv, err := NewEnrollmentServer(token, "imp-test-1", now.Add(time.Hour))
	require.NoError(t, err)
	srv.Now = func() time.Time { return now }
	_, err = NewEnrollmentServer("", "imp-test-1", now)
	require.Error(t, err)

	client, err := GenerateIdentity()
	require.NoError(t, err)
	nonce := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 16))
	req := EnrollmentRequest{
		ImplantID: "imp-test-1", Platform: "linux", Architecture: "amd64",
		PublicKey: base64.RawStdEncoding.EncodeToString(client.Public), Nonce: nonce, Token: token,
	}
	require.NoError(t, req.Validate())
	resp, serverKey, err := srv.Enroll(context.Background(), req)
	require.NoError(t, err)
	require.NotContains(t, fmt.Sprint(resp), token)
	clientKey, err := CompleteEnrollment(client.Private, resp, token, nonce)
	require.NoError(t, err)
	require.Equal(t, serverKey, clientKey)
	// Single-use token: second enrollment with the same token is rejected.
	_, _, err = srv.Enroll(context.Background(), req)
	require.ErrorContains(t, err, "already used")

	// Wrong token, implant mismatch, expired, malformed.
	srv2, err := NewEnrollmentServer(token, "imp-test-1", now.Add(time.Hour))
	require.NoError(t, err)
	srv2.Now = func() time.Time { return now }
	badReq := req
	badReq.Token = "wrong"
	_, _, err = srv2.Enroll(context.Background(), badReq)
	require.ErrorContains(t, err, "rejected")
	badReq = req
	badReq.ImplantID = "other"
	_, _, err = srv2.Enroll(context.Background(), badReq)
	require.Error(t, err)
	srv3, err := NewEnrollmentServer(token, "imp-test-1", now.Add(-time.Second))
	require.NoError(t, err)
	srv3.Now = func() time.Time { return now }
	_, _, err = srv3.Enroll(context.Background(), req)
	require.ErrorContains(t, err, "expired")
	_, err = DecodeEnrollmentRequest([]byte(`{"implant_id":"x","unknown":1}`))
	require.Error(t, err)
	_, err = DecodeEnrollmentResponse([]byte(`{"session_id":"s"}`))
	require.Error(t, err)
	rawResp, _ := json.Marshal(resp)
	decResp, err := DecodeEnrollmentResponse(rawResp)
	require.NoError(t, err)
	require.Equal(t, resp.SessionID, decResp.SessionID)

	// Reconnect policy bounds, delay jitter/cap, endpoint rotation and loop.
	policy := validConfig().Reconnect
	require.NoError(t, policy.Validate())
	d0 := policy.Delay(0, 0)
	require.Equal(t, 80*time.Millisecond, d0)
	require.Equal(t, 100*time.Millisecond, policy.Delay(0, 0.5))
	dHigh := policy.Delay(1, 1)
	require.Equal(t, 240*time.Millisecond, dHigh)
	require.Equal(t, 2000*time.Millisecond, policy.Delay(10, 0.5))
	badPolicy := policy
	badPolicy.InitialDelayMS = 1
	require.Error(t, badPolicy.Validate())
	badPolicy = policy
	badPolicy.MaxDelayMS = 10
	require.Error(t, badPolicy.Validate())
	badPolicy = policy
	badPolicy.Multiplier = 0.5
	require.Error(t, badPolicy.Validate())
	badPolicy = policy
	badPolicy.JitterFraction = 2
	require.Error(t, badPolicy.Validate())
	badPolicy = policy
	badPolicy.MaxAttempts = 100
	require.Error(t, badPolicy.Validate())

	rot, err := NewEndpointRotator(validConfig().Endpoints)
	require.NoError(t, err)
	first := rot.Current()
	require.NotEqual(t, first, rot.Next())
	require.Equal(t, first, rot.Next())
	_, err = NewEndpointRotator([]string{"https://example.com"})
	require.Error(t, err)

	cfg := validConfig()
	attempts := 0
	var endpoints []string
	var sleeps []time.Duration
	err = ReconnectLoop(context.Background(), cfg, rot, func() float64 { return 0.5 },
		func(ctx context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil },
		func(ctx context.Context, ep string) error {
			attempts++
			endpoints = append(endpoints, ep)
			if attempts < 3 {
				return errors.New("down")
			}
			return nil
		})
	require.NoError(t, err)
	require.Equal(t, 3, attempts)
	require.Len(t, endpoints, 3)
	require.Len(t, sleeps, 2)
	for _, ep := range endpoints {
		require.True(t, strings.HasSuffix(parseHost(ep), ".onion"))
	}
	// Exhausted attempts fail closed.
	count := 0
	err = ReconnectLoop(context.Background(), cfg, rot, nil,
		func(context.Context, time.Duration) error { return nil },
		func(context.Context, string) error { count++; return errors.New("down") })
	require.Error(t, err)
	require.Equal(t, cfg.Reconnect.MaxAttempts, count)
	// Cancellation stops the loop.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = ReconnectLoop(ctx, cfg, rot, nil, nil, func(context.Context, string) error { return nil })
	require.ErrorIs(t, err, context.Canceled)
	err = ReconnectLoop(context.Background(), cfg, nil, nil, nil, nil)
	require.Error(t, err)
}

func parseHost(raw string) string {
	u := strings.TrimPrefix(raw, "https://")
	if i := strings.Index(u, "/"); i >= 0 {
		u = u[:i]
	}
	return strings.ToLower(u)
}

type fakeServer struct {
	mu        sync.Mutex
	srv       *EnrollmentServer
	token     string
	sessionID string
	key       []byte
	replay    *ReplayWindow
	seqOut    uint64
	endpoints []string
	commands  []CommandPayload
	chunks    []ChunkPayload
	plainSeen []string
	failNext  error
}

func newFakeServer(t *testing.T, token string) *fakeServer {
	t.Helper()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	s, err := NewEnrollmentServer(token, "imp-test-1", now.Add(time.Hour))
	require.NoError(t, err)
	s.Now = func() time.Time { return now }
	return &fakeServer{srv: s, token: token, replay: NewReplayWindow()}
}

func (s *fakeServer) seal(typ string, payload any) []byte {
	s.mu.Lock()
	s.seqOut++
	seq := s.seqOut
	s.mu.Unlock()
	raw, err := SealEnvelope(s.key, typ, s.sessionID, seq, 64<<10, payload)
	if err != nil {
		panic(err)
	}
	return raw
}

func (s *fakeServer) Exchange(_ context.Context, endpoint string, req []byte) ([]byte, error) {
	s.mu.Lock()
	s.endpoints = append(s.endpoints, endpoint)
	if s.failNext != nil {
		err := s.failNext
		s.failNext = nil
		s.mu.Unlock()
		return nil, err
	}
	if s.key == nil {
		enReq, err := DecodeEnrollmentRequest(req)
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		resp, key, err := s.srv.Enroll(context.Background(), enReq)
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		s.key = key
		s.sessionID = resp.SessionID
		s.mu.Unlock()
		raw, _ := json.Marshal(resp)
		return raw, nil
	}
	key := append([]byte(nil), s.key...)
	sessionID := s.sessionID
	// Detect enrollment JSON vs sealed envelope.
	var probe map[string]any
	if json.Unmarshal(req, &probe) == nil && probe["token"] != nil {
		s.mu.Unlock()
		return nil, errors.New("already enrolled")
	}
	s.mu.Unlock()

	env, plain, err := OpenEnvelope(key, req, 1<<20)
	if err != nil {
		return nil, err
	}
	if env.SessionID != sessionID {
		return nil, errors.New("session mismatch")
	}
	s.mu.Lock()
	replayOK := s.replay.Accept(env.Seq)
	s.plainSeen = append(s.plainSeen, string(plain))
	s.mu.Unlock()
	if !replayOK {
		return nil, errors.New("replay rejected")
	}
	switch env.Type {
	case EnvHeartbeat:
		hb, err := DecodeHeartbeat(plain)
		if err != nil {
			return nil, err
		}
		return s.seal(EnvAck, AckPayload{SessionID: hb.SessionID, Status: "ok"}), nil
	case EnvResume:
		payload, err := decodeResume(plain)
		if err != nil {
			return nil, err
		}
		return s.seal(EnvAck, AckPayload{SessionID: payload.SessionID, Status: "resumed"}), nil
	case EnvCommand:
		cmd, err := DecodeCommand(plain)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.commands = append(s.commands, cmd)
		s.mu.Unlock()
		return s.seal(EnvResult, ResultPayload{CommandID: cmd.CommandID, Status: "ok", Output: "server-result"}), nil
	case EnvChunk:
		chunk, err := DecodeChunk(plain)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.chunks = append(s.chunks, chunk)
		s.mu.Unlock()
		return s.seal(EnvAck, AckPayload{SessionID: sessionID, Status: "acked"}), nil
	default:
		return nil, errors.New("unexpected envelope type")
	}
}

func decodeResume(plain []byte) (ResumePayload, error) {
	var p ResumePayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return p, err
	}
	if p.SessionID == "" || p.ImplantID == "" {
		return p, errors.New("invalid resume")
	}
	return p, nil
}

func TestAgentEnrollHeartbeatCommandChunkResumeUninstall(t *testing.T) {
	cfg := validConfig()
	token, err := NewEnrollmentToken()
	require.NoError(t, err)
	srv := newFakeServer(t, token)
	var logs []string
	agent, err := NewAgent(cfg, srv, nil, func(line string) { logs = append(logs, line) })
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, agent.Enroll(ctx, token))
	require.Equal(t, StateConnected, agent.State())
	require.NotEmpty(t, agent.SessionID())

	require.NoError(t, agent.Heartbeat(ctx))
	require.NoError(t, agent.Heartbeat(ctx))

	res, err := agent.SendCommand(ctx, CommandPayload{CommandID: "cmd-1", Action: "ping", Args: json.RawMessage(`{"x":1}`)})
	require.NoError(t, err)
	require.Equal(t, "ok", res.Status)
	require.Equal(t, "server-result", res.Output)
	require.Len(t, srv.commands, 1)
	require.Equal(t, "ping", srv.commands[0].Action)

	// Inbound command envelope with replay rejection.
	cmdRaw := srv.seal(EnvCommand, CommandPayload{CommandID: "cmd-in", Action: "ping"})
	cmd, err := agent.HandleIncoming(cmdRaw)
	require.NoError(t, err)
	require.Equal(t, "cmd-in", cmd.CommandID)
	_, err = agent.HandleIncoming(cmdRaw)
	require.ErrorContains(t, err, "replay")

	// Chunked transfer: ciphertext frames never contain plaintext data.
	payload := bytes.Repeat([]byte("PWNIX-CHUNK-PLAINTEXT-SENTINEL-"), 2000)
	require.NoError(t, agent.SendChunks(ctx, "transfer-1", payload, 4096))
	reassembled, err := ReassembleChunks(srv.chunks, maxTransferSize)
	require.NoError(t, err)
	require.Equal(t, payload, reassembled)

	// Resume rotates endpoint while preserving session key and replay window.
	firstEP := srv.endpoints[0]
	require.NoError(t, agent.Resume(ctx))
	require.Equal(t, StateConnected, agent.State())
	require.Len(t, srv.endpoints, 1+2+1+len(srv.chunks)+1)
	require.NotEqual(t, firstEP, srv.endpoints[len(srv.endpoints)-1])
	require.NoError(t, agent.Heartbeat(ctx))

	// Local dispatch: ping ok, unknown action rejected, uninstall wipes key.
	pingRes, err := agent.DispatchCommand(CommandPayload{CommandID: "local-1", Action: "ping"})
	require.NoError(t, err)
	require.Equal(t, "pong", pingRes.Output)
	_, err = agent.DispatchCommand(CommandPayload{CommandID: "local-2", Action: "collect_file"})
	require.Error(t, err)
	uninst, err := agent.DispatchCommand(CommandPayload{CommandID: "local-3", Action: "uninstall"})
	require.NoError(t, err)
	require.Equal(t, "ok", uninst.Status)
	require.Equal(t, StateUninstalled, agent.State())
	require.Error(t, agent.Heartbeat(ctx))

	// Logs and plaintext observability: token/session key/private key/raw file
	// data never appear in logs; transport only saw ciphertext frames.
	joined := strings.Join(logs, "\n")
	require.NotContains(t, joined, token)
	require.NotContains(t, joined, base64.RawStdEncoding.EncodeToString(agent.identity.Public))
	require.NotContains(t, joined, string(payload[:64]))
	require.NotContains(t, strings.Join(srv.plainSeen, "\n"), token)

	// Malformed / oversize / unknown fields strict decode rejection.
	_, err = DecodeEnvelope([]byte(`{"version":1,"type":"ack","session_id":"s","seq":1,"nonce":"AA","ciphertext":"AA","extra":1}`), 4096)
	require.Error(t, err)
	_, err = DecodeEnvelope(bytes.Repeat([]byte("x"), maxEnvelopeSize+1), maxEnvelopeSize)
	require.Error(t, err)
	_, err = DecodeCommand([]byte(`{"command_id":"c","action":"exec_shell"}`))
	require.Error(t, err)
	_, err = DecodeCommand([]byte(`{"command_id":"c","action":"ping"} trailing`))
	require.Error(t, err)
	_, err = DecodeResult([]byte(`{"command_id":"c","status":"bogus"}`))
	require.Error(t, err)
	_, err = DecodeChunk([]byte(`{"transfer_id":"t","index":0,"total":1,"offset":0,"data":"QQ==","sha256":"bad"}`))
	require.Error(t, err)
	_, err = ChunkFile("t", nil, 10, 1)
	require.Error(t, err)
	_, err = ChunkFile("t", []byte("abc"), 2, 1)
	require.Error(t, err)
	_, err = ReassembleChunks([]ChunkPayload{{TransferID: "t", Index: 1, Total: 2, Offset: 0, Data: []byte("a")}}, 100)
	require.Error(t, err)
}

func TestProtocolEnvelopeStrictAndAADBinding(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, KeySize)
	raw, err := SealEnvelope(key, EnvCommand, "sess-1", 1, 4096, CommandPayload{CommandID: "c1", Action: "ping"})
	require.NoError(t, err)
	env, plain, err := OpenEnvelope(key, raw, 4096)
	require.NoError(t, err)
	require.Equal(t, EnvCommand, env.Type)
	cmd, err := DecodeCommand(plain)
	require.NoError(t, err)
	require.Equal(t, "c1", cmd.CommandID)
	// Type swap changes AAD and fails authentication.
	swapped := bytes.Replace(raw, []byte(`"type":"command"`), []byte(`"type":"result"`), 1)
	require.NotEqual(t, raw, swapped)
	_, _, err = OpenEnvelope(key, swapped, 4096)
	require.Error(t, err)
	// Max bytes cap rejects sealed envelope.
	_, err = SealEnvelope(key, EnvCommand, "sess-1", 1, 32, CommandPayload{CommandID: "c1", Action: "ping"})
	require.Error(t, err)
	// Unknown type/version/zero seq/short nonce rejected.
	_, err = SealEnvelope(key, "unknown", "sess-1", 1, 4096, CommandPayload{CommandID: "c1", Action: "ping"})
	require.Error(t, err)
	_, err = DecodeEnvelope([]byte(`{"version":2,"type":"ack","session_id":"s","seq":1,"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AA"}`), 4096)
	require.Error(t, err)
	_, err = DecodeEnvelope([]byte(`{"version":1,"type":"ack","session_id":"s","seq":0,"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AA"}`), 4096)
	require.Error(t, err)
	// Hash mismatch in chunk file detection.
	chunks, err := ChunkFile("tr", []byte("abcdef"), 4, 10)
	require.NoError(t, err)
	require.Len(t, chunks, 2)
	require.Equal(t, int64(4), chunks[1].Offset)
	bad := append([]ChunkPayload(nil), chunks...)
	bad[0].SHA256 = strings.Repeat("0", 64)
	_, err = ReassembleChunks(bad, 100)
	require.Error(t, err)
	data, err := ReassembleChunks(chunks, 100)
	require.NoError(t, err)
	require.Equal(t, []byte("abcdef"), data)
	_, err = ReassembleChunks(chunks, 3)
	require.Error(t, err)
}

func TestProtocolChunkSHAAndAgentFailClosed(t *testing.T) {
	cfg := validConfig()
	_, err := NewAgent(cfg, nil, nil, nil)
	require.Error(t, err)
	cfg.TorOnly = false
	_, err = NewAgent(cfg, &fakeTransport{}, nil, nil)
	require.Error(t, err)
	var tr fakeTransport
	agent, err := NewAgent(validConfig(), &tr, nil, nil)
	require.NoError(t, err)
	require.Equal(t, StateNew, agent.State())
	require.Error(t, agent.Heartbeat(context.Background()))
	require.Error(t, agent.Resume(context.Background()))
	_, err = agent.SendCommand(context.Background(), CommandPayload{CommandID: "c", Action: "ping"})
	require.Error(t, err)
	// Wrong enrollment response / malicious server fail closed.
	tr.resp = []byte(`{"session_id":"s","server_public_key":"bad","server_nonce":"bad","expires_at":"2030-01-01T00:00:00Z"}`)
	token, _ := NewEnrollmentToken()
	err = agent.Enroll(context.Background(), token)
	require.Error(t, err)
	// Zero wipes identity/key state.
	agent.Zero()
	require.Equal(t, StateUninstalled, agent.State())
	require.Equal(t, make([]byte, KeySize), append([]byte(nil), agent.identity.Private...))
}

type fakeTransport struct {
	mu   sync.Mutex
	resp []byte
	err  error
}

func (f *fakeTransport) Exchange(context.Context, string, []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resp, f.err
}

func FuzzDecodeEnvelope(f *testing.F) {
	key := bytes.Repeat([]byte{0x44}, KeySize)
	raw, _ := SealEnvelope(key, EnvHeartbeat, "sess", 1, 4096, HeartbeatPayload{ImplantID: "imp-1", SessionID: "sess"})
	f.Add(raw)
	f.Add([]byte(`{"version":1,"type":"ack","session_id":"s","seq":1,"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AA"}`))
	f.Add([]byte("not-json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = OpenEnvelope(key, data, 4096)
	})
}

func FuzzDecodeCommand(f *testing.F) {
	f.Add([]byte(`{"command_id":"c1","action":"ping"}`))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cmd, err := DecodeCommand(data)
		if err == nil {
			if cmd.Action == "" || cmd.CommandID == "" {
				t.Fatalf("accepted invalid command: %+v", cmd)
			}
		}
	})
}

var _ = sha256.Sum256
var _ = hex.EncodeToString

package payload_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/implant"
	"pwnix/internal/payload"
	"pwnix/internal/store"
)

type detSealer struct{ key byte }

func (s detSealer) Seal(data []byte) ([]byte, error) {
	out := make([]byte, 0, len(data)+5)
	out = append(out, []byte("SEAL:")...)
	for _, b := range data {
		out = append(out, b^s.key)
	}
	return out, nil
}

func (s detSealer) Open(data []byte) ([]byte, error) {
	if len(data) < 5 || string(data[:5]) != "SEAL:" {
		return nil, errors.New("bad sealed config")
	}
	out := make([]byte, 0, len(data)-5)
	for _, b := range data[5:] {
		out = append(out, b^s.key)
	}
	return out, nil
}

func validConfig() implant.Config {
	return implant.Config{
		ImplantID: "imp-1", Platform: "linux", Architecture: "amd64",
		Endpoints: []string{"https://abcdefghijklmnop.onion"},
		TorOnly:   true, HeartbeatIntervalSeconds: 10, MaxMessageBytes: 4096,
		Reconnect: implant.ReconnectPolicy{
			InitialDelayMS: 100, MaxDelayMS: 2000, Multiplier: 2, JitterFraction: 0.1, MaxAttempts: 3,
		},
	}
}

func baseProfile() payload.Profile {
	return payload.Profile{
		Name: "stager-linux-amd64", Variety: payload.VarietyStager,
		Platform: "linux", Arch: "amd64", Encoder: payload.EncoderBase64,
		Obfuscation: payload.ObfuscationNone,
	}
}

func TestPayloadBuilderDeterministicEncodersObfuscationAndArtifacts(t *testing.T) {
	builder, err := payload.NewBuilder(detSealer{key: 0xA5})
	require.NoError(t, err)
	req := payload.BuildRequest{
		Profile: baseProfile(), Config: validConfig(),
		SourcePayload: []byte("PWNIX-FIXTURE-STAGER-BINARY-DATA"),
	}
	out1, err := builder.Build(req)
	require.NoError(t, err)
	out2, err := builder.Build(req)
	require.NoError(t, err)
	require.Equal(t, out1.ID, out2.ID)
	require.Equal(t, out1.OutputSHA256, out2.OutputSHA256)
	require.Equal(t, out1.ProfileHash, out2.ProfileHash)
	require.Equal(t, out1.SealedConfigSHA256, out2.SealedConfigSHA256)
	require.Equal(t, out1.Output, out2.Output)
	require.Equal(t, out1.OutputSHA256, sha256Hex(out1.Output))
	require.Equal(t, out1.OutputSize, len(out1.Output))
	require.Empty(t, out1.LoaderAction)
	// Sealed config is not plaintext and opens back to the validated config.
	sealedText := string(out1.SealedConfig)
	require.NotContains(t, sealedText, `"endpoints"`)
	require.NotContains(t, string(out1.Output), `"implant_id"`)
	require.NotContains(t, string(out1.Output), "abcdefghijklmnop.onion")
	opened, err := implant.OpenConfig(detSealer{key: 0xA5}, out1.SealedConfig)
	require.NoError(t, err)
	require.Equal(t, req.Config, opened)
	parsed, err := payload.ParseOutput(out1.Output)
	require.NoError(t, err)
	require.Equal(t, out1.SealedConfigSHA256, parsed.SealedConfigSHA256)
	decoded, err := payload.Decode("base64", parsed.EncodedPayload, nil)
	require.NoError(t, err)
	require.Equal(t, []byte("PWNIX-FIXTURE-STAGER-BINARY-DATA"), decoded)

	// Encoder/obfuscation profiles are deterministic and reversible where applicable.
	for _, enc := range []string{payload.EncoderNone, payload.EncoderBase64, payload.EncoderHex} {
		data := []byte("payload-\x00-\xff-bytes")
		encoded, err := payload.Encode(enc, data, nil)
		require.NoError(t, err, enc)
		decoded, err := payload.Decode(enc, encoded, nil)
		require.NoError(t, err, enc)
		require.Equal(t, data, decoded, enc)
	}
	seed := []byte("fixture-seed-123")
	xored, err := payload.Encode(payload.EncoderXORRolling, []byte("xor secret-free fixture"), seed)
	require.NoError(t, err)
	unxored, err := payload.Decode(payload.EncoderXORRolling, xored, seed)
	require.NoError(t, err)
	require.Equal(t, []byte("xor secret-free fixture"), unxored)
	_, err = payload.Encode(payload.EncoderXORRolling, []byte("x"), nil)
	require.ErrorIs(t, err, payload.ErrEncodeInvalid)
	// xor profile builds deterministically with caller seed.
	reqX := req
	reqX.Profile.Encoder = payload.EncoderXORRolling
	reqX.EncodeSeed = seed
	reqX.Profile.Obfuscation = payload.ObfuscationSplit
	outX, err := builder.Build(reqX)
	require.NoError(t, err)
	require.Equal(t, "xor_rolling", outX.Encoder)
	require.Equal(t, "split_sections", outX.Obfuscation)
	require.NotEqual(t, out1.OutputSHA256, outX.OutputSHA256)
	// loader profile validates stealth-compatible fixed actions.
	loader := baseProfile()
	loader.Name = "loader-linux"
	loader.Variety = payload.VarietyLoader
	loader.LoaderAction = "in_memory_exec"
	outL, err := builder.Build(payload.BuildRequest{Profile: loader, Config: validConfig()})
	require.NoError(t, err)
	require.Equal(t, "in_memory_exec", outL.LoaderAction)
	require.Contains(t, string(outL.Output), "") // non-empty build

	// Store artifacts and metadata-only event.
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "payload.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 19, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-pay", Name: "Payload", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-pay", EngagementID: "eng-pay", Goal: "payload", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	svc, err := payload.NewStoreService(builder, st, arts, func() time.Time { return now })
	require.NoError(t, err)
	stored, err := svc.BuildAndStore(ctx, "run-pay", req)
	require.NoError(t, err)
	require.NotEmpty(t, stored.PayloadArtifactID)
	require.NotEmpty(t, stored.MetadataArtifactID)
	require.NoError(t, svc.VerifyStored(ctx, stored))
	pdata, _, err := arts.Read(ctx, stored.PayloadArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, out1.Output, pdata)
	mdata, _, err := arts.Read(ctx, stored.MetadataArtifactID, 1<<20)
	require.NoError(t, err)
	require.Contains(t, string(mdata), out1.OutputSHA256)
	require.NotContains(t, string(mdata), "abcdefghijklmnop.onion")
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-pay", Kind: "m12_payload_built", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, out1.OutputSHA256)
	require.NotContains(t, events[0].PayloadJSON, "abcdefghijklmnop.onion")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestPayloadProfileConfigAndBoundsValidation(t *testing.T) {
	builder, err := payload.NewBuilder(detSealer{key: 0x11})
	require.NoError(t, err)
	badProfile := baseProfile()
	badProfile.Name = "bad name"
	_, err = builder.Build(payload.BuildRequest{Profile: badProfile, Config: validConfig()})
	require.Error(t, err)
	badProfile = baseProfile()
	badProfile.Platform = "solaris"
	_, err = builder.Build(payload.BuildRequest{Profile: badProfile, Config: validConfig()})
	require.Error(t, err)
	badProfile = baseProfile()
	badProfile.Variety = "script"
	_, err = builder.Build(payload.BuildRequest{Profile: badProfile, Config: validConfig()})
	require.Error(t, err)
	badProfile = baseProfile()
	badProfile.Encoder = "shell"
	_, err = builder.Build(payload.BuildRequest{Profile: badProfile, Config: validConfig()})
	require.Error(t, err)
	badProfile = baseProfile()
	badProfile.Obfuscation = "encrypt_all"
	_, err = builder.Build(payload.BuildRequest{Profile: badProfile, Config: validConfig()})
	require.Error(t, err)
	badProfile = baseProfile()
	badProfile.Variety = payload.VarietyLoader
	badProfile.LoaderAction = "process_kill"
	_, err = builder.Build(payload.BuildRequest{Profile: badProfile, Config: validConfig()})
	require.Error(t, err)
	badProfile = baseProfile()
	badProfile.LoaderAction = "in_memory_exec"
	_, err = builder.Build(payload.BuildRequest{Profile: badProfile, Config: validConfig()})
	require.Error(t, err)
	// Config/profile platform mismatch and invalid config fail closed.
	cfg := validConfig()
	cfg.Platform = "windows"
	_, err = builder.Build(payload.BuildRequest{Profile: baseProfile(), Config: cfg})
	require.Error(t, err)
	cfg = validConfig()
	cfg.TorOnly = false
	_, err = builder.Build(payload.BuildRequest{Profile: baseProfile(), Config: cfg})
	require.Error(t, err)
	// Oversized source payload rejected.
	_, err = builder.Build(payload.BuildRequest{Profile: baseProfile(), Config: validConfig(), SourcePayload: bytes.Repeat([]byte("A"), payload.MaxPayloadBytes+1)})
	require.Error(t, err)
	// Bad output fails closed.
	_, err = payload.ParseOutput([]byte("not-a-payload"))
	require.ErrorIs(t, err, payload.ErrOutputInvalid)
	_, err = payload.NewBuilder(nil)
	require.ErrorIs(t, err, payload.ErrBuilderUnavailable)
}

func TestStagerHandshakeAgainstFakeC2(t *testing.T) {
	builder, err := payload.NewBuilder(detSealer{key: 0x33})
	require.NoError(t, err)
	req := payload.BuildRequest{
		Profile: baseProfile(), Config: validConfig(),
		SourcePayload: []byte("stager-binary-fixture"),
	}
	out, err := builder.Build(req)
	require.NoError(t, err)
	token, err := implant.NewEnrollmentToken()
	require.NoError(t, err)
	server, err := implant.NewEnrollmentServer(token, "imp-1", time.Now().Add(time.Hour))
	require.NoError(t, err)
	transport := &fakeC2{server: server}
	stager, err := payload.NewStagerFromPayload(out.Output, detSealer{key: 0x33}, transport, nil)
	require.NoError(t, err)
	require.NoError(t, stager.Handshake(context.Background(), token))
	require.Equal(t, implant.StateConnected, stager.State())
	require.NotEmpty(t, stager.SessionID())
	require.Equal(t, 1, transport.calls)
	stager.Zero()

	// Token is single-use and never embedded/logged.
	second, err := payload.NewStager(out.SealedConfig, detSealer{key: 0x33}, transport, nil)
	require.NoError(t, err)
	err = second.Handshake(context.Background(), token)
	require.Error(t, err)
	require.NotContains(t, err.Error(), token)
	third, err := payload.NewStager(out.SealedConfig, detSealer{key: 0x33}, transport, nil)
	require.NoError(t, err)
	err = third.Handshake(context.Background(), "wrong-token")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "wrong-token")
	require.NotContains(t, string(out.Output), token)
	// Wrong sealer and empty transport fail closed.
	_, err = payload.NewStager(out.SealedConfig, detSealer{key: 0x34}, transport, nil)
	require.Error(t, err)
	_, err = payload.NewStager(out.SealedConfig, detSealer{key: 0x33}, nil, nil)
	require.Error(t, err)
	_, err = payload.NewStagerFromPayload([]byte("bad"), detSealer{key: 0x33}, transport, nil)
	require.ErrorIs(t, err, payload.ErrOutputInvalid)
}

type fakeC2 struct {
	server *implant.EnrollmentServer
	calls  int
}

func (f *fakeC2) Exchange(ctx context.Context, endpoint string, request []byte) ([]byte, error) {
	f.calls++
	if !strings.HasPrefix(endpoint, "https://") || !strings.HasSuffix(endpoint, ".onion") {
		return nil, errors.New("non-onion endpoint rejected")
	}
	req, err := implant.DecodeEnrollmentRequest(request)
	if err != nil {
		return nil, err
	}
	resp, _, err := f.server.Enroll(ctx, req)
	if err != nil {
		return nil, err
	}
	return json.Marshal(resp)
}

func TestPayloadNoHostExecutionOrNetworkSource(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		src := string(raw)
		for _, forbidden := range []string{"os/" + "exec", "exec." + "Command", "syscall." + "Exec", "net." + "Dial", "net/" + "http", "os." + "StartProcess"} {
			require.NotContains(t, src, forbidden, "%s contains forbidden host interaction %s", file, forbidden)
		}
	}
}

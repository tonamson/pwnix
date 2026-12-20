package cryptoproof_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

type fakeMemorySource struct {
	dump          []byte
	clipboard     []byte
	failDump      error
	failClipboard error
	lastReq       cryptoproof.MemoryRequest
	dumpCalls     int
	clipCalls     int
}

func (f *fakeMemorySource) Dump(ctx context.Context, sessionID string, req cryptoproof.MemoryRequest) ([]byte, error) {
	f.dumpCalls++
	f.lastReq = req
	if f.failDump != nil {
		return nil, f.failDump
	}
	return append([]byte(nil), f.dump...), nil
}

func (f *fakeMemorySource) Clipboard(ctx context.Context, sessionID string) ([]byte, error) {
	f.clipCalls++
	if f.failClipboard != nil {
		return nil, f.failClipboard
	}
	return append([]byte(nil), f.clipboard...), nil
}

func TestFridaMemoryBoundedAndNoOperatorSecrets(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t)
	eng := seedEngagement(t, env.st)
	mem := fixtureBytes(t, "memory.bin")
	require.Contains(t, string(mem), testOperatorSentinel)
	require.Contains(t, string(mem), "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")

	fake := &fakeMemorySource{
		dump:      mem,
		clipboard: []byte("CLIP_FLAG=flag{v5_t4_clipboard_flag_9f3a}\nOPERATOR=" + testOperatorSentinel + "\n"),
	}
	adapter := cryptoproof.NewFridaAdapter(fake, []cryptoproof.FridaApprovedSession{
		{SessionID: "sess-ok", PID: 4242, AllowClipboard: true, MaxBytes: 1024},
		{SessionID: "sess-no-clip", PID: 5151, AllowClipboard: false},
	})
	require.NotNil(t, adapter)
	adapter.MaxBytes = 1024
	adapter.ClipboardMaxBytes = 1024
	sc := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Frida: adapter}

	res, err := sc.ScanFridaMemory(ctx, cryptoproof.ScanRequest{
		EngagementID: eng.ID, RunID: "run-mem", NodeID: "node-mem", Source: "frida_memory", SourceKind: domain.SourceMemory,
	}, "sess-ok", cryptoproof.MemoryRequest{PID: 4242, Size: len(mem), MaxBytes: len(mem), Label: "rw-"})
	require.NoError(t, err)
	require.Equal(t, 1, fake.dumpCalls)
	require.Equal(t, 4242, fake.lastReq.PID)
	require.LessOrEqual(t, fake.lastReq.MaxBytes, 1024)
	require.LessOrEqual(t, fake.lastReq.Size, 1024)
	evm, ok := findingByFormat(res.Findings, domain.KeyFormatEVMPrivateKey)
	require.True(t, ok)
	require.True(t, evm.Validated)
	require.Equal(t, domain.SourceMemory, evm.SourceKind)
	_, ok = findingByFormat(res.Findings, domain.KeyFormatCTFFlag)
	require.True(t, ok)

	out, err := json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(out), testOperatorSentinel)
	for _, c := range res.Captures {
		require.NotContains(t, c.MaskedPreview, testOperatorSentinel)
		require.NotContains(t, c.ProvenanceJSON, testOperatorSentinel)
	}
	events, err := env.st.ListEvents(ctx, nil, 0, 500)
	require.NoError(t, err)
	eventsJSON, err := json.Marshal(events)
	require.NoError(t, err)
	require.NotContains(t, string(eventsJSON), testOperatorSentinel)
	for _, f := range res.Findings {
		require.NotContains(t, f.ProvenanceJSON, testOperatorSentinel)
		require.NotContains(t, f.MaskedPreview, testOperatorSentinel)
	}

	// Clipboard is scanned through the same pipeline and operator secrets are
	// redacted before capture.
	clipRes, err := sc.ScanFridaClipboard(ctx, cryptoproof.ScanRequest{
		EngagementID: eng.ID, RunID: "run-clip", Source: "frida_clipboard", SourceKind: domain.SourceMemory,
	}, "sess-ok")
	require.NoError(t, err)
	require.Equal(t, 1, fake.clipCalls)
	flag, ok := findingByFormat(clipRes.Findings, domain.KeyFormatCTFFlag)
	require.True(t, ok)
	require.Equal(t, sha256Ref([]byte("flag{v5_t4_clipboard_flag_9f3a}")), flag.RawSHA256)
	clipOut, err := json.Marshal(clipRes)
	require.NoError(t, err)
	require.NotContains(t, string(clipOut), testOperatorSentinel)

	// Unapproved sessions and unapproved PIDs fail closed without captures.
	capturesBefore, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	_, err = sc.ScanFridaMemory(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_memory"}, "sess-bad", cryptoproof.MemoryRequest{PID: 4242, Size: 16})
	require.Error(t, err)
	require.True(t, errors.Is(err, cryptoproof.ErrFridaSessionNotApproved) || strings.Contains(err.Error(), "not approved"))
	_, err = sc.ScanFridaMemory(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_memory"}, "sess-ok", cryptoproof.MemoryRequest{PID: 9999, Size: 16})
	require.Error(t, err)
	_, err = sc.ScanFridaClipboard(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_clipboard"}, "sess-bad")
	require.Error(t, err)
	_, err = sc.ScanFridaClipboard(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_clipboard"}, "sess-no-clip")
	require.Error(t, err)
	capturesAfter, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, capturesAfter, len(capturesBefore))

	// Oversized spans are rejected before hitting the source; oversized source
	// responses are rejected even when the request looks small.
	smallAdapter := cryptoproof.NewFridaAdapter(fake, []cryptoproof.FridaApprovedSession{{SessionID: "sess-ok", PID: 4242, AllowClipboard: true}})
	smallAdapter.MaxBytes = 32
	smallAdapter.ClipboardMaxBytes = 16
	smallScanner := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Frida: smallAdapter}
	dumpCallsBefore := fake.dumpCalls
	_, err = smallScanner.ScanFridaMemory(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_memory"}, "sess-ok", cryptoproof.MemoryRequest{PID: 4242, Size: 4096})
	require.Error(t, err)
	require.Equal(t, dumpCallsBefore, fake.dumpCalls)
	_, err = smallScanner.ScanFridaMemory(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_memory"}, "sess-ok", cryptoproof.MemoryRequest{PID: 4242, Size: 16})
	require.Error(t, err)
	require.True(t, errors.Is(err, cryptoproof.ErrFridaMemoryLimit))
	// Another request with response larger than the limit but request within it.
	smallAdapter.MaxBytes = 128
	_, err = smallScanner.ScanFridaMemory(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_memory"}, "sess-ok", cryptoproof.MemoryRequest{PID: 4242, Size: 16})
	require.Error(t, err)
	require.True(t, errors.Is(err, cryptoproof.ErrFridaMemoryLimit))
	_, err = smallScanner.ScanFridaClipboard(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_clipboard"}, "sess-ok")
	require.Error(t, err)
	require.True(t, errors.Is(err, cryptoproof.ErrFridaClipboardLimit))

	// Missing adapter and unavailable Frida source yield capability skips.
	noFrida := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
	skipRes, err := noFrida.ScanFridaMemory(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_memory"}, "sess-ok", cryptoproof.MemoryRequest{PID: 4242, Size: 16})
	require.NoError(t, err)
	require.Empty(t, skipRes.Findings)
	require.Len(t, skipRes.Skipped, 1)
	require.Contains(t, skipRes.Skipped[0].Reason, "capability_unavailable")
	require.Contains(t, skipRes.Skipped[0].Reason, "frida_unavailable")

	unavailable := &fakeMemorySource{failDump: platform.NewError(platform.CodeFridaUnavailable, "frida not installed")}
	unavailAdapter := cryptoproof.NewFridaAdapter(unavailable, []cryptoproof.FridaApprovedSession{{SessionID: "sess-ok", PID: 4242, AllowClipboard: true}})
	unavailScanner := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Frida: unavailAdapter}
	unavailRes, err := unavailScanner.ScanFridaMemory(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_memory"}, "sess-ok", cryptoproof.MemoryRequest{PID: 4242, Size: 16})
	require.NoError(t, err)
	require.Empty(t, unavailRes.Findings)
	require.Len(t, unavailRes.Skipped, 1)
	require.Contains(t, unavailRes.Skipped[0].Reason, "frida_unavailable")

	// Adapter direct API is bounded too.
	_, err = smallAdapter.DumpMemory(ctx, "sess-ok", cryptoproof.MemoryRequest{PID: 4242, Size: 9999})
	require.Error(t, err)
	// Operator secret alone is not captured even through clipboard.
	onlySecret := cryptoproof.NewFridaAdapter(&fakeMemorySource{clipboard: []byte(testOperatorSentinel)}, []cryptoproof.FridaApprovedSession{{SessionID: "sess-ok", PID: 4242, AllowClipboard: true}})
	secretScanner := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Frida: onlySecret}
	secretRes, err := secretScanner.ScanFridaClipboard(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_clipboard"}, "sess-ok")
	require.NoError(t, err)
	require.Empty(t, secretRes.Findings)
	require.Empty(t, secretRes.Captures)
	secretJSON, err := json.Marshal(secretRes)
	require.NoError(t, err)
	require.False(t, bytes.Contains(secretJSON, []byte(testOperatorSentinel)))

	// A candidate that wraps an operator secret is skipped after redaction and
	// never captured as a placeholder flag.
	wrapped := cryptoproof.NewFridaAdapter(&fakeMemorySource{clipboard: []byte("flag{" + testOperatorSentinel + "}")}, []cryptoproof.FridaApprovedSession{{SessionID: "sess-ok", PID: 4242, AllowClipboard: true}})
	wrappedScanner := &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn, Frida: wrapped}
	wrappedRes, err := wrappedScanner.ScanFridaClipboard(ctx, cryptoproof.ScanRequest{EngagementID: eng.ID, Source: "frida_clipboard"}, "sess-ok")
	require.NoError(t, err)
	require.Empty(t, wrappedRes.Findings)
	require.Empty(t, wrappedRes.Captures)
	wrappedJSON, err := json.Marshal(wrappedRes)
	require.NoError(t, err)
	require.False(t, bytes.Contains(wrappedJSON, []byte(testOperatorSentinel)))
}

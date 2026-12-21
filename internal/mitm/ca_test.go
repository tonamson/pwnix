package mitm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func makeTestCA(t *testing.T, engagementID string, notBefore, notAfter time.Time, isCA bool, keyUsage x509.KeyUsage) CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Pwnix test CA " + engagementID},
		NotBefore:             notBefore.UTC(),
		NotAfter:              notAfter.UTC(),
		KeyUsage:              keyUsage,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	sum := sha256.Sum256(der)
	return CA{
		Ref:               "ca_" + hex.EncodeToString(sum[:8]),
		EngagementID:      engagementID,
		FingerprintSHA256: "sha256:" + hex.EncodeToString(sum[:]),
		CertificatePEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKeyPEM:     pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		CreatedAt:         notBefore.UTC(),
	}
}

func TestMITMCAValidationFailClosed(t *testing.T) {
	now := mitmFixedNow
	validStore := NewMemoryCAStore()
	validStore.Now = func() time.Time { return now }
	valid, err := validStore.Ensure(context.Background(), "eng-1")
	require.NoError(t, err)
	require.NoError(t, ValidateCA(valid, "eng-1", now))

	otherStore := NewMemoryCAStore()
	otherStore.Now = func() time.Time { return now }
	other, err := otherStore.Ensure(context.Background(), "eng-1")
	require.NoError(t, err)

	expired := makeTestCA(t, "eng-1", now.Add(-2*time.Hour), now.Add(-time.Minute), true, x509.KeyUsageCertSign)
	notYetValid := makeTestCA(t, "eng-1", now.Add(time.Hour), now.Add(2*time.Hour), true, x509.KeyUsageCertSign)
	notCA := makeTestCA(t, "eng-1", now.Add(-time.Hour), now.Add(time.Hour), false, x509.KeyUsageDigitalSignature)
	noCertSign := makeTestCA(t, "eng-1", now.Add(-time.Hour), now.Add(time.Hour), true, x509.KeyUsageDigitalSignature)

	cases := []struct {
		name string
		mut  func(*CA)
		want string
	}{
		{"missing engagement", func(c *CA) { c.EngagementID = "" }, "engagement"},
		{"wrong engagement", func(c *CA) { c.EngagementID = "eng-2" }, "engagement"},
		{"engagement whitespace mismatch", func(c *CA) { c.EngagementID = " eng-1 " }, "engagement"},
		{"empty cert/key", func(c *CA) { c.CertificatePEM = nil; c.PrivateKeyPEM = nil }, "required"},
		{"malformed cert", func(c *CA) { c.CertificatePEM = []byte("not pem") }, "certificate"},
		{"malformed key", func(c *CA) { c.PrivateKeyPEM = []byte("not pem") }, "private key"},
		{"fingerprint mismatch", func(c *CA) { c.FingerprintSHA256 = "sha256:" + strings.Repeat("0", 64) }, "fingerprint"},
		{"ref mismatch", func(c *CA) { c.Ref = "ca_deadbeefdeadbeef" }, "reference"},
		{"key mismatch", func(c *CA) { c.PrivateKeyPEM = append([]byte(nil), other.PrivateKeyPEM...) }, "match"},
		{"extra cert block", func(c *CA) {
			c.CertificatePEM = append(append([]byte(nil), c.CertificatePEM...), []byte("trailing")...)
		}, "certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca := cloneCA(valid)
			tc.mut(&ca)
			err := ValidateCA(ca, "eng-1", now)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
	require.Error(t, ValidateCA(valid, "eng-1", now.Add(25*time.Hour)), "expired CA must fail")
	for _, tc := range []struct {
		name string
		ca   CA
	}{
		{"expired", expired},
		{"not yet valid", notYetValid},
		{"not a CA", notCA},
		{"missing cert sign usage", noCertSign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, ValidateCA(tc.ca, "eng-1", now))
		})
	}
}

type invalidCAStore struct {
	ca         CA
	err        error
	destroyed  int64
	ensureCall int64
}

func (s *invalidCAStore) Ensure(context.Context, string) (CA, error) {
	atomic.AddInt64(&s.ensureCall, 1)
	if s.err != nil {
		return CA{}, s.err
	}
	return cloneCA(s.ca), nil
}

func (s *invalidCAStore) Destroy(context.Context, string) error {
	atomic.AddInt64(&s.destroyed, 1)
	return nil
}

func TestMITMProxyStartFailsClosedBeforeRuntimeWithoutValidCA(t *testing.T) {
	ctx := context.Background()
	now := mitmFixedNow
	_, goodStore := func() (*fakeMITMRuntime, *MemoryCAStore) {
		rt := &fakeMITMRuntime{}
		certs := NewMemoryCAStore()
		certs.Now = func() time.Time { return now }
		return rt, certs
	}()
	goodCA, err := goodStore.Ensure(ctx, "eng-1")
	require.NoError(t, err)
	expiredCA := makeTestCA(t, "eng-1", now.Add(-2*time.Hour), now.Add(-time.Minute), true, x509.KeyUsageCertSign)
	badFingerprint := cloneCA(goodCA)
	badFingerprint.FingerprintSHA256 = "sha256:" + strings.Repeat("f", 64)
	badKey := cloneCA(goodCA)
	badKey.PrivateKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("garbage")})

	cases := []struct {
		name string
		ca   CA
		err  error
	}{
		{"zero CA", CA{}, nil},
		{"ensure failure", CA{}, errors.New("cannot generate CA")},
		{"expired CA", expiredCA, nil},
		{"fingerprint mismatch", badFingerprint, nil},
		{"malformed key", badKey, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, rt, _ := newRunnableProxy(t)
			store := &invalidCAStore{ca: tc.ca, err: tc.err}
			p.CAs = store
			approvals := &fakeConsumingApprovalSource{fakeApprovalSource: fakeApprovals()}
			expectedHash, herr := MITMInvocationHash(Session{
				ID: "mitm-ca-fail", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm",
			})
			require.NoError(t, herr)
			approvals.approvals["apr-mitm"].InvocationHash = expectedHash
			p.Approvals = approvals
			sess, err := p.Start(ctx, Session{
				ID: "mitm-ca-fail", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm",
			})
			require.Error(t, err)
			require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err), err)
			require.Empty(t, sess.ID)
			require.Empty(t, rt.startSpecs(), "runtime must never start without a valid CA")
			require.False(t, p.HasSession("mitm-ca-fail"))
			require.Zero(t, approvals.consumed, "approval must not be consumed when CA validation fails")
			require.GreaterOrEqual(t, atomic.LoadInt64(&store.destroyed), int64(1), "invalid CA must be destroyed")
		})
	}
}

func TestMITMCAFileStorePermissionsAndFailClosed(t *testing.T) {
	ctx := context.Background()
	now := mitmFixedNow
	dir := filepath.Join(t.TempDir(), "ca-private")
	store := NewFileCAStore(dir)
	store.Now = func() time.Time { return now }
	ca, err := store.Ensure(ctx, "eng-1")
	require.NoError(t, err)
	require.NoError(t, ValidateCA(ca, "eng-1", now))

	info, err := os.Lstat(dir)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	base := caFileBase("eng-1")
	keyPath := filepath.Join(dir, base+".key.pem")
	certPath := filepath.Join(dir, base+".cert.pem")
	keyInfo, err := os.Lstat(keyPath)
	require.NoError(t, err)
	require.True(t, keyInfo.Mode().IsRegular())
	require.Equal(t, os.FileMode(0o600), keyInfo.Mode().Perm())
	certInfo, err := os.Lstat(certPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), certInfo.Mode().Perm())
	keyBytes, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	require.Equal(t, string(ca.PrivateKeyPEM), string(keyBytes))

	// Reload is idempotent and returns the same CA.
	again, err := store.Ensure(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, ca.FingerprintSHA256, again.FingerprintSHA256)
	require.Equal(t, ca.Ref, again.Ref)

	// Unsafe directory permissions fail closed.
	require.NoError(t, os.Chmod(dir, 0o755))
	_, err = store.Ensure(ctx, "eng-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "permissions")
	require.NoError(t, os.Chmod(dir, 0o700))
	_, err = store.Ensure(ctx, "eng-1")
	require.NoError(t, err)

	// Unsafe key permissions fail closed and remove invalid material.
	require.NoError(t, os.Chmod(keyPath, 0o644))
	_, err = store.Ensure(ctx, "eng-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "private key")
	_, keyErr := os.Lstat(keyPath)
	require.True(t, errors.Is(keyErr, os.ErrNotExist))
	_, certErr := os.Lstat(certPath)
	require.True(t, errors.Is(certErr, os.ErrNotExist))
	// The next Ensure generates fresh material rather than reusing unsafe files.
	ca, err = store.Ensure(ctx, "eng-1")
	require.NoError(t, err)
	require.NoError(t, ValidateCA(ca, "eng-1", now))

	// Symlink directory is rejected.
	symlinkDir := filepath.Join(t.TempDir(), "ca-link")
	require.NoError(t, os.Symlink(dir, symlinkDir))
	linkStore := NewFileCAStore(symlinkDir)
	linkStore.Now = func() time.Time { return now }
	_, err = linkStore.Ensure(ctx, "eng-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "symlink")

	// Incomplete material fails closed and removes the leftover file.
	require.NoError(t, os.Remove(certPath))
	_, err = store.Ensure(ctx, "eng-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "incomplete")
	_, incompleteKeyErr := os.Lstat(keyPath)
	require.True(t, errors.Is(incompleteKeyErr, os.ErrNotExist))
	_, incompleteCertErr := os.Lstat(certPath)
	require.True(t, errors.Is(incompleteCertErr, os.ErrNotExist))

	// Windows permission-bit check is an honest no-op; symlink/regular checks
	// still apply. On non-Windows unsafe modes are rejected.
	require.NoError(t, enforceCAPerm("windows", "mitm CA directory", 0o755, 0o700))
	require.NoError(t, checkCACertPerm("windows", "mitm CA certificate", 0o644))
	require.Error(t, enforceCAPerm("linux", "mitm CA directory", 0o755, 0o700))
	require.Error(t, checkCACertPerm("linux", "mitm CA certificate", 0o644))

	// Proxy start with an unsafe CA store directory fails closed before runtime.
	require.NoError(t, os.Chmod(dir, 0o755))
	p, rt, _ := newRunnableProxy(t)
	p.CAs = NewFileCAStore(dir)
	_, err = p.Start(ctx, Session{EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm"})
	require.Error(t, err)
	require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err))
	require.Empty(t, rt.startSpecs())
	require.NoError(t, os.Chmod(dir, 0o700))

	// Destroy removes key/cert files.
	dir2 := filepath.Join(t.TempDir(), "ca-destroy")
	store2 := NewFileCAStore(dir2)
	store2.Now = func() time.Time { return now }
	_, err = store2.Ensure(ctx, "eng-1")
	require.NoError(t, err)
	require.NoError(t, store2.Destroy(ctx, "eng-1"))
	base2 := caFileBase("eng-1")
	_, err = os.Lstat(filepath.Join(dir2, base2+".key.pem"))
	require.True(t, errors.Is(err, os.ErrNotExist))
	_, err = os.Lstat(filepath.Join(dir2, base2+".cert.pem"))
	require.True(t, errors.Is(err, os.ErrNotExist))
}

func TestMITMCATrustLocalHTTPTestServer(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	store := NewMemoryCAStore()
	store.Now = func() time.Time { return now }
	ca, err := store.Ensure(ctx, "eng-trust")
	require.NoError(t, err)
	require.NoError(t, ValidateCA(ca, "eng-trust", now))

	certBlock, _ := pem.Decode(ca.CertificatePEM)
	require.NotNil(t, certBlock)
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err)
	keyBlock, _ := pem.Decode(ca.PrivateKeyPEM)
	require.NotNil(t, keyBlock)
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	leafCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
	)
	require.NoError(t, err)

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "trusted-local-ok")
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{leafCert}}
	ts.StartTLS()
	defer ts.Close()

	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(ca.CertificatePEM))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := client.Get(ts.URL + "/proof")
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "trusted-local-ok", string(body))

	// An unrelated CA does not trust the generated CA chain.
	otherStore := NewMemoryCAStore()
	otherStore.Now = func() time.Time { return now }
	otherCA, err := otherStore.Ensure(ctx, "eng-other")
	require.NoError(t, err)
	wrongPool := x509.NewCertPool()
	require.True(t, wrongPool.AppendCertsFromPEM(otherCA.CertificatePEM))
	wrongClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: wrongPool}}}
	_, err = wrongClient.Get(ts.URL + "/proof")
	require.Error(t, err)
}

func TestMITMConcurrentCAEnsureAndTrafficCaptureRace(t *testing.T) {
	ctx := context.Background()
	now := mitmFixedNow
	store := NewMemoryCAStore()
	store.Now = func() time.Time { return now }

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	refs := make(chan string, 32)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			eng := fmt.Sprintf("eng-concurrent-%d", idx%4)
			ca, err := store.Ensure(ctx, eng)
			if err != nil {
				errs <- err
				return
			}
			if err := ValidateCA(ca, eng, now); err != nil {
				errs <- err
				return
			}
			refs <- ca.Ref
		}(i)
	}
	wg.Wait()
	close(errs)
	close(refs)
	for err := range errs {
		require.NoError(t, err)
	}
	for ref := range refs {
		require.True(t, strings.HasPrefix(ref, "ca_"))
	}

	// Concurrent scoped capture handoff + report sanitization on the shared
	// evidence store/exemptor (deterministic concurrency; also safe under -race).
	env := newMITMEvidenceEnv(t)
	scope := mustMatcher(t, mitmTestRules())
	base := env.base
	exempt := env.exempt
	var wg2 sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg2.Add(1)
		go func(idx int) {
			defer wg2.Done()
			c := Capture{
				EngagementID: "eng-1",
				HTTP: []HTTPRecord{{
					Method: "GET",
					URL:    "https://app.example/api/me",
					ReqHeaders: map[string][]string{
						"Authorization": {fmt.Sprintf("Bearer target-concurrent-token-%d-abcdef", idx)},
					},
				}},
			}
			ids, err := (EvidenceHandoff{
				Store: env.st,
				Scope: scope,
				Binding: EvidenceBinding{
					EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-mitm", CaptureSource: "mitm_capture",
				},
			}).CaptureTargetProofs(ctx, &c)
			if err != nil {
				errCh <- err
				return
			}
			if len(ids) != 1 {
				errCh <- fmt.Errorf("expected 1 evidence id, got %d", len(ids))
				return
			}
			if err := exempt.AddScoped("eng-1", ids[0], []byte(fmt.Sprintf("Bearer target-concurrent-token-%d-abcdef", idx))); err != nil {
				errCh <- err
				return
			}
			clean, err := SanitizeForReport(c, base, exempt)
			if err != nil {
				errCh <- err
				return
			}
			cleanJSON, _ := jsonMarshal(clean)
			if strings.Contains(string(cleanJSON), fmt.Sprintf("target-concurrent-token-%d", idx)) {
				errCh <- errors.New("credential header leaked into sanitized report")
			}
		}(i)
	}
	wg2.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
	rows, err := env.records.ListTargetEvidence(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, 8)
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

func writeTestCAFiles(t *testing.T, dir, engagementID string, certPEM, keyPEM []byte) (string, string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o700))
	base := caFileBase(engagementID)
	certPath := filepath.Join(dir, base+".cert.pem")
	keyPath := filepath.Join(dir, base+".key.pem")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.Chmod(certPath, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	require.NoError(t, os.Chmod(keyPath, 0o600))
	return certPath, keyPath
}

func TestMITMCAFileStoreRejectsSymlinkNonRegularCertPermAndExpired(t *testing.T) {
	ctx := context.Background()
	now := mitmFixedNow

	t.Run("symlink key file rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		store := NewFileCAStore(dir)
		store.Now = func() time.Time { return now }
		ca, err := store.Ensure(ctx, "eng-1")
		require.NoError(t, err)
		base := caFileBase("eng-1")
		keyPath := filepath.Join(dir, base+".key.pem")
		certPath := filepath.Join(dir, base+".cert.pem")
		extKey := filepath.Join(t.TempDir(), "external.key")
		require.NoError(t, os.WriteFile(extKey, ca.PrivateKeyPEM, 0o600))
		require.NoError(t, os.Remove(keyPath))
		require.NoError(t, os.Symlink(extKey, keyPath))
		_, err = store.Ensure(ctx, "eng-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "symlink")
		// Ensure unlinks the symlink itself and removes the invalid material
		// without following or deleting the attacker-controlled target.
		require.FileExists(t, extKey)
		targetBytes, readErr := os.ReadFile(extKey)
		require.NoError(t, readErr)
		require.Equal(t, ca.PrivateKeyPEM, targetBytes)
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
	})

	t.Run("symlink certificate file removed without following target", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		store := NewFileCAStore(dir)
		store.Now = func() time.Time { return now }
		ca, err := store.Ensure(ctx, "eng-1")
		require.NoError(t, err)
		base := caFileBase("eng-1")
		certPath := filepath.Join(dir, base+".cert.pem")
		keyPath := filepath.Join(dir, base+".key.pem")
		extKey := filepath.Join(t.TempDir(), "external.cert")
		require.NoError(t, os.WriteFile(extKey, ca.CertificatePEM, 0o600))
		require.NoError(t, os.Remove(certPath))
		require.NoError(t, os.Symlink(extKey, certPath))
		_, err = store.Ensure(ctx, "eng-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "symlink")
		require.FileExists(t, extKey)
		targetBytes, readErr := os.ReadFile(extKey)
		require.NoError(t, readErr)
		require.Equal(t, ca.CertificatePEM, targetBytes)
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
	})

	t.Run("non-regular key path rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		store := NewFileCAStore(dir)
		store.Now = func() time.Time { return now }
		_, err := store.Ensure(ctx, "eng-1")
		require.NoError(t, err)
		base := caFileBase("eng-1")
		keyPath := filepath.Join(dir, base+".key.pem")
		certPath := filepath.Join(dir, base+".cert.pem")
		require.NoError(t, os.Remove(keyPath))
		require.NoError(t, os.Mkdir(keyPath, 0o700))
		_, err = store.Ensure(ctx, "eng-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "regular file")
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
	})

	t.Run("unsafe certificate permissions rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		store := NewFileCAStore(dir)
		store.Now = func() time.Time { return now }
		_, err := store.Ensure(ctx, "eng-1")
		require.NoError(t, err)
		base := caFileBase("eng-1")
		certPath := filepath.Join(dir, base+".cert.pem")
		keyPath := filepath.Join(dir, base+".key.pem")
		require.NoError(t, os.Chmod(certPath, 0o644))
		_, err = store.Ensure(ctx, "eng-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "permissions")
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
		// Regenerating fresh material after fail-closed removal succeeds.
		ca, err := store.Ensure(ctx, "eng-1")
		require.NoError(t, err)
		require.NoError(t, ValidateCA(ca, "eng-1", now))
	})

	t.Run("expired on-disk CA removed fail-closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		expired := makeTestCA(t, "eng-1", now.Add(-2*time.Hour), now.Add(-time.Minute), true, x509.KeyUsageCertSign)
		certPath, keyPath := writeTestCAFiles(t, dir, "eng-1", expired.CertificatePEM, expired.PrivateKeyPEM)
		store := NewFileCAStore(dir)
		store.Now = func() time.Time { return now }
		_, err := store.Ensure(ctx, "eng-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "expired")
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
	})

	t.Run("mismatched cert/key removed fail-closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		ca1 := makeTestCA(t, "eng-1", now.Add(-time.Hour), now.Add(time.Hour), true, x509.KeyUsageCertSign)
		ca2 := makeTestCA(t, "eng-1", now.Add(-time.Hour), now.Add(time.Hour), true, x509.KeyUsageCertSign)
		certPath, keyPath := writeTestCAFiles(t, dir, "eng-1", ca1.CertificatePEM, ca2.PrivateKeyPEM)
		store := NewFileCAStore(dir)
		store.Now = func() time.Time { return now }
		_, err := store.Ensure(ctx, "eng-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "match")
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
	})

	t.Run("proxy start expires on-disk CA and leaves no material/approval/runtime", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		expired := makeTestCA(t, "eng-1", now.Add(-2*time.Hour), now.Add(-time.Minute), true, x509.KeyUsageCertSign)
		certPath, keyPath := writeTestCAFiles(t, dir, "eng-1", expired.CertificatePEM, expired.PrivateKeyPEM)
		p, rt, _ := newRunnableProxy(t)
		p.CAs = NewFileCAStore(dir)
		p.CAs.(*FileCAStore).Now = func() time.Time { return now }
		approvals := &fakeConsumingApprovalSource{fakeApprovalSource: fakeApprovals()}
		expectedHash, herr := MITMInvocationHash(Session{
			ID: "mitm-expired-ca", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm",
		})
		require.NoError(t, herr)
		approvals.approvals["apr-mitm"].InvocationHash = expectedHash
		p.Approvals = approvals
		sess, err := p.Start(ctx, Session{
			ID: "mitm-expired-ca", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err), err)
		require.Empty(t, sess.ID)
		require.Empty(t, rt.startSpecs())
		require.Zero(t, approvals.consumed)
		require.False(t, p.HasSession("mitm-expired-ca"))
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
	})

	t.Run("proxy start mismatched on-disk CA removed fail-closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ca")
		ca1 := makeTestCA(t, "eng-1", now.Add(-time.Hour), now.Add(time.Hour), true, x509.KeyUsageCertSign)
		ca2 := makeTestCA(t, "eng-1", now.Add(-time.Hour), now.Add(time.Hour), true, x509.KeyUsageCertSign)
		certPath, keyPath := writeTestCAFiles(t, dir, "eng-1", ca1.CertificatePEM, ca2.PrivateKeyPEM)
		p, rt, _ := newRunnableProxy(t)
		fs := NewFileCAStore(dir)
		fs.Now = func() time.Time { return now }
		p.CAs = fs
		approvals := &fakeConsumingApprovalSource{fakeApprovalSource: fakeApprovals()}
		expectedHash, herr := MITMInvocationHash(Session{
			ID: "mitm-mismatch-ca", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm",
		})
		require.NoError(t, herr)
		approvals.approvals["apr-mitm"].InvocationHash = expectedHash
		p.Approvals = approvals
		_, err := p.Start(ctx, Session{
			ID: "mitm-mismatch-ca", EngagementID: "eng-1", TargetURL: "https://app.example/a", ApprovalID: "apr-mitm",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeMITMProxyUnavailable, platform.Code(err), err)
		require.Empty(t, rt.startSpecs())
		require.Zero(t, approvals.consumed)
		_, certErr := os.Lstat(certPath)
		require.True(t, errors.Is(certErr, os.ErrNotExist))
		_, keyErr := os.Lstat(keyPath)
		require.True(t, errors.Is(keyErr, os.ErrNotExist))
	})
}

func TestMITMCAFileStoreConcurrentEnsure(t *testing.T) {
	ctx := context.Background()
	now := mitmFixedNow
	dir := filepath.Join(t.TempDir(), "ca-concurrent")
	store := NewFileCAStore(dir)
	store.Now = func() time.Time { return now }
	const workers = 12
	type result struct {
		eng string
		ref string
		err error
	}
	results := make(chan result, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			eng := fmt.Sprintf("eng-file-concurrent-%d", idx%3)
			ca, err := store.Ensure(ctx, eng)
			if err != nil {
				results <- result{eng: eng, err: err}
				return
			}
			if verr := ValidateCA(ca, eng, now); verr != nil {
				results <- result{eng: eng, err: verr}
				return
			}
			results <- result{eng: eng, ref: ca.Ref}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	refs := map[string]string{}
	for res := range results {
		require.NoError(t, res.err)
		if existing, ok := refs[res.eng]; ok {
			require.Equal(t, existing, res.ref, "same engagement must share persisted CA")
		} else {
			refs[res.eng] = res.ref
		}
	}
	require.Len(t, refs, 3)
	info, err := os.Lstat(dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	base0 := caFileBase("eng-file-concurrent-0")
	keyInfo, err := os.Lstat(filepath.Join(dir, base0+".key.pem"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), keyInfo.Mode().Perm())
}

func TestMITMTrafficPayloadPairFromHTTPRecord(t *testing.T) {
	rec := HTTPRecord{
		Method:      "POST",
		URL:         "https://app.example/api/redeem",
		Status:      200,
		ReqHeaders:  map[string][]string{"Authorization": {"Bearer target-token"}},
		RespHeaders: map[string][]string{"Content-Type": {"application/json"}},
		ReqBody:     `{"receipt":"target"}`,
		RespBody:    `{"ok":true}`,
	}
	req, resp, err := TrafficPayloadPair(rec)
	require.NoError(t, err)
	reqBytes, err := req.Bytes()
	require.NoError(t, err)
	respBytes, err := resp.Bytes()
	require.NoError(t, err)
	require.Contains(t, string(reqBytes), "target-token")
	require.Contains(t, string(reqBytes), "receipt")
	require.Contains(t, string(reqBytes), "target")
	require.Contains(t, string(respBytes), "ok")
	require.Contains(t, string(respBytes), `"status":200`)
	// Mutating the source record after conversion does not mutate the payload.
	rec.ReqHeaders["Authorization"][0] = "mutated"
	require.Equal(t, []string{"Bearer target-token"}, req.Headers["Authorization"])
	_, _, err = TrafficPayloadPair(HTTPRecord{URL: "https://app.example/x"})
	require.Error(t, err)
}

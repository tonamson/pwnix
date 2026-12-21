package mitm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	caDirectoryPerm os.FileMode = 0o700
	caKeyFilePerm   os.FileMode = 0o600
	caCertFilePerm  os.FileMode = 0o600
)

func generateEngagementCA(engagementID string, now time.Time) (CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CA{}, fmt.Errorf("generate CA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return CA{}, fmt.Errorf("generate CA serial: %w", err)
	}
	now = now.UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Pwnix MITM CA " + engagementID,
			Organization: []string{"Pwnix Lab"},
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return CA{}, fmt.Errorf("create CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return CA{}, fmt.Errorf("marshal CA key: %w", err)
	}
	fingerprint, ref, err := caFingerprintRefFromDER(der)
	if err != nil {
		return CA{}, err
	}
	return CA{
		Ref:               ref,
		EngagementID:      engagementID,
		FingerprintSHA256: fingerprint,
		CertificatePEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKeyPEM:     pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		CreatedAt:         now,
	}, nil
}

func caFingerprintRefFromDER(der []byte) (string, string, error) {
	if len(der) == 0 {
		return "", "", errors.New("mitm CA certificate is empty")
	}
	sum := sha256.Sum256(der)
	fingerprint := "sha256:" + hex.EncodeToString(sum[:])
	ref := "ca_" + hex.EncodeToString(sum[:8])
	return fingerprint, ref, nil
}

func decodeSinglePEMBlock(raw []byte, wantType string) (*pem.Block, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != wantType || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("mitm CA %s PEM is invalid", strings.ToLower(wantType))
	}
	return block, nil
}

// ValidateCA fail-closed validates per-engagement CA material before any MITM
// proxy session may start or capture traffic: PEM parses as a single
// certificate/private key block, the certificate is a currently valid
// self-signed CA allowed to sign certificates, the fingerprint/ref match the
// certificate DER hash and the private key matches the certificate public key.
// Errors never include key material.
func ValidateCA(ca CA, engagementID string, now time.Time) error {
	if err := validateCAEngagementID(engagementID); err != nil {
		return err
	}
	if ca.EngagementID != engagementID {
		return errors.New("mitm CA engagement does not match the session")
	}
	if len(ca.CertificatePEM) == 0 || len(ca.PrivateKeyPEM) == 0 {
		return errors.New("mitm CA certificate and private key are required")
	}
	certBlock, err := decodeSinglePEMBlock(ca.CertificatePEM, "CERTIFICATE")
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return errors.New("mitm CA certificate is invalid")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return errors.New("mitm CA certificate is not a CA")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("mitm CA certificate is not allowed to sign certificates")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return errors.New("mitm CA certificate is not a valid self-signed trust anchor")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return errors.New("mitm CA certificate is expired or not yet valid")
	}
	fingerprint, ref, err := caFingerprintRefFromDER(cert.Raw)
	if err != nil {
		return err
	}
	if strings.TrimSpace(ca.FingerprintSHA256) == "" || ca.FingerprintSHA256 != fingerprint {
		return errors.New("mitm CA fingerprint does not match the certificate")
	}
	if strings.TrimSpace(ca.Ref) == "" || ca.Ref != ref {
		return errors.New("mitm CA reference does not match the fingerprint")
	}
	keyBlock, keyRest := pem.Decode(ca.PrivateKeyPEM)
	if keyBlock == nil || len(bytes.TrimSpace(keyRest)) != 0 {
		return errors.New("mitm CA private key PEM is invalid")
	}
	switch keyBlock.Type {
	case "EC PRIVATE KEY", "PRIVATE KEY", "RSA PRIVATE KEY":
	default:
		return errors.New("mitm CA private key PEM type is unsupported")
	}
	if _, err := tls.X509KeyPair(ca.CertificatePEM, ca.PrivateKeyPEM); err != nil {
		return errors.New("mitm CA certificate and private key do not match")
	}
	return nil
}

func caPEMFromFiles(engagementID string, certPEM, keyPEM []byte, now time.Time) (CA, error) {
	certBlock, err := decodeSinglePEMBlock(certPEM, "CERTIFICATE")
	if err != nil {
		return CA{}, err
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return CA{}, errors.New("mitm CA certificate is invalid")
	}
	fingerprint, ref, err := caFingerprintRefFromDER(cert.Raw)
	if err != nil {
		return CA{}, err
	}
	ca := CA{
		Ref:               ref,
		EngagementID:      engagementID,
		FingerprintSHA256: fingerprint,
		CertificatePEM:    append([]byte(nil), certPEM...),
		PrivateKeyPEM:     append([]byte(nil), keyPEM...),
		CreatedAt:         now.UTC(),
	}
	if err := ValidateCA(ca, engagementID, now); err != nil {
		return CA{}, err
	}
	return ca, nil
}

// FileCAStore persists per-engagement CA material as private files: the
// store directory must be 0700 and the private-key file 0600 (cert file is
// also private under the 0700 directory). Existing unsafe permissions,
// symlinks or non-regular files are rejected fail-closed instead of silently
// repaired. On Windows Go's os.FileMode permission bits are not enforced by
// NTFS ACLs, so the permission-bit equality check is an explicit documented
// no-op there (regular-file/symlink checks still apply).
type FileCAStore struct {
	Dir string
	Now func() time.Time
	mu  sync.Mutex
}

func NewFileCAStore(dir string) *FileCAStore {
	return &FileCAStore{Dir: dir}
}

func (s *FileCAStore) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func caFileBase(engagementID string) string {
	sum := sha256.Sum256([]byte(engagementID))
	return "ca_" + hex.EncodeToString(sum[:16])
}

func enforceCAPerm(goos, label string, got, want os.FileMode) error {
	if goos == "windows" {
		// Go's permission bits are a portable approximation; Windows access is
		// governed by NTFS ACLs and this bit-equality check is not enforced.
		return nil
	}
	if got != want {
		return fmt.Errorf("%s permissions %04o are unsafe; require %04o", label, got, want)
	}
	return nil
}

func checkCACertPerm(goos, label string, perm os.FileMode) error {
	if goos == "windows" {
		return nil
	}
	if perm&0o077 != 0 || perm&0o400 == 0 {
		return fmt.Errorf("%s permissions %04o are unsafe; require owner-only access", label, perm)
	}
	return nil
}

func ensureCAPrivateDir(dir, goos string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, caDirectoryPerm); err != nil {
			return fmt.Errorf("create CA directory: %w", err)
		}
		if err := os.Chmod(dir, caDirectoryPerm); err != nil {
			return fmt.Errorf("set CA directory permissions: %w", err)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("inspect CA directory: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("inspect CA directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("mitm CA directory must not be a symlink")
	}
	if !info.IsDir() {
		return errors.New("mitm CA path is not a directory")
	}
	if err := enforceCAPerm(goos, "mitm CA directory", info.Mode().Perm(), caDirectoryPerm); err != nil {
		return err
	}
	return nil
}

func checkCARegularFile(path, label, goos string, wantPerm os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("mitm CA %s must not be a symlink", label)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("mitm CA %s must be a regular file", label)
	}
	if wantPerm > 0 {
		return enforceCAPerm(goos, "mitm CA "+label, info.Mode().Perm(), wantPerm)
	}
	return checkCACertPerm(goos, "mitm CA "+label, info.Mode().Perm())
}

func pathExistsLstat(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func writeCAFilePrivate(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// removeCAStoreEntries unlinks the exact store-local paths without following
// a final symlink (os.Remove unlinks the symlink itself) and never recurses.
func removeCAStoreEntries(paths ...string) error {
	var errs []error
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove invalid CA material %s: %w", filepath.Base(path), err))
		}
	}
	return errors.Join(errs...)
}

func failClosedCA(err error, paths ...string) error {
	if cleanupErr := removeCAStoreEntries(paths...); cleanupErr != nil {
		return errors.Join(err, cleanupErr)
	}
	return err
}

func (s *FileCAStore) Ensure(ctx context.Context, engagementID string) (CA, error) {
	if s == nil {
		return CA{}, errors.New("CA store is nil")
	}
	if err := validateCAEngagementID(engagementID); err != nil {
		return CA{}, err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return CA{}, err
		}
	}
	if strings.TrimSpace(s.Dir) == "" || s.Dir != strings.TrimSpace(s.Dir) {
		return CA{}, errors.New("file CA store directory is required")
	}
	dir, err := filepath.Abs(s.Dir)
	if err != nil {
		return CA{}, fmt.Errorf("resolve CA directory: %w", err)
	}
	goos := runtime.GOOS
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ensureCAPrivateDir(dir, goos); err != nil {
		return CA{}, err
	}
	base := caFileBase(engagementID)
	certPath := filepath.Join(dir, base+".cert.pem")
	keyPath := filepath.Join(dir, base+".key.pem")
	certExists, err := pathExistsLstat(certPath)
	if err != nil {
		return CA{}, fmt.Errorf("inspect CA certificate file: %w", err)
	}
	keyExists, err := pathExistsLstat(keyPath)
	if err != nil {
		return CA{}, fmt.Errorf("inspect CA key file: %w", err)
	}
	if certExists != keyExists {
		return CA{}, failClosedCA(errors.New("mitm CA material is incomplete"), certPath, keyPath)
	}
	if certExists {
		if err := checkCARegularFile(certPath, "certificate", goos, 0); err != nil {
			return CA{}, failClosedCA(err, certPath, keyPath)
		}
		if err := checkCARegularFile(keyPath, "private key", goos, caKeyFilePerm); err != nil {
			return CA{}, failClosedCA(err, certPath, keyPath)
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return CA{}, failClosedCA(fmt.Errorf("read CA certificate: %w", err), certPath, keyPath)
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return CA{}, failClosedCA(fmt.Errorf("read CA private key: %w", err), certPath, keyPath)
		}
		ca, err := caPEMFromFiles(engagementID, certPEM, keyPEM, s.now())
		if err != nil {
			// Existing material that fails validation (expired, malformed,
			// mismatched cert/key) is unsafe; remove it fail-closed so the
			// next operation cannot keep trusting/reusing broken state.
			return CA{}, failClosedCA(err, certPath, keyPath)
		}
		return ca, nil
	}
	ca, err := generateEngagementCA(engagementID, s.now())
	if err != nil {
		return CA{}, err
	}
	if err := writeCAFilePrivate(keyPath, ca.PrivateKeyPEM, caKeyFilePerm); err != nil {
		return CA{}, failClosedCA(fmt.Errorf("write CA private key: %w", err), certPath, keyPath)
	}
	if err := writeCAFilePrivate(certPath, ca.CertificatePEM, caCertFilePerm); err != nil {
		return CA{}, failClosedCA(fmt.Errorf("write CA certificate: %w", err), certPath, keyPath)
	}
	if err := ValidateCA(ca, engagementID, s.now()); err != nil {
		return CA{}, failClosedCA(err, certPath, keyPath)
	}
	return ca, nil
}

func (s *FileCAStore) Destroy(ctx context.Context, engagementID string) error {
	if s == nil {
		return nil
	}
	if err := validateCAEngagementID(engagementID); err != nil {
		return err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.Dir) == "" {
		return nil
	}
	dir, err := filepath.Abs(s.Dir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	base := caFileBase(engagementID)
	var errs []error
	for _, p := range []string{filepath.Join(dir, base+".key.pem"), filepath.Join(dir, base+".cert.pem")} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

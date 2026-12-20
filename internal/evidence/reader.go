package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/domain"
)

const (
	VerificationStatusVerified = "verified"
	VerificationStatusMismatch = "mismatch"
)

var evmAddressPattern = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)

// Verification is the result of independently checking a raw evidence capture.
// It contains IDs, hashes and metadata only (never raw evidence).
type Verification struct {
	CaptureID               string    `json:"capture_id"`
	Verified                bool      `json:"verified"`
	Status                  string    `json:"status"`
	Reason                  string    `json:"reason"`
	PlaintextSHA256         string    `json:"plaintext_sha256"`
	ExpectedPlaintextSHA256 string    `json:"expected_plaintext_sha256"`
	Format                  string    `json:"format"`
	Chain                   string    `json:"chain"`
	Address                 string    `json:"address"`
	VerifiedAt              time.Time `json:"verified_at"`
}

// Reader is the verified raw-reading helper consumed by the verifier and
// report builders. It delegates scope/exemption/audit handling to
// Service.OpenRaw, recomputes the plaintext hash and revalidates format/address
// instead of trusting the capture row, and records verified/mismatch audit.
type Reader struct {
	Service *Service
}

// NewReader constructs a Reader bound to svc.
func NewReader(svc *Service) *Reader {
	return &Reader{Service: svc}
}

func verifyCaptureAddress(cap domain.EvidenceCapture) error {
	address := strings.TrimSpace(cap.Address)
	if address == "" {
		return nil
	}
	if address != cap.Address {
		return errors.New("address_mismatch")
	}
	for _, r := range address {
		if r <= 0x20 || r == 0x7f {
			return errors.New("address_mismatch")
		}
	}
	switch cap.Chain {
	case domain.ChainEVM:
		if !evmAddressPattern.MatchString(address) {
			return errors.New("address_mismatch")
		}
	case domain.ChainSolana, domain.ChainBitcoin:
		if len(address) < 26 || len(address) > 128 {
			return errors.New("address_mismatch")
		}
	}
	return nil
}

func (r *Reader) recordVerify(ctx context.Context, actorName string, cap *domain.EvidenceCapture, purpose Purpose, allowed bool, reason string, computedHash string) error {
	if r == nil || r.Service == nil {
		return errors.New("evidence: reader service is not configured")
	}
	hash := computedHash
	if hash == "" && cap != nil {
		hash = cap.PlaintextSHA256
	}
	return r.Service.recordEvidenceAccess(ctx, cap.ID, actorName, domain.EvidenceAccessVerify, "verify", purpose, allowed, reason, hash)
}

// Read opens the raw capture through OpenRaw (scope + exemption + audit),
// recomputes sha256/size and revalidates format/address, then records a
// verified/mismatch audit row. It returns nil raw bytes on any mismatch.
func (r *Reader) Read(ctx context.Context, captureID string, actor Actor, purpose Purpose) ([]byte, domain.EvidenceCapture, Verification, error) {
	var zeroCap domain.EvidenceCapture
	result := Verification{CaptureID: captureID, Status: VerificationStatusMismatch}
	if r == nil || r.Service == nil || r.Service.Store == nil {
		return nil, zeroCap, result, errors.New("evidence: reader service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := r.Service.nowUTC()
	result.VerifiedAt = now
	actorName, err := r.Service.actorName(actor)
	if err != nil {
		return nil, zeroCap, result, err
	}
	open := func() ([]byte, *domain.EvidenceCapture, error) {
		var cap *domain.EvidenceCapture
		if r.Service.Store != nil {
			if loaded, gerr := r.Service.Store.GetEvidenceCapture(ctx, captureID); gerr == nil {
				cap = loaded
			}
		}
		raw, oerr := r.Service.OpenRaw(ctx, captureID, actor, purpose)
		return raw, cap, oerr
	}
	raw, cap, openErr := open()
	if openErr != nil {
		result.Reason = "open_raw_failed"
		if errors.Is(openErr, ErrEvidenceHashMismatch) {
			result.Reason = "hash_mismatch"
		}
		if cap != nil {
			result.ExpectedPlaintextSHA256 = cap.PlaintextSHA256
			result.Format = cap.Format
			result.Chain = string(cap.Chain)
			result.Address = cap.Address
			_ = r.recordVerify(ctx, actorName, cap, purpose, false, result.Reason, cap.PlaintextSHA256)
		}
		if errors.Is(openErr, ErrEvidenceHashMismatch) {
			return nil, zeroCap, result, openErr
		}
		return nil, zeroCap, result, openErr
	}
	loadedCap := *cap
	result.ExpectedPlaintextSHA256 = loadedCap.PlaintextSHA256
	result.Format = loadedCap.Format
	result.Chain = string(loadedCap.Chain)
	result.Address = loadedCap.Address
	sum := sha256.Sum256(raw)
	gotHash := "sha256:" + hex.EncodeToString(sum[:])
	result.PlaintextSHA256 = gotHash

	mismatchReason := ""
	mismatchErr := error(nil)
	switch {
	case gotHash != loadedCap.PlaintextSHA256:
		mismatchReason = "plaintext_sha256_mismatch"
		mismatchErr = fmt.Errorf("%w: plaintext hash mismatch for capture %s", ErrEvidenceHashMismatch, loadedCap.ID)
	case int64(len(raw)) != loadedCap.SizeBytes:
		mismatchReason = "size_mismatch"
		mismatchErr = fmt.Errorf("%w: plaintext size mismatch for capture %s", ErrEvidenceHashMismatch, loadedCap.ID)
	default:
		if err := loadedCap.Validate(); err != nil {
			mismatchReason = "metadata_invalid"
			mismatchErr = fmt.Errorf("%w: capture metadata invalid for %s: %v", ErrEvidenceVerificationFailed, loadedCap.ID, err)
		} else if err := verifyCaptureAddress(loadedCap); err != nil {
			mismatchReason = err.Error()
			mismatchErr = fmt.Errorf("%w: %s for capture %s", ErrEvidenceVerificationFailed, mismatchReason, loadedCap.ID)
		}
	}
	if mismatchReason != "" {
		result.Verified = false
		result.Status = VerificationStatusMismatch
		result.Reason = mismatchReason
		zeroBytes(raw)
		_ = r.recordVerify(ctx, actorName, &loadedCap, purpose, false, mismatchReason, gotHash)
		return nil, loadedCap, result, mismatchErr
	}
	result.Verified = true
	result.Status = VerificationStatusVerified
	result.Reason = VerificationStatusVerified
	if err := r.recordVerify(ctx, actorName, &loadedCap, purpose, true, "verified", gotHash); err != nil {
		zeroBytes(raw)
		result.Verified = false
		result.Status = VerificationStatusMismatch
		result.Reason = "verify_audit_failed"
		return nil, loadedCap, result, err
	}
	return raw, loadedCap, result, nil
}

// Verify reads and verifies a capture using the verifier scope and discards
// (zeroes) the raw bytes after verification.
func (r *Reader) Verify(ctx context.Context, captureID string, actor Actor) (Verification, error) {
	raw, _, result, err := r.Read(ctx, captureID, actor, PurposeVerifier)
	if raw != nil {
		zeroBytes(raw)
	}
	return result, err
}

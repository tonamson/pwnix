package impact

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Preconditions are the verified gates that must all be true before any
// backup or impact side effect.
type Preconditions struct {
	CollectionComplete     bool
	ArtifactsVerified      bool
	DecryptionVerified     bool
	NoPendingApprovals     bool
	TargetFindingsVerified bool
	NoPendingReplays       bool
}

// AllTrue reports whether every precondition passed.
func (p Preconditions) AllTrue() bool {
	return p.CollectionComplete && p.ArtifactsVerified && p.DecryptionVerified &&
		p.NoPendingApprovals && p.TargetFindingsVerified && p.NoPendingReplays
}

func decryptionSelfTest() bool {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return false
	}
	plain := []byte("rt-impact-decryption-selftest")
	ct := gcm.Seal(nil, nonce, plain, nil)
	got, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return false
	}
	return string(got) == string(plain)
}

func artifactFileVerified(rec domain.Artifact) bool {
	info, err := os.Stat(rec.Path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if rec.Size >= 0 && info.Size() != rec.Size {
		return false
	}
	if int64(info.Size()) > 64<<20 {
		return false
	}
	data, err := os.ReadFile(rec.Path)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(data)
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rec.SHA256), "sha256:"))
	if want == "" {
		return false
	}
	if len(want) != 64 {
		return false
	}
	if hex.EncodeToString(sum[:]) != want {
		return false
	}
	return rec.Size == int64(len(data))
}

// CheckPreconditions verifies collection, artifacts, decryption readiness,
// pending approvals, finding verification and pending replay state for req.
func CheckPreconditions(ctx context.Context, st *store.Store, req Request) (Preconditions, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if st == nil {
		return Preconditions{}, errors.New("impact: store is not configured")
	}
	var p Preconditions

	// CollectionComplete: a done collection node or a collection_completed
	// event exists for the run.
	events, err := st.ListEvents(ctx, &req.RunID, 0, 1000)
	if err != nil {
		return Preconditions{}, err
	}
	for _, ev := range events {
		if ev.Kind == "collection_completed" {
			p.CollectionComplete = true
			break
		}
	}
	if !p.CollectionComplete {
		nodes, err := st.ListNodesByRun(ctx, req.RunID)
		if err != nil {
			return Preconditions{}, err
		}
		for _, n := range nodes {
			if string(n.Type) == "collection" && n.Status == domain.NodeDone {
				p.CollectionComplete = true
				break
			}
		}
	}

	// ArtifactsVerified: every artifact in the run reads back with matching
	// sha256/size.
	p.ArtifactsVerified = true
	arts, err := st.ListArtifactsByRun(ctx, req.RunID)
	if err != nil {
		return Preconditions{}, err
	}
	for _, rec := range arts {
		if !artifactFileVerified(rec) {
			p.ArtifactsVerified = false
			break
		}
	}

	// DecryptionVerified: encrypt/decrypt self-test for the encryption action;
	// not applicable (true) for other actions.
	if req.Action == "canary_encrypt_restore" {
		p.DecryptionVerified = decryptionSelfTest()
	} else {
		p.DecryptionVerified = true
	}

	approvals, err := st.ListApprovalsByRun(ctx, req.RunID)
	if err != nil {
		return Preconditions{}, err
	}
	p.NoPendingApprovals = true
	p.NoPendingReplays = true
	for _, a := range approvals {
		if a.Status == domain.ApprovalPending {
			p.NoPendingApprovals = false
			if a.ApprovalKind == domain.ApprovalKindPocReplay || a.ApprovalKind == domain.ApprovalKindResearchAction {
				p.NoPendingReplays = false
			}
		}
	}

	// TargetFindingsVerified: every targeted finding in the run is verified.
	p.TargetFindingsVerified = true
	findings, err := st.ListFindingsByRun(ctx, req.RunID)
	if err != nil {
		return Preconditions{}, err
	}
	for _, f := range findings {
		if f.Status != domain.FindingStatusVerified {
			p.TargetFindingsVerified = false
			break
		}
	}
	return p, nil
}

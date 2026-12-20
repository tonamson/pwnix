package evidence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

// Purge erases the encrypted blob for an evidence row that has reached the
// retained custody stage and records the purge transition through
// store.UpdateEvidenceCustody (which clears storage_ref and key_version while
// preserving metadata, hashes and audit history). Early purge or a missing
// actor is refused fail-closed, leaving the ciphertext intact.
func (s *Store) Purge(ctx context.Context, id, actor string) error {
	if err := validateActor(actor); err != nil {
		return err
	}
	if err := s.ready(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, err := s.Records.GetTargetEvidence(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", id)
		}
		return err
	}
	if err := ev.ValidateCustodyTransition(domain.CustodyPurged); err != nil {
		return err
	}
	if strings.TrimSpace(ev.StorageRef) != "" {
		blobPath, rerr := resolveBlobPath(s.Dir, ev.StorageRef)
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "resolve evidence blob for purge: %v", rerr)
			}
		} else if rerr := os.Remove(blobPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "remove evidence blob: %v", rerr)
		}
	}
	if err := s.Records.UpdateEvidenceCustody(ctx, ev.ID, domain.CustodyPurged); err != nil {
		return err
	}
	audit := domain.EvidenceAccessLog{
		EvidenceID:  ev.ID,
		Actor:       actor,
		Action:      domain.EvidenceAccessPurge,
		RequestHash: auditRequestHash("purge", ev.ID, ev.PlaintextSHA256),
		CreatedAt:   s.now(),
	}
	return s.Records.RecordEvidenceAccess(ctx, audit)
}

func custodyAuditAction(status domain.CustodyStatus) (domain.EvidenceAccessAction, bool) {
	switch status {
	case domain.CustodyVerified:
		return domain.EvidenceAccessVerify, true
	case domain.CustodyReportIncluded:
		return domain.EvidenceAccessReportInclude, true
	case domain.CustodyRetained:
		return domain.EvidenceAccessRetain, true
	default:
		return "", false
	}
}

// TransitionCustody advances custody along the linear domain chain with an
// audit row for the actor. A transition to purged delegates to Purge so the
// ciphertext blob is erased; early purges remain refused by domain/store rules.
func (s *Store) TransitionCustody(ctx context.Context, id, actor string, status domain.CustodyStatus) error {
	if err := validateActor(actor); err != nil {
		return err
	}
	if status == domain.CustodyPurged {
		return s.Purge(ctx, id, actor)
	}
	if err := s.ready(); err != nil {
		return err
	}
	if !status.Valid() {
		return fmt.Errorf("evidence: unknown custody status %q", status)
	}
	if err := s.Records.UpdateEvidenceCustody(ctx, id, status); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", id)
		}
		return err
	}
	action, ok := custodyAuditAction(status)
	if !ok {
		// Non-terminal, non-auditable transitions should not reach here because
		// the domain chain rejects same-status transitions.
		return nil
	}
	audit := domain.EvidenceAccessLog{
		EvidenceID:  id,
		Actor:       actor,
		Action:      action,
		RequestHash: auditRequestHash("custody", string(status), id),
		CreatedAt:   s.now(),
	}
	return s.Records.RecordEvidenceAccess(ctx, audit)
}

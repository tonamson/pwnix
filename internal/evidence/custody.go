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
// retained custody stage. Custody transition, purge audit row and blob removal
// run inside one immediate SQLite transaction via
// store.PurgeTargetEvidenceWithAudit:
//   - audit insert failure rolls back custody before the blob is touched;
//   - blob removal failure rolls back custody/audit and leaves the retained
//     row and ciphertext intact so Purge can be retried;
//   - success clears storage_ref/key_version while preserving metadata, hashes
//     and audit history (domain/store custody rules).
//
// If the Store has an optional Exempt registry configured, Purge removes the
// evidence ID from it after success. Callers using an external Exemptor must
// call Exemptor.Remove(id) after a successful Purge; the Store does not hold a
// reference to external exemptors. Early purge or a missing actor is refused
// fail-closed. Retention timestamps are recorded at capture; automated expiry
// reaping remains an API/retention worker responsibility.
func (s *Store) Purge(ctx context.Context, id, actor string) error {
	if err := validateActor(actor); err != nil {
		return err
	}
	if err := s.ready(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	audit := domain.EvidenceAccessLog{
		EvidenceID:  id,
		Actor:       actor,
		Action:      domain.EvidenceAccessPurge,
		RequestHash: auditRequestHash("purge", id),
		CreatedAt:   s.now(),
	}
	err := s.Records.PurgeTargetEvidenceWithAudit(ctx, id, audit, func(storageRef string) error {
		if strings.TrimSpace(storageRef) == "" {
			return nil
		}
		blobPath, rerr := resolveBlobPath(s.Dir, storageRef)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return nil
			}
			if errors.Is(rerr, errBlobOutsideDir) {
				return platform.Errorf(platform.CodeTargetEvidenceUnauthorized, "evidence blob path is outside the evidence directory")
			}
			return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "resolve evidence blob for purge: %v", rerr)
		}
		info, lerr := os.Lstat(blobPath)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return nil
			}
			return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "inspect evidence blob for purge: %v", lerr)
		}
		if !info.Mode().IsRegular() {
			return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "evidence blob path is not a regular file")
		}
		if rerr := os.Remove(blobPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "remove evidence blob: %v", rerr)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", id)
		}
		return err
	}
	if s.Exempt != nil {
		s.Exempt.Remove(id)
	}
	return nil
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
// audit row for the actor. Custody update and audit insert happen in one
// immediate SQLite transaction via store.UpdateEvidenceCustodyWithAudit, so a
// failed audit insert rolls back the custody change. A transition to purged
// delegates to Purge so the ciphertext blob is erased atomically with state
// and audit; early purges remain refused by domain/store rules.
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
	action, ok := custodyAuditAction(status)
	if !ok {
		return fmt.Errorf("evidence: custody status %q has no audit action", status)
	}
	audit := domain.EvidenceAccessLog{
		EvidenceID:  id,
		Actor:       actor,
		Action:      action,
		RequestHash: auditRequestHash("custody", string(status), id),
		CreatedAt:   s.now(),
	}
	err := s.Records.UpdateEvidenceCustodyWithAudit(ctx, id, status, audit)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", id)
		}
		return err
	}
	return nil
}

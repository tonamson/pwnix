package partner

import (
	"errors"
	"time"

	"pwnix/internal/domain"
)

type CustodyEntry = domain.CustodyEntry

func AppendCustody(entries []domain.CustodyEntry, next domain.CustodyEntry) ([]domain.CustodyEntry, error) {
	if !next.State.Valid() {
		return nil, errors.New("partner: invalid custody state")
	}
	if next.At.IsZero() {
		next.At = time.Now().UTC()
	}
	if len(entries) > 0 && next.At.Before(entries[len(entries)-1].At) {
		return nil, errors.New("partner: custody timestamp moved backwards")
	}
	out := append(append([]domain.CustodyEntry(nil), entries...), next)
	if err := VerifyCustody(out); err != nil {
		return nil, err
	}
	return out, nil
}

func VerifyCustody(entries []domain.CustodyEntry) error {
	if len(entries) == 0 {
		return errors.New("partner: custody chain is empty")
	}
	for i, e := range entries {
		if !e.State.Valid() {
			return errors.New("partner: invalid custody state")
		}
		if e.At.IsZero() {
			return errors.New("partner: custody entry requires timestamp")
		}
		if i > 0 && e.At.Before(entries[i-1].At) {
			return errors.New("partner: custody timestamps must be non-decreasing")
		}
	}
	return nil
}

package store

import (
	"errors"
	"fmt"
	"strings"

	"modernc.org/sqlite"
)

// ErrConflict is returned for duplicate records and illegal state transitions.
var ErrConflict = errors.New("conflict")

// M7 cloud/lab sentinel errors.
var (
	ErrCloudProviderMismatch = errors.New("cloud provider/account mismatch")
	ErrAccountDenied         = errors.New("cloud account denied")
)

// mapConstraintErr maps SQLite UNIQUE/PRIMARY KEY constraint failures to
// ErrConflict while leaving other errors (including foreign key violations)
// untouched.
func mapConstraintErr(err error) error {
	if err == nil {
		return nil
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code()
		if code == 1555 || code == 2067 {
			return fmt.Errorf("%w: %v", ErrConflict, err)
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "PRIMARY KEY constraint failed") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

// ErrLegacyCloudStoreRetired is returned when a legacy M7 cloud credential
// write is attempted after cloud_legacy_migration recorded completion.
var ErrLegacyCloudStoreRetired = errors.New("legacy cloud credential store retired")

// ErrLegacyLabServiceRetired is returned when a legacy M7 lab service write is
// attempted after lab_service_migrations recorded adaptation.
var ErrLegacyLabServiceRetired = errors.New("legacy lab service store retired")

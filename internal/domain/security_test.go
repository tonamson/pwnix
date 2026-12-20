package domain

import "testing"

func TestApprovalKindImpactConfirmation(t *testing.T) {
	if !ApprovalKindImpactConfirmation.Valid() {
		t.Fatal("impact_confirmation approval kind must be valid")
	}
	if string(ApprovalKindImpactConfirmation) != "impact_confirmation" {
		t.Fatalf("impact_confirmation kind = %q", ApprovalKindImpactConfirmation)
	}
	if ApprovalKind("bogus").Valid() {
		t.Fatal("unknown approval kind must be invalid")
	}
}

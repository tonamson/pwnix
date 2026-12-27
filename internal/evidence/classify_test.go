package evidence

import (
	"testing"

	"pwnix/internal/domain"
)

func TestArtifactSecretClass(t *testing.T) {
	cases := []struct {
		name       string
		provenance string
		runID      string
		want       SecretClass
	}{
		{"poc proof", "poc:sqli:proof", "run-1", TargetEvidence},
		{"partner flag", "partner:flag:key", "run-1", TargetEvidence},
		{"partner asset", "partner:asset:wallet", "run-1", TargetEvidence},
		{"research evidence", "research:evidence:dump", "run-1", TargetEvidence},
		{"finding evidence", "finding:evidence:flag", "run-1", TargetEvidence},
		{"report evidence", "report:evidence:proof", "run-1", TargetEvidence},
		{"collection artifact", "collection:artifact:db", "run-1", TargetEvidence},
		{"lab seed", "lab_seed:admin", "", LabSeed},
		{"provider key", "provider:openai", "", Operator},
		{"settings tor", "settings:tor", "", Operator},
		{"notify telegram", "notify:telegram", "", Operator},
		{"operator vault", "vault:operator:token", "", Operator},
		{"explicit operator tag", "poc:sqli:proof secret_class=operator", "run-1", Operator},
		{"explicit lab tag", "poc:sqli:proof secret_class=lab_seed", "run-1", LabSeed},
		{"explicit target tag beats operator prefix", "provider:openai secret_class=target_evidence", "", TargetEvidence},
		{"run-less unknown", "tool:custom", "", TargetEvidence},
		{"run-less empty", "", "", TargetEvidence},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyArtifact(domain.Artifact{Provenance: tc.provenance, RunID: tc.runID})
			if got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
			if got != ClassifyProvenance(tc.provenance, tc.runID) {
				t.Fatalf("ClassifyArtifact and ClassifyProvenance disagree")
			}
		})
	}
	if SecretClassOperator != domain.SecretClassOperator || SecretClassTargetEvidence != domain.SecretClassTargetEvidence || SecretClassLabSeed != domain.SecretClassLabSeed {
		t.Fatal("secret class constants drifted from domain")
	}
}

func TestValidAccessActionAndSurface(t *testing.T) {
	for _, action := range []string{"copy", "reveal", "download"} {
		if !ValidAccessAction(action) {
			t.Errorf("expected valid action %q", action)
		}
	}
	for _, action := range []string{"", "read", "delete", "COPY"} {
		if ValidAccessAction(action) {
			t.Errorf("expected invalid action %q", action)
		}
	}
	for _, surface := range []string{"evidence", "report", "run"} {
		if !ValidAccessSurface(surface) {
			t.Errorf("expected valid surface %q", surface)
		}
	}
	for _, surface := range []string{"", "list", "detail", "admin"} {
		if ValidAccessSurface(surface) {
			t.Errorf("expected invalid surface %q", surface)
		}
	}
}

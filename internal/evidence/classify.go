package evidence

import (
	"regexp"
	"strings"

	"pwnix/internal/domain"
)

// SecretClass is the artifact/evidence classification used by the UI evidence
// access policy. It is the existing V4 domain class so report/exemptor and
// artifact classification cannot drift.
type SecretClass = domain.SecretClass

// Primary constants (Task 4 contract).
const (
	SecretClassOperator       SecretClass = domain.SecretClassOperator
	SecretClassTargetEvidence SecretClass = domain.SecretClassTargetEvidence
	SecretClassLabSeed        SecretClass = domain.SecretClassLabSeed
)

// Short aliases kept for inline policy tests and callers that use the concise
// names from the specification.
const (
	Operator       SecretClass = SecretClassOperator
	TargetEvidence SecretClass = SecretClassTargetEvidence
	LabSeed        SecretClass = SecretClassLabSeed
)

var explicitSecretClassRe = regexp.MustCompile(`(?i)(?:^|[\s;,|])secret_class\s*=\s*(operator|target_evidence|lab_seed)(?:$|[\s;,|])`)

var operatorProvenancePrefixes = []string{
	"provider:", "settings:", "notify:", "tor:", "vault:operator:", "vault:operator",
}

var labSeedProvenancePrefixes = []string{
	"lab_seed:", "lab-seed:", "labseed:", "vault:lab_seed:", "vault:lab_seed",
}

var targetProvenancePrefixes = []string{
	"poc:", "collection:", "partner:flag:", "partner:asset:",
	"research:evidence:", "finding:evidence:", "report:evidence:",
}

// ClassifyProvenance maps capture provenance to a SecretClass. Precedence is
// explicit secret_class= tag, then operator provenance, then lab-seed
// provenance, then target-evidence provenance, then TargetEvidence for every
// remaining artifact (including run-less artifacts, which the UI marks
// unclassified because they lack an engagement link). Classification never
// guesses from the artifact value shape.
func ClassifyProvenance(provenance string, runID string) SecretClass {
	_ = runID // classification is provenance-scoped; run linkage is UI/audit metadata
	raw := strings.TrimSpace(provenance)
	if match := explicitSecretClassRe.FindStringSubmatch(raw); len(match) == 2 {
		switch strings.ToLower(match[1]) {
		case "operator":
			return SecretClassOperator
		case "lab_seed":
			return SecretClassLabSeed
		case "target_evidence":
			return SecretClassTargetEvidence
		}
	}
	lower := strings.ToLower(raw)
	for _, prefix := range operatorProvenancePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return SecretClassOperator
		}
	}
	for _, prefix := range labSeedProvenancePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return SecretClassLabSeed
		}
	}
	for _, prefix := range targetProvenancePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return SecretClassTargetEvidence
		}
	}
	return SecretClassTargetEvidence
}

// ClassifyArtifact classifies a persisted artifact record.
func ClassifyArtifact(a domain.Artifact) SecretClass {
	return ClassifyProvenance(a.Provenance, a.RunID)
}

// ValidAccessAction reports whether the copy/reveal/download audit action is
// recognized by the artifact access API.
func ValidAccessAction(action string) bool {
	switch strings.TrimSpace(action) {
	case "copy", "reveal", "download":
		return true
	}
	return false
}

// ValidAccessSurface reports whether the UI/API access surface is recognized.
func ValidAccessSurface(surface string) bool {
	switch strings.TrimSpace(surface) {
	case "evidence", "report", "run":
		return true
	}
	return false
}

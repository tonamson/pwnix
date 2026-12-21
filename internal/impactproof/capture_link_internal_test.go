package impactproof

import (
	"testing"
	"time"

	"pwnix/internal/domain"
)

func TestCryptoCaptureLinkageAndUsage(t *testing.T) {
	proof := &domain.CryptoProofRun{
		ID: "proof_1", RunID: "run_1", KeyFindingID: "find_1", SourceRef: "lab-1",
	}
	finding := &domain.CryptoWalletFinding{
		ID: "find_1", SourceRef: "app_artifact:config.json", ArtifactID: "art_1",
	}
	findingCap := &domain.EvidenceCapture{ID: "cap_key"}
	unrelated := domain.EvidenceCapture{
		ID: "cap_unrelated", SourceRef: "unrelated.config", ArtifactID: "art_other", SizeBytes: 999,
	}
	// No linked capture => zero usage; empty RunID captures are not counted.
	unlinkedProof := &domain.CryptoProofRun{
		ID: "proof_2", RunID: "run_2", KeyFindingID: "find_2", SourceRef: "lab-2",
	}
	unlinkedFinding := &domain.CryptoWalletFinding{
		ID: "find_2", SourceRef: "app_artifact:other.json",
	}
	maxBytes, total := linkedCaptureUsage([]domain.EvidenceCapture{unrelated}, unlinkedProof, unlinkedFinding, nil)
	if maxBytes != 0 || total != 0 {
		t.Fatalf("unrelated unlinked capture counted: max=%d total=%d", maxBytes, total)
	}

	captures := []domain.EvidenceCapture{
		{ID: "cap_run", RunID: "run_1", SizeBytes: 10},
		{ID: "cap_finding", FindingID: "find_1", SizeBytes: 20},
		{ID: "cap_source", SourceRef: "app_artifact:config.json", SizeBytes: 30},
		{ID: "cap_artifact", ArtifactID: "art_1", SizeBytes: 40},
		{ID: "cap_key", SizeBytes: 5},
		{ID: "cap_purged", SourceRef: "app_artifact:config.json", SizeBytes: 500, PurgedAt: time.Now().UTC()},
		unrelated,
	}
	maxBytes, total = linkedCaptureUsage(captures, proof, finding, findingCap)
	if maxBytes != 40 || total != 105 {
		t.Fatalf("linked capture usage = max %d total %d, want max 40 total 105", maxBytes, total)
	}
}

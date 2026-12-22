package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Autonomous Impact Maximization Task A2: verified-impact scoring and goal gap
// read-model.
//
// This file is a derived, read-only read-model over the existing canonical
// V3/V4/V5/U8 contracts. It introduces no new goal vocabulary, table or
// migration:
//   - goals come only from the latest operator-approved domain.CampaignBrief
//     (V3 ladder) and trusted V4 AddPlatformGoals coverage items;
//   - verified findings use U1/U5 stored verified status plus sealed evidence
//     references/hashes;
//   - verified chains use U8 stored verified FindingChain records plus
//     validated in-scope verification-record evidence refs/hashes;
//   - verified V4 proofs use domain.ImpactProof + canonical
//     platformGoalProofState / target-evidence proof checks;
//   - verified crypto impact uses V5 stored CryptoProofRun / transfer /
//     CryptoTxEvidence records through the canonical CryptoProofRun trust
//     predicate (proofVerifiedByVerifier) AND non-empty validated in-scope
//     evidence refs/hashes. Stored V5 verified proof records are the source of
//     truth and are never re-verified, re-fetched or recomputed, but unbacked
//     or malformed records fail closed and never contribute VerifiedImpact.
//   - coverage proof_run_id metadata is only honored for matching V5 crypto
//     goals (impactGoalForProofKind(run.Kind) == goal) with real local evidence
//     refs/hashes; candidate-writable metadata can never bind arbitrary goals
//     or substitute for evidence.
//   - V4 platform goal identity uses canonical server-managed marker/ID
//     detection (coverageItemPlatformGoal) independent of mutable candidate
//     Source, so untrusted refreshes cannot hide an operator platform goal.
//
// Candidate, unverified and proposed records are emitted as components with
// Verified=false and contribute ONLY to CandidateImpact. They never contribute
// to VerifiedImpact. Missing goals are reported with fixed safe reasons and
// backing IDs only; raw titles/metadata/evidence bytes/secrets never enter the
// score output. Skipped/waived goals remain in Missing with the fixed
// impact_goal_skipped (or skip-resolution) reason because Missing reports the
// absence of proof-backed verified impact even when ConvergenceAudit can treat
// a skip/waiver as coverage resolution.
//
// Cross-engagement data references to any engagement-owned entity (evidence,
// captures, findings, chains, impact proofs, crypto runs, transfers, tx
// evidence or coverage items) fail closed with the generic
// ErrImpactScoreCrossEngagement error (which never embeds IDs or secrets).
// Unknown evidence refs are excluded (never retained/emitted) and cannot
// satisfy verification. Malformed stored rows/models fail closed with
// ErrImpactScoreMalformed / ErrImpactScoreInvalidModel.
//
// Concurrency and empty-engagement behavior:
//   - ComputeImpactScore and GoalGaps perform no writes and append no events;
//     they are safe for concurrent calls on the same CoverageService/Store.
//   - Each call reads a fresh per-call view through individual SQLite queries
//     (not a cross-query transaction), so concurrent writes may be observed
//     between queries; callers needing a single transactional point-in-time
//     snapshot must serialize mutations.
//   - An existing engagement with no approved brief and no records returns a
//     zero score with empty non-nil Goals/Components/Missing (and GoalGaps
//     returns an empty non-nil slice). A non-existent engagement returns
//     store.ErrNotFound.
//
// Weights are deterministic, finite and bounded in [0, MaxImpactComponentWeight].
// ImpactValueModel maps are keyed by component RefID, goal, target/asset refs
// or related IDs; matched non-zero positive values multiply the baseline
// weight (zero/nil entries are sanitized as neutral), negative/NaN/Inf values
// and malformed keys fail closed.

const (
	// MaxImpactComponentWeight is the upper bound for any component weight and
	// therefore for deterministic score aggregation.
	MaxImpactComponentWeight = 100.0
	maxImpactModelValue      = 1000.0
)

var (
	// ErrImpactScoreCrossEngagement rejects foreign-engagement rows or
	// referenced IDs. The error intentionally embeds no IDs or secrets.
	ErrImpactScoreCrossEngagement = errors.New("campaign impact score: cross-engagement data rejected")
	// ErrImpactScoreMalformed rejects malformed stored records or invalid
	// engagement identifiers.
	ErrImpactScoreMalformed = errors.New("campaign impact score: malformed engagement data")
	// ErrImpactScoreInvalidModel rejects invalid ImpactValueModel keys/weights.
	ErrImpactScoreInvalidModel = errors.New("campaign impact score: invalid impact value model")
)

// ImpactValueModel supplies operator-configured value multipliers used to
// weight verified/candidate impact components. Keys are component RefIDs,
// goal names, target/asset refs or related IDs. Missing/nil/zero entries are
// neutral (multiplier 1). Values must be finite and non-negative; values above
// the internal model bound are clamped so component weights always remain
// bounded.
type ImpactValueModel struct {
	AssetCriticality map[string]float64 `json:"asset_criticality,omitempty"`
	DataSensitivity  map[string]float64 `json:"data_sensitivity,omitempty"`
	FinancialValue   map[string]float64 `json:"financial_value,omitempty"`
}

// ImpactComponent is one canonical impact-bearing record in the read-model.
// EvidenceRefs contains only validated in-scope evidence IDs (never raw
// evidence, hashes, titles, metadata or secrets).
type ImpactComponent struct {
	RefID        string   `json:"ref_id"`
	Kind         string   `json:"kind"`
	Source       string   `json:"source"`
	Verified     bool     `json:"verified"`
	Weight       float64  `json:"weight"`
	EvidenceRefs []string `json:"evidence_refs"`
}

// ImpactScore is the deterministic verified/candidate impact scorecard.
type ImpactScore struct {
	EngagementID    string            `json:"engagement_id"`
	Goals           []string          `json:"goals"`
	VerifiedImpact  float64           `json:"verified_impact"`
	CandidateImpact float64           `json:"candidate_impact"`
	Components      []ImpactComponent `json:"components"`
	Missing         []GoalGap         `json:"missing"`
	ComputedAt      time.Time         `json:"computed_at"`
}

// GoalGap describes one operator-confirmed goal without proof-backed verified
// impact. Reason is a fixed safe description; BackingRefs contains only safe
// in-scope IDs.
type GoalGap struct {
	Goal        string   `json:"goal"`
	Reason      string   `json:"reason"`
	BackingRefs []string `json:"backing_refs"`
}

const (
	impactCompKindFinding      = "finding"
	impactCompKindChain        = "chain"
	impactCompKindImpactProof  = "impact_proof"
	impactCompKindCryptoRun    = "crypto_proof_run"
	impactCompKindCryptoTxfer  = "crypto_transfer"
	impactCompKindCryptoTxEv   = "crypto_tx_evidence"
	impactCompKindCoverageGoal = "impact_goal"

	impactCompSourceFinding  = "verify.finding"
	impactCompSourceChain    = "verify.chain"
	impactCompSourceV4Proof  = "v4.impact_proof"
	impactCompSourceV5Proof  = "v5.impactproof"
	impactCompSourceCoverage = "campaign.coverage"
)

type normalizedImpactModel struct {
	asset     map[string]float64
	data      map[string]float64
	financial map[string]float64
}

func validateImpactModelMap(field string, in map[string]float64) (map[string]float64, error) {
	if len(in) == 0 {
		return map[string]float64{}, nil
	}
	out := make(map[string]float64, len(in))
	for key, value := range in {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" || trimmed != key || len(key) > 512 {
			return nil, fmt.Errorf("%w: invalid %s key", ErrImpactScoreInvalidModel, field)
		}
		for _, r := range key {
			if r <= 0x20 || r == 0x7f {
				return nil, fmt.Errorf("%w: invalid %s key", ErrImpactScoreInvalidModel, field)
			}
		}
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return nil, fmt.Errorf("%w: invalid %s weight", ErrImpactScoreInvalidModel, field)
		}
		if value == 0 {
			// Zero is sanitized as neutral/unset.
			continue
		}
		if value > maxImpactModelValue {
			value = maxImpactModelValue
		}
		out[key] = value
	}
	return out, nil
}

func normalizeImpactModel(model ImpactValueModel) (normalizedImpactModel, error) {
	asset, err := validateImpactModelMap("asset_criticality", model.AssetCriticality)
	if err != nil {
		return normalizedImpactModel{}, err
	}
	data, err := validateImpactModelMap("data_sensitivity", model.DataSensitivity)
	if err != nil {
		return normalizedImpactModel{}, err
	}
	financial, err := validateImpactModelMap("financial_value", model.FinancialValue)
	if err != nil {
		return normalizedImpactModel{}, err
	}
	return normalizedImpactModel{asset: asset, data: data, financial: financial}, nil
}

func impactModelFactor(m map[string]float64, keys []string) float64 {
	if len(m) == 0 {
		return 1
	}
	best := 0.0
	for _, key := range keys {
		if key == "" {
			continue
		}
		if value, ok := m[key]; ok && value > best {
			best = value
		}
	}
	if best <= 0 {
		return 1
	}
	return best
}

func (m normalizedImpactModel) weight(base float64, keys []string) float64 {
	w := base
	for _, factorMap := range []map[string]float64{m.asset, m.data, m.financial} {
		w *= impactModelFactor(factorMap, keys)
		if math.IsNaN(w) || math.IsInf(w, 0) {
			return MaxImpactComponentWeight
		}
		if w >= MaxImpactComponentWeight {
			return MaxImpactComponentWeight
		}
	}
	if w < 0 {
		return 0
	}
	return w
}

func safeImpactRef(red func(string) string, raw string) bool {
	if raw == "" || len(raw) > 512 {
		return false
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	if red != nil && red(raw) != raw {
		return false
	}
	return true
}

// validImpactHashValue accepts the canonical sha256 reference forms used by
// stored evidence records: "sha256:" + 64 lowercase hex or a bare 64 lowercase
// hex digest. Anything else fails closed.
func validImpactHashValue(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "sha256:") {
		s = strings.TrimPrefix(s, "sha256:")
	}
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func impactEvidenceHasValidHash(values ...string) bool {
	for _, value := range values {
		if validImpactHashValue(value) {
			return true
		}
	}
	return false
}

type impactEvidenceIndex struct {
	ctx               context.Context
	st                *store.Store
	engagementID      string
	redact            func(string) string
	inScope           map[string]bool
	hasHash           map[string]bool
	knownLocal        map[string]bool
	capturesByFinding map[string][]string
	foreignLoaded     bool
	foreign           map[string]bool
}

func newImpactEvidenceIndex(ctx context.Context, st *store.Store, engagementID string, red func(string) string) (*impactEvidenceIndex, error) {
	idx := &impactEvidenceIndex{
		ctx: ctx, st: st, engagementID: engagementID, redact: red,
		inScope: map[string]bool{}, hasHash: map[string]bool{},
		knownLocal: map[string]bool{}, capturesByFinding: map[string][]string{},
		foreign: map[string]bool{},
	}
	domainEvidence, err := st.ListEvidenceByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("%w: list evidence", ErrImpactScoreMalformed)
	}
	for _, ev := range domainEvidence {
		if ev.EngagementID != engagementID {
			return nil, ErrImpactScoreCrossEngagement
		}
		if ev.ID == "" || !safeImpactRef(red, ev.ID) {
			continue
		}
		idx.inScope[ev.ID] = true
		idx.knownLocal[ev.ID] = true
		if validImpactHashValue(ev.SHA256) {
			idx.hasHash[ev.ID] = true
		}
	}
	captures, err := st.ListEvidenceCaptures(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("%w: list evidence captures", ErrImpactScoreMalformed)
	}
	for _, cap := range captures {
		if cap.EngagementID != engagementID {
			return nil, ErrImpactScoreCrossEngagement
		}
		if cap.ID == "" || !safeImpactRef(red, cap.ID) {
			continue
		}
		idx.inScope[cap.ID] = true
		idx.knownLocal[cap.ID] = true
		if cap.PurgedAt.IsZero() && impactEvidenceHasValidHash(cap.PlaintextSHA256, cap.CiphertextSHA256) {
			idx.hasHash[cap.ID] = true
		}
		if cap.FindingID != "" && cap.PurgedAt.IsZero() {
			idx.capturesByFinding[cap.FindingID] = append(idx.capturesByFinding[cap.FindingID], cap.ID)
		}
	}
	targetEvidence, err := st.ListTargetEvidence(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("%w: list target evidence", ErrImpactScoreMalformed)
	}
	for _, ev := range targetEvidence {
		if ev.EngagementID != engagementID {
			return nil, ErrImpactScoreCrossEngagement
		}
		if ev.ID == "" || !safeImpactRef(red, ev.ID) {
			continue
		}
		idx.inScope[ev.ID] = true
		idx.knownLocal[ev.ID] = true
		if ev.Custody != domain.CustodyPurged &&
			impactEvidenceHasValidHash(ev.PlaintextSHA256, ev.CiphertextSHA256) {
			idx.hasHash[ev.ID] = true
		}
		if ev.FindingID != "" && ev.Custody != domain.CustodyPurged {
			idx.capturesByFinding[ev.FindingID] = append(idx.capturesByFinding[ev.FindingID], ev.ID)
		}
	}
	for findingID := range idx.capturesByFinding {
		idx.capturesByFinding[findingID] = sortedUniqueStrings(idx.capturesByFinding[findingID])
	}
	return idx, nil
}

func (idx *impactEvidenceIndex) markLocal(ids ...string) {
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			idx.knownLocal[id] = true
		}
	}
}

func (idx *impactEvidenceIndex) addForeign(id string) {
	id = strings.TrimSpace(id)
	if id != "" {
		idx.foreign[id] = true
	}
}

func (idx *impactEvidenceIndex) loadForeign() error {
	if idx.foreignLoaded {
		return nil
	}
	engagements, err := idx.st.ListEngagements(idx.ctx)
	if err != nil {
		return fmt.Errorf("%w: list engagements", ErrImpactScoreMalformed)
	}
	for _, eng := range engagements {
		if eng.ID == idx.engagementID {
			continue
		}
		evs, err := idx.st.ListEvidenceByEngagement(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign evidence", ErrImpactScoreMalformed)
		}
		for _, ev := range evs {
			idx.addForeign(ev.ID)
		}
		caps, err := idx.st.ListEvidenceCaptures(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign captures", ErrImpactScoreMalformed)
		}
		for _, cap := range caps {
			idx.addForeign(cap.ID)
		}
		targets, err := idx.st.ListTargetEvidence(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign target evidence", ErrImpactScoreMalformed)
		}
		for _, ev := range targets {
			idx.addForeign(ev.ID)
		}
		findings, err := idx.st.ListFindingsByEngagement(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign findings", ErrImpactScoreMalformed)
		}
		for _, f := range findings {
			idx.addForeign(f.ID)
		}
		chains, err := idx.st.ListFindingChainsByEngagement(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign chains", ErrImpactScoreMalformed)
		}
		for _, chain := range chains {
			idx.addForeign(chain.ID)
		}
		proofs, err := idx.st.ListImpactProofs(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign impact proofs", ErrImpactScoreMalformed)
		}
		for _, proof := range proofs {
			idx.addForeign(proof.ID)
		}
		runs, err := idx.st.ListCryptoProofRuns(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign crypto runs", ErrImpactScoreMalformed)
		}
		for _, run := range runs {
			idx.addForeign(run.ID)
			transfers, err := idx.st.ListCryptoTransfersByProofRun(idx.ctx, run.ID)
			if err != nil {
				return fmt.Errorf("%w: list foreign crypto transfers", ErrImpactScoreMalformed)
			}
			for _, transfer := range transfers {
				idx.addForeign(transfer.ID)
				txRows, err := idx.st.ListCryptoTxEvidence(idx.ctx, transfer.ID)
				if err != nil {
					return fmt.Errorf("%w: list foreign crypto tx evidence", ErrImpactScoreMalformed)
				}
				for _, tx := range txRows {
					idx.addForeign(tx.ID)
				}
			}
		}
		items, err := idx.st.ListCampaignCoverageItems(idx.ctx, eng.ID)
		if err != nil {
			return fmt.Errorf("%w: list foreign coverage items", ErrImpactScoreMalformed)
		}
		for _, item := range items {
			idx.addForeign(item.ID)
		}
	}
	idx.foreignLoaded = true
	return nil
}

// checkForeignRefs rejects any reference to a known foreign-engagement entity
// (evidence, capture, finding, chain, impact proof, crypto run, transfer, tx
// evidence or coverage item) with the generic cross-engagement error. Unknown
// IDs are left for the caller to exclude/fail closed and never emitted.
func (idx *impactEvidenceIndex) checkForeignRefs(refs []string) error {
	foreignChecked := false
	for _, raw := range refs {
		ref := strings.TrimSpace(raw)
		if ref == "" || !safeImpactRef(idx.redact, ref) {
			continue
		}
		if idx.inScope[ref] || idx.knownLocal[ref] {
			continue
		}
		if !foreignChecked {
			if err := idx.loadForeign(); err != nil {
				return err
			}
			foreignChecked = true
		}
		if idx.foreign[ref] {
			return ErrImpactScoreCrossEngagement
		}
	}
	return nil
}

// resolveRefs validates referenced evidence IDs fail-closed:
//   - foreign-engagement entity IDs reject with ErrImpactScoreCrossEngagement;
//   - local non-evidence entity IDs, malformed/redacted/unknown IDs are
//     excluded (never emitted) and never satisfy the evidence requirement;
//   - in-scope evidence IDs are returned sorted/deduped with hasHash reporting
//     whether at least one resolves to a non-purged evidence row with a valid
//     evidence hash.
func (idx *impactEvidenceIndex) resolveRefs(refs []string) ([]string, bool, error) {
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	hasHashAny := false
	foreignChecked := false
	for _, raw := range refs {
		ref := strings.TrimSpace(raw)
		if ref == "" || !safeImpactRef(idx.redact, ref) {
			continue
		}
		if idx.inScope[ref] {
			if !seen[ref] {
				seen[ref] = true
				out = append(out, ref)
			}
			if idx.hasHash[ref] {
				hasHashAny = true
			}
			continue
		}
		if idx.knownLocal[ref] {
			// Known local non-evidence entity IDs are not evidence refs.
			continue
		}
		if !foreignChecked {
			if err := idx.loadForeign(); err != nil {
				return nil, false, err
			}
			foreignChecked = true
		}
		if idx.foreign[ref] {
			return nil, false, ErrImpactScoreCrossEngagement
		}
		// Unknown/unresolvable refs are never emitted and never satisfy the
		// evidence requirement.
	}
	sort.Strings(out)
	return out, hasHashAny, nil
}

func parseImpactStringArray(raw, field string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return []string{}, nil
	}
	var values []string
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return nil, fmt.Errorf("%w: invalid %s", ErrImpactScoreMalformed, field)
	}
	return values, nil
}

func parseImpactChainRecordEvidenceIDs(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return []string{}, nil
	}
	var record struct {
		EvidenceIDs []string `json:"evidence_ids"`
	}
	if err := json.Unmarshal([]byte(trimmed), &record); err != nil {
		return nil, fmt.Errorf("%w: invalid chain verification record", ErrImpactScoreMalformed)
	}
	return record.EvidenceIDs, nil
}

func coverageMetadataProofRunID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return "", nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return "", fmt.Errorf("%w: invalid coverage metadata", ErrImpactScoreMalformed)
	}
	rawID, ok := obj["proof_run_id"]
	if !ok {
		return "", nil
	}
	id, ok := rawID.(string)
	if !ok || strings.TrimSpace(id) == "" {
		return "", fmt.Errorf("%w: invalid coverage proof_run_id", ErrImpactScoreMalformed)
	}
	return strings.TrimSpace(id), nil
}

func trustedPlatformGoalItem(item domain.CampaignCoverageItem) (domain.ImpactGoalV4, bool) {
	// Canonical platform-goal identity relies only on server-managed markers
	// and canonical platform item IDs (coverageItemPlatformGoal). Source is
	// candidate-writable via AddCandidate refresh and must never hide or
	// expose operator-confirmed platform goal trust.
	return coverageItemPlatformGoal(item)
}

func isV5CryptoGoal(goal string) bool {
	return goal == ImpactSecretPrivateKeyFlagExfil || goal == ImpactCryptoWalletCompromiseSweep
}

func impactSeverityBase(severity domain.Severity) float64 {
	switch severity {
	case domain.SeverityInfo:
		return 1
	case domain.SeverityLow:
		return 2
	case domain.SeverityMedium:
		return 3
	case domain.SeverityHigh:
		return 4
	case domain.SeverityCritical:
		return 5
	default:
		return 0
	}
}

func impactGoalForProofKind(kind domain.ProofKind) string {
	switch kind {
	case domain.ProofKeyDiscovery, domain.ProofWalletInspection:
		return ImpactSecretPrivateKeyFlagExfil
	case domain.ProofLabSweep, domain.ProofLiveSweep:
		return ImpactCryptoWalletCompromiseSweep
	default:
		return ""
	}
}

type impactPlatformGoalState struct {
	proven      bool
	proofIDs    []string
	evidenceIDs []string
}

type impactScoreData struct {
	st              *store.Store
	engagementID    string
	redact          func(string) string
	evidence        *impactEvidenceIndex
	model           normalizedImpactModel
	goals           []string
	goalSet         map[string]bool
	withdrawnIDs    map[string]bool
	withdrawnKeys   map[string]bool
	waiverPresent   bool
	items           []domain.CampaignCoverageItem
	findings        []domain.Finding
	findingByID     map[string]domain.Finding
	chains          []domain.FindingChain
	chainSteps      map[string][]domain.FindingChainStep
	proofs          []domain.ImpactProof
	proofRuns       []domain.CryptoProofRun
	proofRunByID    map[string]domain.CryptoProofRun
	transfersByRun  map[string][]domain.CryptoAssetTransfer
	txEvidenceByID  map[string][]domain.CryptoTxEvidence
	runEvidenceRefs map[string][]string
	runRefs         map[string][]string
	runVerified     map[string]bool
	runGoal         map[string]string
	platformProofs  map[string]impactPlatformGoalState
}

func (e *impactScoreData) markLocalIDs() {
	for _, item := range e.items {
		e.evidence.markLocal(item.ID)
	}
	for _, f := range e.findings {
		e.evidence.markLocal(f.ID)
	}
	for _, chain := range e.chains {
		e.evidence.markLocal(chain.ID)
		for _, step := range e.chainSteps[chain.ID] {
			e.evidence.markLocal(step.ID)
		}
	}
	for _, proof := range e.proofs {
		e.evidence.markLocal(proof.ID)
	}
	for _, run := range e.proofRuns {
		e.evidence.markLocal(run.ID)
		for _, transfer := range e.transfersByRun[run.ID] {
			e.evidence.markLocal(transfer.ID)
			for _, tx := range e.txEvidenceByID[transfer.ID] {
				e.evidence.markLocal(tx.ID)
			}
		}
	}
}

func (e *impactScoreData) checkFindingRefs(ctx context.Context, ids []string) error {
	if err := e.evidence.checkForeignRefs(ids); err != nil {
		return err
	}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := e.findingByID[id]; ok {
			continue
		}
		f, err := e.st.GetFinding(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: load referenced finding", ErrImpactScoreMalformed)
		}
		if f.EngagementID != e.engagementID {
			return ErrImpactScoreCrossEngagement
		}
	}
	return nil
}

func (d *impactScoreData) verifiedCryptoRunInfo(ctx context.Context, runID string) (bool, string, error) {
	if err := d.evidence.checkForeignRefs([]string{runID}); err != nil {
		return false, "", err
	}
	if verified, ok := d.runVerified[runID]; ok {
		return verified, d.runGoal[runID], nil
	}
	fetched, err := d.st.GetCryptoProofRun(ctx, runID)
	if errors.Is(err, store.ErrNotFound) {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("%w: load crypto proof run", ErrImpactScoreMalformed)
	}
	if fetched.EngagementID != d.engagementID {
		return false, "", ErrImpactScoreCrossEngagement
	}
	if err := fetched.Validate(); err != nil {
		return false, "", fmt.Errorf("%w: invalid crypto proof run", ErrImpactScoreMalformed)
	}
	rawRefs, err := parseImpactStringArray(fetched.EvidenceRefsJSON, "crypto proof run evidence_refs_json")
	if err != nil {
		return false, "", err
	}
	refs, hasHash, err := d.evidence.resolveRefs(rawRefs)
	if err != nil {
		return false, "", err
	}
	verified := proofVerifiedByVerifier(fetched) && len(refs) > 0 && hasHash
	return verified, impactGoalForProofKind(fetched.Kind), nil
}

func (s *CoverageService) computeImpactReadModel(ctx context.Context, engagementID string, model ImpactValueModel) (ImpactScore, error) {
	st, err := s.requireStore()
	if err != nil {
		return ImpactScore{}, err
	}
	if ctx == nil {
		return ImpactScore{}, errors.New("campaign impact score: context is required")
	}
	if err := ctx.Err(); err != nil {
		return ImpactScore{}, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" || len(engagementID) > 512 {
		return ImpactScore{}, fmt.Errorf("%w: engagement_id is required", ErrImpactScoreMalformed)
	}
	normalizedModel, err := normalizeImpactModel(model)
	if err != nil {
		return ImpactScore{}, err
	}
	if _, err := st.GetEngagement(ctx, engagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ImpactScore{}, store.ErrNotFound
		}
		return ImpactScore{}, fmt.Errorf("%w: load engagement", ErrImpactScoreMalformed)
	}
	red := s.readRedactor()
	redactFn := red.RedactString
	evidenceIndex, err := newImpactEvidenceIndex(ctx, st, engagementID, redactFn)
	if err != nil {
		return ImpactScore{}, err
	}

	data := &impactScoreData{
		st: st, engagementID: engagementID, redact: redactFn, evidence: evidenceIndex,
		model: normalizedModel, goalSet: map[string]bool{},
		withdrawnIDs: map[string]bool{}, withdrawnKeys: map[string]bool{},
		findingByID: map[string]domain.Finding{}, chainSteps: map[string][]domain.FindingChainStep{},
		proofRunByID:    map[string]domain.CryptoProofRun{},
		transfersByRun:  map[string][]domain.CryptoAssetTransfer{},
		txEvidenceByID:  map[string][]domain.CryptoTxEvidence{},
		runEvidenceRefs: map[string][]string{},
		runRefs:         map[string][]string{},
		runVerified:     map[string]bool{},
		runGoal:         map[string]string{},
		platformProofs:  map[string]impactPlatformGoalState{},
	}

	// Operator-approved brief is the only source of V3 goals.
	brief, err := st.GetLatestApprovedCampaignBrief(ctx, engagementID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return ImpactScore{}, fmt.Errorf("%w: load approved brief", ErrImpactScoreMalformed)
	}
	if err == nil && brief != nil {
		if brief.EngagementID != engagementID {
			return ImpactScore{}, ErrImpactScoreCrossEngagement
		}
		if err := brief.Validate(); err != nil {
			return ImpactScore{}, fmt.Errorf("%w: invalid approved brief", ErrImpactScoreMalformed)
		}
		approvedGoals, invalidGoals, ok := parseBriefImpactGoals(brief)
		if !ok || len(invalidGoals) > 0 {
			return ImpactScore{}, fmt.Errorf("%w: invalid approved brief impact goals", ErrImpactScoreMalformed)
		}
		for goal := range approvedGoals {
			data.goalSet[goal] = true
		}
		data.withdrawnIDs, data.withdrawnKeys = parseWithdrawnSets(brief)
	}
	// Operator waiver state only affects skipped goal gap classification.
	if state, stateErr := st.GetCampaignState(ctx, engagementID); stateErr == nil && state != nil {
		if state.EngagementID != engagementID {
			return ImpactScore{}, ErrImpactScoreCrossEngagement
		}
		data.waiverPresent = hasRecordedWaiver(state.WaiverJSON)
	} else if stateErr != nil && !errors.Is(stateErr, store.ErrNotFound) {
		return ImpactScore{}, fmt.Errorf("%w: load campaign state", ErrImpactScoreMalformed)
	}

	// Coverage ledger (trusted V4 platform goals are operator/coverage goals).
	items, err := st.ListCampaignCoverageItems(ctx, engagementID)
	if err != nil {
		return ImpactScore{}, fmt.Errorf("%w: list coverage items", ErrImpactScoreMalformed)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	for _, item := range items {
		if item.EngagementID != engagementID {
			return ImpactScore{}, ErrImpactScoreCrossEngagement
		}
		if err := item.Validate(); err != nil {
			return ImpactScore{}, fmt.Errorf("%w: invalid coverage item", ErrImpactScoreMalformed)
		}
		if item.Kind == domain.CoverageImpactGoal {
			dedupe := strings.TrimSpace(item.DedupeKey)
			if !ValidImpactGoal(dedupe) && !domain.ImpactGoalV4(dedupe).Valid() {
				return ImpactScore{}, fmt.Errorf("%w: unknown coverage impact goal", ErrImpactScoreMalformed)
			}
			if goal, trusted := trustedPlatformGoalItem(item); trusted &&
				!data.withdrawnIDs[item.ID] && !data.withdrawnKeys[item.DedupeKey] {
				data.goalSet[string(goal)] = true
			}
		}
	}
	data.items = items
	data.goals = make([]string, 0, len(data.goalSet))
	for goal := range data.goalSet {
		data.goals = append(data.goals, goal)
	}
	sort.Strings(data.goals)

	// Findings.
	findings, err := st.ListFindingsByEngagement(ctx, engagementID)
	if err != nil {
		return ImpactScore{}, fmt.Errorf("%w: list findings", ErrImpactScoreMalformed)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	for _, f := range findings {
		if f.EngagementID != engagementID {
			return ImpactScore{}, ErrImpactScoreCrossEngagement
		}
		if err := f.Validate(); err != nil {
			return ImpactScore{}, fmt.Errorf("%w: invalid finding", ErrImpactScoreMalformed)
		}
		data.findings = append(data.findings, f)
		data.findingByID[f.ID] = f
	}

	// Finding chains and steps.
	chains, err := st.ListFindingChainsByEngagement(ctx, engagementID)
	if err != nil {
		return ImpactScore{}, fmt.Errorf("%w: list chains", ErrImpactScoreMalformed)
	}
	sort.Slice(chains, func(i, j int) bool { return chains[i].ID < chains[j].ID })
	for _, chain := range chains {
		if chain.EngagementID != engagementID {
			return ImpactScore{}, ErrImpactScoreCrossEngagement
		}
		if err := chain.Validate(); err != nil {
			return ImpactScore{}, fmt.Errorf("%w: invalid chain", ErrImpactScoreMalformed)
		}
		steps, err := st.ListFindingChainSteps(ctx, chain.ID)
		if err != nil {
			return ImpactScore{}, fmt.Errorf("%w: list chain steps", ErrImpactScoreMalformed)
		}
		sort.Slice(steps, func(i, j int) bool {
			if steps[i].Seq != steps[j].Seq {
				return steps[i].Seq < steps[j].Seq
			}
			return steps[i].ID < steps[j].ID
		})
		for _, step := range steps {
			if step.ChainID != chain.ID {
				return ImpactScore{}, fmt.Errorf("%w: chain step ownership invalid", ErrImpactScoreMalformed)
			}
			if err := step.Validate(); err != nil {
				return ImpactScore{}, fmt.Errorf("%w: invalid chain step", ErrImpactScoreMalformed)
			}
			if _, ok := data.findingByID[step.FindingID]; !ok {
				f, err := st.GetFinding(ctx, step.FindingID)
				if errors.Is(err, store.ErrNotFound) {
					return ImpactScore{}, fmt.Errorf("%w: chain step finding missing", ErrImpactScoreMalformed)
				}
				if err != nil {
					return ImpactScore{}, fmt.Errorf("%w: load chain step finding", ErrImpactScoreMalformed)
				}
				if f.EngagementID != engagementID {
					return ImpactScore{}, ErrImpactScoreCrossEngagement
				}
				data.findingByID[f.ID] = *f
			}
		}
		data.chains = append(data.chains, chain)
		data.chainSteps[chain.ID] = steps
	}

	// V4 verified impact proofs.
	proofs, err := st.ListImpactProofs(ctx, engagementID)
	if err != nil {
		return ImpactScore{}, fmt.Errorf("%w: list impact proofs", ErrImpactScoreMalformed)
	}
	sort.Slice(proofs, func(i, j int) bool { return proofs[i].ID < proofs[j].ID })
	for _, proof := range proofs {
		if proof.EngagementID != engagementID {
			return ImpactScore{}, ErrImpactScoreCrossEngagement
		}
		if err := proof.Validate(); err != nil {
			return ImpactScore{}, fmt.Errorf("%w: invalid impact proof", ErrImpactScoreMalformed)
		}
		data.proofs = append(data.proofs, proof)
	}

	// V5 crypto proof runs, transfers and tx evidence. Stored records are
	// consumed as source of truth; no chain/RPC re-verification occurs.
	proofRuns, err := st.ListCryptoProofRuns(ctx, engagementID)
	if err != nil {
		return ImpactScore{}, fmt.Errorf("%w: list crypto proof runs", ErrImpactScoreMalformed)
	}
	sort.Slice(proofRuns, func(i, j int) bool { return proofRuns[i].ID < proofRuns[j].ID })
	for _, run := range proofRuns {
		if run.EngagementID != engagementID {
			return ImpactScore{}, ErrImpactScoreCrossEngagement
		}
		if err := run.Validate(); err != nil {
			return ImpactScore{}, fmt.Errorf("%w: invalid crypto proof run", ErrImpactScoreMalformed)
		}
		runRefs, err := parseImpactStringArray(run.EvidenceRefsJSON, "crypto proof run evidence_refs_json")
		if err != nil {
			return ImpactScore{}, err
		}
		data.runEvidenceRefs[run.ID] = runRefs
		data.proofRuns = append(data.proofRuns, run)
		data.proofRunByID[run.ID] = run
		if strings.TrimSpace(run.KeyFindingID) != "" {
			if f, ok := data.findingByID[run.KeyFindingID]; ok {
				if f.EngagementID != engagementID {
					return ImpactScore{}, ErrImpactScoreCrossEngagement
				}
			} else if fetched, gerr := st.GetFinding(ctx, run.KeyFindingID); gerr == nil {
				if fetched.EngagementID != engagementID {
					return ImpactScore{}, ErrImpactScoreCrossEngagement
				}
			} else if !errors.Is(gerr, store.ErrNotFound) {
				return ImpactScore{}, fmt.Errorf("%w: load crypto proof finding", ErrImpactScoreMalformed)
			}
		}
		transfers, err := st.ListCryptoTransfersByProofRun(ctx, run.ID)
		if err != nil {
			return ImpactScore{}, fmt.Errorf("%w: list crypto transfers", ErrImpactScoreMalformed)
		}
		sort.Slice(transfers, func(i, j int) bool { return transfers[i].ID < transfers[j].ID })
		for _, transfer := range transfers {
			if transfer.EngagementID != engagementID {
				return ImpactScore{}, ErrImpactScoreCrossEngagement
			}
			if transfer.ProofRunID != run.ID {
				return ImpactScore{}, fmt.Errorf("%w: crypto transfer proof run mismatch", ErrImpactScoreMalformed)
			}
			if err := transfer.Validate(); err != nil {
				return ImpactScore{}, fmt.Errorf("%w: invalid crypto transfer", ErrImpactScoreMalformed)
			}
			txRows, err := st.ListCryptoTxEvidence(ctx, transfer.ID)
			if err != nil {
				return ImpactScore{}, fmt.Errorf("%w: list crypto tx evidence", ErrImpactScoreMalformed)
			}
			sort.Slice(txRows, func(i, j int) bool { return txRows[i].ID < txRows[j].ID })
			for _, tx := range txRows {
				if tx.TransferID != transfer.ID {
					return ImpactScore{}, fmt.Errorf("%w: crypto tx evidence transfer mismatch", ErrImpactScoreMalformed)
				}
				if tx.ProofRunID != "" && tx.ProofRunID != run.ID {
					return ImpactScore{}, fmt.Errorf("%w: crypto tx evidence proof run mismatch", ErrImpactScoreMalformed)
				}
				if err := tx.Validate(); err != nil {
					return ImpactScore{}, fmt.Errorf("%w: invalid crypto tx evidence", ErrImpactScoreMalformed)
				}
			}
			data.transfersByRun[run.ID] = append(data.transfersByRun[run.ID], transfer)
			data.txEvidenceByID[transfer.ID] = txRows
		}
	}

	data.markLocalIDs()

	// Resolve V5 proof run evidence refs/hashes once for component and
	// coverage-metadata binding checks. Stored verified runs remain source of
	// truth via proofVerifiedByVerifier, but require non-empty validated
	// in-scope evidence refs with valid hashes.
	for _, run := range data.proofRuns {
		refs, hasHash, err := data.evidence.resolveRefs(data.runEvidenceRefs[run.ID])
		if err != nil {
			return ImpactScore{}, err
		}
		data.runRefs[run.ID] = refs
		data.runGoal[run.ID] = impactGoalForProofKind(run.Kind)
		data.runVerified[run.ID] = proofVerifiedByVerifier(&run) && len(refs) > 0 && hasHash
	}

	// Canonical V4 platform proof state per V4 goal (RequireProof semantics).
	for _, goal := range data.goals {
		parsed := domain.ImpactGoalV4(goal)
		if !parsed.Valid() {
			continue
		}
		proven, proofIDs, evidenceIDs, err := platformGoalProofState(ctx, st, engagementID, parsed)
		if err != nil {
			return ImpactScore{}, fmt.Errorf("%w: platform goal proof state", ErrImpactScoreMalformed)
		}
		data.platformProofs[goal] = impactPlatformGoalState{
			proven: proven, proofIDs: sortedUniqueStrings(proofIDs),
			evidenceIDs: sortedUniqueStrings(evidenceIDs),
		}
	}

	components, err := data.buildComponents(ctx, redactFn)
	if err != nil {
		return ImpactScore{}, err
	}
	missing, err := data.buildGoalGaps(ctx)
	if err != nil {
		return ImpactScore{}, err
	}

	verifiedImpact := 0.0
	candidateImpact := 0.0
	for _, comp := range components {
		if comp.Verified {
			verifiedImpact += comp.Weight
		} else {
			candidateImpact += comp.Weight
		}
	}
	score := ImpactScore{
		EngagementID:   engagementID,
		Goals:          append([]string{}, data.goals...),
		VerifiedImpact: verifiedImpact, CandidateImpact: candidateImpact,
		Components: components, Missing: missing,
		ComputedAt: s.now(),
	}
	return score, nil
}

type componentBuilder struct {
	items  map[string]ImpactComponent
	model  normalizedImpactModel
	redact func(string) string
}

func newComponentBuilder(model normalizedImpactModel, redact func(string) string) *componentBuilder {
	return &componentBuilder{items: map[string]ImpactComponent{}, model: model, redact: redact}
}

func (b *componentBuilder) add(kind, refID, source string, verified bool, baseWeight float64, evidenceRefs []string, keys []string) error {
	if kind == "" || source == "" || refID == "" || !safeImpactRef(b.redact, refID) {
		return fmt.Errorf("%w: invalid component identity", ErrImpactScoreMalformed)
	}
	refs := sortedUniqueStrings(evidenceRefs)
	if refs == nil {
		refs = []string{}
	}
	weight := b.model.weight(baseWeight, keys)
	if math.IsNaN(weight) || math.IsInf(weight, 0) || weight < 0 {
		return fmt.Errorf("%w: invalid component weight", ErrImpactScoreMalformed)
	}
	if weight > MaxImpactComponentWeight {
		weight = MaxImpactComponentWeight
	}
	comp := ImpactComponent{
		RefID: refID, Kind: kind, Source: source, Verified: verified,
		Weight: weight, EvidenceRefs: refs,
	}
	key := kind + "\x00" + refID + "\x00" + source
	if existing, ok := b.items[key]; ok {
		// Deterministic duplicate merge: evidence refs union; a verified record
		// is never tainted by a candidate observation.
		merged := append(append([]string{}, existing.EvidenceRefs...), comp.EvidenceRefs...)
		existing.EvidenceRefs = sortedUniqueStrings(merged)
		if existing.EvidenceRefs == nil {
			existing.EvidenceRefs = []string{}
		}
		if !existing.Verified && comp.Verified {
			existing.Verified = true
			existing.Weight = comp.Weight
		} else if comp.Weight > existing.Weight {
			existing.Weight = comp.Weight
		}
		b.items[key] = existing
		return nil
	}
	b.items[key] = comp
	return nil
}

func (b *componentBuilder) sorted() []ImpactComponent {
	out := make([]ImpactComponent, 0, len(b.items))
	for _, comp := range b.items {
		comp.EvidenceRefs = append([]string{}, comp.EvidenceRefs...)
		if comp.EvidenceRefs == nil {
			comp.EvidenceRefs = []string{}
		}
		out = append(out, comp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RefID != out[j].RefID {
			return out[i].RefID < out[j].RefID
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Source < out[j].Source
	})
	return out
}

func (d *impactScoreData) buildComponents(ctx context.Context, red func(string) string) ([]ImpactComponent, error) {
	st := d.st
	engine := newComponentBuilder(d.model, red)

	// Validate every coverage row's references fail-closed even for rows that
	// are not impact components: a foreign-engagement evidence/finding ID is
	// always rejected, never silently ignored.
	for _, item := range d.items {
		rawRefs, err := parseImpactStringArray(item.EvidenceRefsJSON, "coverage evidence_refs_json")
		if err != nil {
			return nil, err
		}
		if _, _, err := d.evidence.resolveRefs(rawRefs); err != nil {
			return nil, err
		}
		findingIDs, err := parseImpactStringArray(item.FindingIDsJSON, "coverage finding_ids_json")
		if err != nil {
			return nil, err
		}
		if err := d.checkFindingRefs(ctx, findingIDs); err != nil {
			return nil, err
		}
	}

	// Findings: only verified status + sealed linked evidence with a hash
	// counts as verified; candidate/unverified findings never verify.
	for _, f := range d.findings {
		if f.Status == domain.FindingStatusRejected {
			continue
		}
		refSet := map[string]bool{}
		hasHash := false
		evs, err := st.ListEvidenceByFinding(ctx, f.ID)
		if err != nil {
			return nil, fmt.Errorf("%w: list finding evidence", ErrImpactScoreMalformed)
		}
		for _, ev := range evs {
			if ev.EngagementID != d.engagementID {
				return nil, ErrImpactScoreCrossEngagement
			}
			if err := ev.Validate(); err != nil {
				return nil, fmt.Errorf("%w: invalid finding evidence", ErrImpactScoreMalformed)
			}
			if strings.TrimSpace(ev.ID) == "" || !safeImpactRef(red, ev.ID) {
				continue
			}
			refSet[ev.ID] = true
			if validImpactHashValue(ev.SHA256) {
				hasHash = true
			}
		}
		for _, capID := range d.evidence.capturesByFinding[f.ID] {
			refSet[capID] = true
			if d.evidence.hasHash[capID] {
				hasHash = true
			}
		}
		refs := sortedStringSet(refSet)
		verified := f.Status == domain.FindingStatusVerified && hasHash && len(refs) > 0
		assetIDs, err := parseImpactStringArray(f.AffectedAssetIDsJSON, "finding affected_asset_ids_json")
		if err != nil {
			return nil, err
		}
		keys := append([]string{f.ID, f.RunID, f.NodeID}, assetIDs...)
		if err := engine.add(impactCompKindFinding, f.ID, impactCompSourceFinding,
			verified, impactSeverityBase(f.Severity), refs, keys); err != nil {
			return nil, err
		}
	}

	// U8 chains: only stored verified chains with validated evidence refs and
	// hashes count; candidate chains use stored ChainSeverity only (never
	// advisory ProposedSeverity).
	for _, chain := range d.chains {
		if chain.Status == domain.FindingChainStatusRejected {
			continue
		}
		recordRefs, err := parseImpactChainRecordEvidenceIDs(chain.VerificationRecordJSON)
		if err != nil {
			return nil, err
		}
		refs, hasHash, err := d.evidence.resolveRefs(recordRefs)
		if err != nil {
			return nil, err
		}
		verified := chain.Status == domain.FindingChainStatusVerified && len(refs) > 0 && hasHash
		steps := d.chainSteps[chain.ID]
		keys := []string{chain.ID, chain.RunID, chain.ProvenanceNode}
		for _, step := range steps {
			keys = append(keys, step.FindingID)
			if f, ok := d.findingByID[step.FindingID]; ok {
				assetIDs, perr := parseImpactStringArray(f.AffectedAssetIDsJSON, "finding affected_asset_ids_json")
				if perr != nil {
					return nil, perr
				}
				keys = append(keys, assetIDs...)
			}
		}
		if err := engine.add(impactCompKindChain, chain.ID, impactCompSourceChain,
			verified, impactSeverityBase(chain.ChainSeverity)*2, refs, keys); err != nil {
			return nil, err
		}
	}

	// V4 impact proofs: stored verified proof + target evidence of a required
	// proof kind (canonical targetEvidenceProvesGoal) is the proof gate.
	for _, proof := range d.proofs {
		if proof.Status == domain.ImpactProofRejected {
			continue
		}
		if err := d.evidence.checkForeignRefs(proof.EvidenceIDs); err != nil {
			return nil, err
		}
		refSet := map[string]bool{}
		hasHash := false
		proves := false
		required := proof.Goal.RequiredEvidence()
		for _, evID := range proof.EvidenceIDs {
			ev, err := st.GetTargetEvidence(ctx, evID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("%w: load impact proof evidence", ErrImpactScoreMalformed)
			}
			if ev.EngagementID != d.engagementID {
				return nil, ErrImpactScoreCrossEngagement
			}
			if !safeImpactRef(red, ev.ID) {
				continue
			}
			refSet[ev.ID] = true
			if ev.Custody != domain.CustodyPurged &&
				impactEvidenceHasValidHash(ev.PlaintextSHA256, ev.CiphertextSHA256) {
				hasHash = true
			}
			if targetEvidenceProvesGoal(*ev, d.engagementID, required) {
				proves = true
			}
		}
		refs := sortedStringSet(refSet)
		verified := proof.Status == domain.ImpactProofVerified && proves && hasHash && len(refs) > 0
		keys := []string{proof.ID, proof.TargetRef, string(proof.Goal), proof.Kind}
		if err := engine.add(impactCompKindImpactProof, proof.ID, impactCompSourceV4Proof,
			verified, 5, refs, keys); err != nil {
			return nil, err
		}
	}

	// Coverage impact_goal items: only operator goal set entries; V4 platform
	// goals require canonical proof state, V3 goals require trusted status +
	// resolved evidence hashes (and verified V5 proof when metadata binds one).
	for _, item := range d.items {
		if item.Kind != domain.CoverageImpactGoal {
			continue
		}
		if d.withdrawnIDs[item.ID] || d.withdrawnKeys[item.DedupeKey] {
			continue
		}
		goal := strings.TrimSpace(item.DedupeKey)
		if !d.goalSet[goal] {
			continue
		}
		rawRefs, err := parseImpactStringArray(item.EvidenceRefsJSON, "coverage evidence_refs_json")
		if err != nil {
			return nil, err
		}
		refs, hasHash, err := d.evidence.resolveRefs(rawRefs)
		if err != nil {
			return nil, err
		}
		findingIDs, err := parseImpactStringArray(item.FindingIDsJSON, "coverage finding_ids_json")
		if err != nil {
			return nil, err
		}
		if err := d.checkFindingRefs(ctx, findingIDs); err != nil {
			return nil, err
		}
		platformGoal, isPlatform := trustedPlatformGoalItem(item)
		verified := false
		keys := []string{item.ID, goal, item.NodeID}
		if isPlatform && platformGoal.Valid() {
			state := d.platformProofs[string(platformGoal)]
			proofEvidenceRefs, proofHasHash, err := d.evidence.resolveRefs(state.evidenceIDs)
			if err != nil {
				return nil, err
			}
			refs = sortedUniqueStrings(append(refs, proofEvidenceRefs...))
			hasHash = hasHash || proofHasHash
			keys = append(keys, state.proofIDs...)
			if item.Status == domain.CoverageVerified && state.proven && hasHash && len(refs) > 0 {
				verified = true
			}
		} else {
			switch item.Status {
			case domain.CoverageSkipped, domain.CoverageNotVulnerable:
				// Negative/resolved outcomes are not impact components.
				continue
			}
			proofRunID, err := coverageMetadataProofRunID(item.MetadataJSON)
			if err != nil {
				return nil, err
			}
			proofRunOK := true
			if proofRunID != "" {
				if err := d.evidence.checkForeignRefs([]string{proofRunID}); err != nil {
					return nil, err
				}
				// Candidate-writable proof_run_id metadata can only bind a
				// matching V5 crypto goal/run kind; for other goals it is
				// ignored and can never verify/fulfill the goal.
				if isV5CryptoGoal(goal) {
					keys = append(keys, proofRunID)
					verifiedRun, runGoal, err := d.verifiedCryptoRunInfo(ctx, proofRunID)
					if err != nil {
						return nil, err
					}
					if !verifiedRun || runGoal != goal {
						proofRunOK = false
					}
				}
			}
			if item.Status == domain.CoverageVerified && len(refs) > 0 && hasHash && proofRunOK {
				verified = true
			}
		}
		if err := engine.add(impactCompKindCoverageGoal, item.ID, impactCompSourceCoverage,
			verified, 2, refs, keys); err != nil {
			return nil, err
		}
	}

	// V5 crypto proof runs, confirmed transfer records and tx evidence. Stored
	// verified state is trusted as source of truth via proofVerifiedByVerifier;
	// no receipt/tx/hash is re-verified or recomputed.
	for _, run := range d.proofRuns {
		switch run.Status {
		case domain.ProofFailed, domain.ProofBlocked, domain.ProofSkipped, domain.ProofWaived:
			continue
		}
		runRefs := d.runRefs[run.ID]
		// Stored verified CryptoProofRun records are the source of truth;
		// proofVerifiedByVerifier validates the canonical status, trusted
		// verifier mode and intent/plan hashes without re-verifying chain data.
		// Verification additionally requires non-empty validated in-scope
		// evidence refs with valid hashes.
		runVerified := d.runVerified[run.ID]
		goal := d.runGoal[run.ID]
		runKeys := []string{run.ID, run.KeyFindingID, string(run.Chain), string(run.Network), string(run.Kind), goal}
		if err := engine.add(impactCompKindCryptoRun, run.ID, impactCompSourceV5Proof,
			runVerified, 5, runRefs, runKeys); err != nil {
			return nil, err
		}

		for _, transfer := range d.transfersByRun[run.ID] {
			switch transfer.Status {
			case domain.TransferFailed, domain.TransferReverted, domain.TransferSkipped:
				continue
			}
			txRows := d.txEvidenceByID[transfer.ID]
			transferRefs := map[string]bool{}
			transferHasHash := false
			transferEvidenceRefs, transferEvHasHash, err := d.evidence.resolveRefs([]string{transfer.EvidenceID})
			if err != nil {
				return nil, err
			}
			for _, ref := range transferEvidenceRefs {
				transferRefs[ref] = true
			}
			transferHasHash = transferHasHash || transferEvHasHash

			type txCheck struct {
				row      domain.CryptoTxEvidence
				refs     []string
				hasHash  bool
				verified bool
			}
			txChecks := make([]txCheck, 0, len(txRows))
			anyTxVerified := false
			for _, tx := range txRows {
				txRefs, txHasHash, err := d.evidence.resolveRefs([]string{tx.EvidenceID})
				if err != nil {
					return nil, err
				}
				for _, ref := range txRefs {
					transferRefs[ref] = true
				}
				transferHasHash = transferHasHash || txHasHash
				txOK := runVerified &&
					transfer.Status == domain.TransferConfirmed &&
					strings.TrimSpace(transfer.TxHash) != "" &&
					strings.TrimSpace(tx.TxHash) != "" &&
					!tx.VerifiedAt.IsZero() &&
					validImpactHashValue(tx.RawResponseSHA256) &&
					tx.VerificationMode.Valid() &&
					len(txRefs) > 0 && txHasHash
				if txOK {
					anyTxVerified = true
				}
				txChecks = append(txChecks, txCheck{row: tx, refs: txRefs, hasHash: txHasHash, verified: txOK})
			}
			transferRefsList := sortedStringSet(transferRefs)
			transferVerified := runVerified &&
				transfer.Status == domain.TransferConfirmed &&
				strings.TrimSpace(transfer.TxHash) != "" &&
				len(txRows) > 0 && anyTxVerified &&
				len(transferRefsList) > 0 && transferHasHash
			transferKeys := []string{
				transfer.ID, transfer.ProofRunID, transfer.PlanID, transfer.AssetID,
				string(transfer.AssetKind), string(transfer.Chain), string(transfer.Network), goal,
			}
			if err := engine.add(impactCompKindCryptoTxfer, transfer.ID, impactCompSourceV5Proof,
				transferVerified, 3, transferRefsList, transferKeys); err != nil {
				return nil, err
			}
			for _, tx := range txChecks {
				if strings.TrimSpace(tx.row.ID) == "" {
					return nil, fmt.Errorf("%w: missing crypto tx evidence id", ErrImpactScoreMalformed)
				}
				txVerified := transferVerified && tx.verified && tx.hasHash && len(tx.refs) > 0
				txKeys := []string{
					tx.row.ID, tx.row.TransferID, tx.row.ProofRunID, transfer.AssetID,
					string(tx.row.Chain), string(tx.row.Network), goal,
				}
				if err := engine.add(impactCompKindCryptoTxEv, tx.row.ID, impactCompSourceV5Proof,
					txVerified, 2, tx.refs, txKeys); err != nil {
					return nil, err
				}
			}
		}
	}

	return engine.sorted(), nil
}

func (d *impactScoreData) backingRefsForItem(item domain.CampaignCoverageItem, platformState impactPlatformGoalState) ([]string, error) {
	refs := map[string]bool{}
	if safeImpactRef(d.redact, item.ID) {
		refs[item.ID] = true
	}
	rawRefs, err := parseImpactStringArray(item.EvidenceRefsJSON, "coverage evidence_refs_json")
	if err != nil {
		return nil, err
	}
	resolved, _, err := d.evidence.resolveRefs(rawRefs)
	if err != nil {
		return nil, err
	}
	for _, ref := range resolved {
		refs[ref] = true
	}
	for _, id := range platformState.proofIDs {
		if safeImpactRef(d.redact, id) {
			refs[id] = true
		}
	}
	proofEvidence, _, err := d.evidence.resolveRefs(platformState.evidenceIDs)
	if err != nil {
		return nil, err
	}
	for _, ref := range proofEvidence {
		refs[ref] = true
	}
	return sortedStringSet(refs), nil
}

func (d *impactScoreData) buildGoalGaps(ctx context.Context) ([]GoalGap, error) {
	// Index active coverage items by impact goal dedupe key deterministically.
	itemByGoal := map[string]domain.CampaignCoverageItem{}
	for _, item := range d.items {
		if item.Kind != domain.CoverageImpactGoal {
			continue
		}
		if d.withdrawnIDs[item.ID] || d.withdrawnKeys[item.DedupeKey] {
			continue
		}
		goal := strings.TrimSpace(item.DedupeKey)
		if _, exists := itemByGoal[goal]; !exists {
			itemByGoal[goal] = item
		}
	}

	gaps := make([]GoalGap, 0, len(d.goals))
	for _, goal := range d.goals {
		item, hasItem := itemByGoal[goal]
		if !hasItem {
			gaps = append(gaps, GoalGap{Goal: goal, Reason: "impact_goal_missing", BackingRefs: []string{}})
			continue
		}
		platformGoal, isPlatform := trustedPlatformGoalItem(item)
		state := d.platformProofs[goal]
		if isPlatform && platformGoal.Valid() {
			state = d.platformProofs[string(platformGoal)]
		}
		backing, err := d.backingRefsForItem(item, state)
		if err != nil {
			return nil, err
		}
		reason := ""
		switch item.Status {
		case domain.CoverageVerified:
			if isPlatform && platformGoal.Valid() {
				proofRefs, proofHasHash, err := d.evidence.resolveRefs(state.evidenceIDs)
				if err != nil {
					return nil, err
				}
				rawRefs, err := parseImpactStringArray(item.EvidenceRefsJSON, "coverage evidence_refs_json")
				if err != nil {
					return nil, err
				}
				itemRefs, itemHasHash, err := d.evidence.resolveRefs(rawRefs)
				if err != nil {
					return nil, err
				}
				allRefs := append(itemRefs, proofRefs...)
				if !state.proven || !(proofHasHash || itemHasHash) || len(allRefs) == 0 {
					reason = "impact_goal_unproven"
				}
			} else {
				rawRefs, err := parseImpactStringArray(item.EvidenceRefsJSON, "coverage evidence_refs_json")
				if err != nil {
					return nil, err
				}
				refs, hasHash, err := d.evidence.resolveRefs(rawRefs)
				if err != nil {
					return nil, err
				}
				findingIDs, err := parseImpactStringArray(item.FindingIDsJSON, "coverage finding_ids_json")
				if err != nil {
					return nil, err
				}
				if err := d.checkFindingRefs(ctx, findingIDs); err != nil {
					return nil, err
				}
				proofOK := true
				proofRunID, err := coverageMetadataProofRunID(item.MetadataJSON)
				if err != nil {
					return nil, err
				}
				if proofRunID != "" {
					if err := d.evidence.checkForeignRefs([]string{proofRunID}); err != nil {
						return nil, err
					}
					if isV5CryptoGoal(goal) {
						verifiedRun, runGoal, err := d.verifiedCryptoRunInfo(ctx, proofRunID)
						if err != nil {
							return nil, err
						}
						if !verifiedRun || runGoal != goal {
							proofOK = false
						}
					}
				}
				if len(refs) == 0 || !hasHash || !proofOK {
					reason = "impact_goal_unproven"
				}
			}
		case domain.CoverageSkipped:
			// Skipped/waived goals remain reported here with a fixed safe
			// reason because Missing reports the absence of proof-backed
			// verified impact even when ConvergenceAudit treats a valid
			// skip/waiver as coverage resolution.
			if !domain.CoverageSkipReason(item.Reason).Valid() {
				reason = "coverage_invalid_skip_reason"
			} else if ok, gapKind := impactGoalSkippedResolved(item, d.waiverPresent); !ok {
				reason = gapKind
			} else {
				reason = "impact_goal_skipped"
			}
		case domain.CoverageNotVulnerable:
			rawRefs, err := parseImpactStringArray(item.EvidenceRefsJSON, "coverage evidence_refs_json")
			if err != nil {
				return nil, err
			}
			refs, _, err := d.evidence.resolveRefs(rawRefs)
			if err != nil {
				return nil, err
			}
			findingIDs, err := parseImpactStringArray(item.FindingIDsJSON, "coverage finding_ids_json")
			if err != nil {
				return nil, err
			}
			if err := d.checkFindingRefs(ctx, findingIDs); err != nil {
				return nil, err
			}
			if (len(refs) == 0 && len(findingIDs) == 0) || strings.TrimSpace(item.Reason) == "" {
				reason = "impact_goal_unproven"
			} else {
				reason = "impact_goal_not_vulnerable"
			}
		case domain.CoverageUntested, domain.CoverageInProgress, domain.CoverageBlocked:
			reason = "impact_goal_open"
		default:
			return nil, fmt.Errorf("%w: invalid coverage status", ErrImpactScoreMalformed)
		}
		if reason != "" {
			if backing == nil {
				backing = []string{}
			}
			gaps = append(gaps, GoalGap{Goal: goal, Reason: reason, BackingRefs: backing})
		}
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i].Goal < gaps[j].Goal })
	return gaps, nil
}

// ComputeImpactScore returns the deterministic verified/candidate impact
// read-model for engagementID. It is read-only and never mutates campaign
// state, findings, chains, proofs or events. See the file header for
// concurrency, empty-engagement, evidence and cross-engagement contracts.
func (s *CoverageService) ComputeImpactScore(ctx context.Context, engagementID string, model ImpactValueModel) (ImpactScore, error) {
	return s.computeImpactReadModel(ctx, engagementID, model)
}

// GoalGaps returns the missing/proof gap list for the operator-confirmed goal
// set. It shares the exact read-model contract as ComputeImpactScore
// (including fail-closed cross-engagement and malformed-data rejection).
func (s *CoverageService) GoalGaps(ctx context.Context, engagementID string, model ImpactValueModel) ([]GoalGap, error) {
	score, err := s.computeImpactReadModel(ctx, engagementID, model)
	if err != nil {
		return nil, err
	}
	gaps := make([]GoalGap, 0, len(score.Missing))
	for _, gap := range score.Missing {
		copied := gap
		copied.BackingRefs = append([]string{}, gap.BackingRefs...)
		if copied.BackingRefs == nil {
			copied.BackingRefs = []string{}
		}
		gaps = append(gaps, copied)
	}
	return gaps, nil
}

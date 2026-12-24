package ops

// ChaosReport is the sanitized result of a single failure-injection / crash /
// restart drill driven by scripts/ops-chaos.sh. It carries booleans and short
// reasons only — never secrets, paths or raw engagement data. The Go type exists
// so the invariant "a destructive drill is OK only once recovery is proven" is
// unit-tested and cannot be quietly satisfied by a drill that killed a component
// and never verified it came back.
//
// The actual docker/compose failure injection lives in the bash script; this
// file is pure Go on purpose (no docker calls) so the invariant is testable
// without a container runtime.
type ChaosReport struct {
	// Drill names the scenario (e.g. "kill-worker", "restart-dind").
	Drill string `json:"drill"`
	// Killed/Restarted record that the drill actually performed its destructive
	// action: a component was SIGKILL'd and/or restarted. A drill that sets
	// either is "destructive" and must prove recovery to be OK.
	Killed    bool `json:"killed"`
	Restarted bool `json:"restarted"`
	// RecoveryVerified is the drill-specific recovery proof: lease reclaim with a
	// single completion for kill-worker, reconcile for restart-dind, fail-closed
	// with no corruption for disk-full/sqlite-lock, etc.
	RecoveryVerified bool `json:"recovery_verified"`
	// ReadinessOK/QueueOK/ChainOK are the post-recovery system checks: the
	// readiness endpoint is green, the work queue drained/consistent, and the
	// event chain still verifies (no corruption from the injected failure).
	ReadinessOK bool `json:"readiness_ok"`
	QueueOK     bool `json:"queue_ok"`
	ChainOK     bool `json:"chain_ok"`
	// OK is set by Finalize; do not set it by hand.
	OK bool `json:"ok"`
	// Skipped marks a drill that could not run on this host (e.g. it needs
	// privileges unavailable in the dev environment). A skipped drill is never OK
	// — it must not be read as green.
	Skipped bool `json:"skipped"`
	// Reason explains a skip or failure in one line.
	Reason string `json:"reason,omitempty"`
	// Limitations records what the drill could not fully exercise.
	Limitations []string `json:"limitations,omitempty"`
}

// NewChaosReport returns a zero-value report for the named drill. Nothing is OK
// until Finalize is called with recovery evidence filled in.
func NewChaosReport(drill string) ChaosReport {
	return ChaosReport{Drill: drill}
}

// computeOK is the single source of truth for whether a drill passed. A skipped
// drill is never OK. A destructive drill (it killed and/or restarted something)
// is OK only when recovery is proven AND the post-recovery readiness and event
// chain checks pass. A non-destructive drill still has to show readiness, queue
// and chain health.
func (r ChaosReport) computeOK() bool {
	if r.Skipped {
		return false
	}
	if r.Killed || r.Restarted {
		return r.RecoveryVerified && r.ReadinessOK && r.ChainOK
	}
	return r.ReadinessOK && r.QueueOK && r.ChainOK
}

// Finalize sets OK from the recorded evidence via computeOK. It enforces the key
// invariant: a report with Killed (or Restarted) but no recovery evidence has
// OK == false.
func (r *ChaosReport) Finalize() {
	r.OK = r.computeOK()
}

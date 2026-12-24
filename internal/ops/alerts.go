package ops

import (
	"fmt"
	"regexp"
	"sort"
)

// alertMetricRef matches rt_* metric identifiers referenced in a rules file.
var alertMetricRef = regexp.MustCompile(`\brt_[a-zA-Z0-9_:]+`)

// AlertsReport is the result of validating alert rules against the exposition.
type AlertsReport struct {
	OK              bool     `json:"ok"`
	Referenced      int      `json:"referenced"`
	UnknownMetrics  []string `json:"unknown_metrics"`
	KnownMetricUsed int      `json:"known_metric_used"`
}

// ValidateAlertRules extracts every rt_* metric referenced in rulesText and
// checks it against the known exposition metric set. Any reference to a metric
// the exposition does not emit is reported as an error (fail). It needs no
// Prometheus binary. Known is typically metrics.MetricNames().
func ValidateAlertRules(rulesText string, known map[string]bool) (AlertsReport, error) {
	if len(known) == 0 {
		return AlertsReport{}, fmt.Errorf("alerts: empty known-metric set")
	}
	refs := alertMetricRef.FindAllString(rulesText, -1)
	seen := map[string]bool{}
	unknownSet := map[string]bool{}
	usedKnown := 0
	for _, r := range refs {
		if seen[r] {
			continue
		}
		seen[r] = true
		if known[r] {
			usedKnown++
		} else {
			unknownSet[r] = true
		}
	}
	var unknown []string
	for m := range unknownSet {
		unknown = append(unknown, m)
	}
	sort.Strings(unknown)
	return AlertsReport{
		OK:              len(unknown) == 0 && len(seen) > 0,
		Referenced:      len(seen),
		UnknownMetrics:  unknown,
		KnownMetricUsed: usedKnown,
	}, nil
}

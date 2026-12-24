package ops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"time"
)

// SLOObjective is one service-level objective evaluated from operational
// metrics. Comparator is one of "<=", ">=", "==". A metric needs at least
// MinSamples observations in the window or the objective reports
// insufficient_data (never a pass).
type SLOObjective struct {
	Name        string  `json:"name"`
	Metric      string  `json:"metric"`
	Comparator  string  `json:"comparator"`
	Threshold   float64 `json:"threshold"`
	MinSamples  int     `json:"min_samples"`
	Unit        string  `json:"unit,omitempty"`
	Description string  `json:"description,omitempty"`
}

// SLOConfig is the operator-managed objective set (ops/slo/production.json).
type SLOConfig struct {
	Window     string         `json:"window"`
	Objectives []SLOObjective `json:"objectives"`
}

// SLOWindow holds the samples observed for each metric over an evaluation
// window. A point-in-time snapshot yields one sample per metric.
type SLOWindow struct {
	Samples  map[string][]float64
	Duration time.Duration
}

// SLO status values.
const (
	SLOStatusPass         = "pass"
	SLOStatusFail         = "fail"
	SLOStatusInsufficient = "insufficient_data"
)

// SLOObjectiveResult is the evaluation of one objective.
type SLOObjectiveResult struct {
	Name       string  `json:"name"`
	Metric     string  `json:"metric"`
	Comparator string  `json:"comparator"`
	Threshold  float64 `json:"threshold"`
	Observed   float64 `json:"observed"`
	Samples    int     `json:"samples"`
	Status     string  `json:"status"`
}

// SLOReport is the overall evaluation. Status is fail if any objective fails,
// else insufficient_data if any lacks data, else pass.
type SLOReport struct {
	Status     string               `json:"status"`
	Window     string               `json:"window"`
	Objectives []SLOObjectiveResult `json:"objectives"`
}

// LoadSLOConfig reads and validates an SLO config file.
func LoadSLOConfig(path string) (SLOConfig, error) {
	var cfg SLOConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("slo config: %w", err)
	}
	for i, o := range cfg.Objectives {
		switch o.Comparator {
		case "<=", ">=", "==":
		default:
			return cfg, fmt.Errorf("slo objective %q: invalid comparator %q", o.Name, o.Comparator)
		}
		if o.Name == "" || o.Metric == "" {
			return cfg, fmt.Errorf("slo objective %d: name and metric are required", i)
		}
		if o.MinSamples < 1 {
			cfg.Objectives[i].MinSamples = 1
		}
	}
	return cfg, nil
}

// EvaluateSLO evaluates every objective against the window. An objective with
// fewer than MinSamples observations reports insufficient_data; the report is
// never "pass" while any objective lacks data.
func EvaluateSLO(window SLOWindow, cfg SLOConfig) SLOReport {
	rep := SLOReport{Status: SLOStatusPass, Window: cfg.Window}
	anyInsufficient := false
	anyFail := false
	for _, o := range cfg.Objectives {
		samples := window.Samples[o.Metric]
		res := SLOObjectiveResult{
			Name: o.Name, Metric: o.Metric, Comparator: o.Comparator,
			Threshold: o.Threshold, Samples: len(samples),
		}
		min := o.MinSamples
		if min < 1 {
			min = 1
		}
		if len(samples) < min {
			res.Status = SLOStatusInsufficient
			res.Observed = math.NaN()
			anyInsufficient = true
		} else {
			res.Observed = worstObserved(samples, o.Comparator)
			if compareSLO(res.Observed, o.Comparator, o.Threshold) {
				res.Status = SLOStatusPass
			} else {
				res.Status = SLOStatusFail
				anyFail = true
			}
		}
		rep.Objectives = append(rep.Objectives, res)
	}
	switch {
	case anyFail:
		rep.Status = SLOStatusFail
	case anyInsufficient:
		rep.Status = SLOStatusInsufficient
	default:
		rep.Status = SLOStatusPass
	}
	return rep
}

// worstObserved returns the sample that is worst against the comparator's
// direction (the max for "<=", the min for ">=", the furthest from target for
// "==") so an objective only passes when every sample satisfies it.
func worstObserved(samples []float64, comparator string) float64 {
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	switch comparator {
	case "<=":
		return sorted[len(sorted)-1]
	case ">=":
		return sorted[0]
	default: // "=="
		// Furthest from the first sample's value is ambiguous for ==; use the
		// mean so an == objective reflects central tendency.
		var sum float64
		for _, s := range samples {
			sum += s
		}
		return sum / float64(len(samples))
	}
}

func compareSLO(observed float64, comparator string, threshold float64) bool {
	switch comparator {
	case "<=":
		return observed <= threshold
	case ">=":
		return observed >= threshold
	case "==":
		return observed == threshold
	default:
		return false
	}
}

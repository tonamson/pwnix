package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// FetchEPSSBatch fetches FIRST EPSS scores for up to 100 unique CVE IDs in a
// single request.
func (s *Sources) FetchEPSSBatch(ctx context.Context, cveIDs []string) ([]EPSSEntry, error) {
	client, err := s.client()
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(cveIDs))
	seen := make(map[string]bool, len(cveIDs))
	for _, raw := range cveIDs {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" || seen[id] {
			continue
		}
		if !cveIDRe.MatchString(id) {
			return nil, fmt.Errorf("intel: invalid CVE id %q", raw)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return []EPSSEntry{}, nil
	}
	if len(ids) > maxEPSSBatchIDs {
		return nil, fmt.Errorf("intel: epss batch has %d CVE IDs; maximum is %d", len(ids), maxEPSSBatchIDs)
	}
	base, allowHosts, err := parseSourceBase(pickURL(s.EPSSBaseURL, DefaultEPSSBaseURL))
	if err != nil {
		return nil, err
	}
	endpoint := withQuery(base, url.Values{"cve": {strings.Join(ids, ",")}})
	var payload struct {
		Status     string `json:"status"`
		StatusCode int    `json:"status-code"`
		Data       []struct {
			CVE        string    `json:"cve"`
			EPSS       flexFloat `json:"epss"`
			Percentile flexFloat `json:"percentile"`
			Date       string    `json:"date"`
		} `json:"data"`
	}
	if err := client.DoJSON(ctx, http.MethodGet, endpoint, allowHosts, nil, RequestOptions{}, &payload); err != nil {
		return nil, err
	}
	if strings.TrimSpace(payload.Status) != "" && !strings.EqualFold(strings.TrimSpace(payload.Status), "OK") {
		return nil, fmt.Errorf("intel: epss returned non-OK status %q", truncateUTF8(strings.TrimSpace(payload.Status), 64))
	}
	out := make([]EPSSEntry, 0, len(payload.Data))
	for _, row := range payload.Data {
		id := strings.ToUpper(strings.TrimSpace(row.CVE))
		if id == "" {
			continue
		}
		out = append(out, EPSSEntry{
			CVEID:      id,
			EPSS:       row.EPSS.Float64,
			Percentile: row.Percentile.Float64,
			Date:       strings.TrimSpace(row.Date),
		})
	}
	return out, nil
}

// GetEPSSBatch is an alias for FetchEPSSBatch.
func (s *Sources) GetEPSSBatch(ctx context.Context, cveIDs []string) ([]EPSSEntry, error) {
	return s.FetchEPSSBatch(ctx, cveIDs)
}

type flexFloat struct {
	Float64 float64
}

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		return nil
	}
	s = strings.Trim(s, `"`)
	if s == "" {
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		// Never echo the raw upstream value; it may be attacker-controlled or
		// accidentally secret-looking. DoJSON applies secret redaction too.
		return fmt.Errorf("%w: invalid EPSS number", ErrInvalidJSON)
	}
	f.Float64 = v
	return nil
}

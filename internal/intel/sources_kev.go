package intel

import (
	"context"
	"net/http"
	"strings"
)

// FetchKEV fetches and normalizes the CISA Known Exploited Vulnerabilities
// catalog JSON feed.
func (s *Sources) FetchKEV(ctx context.Context) ([]KEVEntry, error) {
	client, err := s.client()
	if err != nil {
		return nil, err
	}
	endpoint := pickURL(s.KEVURL, DefaultKEVURL)
	_, allowHosts, err := parseSourceBase(endpoint)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Title           string `json:"title"`
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Count           int    `json:"count"`
		Vulnerabilities []struct {
			CVEID                      string   `json:"cveID"`
			VendorProject              string   `json:"vendorProject"`
			Product                    string   `json:"product"`
			VulnerabilityName          string   `json:"vulnerabilityName"`
			DateAdded                  string   `json:"dateAdded"`
			ShortDescription           string   `json:"shortDescription"`
			RequiredAction             string   `json:"requiredAction"`
			DueDate                    string   `json:"dueDate"`
			KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
			Notes                      string   `json:"notes"`
			CWEs                       []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := client.DoJSON(ctx, http.MethodGet, endpoint, allowHosts, nil, RequestOptions{}, &payload); err != nil {
		return nil, err
	}
	out := make([]KEVEntry, 0, len(payload.Vulnerabilities))
	for _, v := range payload.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id == "" {
			continue
		}
		out = append(out, KEVEntry{
			CVEID:       id,
			Vendor:      strings.TrimSpace(v.VendorProject),
			Product:     strings.TrimSpace(v.Product),
			DateAdded:   strings.TrimSpace(v.DateAdded),
			Ransom:      strings.EqualFold(strings.TrimSpace(v.KnownRansomwareCampaignUse), "Known"),
			Notes:       strings.TrimSpace(v.Notes),
			Name:        strings.TrimSpace(v.VulnerabilityName),
			Description: strings.TrimSpace(v.ShortDescription),
			DueDate:     strings.TrimSpace(v.DueDate),
		})
	}
	return out, nil
}

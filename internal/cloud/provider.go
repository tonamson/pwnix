package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ProviderResource is one provider-side cloud resource returned by a fake or
// real cleanup provider endpoint. It never contains secret material.
type ProviderResource struct {
	ID       string            `json:"id"`
	ARN      string            `json:"arn,omitempty"`
	Type     string            `json:"type,omitempty"`
	Name     string            `json:"name,omitempty"`
	Region   string            `json:"region,omitempty"`
	Provider string            `json:"provider,omitempty"`
	Account  string            `json:"account,omitempty"`
	Tags     map[string]string `json:"tags,omitempty"`
	Status   string            `json:"status,omitempty"`
}

// ProviderQuery scopes provider resource list/delete/verify calls to one
// engagement/provider/account/region endpoint resolved by the broker.
type ProviderQuery struct {
	EngagementID string
	Provider     string
	Account      string
	Region       string
	Endpoint     string
}

// ProviderClient is the narrow provider API consumed by the cloud cleanup
// executor. Tests use httptest fake endpoints via HTTPProviderClient or a
// direct fake implementation; no live cloud network is contacted by tests.
type ProviderClient interface {
	ListByTag(ctx context.Context, q ProviderQuery, tagKey, tagValue string) ([]ProviderResource, error)
	Delete(ctx context.Context, q ProviderQuery, resource ProviderResource) error
	Exists(ctx context.Context, q ProviderQuery, resource ProviderResource) (bool, error)
}

// HTTPProviderClient is a TEST/FAKE-PROVIDER-ONLY implementation of the
// cleanup provider contract over a loopback httptest-style endpoint. It is not
// an AWS/Azure/GCP API client and never dials non-loopback provider endpoints:
// production cleanup must wire an explicit authenticated ProviderClient or
// fail closed as unsupported. It performs no retries and never logs request
// bodies or credentials.
type HTTPProviderClient struct {
	Client *http.Client
}

func (c *HTTPProviderClient) client() *http.Client {
	if c != nil && c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func validateProviderEndpoint(endpoint string) (string, error) {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" || trimmed != endpoint || len(trimmed) > 2048 {
		return "", errors.New("cloud provider endpoint is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("cloud provider endpoint is invalid")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("cloud provider endpoint scheme is invalid")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("cloud provider endpoint must not include a path")
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if !loopback {
		return "", errors.New("cloud provider cleanup API unsupported for non-loopback endpoints: fake HTTPProviderClient is loopback-only; wire an explicit ProviderClient")
	}
	return strings.TrimRight(trimmed, "/"), nil
}

func providerQueryValues(q ProviderQuery) url.Values {
	v := url.Values{}
	v.Set("provider", q.Provider)
	v.Set("account", q.Account)
	if q.Region != "" {
		v.Set("region", q.Region)
	}
	v.Set("engagement", q.EngagementID)
	return v
}

// ListByTag calls GET {endpoint}/resources?tag_key=...&tag_value=... and
// strictly decodes the {"resources":[...]} response.
func (c *HTTPProviderClient) ListByTag(ctx context.Context, q ProviderQuery, tagKey, tagValue string) ([]ProviderResource, error) {
	base, err := validateProviderEndpoint(q.Endpoint)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(tagKey) == "" || strings.TrimSpace(tagValue) == "" {
		return nil, errors.New("cloud provider tag key/value is required")
	}
	values := providerQueryValues(q)
	values.Set("tag_key", tagKey)
	values.Set("tag_value", tagValue)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/resources?"+values.Encode(), nil)
	if err != nil {
		return nil, errors.New("cloud provider request invalid")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloud provider list failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("cloud provider list returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, errors.New("cloud provider list read failed")
	}
	var decoded struct {
		Resources []ProviderResource `json:"resources"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		return nil, errors.New("cloud provider list response is invalid")
	}
	if len(decoded.Resources) > 10000 {
		return nil, errors.New("cloud provider list response exceeds bounds")
	}
	return decoded.Resources, nil
}

func resourcePathID(resource ProviderResource) (string, error) {
	id := strings.TrimSpace(resource.ID)
	if id == "" {
		id = strings.TrimSpace(resource.ARN)
	}
	if id == "" {
		return "", errors.New("cloud provider resource id is required")
	}
	if strings.ContainsAny(id, "/?&#\x00\r\n \"'") {
		return "", errors.New("cloud provider resource id is invalid")
	}
	return id, nil
}

// Delete calls DELETE {endpoint}/resources/{id}. 404 is treated as already
// deleted (idempotent cleanup).
func (c *HTTPProviderClient) Delete(ctx context.Context, q ProviderQuery, resource ProviderResource) error {
	base, err := validateProviderEndpoint(q.Endpoint)
	if err != nil {
		return err
	}
	id, err := resourcePathID(resource)
	if err != nil {
		return err
	}
	values := providerQueryValues(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/resources/"+url.PathEscape(id)+"?"+values.Encode(), nil)
	if err != nil {
		return errors.New("cloud provider delete request invalid")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("cloud provider delete failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	return fmt.Errorf("cloud provider delete returned status %d", resp.StatusCode)
}

// Exists verifies resource absence after deletion: 404 => false, 200 => true.
func (c *HTTPProviderClient) Exists(ctx context.Context, q ProviderQuery, resource ProviderResource) (bool, error) {
	base, err := validateProviderEndpoint(q.Endpoint)
	if err != nil {
		return false, err
	}
	id, err := resourcePathID(resource)
	if err != nil {
		return false, err
	}
	values := providerQueryValues(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/resources/"+url.PathEscape(id)+"?"+values.Encode(), nil)
	if err != nil {
		return false, errors.New("cloud provider verify request invalid")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return false, fmt.Errorf("cloud provider verify failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch resp.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
		return true, nil
	default:
		return false, fmt.Errorf("cloud provider verify returned status %d", resp.StatusCode)
	}
}

var _ ProviderClient = (*HTTPProviderClient)(nil)

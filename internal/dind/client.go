// Package dind is a narrow Docker Engine REST client built on the standard
// net/http stack. It talks only to a remote Docker Engine API endpoint (the
// compose "dind" service) and never to a host Docker socket.
package dind

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"pwnix/internal/envx"
)

const (
	defaultDockerHost    = "tcp://dind:2375"
	defaultDockerTCPPort = "2375"
	contentTypeJSON      = "application/json"
	contentTypeTar       = "application/x-tar"
	maxErrorBody         = 4096
	// DefaultLogLimitBytes bounds ContainerLogs output by default.
	DefaultLogLimitBytes int64 = 1 << 20
	// MaxCopyArchiveBytes bounds CopyFromContainer tar streams.
	MaxCopyArchiveBytes int64 = 8 << 20
)

var (
	// ErrConflict is wrapped when Docker reports a 409 conflict (for example,
	// creating a container whose name is already in use).
	ErrConflict = errors.New("dind: conflict")
	// ErrNotFound is wrapped when a requested Docker object does not exist.
	ErrNotFound = errors.New("dind: not found")
)

// APIError reports a non-success HTTP response from the Docker Engine API.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("dind: %s %s: status %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
	}
	return fmt.Sprintf("dind: %s %s: status %d", e.Method, e.Path, e.StatusCode)
}

// Client is a minimal Docker Engine API client.
type Client struct {
	baseURL string
	hc      *http.Client
}

// New creates a client for a Docker Engine base URL. http:// and https://
// URLs are used as-is; tcp://host[:port] URLs are normalized to
// http://host:port with port 2375 when omitted. unix:// and npipe:// endpoints
// and other schemes are rejected. If hc is nil a default client is used.
func New(baseURL string, hc *http.Client) (*Client, error) {
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return nil, errors.New("dind: base URL is required")
	}
	normalized, err := normalizeBaseURL(raw)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{
		baseURL: strings.TrimRight(normalized, "/"),
		hc:      hc,
	}, nil
}

func normalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("dind: parse base URL %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return "", fmt.Errorf("dind: base URL %q must include a host", raw)
		}
		return raw, nil
	case "tcp":
		if u.Hostname() == "" {
			return "", fmt.Errorf("dind: base URL %q must include a host (tcp://host[:port])", raw)
		}
		if u.Path != "" && u.Path != "/" {
			return "", fmt.Errorf("dind: base URL %q must not include a path", raw)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return "", fmt.Errorf("dind: base URL %q must not include a query or fragment", raw)
		}
		port := u.Port()
		if port == "" {
			port = defaultDockerTCPPort
		}
		return "http://" + net.JoinHostPort(u.Hostname(), port), nil
	default:
		return "", fmt.Errorf("dind: unsupported base URL scheme %q: use tcp://, http://, or https://", u.Scheme)
	}
}

// NewFromEnv creates a client from DOCKER_HOST (falling back to PWNIX_DOCKER_HOST
// and then tcp://dind:2375). It accepts tcp:// (normalized to http:// with
// default port 2375 when omitted) as well as http:// and https://; unix:// and
// npipe:// endpoints and other schemes are rejected.
func NewFromEnv() (*Client, error) {
	host := strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	if host == "" {
		host = strings.TrimSpace(envx.Getenv("PWNIX_DOCKER_HOST"))
	}
	if host == "" {
		host = defaultDockerHost
	}
	return New(host, nil)
}

func (c *Client) newRequest(ctx context.Context, method, path string, query url.Values, body io.Reader, contentType string) (*http.Request, error) {
	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("dind: build %s %s request: %w", method, path, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

func (c *Client) doRequest(ctx context.Context, method, path string, query url.Values, body io.Reader, contentType string) (*http.Response, error) {
	req, err := c.newRequest(ctx, method, path, query, body, contentType)
	if err != nil {
		return nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("dind: %s %s: %w", method, path, err)
	}
	return resp, nil
}

func drain(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxErrorBody))
}

func apiError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Body:       strings.TrimSpace(string(body)),
	}
	if resp.Request != nil {
		apiErr.Method = resp.Request.Method
		apiErr.Path = resp.Request.URL.RequestURI()
	}
	return apiErr
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

func containerPath(id, suffix string) (string, error) {
	if strings.TrimSpace(id) == "" {
		return "", errors.New("dind: container id is required")
	}
	return "/containers/" + url.PathEscape(id) + suffix, nil
}

// Ping checks that the Docker Engine API is reachable.
func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.doRequest(ctx, http.MethodGet, "/_ping", nil, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return apiError(resp)
	}
	drain(resp.Body)
	return nil
}

// ImageInspect reports whether the image reference exists locally.
func (c *Client) ImageInspect(ctx context.Context, ref string) (bool, error) {
	if strings.TrimSpace(ref) == "" {
		return false, errors.New("dind: image reference is required")
	}
	path := "/images/" + url.PathEscape(ref) + "/json"
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		drain(resp.Body)
		return true, nil
	case http.StatusNotFound:
		drain(resp.Body)
		return false, nil
	default:
		return false, apiError(resp)
	}
}

// ImageMetadata is the Docker image ID and config labels returned by image
// inspect. Labels carry reproducible build provenance such as Dockerfile
// checksum and pinned tool versions; the image ID itself is build-specific.
type ImageMetadata struct {
	ID     string
	Labels map[string]string
}

// ImageMetadata returns the Docker image ID and config labels for an existing
// image. Callers verify provenance labels instead of comparing build-specific
// image IDs across machines.
func (c *Client) ImageMetadata(ctx context.Context, ref string) (ImageMetadata, error) {
	if strings.TrimSpace(ref) == "" {
		return ImageMetadata{}, errors.New("dind: image reference is required")
	}
	path := "/images/" + url.PathEscape(ref) + "/json"
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return ImageMetadata{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return ImageMetadata{}, fmt.Errorf("%w: image %q", ErrNotFound, ref)
	default:
		return ImageMetadata{}, apiError(resp)
	}
	var out struct {
		ID     string `json:"Id"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ImageMetadata{}, fmt.Errorf("dind: decode image inspect %q response: %w", ref, err)
	}
	if out.ID == "" {
		return ImageMetadata{}, fmt.Errorf("dind: image inspect %q response missing Id", ref)
	}
	labels := map[string]string{}
	for key, value := range out.Config.Labels {
		labels[key] = value
	}
	return ImageMetadata{ID: out.ID, Labels: labels}, nil
}

// ImageID returns the Docker image ID (sha256:...) for an existing image.
func (c *Client) ImageID(ctx context.Context, ref string) (string, error) {
	if strings.TrimSpace(ref) == "" {
		return "", errors.New("dind: image reference is required")
	}
	path := "/images/" + url.PathEscape(ref) + "/json"
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", fmt.Errorf("%w: image %q", ErrNotFound, ref)
	default:
		return "", apiError(resp)
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("dind: decode image inspect %q response: %w", ref, err)
	}
	if out.ID == "" {
		return "", fmt.Errorf("dind: image inspect %q response missing Id", ref)
	}
	return out.ID, nil
}

func splitImageRef(ref string) (fromImage, tag string) {
	if strings.Contains(ref, "@") {
		return ref, ""
	}
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon > lastSlash {
		return ref[:lastColon], ref[lastColon+1:]
	}
	return ref, "latest"
}

// PullImage pulls an image from its registry and consumes the progress stream,
// returning an error if the stream reports an engine error.
func (c *Client) PullImage(ctx context.Context, ref string) error {
	if strings.TrimSpace(ref) == "" {
		return errors.New("dind: image reference is required")
	}
	fromImage, tag := splitImageRef(ref)
	query := url.Values{"fromImage": {fromImage}}
	if tag != "" {
		query.Set("tag", tag)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/images/create", query, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return apiError(resp)
	}
	return consumeJSONStream(resp.Body)
}

// BuildImage builds an image from a tar build context stream. The Docker
// progress stream is consumed and any stream error is returned.
func (c *Client) BuildImage(ctx context.Context, contextTar io.Reader, tag string) error {
	if strings.TrimSpace(tag) == "" {
		return errors.New("dind: build tag is required")
	}
	if contextTar == nil {
		return errors.New("dind: build context is required")
	}
	query := url.Values{"t": {tag}}
	resp, err := c.doRequest(ctx, http.MethodPost, "/build", query, contextTar, contentTypeTar)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return apiError(resp)
	}
	return consumeJSONStream(resp.Body)
}

func consumeJSONStream(r io.Reader) error {
	dec := json.NewDecoder(r)
	for {
		var msg struct {
			Stream      string `json:"stream"`
			Status      string `json:"status"`
			Error       string `json:"error"`
			ErrorDetail *struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("dind: decode engine event stream: %w", err)
		}
		if msg.ErrorDetail != nil && strings.TrimSpace(msg.ErrorDetail.Message) != "" {
			return fmt.Errorf("dind: engine error: %s", strings.TrimSpace(msg.ErrorDetail.Message))
		}
		if strings.TrimSpace(msg.Error) != "" {
			return fmt.Errorf("dind: engine error: %s", strings.TrimSpace(msg.Error))
		}
	}
}

// NetworkIPAMConfig is one parsed Docker IPAM subnet/gateway entry.
type NetworkIPAMConfig struct {
	Subnet  string
	Gateway string
}

// NetworkInfo summarizes a Docker network list/inspect response including
// labels and IPAM subnets/gateways.
type NetworkInfo struct {
	ID       string
	Name     string
	Driver   string
	Internal bool
	Labels   map[string]string
	IPAM     []NetworkIPAMConfig
	Subnets  []string
	Gateways []string
}

type networkIPAMConf struct {
	Subnet  string `json:"Subnet,omitempty"`
	Gateway string `json:"Gateway,omitempty"`
}

type networkResponse struct {
	ID       string            `json:"Id"`
	Name     string            `json:"Name"`
	Driver   string            `json:"Driver"`
	Internal bool              `json:"Internal"`
	Labels   map[string]string `json:"Labels"`
	IPAM     struct {
		Config []networkIPAMConf `json:"Config"`
	} `json:"IPAM"`
}

func (r networkResponse) info() NetworkInfo {
	out := NetworkInfo{
		ID:       r.ID,
		Name:     r.Name,
		Driver:   r.Driver,
		Internal: r.Internal,
		Labels:   r.Labels,
	}
	if out.Labels == nil {
		out.Labels = map[string]string{}
	}
	for _, conf := range r.IPAM.Config {
		if strings.TrimSpace(conf.Subnet) != "" {
			out.Subnets = append(out.Subnets, conf.Subnet)
		}
		if strings.TrimSpace(conf.Gateway) != "" {
			out.Gateways = append(out.Gateways, conf.Gateway)
		}
		if strings.TrimSpace(conf.Subnet) != "" || strings.TrimSpace(conf.Gateway) != "" {
			out.IPAM = append(out.IPAM, NetworkIPAMConfig{Subnet: conf.Subnet, Gateway: conf.Gateway})
		}
	}
	return out
}

// NetworkInspect reports whether the named Docker network exists.
func (c *Client) NetworkInspect(ctx context.Context, name string) (bool, error) {
	if strings.TrimSpace(name) == "" {
		return false, errors.New("dind: network name is required")
	}
	_, exists, err := c.NetworkInspectInfo(ctx, name)
	return exists, err
}

// NetworkInspectInfo returns the named network's labels and IPAM details.
// found is false when Docker reports 404.
func (c *Client) NetworkInspectInfo(ctx context.Context, name string) (NetworkInfo, bool, error) {
	if strings.TrimSpace(name) == "" {
		return NetworkInfo{}, false, errors.New("dind: network name is required")
	}
	path := "/networks/" + url.PathEscape(name)
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return NetworkInfo{}, false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		var out networkResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return NetworkInfo{}, false, fmt.Errorf("dind: decode network inspect response: %w", err)
		}
		return out.info(), true, nil
	case http.StatusNotFound:
		drain(resp.Body)
		return NetworkInfo{}, false, nil
	default:
		return NetworkInfo{}, false, apiError(resp)
	}
}

// NetworkInspectDetails is an alias for NetworkInspectInfo.
func (c *Client) NetworkInspectDetails(ctx context.Context, name string) (NetworkInfo, bool, error) {
	return c.NetworkInspectInfo(ctx, name)
}

// NetworkInspectFull is an alias for NetworkInspectInfo.
func (c *Client) NetworkInspectFull(ctx context.Context, name string) (NetworkInfo, bool, error) {
	return c.NetworkInspectInfo(ctx, name)
}

// NetworkList returns all Docker networks with labels and IPAM details.
func (c *Client) NetworkList(ctx context.Context) ([]NetworkInfo, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/networks", nil, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return nil, apiError(resp)
	}
	var raw []networkResponse
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("dind: decode network list response: %w", err)
	}
	out := make([]NetworkInfo, 0, len(raw))
	for _, network := range raw {
		out = append(out, network.info())
	}
	return out, nil
}

type networkCreateRequest struct {
	Name     string            `json:"Name"`
	Driver   string            `json:"Driver"`
	Internal bool              `json:"Internal"`
	Options  map[string]string `json:"Options,omitempty"`
	Labels   map[string]string `json:"Labels,omitempty"`
	IPAM     *networkIPAM      `json:"IPAM,omitempty"`
}

type networkIPAM struct {
	Driver string            `json:"Driver,omitempty"`
	Config []networkIPAMConf `json:"Config,omitempty"`
}

// NetworkCreateOptions configures NetworkCreateWithOptions.
type NetworkCreateOptions struct {
	Name     string
	Driver   string
	Internal bool
	Subnet   string
	Gateway  string
	Options  map[string]string
	Labels   map[string]string
}

// NetworkCreateWithOptions creates a network with explicit driver, IPAM
// subnet/gateway, bridge options and labels. It returns the network ID.
func (c *Client) NetworkCreateWithOptions(ctx context.Context, opts NetworkCreateOptions) (string, error) {
	if strings.TrimSpace(opts.Name) == "" {
		return "", errors.New("dind: network name is required")
	}
	driver := strings.TrimSpace(opts.Driver)
	if driver == "" {
		driver = "bridge"
	}
	payload := networkCreateRequest{
		Name:     opts.Name,
		Driver:   driver,
		Internal: opts.Internal,
		Options:  opts.Options,
		Labels:   opts.Labels,
	}
	if strings.TrimSpace(opts.Subnet) != "" || strings.TrimSpace(opts.Gateway) != "" {
		conf := networkIPAMConf{Subnet: opts.Subnet, Gateway: opts.Gateway}
		payload.IPAM = &networkIPAM{Driver: "default", Config: []networkIPAMConf{conf}}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("dind: encode network create request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/networks/create", nil, bytes.NewReader(body), contentTypeJSON)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return "", apiError(resp)
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("dind: decode network create response: %w", err)
	}
	if out.ID == "" {
		return "", errors.New("dind: network create response missing Id")
	}
	return out.ID, nil
}

// NetworkCreate creates a bridge network and returns its ID. When subnet is
// non-empty an IPAM config with that subnet is attached.
func (c *Client) NetworkCreate(ctx context.Context, name string, internal bool, subnet string, labels map[string]string) (string, error) {
	return c.NetworkCreateWithOptions(ctx, NetworkCreateOptions{
		Name:     name,
		Driver:   "bridge",
		Internal: internal,
		Subnet:   subnet,
		Labels:   labels,
	})
}

// NetworkRemove removes a Docker network.
func (c *Client) NetworkRemove(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("dind: network name is required")
	}
	path := "/networks/" + url.PathEscape(name)
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return apiError(resp)
	}
	drain(resp.Body)
	return nil
}

type networkConnectRequest struct {
	Container      string                 `json:"Container"`
	EndpointConfig *networkEndpointConfig `json:"EndpointConfig,omitempty"`
}

type networkEndpointConfig struct {
	Aliases    []string            `json:"Aliases,omitempty"`
	IPAMConfig *endpointIPAMConfig `json:"IPAMConfig,omitempty"`
}

// EndpointConfig configures a container endpoint when connecting it to a
// network (aliases and optional static IPv4 address).
type EndpointConfig struct {
	Aliases     []string
	IPv4Address string
}

// NetworkConnectWithConfig connects a container to a Docker network using the
// supplied endpoint aliases and optional static IPv4 address.
func (c *Client) NetworkConnectWithConfig(ctx context.Context, network, containerID string, cfg EndpointConfig) error {
	if strings.TrimSpace(network) == "" {
		return errors.New("dind: network name is required")
	}
	if strings.TrimSpace(containerID) == "" {
		return errors.New("dind: container id is required")
	}
	if strings.TrimSpace(cfg.IPv4Address) != "" && net.ParseIP(cfg.IPv4Address) == nil {
		return fmt.Errorf("dind: invalid endpoint IPv4 address %q", cfg.IPv4Address)
	}
	payload := networkConnectRequest{Container: containerID}
	if len(cfg.Aliases) > 0 || strings.TrimSpace(cfg.IPv4Address) != "" {
		ep := &networkEndpointConfig{Aliases: append([]string(nil), cfg.Aliases...)}
		if strings.TrimSpace(cfg.IPv4Address) != "" {
			ep.IPAMConfig = &endpointIPAMConfig{IPv4Address: cfg.IPv4Address}
		}
		payload.EndpointConfig = ep
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("dind: encode network connect request: %w", err)
	}
	path := "/networks/" + url.PathEscape(network) + "/connect"
	resp, err := c.doRequest(ctx, http.MethodPost, path, nil, bytes.NewReader(body), contentTypeJSON)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return apiError(resp)
	}
	drain(resp.Body)
	return nil
}

// NetworkConnect connects a container to a Docker network, optionally with
// network aliases.
func (c *Client) NetworkConnect(ctx context.Context, network, containerID string, aliases []string) error {
	return c.NetworkConnectWithConfig(ctx, network, containerID, EndpointConfig{Aliases: aliases})
}

// PortBinding publishes a container port onto the Docker host interface.
type PortBinding struct {
	HostIP   string
	HostPort string
}

// Mount describes an anonymous volume, named Docker volume, or tmpfs mount.
// Bind mounts are not supported: Source is allowed only for Type "volume"
// and names a Docker volume, never a host path.
type Mount struct {
	Type     string `json:"Type"`
	Source   string `json:"Source,omitempty"`
	Target   string `json:"Target"`
	ReadOnly bool   `json:"ReadOnly,omitempty"`
}

// LogConfig configures the container log driver and its options.
type LogConfig struct {
	Type   string            `json:"Type,omitempty"`
	Config map[string]string `json:"Config,omitempty"`
}

// ContainerSpec describes a container to create. There is intentionally no
// field for host bind mounts. Mounts may only use anonymous volumes or tmpfs,
// and NetworkStaticIP assigns a fixed address on NetworkMode.
type ContainerSpec struct {
	Image           string
	Cmd             []string
	Env             []string
	User            string
	WorkingDir      string
	Entrypoint      []string
	Labels          map[string]string
	ExposedPorts    map[string]struct{}
	ReadOnlyRootfs  bool
	Tmpfs           map[string]string
	Mounts          []Mount
	LogConfig       *LogConfig
	NetworkStaticIP string
	Memory          int64
	PidsLimit       *int64
	NanoCPUs        int64
	CapAdd          []string
	CapDrop         []string
	SecurityOpt     []string
	DNS             []string
	Sysctls         map[string]string
	NetworkGateway  string
	NetworkMode     string
	PortBindings    map[string][]PortBinding
	ExtraHosts      []string
	AutoRemove      bool
}

type containerCreateRequest struct {
	Image            string              `json:"Image"`
	Cmd              []string            `json:"Cmd,omitempty"`
	Env              []string            `json:"Env,omitempty"`
	User             string              `json:"User,omitempty"`
	WorkingDir       string              `json:"WorkingDir,omitempty"`
	Entrypoint       []string            `json:"Entrypoint,omitempty"`
	Labels           map[string]string   `json:"Labels,omitempty"`
	ExposedPorts     map[string]struct{} `json:"ExposedPorts,omitempty"`
	HostConfig       hostConfig          `json:"HostConfig"`
	NetworkingConfig *networkingConfig   `json:"NetworkingConfig,omitempty"`
}

type hostConfig struct {
	ReadonlyRootfs bool                     `json:"ReadonlyRootfs"`
	Tmpfs          map[string]string        `json:"Tmpfs,omitempty"`
	Mounts         []Mount                  `json:"Mounts,omitempty"`
	LogConfig      *LogConfig               `json:"LogConfig,omitempty"`
	Memory         int64                    `json:"Memory,omitempty"`
	PidsLimit      *int64                   `json:"PidsLimit,omitempty"`
	NanoCpus       int64                    `json:"NanoCpus,omitempty"`
	CapAdd         []string                 `json:"CapAdd,omitempty"`
	CapDrop        []string                 `json:"CapDrop,omitempty"`
	SecurityOpt    []string                 `json:"SecurityOpt,omitempty"`
	DNS            []string                 `json:"Dns,omitempty"`
	Sysctls        map[string]string        `json:"Sysctls,omitempty"`
	NetworkMode    string                   `json:"NetworkMode,omitempty"`
	PortBindings   map[string][]portBinding `json:"PortBindings,omitempty"`
	ExtraHosts     []string                 `json:"ExtraHosts,omitempty"`
	AutoRemove     bool                     `json:"AutoRemove"`
}

type networkingConfig struct {
	EndpointsConfig map[string]endpointSettings `json:"EndpointsConfig,omitempty"`
}

type endpointSettings struct {
	Gateway    string              `json:"Gateway,omitempty"`
	IPAMConfig *endpointIPAMConfig `json:"IPAMConfig,omitempty"`
}

type endpointIPAMConfig struct {
	IPv4Address string `json:"IPv4Address,omitempty"`
}

type portBinding struct {
	HostIP   string `json:"HostIp,omitempty"`
	HostPort string `json:"HostPort,omitempty"`
}

func validateContainerSpec(spec ContainerSpec) error {
	for _, m := range spec.Mounts {
		switch strings.ToLower(strings.TrimSpace(m.Type)) {
		case "volume", "tmpfs":
		case "bind":
			return errors.New("dind: bind mounts are not supported")
		default:
			return fmt.Errorf("dind: unsupported mount type %q", m.Type)
		}
		if strings.TrimSpace(m.Target) == "" || !strings.HasPrefix(m.Target, "/") {
			return fmt.Errorf("dind: mount target %q must be an absolute path", m.Target)
		}
		if path.Clean(m.Target) != m.Target || m.Target == "/" {
			return fmt.Errorf("dind: mount target %q must be a clean non-root path", m.Target)
		}
		if m.Source != "" {
			if strings.ToLower(strings.TrimSpace(m.Type)) != "volume" {
				return fmt.Errorf("dind: mount source is only supported for named volumes")
			}
			if strings.ContainsAny(m.Source, "/\\\x00") || strings.Contains(m.Source, "..") ||
				strings.TrimSpace(m.Source) != m.Source || !volumeNamePattern.MatchString(m.Source) {
				return fmt.Errorf("dind: invalid volume source %q", m.Source)
			}
		}
	}
	if spec.NetworkStaticIP != "" {
		if strings.TrimSpace(spec.NetworkMode) == "" {
			return errors.New("dind: network static IP requires a network mode")
		}
		if net.ParseIP(spec.NetworkStaticIP) == nil {
			return fmt.Errorf("dind: invalid network static IP %q", spec.NetworkStaticIP)
		}
	}
	if strings.TrimSpace(spec.NetworkGateway) != "" {
		if strings.TrimSpace(spec.NetworkMode) == "" {
			return errors.New("dind: network gateway requires a network mode")
		}
		if net.ParseIP(spec.NetworkGateway) == nil {
			return fmt.Errorf("dind: invalid network gateway %q", spec.NetworkGateway)
		}
	}
	return nil
}

func containerCreatePayload(spec ContainerSpec) containerCreateRequest {
	payload := containerCreateRequest{
		Image:        spec.Image,
		Cmd:          spec.Cmd,
		Env:          spec.Env,
		User:         spec.User,
		WorkingDir:   spec.WorkingDir,
		Entrypoint:   spec.Entrypoint,
		Labels:       spec.Labels,
		ExposedPorts: spec.ExposedPorts,
		HostConfig: hostConfig{
			ReadonlyRootfs: spec.ReadOnlyRootfs,
			Tmpfs:          spec.Tmpfs,
			Memory:         spec.Memory,
			NanoCpus:       spec.NanoCPUs,
			CapAdd:         spec.CapAdd,
			CapDrop:        spec.CapDrop,
			SecurityOpt:    spec.SecurityOpt,
			DNS:            spec.DNS,
			Sysctls:        spec.Sysctls,
			NetworkMode:    spec.NetworkMode,
			ExtraHosts:     append([]string(nil), spec.ExtraHosts...),
			AutoRemove:     spec.AutoRemove,
		},
	}
	if len(spec.Mounts) > 0 {
		payload.HostConfig.Mounts = append([]Mount(nil), spec.Mounts...)
	}
	if spec.LogConfig != nil {
		lc := LogConfig{Type: spec.LogConfig.Type}
		if spec.LogConfig.Config != nil {
			lc.Config = make(map[string]string, len(spec.LogConfig.Config))
			for k, v := range spec.LogConfig.Config {
				lc.Config[k] = v
			}
		}
		payload.HostConfig.LogConfig = &lc
	}
	if spec.NetworkStaticIP != "" || spec.NetworkGateway != "" {
		endpoint := endpointSettings{Gateway: spec.NetworkGateway}
		if spec.NetworkStaticIP != "" {
			endpoint.IPAMConfig = &endpointIPAMConfig{IPv4Address: spec.NetworkStaticIP}
		}
		payload.NetworkingConfig = &networkingConfig{
			EndpointsConfig: map[string]endpointSettings{
				spec.NetworkMode: endpoint,
			},
		}
	}
	if spec.PidsLimit != nil {
		pids := *spec.PidsLimit
		payload.HostConfig.PidsLimit = &pids
	}
	if len(spec.PortBindings) > 0 {
		payload.HostConfig.PortBindings = make(map[string][]portBinding, len(spec.PortBindings))
		for port, bindings := range spec.PortBindings {
			out := make([]portBinding, 0, len(bindings))
			for _, b := range bindings {
				out = append(out, portBinding{HostIP: b.HostIP, HostPort: b.HostPort})
			}
			payload.HostConfig.PortBindings[port] = out
		}
	}
	return payload
}

// ContainerCreate creates a container and returns its ID. A 409 conflict error
// wraps ErrConflict.
func (c *Client) ContainerCreate(ctx context.Context, name string, spec ContainerSpec) (string, error) {
	if strings.TrimSpace(spec.Image) == "" {
		return "", errors.New("dind: container image is required")
	}
	if err := validateContainerSpec(spec); err != nil {
		return "", err
	}
	query := url.Values{}
	if strings.TrimSpace(name) != "" {
		query.Set("name", name)
	}
	body, err := json.Marshal(containerCreatePayload(spec))
	if err != nil {
		return "", fmt.Errorf("dind: encode container create request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/containers/create", query, bytes.NewReader(body), contentTypeJSON)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		apiErr := apiError(resp)
		return "", fmt.Errorf("%w: create container %q: %w", ErrConflict, name, apiErr)
	}
	if !isSuccess(resp.StatusCode) {
		return "", apiError(resp)
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("dind: decode container create response: %w", err)
	}
	if out.ID == "" {
		return "", errors.New("dind: container create response missing Id")
	}
	return out.ID, nil
}

// ContainerStart starts a created container. Docker's 204 and 304 responses are
// treated as success.
func (c *Client) ContainerStart(ctx context.Context, id string) error {
	path, err := containerPath(id, "/start")
	if err != nil {
		return err
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, nil, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if isSuccess(resp.StatusCode) || resp.StatusCode == http.StatusNotModified {
		drain(resp.Body)
		return nil
	}
	return apiError(resp)
}

// ContainerRunning reports whether container id is currently running by
// inspecting its State.Running flag.
func (c *Client) ContainerRunning(ctx context.Context, id string) (bool, error) {
	endpointPath, err := containerPath(id, "/json")
	if err != nil {
		return false, err
	}
	resp, err := c.doRequest(ctx, http.MethodGet, endpointPath, nil, nil, "")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return false, apiError(resp)
	}
	var out struct {
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, fmt.Errorf("dind: decode container inspect response: %w", err)
	}
	return out.State.Running, nil
}

// ContainerWait waits for the container to stop and returns its exit status.
func (c *Client) ContainerWait(ctx context.Context, id string) (int, error) {
	path, err := containerPath(id, "/wait")
	if err != nil {
		return 0, err
	}
	query := url.Values{"condition": {"not-running"}}
	resp, err := c.doRequest(ctx, http.MethodPost, path, query, nil, "")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return 0, apiError(resp)
	}
	var out struct {
		StatusCode int `json:"StatusCode"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, fmt.Errorf("dind: decode container wait response: %w", err)
	}
	return out.StatusCode, nil
}

// ContainerLogs fetches a container's logs and demultiplexes Docker's
// multiplexed stream format into stdout and stderr, bounded by
// DefaultLogLimitBytes. A non-multiplexed payload is returned as stdout.
func (c *Client) ContainerLogs(ctx context.Context, id string) (stdout, stderr []byte, err error) {
	stdout, stderr, _, err = c.ContainerLogsLimited(ctx, id, DefaultLogLimitBytes)
	return stdout, stderr, err
}

func validLogHeader(header []byte) bool {
	if len(header) < 8 {
		return false
	}
	if header[0] != 1 && header[0] != 2 {
		return false
	}
	return header[1] == 0 && header[2] == 0 && header[3] == 0
}

func readBoundedRaw(r io.Reader, maxBytes int64) (stdout []byte, truncated bool, err error) {
	return readBoundedRawLabeled(r, maxBytes, "container logs")
}

func readBoundedRawLabeled(r io.Reader, maxBytes int64, what string) (stdout []byte, truncated bool, err error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("dind: read %s: %w", what, err)
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	if len(data) == 0 {
		return nil, false, nil
	}
	return data, false, nil
}

// readBoundedStream decodes Docker's attach/log stream up to maxBytes across
// stdout and stderr. Multiplexed frames are decoded incrementally so a large
// declared frame size never causes an unbounded allocation. A non-multiplexed
// payload is returned as stdout. truncated is true when output was cut off or
// more output remained after maxBytes.
func readBoundedStream(r io.Reader, maxBytes int64, readLabel, streamName string) (stdout, stderr []byte, truncated bool, err error) {
	return readBoundedStreamBuffered(bufio.NewReaderSize(r, 32*1024), maxBytes, readLabel, streamName)
}

// readBoundedStreamBuffered is readBoundedStream over a caller-owned buffered
// reader. Callers that must drain the remainder of a hijacked exec stream use
// the same reader so bytes already prefetched into its buffer are not lost.
func readBoundedStreamBuffered(br *bufio.Reader, maxBytes int64, readLabel, streamName string) (stdout, stderr []byte, truncated bool, err error) {
	header, peekErr := br.Peek(8)
	if peekErr != nil || !validLogHeader(header) {
		stdout, truncated, err = readBoundedRawLabeled(br, maxBytes, readLabel)
		return stdout, nil, truncated, err
	}

	budget := maxBytes
	var chunk [32 * 1024]byte
frames:
	for {
		var h [8]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			if err == io.EOF {
				break
			}
			if err == io.ErrUnexpectedEOF {
				truncated = true
				break
			}
			return nil, nil, truncated, fmt.Errorf("dind: read %s: %w", readLabel, err)
		}
		if !validLogHeader(h[:]) {
			return nil, nil, truncated, fmt.Errorf("dind: malformed %s stream", streamName)
		}
		size := int64(binary.BigEndian.Uint32(h[4:8]))
		if size == 0 {
			continue
		}
		if budget == 0 {
			truncated = true
			break frames
		}
		captureLeft := size
		if captureLeft > budget {
			captureLeft = budget
		}
		remaining := size
		for remaining > 0 {
			if captureLeft == 0 {
				truncated = true
				break frames
			}
			readLen := remaining
			if readLen > int64(len(chunk)) {
				readLen = int64(len(chunk))
			}
			n, readErr := io.ReadFull(br, chunk[:readLen])
			if n > 0 {
				capture := int64(n)
				discarded := false
				if capture > captureLeft {
					capture = captureLeft
					discarded = true
				}
				if capture > 0 {
					if h[0] == 1 {
						stdout = append(stdout, chunk[:capture]...)
					} else {
						stderr = append(stderr, chunk[:capture]...)
					}
					budget -= capture
					captureLeft -= capture
				}
				remaining -= int64(n)
				if discarded {
					truncated = true
					break frames
				}
			}
			if readErr != nil {
				if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
					truncated = true
					break frames
				}
				return nil, nil, truncated, fmt.Errorf("dind: read %s: %w", readLabel, readErr)
			}
		}
	}
	return stdout, stderr, truncated, nil
}

// ContainerLogsLimited fetches a container's logs while bounding captured
// output to maxBytes across stdout and stderr. Multiplexed frames are decoded
// incrementally so a large declared frame size never causes an unbounded
// allocation. A non-multiplexed payload is returned as stdout. truncated is
// true when output was cut off or more output remained after maxBytes.
func (c *Client) ContainerLogsLimited(ctx context.Context, id string, maxBytes int64) (stdout, stderr []byte, truncated bool, err error) {
	path, err := containerPath(id, "/logs")
	if err != nil {
		return nil, nil, false, err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultLogLimitBytes
	}
	resp, err := c.doRequest(ctx, http.MethodGet, path+"?stdout=1&stderr=1&follow=0", nil, nil, "")
	if err != nil {
		return nil, nil, false, err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return nil, nil, false, apiError(resp)
	}
	stdout, stderr, truncated, err = readBoundedStream(resp.Body, maxBytes, "container logs", "container log")
	return stdout, stderr, truncated, err
}

// demuxLogs decodes Docker's 8-byte multiplexed stream header
// [streamType, 0, 0, 0, size uint32 big-endian] followed by the payload.
// It reports multiplexed=false when the payload is not a complete valid
// multiplexed stream so callers can fall back to raw output.
func demuxLogs(data []byte) (stdout, stderr []byte, multiplexed bool) {
	if len(data) == 0 {
		return nil, nil, true
	}
	// First pass: validate the whole payload as a sequence of frames.
	offset := 0
	for offset < len(data) {
		if len(data)-offset < 8 {
			return nil, nil, false
		}
		header := data[offset : offset+8]
		streamType := header[0]
		if (streamType != 1 && streamType != 2) || header[1] != 0 || header[2] != 0 || header[3] != 0 {
			return nil, nil, false
		}
		size := uint64(binary.BigEndian.Uint32(header[4:8]))
		remaining := uint64(len(data) - offset - 8)
		if size > remaining {
			return nil, nil, false
		}
		offset += 8 + int(size)
	}
	// Second pass: copy stdout/stderr payloads.
	offset = 0
	for offset < len(data) {
		streamType := data[offset]
		size := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
		payload := data[offset+8 : offset+8+size]
		if streamType == 1 {
			stdout = append(stdout, payload...)
		} else {
			stderr = append(stderr, payload...)
		}
		offset += 8 + size
	}
	return stdout, stderr, true
}

// ContainerKill sends SIGKILL to a container. 404 and 409 responses are treated
// as success because the container is already gone or not running.
func (c *Client) ContainerKill(ctx context.Context, id string) error {
	path, err := containerPath(id, "/kill")
	if err != nil {
		return err
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, nil, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if isSuccess(resp.StatusCode) || resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict {
		drain(resp.Body)
		return nil
	}
	return apiError(resp)
}

// ContainerRemove removes a container. When force is true Docker is asked to
// kill it first. Anonymous volumes are left untouched; use
// ContainerRemoveWithVolumes when the container may have ephemeral volumes
// holding credential material. A 404 response is treated as success.
func (c *Client) ContainerRemove(ctx context.Context, id string, force bool) error {
	return c.ContainerRemoveWithVolumes(ctx, id, force, false)
}

// ContainerRemoveWithVolumes removes a container. When force is true Docker is
// asked to kill it first. When removeVolumes is true anonymous volumes are
// removed with the container (v=1), so ephemeral /work credential files cannot
// persist in an orphan volume. A 404 response is treated as success.
func (c *Client) ContainerRemoveWithVolumes(ctx context.Context, id string, force, removeVolumes bool) error {
	path, err := containerPath(id, "")
	if err != nil {
		return err
	}
	query := url.Values{}
	if force {
		query.Set("force", "1")
	}
	if removeVolumes {
		query.Set("v", "1")
	}
	resp, err := c.doRequest(ctx, http.MethodDelete, path, query, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if isSuccess(resp.StatusCode) || resp.StatusCode == http.StatusNotFound {
		drain(resp.Body)
		return nil
	}
	return apiError(resp)
}

// ContainerInfo is the normalized container view returned by ContainerInspect
// and ContainerListByLabels. It aliases ContainerInspectInfo (defined in
// lab.go) so existing M6/M7 callers retain the lab lifecycle Status, ExitCode
// and Health fields without duplicating the type.
type ContainerInfo = ContainerInspectInfo

// ExecResult is the bounded outcome of ContainerExec. A non-zero ExitCode is
// returned in the result, not as an error.
type ExecResult struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
}

type containerExecCreateRequest struct {
	AttachStdout bool     `json:"AttachStdout"`
	AttachStderr bool     `json:"AttachStderr"`
	Cmd          []string `json:"Cmd"`
	Env          []string `json:"Env"`
	Tty          bool     `json:"Tty"`
}

type containerExecStartRequest struct {
	Detach bool `json:"Detach"`
	Tty    bool `json:"Tty"`
}

func execContextError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("dind: container exec: %w", ctxErr)
	}
	return err
}

// ContainerExec runs cmd inside container id and returns bounded stdout/stderr
// plus the exec exit code. A non-zero exit code is a valid result, not an
// error. timeout bounds the whole create/start/drain/inspect operation;
// cancellation or timeout returns an error wrapping the context error.
//
// When output exceeds maxBytes, ContainerExec drains the remainder of the
// attached exec stream before inspecting the exec state. Docker only marks an
// exec complete after the attach stream finishes; closing a truncated stream
// early leaves the process running and loses the captured truncated result.
// Drain is bounded by the same timeout/context and fails closed: a drain error
// or timeout returns an error (wrapping the context error when applicable)
// rather than returning partial output. Env values are never included in
// errors.
func (c *Client) ContainerExec(ctx context.Context, id string, cmd, env []string, timeout time.Duration, maxBytes int64) (ExecResult, error) {
	if len(cmd) == 0 {
		return ExecResult{}, errors.New("dind: exec command is required")
	}
	execContainerPath, err := containerPath(id, "/exec")
	if err != nil {
		return ExecResult{}, err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultLogLimitBytes
	}
	execCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	createBody, err := json.Marshal(containerExecCreateRequest{
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          append([]string(nil), cmd...),
		Env:          append([]string{}, env...),
		Tty:          false,
	})
	if err != nil {
		return ExecResult{}, fmt.Errorf("dind: encode exec create request: %w", err)
	}
	createResp, err := c.doRequest(execCtx, http.MethodPost, execContainerPath, nil, bytes.NewReader(createBody), contentTypeJSON)
	if err != nil {
		return ExecResult{}, execContextError(execCtx, err)
	}
	defer createResp.Body.Close()
	if createResp.StatusCode == http.StatusNotFound {
		apiErr := apiError(createResp)
		return ExecResult{}, fmt.Errorf("%w: create exec in container %q: %w", ErrNotFound, id, apiErr)
	}
	if !isSuccess(createResp.StatusCode) {
		return ExecResult{}, apiError(createResp)
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		return ExecResult{}, execContextError(execCtx, fmt.Errorf("dind: decode exec create response: %w", err))
	}
	createResp.Body.Close()
	if strings.TrimSpace(created.ID) == "" {
		return ExecResult{}, errors.New("dind: exec create response missing Id")
	}

	execID := created.ID
	startPath := "/exec/" + url.PathEscape(execID) + "/start"
	startBody, err := json.Marshal(containerExecStartRequest{Detach: false, Tty: false})
	if err != nil {
		return ExecResult{}, fmt.Errorf("dind: encode exec start request: %w", err)
	}
	startResp, err := c.doRequest(execCtx, http.MethodPost, startPath, nil, bytes.NewReader(startBody), contentTypeJSON)
	if err != nil {
		return ExecResult{}, execContextError(execCtx, err)
	}
	if startResp.StatusCode == http.StatusNotFound {
		apiErr := apiError(startResp)
		startResp.Body.Close()
		return ExecResult{}, fmt.Errorf("%w: start exec %q: %w", ErrNotFound, execID, apiErr)
	}
	if startResp.StatusCode != http.StatusSwitchingProtocols && !isSuccess(startResp.StatusCode) {
		apiErr := apiError(startResp)
		startResp.Body.Close()
		return ExecResult{}, apiErr
	}
	br := bufio.NewReaderSize(startResp.Body, 32*1024)
	stdout, stderr, truncated, err := readBoundedStreamBuffered(br, maxBytes, "exec output", "exec")
	if err != nil {
		startResp.Body.Close()
		return ExecResult{}, execContextError(execCtx, err)
	}
	// Drain the remainder of the exec stream under execCtx. Docker completes
	// the exec only after the attached stream ends; closing early on truncation
	// would leave the process running and make the inspect below report
	// Running=true. On a non-truncated stream this is an immediate EOF read.
	if _, drainErr := io.Copy(io.Discard, br); drainErr != nil {
		startResp.Body.Close()
		return ExecResult{}, execContextError(execCtx, fmt.Errorf("dind: drain exec output: %w", drainErr))
	}
	startResp.Body.Close()

	inspectPath := "/exec/" + url.PathEscape(execID) + "/json"
	inspectResp, err := c.doRequest(execCtx, http.MethodGet, inspectPath, nil, nil, "")
	if err != nil {
		return ExecResult{}, execContextError(execCtx, err)
	}
	defer inspectResp.Body.Close()
	if inspectResp.StatusCode == http.StatusNotFound {
		apiErr := apiError(inspectResp)
		return ExecResult{}, fmt.Errorf("%w: inspect exec %q: %w", ErrNotFound, execID, apiErr)
	}
	if !isSuccess(inspectResp.StatusCode) {
		return ExecResult{}, apiError(inspectResp)
	}
	var inspected struct {
		ExitCode int  `json:"ExitCode"`
		Running  bool `json:"Running"`
	}
	if err := json.NewDecoder(inspectResp.Body).Decode(&inspected); err != nil {
		return ExecResult{}, execContextError(execCtx, fmt.Errorf("dind: decode exec inspect response: %w", err))
	}
	if inspected.Running {
		return ExecResult{}, fmt.Errorf("dind: exec %q is still running", execID)
	}
	return ExecResult{
		ExitCode:  inspected.ExitCode,
		Stdout:    stdout,
		Stderr:    stderr,
		Truncated: truncated,
	}, nil
}

// ContainerListByLabels lists containers matching all label key=value pairs.
// Label filters are sorted before encoding for deterministic requests and the
// returned containers are sorted by ID. Labels in the result are never nil.
func (c *Client) ContainerListByLabels(ctx context.Context, match map[string]string) ([]ContainerInfo, error) {
	var filters map[string][]string
	if len(match) > 0 {
		keys := make([]string, 0, len(match))
		for k, v := range match {
			if strings.TrimSpace(k) == "" {
				return nil, errors.New("dind: label filter key is required")
			}
			if strings.ContainsRune(k, '\x00') || strings.ContainsRune(v, '\x00') {
				return nil, errors.New("dind: label filter must not contain NUL")
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		labels := make([]string, 0, len(keys))
		for _, k := range keys {
			labels = append(labels, k+"="+match[k])
		}
		filters = map[string][]string{"label": labels}
	}
	items, err := c.ContainerList(ctx, filters)
	if err != nil {
		return nil, err
	}
	out := make([]ContainerInfo, 0, len(items))
	for _, item := range items {
		name := ""
		if len(item.Names) > 0 {
			name = strings.TrimPrefix(item.Names[0], "/")
		}
		labels := item.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		out = append(out, ContainerInfo{
			ID:      item.ID,
			Name:    name,
			Image:   item.Image,
			Running: item.State == "running",
			Labels:  labels,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID == out[j].ID {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// ContainerPutFile is the V2 post-start single-file archive upload contract:
// it uploads one regular file into destDir inside an already-running container
// with tar header uid/gid 65532 and mode 0400 (credential files) or 0444
// (read-only data). Other modes are rejected before any Docker request. It
// validates absolute/traversal/NUL paths and oversized payloads before any
// Docker request, then inspects the container before PUT so files are never
// injected into a stopped container.
//
// destDir must already exist inside the container and must be on the rootfs or
// a mounted volume (for example /work in hardened task containers). Docker's
// PUT /archive returns 404 for a missing directory, and extraction into a path
// shadowed by a tmpfs mount silently writes into the hidden underlying rootfs.
// ContainerPutFile therefore inspects container Mounts and rejects destinations
// covered by tmpfs or any non-volume mount; callers must not upload into /tmp
// or /run tmpfs paths. The existing low-level ContainerPutArchive helper is
// intentionally unchanged for M6/M7 callers.
func (c *Client) ContainerPutFile(ctx context.Context, id, destDir, filename string, data []byte, mode int64) error {
	if mode != 0o400 && mode != 0o444 {
		return fmt.Errorf("dind: container file %q mode %o must be 0400 or 0444", filename, mode)
	}
	tarBytes, err := prepareArchiveUpload(id, destDir, []ArchiveFile{{
		Path: filename,
		Data: data,
		Mode: mode,
		UID:  65532,
		GID:  65532,
	}})
	if err != nil {
		return err
	}
	info, err := c.ContainerInspect(ctx, id)
	if err != nil {
		return err
	}
	if !info.Running {
		return fmt.Errorf("dind: container %q must be running before archive upload", id)
	}
	if err := validateArchiveDestinationMounts(info.Mounts, destDir); err != nil {
		return err
	}
	return c.ContainerPutArchive(ctx, id, destDir, tarBytes)
}

// validateArchiveDestinationMounts rejects upload destinations covered by a
// tmpfs or any non-volume mount. Paths on the container rootfs (not covered by
// a mount) and paths under a volume mount are allowed; Docker still enforces
// that the destination directory exists.
func validateArchiveDestinationMounts(mounts []ContainerMount, destDir string) error {
	for _, m := range mounts {
		dest := path.Clean(strings.TrimSpace(m.Destination))
		if !strings.HasPrefix(dest, "/") {
			continue
		}
		if dest != "/" && destDir != dest && !strings.HasPrefix(destDir, dest+"/") {
			continue
		}
		mountType := strings.ToLower(strings.TrimSpace(m.Type))
		switch mountType {
		case "volume":
			continue
		case "tmpfs":
			return fmt.Errorf("dind: archive destination %q is under tmpfs mount %q; upload to an existing rootfs or volume directory", destDir, m.Destination)
		default:
			return fmt.Errorf("dind: archive destination %q is under unsupported %q mount %q; upload to an existing rootfs or volume directory", destDir, m.Type, m.Destination)
		}
	}
	return nil
}

// ContainerPutArchive copies a tar archive into a container filesystem path.
func (c *Client) ContainerPutArchive(ctx context.Context, id, path string, tarBytes []byte) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("dind: archive path is required")
	}
	endpointPath, err := containerPath(id, "/archive")
	if err != nil {
		return err
	}
	query := url.Values{"path": {path}}
	resp, err := c.doRequest(ctx, http.MethodPut, endpointPath, query, bytes.NewReader(tarBytes), contentTypeTar)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return apiError(resp)
	}
	drain(resp.Body)
	return nil
}

const (
	maxArchiveFiles      = 64
	maxArchiveFileBytes  = 1 << 20
	maxArchiveTotalBytes = 4 << 20
)

// ArchiveFile describes one regular file uploaded into a container directory
// via PutArchiveFiles. Path must be a clean relative file name (no absolute
// path, traversal, backslash, or NUL); Mode is a positive permission mode and
// UID/GID must be non-negative.
type ArchiveFile struct {
	Path string
	Data []byte
	Mode int64
	UID  int
	GID  int
}

// PutArchiveFiles builds a deterministic tar archive containing files and
// uploads it into dir inside containerID. It is intended for post-start
// injection into a running container and verifies State.Running before the
// upload so secret bytes never land in a stopped container's writable layer.
// Unsafe paths (absolute/traversal/duplicates/symlinks are impossible through
// this API), invalid modes/ids, too many files, and oversized files/total
// payloads fail closed before any Docker request is made.
func (c *Client) PutArchiveFiles(ctx context.Context, containerID, dir string, files []ArchiveFile) error {
	tarBytes, err := prepareArchiveUpload(containerID, dir, files)
	if err != nil {
		return err
	}
	running, err := c.ContainerRunning(ctx, containerID)
	if err != nil {
		return err
	}
	if !running {
		return fmt.Errorf("dind: container %q must be running before archive upload", containerID)
	}
	return c.ContainerPutArchive(ctx, containerID, dir, tarBytes)
}

// prepareArchiveUpload validates the container id, destination directory and
// files and builds the deterministic tar payload without making any Docker
// request.
func prepareArchiveUpload(containerID, dir string, files []ArchiveFile) ([]byte, error) {
	if strings.TrimSpace(containerID) == "" {
		return nil, errors.New("dind: container id is required")
	}
	dir = strings.TrimSpace(dir)
	if dir == "" || !strings.HasPrefix(dir, "/") || strings.ContainsRune(dir, '\x00') ||
		strings.Contains(dir, "\\") || path.Clean(dir) != dir || dir == "/" || strings.Contains(dir, "..") {
		return nil, fmt.Errorf("dind: archive directory %q must be a clean absolute non-root path", dir)
	}
	if len(files) == 0 {
		return nil, errors.New("dind: at least one archive file is required")
	}
	if len(files) > maxArchiveFiles {
		return nil, fmt.Errorf("dind: too many archive files: %d exceeds %d", len(files), maxArchiveFiles)
	}
	seen := make(map[string]bool, len(files))
	total := int64(0)
	tarFiles := make([]TarFile, 0, len(files))
	for _, f := range files {
		if err := validateArchiveFileName(f.Path); err != nil {
			return nil, err
		}
		if seen[f.Path] {
			return nil, fmt.Errorf("dind: duplicate archive file %q", f.Path)
		}
		seen[f.Path] = true
		if f.Mode <= 0 || f.Mode&^int64(0o7777) != 0 {
			return nil, fmt.Errorf("dind: archive file %q has invalid mode %o", f.Path, f.Mode)
		}
		if f.UID < 0 || f.GID < 0 {
			return nil, fmt.Errorf("dind: archive file %q uid/gid must be non-negative", f.Path)
		}
		if int64(len(f.Data)) > maxArchiveFileBytes {
			return nil, fmt.Errorf("dind: archive file %q exceeds %d bytes", f.Path, maxArchiveFileBytes)
		}
		total += int64(len(f.Data))
		if total > maxArchiveTotalBytes {
			return nil, fmt.Errorf("dind: archive files exceed total %d bytes", maxArchiveTotalBytes)
		}
		tarFiles = append(tarFiles, TarFile{
			Name: f.Path,
			Data: append([]byte(nil), f.Data...),
			Mode: f.Mode,
			UID:  f.UID,
			GID:  f.GID,
		})
	}
	return BuildTarArchive(tarFiles)
}

func validateArchiveFileName(name string) error {
	if name == "" {
		return errors.New("dind: archive file name is required")
	}
	if strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("dind: archive file name %q contains NUL", name)
	}
	if strings.Contains(name, "\\") {
		return fmt.Errorf("dind: archive file name %q contains backslash", name)
	}
	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("dind: archive file name %q must be relative", name)
	}
	if strings.HasSuffix(name, "/") {
		return fmt.Errorf("dind: archive file name %q must name a regular file", name)
	}
	clean := path.Clean(name)
	if clean != name || clean == "." || clean == ".." || clean == "/" {
		return fmt.Errorf("dind: archive file name %q must be a clean relative path", name)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("dind: archive file name %q contains an unsafe segment", name)
		}
	}
	return nil
}

// CopyFromContainer fetches a tar archive stream for path inside container id.
// The stream is bounded to MaxCopyArchiveBytes (8 MiB); larger archives fail
// closed instead of being buffered indefinitely.
func (c *Client) CopyFromContainer(ctx context.Context, id, archivePath string) ([]byte, error) {
	if strings.TrimSpace(archivePath) == "" {
		return nil, errors.New("dind: archive path is required")
	}
	endpointPath, err := containerPath(id, "/archive")
	if err != nil {
		return nil, err
	}
	query := url.Values{"path": {archivePath}}
	resp, err := c.doRequest(ctx, http.MethodGet, endpointPath, query, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return nil, apiError(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxCopyArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("dind: read container archive: %w", err)
	}
	if int64(len(data)) > MaxCopyArchiveBytes {
		return nil, fmt.Errorf("dind: container archive exceeds %d bytes", MaxCopyArchiveBytes)
	}
	return data, nil
}

// TarFile describes one regular file entry for BuildTarArchive.
type TarFile struct {
	Name string
	Data []byte
	Mode int64
	UID  int
	GID  int
}

// BuildTarArchive builds a deterministic tar archive of regular files with
// explicit mode/uid/gid metadata (used for read-only 0444 and credential 0400
// uploads). Names must be clean relative paths without traversal or NUL bytes.
func BuildTarArchive(files []TarFile) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if f.Name == "" || strings.ContainsRune(f.Name, '\x00') || strings.HasPrefix(f.Name, "/") ||
			strings.Contains(f.Name, "\\") || strings.Contains(f.Name, "..") || path.Clean(f.Name) != f.Name {
			return nil, fmt.Errorf("dind: invalid tar file name %q", f.Name)
		}
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     f.Name,
			Mode:     mode,
			Size:     int64(len(f.Data)),
			Typeflag: tar.TypeReg,
			Uid:      f.UID,
			Gid:      f.GID,
			ModTime:  time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("dind: write tar header %q: %w", f.Name, err)
		}
		if _, err := tw.Write(f.Data); err != nil {
			return nil, fmt.Errorf("dind: write tar content %q: %w", f.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("dind: close tar: %w", err)
	}
	return buf.Bytes(), nil
}

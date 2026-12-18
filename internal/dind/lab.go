package dind

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// volumeNamePattern bounds Docker volume names accepted by the lab runner.
var volumeNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// ContainerSummary is a row from Docker's container list endpoint.
type ContainerSummary struct {
	ID     string
	Names  []string
	Image  string
	State  string
	Status string
	Labels map[string]string
}

// ContainerMount is a bounded mount entry from Docker's container inspect
// response. Type is the Docker mount type ("volume", "tmpfs", ...) and
// Destination is the mount path inside the container.
type ContainerMount struct {
	Type        string
	Destination string
}

// ContainerInspectInfo is the bounded subset of Docker's container inspect
// response used by the lab lifecycle manager and archive-upload guards.
type ContainerInspectInfo struct {
	ID       string
	Name     string
	Image    string
	Status   string
	Running  bool
	ExitCode int
	Health   string
	Labels   map[string]string
	Mounts   []ContainerMount
}

// ContainerInspect fetches bounded metadata and state for a container.
func (c *Client) ContainerInspect(ctx context.Context, id string) (ContainerInspectInfo, error) {
	path, err := containerPath(id, "/json")
	if err != nil {
		return ContainerInspectInfo{}, err
	}
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return ContainerInspectInfo{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		apiErr := apiError(resp)
		return ContainerInspectInfo{}, fmt.Errorf("%w: container %q: %w", ErrNotFound, id, apiErr)
	default:
		return ContainerInspectInfo{}, apiError(resp)
	}
	var out struct {
		ID     string `json:"Id"`
		Name   string `json:"Name"`
		Image  string `json:"Image"`
		Config struct {
			Image  string            `json:"Image"`
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		State struct {
			Status   string `json:"Status"`
			Running  bool   `json:"Running"`
			ExitCode int    `json:"ExitCode"`
			Health   *struct {
				Status string `json:"Status"`
			} `json:"Health"`
		} `json:"State"`
		Mounts []struct {
			Type        string `json:"Type"`
			Destination string `json:"Destination"`
		} `json:"Mounts"`
		HostConfig struct {
			Tmpfs map[string]string `json:"Tmpfs"`
		} `json:"HostConfig"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ContainerInspectInfo{}, fmt.Errorf("dind: decode container inspect response: %w", err)
	}
	if out.ID == "" {
		return ContainerInspectInfo{}, errors.New("dind: container inspect response missing Id")
	}
	image := out.Config.Image
	if image == "" {
		image = out.Image
	}
	info := ContainerInspectInfo{
		ID:       out.ID,
		Name:     strings.TrimPrefix(out.Name, "/"),
		Image:    image,
		Status:   out.State.Status,
		Running:  out.State.Running,
		ExitCode: out.State.ExitCode,
		Labels:   out.Config.Labels,
	}
	if info.Labels == nil {
		info.Labels = map[string]string{}
	}
	if out.State.Health != nil {
		info.Health = out.State.Health.Status
	}
	var mounts []ContainerMount
	seenMountDest := make(map[string]bool, len(out.Mounts)+len(out.HostConfig.Tmpfs))
	for _, m := range out.Mounts {
		dest := strings.TrimSpace(m.Destination)
		if dest == "" {
			continue
		}
		mounts = append(mounts, ContainerMount{
			Type:        strings.TrimSpace(m.Type),
			Destination: dest,
		})
		seenMountDest[dest] = true
	}
	// HostConfig.Tmpfs is the authoritative tmpfs map in older Docker
	// responses that may omit tmpfs entries from Mounts; include any missing
	// entries so archive-upload destination validation sees every tmpfs path.
	for dest := range out.HostConfig.Tmpfs {
		dest = strings.TrimSpace(dest)
		if dest == "" || seenMountDest[dest] {
			continue
		}
		mounts = append(mounts, ContainerMount{Type: "tmpfs", Destination: dest})
	}
	sort.Slice(mounts, func(i, j int) bool {
		if mounts[i].Destination == mounts[j].Destination {
			return mounts[i].Type < mounts[j].Type
		}
		return mounts[i].Destination < mounts[j].Destination
	})
	info.Mounts = mounts
	return info, nil
}

// ContainerStop asks Docker to stop a container, waiting up to timeout.
func (c *Client) ContainerStop(ctx context.Context, id string, timeout time.Duration) error {
	path, err := containerPath(id, "/stop")
	if err != nil {
		return err
	}
	if timeout < 0 {
		timeout = 0
	}
	secs := int(timeout / time.Second)
	if timeout > 0 && timeout%time.Second != 0 {
		secs++
	}
	query := url.Values{"t": {strconv.Itoa(secs)}}
	resp, err := c.doRequest(ctx, http.MethodPost, path, query, nil, "")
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

// ContainerList lists containers, optionally filtered via Docker's filters
// query parameter (for example label filters). all=true is always requested.
func (c *Client) ContainerList(ctx context.Context, filters map[string][]string) ([]ContainerSummary, error) {
	query := url.Values{"all": {"1"}}
	if len(filters) > 0 {
		raw, err := json.Marshal(filters)
		if err != nil {
			return nil, fmt.Errorf("dind: encode container filters: %w", err)
		}
		query.Set("filters", string(raw))
	}
	resp, err := c.doRequest(ctx, http.MethodGet, "/containers/json", query, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return nil, apiError(resp)
	}
	var raw []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Image  string            `json:"Image"`
		State  string            `json:"State"`
		Status string            `json:"Status"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("dind: decode container list response: %w", err)
	}
	out := make([]ContainerSummary, 0, len(raw))
	for _, item := range raw {
		labels := item.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		out = append(out, ContainerSummary{
			ID: item.ID, Names: item.Names, Image: item.Image,
			State: item.State, Status: item.Status, Labels: labels,
		})
	}
	return out, nil
}

// VolumeInfo describes a Docker volume.
type VolumeInfo struct {
	Name   string
	Driver string
	Labels map[string]string
}

// VolumeCreate creates a named local volume with labels. Docker treats
// creation of an existing volume name as idempotent.
func (c *Client) VolumeCreate(ctx context.Context, name string, labels map[string]string) error {
	if !volumeNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("dind: invalid volume name %q", name)
	}
	payload := struct {
		Name   string            `json:"Name"`
		Driver string            `json:"Driver"`
		Labels map[string]string `json:"Labels,omitempty"`
	}{Name: name, Driver: "local", Labels: labels}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("dind: encode volume create request: %w", err)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/volumes/create", nil, bytes.NewReader(body), contentTypeJSON)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if isSuccess(resp.StatusCode) || resp.StatusCode == http.StatusConflict {
		drain(resp.Body)
		return nil
	}
	return apiError(resp)
}

// VolumeInspect returns metadata for a named volume; found is false on 404.
func (c *Client) VolumeInspect(ctx context.Context, name string) (VolumeInfo, bool, error) {
	if !volumeNamePattern.MatchString(name) {
		return VolumeInfo{}, false, fmt.Errorf("dind: invalid volume name %q", name)
	}
	path := "/volumes/" + url.PathEscape(name)
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return VolumeInfo{}, false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		drain(resp.Body)
		return VolumeInfo{}, false, nil
	default:
		return VolumeInfo{}, false, apiError(resp)
	}
	var out struct {
		Name   string            `json:"Name"`
		Driver string            `json:"Driver"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return VolumeInfo{}, false, fmt.Errorf("dind: decode volume inspect response: %w", err)
	}
	if out.Labels == nil {
		out.Labels = map[string]string{}
	}
	return VolumeInfo{Name: out.Name, Driver: out.Driver, Labels: out.Labels}, true, nil
}

// VolumeRemove removes a named volume. A 404 response is treated as success
// so cleanup is idempotent.
func (c *Client) VolumeRemove(ctx context.Context, name string, force bool) error {
	if !volumeNamePattern.MatchString(name) {
		return fmt.Errorf("dind: invalid volume name %q", name)
	}
	path := "/volumes/" + url.PathEscape(name)
	query := url.Values{}
	if force {
		query.Set("force", "1")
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

// VolumeList lists Docker volumes, optionally filtered via Docker's filters
// query parameter.
func (c *Client) VolumeList(ctx context.Context, filters map[string][]string) ([]VolumeInfo, error) {
	query := url.Values{}
	if len(filters) > 0 {
		raw, err := json.Marshal(filters)
		if err != nil {
			return nil, fmt.Errorf("dind: encode volume filters: %w", err)
		}
		query.Set("filters", string(raw))
	}
	resp, err := c.doRequest(ctx, http.MethodGet, "/volumes", query, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !isSuccess(resp.StatusCode) {
		return nil, apiError(resp)
	}
	var out struct {
		Volumes []struct {
			Name   string            `json:"Name"`
			Driver string            `json:"Driver"`
			Labels map[string]string `json:"Labels"`
		} `json:"Volumes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("dind: decode volume list response: %w", err)
	}
	volumes := make([]VolumeInfo, 0, len(out.Volumes))
	for _, v := range out.Volumes {
		labels := v.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		volumes = append(volumes, VolumeInfo{Name: v.Name, Driver: v.Driver, Labels: labels})
	}
	return volumes, nil
}

package labrunner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"context"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/sandbox"
)

type fakeLabDind struct {
	t   *testing.T
	srv *httptest.Server

	mu               sync.Mutex
	images           map[string]bool
	imageBuilds      []string
	imagePulls       []string
	failBuild        bool
	networks         map[string]*fakeLabNetwork
	networkCreates   []map[string]any
	volumes          map[string]map[string]string
	volumeCreates    []map[string]any
	containers       map[string]*fakeLabContainer
	containerOrder   []string
	containerCreates []map[string]any
	networkConnects  []struct{ Network, Container string }
	failCreate       bool
	failStart        bool
	failRemove       bool
	containerSeq     int
	nextLogs         string
	archives         map[string][]byte
}

type fakeLabNetwork struct {
	ID       string
	Name     string
	Internal bool
	Labels   map[string]string
	Options  map[string]string
}

type fakeLabContainer struct {
	ID          string
	Name        string
	Image       string
	CreateBody  map[string]any
	Labels      map[string]string
	Running     bool
	Health      string
	ExitCode    int
	Logs        string
	WaitBlock   chan struct{}
	Removed     bool
	StartedOnce bool
}

func newFakeLabDind(t *testing.T) (*fakeLabDind, *dind.Client) {
	t.Helper()
	f := &fakeLabDind{
		t:          t,
		images:     map[string]bool{},
		networks:   map[string]*fakeLabNetwork{},
		volumes:    map[string]map[string]string{},
		containers: map[string]*fakeLabContainer{},
		archives:   map[string][]byte{},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	client, err := dind.New(f.srv.URL, f.srv.Client())
	require.NoError(t, err)
	return f, client
}

func (f *fakeLabDind) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	switch {
	case path == "/_ping":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	case strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/json") && r.Method == http.MethodGet:
		ref, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, "/images/"), "/json"))
		if !f.images[ref] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Id":"sha256:fakeimage"}`))
	case path == "/images/create" && r.Method == http.MethodPost:
		q := r.URL.Query()
		ref := q.Get("fromImage")
		if tag := q.Get("tag"); tag != "" && !strings.Contains(ref, ":") && !strings.Contains(ref, "@") {
			ref += ":" + tag
		}
		f.imagePulls = append(f.imagePulls, ref)
		f.images[ref] = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"pulled"}`))
	case path == "/build" && r.Method == http.MethodPost:
		tag := r.URL.Query().Get("t")
		f.imageBuilds = append(f.imageBuilds, tag)
		if f.failBuild {
			http.Error(w, "build failed", http.StatusInternalServerError)
			return
		}
		f.images[tag] = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"stream":"Successfully built"}`))
	case path == "/networks" && r.Method == http.MethodGet:
		list := make([]map[string]any, 0, len(f.networks))
		names := make([]string, 0, len(f.networks))
		for name := range f.networks {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			n := f.networks[name]
			list = append(list, map[string]any{
				"Id": n.ID, "Name": n.Name, "Driver": "bridge", "Internal": n.Internal, "Labels": n.Labels,
			})
		}
		writeJSON(w, http.StatusOK, list)
	case path == "/networks/create" && r.Method == http.MethodPost:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.networkCreates = append(f.networkCreates, body)
		name, _ := body["Name"].(string)
		internal, _ := body["Internal"].(bool)
		labels := map[string]string{}
		if raw, ok := body["Labels"].(map[string]any); ok {
			for k, v := range raw {
				labels[k], _ = v.(string)
			}
		}
		opts := map[string]string{}
		if raw, ok := body["Options"].(map[string]any); ok {
			for k, v := range raw {
				opts[k], _ = v.(string)
			}
		}
		id := fmt.Sprintf("net-%d", len(f.networks)+1)
		f.networks[name] = &fakeLabNetwork{ID: id, Name: name, Internal: internal, Labels: labels, Options: opts}
		writeJSON(w, http.StatusCreated, map[string]any{"Id": id})
	case strings.HasPrefix(path, "/networks/") && strings.HasSuffix(path, "/connect") && r.Method == http.MethodPost:
		name, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, "/networks/"), "/connect"))
		var body struct {
			Container string `json:"Container"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.networkConnects = append(f.networkConnects, struct{ Network, Container string }{name, body.Container})
		writeJSON(w, http.StatusOK, map[string]any{})
	case strings.HasPrefix(path, "/networks/") && r.Method == http.MethodGet:
		name, _ := url.PathUnescape(strings.TrimPrefix(path, "/networks/"))
		n, ok := f.networks[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"Id": n.ID, "Name": n.Name, "Driver": "bridge", "Internal": n.Internal, "Labels": n.Labels,
			"Options": n.Options,
		})
	case strings.HasPrefix(path, "/networks/") && r.Method == http.MethodDelete:
		name, _ := url.PathUnescape(strings.TrimPrefix(path, "/networks/"))
		if _, ok := f.networks[name]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(f.networks, name)
		w.WriteHeader(http.StatusNoContent)
	case path == "/volumes/create" && r.Method == http.MethodPost:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.volumeCreates = append(f.volumeCreates, body)
		name, _ := body["Name"].(string)
		labels := map[string]string{}
		if raw, ok := body["Labels"].(map[string]any); ok {
			for k, v := range raw {
				labels[k], _ = v.(string)
			}
		}
		f.volumes[name] = labels
		writeJSON(w, http.StatusCreated, map[string]any{"Name": name, "Driver": "local", "Labels": labels})
	case path == "/volumes" && r.Method == http.MethodGet:
		list := make([]map[string]any, 0, len(f.volumes))
		names := make([]string, 0, len(f.volumes))
		for name := range f.volumes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			list = append(list, map[string]any{"Name": name, "Driver": "local", "Labels": f.volumes[name]})
		}
		writeJSON(w, http.StatusOK, map[string]any{"Volumes": list})
	case strings.HasPrefix(path, "/volumes/") && r.Method == http.MethodGet:
		name, _ := url.PathUnescape(strings.TrimPrefix(path, "/volumes/"))
		labels, ok := f.volumes[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"Name": name, "Driver": "local", "Labels": labels})
	case strings.HasPrefix(path, "/volumes/") && r.Method == http.MethodDelete:
		name, _ := url.PathUnescape(strings.TrimPrefix(path, "/volumes/"))
		if _, ok := f.volumes[name]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(f.volumes, name)
		w.WriteHeader(http.StatusNoContent)
	case path == "/containers/create" && r.Method == http.MethodPost:
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.containerCreates = append(f.containerCreates, body)
		if f.failCreate {
			http.Error(w, "create failed", http.StatusInternalServerError)
			return
		}
		f.containerSeq++
		id := fmt.Sprintf("ctr-%d", f.containerSeq)
		labels := map[string]string{}
		if raw, ok := body["Labels"].(map[string]any); ok {
			for k, v := range raw {
				labels[k], _ = v.(string)
			}
		}
		image, _ := body["Image"].(string)
		c := &fakeLabContainer{
			ID: id, Name: r.URL.Query().Get("name"), Image: image,
			CreateBody: body, Labels: labels, Health: "healthy", Logs: f.nextLogs,
		}
		f.nextLogs = ""
		f.containers[id] = c
		f.containerOrder = append(f.containerOrder, id)
		writeJSON(w, http.StatusCreated, map[string]any{"Id": id})
	case strings.HasPrefix(path, "/containers/json") && r.Method == http.MethodGet:
		list := make([]map[string]any, 0, len(f.containers))
		ids := make([]string, 0, len(f.containers))
		for id := range f.containers {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			c := f.containers[id]
			state := "exited"
			if c.Running {
				state = "running"
			}
			list = append(list, map[string]any{
				"Id": c.ID, "Names": []string{"/" + c.Name}, "Image": c.Image,
				"State": state, "Status": state, "Labels": c.Labels,
			})
		}
		writeJSON(w, http.StatusOK, list)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json") && r.Method == http.MethodGet:
		id, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json"))
		c, ok := f.containers[id]
		if !ok || c.Removed {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		state := "exited"
		if c.Running {
			state = "running"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"Id": c.ID, "Name": "/" + c.Name,
			"Config": map[string]any{"Image": c.Image, "Labels": c.Labels},
			"State": map[string]any{
				"Status": state, "Running": c.Running, "ExitCode": c.ExitCode,
				"Health": map[string]any{"Status": c.Health},
			},
		})
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/start") && r.Method == http.MethodPost:
		id, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/start"))
		c, ok := f.containers[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if f.failStart {
			http.Error(w, "start failed", http.StatusInternalServerError)
			return
		}
		c.Running = true
		c.StartedOnce = true
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/stop") && r.Method == http.MethodPost:
		id, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/stop"))
		c, ok := f.containers[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		c.Running = false
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/wait") && r.Method == http.MethodPost:
		id, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/wait"))
		c, ok := f.containers[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		c.Running = false
		writeJSON(w, http.StatusOK, map[string]any{"StatusCode": c.ExitCode})
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/archive") && r.Method == http.MethodGet:
		reqPath := r.URL.Query().Get("path")
		data, ok := f.archives[reqPath]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		_, _ = w.Write(data)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/logs") && r.Method == http.MethodGet:
		id, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/logs"))
		c, ok := f.containers[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(c.Logs))
	case strings.HasPrefix(path, "/containers/") && r.Method == http.MethodDelete:
		id, _ := url.PathUnescape(strings.TrimPrefix(path, "/containers/"))
		if f.failRemove {
			http.Error(w, "remove failed", http.StatusInternalServerError)
			return
		}
		c, ok := f.containers[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		c.Removed = true
		c.Running = false
		delete(f.containers, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "not found: "+r.Method+" "+path, http.StatusNotFound)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func bodyMap(t *testing.T, raw any) map[string]any {
	t.Helper()
	m, ok := raw.(map[string]any)
	require.True(t, ok, "expected JSON object, got %T", raw)
	return m
}

func stringSlice(raw any) []string {
	arr, _ := raw.([]any)
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestDindRunnerHardenedContainerLifecycle(t *testing.T) {
	ctx := context.Background()
	engine, client := newFakeLabDind(t)
	runner := NewDindRunner(client, nil)
	avail, err := runner.Available(ctx)
	require.NoError(t, err)
	require.True(t, avail.Available)
	require.Equal(t, "dind", runner.Name())

	// Network labels/internal isolation and L2 no-masquerade/no-gateway.
	isolatedSpec := NetworkSpec{
		Name: "pwnix-lab-eng1-sliver-net", EngagementID: "eng1", Profile: NetworkProfileIsolated,
		Labels: map[string]string{labelService: "sliver"},
	}
	iso, err := runner.NetworkEnsure(ctx, isolatedSpec)
	require.NoError(t, err)
	require.True(t, iso.Internal)
	require.Equal(t, "eng1", iso.Labels[labelEngagement])
	require.Equal(t, NetworkProfileIsolated, iso.Labels[labelProfile])
	require.Equal(t, "sliver", iso.Labels[labelService])
	require.Len(t, engine.networkCreates, 1)
	createBody := engine.networkCreates[0]
	require.Equal(t, true, createBody["Internal"])
	require.NotContains(t, createBody, "IPAM")
	require.NotContains(t, createBody, "Options")
	rawCreate, _ := json.Marshal(createBody)
	require.NotContains(t, string(rawCreate), "Gateway")
	require.NotContains(t, string(rawCreate), "host")

	// Ensure is idempotent and reuses existing matching network.
	isoAgain, err := runner.NetworkEnsure(ctx, isolatedSpec)
	require.NoError(t, err)
	require.Equal(t, iso.ID, isoAgain.ID)
	require.Len(t, engine.networkCreates, 1)

	l2, err := runner.NetworkEnsure(ctx, NetworkSpec{
		Name: "pwnix-lab-eng1-responder-l2", EngagementID: "eng1", Profile: NetworkProfileIsolatedL2,
		Labels: map[string]string{labelService: "responder"},
	})
	require.NoError(t, err)
	require.Equal(t, NetworkProfileIsolatedL2, l2.Labels[labelProfile])
	require.Len(t, engine.networkCreates, 2)
	l2Body := engine.networkCreates[1]
	require.Equal(t, true, l2Body["Internal"])
	opts := bodyMap(t, l2Body["Options"])
	require.Equal(t, "false", opts["com.docker.network.bridge.enable_ip_masquerade"])
	require.Equal(t, "none", opts["com.docker.network.bridge.gateway_mode_ipv4"])
	require.Equal(t, "none", opts["com.docker.network.bridge.gateway_mode_ipv6"])
	require.NotContains(t, l2Body, "IPAM")

	_, err = runner.NetworkEnsure(ctx, NetworkSpec{Name: "control", EngagementID: "eng1", Profile: NetworkProfileIsolated})
	require.Error(t, err)
	_, err = runner.NetworkEnsure(ctx, NetworkSpec{Name: "pwnix-eng2", EngagementID: "eng1", Profile: NetworkProfileIsolated})
	require.Error(t, err)
	_, err = runner.NetworkEnsure(ctx, NetworkSpec{Name: "pwnix-lab-eng1-bad", EngagementID: "eng1", Profile: "host"})
	require.Error(t, err)

	// Volume labels/idempotent ensure/remove.
	vol, err := runner.VolumeEnsure(ctx, VolumeSpec{
		Name: "pwnix-lab-eng1-sliver-work", EngagementID: "eng1",
		Labels: map[string]string{labelService: "sliver"},
	})
	require.NoError(t, err)
	require.Equal(t, "pwnix-lab-eng1-sliver-work", vol)
	require.Len(t, engine.volumeCreates, 1)
	volBody := engine.volumeCreates[0]
	volLabels := bodyMap(t, volBody["Labels"])
	require.Equal(t, "eng1", volLabels[labelEngagement])
	require.Equal(t, "sliver", volLabels[labelService])
	_, err = runner.VolumeEnsure(ctx, VolumeSpec{Name: "pwnix-lab-eng1-sliver-work", EngagementID: "eng1"})
	require.NoError(t, err)
	require.Len(t, engine.volumeCreates, 1)

	// EnsureImage fails closed when missing; existing image succeeds.
	_, err = runner.EnsureImage(ctx, "pwnix-lab-sliver:local")
	require.Error(t, err)
	require.True(t, IsRunnerUnavailable(err))
	engine.images["pwnix-lab-sliver:local"] = true
	st, err := runner.EnsureImage(ctx, "pwnix-lab-sliver:local")
	require.NoError(t, err)
	require.True(t, st.Available)

	// Lazy image registry hook builds only registered specs.
	lazyRef := "pwnix-lab-lazy-test:local"
	if _, ok := sandbox.LookupToolImage(lazyRef); !ok {
		require.NoError(t, sandbox.RegisterToolImage(sandbox.ToolImageSpec{
			ImageRef: lazyRef, BaseImageRef: "alpine:3.22",
			Dockerfile: "FROM alpine:3.22\n",
		}))
	}
	engine.images["alpine:3.22"] = true
	images := sandbox.NewManager(client, "")
	lazyRunner := NewDindRunner(client, images)
	st, err = lazyRunner.EnsureImage(ctx, lazyRef)
	require.NoError(t, err)
	require.True(t, st.Available)
	require.Contains(t, engine.imageBuilds, lazyRef)

	// Hardened container spec defaults/clamps/allowlist and multi-network.
	cid, err := runner.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceID: "svc-1", RunID: "run-1", NodeID: "node-1",
		ServiceName: "responder", Image: "pwnix-lab-sliver:local",
		Networks: []NetworkAttachment{
			{Name: iso.Name, Profile: NetworkProfileIsolated, Internal: true},
			{Name: l2.Name, Profile: NetworkProfileIsolatedL2, Internal: true},
		},
		Volumes: []VolumeSpec{{Name: vol, EngagementID: "eng1"}},
		Labels:  map[string]string{"rt.m7.custom": "ok"},
		Limits: ResourceLimits{
			MemoryBytes: 1024 * 1024 * 1024, NanoCPUs: 1.0, PidsLimit: 2048,
		},
		ReadOnlyRootfs: true,
		Capabilities:   []string{CapabilityNetRaw, CapabilityNetAdmin},
	})
	require.NoError(t, err)
	require.Equal(t, "ctr-1", cid)
	require.Len(t, engine.containerCreates, 1)
	body := engine.containerCreates[0]
	require.Equal(t, SandboxUser, body["User"])
	hc := bodyMap(t, body["HostConfig"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []string{"ALL"}, stringSlice(hc["CapDrop"]))
	require.Equal(t, []string{"no-new-privileges"}, stringSlice(hc["SecurityOpt"]))
	require.Equal(t, []string{CapabilityNetRaw, CapabilityNetAdmin}, stringSlice(hc["CapAdd"]))
	require.Equal(t, float64(1024), hc["PidsLimit"])
	require.Equal(t, float64(1024*1024*1024), hc["Memory"])
	require.Equal(t, float64(1_000_000_000), hc["NanoCpus"])
	require.Equal(t, false, hc["AutoRemove"])
	require.NotContains(t, hc, "Privileged")
	require.NotContains(t, hc, "PortBindings")
	require.NotContains(t, hc, "PidMode")
	require.NotContains(t, hc, "IpcMode")
	tmpfs := bodyMap(t, hc["Tmpfs"])
	require.Contains(t, tmpfs, "/tmp")
	require.Contains(t, tmpfs, "/work")
	require.Equal(t, iso.Name, hc["NetworkMode"])
	require.NotEqual(t, "host", hc["NetworkMode"])
	mounts, ok := hc["Mounts"].([]any)
	require.True(t, ok)
	require.Len(t, mounts, 1)
	mount := bodyMap(t, mounts[0])
	require.Equal(t, "volume", mount["Type"])
	require.Equal(t, vol, mount["Source"])
	require.Equal(t, "/work/volumes/"+vol, mount["Target"])
	require.NotContains(t, mount, "bind")
	labels := bodyMap(t, body["Labels"])
	require.Equal(t, "eng1", labels[labelEngagement])
	require.Equal(t, "responder", labels[labelService])
	require.Equal(t, "svc-1", labels[labelServiceID])
	require.Equal(t, "run-1", labels[labelRun])
	require.Equal(t, "ok", labels["rt.m7.custom"])
	require.Equal(t, l2.Name, engine.networkConnects[0].Network)
	require.Equal(t, cid, engine.networkConnects[0].Container)

	// Start/inspect/logs/stop/remove.
	require.NoError(t, runner.StartContainer(ctx, cid))
	info, err := runner.InspectContainer(ctx, cid)
	require.NoError(t, err)
	require.True(t, info.Running)
	require.True(t, info.Healthy)
	require.Equal(t, "healthy", info.Health)
	engine.containers[cid].Logs = "line1\nline2\nline3\nline4\n"
	logs, err := runner.ContainerLogs(ctx, cid, 2)
	require.NoError(t, err)
	require.Equal(t, "line3\nline4\n", string(logs))
	logs, err = runner.ContainerLogs(ctx, cid, 0)
	require.NoError(t, err)
	require.Contains(t, string(logs), "line1")
	require.NoError(t, runner.StopContainer(ctx, cid, 5*time.Second))
	require.False(t, engine.containers[cid].Running)
	require.NoError(t, runner.RemoveContainer(ctx, cid, true))
	require.NotContains(t, engine.containers, cid)
	_, err = runner.InspectContainer(ctx, cid)
	require.ErrorIs(t, err, ErrContainerNotFound)
	// Idempotent removals.
	require.NoError(t, runner.RemoveContainer(ctx, cid, true))
	require.NoError(t, runner.StopContainer(ctx, cid, 5*time.Second))
	require.NoError(t, runner.NetworkRemove(ctx, l2.Name))
	require.NoError(t, runner.NetworkRemove(ctx, l2.Name))
	require.NoError(t, runner.VolumeRemove(ctx, vol))
	require.NoError(t, runner.VolumeRemove(ctx, vol))
}

func TestDindRunnerRejectsUnsafeInputs(t *testing.T) {
	ctx := context.Background()
	_, client := newFakeLabDind(t)
	runner := NewDindRunner(client, nil)
	base := ContainerSpec{
		EngagementID: "eng1", ServiceName: "sliver", Image: "pwnix-lab-sliver:local",
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-sliver-net", Profile: NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	}
	{
		spec := base
		spec.ReadOnlyRootfs = false
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
	}
	{
		spec := base
		spec.Capabilities = []string{"SYS_ADMIN"}
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "not allowed")
	}
	{
		spec := base
		spec.Networks = []NetworkAttachment{{Name: "control", Profile: NetworkProfileIsolated, Internal: true}}
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
	}
	{
		spec := base
		spec.Networks = []NetworkAttachment{{Name: "pwnix-lab-eng1-sliver-net", Profile: NetworkProfileIsolated, Internal: false}}
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
	}
	{
		spec := base
		spec.Networks = []NetworkAttachment{{Name: "pwnix-lab-eng1-sliver-net", Profile: "host", Internal: true}}
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
	}
	{
		spec := base
		spec.Limits = ResourceLimits{PidsLimit: 2049}
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
	}
	{
		spec := base
		spec.Image = "bad image:latest"
		_, err := runner.CreateContainer(ctx, spec)
		require.Error(t, err)
	}
}

func TestDindRunnerListOrphansAndEphemeral(t *testing.T) {
	ctx := context.Background()
	engine, client := newFakeLabDind(t)
	runner := NewDindRunner(client, nil)

	// Resources for two engagements.
	_, err := runner.NetworkEnsure(ctx, NetworkSpec{Name: "pwnix-lab-eng1-a-net", EngagementID: "eng1", Profile: NetworkProfileIsolated})
	require.NoError(t, err)
	_, err = runner.NetworkEnsure(ctx, NetworkSpec{Name: "pwnix-lab-eng2-b-net", EngagementID: "eng2", Profile: NetworkProfileIsolated})
	require.NoError(t, err)
	_, err = runner.VolumeEnsure(ctx, VolumeSpec{Name: "pwnix-lab-eng1-a-work", EngagementID: "eng1"})
	require.NoError(t, err)
	_, err = runner.VolumeEnsure(ctx, VolumeSpec{Name: "pwnix-lab-eng2-b-work", EngagementID: "eng2"})
	require.NoError(t, err)
	engine.images["pwnix-lab-sliver:local"] = true
	cid1, err := runner.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng1", ServiceName: "sliver", Image: "pwnix-lab-sliver:local",
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng1-a-net", Profile: NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.NoError(t, err)
	_, err = runner.CreateContainer(ctx, ContainerSpec{
		EngagementID: "eng2", ServiceName: "sliver", Image: "pwnix-lab-sliver:local",
		Networks:       []NetworkAttachment{{Name: "pwnix-lab-eng2-b-net", Profile: NetworkProfileIsolated, Internal: true}},
		ReadOnlyRootfs: true,
	})
	require.NoError(t, err)

	orphans, err := runner.ListOrphans(ctx, "eng1")
	require.NoError(t, err)
	require.Equal(t, []string{cid1}, orphans.Containers)
	require.Equal(t, []string{"pwnix-lab-eng1-a-net"}, orphans.Networks)
	require.Equal(t, []string{"pwnix-lab-eng1-a-work"}, orphans.Volumes)
	orphans2, err := runner.ListOrphans(ctx, "eng2")
	require.NoError(t, err)
	require.Len(t, orphans2.Containers, 1)
	require.Equal(t, []string{"pwnix-lab-eng2-b-net"}, orphans2.Networks)
	require.Equal(t, []string{"pwnix-lab-eng2-b-work"}, orphans2.Volumes)

	// Ephemeral run executes, captures bounded logs and removes container.
	engine.images["pwnix-lab-tools:local"] = true
	engine.nextLogs = "hello ephemeral\n"
	beforeCount := len(engine.containers)
	res, err := runner.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", RunID: "run-1", NodeID: "node-1", ServiceName: "atomic",
		Image: "pwnix-lab-tools:local", Cmd: []string{"echo", "hi"},
		NetworkName: "pwnix-lab-eng1-a-net", Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode)
	require.Equal(t, "hello ephemeral\n", string(res.Stdout))
	require.False(t, res.Truncated)
	require.NotEmpty(t, res.ContainerID)
	require.Len(t, engine.containers, beforeCount, "ephemeral container must be removed")

	// Ephemeral runs collect allowlisted /work/out files before removal and
	// reject unsafe collection paths before creating a container.
	archive, err := dind.BuildTarArchive([]dind.TarFile{{Name: "report.json", Data: []byte("{\"ok\":true}"), Mode: 0o644}})
	require.NoError(t, err)
	engine.archives["/work/out/report.json"] = archive
	engine.nextLogs = "collected run\n"
	collectBefore := len(engine.containerCreates)
	res, err = runner.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "atomic", Image: "pwnix-lab-tools:local",
		Cmd: []string{"echo", "hi"}, NetworkName: "pwnix-lab-eng1-a-net",
		Timeout: 5 * time.Second, CollectFiles: []string{"/work/out/report.json"},
	})
	require.NoError(t, err)
	require.Len(t, res.CollectedFiles, 1)
	require.Equal(t, "/work/out/report.json", res.CollectedFiles[0].Path)
	require.Equal(t, "{\"ok\":true}", string(res.CollectedFiles[0].Data))
	require.Len(t, engine.containers, beforeCount, "ephemeral container must be removed after collection")
	_, err = runner.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "atomic", Image: "pwnix-lab-tools:local",
		Cmd: []string{"echo", "hi"}, NetworkName: "pwnix-lab-eng1-a-net",
		CollectFiles: []string{"/etc/passwd"},
	})
	require.Error(t, err)
	require.Equal(t, collectBefore+1, len(engine.containerCreates))

	// Start failure removes the created container too.
	engine.failStart = true
	_, err = runner.RunEphemeral(ctx, EphemeralSpec{
		EngagementID: "eng1", ServiceName: "atomic", Image: "pwnix-lab-tools:local",
		Cmd: []string{"echo", "hi"}, NetworkName: "pwnix-lab-eng1-a-net",
	})
	require.Error(t, err)
	require.Len(t, engine.containers, beforeCount, "failed ephemeral container must be removed")

	// Orphan cleanup via runner remove APIs.
	require.NoError(t, runner.RemoveContainer(ctx, cid1, true))
	require.NoError(t, runner.NetworkRemove(ctx, "pwnix-lab-eng1-a-net"))
	require.NoError(t, runner.VolumeRemove(ctx, "pwnix-lab-eng1-a-work"))
	remaining, err := runner.ListOrphans(ctx, "eng1")
	require.NoError(t, err)
	require.Empty(t, remaining.Containers)
	require.Empty(t, remaining.Networks)
	require.Empty(t, remaining.Volumes)
}

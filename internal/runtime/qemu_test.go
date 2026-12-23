package runtime_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/runtime"
)

// --- QEMU fake dind server -------------------------------------------------

type qemuTestRequest struct {
	Method   string
	Path     string
	RawQuery string
	Query    url.Values
	Body     []byte
}

type qemuTestContainer struct {
	ID         string
	Name       string
	Image      string
	Running    bool
	Labels     map[string]string
	Entrypoint []string
	Cmd        []string
	Env        []string
	Body       []byte
}

type qemuTestServer struct {
	t      *testing.T
	server *httptest.Server
	mu     sync.Mutex

	requests   []qemuTestRequest
	containers map[string]*qemuTestContainer
	created    []*qemuTestContainer
	nextID     int

	waitExit           int
	waitExitByContains map[string]int
	startStatus        int
	startResponse      string
	createStatus       int
	createResponse     string
	logsStatus         int
	logsStdout         string
	logsStderr         string
	listStatus         int
	listResponse       string
	deleteStatus       int
	deleteStatusByID   map[string]int
	connectStatus      int
	connectResponse    string
}

func newQEMUTestServer(t *testing.T) (*httptest.Server, *qemuTestServer) {
	t.Helper()
	f := &qemuTestServer{
		t:                  t,
		containers:         map[string]*qemuTestContainer{},
		waitExitByContains: map[string]int{},
		deleteStatusByID:   map[string]int{},
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f.server, f
}

func (f *qemuTestServer) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, qemuTestRequest{
		Method:   r.Method,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		Query:    r.URL.Query(),
		Body:     append([]byte(nil), body...),
	})

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
		if f.createStatus != 0 {
			msg := f.createResponse
			if msg == "" {
				msg = `{"message":"create failed"}`
			}
			writeRuntimeJSON(w, f.createStatus, msg)
			return
		}
		var payload struct {
			Image      string            `json:"Image"`
			Entrypoint []string          `json:"Entrypoint"`
			Cmd        []string          `json:"Cmd"`
			Env        []string          `json:"Env"`
			Labels     map[string]string `json:"Labels"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			f.t.Errorf("qemu fake dind: bad create body: %v", err)
			writeRuntimeJSON(w, http.StatusBadRequest, `{"message":"bad request"}`)
			return
		}
		f.nextID++
		id := fmt.Sprintf("q-%d", f.nextID)
		name := r.URL.Query().Get("name")
		labels := payload.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		c := &qemuTestContainer{
			ID:         id,
			Name:       name,
			Image:      payload.Image,
			Labels:     labels,
			Entrypoint: append([]string(nil), payload.Entrypoint...),
			Cmd:        append([]string(nil), payload.Cmd...),
			Env:        append([]string(nil), payload.Env...),
			Body:       append([]byte(nil), body...),
		}
		f.containers[id] = c
		f.created = append(f.created, c)
		writeRuntimeJSON(w, http.StatusCreated, fmt.Sprintf(`{"Id":%q}`, id))

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/networks/") && strings.HasSuffix(r.URL.Path, "/connect"):
		if f.connectStatus != 0 {
			msg := f.connectResponse
			if msg == "" {
				msg = `{"message":"connect failed"}`
			}
			writeRuntimeJSON(w, f.connectStatus, msg)
			return
		}
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/start"):
		if f.startStatus != 0 {
			msg := f.startResponse
			if msg == "" {
				msg = `{"message":"start failed"}`
			}
			writeRuntimeJSON(w, f.startStatus, msg)
			return
		}
		id, ok := containerIDForPath(r.URL.Path, "/start")
		if !ok {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
			return
		}
		c := f.containers[id]
		if c == nil {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		c.Running = true
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/wait"):
		id, ok := containerIDForPath(r.URL.Path, "/wait")
		if !ok {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
			return
		}
		c := f.containers[id]
		if c == nil {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		command := strings.Join(c.Cmd, " ")
		code := f.waitExit
		for needle, exit := range f.waitExitByContains {
			if strings.Contains(command, needle) {
				code = exit
				break
			}
		}
		c.Running = false
		writeRuntimeJSON(w, http.StatusOK, fmt.Sprintf(`{"StatusCode":%d}`, code))

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/logs"):
		if f.logsStatus != 0 {
			writeRuntimeJSON(w, f.logsStatus, `{"message":"logs failed"}`)
			return
		}
		id, ok := containerIDForPath(r.URL.Path, "/logs")
		if !ok || f.containers[id] == nil {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
		w.WriteHeader(http.StatusOK)
		if f.logsStdout != "" {
			_, _ = w.Write(runtimeLogFrame(1, f.logsStdout))
		}
		if f.logsStderr != "" {
			_, _ = w.Write(runtimeLogFrame(2, f.logsStderr))
		}

	case r.Method == http.MethodGet && r.URL.Path != "/containers/json" && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
		id, ok := containerIDForPath(r.URL.Path, "/json")
		if !ok {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
			return
		}
		c := f.containers[id]
		if c == nil {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		status := "exited"
		if c.Running {
			status = "running"
		}
		payload, _ := json.Marshal(map[string]any{
			"Id":   c.ID,
			"Name": "/" + c.ID,
			"Config": map[string]any{
				"Image":  c.Image,
				"Labels": c.Labels,
			},
			"State": map[string]any{
				"Status":   status,
				"Running":  c.Running,
				"ExitCode": 0,
			},
			"Mounts": []map[string]string{{"Type": "volume", "Destination": "/data"}},
		})
		writeRuntimeJSON(w, http.StatusOK, string(payload))

	case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
		if f.listStatus != 0 {
			msg := f.listResponse
			if msg == "" {
				msg = `{"message":"list failed"}`
			}
			writeRuntimeJSON(w, f.listStatus, msg)
			return
		}
		labelFilters := map[string]string{}
		if raw := r.URL.Query().Get("filters"); raw != "" {
			var filters map[string][]string
			if err := json.Unmarshal([]byte(raw), &filters); err == nil {
				for _, expr := range filters["label"] {
					key, value, ok := strings.Cut(expr, "=")
					if ok {
						labelFilters[key] = value
					}
				}
			}
		}
		ids := make([]string, 0, len(f.containers))
		for id := range f.containers {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		items := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			c := f.containers[id]
			match := true
			for key, value := range labelFilters {
				if c.Labels[key] != value {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			state := "exited"
			if c.Running {
				state = "running"
			}
			items = append(items, map[string]any{
				"Id": id, "Names": []string{"/" + id}, "Image": c.Image,
				"State": state, "Labels": c.Labels,
			})
		}
		raw, _ := json.Marshal(items)
		writeRuntimeJSON(w, http.StatusOK, string(raw))

	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
		id, ok := containerIDForPath(r.URL.Path, "")
		if !ok {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
			return
		}
		if code := f.deleteStatusByID[id]; code != 0 {
			writeRuntimeJSON(w, code, `{"message":"delete failed"}`)
			return
		}
		if f.deleteStatus != 0 {
			writeRuntimeJSON(w, f.deleteStatus, `{"message":"delete failed"}`)
			return
		}
		if _, exists := f.containers[id]; !exists {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		delete(f.containers, id)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
	}
}

func (f *qemuTestServer) recorded() []qemuTestRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]qemuTestRequest, len(f.requests))
	for i, req := range f.requests {
		req.Body = append([]byte(nil), req.Body...)
		out[i] = req
	}
	return out
}

func (f *qemuTestServer) createdContainers() []*qemuTestContainer {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*qemuTestContainer, len(f.created))
	for i, c := range f.created {
		cp := *c
		cp.Labels = copyQEMUTestMap(c.Labels)
		cp.Entrypoint = append([]string(nil), c.Entrypoint...)
		cp.Cmd = append([]string(nil), c.Cmd...)
		cp.Env = append([]string(nil), c.Env...)
		cp.Body = append([]byte(nil), c.Body...)
		out[i] = &cp
	}
	return out
}

func (f *qemuTestServer) hasContainer(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.containers[id]
	return ok
}

func (f *qemuTestServer) running(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.containers[id]
	return c != nil && c.Running
}

func (f *qemuTestServer) seedContainer(id, image string, running bool, labels map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.containers[id] = &qemuTestContainer{
		ID: id, Image: image, Running: running, Labels: copyQEMUTestMap(labels),
	}
}

func copyQEMUTestMap(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

func newQEMUFakeRuntime(t *testing.T, imageDir string) (*runtime.QEMURuntime, *qemuTestServer) {
	t.Helper()
	srv, fake := newQEMUTestServer(t)
	engine, err := dind.New(srv.URL, srv.Client())
	require.NoError(t, err)
	return &runtime.QEMURuntime{
		Engine:      engine,
		ImageDir:    imageDir,
		RunnerImage: "pwnix-qemu-runner:local",
		DataVolume:  "rt-vm-data",
	}, fake
}

func writeQEMUBaseImage(t *testing.T, dir, name string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("qcow2-base"), 0o644))
}

func validQEMUSpec(imageRef string) runtime.WorkloadSpec {
	return runtime.WorkloadSpec{
		EngagementID: "eng-1",
		RunID:        "r1",
		NodeID:       "n1",
		SessionID:    "s1",
		Kind:         runtime.KindVM,
		ImageRef:     imageRef,
		Environment:  domain.EnvironmentLab,
	}
}

func qemuHelperCommandFromBody(body []byte) (string, bool) {
	var payload struct {
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", false
	}
	if len(payload.Entrypoint) == 2 && payload.Entrypoint[0] == "/bin/sh" && payload.Entrypoint[1] == "-c" {
		return strings.Join(payload.Cmd, " "), true
	}
	return "", false
}

func findQEMUHelperCommands(reqs []qemuTestRequest) []string {
	out := []string{}
	for _, req := range reqs {
		if req.Method != http.MethodPost || req.Path != "/containers/create" {
			continue
		}
		if cmd, ok := qemuHelperCommandFromBody(req.Body); ok {
			out = append(out, cmd)
		}
	}
	return out
}

func findQEMUHelperCommandsFromRuntime(reqs []runtimeTestRequest) []string {
	out := []string{}
	for _, req := range reqs {
		if req.Method != http.MethodPost || req.Path != "/containers/create" {
			continue
		}
		if cmd, ok := qemuHelperCommandFromBody(req.Body); ok {
			out = append(out, cmd)
		}
	}
	return out
}

// --- Tests -----------------------------------------------------------------

func TestQEMURejectsTraversalAndBuildsArgs(t *testing.T) {
	ctx := context.Background()
	srv, fake := newRuntimeTestDindRecorder(t)
	engine := newRuntimeDindEngine(t, srv)
	rt := &runtime.QEMURuntime{
		Engine: engine, ImageDir: t.TempDir(),
		RunnerImage: "pwnix-qemu-runner:local", DataVolume: "rt-vm-data",
	}
	_, err := rt.Create(ctx, runtime.WorkloadSpec{
		EngagementID: "eng-1", Kind: runtime.KindVM, ImageRef: "../etc/passwd",
	})
	require.ErrorIs(t, err, runtime.ErrImageMissing)
	requireNoRequests(t, fake)

	args := rt.BuildQEMUArgs("overlay.qcow2", runtime.ResourceLimits{MemoryBytes: 4 << 30, NanoCPUs: 2})
	require.Contains(t, args, "-drive")
	require.Contains(t, args, "file=/data/overlay.qcow2,format=qcow2")
	require.Contains(t, args, "-m")
	require.Contains(t, args, "4096")
	require.Contains(t, args, "-smp")
	require.Contains(t, args, "2")
	require.Equal(t, args, rt.BuildQEMUArgs("overlay.qcow2", runtime.ResourceLimits{MemoryBytes: 4 << 30, NanoCPUs: 2}))
	require.Equal(t, args, runtime.BuildQEMUArgs("overlay.qcow2", runtime.ResourceLimits{MemoryBytes: 4 << 30, NanoCPUs: 2_000_000_000}))

	defaults := runtime.BuildQEMUArgs("overlay.qcow2", runtime.ResourceLimits{})
	require.Contains(t, defaults, "-m")
	require.Contains(t, defaults, "4096")
	require.Contains(t, defaults, "-smp")
	require.Contains(t, defaults, "2")

	halfGiB := runtime.BuildQEMUArgs("overlay.qcow2", runtime.ResourceLimits{MemoryBytes: 512 << 20, NanoCPUs: 1})
	require.Contains(t, halfGiB, "512")
	require.Contains(t, halfGiB, "1")

	bad := runtime.BuildQEMUArgs("../evil;rm -rf /", runtime.ResourceLimits{})
	joined := strings.Join(bad, " ")
	require.NotContains(t, joined, "..")
	require.NotContains(t, joined, ";")
	require.True(t, strings.HasPrefix(joined, "-m 4096 -smp 2 -drive file=/data/vm-"))
}

func TestQEMUResetUsesSnapshotAndExecUnsupported(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")
	rt, fake := newQEMUFakeRuntime(t, imageDir)
	spec := validQEMUSpec("base.qcow2")
	spec.Cleanup = runtime.CleanupSpec{Remove: true}

	ref, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	require.Len(t, fake.createdContainers(), 2)
	overlay := ref.Labels["rt.overlay"]
	require.NotEmpty(t, overlay)
	require.NoError(t, rt.Start(ctx, ref))
	require.True(t, fake.running(ref.ID))

	before := len(fake.recorded())
	require.NoError(t, rt.Snapshot(ctx, ref, "clean"))
	reqs := fake.recorded()[before:]
	cmds := findQEMUHelperCommands(reqs)
	require.Contains(t, cmds, "qemu-img snapshot -c clean /data/"+overlay)
	require.True(t, fake.running(ref.ID), "snapshot helper must not remove the runner container")
	// Helper container was started, waited, logged and removed.
	var helperID string
	for _, req := range reqs {
		if req.Method == http.MethodPost && req.Path == "/containers/create" {
			helperID = "q-3"
		}
	}
	require.NotEmpty(t, helperID)
	require.False(t, fake.hasContainer(helperID))

	before = len(fake.recorded())
	require.NoError(t, rt.Reset(ctx, ref, "base"))
	reqs = fake.recorded()[before:]
	cmds = findQEMUHelperCommands(reqs)
	require.Contains(t, cmds, "qemu-img snapshot -a base /data/"+overlay)
	require.True(t, fake.running(ref.ID))

	// A ref reconstructed from the spec fields without the rt.overlay label
	// resolves the same deterministic overlay as Create.
	reconstructed := runtime.WorkloadRef{
		ID: ref.ID, EngagementID: ref.EngagementID, RunID: ref.RunID,
		NodeID: ref.NodeID, SessionID: ref.SessionID, ImageRef: ref.ImageRef,
	}
	before = len(fake.recorded())
	require.NoError(t, rt.Reset(ctx, reconstructed, "base"))
	require.Contains(t, findQEMUHelperCommands(fake.recorded()[before:]), "qemu-img snapshot -a base /data/"+overlay)

	// A manually constructed ref without labels still resolves a safe overlay.
	before = len(fake.recorded())
	require.NoError(t, rt.Reset(ctx, runtime.WorkloadRef{ID: "vm-manual"}, "base"))
	reqs = fake.recorded()[before:]
	manualCmds := findQEMUHelperCommands(reqs)
	require.Len(t, manualCmds, 1)
	require.True(t, strings.HasPrefix(manualCmds[0], "qemu-img snapshot -a base /data/vm-"))
	require.Contains(t, manualCmds[0], ".qcow2")

	before = len(fake.recorded())
	_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
	require.ErrorIs(t, err, runtime.ErrUnsupported)
	require.Len(t, fake.recorded(), before, "Exec must not reach Docker")
}

func TestQEMURejectsCapabilities(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")

	srv, fake := newRuntimeTestDindRecorder(t)
	rt := &runtime.QEMURuntime{
		Engine: newRuntimeDindEngine(t, srv), ImageDir: imageDir,
		RunnerImage: "pwnix-qemu-runner:local", DataVolume: "rt-vm-data",
	}
	spec := validQEMUSpec("base.qcow2")
	spec.AllowedCapabilities = []string{"NET_RAW"}
	spec.Capabilities = []string{"NET_RAW"}
	_, err := rt.Create(ctx, spec)
	require.ErrorIs(t, err, runtime.ErrCapabilityNotAllowed)
	requireNoRequests(t, fake)

	spec.Capabilities = nil
	ref, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, runtime.ProviderQEMU, ref.Provider)
	require.Equal(t, runtime.KindVM, ref.Kind)
	require.Equal(t, "base.qcow2", ref.ImageRef)
	require.True(t, fake.hasContainer(ref.ID))
	cmds := findQEMUHelperCommandsFromRuntime(fake.recorded())
	require.Len(t, cmds, 1)
	require.Contains(t, cmds[0], "qemu-img create -f qcow2 -b /data/base.qcow2 -F qcow2 /data/")
	require.Contains(t, cmds[0], ref.Labels["rt.overlay"])
}

func TestQEMUCreateValidatesImageRefAndSpec(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")
	outside := filepath.Join(t.TempDir(), "outside.qcow2")
	require.NoError(t, os.WriteFile(outside, []byte("outside"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(imageDir, "link.qcow2")))

	invalidImages := []string{
		"", "missing.qcow2", "/etc/passwd", "../base.qcow2", "sub/base.qcow2",
		"base\\qemu.qcow2", "base.qcow2\x00", ".", "..", "base..qcow2",
		"base;rm.qcow2", "base qcow2", "base\nqcow2", "link.qcow2", "-base.qcow2",
		strings.Repeat("a", 300) + ".qcow2",
	}
	for _, imageRef := range invalidImages {
		t.Run("image_"+fmt.Sprintf("%q", imageRef), func(t *testing.T) {
			rt, fake := newQEMUFakeRuntime(t, imageDir)
			spec := validQEMUSpec(imageRef)
			_, err := rt.Create(ctx, spec)
			require.ErrorIs(t, err, runtime.ErrImageMissing)
			require.Empty(t, fake.recorded())
		})
	}

	specCases := []struct {
		name    string
		mutate  func(*runtime.WorkloadSpec)
		wantErr error
	}{
		{"non-vm kind", func(s *runtime.WorkloadSpec) { s.Kind = runtime.KindSession }, runtime.ErrUnsupported},
		{"unknown kind", func(s *runtime.WorkloadSpec) { s.Kind = "bogus" }, runtime.ErrUnsupported},
		{"missing engagement", func(s *runtime.WorkloadSpec) { s.EngagementID = "" }, nil},
		{"padded engagement", func(s *runtime.WorkloadSpec) { s.EngagementID = " eng-1 " }, nil},
		{"bad environment", func(s *runtime.WorkloadSpec) { s.Environment = "staging" }, nil},
		{"negative memory", func(s *runtime.WorkloadSpec) { s.Limits.MemoryBytes = -1 }, nil},
		{"negative cpus", func(s *runtime.WorkloadSpec) { s.Limits.NanoCPUs = -1 }, nil},
		{"negative pids", func(s *runtime.WorkloadSpec) { s.Limits.PidsLimit = -1 }, nil},
		{"negative ttl", func(s *runtime.WorkloadSpec) { s.Limits.TTL = -1 }, nil},
		{"negative timeout", func(s *runtime.WorkloadSpec) { s.Limits.Timeout = -1 }, nil},
		{"memory out of bounds", func(s *runtime.WorkloadSpec) { s.Limits.MemoryBytes = 2 << 40 }, nil},
		{"cpus out of bounds", func(s *runtime.WorkloadSpec) { s.Limits.NanoCPUs = 2048_000_000_000 }, nil},
		{"reserved label", func(s *runtime.WorkloadSpec) { s.Labels = map[string]string{"rt.engagement": "other"} }, nil},
		{"label control", func(s *runtime.WorkloadSpec) { s.Labels = map[string]string{"k": "a\x00b"} }, nil},
		{"bad env name", func(s *runtime.WorkloadSpec) { s.Envs = map[string]string{"BAD-NAME": "v"} }, nil},
		{"cmd nul", func(s *runtime.WorkloadSpec) { s.Cmd = []string{"a\x00b"} }, nil},
		{"network missing segment", func(s *runtime.WorkloadSpec) { s.Networks = []runtime.NetworkAttachment{{}} }, nil},
		{"primary network alias", func(s *runtime.WorkloadSpec) {
			s.Networks = []runtime.NetworkAttachment{{SegmentID: "seg-a", Alias: "primary"}}
		}, nil},
		{"secret file binding", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{{CredentialID: "cred-1", FilePath: "/work/credentials"}}
		}, runtime.ErrUnsupported},
		{"secret env binding", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{{CredentialID: "cred-1", EnvVar: "PWNIX_PW"}}
		}, runtime.ErrUnsupported},
	}
	for _, tc := range specCases {
		t.Run(tc.name, func(t *testing.T) {
			rt, fake := newQEMUFakeRuntime(t, imageDir)
			spec := validQEMUSpec("base.qcow2")
			tc.mutate(&spec)
			_, err := rt.Create(ctx, spec)
			require.Error(t, err)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			}
			if tc.name == "secret file binding" {
				require.NotContains(t, err.Error(), "cred-1")
				require.NotContains(t, err.Error(), "/work/credentials")
			}
			require.Empty(t, fake.recorded())
		})
	}

	t.Run("missing image dir", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, "")
		_, err := rt.Create(ctx, validQEMUSpec("base.qcow2"))
		require.ErrorIs(t, err, runtime.ErrImageMissing)
		require.Empty(t, fake.recorded())
	})

	t.Run("missing runner image and data volume", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		rt.RunnerImage = ""
		_, err := rt.Create(ctx, validQEMUSpec("base.qcow2"))
		require.Error(t, err)
		require.Empty(t, fake.recorded())

		rt, fake = newQEMUFakeRuntime(t, imageDir)
		rt.DataVolume = "../bad"
		_, err = rt.Create(ctx, validQEMUSpec("base.qcow2"))
		require.Error(t, err)
		require.Empty(t, fake.recorded())
	})

	t.Run("nil engine and nil receiver", func(t *testing.T) {
		var nilRT *runtime.QEMURuntime
		_, err := nilRT.Create(ctx, validQEMUSpec("base.qcow2"))
		require.Error(t, err)
		_, err = (&runtime.QEMURuntime{ImageDir: imageDir}).Create(ctx, validQEMUSpec("base.qcow2"))
		require.Error(t, err)
		require.Error(t, nilRT.Start(ctx, runtime.WorkloadRef{ID: "vm-1"}))
		require.Error(t, nilRT.Stop(ctx, runtime.WorkloadRef{ID: "vm-1"}, true))
		require.Error(t, nilRT.Cleanup(ctx, runtime.WorkloadRef{ID: "vm-1"}))
		_, err = nilRT.Logs(ctx, runtime.WorkloadRef{ID: "vm-1"}, 1)
		require.Error(t, err)
		_, err = nilRT.Stats(ctx, runtime.WorkloadRef{ID: "vm-1"})
		require.Error(t, err)
		_, err = nilRT.Reconcile(ctx, "eng-1")
		require.Error(t, err)
		_, err = nilRT.Exec(ctx, runtime.WorkloadRef{ID: "vm-1"}, []string{"id"}, runtime.ExecOptions{})
		require.ErrorIs(t, err, runtime.ErrUnsupported)
	})
}

func TestQEMUCreateOverlayRunnerAndRef(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")
	rt, fake := newQEMUFakeRuntime(t, imageDir)
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	rt.Now = func() time.Time { return fixedNow }

	spec := runtime.WorkloadSpec{
		EngagementID: "eng-1", RunID: "r1", NodeID: "n1", SessionID: "s1",
		Kind: runtime.KindVM, ImageRef: "base.qcow2",
		Envs:   map[string]string{"B": "2", "A": "1"},
		Labels: map[string]string{"team": "red"},
		Limits: runtime.ResourceLimits{
			MemoryBytes: 4 << 30, NanoCPUs: 2_000_000_000, PidsLimit: 64,
			TTL: 30 * time.Minute, Timeout: 5 * time.Second,
		},
		Cleanup: runtime.CleanupSpec{TTL: 45 * time.Minute, Remove: true, ActionsJSON: `{"keep":false}`},
		Networks: []runtime.NetworkAttachment{
			{SegmentID: "seg-a", IP: "10.0.0.5"},
			{SegmentID: "seg-b", Alias: "alias-b", IP: "10.0.0.6"},
		},
		Environment: domain.EnvironmentLab,
	}
	ref, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	require.NotEmpty(t, ref.ID)
	require.Equal(t, runtime.ProviderQEMU, ref.Provider)
	require.Equal(t, "eng-1", ref.EngagementID)
	require.Equal(t, "r1", ref.RunID)
	require.Equal(t, "n1", ref.NodeID)
	require.Equal(t, "s1", ref.SessionID)
	require.Equal(t, runtime.KindVM, ref.Kind)
	require.Equal(t, "base.qcow2", ref.ImageRef)
	require.False(t, ref.Running)
	require.True(t, ref.ExpiresAt.Equal(fixedNow.Add(30*time.Minute)))
	require.Equal(t, 5*time.Second, ref.Timeout)
	require.Equal(t, spec.Cleanup, ref.Cleanup)
	require.Empty(t, ref.SecretBindings)

	overlay := ref.Labels["rt.overlay"]
	require.NotEmpty(t, overlay)
	require.True(t, strings.HasPrefix(overlay, "vm-"))
	require.True(t, strings.HasSuffix(overlay, ".qcow2"))
	require.NotContains(t, overlay, "/")
	require.NotContains(t, overlay, "..")
	require.Equal(t, overlay, ref.Labels["rt.overlay"])

	created := fake.createdContainers()
	require.Len(t, created, 2)
	helper := created[0]
	runner := created[1]
	require.Equal(t, runner.ID, ref.ID)
	require.False(t, fake.hasContainer(helper.ID), "helper container must be removed")
	require.True(t, fake.hasContainer(runner.ID), "runner container exists (not started)")
	require.False(t, fake.running(runner.ID))

	require.Equal(t, "pwnix-qemu-runner:local", helper.Image)
	require.Equal(t, []string{"/bin/sh", "-c"}, helper.Entrypoint)
	require.Len(t, helper.Cmd, 1)
	require.Equal(t, "qemu-img create -f qcow2 -b /data/base.qcow2 -F qcow2 /data/"+overlay, helper.Cmd[0])
	helperBody := decodeJSONBody(t, helper.Body)
	helperLabels, ok := helperBody["Labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, map[string]any{
		"rt.engagement": "eng-1",
		"rt.run":        "r1",
		"rt.node":       "n1",
		"rt.session":    "s1",
		"rt.kind":       "vm",
		"rt.overlay":    overlay,
		"team":          "red",
	}, helperLabels)
	helperHostConfig, ok := helperBody["HostConfig"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, helperHostConfig["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, helperHostConfig["CapDrop"])
	require.Equal(t, []any{"no-new-privileges:true"}, helperHostConfig["SecurityOpt"])
	require.Equal(t, "none", helperHostConfig["NetworkMode"])
	helperMounts, ok := helperHostConfig["Mounts"].([]any)
	require.True(t, ok)
	require.Len(t, helperMounts, 1)
	helperMount := helperMounts[0].(map[string]any)
	require.Equal(t, "volume", helperMount["Type"])
	require.Equal(t, "rt-vm-data", helperMount["Source"])
	require.Equal(t, "/data", helperMount["Target"])

	require.Equal(t, "pwnix-qemu-runner:local", runner.Image)
	require.Equal(t, []string{"qemu-system-x86_64"}, runner.Entrypoint)
	require.Equal(t, runtime.BuildQEMUArgs(overlay, spec.Limits), runner.Cmd)
	require.Equal(t, []string{"A=1", "B=2"}, runner.Env)
	runnerBody := decodeJSONBody(t, runner.Body)
	runnerLabels := runnerBody["Labels"].(map[string]any)
	require.Equal(t, "vm", runnerLabels["rt.kind"])
	require.Equal(t, "eng-1", runnerLabels["rt.engagement"])
	require.Equal(t, "r1", runnerLabels["rt.run"])
	require.Equal(t, "n1", runnerLabels["rt.node"])
	require.Equal(t, "s1", runnerLabels["rt.session"])
	require.Equal(t, overlay, runnerLabels["rt.overlay"])
	require.Equal(t, "red", runnerLabels["team"])
	runnerHostConfig := runnerBody["HostConfig"].(map[string]any)
	require.Equal(t, true, runnerHostConfig["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, runnerHostConfig["CapDrop"])
	require.Equal(t, []any{"no-new-privileges:true"}, runnerHostConfig["SecurityOpt"])
	require.Equal(t, float64(4<<30), runnerHostConfig["Memory"])
	require.Equal(t, float64(2_000_000_000), runnerHostConfig["NanoCpus"])
	require.Equal(t, float64(64), runnerHostConfig["PidsLimit"])
	require.Equal(t, "seg-a", runnerHostConfig["NetworkMode"])
	runnerMounts := runnerHostConfig["Mounts"].([]any)
	require.Len(t, runnerMounts, 1)
	runnerMount := runnerMounts[0].(map[string]any)
	require.Equal(t, "rt-vm-data", runnerMount["Source"])
	require.Equal(t, "/data", runnerMount["Target"])
	tmpfs := runnerHostConfig["Tmpfs"].(map[string]any)
	require.Contains(t, tmpfs["/tmp"], "noexec")
	require.Contains(t, tmpfs["/tmp"], "nosuid")
	netCfg := runnerBody["NetworkingConfig"].(map[string]any)
	endpoints := netCfg["EndpointsConfig"].(map[string]any)
	segA := endpoints["seg-a"].(map[string]any)
	require.Equal(t, "10.0.0.5", segA["IPAMConfig"].(map[string]any)["IPv4Address"])

	reqs := fake.recorded()
	connectIdx := -1
	for i, req := range reqs {
		if req.Method == http.MethodPost && req.Path == "/networks/seg-b/connect" {
			connectIdx = i
			body := decodeJSONBody(t, req.Body)
			require.Equal(t, runner.ID, body["Container"])
			ep := body["EndpointConfig"].(map[string]any)
			require.Equal(t, []any{"alias-b"}, ep["Aliases"])
			require.Equal(t, "10.0.0.6", ep["IPAMConfig"].(map[string]any)["IPv4Address"])
		}
	}
	require.GreaterOrEqual(t, connectIdx, 0)

	// Same spec produces the same deterministic overlay and args; a different
	// session identity produces a different overlay (no collision).
	rt2, fake2 := newQEMUFakeRuntime(t, imageDir)
	ref2, err := rt2.Create(ctx, spec)
	require.NoError(t, err)
	require.Equal(t, overlay, ref2.Labels["rt.overlay"])
	require.Equal(t, fake2.createdContainers()[1].Cmd, runner.Cmd)
	spec.SessionID = "s2"
	rt3, _ := newQEMUFakeRuntime(t, imageDir)
	ref3, err := rt3.Create(ctx, spec)
	require.NoError(t, err)
	require.NotEqual(t, overlay, ref3.Labels["rt.overlay"])
}

func TestQEMUCleanupHonorsRemoveAndIdempotent(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")

	t.Run("remove true removes container and overlay", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		spec := validQEMUSpec("base.qcow2")
		spec.Cleanup = runtime.CleanupSpec{Remove: true}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		overlay := ref.Labels["rt.overlay"]
		require.NoError(t, rt.Start(ctx, ref))
		require.True(t, fake.hasContainer(ref.ID))

		before := len(fake.recorded())
		require.NoError(t, rt.Cleanup(ctx, ref))
		require.False(t, fake.hasContainer(ref.ID))
		reqs := fake.recorded()[before:]
		deletedRunner := false
		for _, req := range reqs {
			if req.Method == http.MethodDelete && req.Path == "/containers/"+ref.ID {
				deletedRunner = true
				require.Equal(t, "1", req.Query.Get("force"))
				require.Equal(t, "1", req.Query.Get("v"))
			}
		}
		require.True(t, deletedRunner)
		cmds := findQEMUHelperCommands(reqs)
		require.Contains(t, cmds, "rm -f /data/"+overlay)
		// The overlay helper itself is removed as well.
		for _, c := range fake.createdContainers() {
			if len(c.Cmd) == 1 && c.Cmd[0] == "rm -f /data/"+overlay {
				require.False(t, fake.hasContainer(c.ID))
			}
		}

		// Idempotent: missing container/overlay still succeeds.
		require.NoError(t, rt.Cleanup(ctx, ref))
		require.NoError(t, rt.Stop(ctx, ref, false))

		// Stop with Remove=true removes container and overlay too.
		spec2 := validQEMUSpec("base.qcow2")
		spec2.Cleanup = runtime.CleanupSpec{Remove: true}
		ref2, err := rt.Create(ctx, spec2)
		require.NoError(t, err)
		before = len(fake.recorded())
		require.NoError(t, rt.Stop(ctx, ref2, false))
		require.False(t, fake.hasContainer(ref2.ID))
		require.Contains(t, findQEMUHelperCommands(fake.recorded()[before:]), "rm -f /data/"+ref2.Labels["rt.overlay"])
	})

	t.Run("remove false keeps overlay", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		spec := validQEMUSpec("base.qcow2")
		spec.Cleanup = runtime.CleanupSpec{Remove: false}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.NoError(t, rt.Start(ctx, ref))

		before := len(fake.recorded())
		require.NoError(t, rt.Cleanup(ctx, ref))
		require.False(t, fake.hasContainer(ref.ID))
		for _, cmd := range findQEMUHelperCommands(fake.recorded()[before:]) {
			require.NotContains(t, cmd, "rm -f")
		}
		require.NoError(t, rt.Cleanup(ctx, ref))

		ref2, err := rt.Create(ctx, validQEMUSpec("base.qcow2"))
		require.NoError(t, err)
		before = len(fake.recorded())
		require.NoError(t, rt.Stop(ctx, ref2, true))
		require.False(t, fake.hasContainer(ref2.ID))
		for _, cmd := range findQEMUHelperCommands(fake.recorded()[before:]) {
			require.NotContains(t, cmd, "rm -f")
		}
	})
}

func TestQEMUStartLogsStatsAndReconcile(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")
	rt, fake := newQEMUFakeRuntime(t, imageDir)
	ref, err := rt.Create(ctx, validQEMUSpec("base.qcow2"))
	require.NoError(t, err)
	require.False(t, fake.running(ref.ID))

	before := len(fake.recorded())
	require.NoError(t, rt.Start(ctx, ref))
	require.True(t, fake.running(ref.ID))
	startReqs := fake.recorded()[before:]
	require.Len(t, startReqs, 1)
	require.Equal(t, http.MethodPost, startReqs[0].Method)
	require.Equal(t, "/containers/"+ref.ID+"/start", startReqs[0].Path)

	require.Error(t, rt.Start(ctx, runtime.WorkloadRef{ID: ""}))
	require.Error(t, rt.Start(ctx, runtime.WorkloadRef{ID: "missing"}))

	fake.logsStdout = "boot\n"
	fake.logsStderr = "warn\n"
	before = len(fake.recorded())
	logs, err := rt.Logs(ctx, ref, 1024)
	require.NoError(t, err)
	require.Equal(t, "boot\nwarn\n", string(logs))
	logReq := fake.recorded()[before:][0]
	require.Equal(t, http.MethodGet, logReq.Method)
	require.Equal(t, "/containers/"+ref.ID+"/logs", logReq.Path)
	require.Equal(t, "1", logReq.Query.Get("stdout"))
	require.Equal(t, "1", logReq.Query.Get("stderr"))
	require.Equal(t, "0", logReq.Query.Get("follow"))

	before = len(fake.recorded())
	_, err = rt.Logs(ctx, ref, -1)
	require.Error(t, err)
	require.Len(t, fake.recorded(), before)

	stats, err := rt.Stats(ctx, ref)
	require.NoError(t, err)
	require.Equal(t, ref.ID, stats.ID)
	require.Equal(t, "pwnix-qemu-runner:local", stats.Image)
	require.Equal(t, "running", stats.Status)
	require.True(t, stats.Running)
	require.Equal(t, "eng-1", stats.Labels[runtime.LabelEngagement])
	require.Equal(t, "vm", stats.Labels[runtime.LabelKind])

	// Reconcile filters by rt.kind=vm and rt.engagement.
	reconcileRT, reconcileFake := newQEMUFakeRuntime(t, imageDir)
	reconcileFake.seedContainer("vm-1", "pwnix-qemu-runner:local", true, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelRun: "r1", runtime.LabelNode: "n1",
		runtime.LabelSession: "s1", runtime.LabelKind: "vm", "rt.overlay": "vm-aaaaaaaaaaaaaaaaaaaaaaaa.qcow2",
	})
	reconcileFake.seedContainer("vm-2", "pwnix-qemu-runner:local", false, map[string]string{
		runtime.LabelEngagement: "eng-2", runtime.LabelKind: "vm",
	})
	reconcileFake.seedContainer("tool-1", "alpine:3.22", true, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelKind: "tool",
	})
	reconcileFake.seedContainer("vm-3", "pwnix-qemu-runner:local", true, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelKind: "vm", "rt.overlay": "../evil.qcow2",
	})
	reconcileFake.seedContainer("vm-4", "pwnix-qemu-runner:local", false, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelKind: "vm", runtime.LabelRun: "r4",
	})
	refs, err := reconcileRT.Reconcile(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, refs, 3)
	require.Equal(t, []string{"vm-1", "vm-3", "vm-4"}, []string{refs[0].ID, refs[1].ID, refs[2].ID})
	for _, r := range refs {
		require.Equal(t, runtime.ProviderQEMU, r.Provider)
		require.Equal(t, "eng-1", r.EngagementID)
		require.Equal(t, runtime.KindVM, r.Kind)
		require.Equal(t, "pwnix-qemu-runner:local", r.ImageRef)
	}
	require.True(t, refs[0].Running)
	require.Equal(t, "r1", refs[0].RunID)
	require.Equal(t, "n1", refs[0].NodeID)
	require.Equal(t, "s1", refs[0].SessionID)
	require.Equal(t, "vm-aaaaaaaaaaaaaaaaaaaaaaaa.qcow2", refs[0].Labels["rt.overlay"])
	require.False(t, refs[2].Running)
	require.Equal(t, "r4", refs[2].RunID)

	listReqs := reconcileFake.recorded()
	require.Len(t, listReqs, 1)
	require.Equal(t, http.MethodGet, listReqs[0].Method)
	require.Equal(t, "/containers/json", listReqs[0].Path)
	var filters map[string][]string
	require.NoError(t, json.Unmarshal([]byte(listReqs[0].Query.Get("filters")), &filters))
	require.Equal(t, map[string][]string{"label": {"rt.engagement=eng-1", "rt.kind=vm"}}, filters)

	before = len(reconcileFake.recorded())
	_, err = reconcileRT.Reconcile(ctx, "  ")
	require.Error(t, err)
	require.Len(t, reconcileFake.recorded(), before)

	reconcileFake.listStatus = http.StatusInternalServerError
	_, err = reconcileRT.Reconcile(ctx, "eng-1")
	require.Error(t, err)

	emptyRT, emptyFake := newQEMUFakeRuntime(t, imageDir)
	emptyRefs, err := emptyRT.Reconcile(ctx, "eng-1")
	require.NoError(t, err)
	require.NotNil(t, emptyRefs)
	require.Empty(t, emptyRefs)
	require.Len(t, emptyFake.recorded(), 1)
}

func TestQEMUSnapshotResetValidationAndErrors(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")
	rt, fake := newQEMUFakeRuntime(t, imageDir)
	ref, err := rt.Create(ctx, validQEMUSpec("base.qcow2"))
	require.NoError(t, err)
	require.NoError(t, rt.Start(ctx, ref))
	overlay := ref.Labels["rt.overlay"]

	badNames := []string{"", "bad name", "../x", "a;rm -rf /", "-rf", "snap/1", "snap\x00", "a..b", strings.Repeat("a", 129)}
	for _, name := range badNames {
		before := len(fake.recorded())
		require.Error(t, rt.Snapshot(ctx, ref, name), "snapshot name %q", name)
		require.Error(t, rt.Reset(ctx, ref, name), "reset name %q", name)
		require.Len(t, fake.recorded(), before, "invalid snapshot name must not reach Docker")
	}

	require.Error(t, rt.Snapshot(ctx, runtime.WorkloadRef{ID: ""}, "base"))
	require.Error(t, rt.Reset(ctx, runtime.WorkloadRef{ID: ""}, "base"))

	// Crafted/restored refs with a safe basename that is not a generated
	// vm-<24hex>.qcow2 overlay (for example a base image) are rejected before
	// any helper runs, so they cannot target base images in the shared volume.
	for _, badOverlay := range []string{
		"base.qcow2",
		"vm-abc.qcow2",
		"vm-AAAAAAAAAAAAAAAAAAAAAAAA.qcow2",
		"vm-zzzzzzzzzzzzzzzzzzzzzzzz.qcow2",
		"../evil.qcow2",
	} {
		crafted := runtime.WorkloadRef{
			ID: ref.ID, EngagementID: "eng-1", RunID: "r1", NodeID: "n1",
			SessionID: "s1", ImageRef: "base.qcow2",
			Labels:  map[string]string{"rt.overlay": badOverlay},
			Cleanup: runtime.CleanupSpec{Remove: true},
		}
		before := len(fake.recorded())
		require.Error(t, rt.Snapshot(ctx, crafted, "base"), "snapshot overlay %q", badOverlay)
		require.Len(t, fake.recorded(), before, "invalid overlay label must not reach Docker")
		before = len(fake.recorded())
		require.Error(t, rt.Reset(ctx, crafted, "base"), "reset overlay %q", badOverlay)
		require.Len(t, fake.recorded(), before, "invalid overlay label must not reach Docker")
	}
	crafted := runtime.WorkloadRef{
		ID: "vm-crafted", EngagementID: "eng-1", ImageRef: "base.qcow2",
		Labels:  map[string]string{"rt.overlay": "base.qcow2"},
		Cleanup: runtime.CleanupSpec{Remove: true},
	}
	before := len(fake.recorded())
	err = rt.Cleanup(ctx, crafted)
	require.Error(t, err)
	require.Contains(t, err.Error(), "overlay")
	require.Empty(t, findQEMUHelperCommands(fake.recorded()[before:]), "invalid overlay label must not run rm -f")

	before = len(fake.recorded())
	require.NoError(t, rt.Snapshot(ctx, ref, "snap_1"))
	require.Contains(t, findQEMUHelperCommands(fake.recorded()[before:]), "qemu-img snapshot -c snap_1 /data/"+overlay)
	require.NoError(t, rt.Reset(ctx, ref, "base"))
	require.Contains(t, findQEMUHelperCommands(fake.recorded()[before:]), "qemu-img snapshot -a base /data/"+overlay)

	// Helper failure surfaces exit code and helper output, removes helper and
	// leaves the runner container untouched.
	fake.waitExit = 1
	fake.logsStdout = "snapshot failed detail\n"
	createdBefore := len(fake.createdContainers())
	err = rt.Snapshot(ctx, ref, "base")
	require.Error(t, err)
	require.Contains(t, err.Error(), "exit 1")
	require.Contains(t, err.Error(), "snapshot failed detail")
	require.True(t, fake.running(ref.ID))
	newContainers := fake.createdContainers()[createdBefore:]
	require.Len(t, newContainers, 1)
	require.Contains(t, strings.Join(newContainers[0].Cmd, " "), "qemu-img snapshot -c base")
	require.False(t, fake.hasContainer(newContainers[0].ID), "failed snapshot helper must be removed")

	err = rt.Reset(ctx, ref, "base")
	require.Error(t, err)
	require.Contains(t, err.Error(), "reset")
	require.Contains(t, err.Error(), "exit 1")

	fake.waitExit = 0
	fake.logsStdout = ""
	fake.createStatus = http.StatusInternalServerError
	fake.createResponse = `{"message":"helper create failed"}`
	before = len(fake.recorded())
	err = rt.Reset(ctx, ref, "base")
	require.Error(t, err)
	require.Contains(t, err.Error(), "helper create failed")
	require.Len(t, fake.recorded(), before+1)
}

func TestQEMUHelperFailureCleansUpAndDockerfile(t *testing.T) {
	ctx := context.Background()
	imageDir := t.TempDir()
	writeQEMUBaseImage(t, imageDir, "base.qcow2")

	t.Run("overlay helper failure removes helper and creates no runner", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		fake.waitExit = 1
		fake.logsStderr = "qemu-img: could not open base\n"
		_, err := rt.Create(ctx, validQEMUSpec("base.qcow2"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "overlay create")
		require.Contains(t, err.Error(), "exit 1")
		require.Contains(t, err.Error(), "could not open base")
		created := fake.createdContainers()
		require.Len(t, created, 1, "runner must not be created when overlay creation fails")
		require.False(t, fake.hasContainer(created[0].ID))
	})

	t.Run("runner image missing maps to ErrImageMissing", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		fake.createStatus = http.StatusNotFound
		fake.createResponse = `{"message":"No such image"}`
		_, err := rt.Create(ctx, validQEMUSpec("base.qcow2"))
		require.ErrorIs(t, err, runtime.ErrImageMissing)
		require.Empty(t, fake.createdContainers())
	})

	t.Run("network connect failure after overlay cleans up runner and overlay", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		fake.connectStatus = http.StatusForbidden
		fake.connectResponse = `{"message":"network denied"}`
		spec := validQEMUSpec("base.qcow2")
		spec.Networks = []runtime.NetworkAttachment{
			{SegmentID: "seg-a"}, {SegmentID: "seg-b", Alias: "b"},
		}
		_, err := rt.Create(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "attach qemu vm network")
		require.False(t, fake.hasContainer("q-2"), "runner container must be removed")
		cmds := findQEMUHelperCommands(fake.recorded())
		require.GreaterOrEqual(t, len(cmds), 2)
		require.Contains(t, cmds[len(cmds)-1], "rm -f /data/")
	})

	t.Run("network connect failure surfaces runner cleanup error", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		fake.connectStatus = http.StatusForbidden
		fake.connectResponse = `{"message":"network denied"}`
		fake.deleteStatusByID["q-2"] = http.StatusInternalServerError // runner
		fake.deleteStatusByID["q-3"] = http.StatusInternalServerError // overlay cleanup helper
		spec := validQEMUSpec("base.qcow2")
		spec.Networks = []runtime.NetworkAttachment{
			{SegmentID: "seg-a"}, {SegmentID: "seg-b", Alias: "b"},
		}
		_, err := rt.Create(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "attach qemu vm network")
		require.Contains(t, err.Error(), "cleanup runner")
		require.Contains(t, err.Error(), "delete failed")
		require.Contains(t, err.Error(), "cleanup overlay")
	})

	t.Run("helper start failure surfaces cleanup error", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		fake.startStatus = http.StatusInternalServerError
		fake.startResponse = `{"message":"start denied"}`
		fake.deleteStatus = http.StatusInternalServerError
		ref := runtime.WorkloadRef{
			ID: "vm-1", EngagementID: "eng-1",
			Labels: map[string]string{"rt.overlay": "vm-aaaaaaaaaaaaaaaaaaaaaaaa.qcow2"},
		}
		err := rt.Snapshot(ctx, ref, "base")
		require.Error(t, err)
		require.Contains(t, err.Error(), "helper start")
		require.Contains(t, err.Error(), "start denied")
		require.Contains(t, err.Error(), "cleanup")
		require.Contains(t, err.Error(), "delete failed")
	})

	t.Run("helper non-zero exit surfaces cleanup error", func(t *testing.T) {
		rt, fake := newQEMUFakeRuntime(t, imageDir)
		fake.waitExit = 1
		fake.logsStderr = "snapshot failed\n"
		fake.deleteStatus = http.StatusInternalServerError
		ref := runtime.WorkloadRef{
			ID: "vm-1", EngagementID: "eng-1",
			Labels: map[string]string{"rt.overlay": "vm-aaaaaaaaaaaaaaaaaaaaaaaa.qcow2"},
		}
		err := rt.Snapshot(ctx, ref, "base")
		require.Error(t, err)
		require.Contains(t, err.Error(), "exit 1")
		require.Contains(t, err.Error(), "snapshot failed")
		require.Contains(t, err.Error(), "cleanup")
		require.Contains(t, err.Error(), "delete failed")
	})

	t.Run("dockerfile declares runner image", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docker", "qemu-runner.Dockerfile"))
		require.NoError(t, err)
		content := string(raw)
		require.Contains(t, content, "FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f")
		require.Contains(t, content, "apk add --no-cache qemu-system-x86_64=10.0.0-r1 qemu-img=10.0.0-r1")
		require.Contains(t, content, `ENTRYPOINT ["/bin/sh","-c"]`)
	})
}

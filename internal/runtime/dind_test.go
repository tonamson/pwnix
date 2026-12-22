package runtime_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// --- Fake dind server ------------------------------------------------------

type runtimeTestRequest struct {
	Method      string
	Path        string
	RawQuery    string
	Query       url.Values
	ContentType string
	Body        []byte
}

type runtimeTestContainer struct {
	ID      string
	Image   string
	Running bool
	Labels  map[string]string
	Env     []string
	Cmd     []string
}

type runtimeTestDind struct {
	t      *testing.T
	server *httptest.Server
	mu     sync.Mutex

	requests   []runtimeTestRequest
	containers map[string]*runtimeTestContainer
	bodiesOut  *[][]byte

	createStatus       int
	createResponse     string
	connectStatus      int
	connectResponse    string
	execCreateStatus   int
	execCreateResponse string
	uploadStatus       int
	uploadResponse     string
	listStatus         int
	listResponse       string
	listJSON           string
	logsStatus         int
	logsResponse       string
	logsStdout         string
	logsStderr         string
	execStdout         string
	execStderr         string
	execExitCode       int
}

func newRuntimeTestDind(t *testing.T) (*httptest.Server, *[][]byte) {
	t.Helper()
	bodies := [][]byte{}
	f := &runtimeTestDind{
		t:          t,
		containers: map[string]*runtimeTestContainer{},
		bodiesOut:  &bodies,
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f.server, &bodies
}

func newRuntimeTestDindRecorder(t *testing.T) (*httptest.Server, *runtimeTestDind) {
	t.Helper()
	f := &runtimeTestDind{t: t, containers: map[string]*runtimeTestContainer{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f.server, f
}

func writeRuntimeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func containerIDForPath(requestPath, suffix string) (string, bool) {
	if !strings.HasPrefix(requestPath, "/containers/") {
		return "", false
	}
	rest := strings.TrimPrefix(requestPath, "/containers/")
	if suffix == "" {
		if rest == "" || strings.Contains(rest, "/") {
			return "", false
		}
		return rest, true
	}
	if !strings.HasSuffix(rest, suffix) {
		return "", false
	}
	id := strings.TrimSuffix(rest, suffix)
	if id == "" || strings.Contains(id, "/") {
		return "", false
	}
	return id, true
}

func (f *runtimeTestDind) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	record := runtimeTestRequest{
		Method:      r.Method,
		Path:        r.URL.Path,
		RawQuery:    r.URL.RawQuery,
		Query:       r.URL.Query(),
		ContentType: r.Header.Get("Content-Type"),
		Body:        append([]byte(nil), body...),
	}
	f.requests = append(f.requests, record)
	if f.bodiesOut != nil {
		*f.bodiesOut = append(*f.bodiesOut, append([]byte(nil), body...))
	}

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
			Image  string            `json:"Image"`
			Labels map[string]string `json:"Labels"`
			Env    []string          `json:"Env"`
			Cmd    []string          `json:"Cmd"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			f.t.Errorf("fake dind: bad create body: %v", err)
			writeRuntimeJSON(w, http.StatusBadRequest, `{"message":"bad request"}`)
			return
		}
		f.containers["c-created"] = &runtimeTestContainer{
			ID: "c-created", Image: payload.Image, Labels: payload.Labels,
			Env: payload.Env, Cmd: payload.Cmd,
		}
		writeRuntimeJSON(w, http.StatusCreated, `{"Id":"c-created"}`)

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/start"):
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

	case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
		if f.listStatus != 0 {
			msg := f.listResponse
			if msg == "" {
				msg = `{"message":"list failed"}`
			}
			writeRuntimeJSON(w, f.listStatus, msg)
			return
		}
		if f.listJSON != "" {
			writeRuntimeJSON(w, http.StatusOK, f.listJSON)
			return
		}
		ids := make([]string, 0, len(f.containers))
		for id := range f.containers {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		items := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			c := f.containers[id]
			state := "exited"
			if c.Running {
				state = "running"
			}
			labels := c.Labels
			if labels == nil {
				labels = map[string]string{}
			}
			items = append(items, map[string]any{
				"Id": id, "Names": []string{"/" + id}, "Image": c.Image,
				"State": state, "Labels": labels,
			})
		}
		raw, _ := json.Marshal(items)
		writeRuntimeJSON(w, http.StatusOK, string(raw))

	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json") && strings.HasPrefix(r.URL.Path, "/containers/"):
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
		labels := c.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		payload, _ := json.Marshal(map[string]any{
			"Id":   c.ID,
			"Name": "/" + c.ID,
			"Config": map[string]any{
				"Image":  c.Image,
				"Labels": labels,
			},
			"State": map[string]any{
				"Status":   status,
				"Running":  c.Running,
				"ExitCode": 0,
			},
			"Mounts": []map[string]string{
				{"Type": "volume", "Destination": "/work"},
				{"Type": "tmpfs", "Destination": "/tmp"},
			},
		})
		writeRuntimeJSON(w, http.StatusOK, string(payload))

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/wait"):
		writeRuntimeJSON(w, http.StatusOK, `{"StatusCode":0}`)

	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/stop"):
		id, ok := containerIDForPath(r.URL.Path, "/stop")
		if ok {
			if c := f.containers[id]; c != nil {
				c.Running = false
			}
		}
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/archive"):
		id, ok := containerIDForPath(r.URL.Path, "/archive")
		if !ok {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
			return
		}
		if f.uploadStatus != 0 {
			msg := f.uploadResponse
			if msg == "" {
				msg = `{"message":"archive failed"}`
			}
			writeRuntimeJSON(w, f.uploadStatus, msg)
			return
		}
		c := f.containers[id]
		if c == nil || !c.Running {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not running"}`)
			return
		}
		w.WriteHeader(http.StatusOK)

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec"):
		if f.execCreateStatus != 0 {
			msg := f.execCreateResponse
			if msg == "" {
				msg = `{"message":"exec failed"}`
			}
			writeRuntimeJSON(w, f.execCreateStatus, msg)
			return
		}
		writeRuntimeJSON(w, http.StatusCreated, `{"Id":"ex-1"}`)

	case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
		w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
		w.WriteHeader(http.StatusOK)
		if f.execStdout != "" {
			_, _ = w.Write(runtimeLogFrame(1, f.execStdout))
		}
		if f.execStderr != "" {
			_, _ = w.Write(runtimeLogFrame(2, f.execStderr))
		}

	case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
		writeRuntimeJSON(w, http.StatusOK, fmt.Sprintf(`{"ExitCode":%d,"Running":false}`, f.execExitCode))

	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
		id, ok := containerIDForPath(r.URL.Path, "")
		if !ok {
			writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
			return
		}
		delete(f.containers, id)
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/logs"):
		if f.logsStatus != 0 {
			msg := f.logsResponse
			if msg == "" {
				msg = `{"message":"logs failed"}`
			}
			writeRuntimeJSON(w, f.logsStatus, msg)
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

	case r.Method == http.MethodGet && r.URL.Path == "/_ping":
		w.WriteHeader(http.StatusOK)

	default:
		writeRuntimeJSON(w, http.StatusNotFound, `{"message":"not found"}`)
	}
}

func (f *runtimeTestDind) recorded() []runtimeTestRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]runtimeTestRequest, len(f.requests))
	for i, req := range f.requests {
		req.Body = append([]byte(nil), req.Body...)
		out[i] = req
	}
	return out
}

func (f *runtimeTestDind) seedContainer(id, image string, running bool, labels map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := make(map[string]string, len(labels))
	for k, v := range labels {
		copied[k] = v
	}
	f.containers[id] = &runtimeTestContainer{ID: id, Image: image, Running: running, Labels: copied}
}

func (f *runtimeTestDind) hasContainer(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.containers[id]
	return ok
}

func runtimeLogFrame(stream byte, payload string) []byte {
	frame := make([]byte, 8+len(payload))
	frame[0] = stream
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	return frame
}

// --- Test helpers ----------------------------------------------------------

func newRuntimeDindEngine(t *testing.T, srv *httptest.Server) *dind.Client {
	t.Helper()
	engine, err := dind.New(srv.URL, srv.Client())
	require.NoError(t, err)
	return engine
}

func seedRuntimeEngagement(t *testing.T, st *store.Store, id string) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "runtime-" + id, Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
}

func newRuntimeVault(t *testing.T) (*vault.Service, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	engID := "eng-1"
	seedRuntimeEngagement(t, st, engID)
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	return &vault.Service{Store: st, Sealer: sealer}, engID
}

func addRuntimeCredential(t *testing.T, svc *vault.Service, engID, secret string) *domain.Credential {
	t.Helper()
	cred, err := svc.AddCredential(context.Background(), vault.AddCredentialInput{
		EngagementID: engID, Kind: domain.CredentialPassword, Secret: []byte(secret),
	})
	require.NoError(t, err)
	return cred
}

func validRuntimeSessionSpec(engID string) runtime.WorkloadSpec {
	return runtime.WorkloadSpec{
		EngagementID: engID, RunID: "r1", NodeID: "n1",
		Kind: runtime.KindSession, ImageRef: "alpine:3.22",
		Environment: domain.EnvironmentLab,
	}
}

func decodeJSONBody(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal(body, &out))
	return out
}

func requireNoRequests(t *testing.T, fake *runtimeTestDind) {
	t.Helper()
	require.Empty(t, fake.recorded(), "validation failures must not reach the Docker API")
}

func parseUploadTar(t *testing.T, body []byte) (*tar.Header, []byte) {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(body))
	hdr, err := tr.Next()
	require.NoError(t, err)
	data, err := io.ReadAll(tr)
	require.NoError(t, err)
	_, err = tr.Next()
	require.ErrorIs(t, err, io.EOF)
	return hdr, data
}

// --- Tests -----------------------------------------------------------------

func TestDindRuntimeSessionLifecycleAndSecretInjection(t *testing.T) {
	ctx := context.Background()
	svc, engID := newRuntimeVault(t)
	cred := addRuntimeCredential(t, svc, engID, "pw")

	srv, fake := newRuntimeTestDindRecorder(t)
	engine := newRuntimeDindEngine(t, srv)
	redactor := vault.NewRedactor()
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	rt := &runtime.DindRuntime{
		Engine: engine, Vault: svc, Redactor: redactor,
		Now: func() time.Time { return fixedNow },
	}

	ref, err := rt.Create(ctx, runtime.WorkloadSpec{
		EngagementID: engID, RunID: "r1", NodeID: "n1",
		Kind: runtime.KindSession, ImageRef: "alpine:3.22",
		Environment:         domain.EnvironmentLab,
		AllowedCapabilities: []string{"NET_RAW"}, Capabilities: []string{"NET_RAW"},
		Envs:   map[string]string{"FOO": "bar", "ALPHA": "1"},
		Labels: map[string]string{"team": "red"},
		SecretBindings: []runtime.SecretBinding{
			{CredentialID: cred.ID, EnvVar: "PWNIX_PW"},
		},
	})
	require.NoError(t, err)
	require.Equal(t, "c-created", ref.ID)
	require.Equal(t, runtime.ProviderDind, ref.Provider)
	require.Equal(t, engID, ref.EngagementID)
	require.Equal(t, "r1", ref.RunID)
	require.Equal(t, "n1", ref.NodeID)
	require.Equal(t, runtime.KindSession, ref.Kind)
	require.Equal(t, "alpine:3.22", ref.ImageRef)
	require.False(t, ref.Running)
	require.True(t, ref.ExpiresAt.Equal(fixedNow.Add(runtime.DefaultTTL)))
	require.Equal(t, []runtime.SecretBinding{{CredentialID: cred.ID, EnvVar: "PWNIX_PW"}}, ref.SecretBindings)

	reqs := fake.recorded()
	require.Len(t, reqs, 1)
	create := reqs[0]
	require.Equal(t, http.MethodPost, create.Method)
	require.Equal(t, "/containers/create", create.Path)
	require.Equal(t, "application/json", create.ContentType)
	createRaw := string(create.Body)
	require.NotContains(t, createRaw, "PWNIX_PW")
	require.NotContains(t, createRaw, `"pw"`)
	require.NotContains(t, createRaw, "=pw")

	body := decodeJSONBody(t, create.Body)
	labels, ok := body["Labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, map[string]any{
		"rt.engagement": engID,
		"rt.run":        "r1",
		"rt.node":       "n1",
		"rt.session":    "",
		"rt.kind":       "session",
		"team":          "red",
	}, labels)
	require.Equal(t, "alpine:3.22", body["Image"])
	require.Equal(t, "65532:65532", body["User"])
	require.Equal(t, []any{"/bin/sh", "-c", "trap 'exit 0' TERM INT; sleep infinity & wait"}, body["Cmd"])
	require.Equal(t, []any{"ALPHA=1", "FOO=bar"}, body["Env"])

	hostConfig, ok := body["HostConfig"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, hostConfig["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, hostConfig["CapDrop"])
	require.Equal(t, []any{"NET_RAW"}, hostConfig["CapAdd"])
	require.Equal(t, []any{"no-new-privileges:true"}, hostConfig["SecurityOpt"])
	require.Equal(t, float64(runtime.DefaultMemoryBytes), hostConfig["Memory"])
	require.Equal(t, float64(runtime.DefaultPidsLimit), hostConfig["PidsLimit"])
	require.Equal(t, "none", hostConfig["NetworkMode"])
	tmpfs, ok := hostConfig["Tmpfs"].(map[string]any)
	require.True(t, ok)
	require.Contains(t, tmpfs["/tmp"], "noexec")
	require.Contains(t, tmpfs["/tmp"], "nosuid")
	mounts, ok := hostConfig["Mounts"].([]any)
	require.True(t, ok)
	require.Len(t, mounts, 1)
	mount, ok := mounts[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "volume", mount["Type"])
	require.Equal(t, "/work", mount["Target"])
	_, hasSource := mount["Source"]
	require.False(t, hasSource, "anonymous /work volume must not bind a host path")

	require.NoError(t, rt.Start(ctx, ref))
	reqs = fake.recorded()
	require.Len(t, reqs, 2)
	require.Equal(t, http.MethodPost, reqs[1].Method)
	require.Equal(t, "/containers/c-created/start", reqs[1].Path)
	for _, req := range reqs {
		require.NotEqual(t, http.MethodPut, req.Method, "no upload may happen before start")
	}

	res, err := rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
	require.NoError(t, err)
	require.Equal(t, runtime.ExecResult{ExitCode: 0}, res)

	reqs = fake.recorded()
	require.Len(t, reqs, 5)
	execCreate := reqs[2]
	require.Equal(t, http.MethodPost, execCreate.Method)
	require.Equal(t, "/containers/c-created/exec", execCreate.Path)
	execBody := decodeJSONBody(t, execCreate.Body)
	require.Equal(t, []any{"id"}, execBody["Cmd"])
	require.Equal(t, []any{"PWNIX_PW=pw"}, execBody["Env"])
	require.Equal(t, "/exec/ex-1/start", reqs[3].Path)
	require.Equal(t, "/exec/ex-1/json", reqs[4].Path)

	require.Equal(t, "[REDACTED]", redactor.RedactString("pw"))
	require.Equal(t, "x [REDACTED]", redactor.RedactString("x pw"))

	require.NoError(t, rt.Cleanup(ctx, ref))
	reqs = fake.recorded()
	require.Len(t, reqs, 6)
	del := reqs[5]
	require.Equal(t, http.MethodDelete, del.Method)
	require.Equal(t, "/containers/c-created", del.Path)
	require.Equal(t, "1", del.Query.Get("force"))
	require.Equal(t, "1", del.Query.Get("v"))
	require.False(t, fake.hasContainer("c-created"))

	// Cleanup is idempotent: a missing container succeeds.
	require.NoError(t, rt.Cleanup(ctx, ref))
}

func TestDindRuntimeMissingSecretFailsClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("unknown credential makes no request", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: "missing-credential", EnvVar: "PWNIX_PW"}}
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
		requireNoRequests(t, fake)
	})

	t.Run("revoked credential makes no request", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "pw")
		require.NoError(t, svc.Revoke(ctx, cred.ID))
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: cred.ID, FilePath: "/work/credentials"}}
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
		requireNoRequests(t, fake)
	})

	t.Run("credential from another engagement makes no request", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		seedRuntimeEngagement(t, svc.Store, "eng-2")
		other := addRuntimeCredential(t, svc, "eng-2", "other-pw")
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: other.ID, EnvVar: "PWNIX_PW"}}
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
		requireNoRequests(t, fake)
	})

	t.Run("expired credential makes no request", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		svc.Now = func() time.Time { return fixedNow }
		cred, err := svc.AddCredential(ctx, vault.AddCredentialInput{
			EngagementID: engID, Kind: domain.CredentialPassword,
			Secret: []byte("expired-pw"), ValidUntil: fixedNow.Add(-time.Minute),
		})
		require.NoError(t, err)
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: cred.ID, EnvVar: "PWNIX_PW"}}
		_, err = rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
		requireNoRequests(t, fake)
	})

	t.Run("vault not configured makes no request", func(t *testing.T) {
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}
		spec := validRuntimeSessionSpec("eng-1")
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: "cred-1", EnvVar: "PWNIX_PW"}}
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
		requireNoRequests(t, fake)
	})

	t.Run("revoked between create and exec fails closed before upload or exec", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "pw")
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: cred.ID, FilePath: "/work/credentials"}}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.NoError(t, rt.Start(ctx, ref))
		require.Len(t, fake.recorded(), 2)

		require.NoError(t, svc.Revoke(ctx, cred.ID))
		_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
		require.ErrorIs(t, err, runtime.ErrSecretUnavailable)
		reqs := fake.recorded()
		require.Len(t, reqs, 2, "revoked credential must not trigger inspect, upload or exec requests")
		for _, req := range reqs {
			require.NotEqual(t, http.MethodPut, req.Method)
			require.NotEqual(t, "/containers/c-created/exec", req.Path)
		}
	})
}

func TestRuntimeCapabilitiesAllowlistAndLabOnly(t *testing.T) {
	ctx := context.Background()

	newRuntime := func(t *testing.T) (*runtime.DindRuntime, *runtimeTestDind) {
		t.Helper()
		srv, fake := newRuntimeTestDindRecorder(t)
		return &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}, fake
	}

	t.Run("NET_RAW allowed in lab and allowlist maps to CapAdd", func(t *testing.T) {
		rt, fake := newRuntime(t)
		spec := validRuntimeSessionSpec("eng-1")
		spec.AllowedCapabilities = []string{"NET_RAW"}
		spec.Capabilities = []string{"NET_RAW"}
		_, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		reqs := fake.recorded()
		require.Len(t, reqs, 1)
		body := decodeJSONBody(t, reqs[0].Body)
		hc := body["HostConfig"].(map[string]any)
		require.Equal(t, []any{"NET_RAW"}, hc["CapAdd"])
		require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	})

	t.Run("NET_ADMIN allowed in lab and duplicates deduped", func(t *testing.T) {
		rt, fake := newRuntime(t)
		spec := validRuntimeSessionSpec("eng-1")
		spec.AllowedCapabilities = []string{"NET_RAW", "NET_ADMIN"}
		spec.Capabilities = []string{"NET_ADMIN", "NET_RAW", "NET_ADMIN"}
		_, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		body := decodeJSONBody(t, fake.recorded()[0].Body)
		hc := body["HostConfig"].(map[string]any)
		require.Equal(t, []any{"NET_ADMIN", "NET_RAW"}, hc["CapAdd"])
	})

	t.Run("unknown capability rejected before create", func(t *testing.T) {
		rt, fake := newRuntime(t)
		spec := validRuntimeSessionSpec("eng-1")
		spec.AllowedCapabilities = []string{"SYS_ADMIN", "NET_RAW"}
		spec.Capabilities = []string{"SYS_ADMIN"}
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrCapabilityNotAllowed)
		requireNoRequests(t, fake)
	})

	t.Run("non-lab NET_ADMIN requires lab", func(t *testing.T) {
		for _, env := range []domain.Environment{domain.EnvironmentProduction, ""} {
			rt, fake := newRuntime(t)
			spec := validRuntimeSessionSpec("eng-1")
			spec.Environment = env
			spec.AllowedCapabilities = []string{"NET_ADMIN"}
			spec.Capabilities = []string{"NET_ADMIN"}
			_, err := rt.Create(ctx, spec)
			require.ErrorIs(t, err, runtime.ErrCapabilityRequiresLab)
			requireNoRequests(t, fake)
		}
	})

	t.Run("lab with empty allowlist denies requested capability", func(t *testing.T) {
		rt, fake := newRuntime(t)
		spec := validRuntimeSessionSpec("eng-1")
		spec.Capabilities = []string{"NET_RAW"}
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrCapabilityNotAllowed)
		requireNoRequests(t, fake)
	})

	t.Run("requested capabilities must be a subset of allowlist", func(t *testing.T) {
		rt, fake := newRuntime(t)
		spec := validRuntimeSessionSpec("eng-1")
		spec.AllowedCapabilities = []string{"NET_RAW"}
		spec.Capabilities = []string{"NET_ADMIN"}
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrCapabilityNotAllowed)
		requireNoRequests(t, fake)

		spec.Capabilities = []string{"NET_RAW", "NET_ADMIN"}
		_, err = rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrCapabilityNotAllowed)
		requireNoRequests(t, fake)
	})

	t.Run("empty capabilities allowed in production without allowlist", func(t *testing.T) {
		rt, fake := newRuntime(t)
		spec := validRuntimeSessionSpec("eng-1")
		spec.Environment = domain.EnvironmentProduction
		spec.AllowedCapabilities = []string{"NET_RAW"}
		_, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		body := decodeJSONBody(t, fake.recorded()[0].Body)
		hc := body["HostConfig"].(map[string]any)
		_, hasCapAdd := hc["CapAdd"]
		require.False(t, hasCapAdd)
		require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	})

	t.Run("ValidateCapabilities contract", func(t *testing.T) {
		require.ErrorIs(t,
			runtime.ValidateCapabilities(domain.EnvironmentLab, []string{"NET_RAW"}, []string{"SYS_ADMIN"}),
			runtime.ErrCapabilityNotAllowed)
		require.ErrorIs(t,
			runtime.ValidateCapabilities(domain.EnvironmentProduction, []string{"NET_RAW", "NET_ADMIN"}, []string{"NET_ADMIN"}),
			runtime.ErrCapabilityRequiresLab)
		require.ErrorIs(t,
			runtime.ValidateCapabilities(domain.EnvironmentLab, nil, []string{"NET_RAW"}),
			runtime.ErrCapabilityNotAllowed)
		require.ErrorIs(t,
			runtime.ValidateCapabilities(domain.EnvironmentLab, []string{"NET_RAW"}, []string{"NET_ADMIN"}),
			runtime.ErrCapabilityNotAllowed)
		require.NoError(t, runtime.ValidateCapabilities(domain.EnvironmentLab, []string{"NET_RAW"}, []string{"NET_RAW"}))
		require.NoError(t, runtime.ValidateCapabilities(domain.EnvironmentProduction, nil, nil))
	})
}

func TestDindRuntimeFileSecretBindingUpload(t *testing.T) {
	ctx := context.Background()

	t.Run("uploads post-start 0400 tar uid/gid 65532 after start", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "pw")
		srv, fake := newRuntimeTestDindRecorder(t)
		redactor := vault.NewRedactor()
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc, Redactor: redactor}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: cred.ID, FilePath: "/work/credentials"}}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.NotContains(t, string(fake.recorded()[0].Body), "pw")

		require.NoError(t, rt.Start(ctx, ref))
		reqs := fake.recorded()
		require.Len(t, reqs, 2)
		for _, req := range reqs {
			require.NotEqual(t, http.MethodPut, req.Method, "upload must never happen before start")
		}

		_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
		require.NoError(t, err)
		reqs = fake.recorded()
		require.Len(t, reqs, 7)
		startIdx := -1
		inspectIdx := -1
		putIdx := -1
		execIdx := -1
		for i, req := range reqs {
			switch {
			case req.Method == http.MethodPost && req.Path == "/containers/c-created/start":
				startIdx = i
			case req.Method == http.MethodGet && req.Path == "/containers/c-created/json":
				inspectIdx = i
			case req.Method == http.MethodPut && req.Path == "/containers/c-created/archive":
				putIdx = i
			case req.Method == http.MethodPost && req.Path == "/containers/c-created/exec":
				execIdx = i
			}
		}
		require.GreaterOrEqual(t, startIdx, 0)
		require.GreaterOrEqual(t, inspectIdx, 0)
		require.GreaterOrEqual(t, putIdx, 0)
		require.GreaterOrEqual(t, execIdx, 0)
		require.Greater(t, putIdx, startIdx, "upload must occur after start")
		require.Greater(t, putIdx, inspectIdx, "upload must inspect the running container first")
		require.Less(t, putIdx, execIdx, "upload must occur before exec")

		put := reqs[putIdx]
		require.Equal(t, "/work", put.Query.Get("path"))
		require.Equal(t, "application/x-tar", put.ContentType)
		hdr, data := parseUploadTar(t, put.Body)
		require.Equal(t, "credentials", hdr.Name)
		require.Equal(t, int64(0o400), hdr.Mode)
		require.Equal(t, 65532, hdr.Uid)
		require.Equal(t, 65532, hdr.Gid)
		require.Equal(t, byte(tar.TypeReg), hdr.Typeflag)
		require.Equal(t, []byte("pw"), data)

		// File-only binding: the secret is not in the exec request env.
		execBody := decodeJSONBody(t, reqs[execIdx].Body)
		require.Empty(t, execBody["Env"])
		require.NotContains(t, string(reqs[execIdx].Body), "pw")
		require.Equal(t, "[REDACTED]", redactor.RedactString("pw"))
	})

	t.Run("explicit 0444 data mode preserved", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "data-secret")
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{
			CredentialID: cred.ID, FilePath: "/work/data.json", FileMode: 0o444,
		}}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.NoError(t, rt.Start(ctx, ref))
		_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
		require.NoError(t, err)
		var put *runtimeTestRequest
		reqs := fake.recorded()
		for i := range reqs {
			if reqs[i].Method == http.MethodPut && reqs[i].Path == "/containers/c-created/archive" {
				put = &reqs[i]
				break
			}
		}
		require.NotNil(t, put)
		hdr, data := parseUploadTar(t, put.Body)
		require.Equal(t, "data.json", hdr.Name)
		require.Equal(t, int64(0o444), hdr.Mode)
		require.Equal(t, 65532, hdr.Uid)
		require.Equal(t, 65532, hdr.Gid)
		require.Equal(t, []byte("data-secret"), data)
	})

	t.Run("stopped container rejects upload and no pre-start upload occurs", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "pw")
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{CredentialID: cred.ID, FilePath: "/work/credentials", FileMode: 0o400}}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.Len(t, fake.recorded(), 1, "create must not upload file bindings")

		_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
		require.Error(t, err)
		require.Contains(t, err.Error(), "must be running")
		reqs := fake.recorded()
		require.Len(t, reqs, 2, "stopped container: inspect only, no upload and no exec")
		require.Equal(t, http.MethodGet, reqs[1].Method)
		require.Equal(t, "/containers/c-created/json", reqs[1].Path)
		for _, req := range reqs {
			require.NotEqual(t, http.MethodPut, req.Method)
			require.NotEqual(t, "/containers/c-created/exec", req.Path)
		}

		require.NoError(t, rt.Start(ctx, ref))
		_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
		require.NoError(t, err)
		reqs = fake.recorded()
		startIdx, putIdx := -1, -1
		for i, req := range reqs {
			if req.Method == http.MethodPost && req.Path == "/containers/c-created/start" {
				startIdx = i
			}
			if req.Method == http.MethodPut && req.Path == "/containers/c-created/archive" {
				putIdx = i
			}
		}
		require.GreaterOrEqual(t, startIdx, 0)
		require.GreaterOrEqual(t, putIdx, 0)
		require.Greater(t, putIdx, startIdx)
	})

	t.Run("tmpfs and unsafe file paths rejected before create", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "pw")
		badPaths := []string{
			"/tmp/secret", "/tmp/sub/secret", "/run/secret", "/dev/shm/secret",
			"/proc/secret", "/sys/secret", "/work/../etc/secret", "work/secret",
			"/secret", "/work/", "/work/a..b", "/work/na\x00me",
		}
		for _, badPath := range badPaths {
			t.Run(badPath, func(t *testing.T) {
				srv, fake := newRuntimeTestDindRecorder(t)
				rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
				spec := validRuntimeSessionSpec(engID)
				spec.SecretBindings = []runtime.SecretBinding{{
					CredentialID: cred.ID, FilePath: badPath, FileMode: 0o400,
				}}
				_, err := rt.Create(ctx, spec)
				require.Error(t, err)
				requireNoRequests(t, fake)
			})
		}
	})

	t.Run("invalid file modes rejected before create", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "pw")
		for _, mode := range []int64{0o600, 0o644, 0o755, 0o777, 0o4755, -1} {
			srv, fake := newRuntimeTestDindRecorder(t)
			rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
			spec := validRuntimeSessionSpec(engID)
			spec.SecretBindings = []runtime.SecretBinding{{
				CredentialID: cred.ID, FilePath: "/work/credentials", FileMode: mode,
			}}
			_, err := rt.Create(ctx, spec)
			require.Error(t, err)
			requireNoRequests(t, fake)
		}
	})

	t.Run("upload failure does not leak secret or run exec", func(t *testing.T) {
		svc, engID := newRuntimeVault(t)
		cred := addRuntimeCredential(t, svc, engID, "super-secret-value")
		srv, fake := newRuntimeTestDindRecorder(t)
		fake.uploadStatus = http.StatusInternalServerError
		fake.uploadResponse = `{"message":"archive failed"}`
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
		spec := validRuntimeSessionSpec(engID)
		spec.SecretBindings = []runtime.SecretBinding{{
			CredentialID: cred.ID, FilePath: "/work/credentials", FileMode: 0o400,
		}}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.NoError(t, rt.Start(ctx, ref))
		_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
		require.Error(t, err)
		require.Contains(t, err.Error(), "archive failed")
		require.NotContains(t, err.Error(), "super-secret-value")
		require.NotContains(t, err.Error(), "/work/credentials")
		reqs := fake.recorded()
		for _, req := range reqs {
			require.NotEqual(t, "/containers/c-created/exec", req.Path, "upload failure must fail closed before exec")
		}
	})
}

func TestDindRuntimeExecEnvAndSecretsNeverLeak(t *testing.T) {
	ctx := context.Background()
	svc, engID := newRuntimeVault(t)
	cred := addRuntimeCredential(t, svc, engID, "top-secret-pw")
	srv, fake := newRuntimeTestDindRecorder(t)
	rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
	redactor := vault.NewRedactor()
	rt.Redactor = redactor

	spec := validRuntimeSessionSpec(engID)
	spec.SecretBindings = []runtime.SecretBinding{{CredentialID: cred.ID, EnvVar: "PWNIX_PW"}}
	ref, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	require.NoError(t, rt.Start(ctx, ref))

	fake.execStdout = "out\n"
	fake.execStderr = "err\n"
	fake.execExitCode = 7
	res, err := rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{Env: []string{"NON_SECRET=1"}})
	require.NoError(t, err)
	require.Equal(t, runtime.ExecResult{ExitCode: 7, Stdout: []byte("out\n"), Stderr: []byte("err\n")}, res)
	reqs := fake.recorded()
	execCreate := reqs[len(reqs)-3]
	require.Equal(t, "/containers/c-created/exec", execCreate.Path)
	execBody := decodeJSONBody(t, execCreate.Body)
	require.Equal(t, []any{"NON_SECRET=1", "PWNIX_PW=top-secret-pw"}, execBody["Env"])
	require.Equal(t, "[REDACTED]", redactor.RedactString("top-secret-pw"))

	before := len(fake.recorded())
	_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{Env: []string{"PWNIX_PW=override"}})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "top-secret-pw")
	require.NotContains(t, err.Error(), "override")
	require.Len(t, fake.recorded(), before, "env conflict must fail before any Docker request")

	// Exec error must not leak env or secret values.
	fake.execCreateStatus = http.StatusInternalServerError
	fake.execCreateResponse = `{"message":"exec create failed"}`
	_, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "exec create failed")
	require.NotContains(t, err.Error(), "top-secret-pw")
	require.NotContains(t, err.Error(), "PWNIX_PW")
}

func TestDindRuntimeLogsStopStatsAndUnsupported(t *testing.T) {
	ctx := context.Background()
	srv, fake := newRuntimeTestDindRecorder(t)
	rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}
	spec := runtime.WorkloadSpec{
		EngagementID: "eng-1", RunID: "r1", NodeID: "n1",
		Kind: runtime.KindTool, ImageRef: "alpine:3.22",
		Cmd: []string{"sleep", "1"}, Environment: domain.EnvironmentProduction,
	}
	ref, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	createBody := decodeJSONBody(t, fake.recorded()[0].Body)
	require.Equal(t, []any{"sleep", "1"}, createBody["Cmd"])
	require.NoError(t, rt.Start(ctx, ref))

	fake.logsStdout = "hello\n"
	fake.logsStderr = "warn\n"
	logs, err := rt.Logs(ctx, ref, 512)
	require.NoError(t, err)
	require.Equal(t, "hello\nwarn\n", string(logs))
	reqs := fake.recorded()
	logReq := reqs[len(reqs)-1]
	require.Equal(t, http.MethodGet, logReq.Method)
	require.Equal(t, "/containers/c-created/logs", logReq.Path)
	require.Equal(t, "1", logReq.Query.Get("stdout"))
	require.Equal(t, "1", logReq.Query.Get("stderr"))
	require.Equal(t, "0", logReq.Query.Get("follow"))

	before := len(fake.recorded())
	_, err = rt.Logs(ctx, ref, -1)
	require.Error(t, err)
	require.Len(t, fake.recorded(), before)

	stats, err := rt.Stats(ctx, ref)
	require.NoError(t, err)
	require.Equal(t, "c-created", stats.ID)
	require.Equal(t, "c-created", stats.Name)
	require.Equal(t, "alpine:3.22", stats.Image)
	require.Equal(t, "running", stats.Status)
	require.True(t, stats.Running)
	require.Equal(t, 0, stats.ExitCode)
	require.Equal(t, "eng-1", stats.Labels[runtime.LabelEngagement])
	require.Equal(t, "tool", stats.Labels[runtime.LabelKind])

	before = len(fake.recorded())
	require.ErrorIs(t, rt.Snapshot(ctx, ref, "snap"), runtime.ErrUnsupported)
	require.ErrorIs(t, rt.Reset(ctx, ref, "snap"), runtime.ErrUnsupported)
	require.Len(t, fake.recorded(), before, "snapshot/reset unsupported must not reach Docker")

	require.NoError(t, rt.Stop(ctx, ref, false))
	reqs = fake.recorded()
	del := reqs[len(reqs)-1]
	require.Equal(t, http.MethodDelete, del.Method)
	require.Equal(t, "/containers/c-created", del.Path)
	require.Equal(t, "1", del.Query.Get("force"))
	require.Equal(t, "1", del.Query.Get("v"))
	require.False(t, fake.hasContainer("c-created"))

	_, err = rt.Stats(ctx, ref)
	require.Error(t, err)
	require.ErrorIs(t, err, dind.ErrNotFound)
	require.NoError(t, rt.Cleanup(ctx, ref))
}

func TestDindRuntimeReconcileFiltersDindKinds(t *testing.T) {
	ctx := context.Background()
	srv, fake := newRuntimeTestDindRecorder(t)
	fake.seedContainer("c-tool", "busybox:1", false, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelRun: "r2", runtime.LabelNode: "n2",
		runtime.LabelKind: "tool",
	})
	fake.seedContainer("c-session", "alpine:3.22", true, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelRun: "r1", runtime.LabelNode: "n1",
		runtime.LabelSession: "s1", runtime.LabelKind: "session",
	})
	fake.seedContainer("c-cloud", "cloud:1", true, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelKind: "cloud",
	})
	fake.seedContainer("c-vm", "qemu:1", true, map[string]string{
		runtime.LabelEngagement: "eng-1", runtime.LabelKind: "vm",
	})
	fake.seedContainer("c-unknown", "x:1", true, map[string]string{
		runtime.LabelEngagement: "eng-1",
	})
	rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}

	refs, err := rt.Reconcile(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, refs, 3)
	require.Equal(t, []string{"c-cloud", "c-session", "c-tool"}, []string{refs[0].ID, refs[1].ID, refs[2].ID})
	for _, ref := range refs {
		require.Equal(t, runtime.ProviderDind, ref.Provider)
		require.Equal(t, "eng-1", ref.EngagementID)
	}
	require.Equal(t, runtime.KindCloud, refs[0].Kind)
	require.Equal(t, "cloud:1", refs[0].ImageRef)
	require.True(t, refs[0].Running)
	require.Equal(t, runtime.KindSession, refs[1].Kind)
	require.Equal(t, "r1", refs[1].RunID)
	require.Equal(t, "n1", refs[1].NodeID)
	require.Equal(t, "s1", refs[1].SessionID)
	require.True(t, refs[1].Running)
	require.Equal(t, runtime.KindTool, refs[2].Kind)
	require.Equal(t, "r2", refs[2].RunID)
	require.False(t, refs[2].Running)

	reqs := fake.recorded()
	require.Len(t, reqs, 1)
	require.Equal(t, http.MethodGet, reqs[0].Method)
	require.Equal(t, "/containers/json", reqs[0].Path)
	require.Equal(t, "1", reqs[0].Query.Get("all"))
	var filters map[string][]string
	require.NoError(t, json.Unmarshal([]byte(reqs[0].Query.Get("filters")), &filters))
	require.Equal(t, map[string][]string{"label": {"rt.engagement=eng-1"}}, filters)

	before := len(fake.recorded())
	_, err = rt.Reconcile(ctx, "  ")
	require.Error(t, err)
	require.Len(t, fake.recorded(), before)

	emptySrv, emptyFake := newRuntimeTestDindRecorder(t)
	emptyRT := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, emptySrv)}
	emptyRefs, err := emptyRT.Reconcile(ctx, "eng-1")
	require.NoError(t, err)
	require.NotNil(t, emptyRefs)
	require.Empty(t, emptyRefs)
	require.Len(t, emptyFake.recorded(), 1)

	fake.listStatus = http.StatusInternalServerError
	_, err = rt.Reconcile(ctx, "eng-1")
	require.Error(t, err)
}

func TestDindRuntimeCreateDefaultsLimitsAndNetworks(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("explicit limits labels and multiple networks", func(t *testing.T) {
		srv, fake := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{
			Engine: newRuntimeDindEngine(t, srv),
			Now:    func() time.Time { return fixedNow },
		}
		spec := runtime.WorkloadSpec{
			EngagementID: "eng-1", RunID: "r1", NodeID: "n1", SessionID: "s1",
			Kind: runtime.KindCloud, ImageRef: "cloud:1",
			Envs:   map[string]string{"B": "2", "A": "1"},
			Labels: map[string]string{"custom": "v"},
			Limits: runtime.ResourceLimits{
				MemoryBytes: 64 << 20, NanoCPUs: 2_000_000_000, PidsLimit: 64,
				TTL: 15 * time.Minute, Timeout: 5 * time.Second,
			},
			Cleanup: runtime.CleanupSpec{TTL: 30 * time.Minute, Remove: true, ActionsJSON: `{"x":1}`},
			Networks: []runtime.NetworkAttachment{
				{SegmentID: "seg-a", IP: "10.0.0.5"},
				{SegmentID: "seg-b", Alias: "alias-b", IP: "10.0.0.6"},
			},
		}
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.Equal(t, "s1", ref.SessionID)
		require.Equal(t, runtime.KindCloud, ref.Kind)
		require.True(t, ref.ExpiresAt.Equal(fixedNow.Add(15*time.Minute)))
		require.Equal(t, 5*time.Second, ref.Timeout)
		require.Equal(t, "v", ref.Labels["custom"])
		require.Equal(t, "s1", ref.Labels[runtime.LabelSession])
		require.Equal(t, "cloud", ref.Labels[runtime.LabelKind])

		reqs := fake.recorded()
		require.Len(t, reqs, 2)
		body := decodeJSONBody(t, reqs[0].Body)
		labels := body["Labels"].(map[string]any)
		require.Equal(t, "v", labels["custom"])
		require.Equal(t, "s1", labels["rt.session"])
		require.Equal(t, "cloud", labels["rt.kind"])
		require.Equal(t, []any{"A=1", "B=2"}, body["Env"])
		_, hasCmd := body["Cmd"]
		require.False(t, hasCmd, "cloud workload without explicit cmd must not invent a command")
		hc := body["HostConfig"].(map[string]any)
		require.Equal(t, float64(64<<20), hc["Memory"])
		require.Equal(t, float64(2_000_000_000), hc["NanoCpus"])
		require.Equal(t, float64(64), hc["PidsLimit"])
		require.Equal(t, "seg-a", hc["NetworkMode"])
		netCfg, ok := body["NetworkingConfig"].(map[string]any)
		require.True(t, ok)
		endpoints := netCfg["EndpointsConfig"].(map[string]any)
		segA := endpoints["seg-a"].(map[string]any)
		ipam := segA["IPAMConfig"].(map[string]any)
		require.Equal(t, "10.0.0.5", ipam["IPv4Address"])

		connect := reqs[1]
		require.Equal(t, http.MethodPost, connect.Method)
		require.Equal(t, "/networks/seg-b/connect", connect.Path)
		connectBody := decodeJSONBody(t, connect.Body)
		require.Equal(t, "c-created", connectBody["Container"])
		endpoint := connectBody["EndpointConfig"].(map[string]any)
		require.Equal(t, []any{"alias-b"}, endpoint["Aliases"])
		ipam = endpoint["IPAMConfig"].(map[string]any)
		require.Equal(t, "10.0.0.6", ipam["IPv4Address"])
	})

	t.Run("cleanup ttl used when limits ttl is zero", func(t *testing.T) {
		srv, _ := newRuntimeTestDindRecorder(t)
		rt := &runtime.DindRuntime{
			Engine: newRuntimeDindEngine(t, srv),
			Now:    func() time.Time { return fixedNow },
		}
		spec := validRuntimeSessionSpec("eng-1")
		spec.Limits.TTL = 0
		spec.Cleanup.TTL = 30 * time.Minute
		ref, err := rt.Create(ctx, spec)
		require.NoError(t, err)
		require.True(t, ref.ExpiresAt.Equal(fixedNow.Add(30*time.Minute)))
	})

	t.Run("missing image response maps to ErrImageMissing", func(t *testing.T) {
		srv, fake := newRuntimeTestDindRecorder(t)
		fake.createStatus = http.StatusNotFound
		fake.createResponse = `{"message":"No such image: missing:1"}`
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}
		spec := validRuntimeSessionSpec("eng-1")
		spec.ImageRef = "missing:1"
		_, err := rt.Create(ctx, spec)
		require.ErrorIs(t, err, runtime.ErrImageMissing)
		require.Len(t, fake.recorded(), 1)
		require.False(t, fake.hasContainer("c-created"))
	})

	t.Run("additional network connect failure cleans up container", func(t *testing.T) {
		srv, fake := newRuntimeTestDindRecorder(t)
		fake.connectStatus = http.StatusForbidden
		fake.connectResponse = `{"message":"network denied"}`
		rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}
		spec := validRuntimeSessionSpec("eng-1")
		spec.Networks = []runtime.NetworkAttachment{
			{SegmentID: "seg-a"}, {SegmentID: "seg-b", Alias: "b"},
		}
		_, err := rt.Create(ctx, spec)
		require.Error(t, err)
		reqs := fake.recorded()
		require.Len(t, reqs, 3)
		require.Equal(t, "/containers/create", reqs[0].Path)
		require.Equal(t, "/networks/seg-b/connect", reqs[1].Path)
		require.Equal(t, http.MethodDelete, reqs[2].Method)
		require.Equal(t, "/containers/c-created", reqs[2].Path)
		require.Equal(t, "1", reqs[2].Query.Get("force"))
		require.Equal(t, "1", reqs[2].Query.Get("v"))
		require.False(t, fake.hasContainer("c-created"))
	})
}

func TestDindRuntimeSpecValidationAndLabelSafety(t *testing.T) {
	ctx := context.Background()

	svc, engID := newRuntimeVault(t)
	cases := []struct {
		name    string
		mutate  func(*runtime.WorkloadSpec)
		wantErr error
	}{
		{"unknown kind", func(s *runtime.WorkloadSpec) { s.Kind = "bogus" }, nil},
		{"vm kind unsupported", func(s *runtime.WorkloadSpec) { s.Kind = runtime.KindVM }, runtime.ErrUnsupported},
		{"missing engagement", func(s *runtime.WorkloadSpec) { s.EngagementID = "" }, nil},
		{"padded engagement", func(s *runtime.WorkloadSpec) { s.EngagementID = " eng-1 " }, nil},
		{"missing image", func(s *runtime.WorkloadSpec) { s.ImageRef = "" }, runtime.ErrImageMissing},
		{"image whitespace", func(s *runtime.WorkloadSpec) { s.ImageRef = "alpine 3.22" }, nil},
		{"image control", func(s *runtime.WorkloadSpec) { s.ImageRef = "alpine\n3" }, nil},
		{"bad environment", func(s *runtime.WorkloadSpec) { s.Environment = "staging" }, nil},
		{"negative memory", func(s *runtime.WorkloadSpec) { s.Limits.MemoryBytes = -1 }, nil},
		{"negative cpus", func(s *runtime.WorkloadSpec) { s.Limits.NanoCPUs = -1 }, nil},
		{"negative pids", func(s *runtime.WorkloadSpec) { s.Limits.PidsLimit = -1 }, nil},
		{"negative ttl", func(s *runtime.WorkloadSpec) { s.Limits.TTL = -1 }, nil},
		{"negative timeout", func(s *runtime.WorkloadSpec) { s.Limits.Timeout = -1 }, nil},
		{"negative cleanup ttl", func(s *runtime.WorkloadSpec) { s.Cleanup.TTL = -1 }, nil},
		{"memory out of bounds", func(s *runtime.WorkloadSpec) { s.Limits.MemoryBytes = 2 << 40 }, nil},
		{"cpus out of bounds", func(s *runtime.WorkloadSpec) { s.Limits.NanoCPUs = 2048_000_000_000 }, nil},
		{"pids out of bounds", func(s *runtime.WorkloadSpec) { s.Limits.PidsLimit = 2 << 20 }, nil},
		{"ttl out of bounds", func(s *runtime.WorkloadSpec) { s.Limits.TTL = 400 * 24 * time.Hour }, nil},
		{"timeout out of bounds", func(s *runtime.WorkloadSpec) { s.Limits.Timeout = 400 * 24 * time.Hour }, nil},
		{"cleanup ttl out of bounds", func(s *runtime.WorkloadSpec) { s.Cleanup.TTL = 400 * 24 * time.Hour }, nil},
		{"reserved label engagement", func(s *runtime.WorkloadSpec) { s.Labels = map[string]string{"rt.engagement": "other"} }, nil},
		{"reserved label run", func(s *runtime.WorkloadSpec) { s.Labels = map[string]string{"rt.run": "other"} }, nil},
		{"empty label key", func(s *runtime.WorkloadSpec) { s.Labels = map[string]string{"": "v"} }, nil},
		{"label key control", func(s *runtime.WorkloadSpec) { s.Labels = map[string]string{"a\nb": "v"} }, nil},
		{"label value control", func(s *runtime.WorkloadSpec) { s.Labels = map[string]string{"k": "a\x00b"} }, nil},
		{"invalid env name dash", func(s *runtime.WorkloadSpec) { s.Envs = map[string]string{"BAD-NAME": "v"} }, nil},
		{"invalid env name digit", func(s *runtime.WorkloadSpec) { s.Envs = map[string]string{"1ABC": "v"} }, nil},
		{"empty env name", func(s *runtime.WorkloadSpec) { s.Envs = map[string]string{"": "v"} }, nil},
		{"env value nul", func(s *runtime.WorkloadSpec) { s.Envs = map[string]string{"OK": "a\x00b"} }, nil},
		{"cmd nul", func(s *runtime.WorkloadSpec) { s.Cmd = []string{"id", "a\x00b"} }, nil},
		{"network missing segment", func(s *runtime.WorkloadSpec) { s.Networks = []runtime.NetworkAttachment{{}} }, nil},
		{"network segment space", func(s *runtime.WorkloadSpec) { s.Networks = []runtime.NetworkAttachment{{SegmentID: "seg a"}} }, nil},
		{"network segment slash", func(s *runtime.WorkloadSpec) { s.Networks = []runtime.NetworkAttachment{{SegmentID: "seg/a"}} }, nil},
		{"network duplicate segment", func(s *runtime.WorkloadSpec) {
			s.Networks = []runtime.NetworkAttachment{{SegmentID: "seg-a"}, {SegmentID: "seg-a"}}
		}, nil},
		{"network invalid ip", func(s *runtime.WorkloadSpec) {
			s.Networks = []runtime.NetworkAttachment{{SegmentID: "seg-a", IP: "not-an-ip"}}
		}, nil},
		{"network invalid alias", func(s *runtime.WorkloadSpec) {
			s.Networks = []runtime.NetworkAttachment{{SegmentID: "seg-a"}, {SegmentID: "seg-b", Alias: "bad alias"}}
		}, nil},
		{"primary network alias unsupported", func(s *runtime.WorkloadSpec) {
			s.Networks = []runtime.NetworkAttachment{{SegmentID: "seg-a", Alias: "primary"}}
		}, nil},
		{"secret binding missing credential id", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{{EnvVar: "PWNIX_PW"}}
		}, nil},
		{"secret binding no target", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{{CredentialID: "cred-1"}}
		}, nil},
		{"secret binding mode without path", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{{CredentialID: "cred-1", EnvVar: "PWNIX_PW", FileMode: 0o400}}
		}, nil},
		{"secret binding invalid env name", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{{CredentialID: "cred-1", EnvVar: "1BAD"}}
		}, nil},
		{"secret binding duplicate env", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{
				{CredentialID: "cred-1", EnvVar: "PWNIX_PW"},
				{CredentialID: "cred-2", EnvVar: "PWNIX_PW"},
			}
		}, nil},
		{"secret binding duplicate file", func(s *runtime.WorkloadSpec) {
			s.SecretBindings = []runtime.SecretBinding{
				{CredentialID: "cred-1", FilePath: "/work/creds"},
				{CredentialID: "cred-2", FilePath: "/work/creds"},
			}
		}, nil},
		{"secret binding env collides with non-secret env", func(s *runtime.WorkloadSpec) {
			s.Envs = map[string]string{"PWNIX_PW": "plain"}
			s.SecretBindings = []runtime.SecretBinding{{CredentialID: "cred-1", EnvVar: "PWNIX_PW"}}
		}, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, fake := newRuntimeTestDindRecorder(t)
			rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv), Vault: svc}
			spec := validRuntimeSessionSpec(engID)
			tc.mutate(&spec)
			_, err := rt.Create(ctx, spec)
			require.Error(t, err)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			}
			requireNoRequests(t, fake)
		})
	}

	t.Run("nil engine fails closed without panic", func(t *testing.T) {
		var nilRT *runtime.DindRuntime
		_, err := nilRT.Create(ctx, validRuntimeSessionSpec("eng-1"))
		require.Error(t, err)
		_, err = (&runtime.DindRuntime{}).Create(ctx, validRuntimeSessionSpec("eng-1"))
		require.Error(t, err)
		require.Error(t, nilRT.Start(ctx, runtime.WorkloadRef{ID: "c1"}))
		require.Error(t, nilRT.Stop(ctx, runtime.WorkloadRef{ID: "c1"}, true))
	})
}

func TestRuntimeTestDindHelperRecordsBodies(t *testing.T) {
	srv, bodies := newRuntimeTestDind(t)
	engine := newRuntimeDindEngine(t, srv)
	rt := &runtime.DindRuntime{Engine: engine}
	ref, err := rt.Create(context.Background(), validRuntimeSessionSpec("eng-1"))
	require.NoError(t, err)
	require.Equal(t, "c-created", ref.ID)
	require.NotEmpty(t, *bodies)
	var body map[string]any
	require.NoError(t, json.Unmarshal((*bodies)[0], &body))
	require.Equal(t, "alpine:3.22", body["Image"])

	waitCode, err := engine.ContainerWait(context.Background(), ref.ID)
	require.NoError(t, err)
	require.Equal(t, 0, waitCode)
}

// Compile-time interface assertion helper lives in a test to keep the runtime
// package import surface verifiable from the test package too.
var _ runtime.RuntimeProvider = (*runtime.DindRuntime)(nil)

func TestDindRuntimeCreatePassesUniqueContainerName(t *testing.T) {
	ctx := context.Background()
	srv, fake := newRuntimeTestDindRecorder(t)
	rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}
	spec := validRuntimeSessionSpec("eng-1")
	spec.ContainerName = "replica-0123456789abcdef"
	ref, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	require.NotEmpty(t, ref.ID)
	reqs := fake.recorded()
	require.NotEmpty(t, reqs)
	require.Equal(t, "replica-0123456789abcdef", reqs[0].Query.Get("name"))

	for _, bad := range []string{"bad name", "slash/name", "-leading", ".leading", "_leading", strings.Repeat("a", 129)} {
		before := len(fake.recorded())
		badSpec := validRuntimeSessionSpec("eng-1")
		badSpec.ContainerName = bad
		_, err := rt.Create(ctx, badSpec)
		require.Error(t, err, bad)
		require.Len(t, fake.recorded(), before, "invalid container name must fail before Docker API")
	}
}

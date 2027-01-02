package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
)

type fakeFailure struct {
	status int
	body   string
}

type fakeRequestRecord struct {
	Op            string
	Method        string
	Path          string
	RawQuery      string
	Query         url.Values
	Header        http.Header
	Body          []byte
	ContentType   string
	ContentLength int64
}

type fakeArchiveCall struct {
	Path string
	Tar  []byte
}

type fakeConnectCall struct {
	Container   string
	Aliases     []string
	IPv4Address string
}

type fakeBuildCall struct {
	Tag           string
	Tar           []byte
	ContentType   string
	ContentLength int64
}

type fakePullCall struct {
	FromImage string
	Tag       string
}

type fakeContainer struct {
	ID             string
	Name           string
	CreateBody     []byte
	ArchiveCalls   []fakeArchiveCall
	Started        bool
	Killed         bool
	Removed        bool
	VolumesRemoved bool
	ExitCode       int
	waitCh         chan int
}

type fakeContainerView struct {
	ID             string
	Name           string
	CreateBody     []byte
	ArchiveCalls   []fakeArchiveCall
	Started        bool
	Killed         bool
	Removed        bool
	VolumesRemoved bool
}

type fakeNetwork struct {
	ID         string
	Name       string
	CreateBody []byte
	Connected  []fakeConnectCall
}

type fakeEngine struct {
	t      *testing.T
	mu     sync.Mutex
	server *httptest.Server

	images           map[string]bool
	imageIDs         map[string]string
	imageLabels      map[string]map[string]string
	containers       map[string]*fakeContainer
	containerOrder   []string
	containersByName map[string]string
	networks         map[string]*fakeNetwork
	nextID           int
	nextNetworkID    int

	requests []fakeRequestRecord
	ops      []string
	builds   []fakeBuildCall
	pulls    []fakePullCall

	failures         map[string]fakeFailure
	inspectFailures  map[string]fakeFailure
	buildStreamError string
	pullStreamError  string
	dropBuiltTag     string

	waitBlock      bool
	exitCode       int
	logsBody       []byte
	copiedArchive  []byte
	copiedArchives map[string][]byte
	waitSignal     chan struct{}
}

func newFakeEngine(t *testing.T) *fakeEngine {
	t.Helper()
	fe := &fakeEngine{
		t:                t,
		images:           map[string]bool{},
		imageIDs:         map[string]string{},
		imageLabels:      map[string]map[string]string{},
		containers:       map[string]*fakeContainer{},
		containersByName: map[string]string{},
		networks:         map[string]*fakeNetwork{},
		failures:         map[string]fakeFailure{},
		inspectFailures:  map[string]fakeFailure{},
		waitSignal:       make(chan struct{}, 1),
	}
	fe.server = httptest.NewServer(http.HandlerFunc(fe.handle))
	t.Cleanup(fe.server.Close)
	return fe
}

func (fe *fakeEngine) client(t *testing.T) *dind.Client {
	t.Helper()
	c, err := dind.New(fe.server.URL, fe.server.Client())
	require.NoError(t, err)
	return c
}

func (fe *fakeEngine) fail(op string, status int) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.failures[op] = fakeFailure{status: status, body: fmt.Sprintf(`{"message":"%s failed"}`, op)}
}

func (fe *fakeEngine) failWithBody(op string, status int, body string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.failures[op] = fakeFailure{status: status, body: body}
}

func (fe *fakeEngine) failNetworkInspect(name string, status int) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.inspectFailures[name] = fakeFailure{status: status, body: fmt.Sprintf(`{"message":"network %s inspect failed"}`, name)}
}

func (fe *fakeEngine) lookupInspectFailure(name string) (fakeFailure, bool) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	f, ok := fe.inspectFailures[name]
	return f, ok
}

func (fe *fakeEngine) lookupFailure(op string) (fakeFailure, bool) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	f, ok := fe.failures[op]
	return f, ok
}

func (fe *fakeEngine) markImage(ref string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.images[ref] = true
}

func (fe *fakeEngine) markImageWithID(ref, id string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.images[ref] = true
	fe.imageIDs[ref] = id
}

func (fe *fakeEngine) setImageID(ref, id string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.imageIDs[ref] = id
}

func (fe *fakeEngine) setImageLabels(ref string, labels map[string]string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	copied := make(map[string]string, len(labels))
	for key, value := range labels {
		copied[key] = value
	}
	fe.imageLabels[ref] = copied
}

func (fe *fakeEngine) imagePresent(ref string) bool {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	return fe.images[ref]
}

func (fe *fakeEngine) setBuildStreamError(msg string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.buildStreamError = msg
}

func (fe *fakeEngine) setPullStreamError(msg string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.pullStreamError = msg
}

func (fe *fakeEngine) setWaitBlock(v bool) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.waitBlock = v
}

func (fe *fakeEngine) setExitCode(code int) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.exitCode = code
}

func (fe *fakeEngine) setLogsBody(body []byte) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.logsBody = append([]byte(nil), body...)
}

func (fe *fakeEngine) setCopiedArchive(archive []byte) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.copiedArchive = append([]byte(nil), archive...)
	fe.copiedArchives = nil
}

func (fe *fakeEngine) setCopiedArchiveForPath(path string, archive []byte) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.copiedArchives == nil {
		fe.copiedArchives = map[string][]byte{}
	}
	fe.copiedArchives[path] = append([]byte(nil), archive...)
}

func (fe *fakeEngine) record(op string, r *http.Request, body []byte) {
	rec := fakeRequestRecord{
		Op:            op,
		Method:        r.Method,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		Query:         r.URL.Query(),
		Header:        r.Header.Clone(),
		Body:          append([]byte(nil), body...),
		ContentType:   r.Header.Get("Content-Type"),
		ContentLength: r.ContentLength,
	}
	fe.mu.Lock()
	fe.requests = append(fe.requests, rec)
	fe.ops = append(fe.ops, op)
	fe.mu.Unlock()
}

func (fe *fakeEngine) requestsFor(op string) []fakeRequestRecord {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	var out []fakeRequestRecord
	for _, req := range fe.requests {
		if req.Op == op {
			out = append(out, req)
		}
	}
	return out
}

func (fe *fakeEngine) opSnapshot() []string {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	return append([]string(nil), fe.ops...)
}

func (fe *fakeEngine) firstOpIndex(t *testing.T, op string) int {
	t.Helper()
	ops := fe.opSnapshot()
	for i, o := range ops {
		if o == op {
			return i
		}
	}
	t.Fatalf("operation %q not found in %v", op, ops)
	return -1
}

func (fe *fakeEngine) opIndexes(op string) []int {
	ops := fe.opSnapshot()
	var out []int
	for i, o := range ops {
		if o == op {
			out = append(out, i)
		}
	}
	return out
}

func (fe *fakeEngine) requireBefore(t *testing.T, before, after string) {
	t.Helper()
	bi := fe.firstOpIndex(t, before)
	ai := fe.firstOpIndex(t, after)
	require.Less(t, bi, ai, "%q should occur before %q (ops: %v)", before, after, fe.opSnapshot())
}

func (fe *fakeEngine) lastOp(t *testing.T) string {
	t.Helper()
	ops := fe.opSnapshot()
	require.NotEmpty(t, ops)
	return ops[len(ops)-1]
}

func (fe *fakeEngine) requireRemovedWithVolumes(t *testing.T, id string) {
	t.Helper()
	view := fe.containerView(id)
	require.True(t, view.Removed, "container %q must be removed", id)
	require.True(t, view.VolumesRemoved, "anonymous volumes for container %q must be removed (v=1)", id)
	removeReqs := fe.requestsFor("container-remove")
	require.NotEmpty(t, removeReqs)
	found := false
	for _, req := range removeReqs {
		if req.Path == "/containers/"+id {
			found = true
			require.Equal(t, http.MethodDelete, req.Method)
			require.Equal(t, "1", req.Query.Get("force"))
			require.Equal(t, "1", req.Query.Get("v"))
			require.Equal(t, "force=1&v=1", req.RawQuery)
		}
	}
	require.True(t, found, "expected remove request for container %q in %v", id, removeReqs)
}

func (fe *fakeEngine) containerView(id string) fakeContainerView {
	t := fe.t
	t.Helper()
	fe.mu.Lock()
	defer fe.mu.Unlock()
	c := fe.containers[id]
	require.NotNil(t, c, "container %q was not created", id)
	view := fakeContainerView{
		ID:             c.ID,
		Name:           c.Name,
		CreateBody:     append([]byte(nil), c.CreateBody...),
		Started:        c.Started,
		Killed:         c.Killed,
		Removed:        c.Removed,
		VolumesRemoved: c.VolumesRemoved,
	}
	for _, call := range c.ArchiveCalls {
		view.ArchiveCalls = append(view.ArchiveCalls, fakeArchiveCall{Path: call.Path, Tar: append([]byte(nil), call.Tar...)})
	}
	return view
}

func (fe *fakeEngine) buildCalls() []fakeBuildCall {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	out := make([]fakeBuildCall, 0, len(fe.builds))
	for _, b := range fe.builds {
		out = append(out, fakeBuildCall{Tag: b.Tag, Tar: append([]byte(nil), b.Tar...), ContentType: b.ContentType, ContentLength: b.ContentLength})
	}
	return out
}

func (fe *fakeEngine) pullCalls() []fakePullCall {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	return append([]fakePullCall(nil), fe.pulls...)
}

func (fe *fakeEngine) networkConnected(name string) []fakeConnectCall {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	netObj := fe.networks[name]
	if netObj == nil {
		return nil
	}
	return append([]fakeConnectCall(nil), netObj.Connected...)
}

func writeFakeFailure(w http.ResponseWriter, f fakeFailure) {
	body := f.body
	if body == "" {
		body = `{"message":"fake failure"}`
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, body)
}

func writeStreamError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"error":%q,"errorDetail":{"message":%q}}`+"\n", msg, msg)
}

func fakeJSONResponse(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func fakeJSONResponseBytes(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fakeNetworkJSON(netObj *fakeNetwork) map[string]any {
	out := map[string]any{"Name": netObj.Name, "Id": netObj.ID}
	var body map[string]any
	if len(netObj.CreateBody) > 0 && json.Unmarshal(netObj.CreateBody, &body) == nil {
		for _, key := range []string{"Driver", "Internal", "Labels", "IPAM", "Options"} {
			if v, ok := body[key]; ok {
				out[key] = v
			}
		}
	}
	return out
}

func (fe *fakeEngine) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	path := r.URL.Path
	method := r.Method

	switch {
	case method == http.MethodGet && path == "/_ping":
		fe.record("ping", r, body)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "OK")

	case method == http.MethodPost && path == "/images/create":
		fe.record("image-pull", r, body)
		if f, ok := fe.lookupFailure("image-pull"); ok {
			writeFakeFailure(w, f)
			return
		}
		fromImage := r.URL.Query().Get("fromImage")
		tag := r.URL.Query().Get("tag")
		ref := fromImage
		if tag != "" {
			ref = fromImage + ":" + tag
		}
		fe.mu.Lock()
		streamErr := fe.pullStreamError
		fe.pulls = append(fe.pulls, fakePullCall{FromImage: fromImage, Tag: tag})
		if streamErr == "" {
			fe.images[ref] = true
		}
		fe.mu.Unlock()
		if streamErr != "" {
			writeStreamError(w, streamErr)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"pulled"}`+"\n")

	case method == http.MethodGet && strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/json"):
		fe.record("image-inspect", r, body)
		if f, ok := fe.lookupFailure("image-inspect"); ok {
			writeFakeFailure(w, f)
			return
		}
		ref := strings.TrimSuffix(strings.TrimPrefix(path, "/images/"), "/json")
		if !fe.imagePresent(ref) {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"No such image"}`)
			return
		}
		fe.mu.Lock()
		id := fe.imageIDs[ref]
		labels := fe.imageLabels[ref]
		fe.mu.Unlock()
		if id == "" {
			id = "sha256:" + ref
		}
		labelsJSON := "null"
		if labels != nil {
			encoded, err := json.Marshal(labels)
			if err == nil {
				labelsJSON = string(encoded)
			}
		}
		fakeJSONResponse(w, http.StatusOK, fmt.Sprintf(`{"Id":%q,"Config":{"Labels":%s}}`, id, labelsJSON))

	case method == http.MethodPost && path == "/build":
		fe.record("image-build", r, body)
		if f, ok := fe.lookupFailure("image-build"); ok {
			writeFakeFailure(w, f)
			return
		}
		tag := r.URL.Query().Get("t")
		fe.mu.Lock()
		streamErr := fe.buildStreamError
		fe.builds = append(fe.builds, fakeBuildCall{
			Tag:           tag,
			Tar:           append([]byte(nil), body...),
			ContentType:   r.Header.Get("Content-Type"),
			ContentLength: r.ContentLength,
		})
		if streamErr == "" && tag != fe.dropBuiltTag {
			fe.images[tag] = true
			// Real Docker records the Dockerfile's LABEL lines on the built
			// image. Only fill in when the test has not set labels itself.
			if _, preset := fe.imageLabels[tag]; !preset {
				if labels := dockerfileLabels(fe.t, body); len(labels) > 0 {
					if fe.imageLabels == nil {
						fe.imageLabels = map[string]map[string]string{}
					}
					fe.imageLabels[tag] = labels
				}
			}
		}
		fe.mu.Unlock()
		if streamErr != "" {
			writeStreamError(w, streamErr)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"stream":"Step 1/1 : done"}`+"\n")

	case method == http.MethodPost && path == "/networks/create":
		fe.record("network-create", r, body)
		if f, ok := fe.lookupFailure("network-create"); ok {
			writeFakeFailure(w, f)
			return
		}
		var req struct {
			Name string `json:"Name"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			fakeJSONResponse(w, http.StatusBadRequest, `{"message":"bad network create json"}`)
			return
		}
		fe.mu.Lock()
		fe.nextNetworkID++
		id := fmt.Sprintf("net-%d", fe.nextNetworkID)
		fe.networks[req.Name] = &fakeNetwork{ID: id, Name: req.Name, CreateBody: append([]byte(nil), body...)}
		fe.mu.Unlock()
		fakeJSONResponse(w, http.StatusCreated, fmt.Sprintf(`{"Id":%q}`, id))

	case method == http.MethodPost && strings.HasPrefix(path, "/networks/") && strings.HasSuffix(path, "/connect"):
		fe.record("network-connect", r, body)
		if f, ok := fe.lookupFailure("network-connect"); ok {
			writeFakeFailure(w, f)
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(path, "/networks/"), "/connect")
		var req struct {
			Container      string `json:"Container"`
			EndpointConfig *struct {
				Aliases    []string `json:"Aliases"`
				IPAMConfig *struct {
					IPv4Address string `json:"IPv4Address"`
				} `json:"IPAMConfig"`
			} `json:"EndpointConfig"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			fakeJSONResponse(w, http.StatusBadRequest, `{"message":"bad network connect json"}`)
			return
		}
		var aliases []string
		v4 := ""
		if req.EndpointConfig != nil {
			aliases = append(aliases, req.EndpointConfig.Aliases...)
			if req.EndpointConfig.IPAMConfig != nil {
				v4 = req.EndpointConfig.IPAMConfig.IPv4Address
			}
		}
		fe.mu.Lock()
		netObj := fe.networks[name]
		duplicate := false
		if netObj != nil {
			for _, conn := range netObj.Connected {
				if conn.Container == req.Container {
					duplicate = true
					break
				}
			}
			if !duplicate {
				netObj.Connected = append(netObj.Connected, fakeConnectCall{Container: req.Container, Aliases: aliases, IPv4Address: v4})
			}
		}
		fe.mu.Unlock()
		if netObj == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"network not found"}`)
			return
		}
		if duplicate {
			fakeJSONResponse(w, http.StatusForbidden, fmt.Sprintf(`{"message":"endpoint with name %s already exists in network %s"}`, strings.Join(aliases, " "), name))
			return
		}
		w.WriteHeader(http.StatusOK)

	case method == http.MethodGet && path == "/networks":
		fe.record("network-list", r, body)
		if f, ok := fe.lookupFailure("network-list"); ok {
			writeFakeFailure(w, f)
			return
		}
		fe.mu.Lock()
		out := make([]map[string]any, 0, len(fe.networks))
		for _, netObj := range fe.networks {
			out = append(out, fakeNetworkJSON(netObj))
		}
		fe.mu.Unlock()
		fakeJSONResponseBytes(w, http.StatusOK, out)

	case method == http.MethodGet && strings.HasPrefix(path, "/networks/"):
		fe.record("network-inspect", r, body)
		if f, ok := fe.lookupFailure("network-inspect"); ok {
			writeFakeFailure(w, f)
			return
		}
		name := strings.TrimPrefix(path, "/networks/")
		if f, ok := fe.lookupInspectFailure(name); ok {
			writeFakeFailure(w, f)
			return
		}
		fe.mu.Lock()
		netObj, exists := fe.networks[name]
		fe.mu.Unlock()
		if !exists {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"network not found"}`)
			return
		}
		fakeJSONResponseBytes(w, http.StatusOK, fakeNetworkJSON(netObj))

	case method == http.MethodPut && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/archive"):
		fe.record("container-archive", r, body)
		if f, ok := fe.lookupFailure("container-archive"); ok {
			writeFakeFailure(w, f)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/archive")
		fe.mu.Lock()
		c := fe.containers[id]
		if c != nil {
			c.ArchiveCalls = append(c.ArchiveCalls, fakeArchiveCall{Path: r.URL.Query().Get("path"), Tar: append([]byte(nil), body...)})
		}
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		w.WriteHeader(http.StatusOK)

	case method == http.MethodGet && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/archive"):
		fe.record("container-archive-get", r, body)
		if f, ok := fe.lookupFailure("container-archive-get"); ok {
			writeFakeFailure(w, f)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/archive")
		fe.mu.Lock()
		c := fe.containers[id]
		archive := fe.copiedArchive
		if fe.copiedArchives != nil {
			archive = fe.copiedArchives[r.URL.Query().Get("path")]
		}
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		if archive == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"no such file"}`)
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(archive)

	case method == http.MethodGet && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json"):
		fe.record("container-inspect", r, body)
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		fe.mu.Lock()
		c := fe.containers[id]
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		fakeJSONResponse(w, http.StatusOK, fmt.Sprintf(`{"Id":%q,"Name":"/%s","State":{"Running":%t}}`, c.ID, c.Name, c.Started && !c.Removed))

	case method == http.MethodDelete && strings.HasPrefix(path, "/networks/"):
		fe.record("network-remove", r, body)
		if f, ok := fe.lookupFailure("network-remove"); ok {
			writeFakeFailure(w, f)
			return
		}
		name := strings.TrimPrefix(path, "/networks/")
		fe.mu.Lock()
		_, exists := fe.networks[name]
		if exists {
			delete(fe.networks, name)
		}
		fe.mu.Unlock()
		if !exists {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"network not found"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case method == http.MethodPost && path == "/containers/create":
		fe.record("container-create", r, body)
		if f, ok := fe.lookupFailure("container-create"); ok {
			writeFakeFailure(w, f)
			return
		}
		name := r.URL.Query().Get("name")
		fe.mu.Lock()
		fe.nextID++
		id := fmt.Sprintf("cid-%d", fe.nextID)
		c := &fakeContainer{
			ID:         id,
			Name:       name,
			CreateBody: append([]byte(nil), body...),
			ExitCode:   fe.exitCode,
			waitCh:     make(chan int, 1),
		}
		fe.containers[id] = c
		fe.containerOrder = append(fe.containerOrder, id)
		if name != "" {
			fe.containersByName[name] = id
		}
		fe.mu.Unlock()
		fakeJSONResponse(w, http.StatusCreated, fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, id))

	case strings.HasPrefix(path, "/containers/"):
		fe.handleContainer(w, r, body, strings.TrimPrefix(path, "/containers/"))

	default:
		fe.record("unknown", r, body)
		fe.t.Errorf("fake engine: unexpected request %s %s", method, path)
		http.Error(w, "unexpected request", http.StatusNotFound)
	}
}

func (fe *fakeEngine) handleContainer(w http.ResponseWriter, r *http.Request, body []byte, rest string) {
	method := r.Method
	switch {
	case method == http.MethodPost && strings.HasSuffix(rest, "/start"):
		fe.record("container-start", r, body)
		if f, ok := fe.lookupFailure("container-start"); ok {
			writeFakeFailure(w, f)
			return
		}
		id := strings.TrimSuffix(rest, "/start")
		fe.mu.Lock()
		c := fe.containers[id]
		if c != nil {
			c.Started = true
		}
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"no such container"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case method == http.MethodPost && strings.HasSuffix(rest, "/wait"):
		fe.record("container-wait", r, body)
		if f, ok := fe.lookupFailure("container-wait"); ok {
			writeFakeFailure(w, f)
			return
		}
		id := strings.TrimSuffix(rest, "/wait")
		fe.mu.Lock()
		c := fe.containers[id]
		block := fe.waitBlock
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"no such container"}`)
			return
		}
		select {
		case fe.waitSignal <- struct{}{}:
		default:
		}
		if block {
			select {
			case code := <-c.waitCh:
				fakeJSONResponse(w, http.StatusOK, fmt.Sprintf(`{"StatusCode":%d}`, code))
			case <-r.Context().Done():
			}
			return
		}
		fe.mu.Lock()
		code := c.ExitCode
		fe.mu.Unlock()
		fakeJSONResponse(w, http.StatusOK, fmt.Sprintf(`{"StatusCode":%d}`, code))

	case method == http.MethodGet && strings.HasSuffix(rest, "/logs"):
		fe.record("container-logs", r, body)
		if f, ok := fe.lookupFailure("container-logs"); ok {
			writeFakeFailure(w, f)
			return
		}
		id := strings.TrimSuffix(rest, "/logs")
		fe.mu.Lock()
		c := fe.containers[id]
		logs := append([]byte(nil), fe.logsBody...)
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"no such container"}`)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(logs)

	case method == http.MethodPost && strings.HasSuffix(rest, "/kill"):
		fe.record("container-kill", r, body)
		if f, ok := fe.lookupFailure("container-kill"); ok {
			writeFakeFailure(w, f)
			return
		}
		id := strings.TrimSuffix(rest, "/kill")
		fe.mu.Lock()
		c := fe.containers[id]
		if c != nil {
			c.Killed = true
			select {
			case c.waitCh <- 137:
			default:
			}
		}
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"no such container"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case method == http.MethodDelete:
		fe.record("container-remove", r, body)
		if f, ok := fe.lookupFailure("container-remove"); ok {
			writeFakeFailure(w, f)
			return
		}
		fe.mu.Lock()
		c := fe.containers[rest]
		if c == nil {
			if id, ok := fe.containersByName[rest]; ok {
				c = fe.containers[id]
			}
		}
		if c != nil {
			c.Removed = true
			c.VolumesRemoved = r.URL.Query().Get("v") == "1"
			for name, id := range fe.containersByName {
				if id == c.ID {
					delete(fe.containersByName, name)
				}
			}
		}
		fe.mu.Unlock()
		if c == nil {
			fakeJSONResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		fe.record("unknown", r, body)
		fe.t.Errorf("fake engine: unexpected container request %s %s", method, r.URL.Path)
		http.Error(w, "unexpected request", http.StatusNotFound)
	}
}

func fakeLogFrame(stream byte, payload string) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = stream
	binary.BigEndian.PutUint32(b[4:8], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}

type tarEntry struct {
	Name string
	Mode int64
	Data []byte
}

func readTarEntries(t *testing.T, data []byte) []tarEntry {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(data))
	var entries []tarEntry
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		content, err := io.ReadAll(tr)
		require.NoError(t, err)
		entries = append(entries, tarEntry{Name: hdr.Name, Mode: hdr.Mode, Data: content})
	}
	return entries
}

func tarEntriesMap(t *testing.T, data []byte) map[string]tarEntry {
	t.Helper()
	entries := readTarEntries(t, data)
	out := make(map[string]tarEntry, len(entries))
	for _, e := range entries {
		_, dup := out[e.Name]
		require.False(t, dup, "duplicate tar entry %q", e.Name)
		out[e.Name] = e
	}
	return out
}

func tarEntryNames(m map[string]tarEntry) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

func decodeBodyMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(body, &m))
	return m
}

func hostConfigOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	hc, ok := body["HostConfig"].(map[string]any)
	require.True(t, ok, "HostConfig missing from container create payload: %v", body)
	return hc
}

func envMap(t *testing.T, raw any) map[string]string {
	t.Helper()
	list, ok := raw.([]any)
	require.True(t, ok, "env must be a JSON array, got %T", raw)
	out := make(map[string]string, len(list))
	for _, item := range list {
		s, ok := item.(string)
		require.True(t, ok, "env item must be a string")
		idx := strings.IndexByte(s, '=')
		require.GreaterOrEqual(t, idx, 0, "env entry %q must be KEY=VALUE", s)
		key := s[:idx]
		_, dup := out[key]
		require.False(t, dup, "duplicate env key %q", key)
		out[key] = s[idx+1:]
	}
	return out
}

func writeAsset(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o755))
}

func newGuardTestManager(t *testing.T, fe *fakeEngine) *Manager {
	t.Helper()
	m := NewManager(fe.client(t), t.TempDir())
	m.GuardBindHostIP = "172.18.0.2"
	return m
}

func validToolSpec() ToolRunSpec {
	return ToolRunSpec{
		EngagementID:  "eng-1",
		RunID:         "run-1",
		ContainerName: "rt-tool-test",
		Image:         "pwnix-sandbox-web:local",
		NetworkName:   "rt-eng-12345678-123",
		ProxyURL:      "http://eng-1:secret@rtguard:8080",
		Cmd:           []string{"/usr/local/bin/pwnix-fetch", "-X", "GET", "-url", "http://example.com"},
		Env:           map[string]string{"FOO": "bar"},
		Timeout:       5 * time.Second,
	}
}

func TestNewManagerDefaults(t *testing.T) {
	m := NewManager(nil, "/assets")
	require.Nil(t, m.Engine)
	require.Equal(t, "/assets", m.AssetsDir)
	require.Equal(t, "rtguard:local", m.GuardImage)
	require.Equal(t, "pwnix-sandbox-web:local", m.SandboxImage)
	require.Equal(t, "pwnix-intel-tools:local", m.IntelToolsImage)
	require.Equal(t, "rtguard", m.GuardName)
	require.Empty(t, m.GuardAdminURL)
	require.Equal(t, 18080, m.GuardAdminPort)
	require.Empty(t, m.GuardBindHostIP)
	require.Equal(t, "172.29.0.2", m.GuardStaticIP)
	require.Equal(t, "172.29.0.0/24", m.EgressSubnet)
	require.NotNil(t, m.Now)
}

func TestGuardAdminURLDerivedFromPort(t *testing.T) {
	m := NewManager(nil, "/assets")
	require.Equal(t, "http://dind:18080", m.guardAdminURL())
	m.GuardAdminPort = 28080
	require.Equal(t, "http://dind:28080", m.guardAdminURL())
	m.GuardAdminURL = "http://guard.example:18080/"
	require.Equal(t, "http://guard.example:18080", m.guardAdminURL())
}

func TestEnsureImagesBuildsMissingImages(t *testing.T) {
	fe := newFakeEngine(t)
	dir := t.TempDir()
	guardBin := []byte("guard-binary-content")
	fetchBin := []byte("fetch-binary-content")
	runnerBin := []byte("argv-runner-binary-content")
	writeAsset(t, dir, "pwnixguard", guardBin)
	writeAsset(t, dir, "pwnix-fetch", fetchBin)
	writeAsset(t, dir, "pwnix-argv-runner", runnerBin)
	writeAsset(t, dir, "pwnix-request", []byte("request-binary-content"))
	writeAsset(t, dir, "pwnix-jwt", []byte("jwt-binary-content"))
	writeAsset(t, dir, "pwnix-race", []byte("race-binary-content"))

	m := NewManager(fe.client(t), dir)
	require.NoError(t, m.EnsureImages(context.Background()))

	require.True(t, fe.imagePresent(baseImageRef))
	require.True(t, fe.imagePresent("rtguard:local"))
	require.True(t, fe.imagePresent("pwnix-sandbox-web:local"))
	require.False(t, fe.imagePresent("pwnix-intel-tools:local"), "optional intel tools image must not be built at startup")
	require.False(t, fe.imagePresent(intelToolsBaseImageRef))

	// 2 initial presence checks + 1 base check.
	inspectReqs := fe.requestsFor("image-inspect")
	require.Len(t, inspectReqs, 3)
	for _, req := range inspectReqs {
		require.Equal(t, http.MethodGet, req.Method)
		require.True(t, strings.HasPrefix(req.Path, "/images/"))
		require.True(t, strings.HasSuffix(req.Path, "/json"))
	}

	pulls := fe.pullCalls()
	require.Len(t, pulls, 1)
	require.Equal(t, baseImageRef, pulls[0].FromImage)
	require.Equal(t, "", pulls[0].Tag)
	pullReqs := fe.requestsFor("image-pull")
	require.Len(t, pullReqs, 1)
	require.Equal(t, http.MethodPost, pullReqs[0].Method)
	require.Equal(t, "/images/create", pullReqs[0].Path)

	builds := fe.buildCalls()
	require.Len(t, builds, 2)
	require.Equal(t, "rtguard:local", builds[0].Tag)
	require.Equal(t, "pwnix-sandbox-web:local", builds[1].Tag)
	for i := range builds {
		require.Equal(t, "application/x-tar", builds[i].ContentType)
		require.Equal(t, int64(len(builds[i].Tar)), builds[i].ContentLength)
	}
	require.NotZero(t, builds[0].ContentLength)

	buildReqs := fe.requestsFor("image-build")
	require.Len(t, buildReqs, 2)
	for i, req := range buildReqs {
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/build", req.Path)
		require.Equal(t, "application/x-tar", req.ContentType)
		require.Equal(t, builds[i].Tag, req.Query.Get("t"))
	}

	guardEntries := tarEntriesMap(t, builds[0].Tar)
	require.ElementsMatch(t, []string{"Dockerfile", "pwnixguard"}, tarEntryNames(guardEntries))
	guardDockerfile := string(guardEntries["Dockerfile"].Data)
	for _, want := range []string{
		"FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		"apk add --no-cache ca-certificates=20261020-r0",
		"chmod 1777 /tmp",
		"COPY pwnixguard /usr/local/bin/pwnixguard",
		"chmod 0755 /usr/local/bin/pwnixguard",
		"USER 65532:65532",
		`ENTRYPOINT ["/usr/local/bin/pwnixguard"]`,
	} {
		require.Contains(t, guardDockerfile, want)
	}
	require.Equal(t, guardBin, guardEntries["pwnixguard"].Data)
	require.Equal(t, int64(0o755), guardEntries["pwnixguard"].Mode)

	sandboxEntries := tarEntriesMap(t, builds[1].Tar)
	require.ElementsMatch(t, []string{"Dockerfile", "pwnix-fetch", "pwnix-argv-runner", "pwnix-request", "pwnix-jwt", "pwnix-race"}, tarEntryNames(sandboxEntries))
	sandboxDockerfile := string(sandboxEntries["Dockerfile"].Data)
	for _, want := range []string{
		"FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		"apk add --no-cache ca-certificates=20261020-r0 curl=8.14.1-r4 openssl=3.5.10-r0 python3=3.12.16-r0 bash=5.2.37-r0",
		"adduser -D -u 65532 rt",
		"mkdir -p /work /work/out",
		"chown 65532:65532 /work /work/out",
		"COPY pwnix-fetch /usr/local/bin/pwnix-fetch",
		"COPY pwnix-fetch /usr/local/bin/rt-fetch",
		"COPY pwnix-argv-runner /usr/local/bin/pwnix-argv-runner",
		"chmod 0755 /usr/local/bin/pwnix-fetch /usr/local/bin/pwnix-argv-runner /usr/local/bin/pwnix-request /usr/local/bin/pwnix-jwt /usr/local/bin/pwnix-race",
		"COPY pwnix-request /usr/local/bin/pwnix-request",
		"chmod 0755 /usr/local/bin/rt-fetch",
		"WORKDIR /work",
		"USER 65532:65532",
	} {
		require.Contains(t, sandboxDockerfile, want)
	}
	require.Equal(t, fetchBin, sandboxEntries["pwnix-fetch"].Data)
	require.Equal(t, int64(0o755), sandboxEntries["pwnix-fetch"].Mode)
	require.Equal(t, runnerBin, sandboxEntries["pwnix-argv-runner"].Data)
	require.Equal(t, int64(0o755), sandboxEntries["pwnix-argv-runner"].Mode)
	for _, name := range []string{"pwnix-request", "pwnix-jwt", "pwnix-race"} {
		require.Equal(t, int64(0o755), sandboxEntries[name].Mode, name)
		require.NotEmpty(t, sandboxEntries[name].Data, name)
	}

	fe.requireBefore(t, "image-inspect", "image-pull")
	fe.requireBefore(t, "image-pull", "image-build")

	// A second call skips everything because both required images are present.
	require.NoError(t, m.EnsureImages(context.Background()))
	require.Len(t, fe.pullCalls(), 1)
	require.Len(t, fe.buildCalls(), 2)
}

func TestIntelToolsDockerfileMatchesRepoFile(t *testing.T) {
	repoFile, err := os.ReadFile(filepath.Join("..", "..", "docker", "intel-tools.Dockerfile"))
	require.NoError(t, err)
	require.Equal(t, string(repoFile), intelToolsDockerfile,
		"docker/intel-tools.Dockerfile and internal/sandbox/inteltools.go must stay in sync")
	require.Contains(t, intelToolsDockerfile, "FROM alpine:3.22@"+strings.TrimPrefix(intelToolsBaseImageRef, "alpine@"))
	for _, want := range []string{
		"mkdir -p /work /tmp/trivy-cache /tmp/cache /home/rt/.cache",
		"chown -R 65532:65532 /work /tmp/trivy-cache /tmp/cache /home/rt",
		"chmod 0755 /tmp/trivy-cache /tmp/cache",
		"ENV HOME=/tmp XDG_CACHE_HOME=/tmp/cache",
	} {
		require.Contains(t, intelToolsDockerfile, want)
	}
}

func TestBuildToolEnvStripsSensitiveKeys(t *testing.T) {
	proxyURL := "http://eng:secret@rtguard:8080"
	env := buildToolEnv(map[string]string{
		"SAFE":                    "ok",
		"GIT_AUTHOR_NAME":         "Dev",
		"GIT_AUTHOR_EMAIL":        "dev@example.com",
		"NVD_API_KEY":             "nvd-secret",
		"BRAVE_API_KEY":           "brave-secret",
		"GITHUB_TOKEN":            "ghp_secret",
		"DB_PASSWORD":             "pw",
		"AWS_SECRET_ACCESS":       "x",
		"APIKEY":                  "y",
		"AUTH_TOKEN":              "auth-secret",
		"AUTHORIZATION":           "Bearer z",
		"PWNIX_GUARD_ADMIN_TOKEN": "admin-secret",
	}, proxyURL)
	joined := strings.Join(env, "\n")
	for _, secret := range []string{"nvd-secret", "brave-secret", "ghp_secret", "pw", "admin-secret", "=x", "=y", "auth-secret", "Bearer z"} {
		require.NotContains(t, joined, secret)
	}
	require.Contains(t, joined, "SAFE=ok")
	require.Contains(t, joined, "GIT_AUTHOR_NAME=Dev")
	require.Contains(t, joined, "GIT_AUTHOR_EMAIL=dev@example.com")
	for _, key := range proxyEnvKeys {
		require.Contains(t, joined, key+"="+proxyURL)
	}
}

func TestEnsureImagesSkipsPresentImages(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), filepath.Join(t.TempDir(), "missing-assets"))

	require.NoError(t, m.EnsureImages(context.Background()))
	require.Empty(t, fe.pullCalls())
	require.Empty(t, fe.buildCalls())
	require.Len(t, fe.requestsFor("image-inspect"), 2)
}

func TestEnsureIntelToolsImageIsLazyAndNonFatalAtStartup(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.markImage(intelToolsBaseImageRef)
	m := NewManager(fe.client(t), filepath.Join(t.TempDir(), "missing-assets"))

	// Startup succeeds without the optional image and never builds it.
	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent("pwnix-intel-tools:local"))
	require.Empty(t, fe.pullCalls())
	require.Empty(t, fe.buildCalls())

	// First actual CLI intel tool use builds the image on demand.
	require.NoError(t, m.EnsureToolImage(context.Background(), "pwnix-intel-tools:local"))
	require.True(t, fe.imagePresent("pwnix-intel-tools:local"))
	require.Len(t, fe.buildCalls(), 1)
	require.Equal(t, "pwnix-intel-tools:local", fe.buildCalls()[0].Tag)
	intelEntries := tarEntriesMap(t, fe.buildCalls()[0].Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(intelEntries))
	intelDockerfile := string(intelEntries["Dockerfile"].Data)
	for _, want := range []string{
		"FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		"osv-scanner",
		"trivy",
		"vulnx",
		"sha256sum -c -",
		"USER 65532:65532",
	} {
		require.Contains(t, intelDockerfile, want)
	}
	require.Equal(t, intelToolsDockerfile, intelDockerfile)

	// Subsequent calls are no-ops.
	require.NoError(t, m.EnsureIntelToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), 1)
}

func TestEnsureToolImageFailureDoesNotBreakStartup(t *testing.T) {
	t.Run("startup ignores intel build failure until tool use", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage("rtguard:local")
		fe.markImage("pwnix-sandbox-web:local")
		fe.fail("image-pull", http.StatusInternalServerError)
		m := NewManager(fe.client(t), filepath.Join(t.TempDir(), "missing-assets"))

		require.NoError(t, m.EnsureImages(context.Background()), "worker startup must not depend on optional intel image")
		require.False(t, fe.imagePresent("pwnix-intel-tools:local"))
		require.Empty(t, fe.buildCalls())

		err := m.EnsureIntelToolsImage(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "ensure tool image")
		require.Contains(t, err.Error(), "pull base image")
	})

	t.Run("pull intel base error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage("rtguard:local")
		fe.markImage("pwnix-sandbox-web:local")
		fe.fail("image-pull", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		require.NoError(t, m.EnsureImages(context.Background()))
		err := m.EnsureToolImage(context.Background(), "pwnix-intel-tools:local")
		require.Error(t, err)
		require.Contains(t, err.Error(), "pull base image")
	})

	t.Run("build error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage("rtguard:local")
		fe.markImage("pwnix-sandbox-web:local")
		fe.markImage(intelToolsBaseImageRef)
		fe.fail("image-build", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		require.NoError(t, m.EnsureImages(context.Background()))
		err := m.EnsureToolImage(context.Background(), "pwnix-intel-tools:local")
		require.Error(t, err)
		require.Contains(t, err.Error(), "build failed")
	})

	t.Run("image missing after successful build", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage("rtguard:local")
		fe.markImage("pwnix-sandbox-web:local")
		fe.markImage(intelToolsBaseImageRef)
		fe.dropBuiltTag = "pwnix-intel-tools:local"
		m := NewManager(fe.client(t), t.TempDir())
		require.NoError(t, m.EnsureImages(context.Background()))
		err := m.EnsureToolImage(context.Background(), "pwnix-intel-tools:local")
		require.Error(t, err)
		require.Contains(t, err.Error(), "image missing after build")
	})

	t.Run("non-intel image must already exist", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		err := m.EnsureToolImage(context.Background(), "other:local")
		require.Error(t, err)
		require.Contains(t, err.Error(), "no lazy builder")
		require.Empty(t, fe.buildCalls())
	})

	t.Run("existing image is a no-op", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage("pwnix-intel-tools:local")
		m := NewManager(fe.client(t), t.TempDir())
		require.NoError(t, m.EnsureToolImage(context.Background(), "pwnix-intel-tools:local"))
		require.Empty(t, fe.pullCalls())
		require.Empty(t, fe.buildCalls())
	})

	t.Run("empty image ref rejected", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		require.Error(t, m.EnsureToolImage(context.Background(), "  "))
	})
}

func TestEnsureImagesErrors(t *testing.T) {
	t.Run("missing guard asset", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "pwnixguard")
		require.Empty(t, fe.pullCalls())
		require.Empty(t, fe.buildCalls())
	})

	t.Run("missing sandbox asset", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage("rtguard:local")
		dir := t.TempDir()
		writeAsset(t, dir, "pwnixguard", []byte("guard"))
		m := NewManager(fe.client(t), dir)
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "pwnix-fetch")
		require.Empty(t, fe.pullCalls())
		require.Empty(t, fe.buildCalls())
	})

	t.Run("missing argv runner asset", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.markImage("rtguard:local")
		dir := t.TempDir()
		writeAsset(t, dir, "pwnixguard", []byte("guard"))
		writeAsset(t, dir, "pwnix-fetch", []byte("fetch"))
		m := NewManager(fe.client(t), dir)
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "pwnix-argv-runner")
		require.Empty(t, fe.pullCalls())
		require.Empty(t, fe.buildCalls())
	})

	t.Run("pull error", func(t *testing.T) {
		fe := newFakeEngine(t)
		dir := t.TempDir()
		writeAsset(t, dir, "pwnixguard", []byte("guard"))
		writeAsset(t, dir, "pwnix-fetch", []byte("fetch"))
		writeAsset(t, dir, "pwnix-argv-runner", []byte("runner"))
		writeAsset(t, dir, "pwnix-request", []byte("req"))
		writeAsset(t, dir, "pwnix-jwt", []byte("jwt"))
		writeAsset(t, dir, "pwnix-race", []byte("race"))
		fe.fail("image-pull", http.StatusInternalServerError)
		m := NewManager(fe.client(t), dir)
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "pull")
		require.Empty(t, fe.buildCalls())
	})

	t.Run("pull stream error", func(t *testing.T) {
		fe := newFakeEngine(t)
		dir := t.TempDir()
		writeAsset(t, dir, "pwnixguard", []byte("guard"))
		writeAsset(t, dir, "pwnix-fetch", []byte("fetch"))
		writeAsset(t, dir, "pwnix-argv-runner", []byte("runner"))
		writeAsset(t, dir, "pwnix-request", []byte("req"))
		writeAsset(t, dir, "pwnix-jwt", []byte("jwt"))
		writeAsset(t, dir, "pwnix-race", []byte("race"))
		fe.setPullStreamError("registry denied pull")
		m := NewManager(fe.client(t), dir)
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "registry denied pull")
	})

	t.Run("build error", func(t *testing.T) {
		fe := newFakeEngine(t)
		dir := t.TempDir()
		writeAsset(t, dir, "pwnixguard", []byte("guard"))
		writeAsset(t, dir, "pwnix-fetch", []byte("fetch"))
		writeAsset(t, dir, "pwnix-argv-runner", []byte("runner"))
		writeAsset(t, dir, "pwnix-request", []byte("req"))
		writeAsset(t, dir, "pwnix-jwt", []byte("jwt"))
		writeAsset(t, dir, "pwnix-race", []byte("race"))
		fe.fail("image-build", http.StatusInternalServerError)
		m := NewManager(fe.client(t), dir)
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "build")
		require.Empty(t, fe.buildCalls())
	})

	t.Run("build stream error", func(t *testing.T) {
		fe := newFakeEngine(t)
		dir := t.TempDir()
		writeAsset(t, dir, "pwnixguard", []byte("guard"))
		writeAsset(t, dir, "pwnix-fetch", []byte("fetch"))
		writeAsset(t, dir, "pwnix-argv-runner", []byte("runner"))
		writeAsset(t, dir, "pwnix-request", []byte("req"))
		writeAsset(t, dir, "pwnix-jwt", []byte("jwt"))
		writeAsset(t, dir, "pwnix-race", []byte("race"))
		fe.setBuildStreamError("solver exploded")
		m := NewManager(fe.client(t), dir)
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "solver exploded")
	})

	t.Run("inspect error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("image-inspect", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		err := m.EnsureImages(context.Background())
		require.Error(t, err)
		require.Contains(t, err.Error(), "inspect")
	})
}

func TestEnsureGuardFlowAndHardening(t *testing.T) {
	fe := newFakeEngine(t)
	m := newGuardTestManager(t, fe)
	healthCalls := 0
	var gotURL, gotToken string
	m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
		healthCalls++
		gotURL = adminURL
		gotToken = adminToken
		return nil
	}

	endpoint, err := m.EnsureGuard(context.Background(), "guard-admin-token")
	require.NoError(t, err)
	require.Equal(t, "http://dind:18080", endpoint.AdminURL)
	require.NotEmpty(t, endpoint.ContainerID)
	require.Equal(t, endpoint.ContainerID, m.GuardContainerID)
	require.Equal(t, 1, healthCalls)
	require.Equal(t, "http://dind:18080", gotURL)
	require.Equal(t, "guard-admin-token", gotToken)

	fe.requireBefore(t, "network-inspect", "network-create")
	fe.requireBefore(t, "network-create", "container-remove")
	fe.requireBefore(t, "container-remove", "container-create")
	fe.requireBefore(t, "container-create", "container-start")

	inspectReqs := fe.requestsFor("network-inspect")
	require.Len(t, inspectReqs, 1)
	require.Equal(t, "/networks/rt-egress", inspectReqs[0].Path)

	netReqs := fe.requestsFor("network-create")
	require.Len(t, netReqs, 1)
	require.Equal(t, http.MethodPost, netReqs[0].Method)
	require.Equal(t, "/networks/create", netReqs[0].Path)
	netBody := decodeBodyMap(t, netReqs[0].Body)
	require.Equal(t, "rt-egress", netBody["Name"])
	require.Equal(t, "bridge", netBody["Driver"])
	require.Equal(t, false, netBody["Internal"])
	ipam, ok := netBody["IPAM"].(map[string]any)
	require.True(t, ok, "rt-egress must have IPAM config")
	configs, ok := ipam["Config"].([]any)
	require.True(t, ok)
	require.Len(t, configs, 1)
	require.Equal(t, "172.29.0.0/24", configs[0].(map[string]any)["Subnet"])

	removeReqs := fe.requestsFor("container-remove")
	require.Len(t, removeReqs, 1)
	require.Equal(t, http.MethodDelete, removeReqs[0].Method)
	require.Equal(t, "/containers/rtguard", removeReqs[0].Path)
	require.Equal(t, "1", removeReqs[0].Query.Get("force"))

	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	req := createReqs[0]
	require.Equal(t, http.MethodPost, req.Method)
	require.Equal(t, "/containers/create", req.Path)
	require.Equal(t, "rtguard", req.Query.Get("name"))
	require.Equal(t, "application/json", req.ContentType)
	body := decodeBodyMap(t, req.Body)
	require.Equal(t, "rtguard:local", body["Image"])
	require.Equal(t, map[string]string{
		"PWNIX_GUARD_ADMIN_TOKEN": "guard-admin-token",
		"PWNIX_GUARD_PROXY_ADDR":  ":8080",
		"PWNIX_GUARD_ADMIN_ADDR":  "172.29.0.2:18080",
		"PWNIX_TOR_SOCKS_ADDR":    "172.28.0.2:9050",
		"PWNIX_TOR_DNS_ADDR":      "172.28.0.2:5353",
		"PWNIX_TOR_CONTROL_ADDR":  "172.28.0.2:9051",
	}, envMap(t, body["Env"]))
	require.Equal(t, "65532:65532", body["User"])
	exposed, ok := body["ExposedPorts"].(map[string]any)
	require.True(t, ok)
	_, ok = exposed["8080/tcp"]
	require.True(t, ok)
	_, ok = exposed["18080/tcp"]
	require.True(t, ok)

	hc := hostConfigOf(t, body)
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, map[string]any{"/tmp": "rw,noexec,nosuid,size=16m"}, hc["Tmpfs"])
	logConfig, ok := hc["LogConfig"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "json-file", logConfig["Type"])
	require.Equal(t, map[string]any{"max-size": "10m", "max-file": "1"}, logConfig["Config"])
	_, hasMounts := hc["Mounts"]
	require.False(t, hasMounts)
	require.Equal(t, float64(268435456), hc["Memory"])
	require.Equal(t, float64(128), hc["PidsLimit"])
	require.Equal(t, float64(250000000), hc["NanoCpus"])
	require.Equal(t, "rt-egress", hc["NetworkMode"])
	portBindings, ok := hc["PortBindings"].(map[string]any)
	require.True(t, ok)
	entries, ok := portBindings["18080/tcp"].([]any)
	require.True(t, ok)
	require.Len(t, entries, 1)
	entry, ok := entries[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "172.18.0.2", entry["HostIp"])
	require.Equal(t, "18080", entry["HostPort"])
	_, has8080PortBinding := portBindings["8080/tcp"]
	require.False(t, has8080PortBinding)
	require.Equal(t, false, hc["AutoRemove"])
	_, hasBinds := hc["Binds"]
	require.False(t, hasBinds)

	networking, ok := body["NetworkingConfig"].(map[string]any)
	require.True(t, ok)
	endpoints, ok := networking["EndpointsConfig"].(map[string]any)
	require.True(t, ok)
	epMap, ok := endpoints["rt-egress"].(map[string]any)
	require.True(t, ok)
	ipamConfig, ok := epMap["IPAMConfig"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "172.29.0.2", ipamConfig["IPv4Address"])

	startReqs := fe.requestsFor("container-start")
	require.Len(t, startReqs, 1)
	require.Equal(t, http.MethodPost, startReqs[0].Method)
	require.Equal(t, "/containers/"+endpoint.ContainerID+"/start", startReqs[0].Path)
	view := fe.containerView(endpoint.ContainerID)
	require.True(t, view.Started)

	// Second call reuses rt-egress but replaces the stale guard container.
	endpoint2, err := m.EnsureGuard(context.Background(), "guard-admin-token")
	require.NoError(t, err)
	require.NotEqual(t, endpoint.ContainerID, endpoint2.ContainerID)
	require.Equal(t, endpoint2.ContainerID, m.GuardContainerID)
	require.Equal(t, 2, healthCalls)
	require.Len(t, fe.requestsFor("network-create"), 1)
	require.Len(t, fe.requestsFor("container-create"), 2)
	require.Len(t, fe.requestsFor("container-start"), 2)
	oldView := fe.containerView(endpoint.ContainerID)
	require.True(t, oldView.Removed)
}

func TestEnsureGuardIgnoresStaleRemoveError(t *testing.T) {
	fe := newFakeEngine(t)
	fe.fail("container-remove", http.StatusInternalServerError)
	m := newGuardTestManager(t, fe)
	m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error { return nil }

	endpoint, err := m.EnsureGuard(context.Background(), "token")
	require.NoError(t, err)
	require.NotEmpty(t, endpoint.ContainerID)
	require.Len(t, fe.requestsFor("container-remove"), 1)
	require.Len(t, fe.requestsFor("container-create"), 1)
	require.Len(t, fe.requestsFor("container-start"), 1)
}

func TestEnsureGuardHealthPolling(t *testing.T) {
	t.Run("injected health check retries until ready", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := newGuardTestManager(t, fe)
		m.healthPollInterval = time.Millisecond
		m.guardReadyTimeout = time.Second
		calls := 0
		var urls, tokens []string
		m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
			calls++
			urls = append(urls, adminURL)
			tokens = append(tokens, adminToken)
			if calls < 3 {
				return errors.New("not ready")
			}
			return nil
		}
		endpoint, err := m.EnsureGuard(context.Background(), "tok-inject")
		require.NoError(t, err)
		require.NotEmpty(t, endpoint.ContainerID)
		require.Equal(t, 3, calls)
		require.Equal(t, []string{"http://dind:18080", "http://dind:18080", "http://dind:18080"}, urls)
		require.Equal(t, []string{"tok-inject", "tok-inject", "tok-inject"}, tokens)
	})

	t.Run("default http polling sends bearer token", func(t *testing.T) {
		fe := newFakeEngine(t)
		var calls atomic.Int32
		var mu sync.Mutex
		var auths, paths, methods []string
		admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			mu.Lock()
			auths = append(auths, r.Header.Get("Authorization"))
			paths = append(paths, r.URL.Path)
			methods = append(methods, r.Method)
			mu.Unlock()
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "starting")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		}))
		t.Cleanup(admin.Close)

		m := newGuardTestManager(t, fe)
		m.GuardAdminURL = admin.URL
		m.healthPollInterval = time.Millisecond
		m.guardReadyTimeout = time.Second
		endpoint, err := m.EnsureGuard(context.Background(), "tok-http")
		require.NoError(t, err)
		require.Equal(t, admin.URL, endpoint.AdminURL)
		require.Equal(t, int32(3), calls.Load())
		mu.Lock()
		require.Equal(t, []string{"Bearer tok-http", "Bearer tok-http", "Bearer tok-http"}, auths)
		require.Equal(t, []string{"/admin/health", "/admin/health", "/admin/health"}, paths)
		require.Equal(t, []string{http.MethodGet, http.MethodGet, http.MethodGet}, methods)
		mu.Unlock()
	})

	t.Run("times out when admin never becomes healthy", func(t *testing.T) {
		fe := newFakeEngine(t)
		var calls atomic.Int32
		admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "not ready")
		}))
		t.Cleanup(admin.Close)

		m := newGuardTestManager(t, fe)
		m.GuardAdminURL = admin.URL
		m.healthPollInterval = 2 * time.Millisecond
		m.guardReadyTimeout = 30 * time.Millisecond
		start := time.Now()
		_, err := m.EnsureGuard(context.Background(), "tok-timeout")
		require.Error(t, err)
		require.Less(t, time.Since(start), time.Second)
		require.Contains(t, err.Error(), "not ready")
		require.Contains(t, err.Error(), admin.URL)
		require.GreaterOrEqual(t, calls.Load(), int32(2))
	})

	t.Run("context cancellation stops waiting", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := newGuardTestManager(t, fe)
		m.healthPollInterval = time.Millisecond
		m.guardReadyTimeout = 5 * time.Second
		started := make(chan struct{})
		m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			_, err := m.EnsureGuard(ctx, "tok-cancel")
			errCh <- err
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("health check never started")
		}
		cancel()
		select {
		case err := <-errCh:
			require.Error(t, err)
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("EnsureGuard did not return after context cancellation")
		}
	})
}

func TestEnsureGuardErrors(t *testing.T) {
	t.Run("empty admin token", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := newGuardTestManager(t, fe)
		for _, token := range []string{"", "   "} {
			_, err := m.EnsureGuard(context.Background(), token)
			require.Error(t, err)
			require.Contains(t, err.Error(), "admin token")
		}
		require.Empty(t, fe.opSnapshot())
		require.Empty(t, m.GuardContainerID)
	})

	t.Run("bind host IP resolution failure", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		m.lookupHost = func(ctx context.Context, host string) ([]string, error) {
			require.Equal(t, "dind", host)
			return nil, errors.New("no such host")
		}
		_, err := m.EnsureGuard(context.Background(), "tok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "resolve")
		require.Empty(t, fe.opSnapshot())

		m.lookupHost = func(ctx context.Context, host string) ([]string, error) {
			return []string{"::1", "not-an-ip"}, nil
		}
		_, err = m.EnsureGuard(context.Background(), "tok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "no IPv4")
		require.Empty(t, fe.opSnapshot())
	})

	t.Run("network inspect error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("network-inspect", http.StatusInternalServerError)
		m := newGuardTestManager(t, fe)
		healthCalled := false
		m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
			healthCalled = true
			return nil
		}
		_, err := m.EnsureGuard(context.Background(), "tok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "inspect")
		require.False(t, healthCalled)
		require.Empty(t, fe.requestsFor("container-create"))
	})

	t.Run("network create error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("network-create", http.StatusInternalServerError)
		m := newGuardTestManager(t, fe)
		m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error { return nil }
		_, err := m.EnsureGuard(context.Background(), "tok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "create network")
		require.Empty(t, fe.requestsFor("container-create"))
	})

	t.Run("container create error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-create", http.StatusInternalServerError)
		m := newGuardTestManager(t, fe)
		healthCalled := false
		m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
			healthCalled = true
			return nil
		}
		_, err := m.EnsureGuard(context.Background(), "tok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "create guard container")
		require.Empty(t, fe.requestsFor("container-start"))
		require.False(t, healthCalled)
		require.Empty(t, m.GuardContainerID)
	})

	t.Run("container start error removes failed container", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-start", http.StatusInternalServerError)
		m := newGuardTestManager(t, fe)
		healthCalled := false
		m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
			healthCalled = true
			return nil
		}
		_, err := m.EnsureGuard(context.Background(), "tok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "start guard container")
		require.False(t, healthCalled)
		require.Empty(t, m.GuardContainerID)
		require.Len(t, fe.requestsFor("container-remove"), 2)
		require.True(t, fe.containerView("cid-1").Removed)
	})

	t.Run("health failure removes container and does not record ID", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := newGuardTestManager(t, fe)
		m.healthPollInterval = time.Millisecond
		m.guardReadyTimeout = 20 * time.Millisecond
		m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
			return errors.New("still starting")
		}
		_, err := m.EnsureGuard(context.Background(), "tok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "still starting")
		require.Empty(t, m.GuardContainerID)
		removed := fe.requestsFor("container-remove")
		require.Len(t, removed, 2)
		require.True(t, fe.containerView("cid-1").Removed)
	})
}

func TestEnsureGuardResolvedBindIPAndConfigurableNetworking(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	m.lookupHost = func(ctx context.Context, host string) ([]string, error) {
		require.Equal(t, "dind", host)
		return []string{"fd00::1", "172.18.0.9"}, nil
	}
	m.EgressSubnet = "172.30.0.0/24"
	m.GuardStaticIP = "172.30.0.2"
	m.GuardAdminPort = 28080
	var gotURL string
	m.HealthCheck = func(ctx context.Context, adminURL, adminToken string) error {
		gotURL = adminURL
		return nil
	}

	endpoint, err := m.EnsureGuard(context.Background(), "tok")
	require.NoError(t, err)
	require.Equal(t, "http://dind:28080", endpoint.AdminURL)
	require.Equal(t, endpoint.AdminURL, gotURL)

	netBody := decodeBodyMap(t, fe.requestsFor("network-create")[0].Body)
	configs := netBody["IPAM"].(map[string]any)["Config"].([]any)
	require.Equal(t, "172.30.0.0/24", configs[0].(map[string]any)["Subnet"])

	createBody := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	env := envMap(t, createBody["Env"])
	require.Equal(t, "172.30.0.2:18080", env["PWNIX_GUARD_ADMIN_ADDR"])
	require.Equal(t, ":8080", env["PWNIX_GUARD_PROXY_ADDR"])
	hc := hostConfigOf(t, createBody)
	entries := hc["PortBindings"].(map[string]any)["18080/tcp"].([]any)
	require.Len(t, entries, 1)
	entry := entries[0].(map[string]any)
	require.Equal(t, "172.18.0.9", entry["HostIp"])
	require.Equal(t, "28080", entry["HostPort"])
	endpointIPAM := createBody["NetworkingConfig"].(map[string]any)["EndpointsConfig"].(map[string]any)["rt-egress"].(map[string]any)["IPAMConfig"].(map[string]any)
	require.Equal(t, "172.30.0.2", endpointIPAM["IPv4Address"])
}

func TestEnsureEngagementNetwork(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	m.GuardContainerID = "guard-cid-1"
	engagementID := "12345678-1234-5678-9abc-def012345678"
	secret := "proxy-secret"

	info, err := m.EnsureEngagementNetwork(context.Background(), engagementID, secret)
	require.NoError(t, err)
	require.Equal(t, "rt-eng-12345678-123", info.Name)
	require.Equal(t, "http://"+engagementID+":"+secret+"@rtguard:8080", info.ProxyURL)

	fe.requireBefore(t, "network-inspect", "network-create")
	fe.requireBefore(t, "network-create", "network-connect")

	inspectReqs := fe.requestsFor("network-inspect")
	require.Len(t, inspectReqs, 1)
	require.Equal(t, http.MethodGet, inspectReqs[0].Method)
	require.Equal(t, "/networks/rt-eng-12345678-123", inspectReqs[0].Path)

	createReqs := fe.requestsFor("network-create")
	require.Len(t, createReqs, 1)
	require.Equal(t, "/networks/create", createReqs[0].Path)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, "rt-eng-12345678-123", body["Name"])
	require.Equal(t, "bridge", body["Driver"])
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{"rt.engagement": engagementID}, body["Labels"])
	_, hasIPAM := body["IPAM"]
	require.False(t, hasIPAM)

	connectReqs := fe.requestsFor("network-connect")
	require.Len(t, connectReqs, 1)
	connectBody := decodeBodyMap(t, connectReqs[0].Body)
	require.Equal(t, "guard-cid-1", connectBody["Container"])
	ep := connectBody["EndpointConfig"].(map[string]any)
	require.Equal(t, []any{"rtguard"}, ep["Aliases"])
	connected := fe.networkConnected(info.Name)
	require.Len(t, connected, 1)
	require.Equal(t, "guard-cid-1", connected[0].Container)
	require.Equal(t, []string{"rtguard"}, connected[0].Aliases)

	// A second call reuses the network; the already-connected alias is tolerated.
	info2, err := m.EnsureEngagementNetwork(context.Background(), engagementID, secret)
	require.NoError(t, err)
	require.Equal(t, info, info2)
	require.Len(t, fe.requestsFor("network-inspect"), 2)
	require.Len(t, fe.requestsFor("network-create"), 1)
	require.Len(t, fe.requestsFor("network-connect"), 2)
	require.Len(t, fe.networkConnected(info.Name), 1)
}

func TestEnsureEngagementNetworkErrors(t *testing.T) {
	t.Run("guard container missing", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.EnsureEngagementNetwork(context.Background(), "eng-123", "sec")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrNoGuardContainer)
		require.Empty(t, fe.requestsFor("network-inspect"))
		require.Empty(t, fe.requestsFor("container-create"))
	})

	t.Run("empty proxy secret", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		m.GuardContainerID = "guard-cid-1"
		for _, secret := range []string{"", "   "} {
			_, err := m.EnsureEngagementNetwork(context.Background(), "eng-123", secret)
			require.Error(t, err)
			require.Contains(t, err.Error(), "proxy secret")
		}
		require.Empty(t, fe.opSnapshot())
	})

	t.Run("empty engagement id", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		m.GuardContainerID = "guard-cid-1"
		_, err := m.EnsureEngagementNetwork(context.Background(), "   ", "sec")
		require.Error(t, err)
		require.Empty(t, fe.requestsFor("network-inspect"))
	})

	t.Run("network inspect error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("network-inspect", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		m.GuardContainerID = "guard-cid-1"
		_, err := m.EnsureEngagementNetwork(context.Background(), "eng-123", "sec")
		require.Error(t, err)
		require.Contains(t, err.Error(), "inspect engagement network")
	})

	t.Run("network create error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("network-create", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		m.GuardContainerID = "guard-cid-1"
		_, err := m.EnsureEngagementNetwork(context.Background(), "eng-123", "sec")
		require.Error(t, err)
		require.Contains(t, err.Error(), "create engagement network")
		require.Empty(t, fe.requestsFor("network-connect"))
	})

	t.Run("connect error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.failWithBody("network-connect", http.StatusInternalServerError, `{"message":"connect exploded"}`)
		m := NewManager(fe.client(t), t.TempDir())
		m.GuardContainerID = "guard-cid-1"
		_, err := m.EnsureEngagementNetwork(context.Background(), "eng-123", "sec")
		require.Error(t, err)
		require.Contains(t, err.Error(), "connect")
	})
}

func TestEnsureResearchNetworkIsolated(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	m.GuardContainerID = "guard-cid-1"
	engagementID := "12345678-1234-5678-9abc-def012345678"
	secret := "research-secret"

	info, err := m.EnsureResearchNetwork(context.Background(), engagementID, secret)
	require.NoError(t, err)
	require.Equal(t, "pwnix-12345678-123", info.Name)
	require.Equal(t, "http://research_"+engagementID+":"+secret+"@rtguard:8080", info.ProxyURL)

	createReqs := fe.requestsFor("network-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, "pwnix-12345678-123", body["Name"])
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{"rt.research": engagementID}, body["Labels"])

	connected := fe.networkConnected(info.Name)
	require.Len(t, connected, 1)
	require.Equal(t, "guard-cid-1", connected[0].Container)
	require.Equal(t, []string{"rtguard"}, connected[0].Aliases)

	// Reuse is idempotent and empty secrets/missing guard fail closed.
	info2, err := m.EnsureResearchNetwork(context.Background(), engagementID, secret)
	require.NoError(t, err)
	require.Equal(t, info, info2)
	require.Len(t, fe.requestsFor("network-create"), 1)

	_, err = m.EnsureResearchNetwork(context.Background(), engagementID, "  ")
	require.Error(t, err)
	require.Contains(t, err.Error(), "research proxy secret")

	m2 := NewManager(fe.client(t), t.TempDir())
	_, err = m2.EnsureResearchNetwork(context.Background(), engagementID, secret)
	require.ErrorIs(t, err, ErrNoGuardContainer)
}

func TestEnsureOfflineNetworkHasNoGuardOrEgress(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	engagementID := "12345678-1234-5678-9abc-def012345678"

	info, err := m.EnsureOfflineNetwork(context.Background(), engagementID)
	require.NoError(t, err)
	require.Equal(t, "rt-offline-12345678-123", info.Name)
	require.Empty(t, info.ProxyURL)

	createReqs := fe.requestsFor("network-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{"rt.offline": engagementID}, body["Labels"])
	require.Empty(t, fe.requestsFor("network-connect"), "offline network must not attach rtguard")

	info2, err := m.EnsureOfflineNetwork(context.Background(), engagementID)
	require.NoError(t, err)
	require.Equal(t, info, info2)
	require.Len(t, fe.requestsFor("network-create"), 1)
}

func TestRunToolOfflineHasNoProxyEnv(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.Offline = true
	spec.ProxyURL = ""
	spec.NetworkName = "rt-offline-12345678-123"
	spec.Env = map[string]string{
		"FOO":         "bar",
		"HTTP_PROXY":  "http://evil:8080",
		"https_proxy": "http://evil:443",
	}
	_, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	body := decodeBodyMap(t, fe.requestsFor("container-create")[0].Body)
	env := envMap(t, body["Env"])
	require.Equal(t, map[string]string{"FOO": "bar"}, env)
	hc := hostConfigOf(t, body)
	require.Equal(t, "rt-offline-12345678-123", hc["NetworkMode"])
}

func TestEngagementNetworkNameSanitization(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		want    string
		wantErr bool
	}{
		{name: "uuid", id: "12345678-1234-5678-9abc-def012345678", want: "rt-eng-12345678-123"},
		{name: "short", id: "eng1", want: "rt-eng-eng1"},
		{name: "odd chars replaced", id: "abc/def:ghi jkl", want: "rt-eng-abc-def-ghi-"},
		{name: "long truncated", id: "0123456789abcdef-extra", want: "rt-eng-0123456789ab"},
		{name: "empty", id: "", wantErr: true},
		{name: "spaces only", id: "   ", wantErr: true},
		{name: "punctuation only", id: "!!!", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engagementNetworkName(tc.id)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRunToolHappyPath(t *testing.T) {
	fe := newFakeEngine(t)
	var logs bytes.Buffer
	logs.Write(fakeLogFrame(1, "stdout-line\n"))
	logs.Write(fakeLogFrame(2, "stderr-line\n"))
	fe.setLogsBody(logs.Bytes())

	m := NewManager(fe.client(t), t.TempDir())
	proxyURL := "http://eng-1:secret@rtguard:8080"
	spec := ToolRunSpec{
		EngagementID:  "eng-1",
		RunID:         "run-1",
		ContainerName: "rt-tool-demo",
		Image:         "pwnix-sandbox-web:local",
		NetworkName:   "rt-eng-12345678-123",
		ProxyURL:      proxyURL,
		Cmd:           []string{"/usr/local/bin/pwnix-fetch", "-X", "GET", "-url", "http://example.com"},
		Env: map[string]string{
			"FOO":         "bar",
			"HTTP_PROXY":  "http://evil:8080",
			"https_proxy": "http://evil:443",
			"NO_PROXY":    "example.com,localhost",
			"no_proxy":    "example.com",
		},
		Timeout: 5 * time.Second,
		Files:   map[string][]byte{"/work/poc": []byte("print('hi')\n")},
	}

	result, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, "cid-1", result.ContainerID)
	require.Equal(t, 0, result.ExitCode)
	require.Equal(t, "stdout-line\n", string(result.Stdout))
	require.Equal(t, "stderr-line\n", string(result.Stderr))
	require.False(t, result.Truncated)
	require.GreaterOrEqual(t, result.Duration, time.Duration(0))

	view := fe.containerView("cid-1")
	require.Equal(t, "rt-tool-demo", view.Name)
	require.True(t, view.Started)
	require.True(t, view.Removed)
	require.False(t, view.Killed)
	require.Len(t, view.ArchiveCalls, 1)
	require.Equal(t, "/work", view.ArchiveCalls[0].Path)
	entries := readTarEntries(t, view.ArchiveCalls[0].Tar)
	require.Len(t, entries, 1)
	require.Equal(t, "poc", entries[0].Name)
	require.Equal(t, []byte("print('hi')\n"), entries[0].Data)
	require.Equal(t, int64(0o755), entries[0].Mode)

	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	req := createReqs[0]
	require.Equal(t, http.MethodPost, req.Method)
	require.Equal(t, "/containers/create", req.Path)
	require.Equal(t, "rt-tool-demo", req.Query.Get("name"))
	require.Equal(t, "application/json", req.ContentType)
	body := decodeBodyMap(t, req.Body)
	require.Equal(t, "pwnix-sandbox-web:local", body["Image"])
	require.Equal(t, []any{"/usr/local/bin/pwnix-fetch", "-X", "GET", "-url", "http://example.com"}, body["Cmd"])
	require.Equal(t, "65532:65532", body["User"])
	_, hasExposed := body["ExposedPorts"]
	require.False(t, hasExposed)
	require.Equal(t, map[string]string{
		"FOO":         "bar",
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"ALL_PROXY":   proxyURL,
		"http_proxy":  proxyURL,
		"https_proxy": proxyURL,
		"all_proxy":   proxyURL,
	}, envMap(t, body["Env"]))

	hc := hostConfigOf(t, body)
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, map[string]any{"/tmp": "rw,noexec,nosuid,size=64m"}, hc["Tmpfs"])
	mounts, ok := hc["Mounts"].([]any)
	require.True(t, ok)
	require.Equal(t, []any{map[string]any{"Type": "volume", "Target": "/work"}}, mounts)
	logConfig, ok := hc["LogConfig"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "json-file", logConfig["Type"])
	require.Equal(t, map[string]any{"max-size": "10m", "max-file": "1"}, logConfig["Config"])
	require.Equal(t, float64(536870912), hc["Memory"])
	require.Equal(t, float64(256), hc["PidsLimit"])
	require.Equal(t, float64(500000000), hc["NanoCpus"])
	require.Equal(t, "rt-eng-12345678-123", hc["NetworkMode"])
	require.Equal(t, false, hc["AutoRemove"])
	_, hasBinds := hc["Binds"]
	require.False(t, hasBinds)
	_, hasPortBindings := hc["PortBindings"]
	require.False(t, hasPortBindings)

	archiveReqs := fe.requestsFor("container-archive")
	require.Len(t, archiveReqs, 1)
	require.Equal(t, http.MethodPut, archiveReqs[0].Method)
	require.Equal(t, "/containers/cid-1/archive", archiveReqs[0].Path)
	require.Equal(t, "/work", archiveReqs[0].Query.Get("path"))
	require.Equal(t, "application/x-tar", archiveReqs[0].ContentType)

	fe.requireBefore(t, "container-create", "container-archive")
	fe.requireBefore(t, "container-archive", "container-start")
	fe.requireBefore(t, "container-start", "container-wait")
	fe.requireBefore(t, "container-wait", "container-logs")
	fe.requireBefore(t, "container-logs", "container-remove")

	removeReqs := fe.requestsFor("container-remove")
	require.Len(t, removeReqs, 1)
	require.Equal(t, http.MethodDelete, removeReqs[0].Method)
	require.Equal(t, "/containers/cid-1", removeReqs[0].Path)
	require.Equal(t, "1", removeReqs[0].Query.Get("force"))
	require.Equal(t, "1", removeReqs[0].Query.Get("v"))
	require.True(t, fe.containerView("cid-1").VolumesRemoved)
	require.Equal(t, "container-remove", fe.lastOp(t))
}

func TestRunToolNonZeroExitCode(t *testing.T) {
	fe := newFakeEngine(t)
	fe.setExitCode(2)
	fe.setLogsBody(fakeLogFrame(1, "failure output\n"))
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.ContainerName = "rt-tool-exit"

	result, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, "cid-1", result.ContainerID)
	require.Equal(t, 2, result.ExitCode)
	require.Equal(t, "failure output\n", string(result.Stdout))
	require.Nil(t, result.Stderr)
	view := fe.containerView("cid-1")
	require.True(t, view.Started)
	require.True(t, view.Removed)
	require.False(t, view.Killed)
}

func TestRunToolGeneratedContainerName(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.ContainerName = ""
	spec.Cmd = []string{"/bin/true"}

	res1, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	res2, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)

	name1 := fe.containerView(res1.ContainerID).Name
	name2 := fe.containerView(res2.ContainerID).Name
	require.True(t, strings.HasPrefix(name1, "rt-tool-"))
	require.True(t, strings.HasPrefix(name2, "rt-tool-"))
	require.Len(t, strings.TrimPrefix(name1, "rt-tool-"), 16)
	require.NotEqual(t, name1, name2)
}

func TestRunToolMultipleFilesArchive(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	spec := validToolSpec()
	spec.Files = map[string][]byte{
		"/work/extra.bin": {0, 1, 2, 3},
		"/work/poc":       []byte("poc-script"),
	}

	result, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	view := fe.containerView(result.ContainerID)
	require.Len(t, view.ArchiveCalls, 2)

	// Files are archived in sorted path order: /work/extra.bin before /work/poc.
	require.Equal(t, "/work", view.ArchiveCalls[0].Path)
	first := readTarEntries(t, view.ArchiveCalls[0].Tar)
	require.Len(t, first, 1)
	require.Equal(t, "extra.bin", first[0].Name)
	require.Equal(t, []byte{0, 1, 2, 3}, first[0].Data)

	require.Equal(t, "/work", view.ArchiveCalls[1].Path)
	second := readTarEntries(t, view.ArchiveCalls[1].Tar)
	require.Len(t, second, 1)
	require.Equal(t, "poc", second[0].Name)
	require.Equal(t, []byte("poc-script"), second[0].Data)

	archiveIndexes := fe.opIndexes("container-archive")
	require.Len(t, archiveIndexes, 2)
	createIndex := fe.firstOpIndex(t, "container-create")
	startIndex := fe.firstOpIndex(t, "container-start")
	require.Less(t, createIndex, archiveIndexes[0])
	require.Less(t, archiveIndexes[0], archiveIndexes[1])
	require.Less(t, archiveIndexes[1], startIndex)
}

func TestRunToolSpecValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ToolRunSpec)
	}{
		{name: "missing image", mutate: func(s *ToolRunSpec) { s.Image = "" }},
		{name: "missing network", mutate: func(s *ToolRunSpec) { s.NetworkName = "  " }},
		{name: "missing proxy url", mutate: func(s *ToolRunSpec) { s.ProxyURL = " " }},
		{name: "offline with proxy url", mutate: func(s *ToolRunSpec) { s.Offline = true }},
		{name: "empty cmd", mutate: func(s *ToolRunSpec) { s.Cmd = nil }},
		{name: "blank cmd", mutate: func(s *ToolRunSpec) { s.Cmd = []string{"  "} }},
		{name: "relative file path", mutate: func(s *ToolRunSpec) { s.Files = map[string][]byte{"work/poc": []byte("x")} }},
		{name: "traversal file path", mutate: func(s *ToolRunSpec) { s.Files = map[string][]byte{"/work/../etc/passwd": []byte("x")} }},
		{name: "root file path", mutate: func(s *ToolRunSpec) { s.Files = map[string][]byte{"/": []byte("x")} }},
		{name: "trailing slash path", mutate: func(s *ToolRunSpec) { s.Files = map[string][]byte{"/work/": []byte("x")} }},
		{name: "work root path", mutate: func(s *ToolRunSpec) { s.Files = map[string][]byte{"/work": []byte("x")} }},
		{name: "outside work path", mutate: func(s *ToolRunSpec) { s.Files = map[string][]byte{"/etc/passwd": []byte("x")} }},
		{name: "tmp path", mutate: func(s *ToolRunSpec) { s.Files = map[string][]byte{"/tmp/extra.bin": []byte("x")} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fe := newFakeEngine(t)
			m := NewManager(fe.client(t), t.TempDir())
			spec := validToolSpec()
			tc.mutate(&spec)
			_, err := m.RunTool(context.Background(), spec)
			require.Error(t, err)
			require.Empty(t, fe.opSnapshot())
		})
	}
}

func TestRunToolTruncatesOutput(t *testing.T) {
	t.Run("explicit MaxOutputBytes caps stdout and stderr", func(t *testing.T) {
		fe := newFakeEngine(t)
		var logs bytes.Buffer
		logs.Write(fakeLogFrame(1, "stdout-ten"))
		logs.Write(fakeLogFrame(2, "stderr-ten"))
		logs.Write(fakeLogFrame(1, "tail"))
		fe.setLogsBody(logs.Bytes())

		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.MaxOutputBytes = 14
		result, err := m.RunTool(context.Background(), spec)
		require.NoError(t, err)
		require.True(t, result.Truncated)
		require.Equal(t, "stdout-ten", string(result.Stdout))
		require.Equal(t, "stde", string(result.Stderr))
		require.LessOrEqual(t, len(result.Stdout)+len(result.Stderr), 14)
	})

	t.Run("default MaxOutputBytes is 262144", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setLogsBody(fakeLogFrame(1, strings.Repeat("a", 300000)))

		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		result, err := m.RunTool(context.Background(), spec)
		require.NoError(t, err)
		require.True(t, result.Truncated)
		require.Len(t, result.Stdout, 262144)
		require.Len(t, result.Stdout, defaultMaxOutputBytes)
	})
}

func TestRunToolUsesInjectedClock(t *testing.T) {
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var calls atomic.Int32
	m.Now = func() time.Time {
		n := calls.Add(1)
		return base.Add(time.Duration(n) * time.Millisecond)
	}
	spec := validToolSpec()
	result, err := m.RunTool(context.Background(), spec)
	require.NoError(t, err)
	require.Equal(t, time.Millisecond, result.Duration)
}

func TestRunToolTimeoutKillsAndRemoves(t *testing.T) {
	t.Run("timeout kills then removes", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setWaitBlock(true)
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.ContainerName = "rt-tool-timeout"
		spec.Timeout = 40 * time.Millisecond

		start := time.Now()
		result, err := m.RunTool(context.Background(), spec)
		elapsed := time.Since(start)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrToolTimeout)
		require.Less(t, elapsed, 2*time.Second)
		require.Equal(t, "cid-1", result.ContainerID)

		view := fe.containerView("cid-1")
		require.True(t, view.Started)
		require.True(t, view.Killed)
		require.True(t, view.Removed)

		fe.requireBefore(t, "container-start", "container-wait")
		fe.requireBefore(t, "container-wait", "container-kill")
		fe.requireBefore(t, "container-kill", "container-remove")

		killReqs := fe.requestsFor("container-kill")
		require.Len(t, killReqs, 1)
		require.Equal(t, http.MethodPost, killReqs[0].Method)
		require.Equal(t, "/containers/cid-1/kill", killReqs[0].Path)
		removeReqs := fe.requestsFor("container-remove")
		require.Len(t, removeReqs, 1)
		require.Equal(t, "1", removeReqs[0].Query.Get("force"))
		require.Equal(t, "1", removeReqs[0].Query.Get("v"))
		require.True(t, view.VolumesRemoved)
		require.Equal(t, "container-remove", fe.lastOp(t))
	})

	t.Run("kill failure still removes", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setWaitBlock(true)
		fe.fail("container-kill", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.Timeout = 30 * time.Millisecond

		_, err := m.RunTool(context.Background(), spec)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrToolTimeout)
		require.Contains(t, err.Error(), "kill")
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
		require.False(t, view.Killed)
		require.Len(t, fe.requestsFor("container-remove"), 1)
		require.Equal(t, "container-remove", fe.lastOp(t))
	})
}

func TestRunToolContextCancellation(t *testing.T) {
	fe := newFakeEngine(t)
	fe.setWaitBlock(true)
	m := NewManager(fe.client(t), t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	spec := validToolSpec()
	spec.ContainerName = "rt-tool-cancel"
	spec.Timeout = 5 * time.Second

	type outcome struct {
		res ToolRunResult
		err error
	}
	outCh := make(chan outcome, 1)
	go func() {
		res, err := m.RunTool(ctx, spec)
		outCh <- outcome{res: res, err: err}
	}()

	select {
	case <-fe.waitSignal:
	case <-time.After(2 * time.Second):
		t.Fatal("container wait never started")
	}
	cancel()

	var out outcome
	select {
	case out = <-outCh:
	case <-time.After(2 * time.Second):
		t.Fatal("RunTool did not return after context cancellation")
	}
	require.Error(t, out.err)
	require.ErrorIs(t, out.err, context.Canceled)
	require.NotErrorIs(t, out.err, ErrToolTimeout)
	require.Equal(t, "cid-1", out.res.ContainerID)

	view := fe.containerView("cid-1")
	require.True(t, view.Killed)
	require.True(t, view.Removed)
	fe.requireBefore(t, "container-kill", "container-remove")
	require.Equal(t, "container-remove", fe.lastOp(t))
}

func TestRunToolErrorPaths(t *testing.T) {
	t.Run("create error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-create", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.RunTool(context.Background(), validToolSpec())
		require.Error(t, err)
		require.Contains(t, err.Error(), "create tool container")
		require.Empty(t, fe.requestsFor("container-remove"))
		require.Empty(t, fe.requestsFor("container-start"))
	})

	t.Run("archive error cleans up", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-archive", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.Files = map[string][]byte{"/work/poc": []byte("x")}
		_, err := m.RunTool(context.Background(), spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "upload file")
		require.Empty(t, fe.requestsFor("container-start"))
		require.Empty(t, fe.requestsFor("container-wait"))
		require.Len(t, fe.requestsFor("container-remove"), 1)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
		require.False(t, view.Started)
	})

	t.Run("start error cleans up", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-start", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.RunTool(context.Background(), validToolSpec())
		require.Error(t, err)
		require.Contains(t, err.Error(), "start tool container")
		require.Empty(t, fe.requestsFor("container-wait"))
		require.Len(t, fe.requestsFor("container-remove"), 1)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
		require.False(t, view.Started)
	})

	t.Run("wait error cleans up", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-wait", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.RunTool(context.Background(), validToolSpec())
		require.Error(t, err)
		require.Contains(t, err.Error(), "wait for tool container")
		require.Empty(t, fe.requestsFor("container-logs"))
		require.Len(t, fe.requestsFor("container-remove"), 1)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
	})

	t.Run("logs error cleans up", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-logs", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.RunTool(context.Background(), validToolSpec())
		require.Error(t, err)
		require.Contains(t, err.Error(), "read logs")
		require.Len(t, fe.requestsFor("container-remove"), 1)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
	})

	t.Run("remove error on success returns result and error", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-remove", http.StatusInternalServerError)
		fe.setLogsBody(fakeLogFrame(1, "output\n"))
		m := NewManager(fe.client(t), t.TempDir())
		result, err := m.RunTool(context.Background(), validToolSpec())
		require.Error(t, err)
		require.Contains(t, err.Error(), "remove tool container")
		require.Equal(t, "cid-1", result.ContainerID)
		require.Equal(t, 0, result.ExitCode)
		require.Equal(t, "output\n", string(result.Stdout))
		removeReqs := fe.requestsFor("container-remove")
		require.Len(t, removeReqs, 1)
		require.Equal(t, "1", removeReqs[0].Query.Get("force"))
		require.Equal(t, "1", removeReqs[0].Query.Get("v"))
		view := fe.containerView("cid-1")
		require.False(t, view.Removed)
	})

	t.Run("failure and remove error are joined", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-start", http.StatusInternalServerError)
		fe.fail("container-remove", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		_, err := m.RunTool(context.Background(), validToolSpec())
		require.Error(t, err)
		require.Contains(t, err.Error(), "start tool container")
		require.Contains(t, err.Error(), "remove tool container")
		require.Len(t, fe.requestsFor("container-remove"), 1)
	})
}

// TestEnsureImagesRebuildsStaleSandboxImage reproduces the live defect where
// every exploit-corridor wrapper (http_request → pwnix-request, jwt_tamper →
// pwnix-jwt, race_send → pwnix-race) failed with
//   runc create: exec "/usr/local/bin/pwnix-request": no such file or directory
// because EnsureImages treated an already-present sandbox image as usable even
// though it had been built before those wrappers were added to the Dockerfile.
// The image must carry a digest label over the assets baked into it; a missing
// or mismatching label forces a rebuild.
func TestEnsureImagesRebuildsStaleSandboxImage(t *testing.T) {
	fe := newFakeEngine(t)
	dir := t.TempDir()
	writeAsset(t, dir, "pwnixguard", []byte("guard-binary-content"))
	writeAsset(t, dir, "pwnix-fetch", []byte("fetch-binary-content"))
	writeAsset(t, dir, "pwnix-argv-runner", []byte("argv-runner-binary-content"))
	writeAsset(t, dir, "pwnix-request", []byte("request-binary-content"))
	writeAsset(t, dir, "pwnix-jwt", []byte("jwt-binary-content"))
	writeAsset(t, dir, "pwnix-race", []byte("race-binary-content"))

	// Guard + sandbox images both exist, but the sandbox image predates the
	// wrapper binaries: it has no assets digest label.
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")

	m := NewManager(fe.client(t), dir)
	require.NoError(t, m.EnsureImages(context.Background()))

	builds := fe.buildCalls()
	require.Len(t, builds, 1, "stale sandbox image must be rebuilt")
	require.Equal(t, "pwnix-sandbox-web:local", builds[0].Tag)

	entries := tarEntriesMap(t, builds[0].Tar)
	require.Contains(t, string(entries["Dockerfile"].Data), sandboxAssetsLabel,
		"sandbox Dockerfile must stamp the assets digest label")

	// A second call is a no-op: the fake engine records the LABEL the build
	// produced, so the digest now matches.
	require.NoError(t, m.EnsureImages(context.Background()))
	require.Len(t, fe.buildCalls(), 1, "an up-to-date sandbox image must not be rebuilt")

	// Changing a baked asset invalidates the label and forces another rebuild.
	writeAsset(t, dir, "pwnix-request", []byte("request-binary-content-v2"))
	require.NoError(t, m.EnsureImages(context.Background()))
	require.Len(t, fe.buildCalls(), 2, "changed wrappers must rebuild the sandbox image")
}

// dockerfileLabels parses `LABEL key="value"` lines out of the Dockerfile in a
// build context tar, the way real Docker records them on the built image.
func dockerfileLabels(t *testing.T, contextTar []byte) map[string]string {
	t.Helper()
	entries := tarEntriesMap(t, contextTar)
	df, ok := entries["Dockerfile"]
	if !ok {
		return nil
	}
	labels := map[string]string{}
	for _, line := range strings.Split(string(df.Data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "LABEL ") {
			continue
		}
		for _, pair := range strings.Fields(strings.TrimPrefix(line, "LABEL ")) {
			key, value, found := strings.Cut(pair, "=")
			if !found {
				continue
			}
			labels[key] = strings.Trim(value, `"`)
		}
	}
	return labels
}

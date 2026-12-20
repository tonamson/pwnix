package dind

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type recordedRequest struct {
	Method        string
	Path          string
	EscapedPath   string
	RawQuery      string
	Query         url.Values
	Header        http.Header
	Body          []byte
	ContentLength int64
	ContentType   string
}

type recorder struct {
	mu   sync.Mutex
	reqs []recordedRequest
}

func (r *recorder) middle(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rec := recordedRequest{
			Method:        req.Method,
			Path:          req.URL.Path,
			EscapedPath:   req.URL.EscapedPath(),
			RawQuery:      req.URL.RawQuery,
			Query:         req.URL.Query(),
			Header:        req.Header.Clone(),
			Body:          body,
			ContentLength: req.ContentLength,
			ContentType:   req.Header.Get("Content-Type"),
		}
		r.mu.Lock()
		r.reqs = append(r.reqs, rec)
		r.mu.Unlock()
		req.Body = io.NopCloser(bytes.NewReader(body))
		next(w, req)
	}
}

func (r *recorder) all() []recordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordedRequest, len(r.reqs))
	copy(out, r.reqs)
	return out
}

func (r *recorder) single(t *testing.T) recordedRequest {
	t.Helper()
	reqs := r.all()
	require.Len(t, reqs, 1)
	return reqs[0]
}

func setupClient(t *testing.T, handler http.HandlerFunc) (*Client, *recorder) {
	t.Helper()
	rec := &recorder{}
	srv := httptest.NewServer(rec.middle(handler))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, srv.Client())
	require.NoError(t, err)
	return c, rec
}

func jsonResponse(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func TestNewValidationAndDefaults(t *testing.T) {
	c, err := New("http://127.0.0.1:2375/", nil)
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:2375", c.baseURL)
	require.NotNil(t, c.hc)

	custom := &http.Client{}
	c, err = New("https://dind.example:2376", custom)
	require.NoError(t, err)
	require.Same(t, custom, c.hc)

	c, err = New("tcp://dind:2375", nil)
	require.NoError(t, err)
	require.Equal(t, "http://dind:2375", c.baseURL)

	c, err = New("tcp://dind", nil)
	require.NoError(t, err)
	require.Equal(t, "http://dind:2375", c.baseURL)

	c, err = New("tcp://[::1]", nil)
	require.NoError(t, err)
	require.Equal(t, "http://[::1]:2375", c.baseURL)

	for _, bad := range []string{
		"",
		"   ",
		"unix:///var/run/docker.sock",
		"npipe:////./pipe/docker_engine",
		"ftp://dind:2375",
		"http://",
		"://",
		"tcp://",
		"tcp://host:2375/prefix",
	} {
		_, err := New(bad, nil)
		require.Error(t, err, "base URL %q must be rejected", bad)
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Setenv("PWNIX_DOCKER_HOST", "")

	t.Setenv("DOCKER_HOST", "tcp://dind:2375")
	c, err := NewFromEnv()
	require.NoError(t, err)
	require.Equal(t, "http://dind:2375", c.baseURL)

	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:23750")
	c, err = NewFromEnv()
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:23750", c.baseURL)

	t.Setenv("DOCKER_HOST", "tcp://dind")
	c, err = NewFromEnv()
	require.NoError(t, err)
	require.Equal(t, "http://dind:2375", c.baseURL)

	t.Setenv("DOCKER_HOST", "http://127.0.0.1:2375")
	c, err = NewFromEnv()
	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:2375", c.baseURL)

	for _, bad := range []string{
		"unix:///var/run/docker.sock",
		"npipe:////./pipe/docker_engine",
		"invalid://host:2375",
		"tcp://",
		"tcp://host:2375/prefix",
	} {
		t.Setenv("DOCKER_HOST", bad)
		_, err := NewFromEnv()
		require.Error(t, err, "DOCKER_HOST %q must be rejected", bad)
	}

	t.Setenv("DOCKER_HOST", "")
	t.Setenv("PWNIX_DOCKER_HOST", "tcp://rt-dind:2375")
	c, err = NewFromEnv()
	require.NoError(t, err)
	require.Equal(t, "http://rt-dind:2375", c.baseURL)

	t.Setenv("DOCKER_HOST", "")
	t.Setenv("PWNIX_DOCKER_HOST", "")
	c, err = NewFromEnv()
	require.NoError(t, err)
	require.Equal(t, "http://dind:2375", c.baseURL)
}

func TestPing(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "OK")
		})
		require.NoError(t, c.Ping(context.Background()))
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/_ping", req.Path)
	})

	t.Run("error status", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"boom"}`)
		})
		err := c.Ping(context.Background())
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})

	t.Run("context canceled", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := c.Ping(ctx)
		require.Error(t, err)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestImageInspect(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Id":"sha256:abc"}`)
		})
		present, err := c.ImageInspect(context.Background(), "library/alpine:3.22")
		require.NoError(t, err)
		require.True(t, present)
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/images/library/alpine:3.22/json", req.Path)
		require.Contains(t, req.EscapedPath, "library%2Falpine")
	})

	t.Run("not found", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such image: alpine:3.22"}`)
		})
		present, err := c.ImageInspect(context.Background(), "alpine:3.22")
		require.NoError(t, err)
		require.False(t, present)
		req := rec.single(t)
		require.Equal(t, "/images/alpine:3.22/json", req.Path)
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"daemon broke"}`)
		})
		present, err := c.ImageInspect(context.Background(), "alpine:3.22")
		require.False(t, present)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
		require.Contains(t, apiErr.Body, "daemon broke")
	})

	t.Run("empty ref", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
		_, err := c.ImageInspect(context.Background(), " ")
		require.Error(t, err)
	})
}

func TestImageID(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Id":"sha256:deadbeef"}`)
		})
		id, err := c.ImageID(context.Background(), "pwnix-sandbox-web:local")
		require.NoError(t, err)
		require.Equal(t, "sha256:deadbeef", id)
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/images/pwnix-sandbox-web:local/json", req.Path)
	})

	t.Run("not found", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such image"}`)
		})
		id, err := c.ImageID(context.Background(), "missing:local")
		require.Empty(t, id)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"nope"}`)
		})
		_, err := c.ImageID(context.Background(), "missing:local")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
	})

	t.Run("empty id", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Id":""}`)
		})
		_, err := c.ImageID(context.Background(), "img:local")
		require.Error(t, err)
	})
}

func TestImageMetadata(t *testing.T) {
	t.Run("present with labels", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Id":"sha256:deadbeef","Config":{"Labels":{"org.pwnix.rea.tool":"rea-tools","org.pwnix.rea.version":"7.1.0"}}}`)
		})
		meta, err := c.ImageMetadata(context.Background(), "pwnix-tools-rea:local")
		require.NoError(t, err)
		require.Equal(t, "sha256:deadbeef", meta.ID)
		require.Equal(t, "rea-tools", meta.Labels["org.pwnix.rea.tool"])
		require.Equal(t, "7.1.0", meta.Labels["org.pwnix.rea.version"])
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/images/pwnix-tools-rea:local/json", req.Path)
	})

	t.Run("not found", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such image"}`)
		})
		_, err := c.ImageMetadata(context.Background(), "missing:local")
		require.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("missing id", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Config":{"Labels":{}}}`)
		})
		_, err := c.ImageMetadata(context.Background(), "img:local")
		require.Error(t, err)
	})
}

func TestPullImage(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"Pulling from library/alpine","id":"3.22"}`+"\n")
			_, _ = io.WriteString(w, `{"status":"Digest: sha256:abc"}`+"\n")
		})
		require.NoError(t, c.PullImage(context.Background(), "alpine:3.22"))
		req := rec.single(t)
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/images/create", req.Path)
		require.Equal(t, "alpine", req.Query.Get("fromImage"))
		require.Equal(t, "3.22", req.Query.Get("tag"))
	})

	t.Run("registry ref and implicit latest", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
		})
		require.NoError(t, c.PullImage(context.Background(), "localhost:5000/team/alpine"))
		req := rec.single(t)
		require.Equal(t, "localhost:5000/team/alpine", req.Query.Get("fromImage"))
		require.Equal(t, "latest", req.Query.Get("tag"))
	})

	t.Run("stream error detail", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"status":"Pulling"}`+"\n")
			_, _ = io.WriteString(w, `{"errorDetail":{"message":"pull access denied for nope"},"error":"pull access denied for nope"}`+"\n")
		})
		err := c.PullImage(context.Background(), "nope:1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "pull access denied for nope")
	})

	t.Run("stream error field only", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"error":"registry unreachable"}`+"\n")
		})
		err := c.PullImage(context.Background(), "alpine:3.22")
		require.Error(t, err)
		require.Contains(t, err.Error(), "registry unreachable")
	})

	t.Run("non 2xx", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"pull failed hard"}`)
		})
		err := c.PullImage(context.Background(), "alpine:3.22")
		require.Error(t, err)
		require.Contains(t, err.Error(), "pull failed hard")
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})

	t.Run("malformed stream", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"status":`)
		})
		err := c.PullImage(context.Background(), "alpine:3.22")
		require.Error(t, err)
		require.Contains(t, err.Error(), "decode")
	})

	t.Run("empty ref", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
		require.Error(t, c.PullImage(context.Background(), ""))
	})
}

func TestBuildImage(t *testing.T) {
	tarContext := []byte("tar-context-payload")

	t.Run("success", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"stream":"Step 1/2 : FROM alpine:3.22"}`+"\n")
			_, _ = io.WriteString(w, `{"stream":"Successfully built abc123"}`+"\n")
			_, _ = io.WriteString(w, `{"aux":{"ID":"sha256:abc123"}}`+"\n")
		})
		err := c.BuildImage(context.Background(), bytes.NewReader(tarContext), "rtguard:local")
		require.NoError(t, err)
		req := rec.single(t)
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/build", req.Path)
		require.Equal(t, "rtguard:local", req.Query.Get("t"))
		require.Equal(t, "application/x-tar", req.ContentType)
		require.Equal(t, int64(len(tarContext)), req.ContentLength)
		require.Equal(t, tarContext, req.Body)
	})

	t.Run("stream error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"stream":"Step 1/1"}`+"\n")
			_, _ = io.WriteString(w, `{"errorDetail":{"message":"failed to solve: boom"},"error":"failed to solve: boom"}`+"\n")
		})
		err := c.BuildImage(context.Background(), bytes.NewReader(tarContext), "rtguard:local")
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to solve: boom")
	})

	t.Run("non 2xx", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusBadRequest, `{"message":"bad build context"}`)
		})
		err := c.BuildImage(context.Background(), bytes.NewReader(tarContext), "rtguard:local")
		require.Error(t, err)
		require.Contains(t, err.Error(), "bad build context")
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	})

	t.Run("malformed stream", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `not-json`)
		})
		err := c.BuildImage(context.Background(), bytes.NewReader(tarContext), "rtguard:local")
		require.Error(t, err)
		require.Contains(t, err.Error(), "decode")
	})

	t.Run("required arguments", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
		require.Error(t, c.BuildImage(context.Background(), bytes.NewReader(tarContext), " "))
		require.Error(t, c.BuildImage(context.Background(), nil, "rtguard:local"))
	})
}

func TestNetworkInspect(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Name":"rt-egress"}`)
		})
		present, err := c.NetworkInspect(context.Background(), "rt-egress")
		require.NoError(t, err)
		require.True(t, present)
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/networks/rt-egress", req.Path)
	})

	t.Run("not found", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"network not found"}`)
		})
		present, err := c.NetworkInspect(context.Background(), "net one")
		require.NoError(t, err)
		require.False(t, present)
		req := rec.single(t)
		require.Equal(t, "/networks/net one", req.Path)
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"boom"}`)
		})
		_, err := c.NetworkInspect(context.Background(), "rt-egress")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
	})
}

func TestNetworkCreate(t *testing.T) {
	t.Run("full options", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusCreated, `{"Id":"net-123"}`)
		})
		id, err := c.NetworkCreate(context.Background(), "rt-eng-abc", true, "10.10.0.0/24", map[string]string{"rt.engagement": "eng-1"})
		require.NoError(t, err)
		require.Equal(t, "net-123", id)
		req := rec.single(t)
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/networks/create", req.Path)
		require.Equal(t, "application/json", req.ContentType)
		var body map[string]any
		require.NoError(t, json.Unmarshal(req.Body, &body))
		require.Equal(t, "rt-eng-abc", body["Name"])
		require.Equal(t, "bridge", body["Driver"])
		require.Equal(t, true, body["Internal"])
		_, hasCheckDuplicate := body["CheckDuplicate"]
		require.False(t, hasCheckDuplicate)
		require.Equal(t, map[string]any{"rt.engagement": "eng-1"}, body["Labels"])
		ipam, ok := body["IPAM"].(map[string]any)
		require.True(t, ok)
		configs, ok := ipam["Config"].([]any)
		require.True(t, ok)
		require.Len(t, configs, 1)
		subnet := configs[0].(map[string]any)["Subnet"]
		require.Equal(t, "10.10.0.0/24", subnet)
	})

	t.Run("minimal options omit optional fields", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Id":"net-456"}`)
		})
		id, err := c.NetworkCreate(context.Background(), "rt-egress", false, "", nil)
		require.NoError(t, err)
		require.Equal(t, "net-456", id)
		req := rec.single(t)
		var body map[string]any
		require.NoError(t, json.Unmarshal(req.Body, &body))
		require.Equal(t, "rt-egress", body["Name"])
		require.Equal(t, "bridge", body["Driver"])
		require.Equal(t, false, body["Internal"])
		_, hasCheckDuplicate := body["CheckDuplicate"]
		require.False(t, hasCheckDuplicate)
		_, hasIPAM := body["IPAM"]
		require.False(t, hasIPAM)
		_, hasLabels := body["Labels"]
		require.False(t, hasLabels)
	})

	t.Run("error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusConflict, `{"message":"network already exists"}`)
		})
		_, err := c.NetworkCreate(context.Background(), "rt-egress", false, "", nil)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusConflict, apiErr.StatusCode)
		require.Contains(t, apiErr.Body, "already exists")
	})
}

func TestNetworkRemove(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		require.NoError(t, c.NetworkRemove(context.Background(), "rt-eng-abc"))
		req := rec.single(t)
		require.Equal(t, http.MethodDelete, req.Method)
		require.Equal(t, "/networks/rt-eng-abc", req.Path)
	})

	t.Run("error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"boom"}`)
		})
		err := c.NetworkRemove(context.Background(), "rt-egress")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})
}

func TestNetworkConnect(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	require.NoError(t, c.NetworkConnect(context.Background(), "rt-eng-abc", "guard-cid", []string{"rtguard", "extra"}))
	require.NoError(t, c.NetworkConnect(context.Background(), "rt-eng-abc", "guard-cid", nil))

	reqs := rec.all()
	require.Len(t, reqs, 2)
	for _, req := range reqs {
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/networks/rt-eng-abc/connect", req.Path)
		require.Equal(t, "application/json", req.ContentType)
	}
	var body map[string]any
	require.NoError(t, json.Unmarshal(reqs[0].Body, &body))
	require.Equal(t, "guard-cid", body["Container"])
	ep := body["EndpointConfig"].(map[string]any)
	aliases := ep["Aliases"].([]any)
	require.Equal(t, []any{"rtguard", "extra"}, aliases)

	var minimal map[string]any
	require.NoError(t, json.Unmarshal(reqs[1].Body, &minimal))
	require.Equal(t, "guard-cid", minimal["Container"])
	_, hasEndpoint := minimal["EndpointConfig"]
	require.False(t, hasEndpoint)

	t.Run("error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusForbidden, `{"message":"denied"}`)
		})
		err := c.NetworkConnect(context.Background(), "rt-eng-abc", "guard-cid", []string{"rtguard"})
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusForbidden, apiErr.StatusCode)
	})
}

func fullContainerSpec() ContainerSpec {
	pids := int64(128)
	return ContainerSpec{
		Image:          "rtguard:local",
		Cmd:            []string{"serve", "--port", "8080"},
		Env:            []string{"A=1", "B=2"},
		User:           "65532:65532",
		WorkingDir:     "/work",
		Entrypoint:     []string{"/entry"},
		ExposedPorts:   map[string]struct{}{"8080/tcp": {}, "18080/tcp": {}},
		ReadOnlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=16m"},
		Mounts: []Mount{
			{Type: "volume", Target: "/work"},
			{Type: "tmpfs", Target: "/scratch", ReadOnly: true},
		},
		LogConfig: &LogConfig{
			Type:   "json-file",
			Config: map[string]string{"max-size": "10m", "max-file": "1"},
		},
		NetworkStaticIP: "172.29.0.2",
		Memory:          268435456,
		PidsLimit:       &pids,
		NanoCPUs:        250000000,
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{"no-new-privileges"},
		NetworkMode:     "rt-egress",
		PortBindings: map[string][]PortBinding{
			"18080/tcp": {{HostIP: "0.0.0.0", HostPort: "18080"}},
		},
		AutoRemove: false,
	}
}

func TestContainerCreate(t *testing.T) {
	t.Run("full spec maps to docker engine payload", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusCreated, `{"Id":"cid-123","Warnings":[]}`)
		})
		id, err := c.ContainerCreate(context.Background(), "rtguard", fullContainerSpec())
		require.NoError(t, err)
		require.Equal(t, "cid-123", id)
		req := rec.single(t)
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/containers/create", req.Path)
		require.Equal(t, "rtguard", req.Query.Get("name"))
		require.Equal(t, "application/json", req.ContentType)

		var body map[string]any
		require.NoError(t, json.Unmarshal(req.Body, &body))
		require.Equal(t, "rtguard:local", body["Image"])
		require.Equal(t, []any{"serve", "--port", "8080"}, body["Cmd"])
		require.Equal(t, []any{"A=1", "B=2"}, body["Env"])
		require.Equal(t, "65532:65532", body["User"])
		require.Equal(t, "/work", body["WorkingDir"])
		require.Equal(t, []any{"/entry"}, body["Entrypoint"])
		exposed := body["ExposedPorts"].(map[string]any)
		_, ok := exposed["8080/tcp"]
		require.True(t, ok)
		_, ok = exposed["18080/tcp"]
		require.True(t, ok)

		hc, ok := body["HostConfig"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, true, hc["ReadonlyRootfs"])
		_, wrongReadOnly := hc["ReadOnlyRootfs"]
		require.False(t, wrongReadOnly)
		require.Equal(t, map[string]any{"/tmp": "rw,noexec,nosuid,size=16m"}, hc["Tmpfs"])
		require.Equal(t, float64(268435456), hc["Memory"])
		require.Equal(t, float64(128), hc["PidsLimit"])
		require.Equal(t, float64(250000000), hc["NanoCpus"])
		_, wrongNano := hc["NanoCPUs"]
		require.False(t, wrongNano)
		require.Equal(t, []any{"ALL"}, hc["CapDrop"])
		require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
		require.Equal(t, "rt-egress", hc["NetworkMode"])

		mounts, ok := hc["Mounts"].([]any)
		require.True(t, ok)
		require.Len(t, mounts, 2)
		require.Equal(t, map[string]any{"Type": "volume", "Target": "/work"}, mounts[0])
		require.Equal(t, map[string]any{"Type": "tmpfs", "Target": "/scratch", "ReadOnly": true}, mounts[1])
		_, hasSource := mounts[0].(map[string]any)["Source"]
		require.False(t, hasSource)

		logConfig, ok := hc["LogConfig"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "json-file", logConfig["Type"])
		require.Equal(t, map[string]any{"max-size": "10m", "max-file": "1"}, logConfig["Config"])

		networking, ok := body["NetworkingConfig"].(map[string]any)
		require.True(t, ok)
		endpoints, ok := networking["EndpointsConfig"].(map[string]any)
		require.True(t, ok)
		endpoint, ok := endpoints["rt-egress"].(map[string]any)
		require.True(t, ok)
		ipamConfig, ok := endpoint["IPAMConfig"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "172.29.0.2", ipamConfig["IPv4Address"])

		portBindings, ok := hc["PortBindings"].(map[string]any)
		require.True(t, ok)
		entries, ok := portBindings["18080/tcp"].([]any)
		require.True(t, ok)
		require.Len(t, entries, 1)
		entry, ok := entries[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "0.0.0.0", entry["HostIp"])
		require.Equal(t, "18080", entry["HostPort"])

		require.Equal(t, false, hc["AutoRemove"])
		_, hasBinds := hc["Binds"]
		require.False(t, hasBinds)
	})

	t.Run("minimal spec omits empty fields", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusCreated, `{"Id":"cid-min"}`)
		})
		id, err := c.ContainerCreate(context.Background(), "", ContainerSpec{Image: "alpine:3.22"})
		require.NoError(t, err)
		require.Equal(t, "cid-min", id)
		req := rec.single(t)
		require.Empty(t, req.Query.Get("name"))
		require.Equal(t, "", req.Query.Get("name"))
		var body map[string]any
		require.NoError(t, json.Unmarshal(req.Body, &body))
		require.Equal(t, "alpine:3.22", body["Image"])
		hc, ok := body["HostConfig"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, false, hc["ReadonlyRootfs"])
		require.Equal(t, false, hc["AutoRemove"])
		_, hasPids := hc["PidsLimit"]
		require.False(t, hasPids)
		_, hasPorts := hc["PortBindings"]
		require.False(t, hasPorts)
		_, hasBinds := hc["Binds"]
		require.False(t, hasBinds)
		_, hasMounts := hc["Mounts"]
		require.False(t, hasMounts)
		_, hasLogConfig := hc["LogConfig"]
		require.False(t, hasLogConfig)
		_, hasNetworking := body["NetworkingConfig"]
		require.False(t, hasNetworking)
	})

	t.Run("rejects bind mounts and invalid static IP", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusCreated, `{"Id":"cid-never"}`)
		})
		badSpecs := []ContainerSpec{
			{Image: "alpine:3.22", Mounts: []Mount{{Type: "bind", Target: "/work"}}},
			{Image: "alpine:3.22", Mounts: []Mount{{Type: "volume", Target: "work"}}},
			{Image: "alpine:3.22", Mounts: []Mount{{Type: "volume", Target: "/work/../etc"}}},
			{Image: "alpine:3.22", Mounts: []Mount{{Type: "volume", Target: "/"}}},
			{Image: "alpine:3.22", Mounts: []Mount{{Type: "npipe", Target: "/work"}}},
			{Image: "alpine:3.22", NetworkStaticIP: "172.29.0.2"},
			{Image: "alpine:3.22", NetworkMode: "rt-egress", NetworkStaticIP: "not-an-ip"},
		}
		for _, spec := range badSpecs {
			_, err := c.ContainerCreate(context.Background(), "bad", spec)
			require.Error(t, err, "spec %+v must be rejected", spec)
		}
		require.Empty(t, rec.all())
	})

	t.Run("conflict maps to ErrConflict", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusConflict, `{"message":"Conflict. The container name \"/rtguard\" is already in use by container \"abc\""}`)
		})
		_, err := c.ContainerCreate(context.Background(), "rtguard", fullContainerSpec())
		require.Error(t, err)
		require.ErrorIs(t, err, ErrConflict)
		require.Contains(t, err.Error(), "already in use")
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusConflict, apiErr.StatusCode)
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"daemon error"}`)
		})
		_, err := c.ContainerCreate(context.Background(), "rtguard", fullContainerSpec())
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrConflict)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
		require.Contains(t, apiErr.Body, "daemon error")
	})

	t.Run("missing image", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
		_, err := c.ContainerCreate(context.Background(), "name", ContainerSpec{})
		require.Error(t, err)
		require.Empty(t, rec.all())
	})
}

func TestContainerStart(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			})
			require.NoError(t, c.ContainerStart(context.Background(), "cid-1"))
			req := rec.single(t)
			require.Equal(t, http.MethodPost, req.Method)
			require.Equal(t, "/containers/cid-1/start", req.Path)
		})
	}

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"start failed"}`)
		})
		err := c.ContainerStart(context.Background(), "cid-1")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})
}

func TestContainerWait(t *testing.T) {
	t.Run("exit code", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"StatusCode":137}`)
		})
		code, err := c.ContainerWait(context.Background(), "cid-1")
		require.NoError(t, err)
		require.Equal(t, 137, code)
		req := rec.single(t)
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/containers/cid-1/wait", req.Path)
		require.Equal(t, "not-running", req.Query.Get("condition"))
	})

	t.Run("zero exit code", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"StatusCode":0}`)
		})
		code, err := c.ContainerWait(context.Background(), "cid-1")
		require.NoError(t, err)
		require.Equal(t, 0, code)
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"wait failed"}`)
		})
		_, err := c.ContainerWait(context.Background(), "cid-1")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})

	t.Run("context cancellation", func(t *testing.T) {
		started := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
		}))
		t.Cleanup(srv.Close)
		c, err := New(srv.URL, srv.Client())
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			_, err := c.ContainerWait(ctx, "cid-1")
			errCh <- err
		}()
		<-started
		cancel()
		err = <-errCh
		require.Error(t, err)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func logFrame(stream byte, payload string) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = stream
	binary.BigEndian.PutUint32(b[4:8], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}

func TestContainerLogsDemux(t *testing.T) {
	var body bytes.Buffer
	body.Write(logFrame(1, "hello "))
	body.Write(logFrame(2, "warn\n"))
	body.Write(logFrame(1, "world\n"))
	body.Write(logFrame(2, "done\n"))
	body.Write(logFrame(1, "")) // zero-length frame is valid

	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body.Bytes())
	})
	stdout, stderr, err := c.ContainerLogs(context.Background(), "cid-1")
	require.NoError(t, err)
	require.Equal(t, "hello world\n", string(stdout))
	require.Equal(t, "warn\ndone\n", string(stderr))
	req := rec.single(t)
	require.Equal(t, http.MethodGet, req.Method)
	require.Equal(t, "/containers/cid-1/logs", req.Path)
	require.Equal(t, "stdout=1&stderr=1&follow=0", req.RawQuery)
	require.Equal(t, "1", req.Query.Get("stdout"))
	require.Equal(t, "1", req.Query.Get("stderr"))
	require.Equal(t, "0", req.Query.Get("follow"))
}

func TestContainerLogsRawFallback(t *testing.T) {
	t.Run("raw text", func(t *testing.T) {
		raw := []byte("line1\nline2\n")
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(raw)
		})
		stdout, stderr, err := c.ContainerLogs(context.Background(), "cid-1")
		require.NoError(t, err)
		require.Equal(t, raw, stdout)
		require.Nil(t, stderr)
		require.Equal(t, "/containers/cid-1/logs", rec.single(t).Path)
	})

	t.Run("empty response", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		stdout, stderr, err := c.ContainerLogs(context.Background(), "cid-1")
		require.NoError(t, err)
		require.Nil(t, stdout)
		require.Nil(t, stderr)
	})
}

func TestContainerLogsLimited(t *testing.T) {
	t.Run("multiplexed truncates across streams", func(t *testing.T) {
		var body bytes.Buffer
		body.Write(logFrame(1, "abcdefghij"))
		body.Write(logFrame(2, "klmnopqrst"))
		body.Write(logFrame(1, "more"))
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body.Bytes())
		})
		stdout, stderr, truncated, err := c.ContainerLogsLimited(context.Background(), "cid-1", 14)
		require.NoError(t, err)
		require.True(t, truncated)
		require.Equal(t, "abcdefghij", string(stdout))
		require.Equal(t, "klmn", string(stderr))
		require.LessOrEqual(t, int64(len(stdout)+len(stderr)), int64(14))
		require.Equal(t, "/containers/cid-1/logs", rec.single(t).Path)
	})

	t.Run("multiplexed under limit is not truncated", func(t *testing.T) {
		var body bytes.Buffer
		body.Write(logFrame(1, "hello "))
		body.Write(logFrame(2, "warn\n"))
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body.Bytes())
		})
		stdout, stderr, truncated, err := c.ContainerLogsLimited(context.Background(), "cid-1", 1024)
		require.NoError(t, err)
		require.False(t, truncated)
		require.Equal(t, "hello ", string(stdout))
		require.Equal(t, "warn\n", string(stderr))
	})

	t.Run("huge declared frame with short body is bounded", func(t *testing.T) {
		header := make([]byte, 8)
		header[0] = 1
		binary.BigEndian.PutUint32(header[4:8], 1<<30)
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(header)
			_, _ = io.WriteString(w, "abcde")
		})
		stdout, stderr, truncated, err := c.ContainerLogsLimited(context.Background(), "cid-1", 64)
		require.NoError(t, err)
		require.True(t, truncated)
		require.Equal(t, "abcde", string(stdout))
		require.Nil(t, stderr)
	})

	t.Run("payload larger than limit is cut at limit", func(t *testing.T) {
		payload := strings.Repeat("x", 200)
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(logFrame(1, payload))
		})
		stdout, stderr, truncated, err := c.ContainerLogsLimited(context.Background(), "cid-1", 32)
		require.NoError(t, err)
		require.True(t, truncated)
		require.Len(t, stdout, 32)
		require.Nil(t, stderr)
	})

	t.Run("raw payload truncated", func(t *testing.T) {
		raw := []byte("0123456789abcdefghij")
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(raw)
		})
		stdout, stderr, truncated, err := c.ContainerLogsLimited(context.Background(), "cid-1", 10)
		require.NoError(t, err)
		require.True(t, truncated)
		require.Equal(t, "0123456789", string(stdout))
		require.Nil(t, stderr)
	})

	t.Run("raw payload under limit is not truncated", func(t *testing.T) {
		raw := []byte("line1\nline2\n")
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(raw)
		})
		stdout, stderr, truncated, err := c.ContainerLogsLimited(context.Background(), "cid-1", 1024)
		require.NoError(t, err)
		require.False(t, truncated)
		require.Equal(t, raw, stdout)
		require.Nil(t, stderr)
	})

	t.Run("empty response", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		stdout, stderr, truncated, err := c.ContainerLogsLimited(context.Background(), "cid-1", 1024)
		require.NoError(t, err)
		require.False(t, truncated)
		require.Nil(t, stdout)
		require.Nil(t, stderr)
	})

	t.Run("error status", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"log read failed"}`)
		})
		_, _, _, err := c.ContainerLogsLimited(context.Background(), "cid-1", 1024)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})

	t.Run("empty id", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
		_, _, _, err := c.ContainerLogsLimited(context.Background(), "", 1024)
		require.Error(t, err)
		require.Empty(t, rec.all())
	})
}

func TestContainerLogsErrors(t *testing.T) {
	c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusInternalServerError, `{"message":"log read failed"}`)
	})
	_, _, err := c.ContainerLogs(context.Background(), "cid-1")
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
}

func TestContainerKill(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotFound, http.StatusConflict, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			})
			require.NoError(t, c.ContainerKill(context.Background(), "cid-1"))
			req := rec.single(t)
			require.Equal(t, http.MethodPost, req.Method)
			require.Equal(t, "/containers/cid-1/kill", req.Path)
		})
	}

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"kill failed"}`)
		})
		err := c.ContainerKill(context.Background(), "cid-1")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})
}

func TestContainerRemove(t *testing.T) {
	t.Run("force", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		require.NoError(t, c.ContainerRemove(context.Background(), "cid-1", true))
		req := rec.single(t)
		require.Equal(t, http.MethodDelete, req.Method)
		require.Equal(t, "/containers/cid-1", req.Path)
		require.Equal(t, "force=1", req.RawQuery)
		require.Equal(t, "1", req.Query.Get("force"))
	})

	t.Run("no force", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		require.NoError(t, c.ContainerRemove(context.Background(), "cid-1", false))
		req := rec.single(t)
		require.Equal(t, http.MethodDelete, req.Method)
		require.Equal(t, "/containers/cid-1", req.Path)
		require.Empty(t, req.RawQuery)
	})

	t.Run("force with anonymous volumes", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		require.NoError(t, c.ContainerRemoveWithVolumes(context.Background(), "cid-1", true, true))
		req := rec.single(t)
		require.Equal(t, http.MethodDelete, req.Method)
		require.Equal(t, "/containers/cid-1", req.Path)
		require.Equal(t, "force=1&v=1", req.RawQuery)
		require.Equal(t, "1", req.Query.Get("force"))
		require.Equal(t, "1", req.Query.Get("v"))
	})

	t.Run("volumes without force", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		require.NoError(t, c.ContainerRemoveWithVolumes(context.Background(), "cid-1", false, true))
		req := rec.single(t)
		require.Equal(t, http.MethodDelete, req.Method)
		require.Equal(t, "/containers/cid-1", req.Path)
		require.Equal(t, "v=1", req.RawQuery)
	})

	t.Run("not found treated as success", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
		})
		require.NoError(t, c.ContainerRemove(context.Background(), "cid-1", true))
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"remove failed"}`)
		})
		err := c.ContainerRemove(context.Background(), "cid-1", true)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})
}

func TestContainerPutArchive(t *testing.T) {
	tarBytes := []byte("fake-archive-tar-bytes")

	t.Run("success", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		require.NoError(t, c.ContainerPutArchive(context.Background(), "cid-1", "/work", tarBytes))
		req := rec.single(t)
		require.Equal(t, http.MethodPut, req.Method)
		require.Equal(t, "/containers/cid-1/archive", req.Path)
		require.Equal(t, "path=%2Fwork", req.RawQuery)
		require.Equal(t, "/work", req.Query.Get("path"))
		require.Equal(t, "application/x-tar", req.ContentType)
		require.Equal(t, tarBytes, req.Body)
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"archive failed"}`)
		})
		err := c.ContainerPutArchive(context.Background(), "cid-1", "/work", tarBytes)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})

	t.Run("empty path", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
		require.Error(t, c.ContainerPutArchive(context.Background(), "cid-1", "", tarBytes))
		require.Empty(t, rec.all())
	})
}

func TestPutArchiveFilesHeadersAndValidation(t *testing.T) {
	t.Run("exact tar headers and path", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json") {
				jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true}}`)
				return
			}
			w.WriteHeader(http.StatusOK)
		})
		files := []ArchiveFile{
			{Path: "credentials", Data: []byte("[pwnix-cloud]\naws_access_key_id = AKIA1234567890123456\n"), Mode: 0o400, UID: 65532, GID: 65532},
			{Path: "data.json", Data: []byte(`{"ok":true}`), Mode: 0o444, UID: 65532, GID: 65532},
		}
		require.NoError(t, c.PutArchiveFiles(context.Background(), "cid-1", "/run/pwnix-cloud", files))
		var req recordedRequest
		for _, r := range rec.all() {
			if r.Method == http.MethodPut {
				req = r
			}
		}
		require.Equal(t, http.MethodPut, req.Method)
		require.Equal(t, "/containers/cid-1/archive", req.Path)
		require.Equal(t, "/run/pwnix-cloud", req.Query.Get("path"))
		require.Equal(t, "application/x-tar", req.ContentType)

		tr := tar.NewReader(bytes.NewReader(req.Body))
		for _, want := range files {
			hdr, err := tr.Next()
			require.NoError(t, err)
			require.Equal(t, want.Path, hdr.Name)
			require.Equal(t, want.Mode, hdr.Mode)
			require.Equal(t, want.UID, hdr.Uid)
			require.Equal(t, want.GID, hdr.Gid)
			require.Equal(t, byte(tar.TypeReg), hdr.Typeflag)
			require.Empty(t, hdr.Linkname)
			require.Equal(t, int64(len(want.Data)), hdr.Size)
			data, err := io.ReadAll(tr)
			require.NoError(t, err)
			require.Equal(t, want.Data, data)
		}
		_, err := tr.Next()
		require.ErrorIs(t, err, io.EOF)
	})

	cases := map[string]struct {
		containerID string
		dir         string
		files       []ArchiveFile
	}{
		"empty container":  {"", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}}},
		"empty files":      {"cid-1", "/run/pwnix-cloud", nil},
		"relative dir":     {"cid-1", "run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}}},
		"root dir":         {"cid-1", "/", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}}},
		"traversal dir":    {"cid-1", "/run/../etc", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}}},
		"absolute path":    {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "/a", Data: []byte("x"), Mode: 0o400}}},
		"traversal path":   {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "../a", Data: []byte("x"), Mode: 0o400}}},
		"nested traversal": {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a/../b", Data: []byte("x"), Mode: 0o400}}},
		"backslash path":   {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: `a\b`, Data: []byte("x"), Mode: 0o400}}},
		"duplicate path":   {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}, {Path: "a", Data: []byte("y"), Mode: 0o400}}},
		"zero mode":        {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0}}},
		"negative uid":     {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400, UID: -1}}},
		"oversized file":   {"cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: bytes.Repeat([]byte("x"), maxArchiveFileBytes+1), Mode: 0o400}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
			err := c.PutArchiveFiles(context.Background(), tc.containerID, tc.dir, tc.files)
			require.Error(t, err)
			require.Empty(t, rec.all(), "invalid archive input must fail before any Docker request")
		})
	}

	t.Run("server error surfaces", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json") {
				jsonResponse(w, http.StatusOK, `{"State":{"Running":true}}`)
				return
			}
			jsonResponse(w, http.StatusInternalServerError, `{"message":"archive failed"}`)
		})
		err := c.PutArchiveFiles(context.Background(), "cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}})
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})

	t.Run("stopped container rejects upload", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json") {
				jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":false}}`)
				return
			}
			t.Errorf("unexpected request after stopped-container check: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		})
		err := c.PutArchiveFiles(context.Background(), "cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}})
		require.Error(t, err)
		require.Contains(t, err.Error(), "must be running")
		var puts int
		for _, req := range rec.all() {
			if req.Method == http.MethodPut {
				puts++
			}
		}
		require.Zero(t, puts, "secret archive must never be PUT into a stopped container")
	})

	t.Run("inspect failure rejects upload", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
		})
		err := c.PutArchiveFiles(context.Background(), "cid-1", "/run/pwnix-cloud", []ArchiveFile{{Path: "a", Data: []byte("x"), Mode: 0o400}})
		require.Error(t, err)
		require.Len(t, rec.all(), 1, "only the inspect request is made")
	})
}

func TestContainerMethodEmptyIDRejected(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
	require.Error(t, c.ContainerStart(context.Background(), ""))
	_, err := c.ContainerWait(context.Background(), "")
	require.Error(t, err)
	_, _, err = c.ContainerLogs(context.Background(), "")
	require.Error(t, err)
	require.Error(t, c.ContainerKill(context.Background(), ""))
	require.Error(t, c.ContainerRemove(context.Background(), "", true))
	require.Empty(t, rec.all())
}

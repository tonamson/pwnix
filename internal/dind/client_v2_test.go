package dind

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestContainerExecMultiplexedOutput(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
			jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(logFrame(1, "out\n"))
			_, _ = w.Write(logFrame(2, "err\n"))
		case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
			jsonResponse(w, http.StatusOK, `{"ExitCode":7,"Running":false}`)
		default:
			http.NotFound(w, r)
		}
	})

	res, err := c.ContainerExec(context.Background(), "c1", []string{"id"}, []string{"A=B"}, 5*time.Second, 1024)
	require.NoError(t, err)
	require.Equal(t, 7, res.ExitCode)
	require.Equal(t, "out\n", string(res.Stdout))
	require.Equal(t, "err\n", string(res.Stderr))
	require.False(t, res.Truncated)

	reqs := rec.all()
	require.Len(t, reqs, 3)

	require.Equal(t, http.MethodPost, reqs[0].Method)
	require.Equal(t, "/containers/c1/exec", reqs[0].Path)
	require.Equal(t, contentTypeJSON, reqs[0].ContentType)
	var createBody map[string]any
	require.NoError(t, json.Unmarshal(reqs[0].Body, &createBody))
	require.Equal(t, true, createBody["AttachStdout"])
	require.Equal(t, true, createBody["AttachStderr"])
	require.Equal(t, []any{"id"}, createBody["Cmd"])
	require.Equal(t, []any{"A=B"}, createBody["Env"])
	require.Equal(t, false, createBody["Tty"])

	require.Equal(t, http.MethodPost, reqs[1].Method)
	require.Equal(t, "/exec/ex-1/start", reqs[1].Path)
	require.Equal(t, contentTypeJSON, reqs[1].ContentType)
	var startBody map[string]any
	require.NoError(t, json.Unmarshal(reqs[1].Body, &startBody))
	require.Equal(t, false, startBody["Detach"])
	require.Equal(t, false, startBody["Tty"])

	require.Equal(t, http.MethodGet, reqs[2].Method)
	require.Equal(t, "/exec/ex-1/json", reqs[2].Path)
}

func TestContainerExecRawFallbackAndTruncation(t *testing.T) {
	t.Run("non-multiplexed raw output", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				_, _ = io.WriteString(w, "plain-out\n")
			case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
				jsonResponse(w, http.StatusOK, `{"ExitCode":2,"Running":false}`)
			default:
				http.NotFound(w, r)
			}
		})
		res, err := c.ContainerExec(context.Background(), "c1", []string{"sh"}, nil, 5*time.Second, 1024)
		require.NoError(t, err)
		require.Equal(t, 2, res.ExitCode)
		require.Equal(t, "plain-out\n", string(res.Stdout))
		require.Nil(t, res.Stderr)
		require.False(t, res.Truncated)
	})

	t.Run("multiplexed output truncated safely", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				_, _ = w.Write(logFrame(1, "abcdefghij"))
				_, _ = w.Write(logFrame(2, "klmnopqrst"))
				_, _ = w.Write(logFrame(1, "more"))
			case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
				jsonResponse(w, http.StatusOK, `{"ExitCode":3,"Running":false}`)
			default:
				http.NotFound(w, r)
			}
		})
		res, err := c.ContainerExec(context.Background(), "c1", []string{"sh"}, nil, 5*time.Second, 14)
		require.NoError(t, err)
		require.Equal(t, 3, res.ExitCode)
		require.True(t, res.Truncated)
		require.Equal(t, "abcdefghij", string(res.Stdout))
		require.Equal(t, "klmn", string(res.Stderr))
		require.LessOrEqual(t, int64(len(res.Stdout)+len(res.Stderr)), int64(14))
	})

	t.Run("raw output truncated safely", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				_, _ = io.WriteString(w, "0123456789abcdefghij")
			case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
				jsonResponse(w, http.StatusOK, `{"ExitCode":0,"Running":false}`)
			default:
				http.NotFound(w, r)
			}
		})
		res, err := c.ContainerExec(context.Background(), "c1", []string{"sh"}, nil, 5*time.Second, 10)
		require.NoError(t, err)
		require.True(t, res.Truncated)
		require.Equal(t, "0123456789", string(res.Stdout))
		require.Nil(t, res.Stderr)
	})

	t.Run("empty output", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
				jsonResponse(w, http.StatusOK, `{"ExitCode":0,"Running":false}`)
			default:
				http.NotFound(w, r)
			}
		})
		res, err := c.ContainerExec(context.Background(), "c1", []string{"true"}, nil, 5*time.Second, 1024)
		require.NoError(t, err)
		require.Equal(t, 0, res.ExitCode)
		require.Empty(t, res.Stdout)
		require.Empty(t, res.Stderr)
		require.False(t, res.Truncated)
	})
}

func TestContainerExecTruncationDrainsBeforeInspect(t *testing.T) {
	t.Run("fake handler completes only after full stream is drained", func(t *testing.T) {
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pr.Close()
			_ = pw.Close()
		})
		const (
			maxBytes  = 64
			frameSize = 4096
			msgCount  = 32
		)
		var (
			mu       sync.Mutex
			drained  bool
			requests []string
		)
		go func() {
			payload := strings.Repeat("x", frameSize)
			for i := 0; i < msgCount; i++ {
				if _, err := pw.Write(logFrame(1, payload)); err != nil {
					// Closing the stream early leaves the exec process running,
					// matching Docker's behavior when the client drops a
					// truncated attach stream.
					_ = pw.CloseWithError(err)
					return
				}
			}
			mu.Lock()
			drained = true
			mu.Unlock()
			_ = pw.Close()
		}()
		transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			requests = append(requests, r.Method+" "+r.URL.Path)
			mu.Unlock()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				return fakeHTTPResponse(r, http.StatusCreated, nopBody(`{"Id":"ex-1"}`)), nil
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				return fakeHTTPResponse(r, http.StatusOK, pr), nil
			case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
				mu.Lock()
				done := drained
				mu.Unlock()
				body := fmt.Sprintf(`{"ExitCode":0,"Running":%t}`, !done)
				return fakeHTTPResponse(r, http.StatusOK, nopBody(body)), nil
			default:
				return fakeHTTPResponse(r, http.StatusNotFound, nopBody(`{"message":"not found"}`)), nil
			}
		})
		c, err := New("http://dind.test", &http.Client{Transport: transport})
		require.NoError(t, err)

		res, err := c.ContainerExec(context.Background(), "c1", []string{"sh"}, nil, 5*time.Second, maxBytes)
		require.NoError(t, err, "drain must let the exec finish before inspect")
		require.Equal(t, 0, res.ExitCode)
		require.True(t, res.Truncated)
		require.Equal(t, strings.Repeat("x", maxBytes), string(res.Stdout))
		require.Nil(t, res.Stderr)

		mu.Lock()
		defer mu.Unlock()
		require.True(t, drained)
		require.Equal(t, []string{
			"POST /containers/c1/exec",
			"POST /exec/ex-1/start",
			"GET /exec/ex-1/json",
		}, requests)
	})

	t.Run("drain error fails closed and skips inspect", func(t *testing.T) {
		var requests []string
		startBody := io.NopCloser(io.MultiReader(
			bytes.NewReader(logFrame(1, strings.Repeat("a", 1024))),
			errorReader{err: errors.New("stream broken")},
		))
		transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requests = append(requests, r.Method+" "+r.URL.Path)
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				return fakeHTTPResponse(r, http.StatusCreated, nopBody(`{"Id":"ex-1"}`)), nil
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				return fakeHTTPResponse(r, http.StatusOK, startBody), nil
			default:
				return fakeHTTPResponse(r, http.StatusOK, nopBody(`{"ExitCode":0,"Running":false}`)), nil
			}
		})
		c, err := New("http://dind.test", &http.Client{Transport: transport})
		require.NoError(t, err)

		res, err := c.ContainerExec(context.Background(), "c1", []string{"sh"}, nil, 5*time.Second, 32)
		require.Error(t, err)
		require.Contains(t, err.Error(), "drain exec output")
		require.Contains(t, err.Error(), "stream broken")
		require.Equal(t, ExecResult{}, res)
		require.Equal(t, []string{
			"POST /containers/c1/exec",
			"POST /exec/ex-1/start",
		}, requests, "failed drain must not issue an inspect request")
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func fakeHTTPResponse(req *http.Request, status int, body io.ReadCloser) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       body,
		Request:    req,
	}
}

func nopBody(body string) io.ReadCloser {
	return io.NopCloser(strings.NewReader(body))
}

type errorReader struct {
	err error
}

func (r errorReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestContainerExecHijackedStreamResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statusLine string
		headers    string
	}{
		{
			name:       "200 close-delimited hijacked stream",
			statusLine: "HTTP/1.1 200 OK",
			headers:    "Content-Type: application/vnd.docker.raw-stream\r\n",
		},
		{
			name:       "101 switching protocols stream",
			statusLine: "HTTP/1.1 101 Switching Protocols",
			headers:    "Connection: Upgrade\r\nUpgrade: tcp\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
					jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
				case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
					hj, ok := w.(http.Hijacker)
					if !ok {
						t.Errorf("response writer does not support hijacking")
						return
					}
					conn, rw, err := hj.Hijack()
					if err != nil {
						t.Errorf("hijack failed: %v", err)
						return
					}
					_, _ = rw.WriteString(tc.statusLine + "\r\n" + tc.headers + "\r\n")
					_, _ = rw.Write(logFrame(1, "hijacked-out\n"))
					_, _ = rw.Write(logFrame(2, "hijacked-err\n"))
					_ = rw.Flush()
					_ = conn.Close()
				case r.Method == http.MethodGet && r.URL.Path == "/exec/ex-1/json":
					jsonResponse(w, http.StatusOK, `{"ExitCode":5,"Running":false}`)
				default:
					http.NotFound(w, r)
				}
			})

			res, err := c.ContainerExec(context.Background(), "c1", []string{"sh"}, nil, 5*time.Second, 1024)
			require.NoError(t, err)
			require.Equal(t, 5, res.ExitCode)
			require.Equal(t, "hijacked-out\n", string(res.Stdout))
			require.Equal(t, "hijacked-err\n", string(res.Stderr))
			require.False(t, res.Truncated)
			require.Len(t, rec.all(), 3)
		})
	}
}

func TestContainerExecTimeoutAndErrors(t *testing.T) {
	t.Run("timeout returns context deadline exceeded", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-r.Context().Done()
			default:
				http.NotFound(w, r)
			}
		})
		start := time.Now()
		res, err := c.ContainerExec(context.Background(), "c1", []string{"sleep"}, []string{"SECRET=very-secret-value"}, 50*time.Millisecond, 1024)
		require.Error(t, err)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, ExecResult{}, res)
		require.Less(t, time.Since(start), 2*time.Second)
		require.NotContains(t, err.Error(), "very-secret-value")
		reqs := rec.all()
		require.Len(t, reqs, 2, "start timeout must not issue an inspect request")
	})

	t.Run("timeout during drain returns deadline exceeded and skips inspect", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case r.Method == http.MethodPost && r.URL.Path == "/exec/ex-1/start":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(logFrame(1, strings.Repeat("a", 4096)))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				<-r.Context().Done()
			default:
				http.NotFound(w, r)
			}
		})
		start := time.Now()
		res, err := c.ContainerExec(context.Background(), "c1", []string{"yes"}, nil, 80*time.Millisecond, 64)
		require.Error(t, err)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, ExecResult{}, res)
		require.Less(t, time.Since(start), 2*time.Second)
		for _, req := range rec.all() {
			require.NotEqual(t, "/exec/ex-1/json", req.Path, "drain timeout must not issue an inspect request")
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "unexpected", http.StatusInternalServerError)
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.ContainerExec(ctx, "c1", []string{"id"}, nil, 5*time.Second, 1024)
		require.Error(t, err)
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, rec.all())
	})

	t.Run("create API error does not leak env", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"create failed"}`)
		})
		_, err := c.ContainerExec(context.Background(), "c1", []string{"id"}, []string{"TOKEN=top-secret"}, 5*time.Second, 1024)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
		require.Contains(t, err.Error(), "create failed")
		require.NotContains(t, err.Error(), "top-secret")
		require.Len(t, rec.all(), 1)
	})

	t.Run("container not found maps to ErrNotFound", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
		})
		_, err := c.ContainerExec(context.Background(), "missing", []string{"id"}, nil, 5*time.Second, 1024)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrNotFound)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	})

	t.Run("missing exec id", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusCreated, `{}`)
		})
		_, err := c.ContainerExec(context.Background(), "c1", []string{"id"}, nil, 5*time.Second, 1024)
		require.Error(t, err)
		require.Contains(t, err.Error(), "missing Id")
		require.Len(t, rec.all(), 1)
	})

	t.Run("start API error", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case "/exec/ex-1/start":
				jsonResponse(w, http.StatusConflict, `{"message":"exec already running"}`)
			default:
				http.NotFound(w, r)
			}
		})
		_, err := c.ContainerExec(context.Background(), "c1", []string{"id"}, nil, 5*time.Second, 1024)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusConflict, apiErr.StatusCode)
		for _, req := range rec.all() {
			require.NotEqual(t, "/exec/ex-1/json", req.Path, "inspect must not run after start failure")
		}
	})

	t.Run("inspect API error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case "/exec/ex-1/start":
				w.WriteHeader(http.StatusOK)
			case "/exec/ex-1/json":
				jsonResponse(w, http.StatusNotFound, `{"message":"No such exec"}`)
			default:
				http.NotFound(w, r)
			}
		})
		_, err := c.ContainerExec(context.Background(), "c1", []string{"id"}, nil, 5*time.Second, 1024)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrNotFound)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	})

	t.Run("still running exec is an error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/containers/c1/exec":
				jsonResponse(w, http.StatusCreated, `{"Id":"ex-1"}`)
			case "/exec/ex-1/start":
				_, _ = w.Write(logFrame(1, "partial"))
			case "/exec/ex-1/json":
				jsonResponse(w, http.StatusOK, `{"ExitCode":0,"Running":true}`)
			default:
				http.NotFound(w, r)
			}
		})
		_, err := c.ContainerExec(context.Background(), "c1", []string{"id"}, nil, 5*time.Second, 1024)
		require.Error(t, err)
		require.Contains(t, err.Error(), "still running")
	})

	t.Run("invalid inputs make no requests", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		})
		_, err := c.ContainerExec(context.Background(), "", []string{"id"}, nil, time.Second, 1024)
		require.Error(t, err)
		_, err = c.ContainerExec(context.Background(), "c1", nil, nil, time.Second, 1024)
		require.Error(t, err)
		require.Empty(t, rec.all())
	})
}

func TestContainerListByLabelsAndInspect(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
			jsonResponse(w, http.StatusOK, `[
				{"Id":"c2","Names":["/two"],"Image":"img2","State":"exited","Labels":null},
				{"Id":"c1","Names":["/one"],"Image":"img1","State":"running","Labels":{"rt.engagement":"eng-1"}}
			]`)
		case r.Method == http.MethodGet && r.URL.Path == "/containers/c1/json":
			jsonResponse(w, http.StatusOK, `{
				"Id":"c1","Name":"/one",
				"Config":{"Image":"img1","Labels":{"rt.engagement":"eng-1"}},
				"State":{"Status":"running","Running":true}}`)
		default:
			http.NotFound(w, r)
		}
	})

	list, err := c.ContainerListByLabels(context.Background(), map[string]string{
		"rt.run":        "r1",
		"rt.engagement": "eng-1",
	})
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, ContainerInfo{
		ID: "c1", Name: "one", Image: "img1", Running: true,
		Labels: map[string]string{"rt.engagement": "eng-1"},
	}, list[0])
	require.Equal(t, ContainerInfo{
		ID: "c2", Name: "two", Image: "img2", Running: false,
		Labels: map[string]string{},
	}, list[1])

	var info ContainerInfo
	info, err = c.ContainerInspect(context.Background(), "c1")
	require.NoError(t, err)
	require.Equal(t, "c1", info.ID)
	require.Equal(t, "one", info.Name)
	require.Equal(t, "img1", info.Image)
	require.True(t, info.Running)
	require.Equal(t, map[string]string{"rt.engagement": "eng-1"}, info.Labels)

	reqs := rec.all()
	require.Len(t, reqs, 2)
	listReq := reqs[0]
	require.Equal(t, http.MethodGet, listReq.Method)
	require.Equal(t, "/containers/json", listReq.Path)
	require.Equal(t, "1", listReq.Query.Get("all"))
	require.Equal(t, `{"label":["rt.engagement=eng-1","rt.run=r1"]}`, listReq.Query.Get("filters"))
	var decoded map[string][]string
	require.NoError(t, json.Unmarshal([]byte(listReq.Query.Get("filters")), &decoded))
	require.Equal(t, map[string][]string{"label": {"rt.engagement=eng-1", "rt.run=r1"}}, decoded)

	inspectReq := reqs[1]
	require.Equal(t, http.MethodGet, inspectReq.Method)
	require.Equal(t, "/containers/c1/json", inspectReq.Path)
}

func TestContainerInspectImageFallbackAndErrors(t *testing.T) {
	t.Run("top-level Image fallback", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Id":"c3","Name":"/three","Image":"sha256:fallback","State":{"Running":false}}`)
		})
		info, err := c.ContainerInspect(context.Background(), "c3")
		require.NoError(t, err)
		require.Equal(t, "three", info.Name)
		require.Equal(t, "sha256:fallback", info.Image)
		require.False(t, info.Running)
		require.NotNil(t, info.Labels)
	})

	t.Run("inspect 404 maps to ErrNotFound", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
		})
		_, err := c.ContainerInspect(context.Background(), "missing")
		require.ErrorIs(t, err, ErrNotFound)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	})
}

func TestContainerListByLabelsEdges(t *testing.T) {
	t.Run("empty match and null response", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `null`)
		})
		list, err := c.ContainerListByLabels(context.Background(), nil)
		require.NoError(t, err)
		require.NotNil(t, list)
		require.Empty(t, list)
		req := rec.single(t)
		require.Equal(t, "1", req.Query.Get("all"))
		require.Empty(t, req.Query.Get("filters"))
	})

	t.Run("special characters are URL encoded and sorted", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `[]`)
		})
		match := map[string]string{
			"z.label": "v=1&x",
			"a.label": "hello world/slash",
		}
		_, err := c.ContainerListByLabels(context.Background(), match)
		require.NoError(t, err)
		req := rec.single(t)
		require.Contains(t, req.RawQuery, "filters=")
		var decoded map[string][]string
		require.NoError(t, json.Unmarshal([]byte(req.Query.Get("filters")), &decoded))
		require.Equal(t, map[string][]string{"label": {"a.label=hello world/slash", "z.label=v=1&x"}}, decoded)
	})

	t.Run("invalid label filters make no requests", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		})
		_, err := c.ContainerListByLabels(context.Background(), map[string]string{"": "x"})
		require.Error(t, err)
		_, err = c.ContainerListByLabels(context.Background(), map[string]string{"k": "a\x00b"})
		require.Error(t, err)
		_, err = c.ContainerListByLabels(context.Background(), map[string]string{"a\x00b": "v"})
		require.Error(t, err)
		require.Empty(t, rec.all())
	})

	t.Run("API error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"list failed"}`)
		})
		_, err := c.ContainerListByLabels(context.Background(), map[string]string{"rt.engagement": "eng-1"})
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})

	t.Run("malformed JSON", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `[`)
		})
		_, err := c.ContainerListByLabels(context.Background(), nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "decode")
	})
}

func TestContainerPutFileArchiveHeadersAndValidation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		filename string
		data     []byte
		mode     int64
	}{
		{"credential mode 0400", "credentials", []byte("[pwnix-cloud]\naws_access_key_id = AKIA1234567890123456\n"), 0o400},
		{"data mode 0444", "data.json", []byte(`{"ok":true}`), 0o444},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-1/json":
					jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true},"Mounts":[{"Type":"volume","Destination":"/work"},{"Type":"tmpfs","Destination":"/tmp"}]}`)
				case r.Method == http.MethodPut && r.URL.Path == "/containers/cid-1/archive":
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
			})
			require.NoError(t, c.ContainerPutFile(context.Background(), "cid-1", "/work", tc.filename, tc.data, tc.mode))

			reqs := rec.all()
			require.Len(t, reqs, 2)
			require.Equal(t, http.MethodGet, reqs[0].Method)
			require.Equal(t, "/containers/cid-1/json", reqs[0].Path)
			put := reqs[1]
			require.Equal(t, http.MethodPut, put.Method)
			require.Equal(t, "/containers/cid-1/archive", put.Path)
			require.Equal(t, "/work", put.Query.Get("path"))
			require.Equal(t, contentTypeTar, put.ContentType)

			tr := tar.NewReader(bytes.NewReader(put.Body))
			hdr, err := tr.Next()
			require.NoError(t, err)
			require.Equal(t, tc.filename, hdr.Name)
			require.Equal(t, tc.mode, hdr.Mode)
			require.Equal(t, 65532, hdr.Uid)
			require.Equal(t, 65532, hdr.Gid)
			require.Equal(t, byte(tar.TypeReg), hdr.Typeflag)
			require.Empty(t, hdr.Linkname)
			require.Equal(t, int64(len(tc.data)), hdr.Size)
			got, err := io.ReadAll(tr)
			require.NoError(t, err)
			require.Equal(t, tc.data, got)
			_, err = tr.Next()
			require.ErrorIs(t, err, io.EOF)
		})
	}

	t.Run("rejects unsafe paths and bounds before any request", func(t *testing.T) {
		cases := []struct {
			name string
			id   string
			dir  string
			file string
			data []byte
			mode int64
		}{
			{"empty container", "", "/work", "a", []byte("x"), 0o400},
			{"empty dir", "cid", "", "a", []byte("x"), 0o400},
			{"relative dir", "cid", "work", "a", []byte("x"), 0o400},
			{"root dir", "cid", "/", "a", []byte("x"), 0o400},
			{"traversal dir", "cid", "/work/../etc", "a", []byte("x"), 0o400},
			{"nul dir", "cid", "/work/\x00rt", "a", []byte("x"), 0o400},
			{"absolute file", "cid", "/work", "/etc/passwd", []byte("x"), 0o400},
			{"parent traversal", "cid", "/work", "../secret", []byte("x"), 0o400},
			{"nested traversal", "cid", "/work", "a/../b", []byte("x"), 0o400},
			{"double dot name", "cid", "/work", "a..b", []byte("x"), 0o400},
			{"nul file", "cid", "/work", "a\x00b", []byte("x"), 0o400},
			{"backslash file", "cid", "/work", `a\b`, []byte("x"), 0o400},
			{"empty file", "cid", "/work", "", []byte("x"), 0o400},
			{"trailing slash", "cid", "/work", "sub/", []byte("x"), 0o400},
			{"zero mode", "cid", "/work", "a", []byte("x"), 0},
			{"negative mode", "cid", "/work", "a", []byte("x"), -1},
			{"invalid mode bits", "cid", "/work", "a", []byte("x"), 0o10000},
			{"world writable mode", "cid", "/work", "a", []byte("x"), 0o777},
			{"executable mode", "cid", "/work", "a", []byte("x"), 0o755},
			{"read/write mode", "cid", "/work", "a", []byte("x"), 0o600},
			{"read-only executable mode", "cid", "/work", "a", []byte("x"), 0o555},
			{"setuid mode", "cid", "/work", "a", []byte("x"), 0o4755},
			{"oversized data", "cid", "/work", "a", bytes.Repeat([]byte("x"), maxArchiveFileBytes+1), 0o400},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				})
				err := c.ContainerPutFile(context.Background(), tc.id, tc.dir, tc.file, tc.data, tc.mode)
				require.Error(t, err)
				require.Empty(t, rec.all(), "invalid upload input must fail before any Docker request")
			})
		}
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
		err := c.ContainerPutFile(context.Background(), "cid-1", "/work", "secret", []byte("x"), 0o400)
		require.Error(t, err)
		require.Contains(t, err.Error(), "must be running")
		require.Len(t, rec.all(), 1)
		require.Equal(t, http.MethodGet, rec.all()[0].Method)
	})

	t.Run("inspect failure rejects upload", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
		})
		err := c.ContainerPutFile(context.Background(), "cid-1", "/work", "secret", []byte("x"), 0o400)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrNotFound)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
		require.Len(t, rec.all(), 1)
	})

	t.Run("tmpfs destinations rejected before PUT", func(t *testing.T) {
		for _, dest := range []string{"/tmp", "/tmp/sub", "/run", "/run/pwnix-cloud"} {
			t.Run(dest, func(t *testing.T) {
				c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-1/json":
						jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true},"Mounts":[{"Type":"tmpfs","Destination":"/tmp"},{"Type":"tmpfs","Destination":"/run"},{"Type":"volume","Destination":"/work"}]}`)
					case r.Method == http.MethodPut && r.URL.Path == "/containers/cid-1/archive":
						t.Errorf("secret upload must not reach a tmpfs destination")
					default:
						http.NotFound(w, r)
					}
				})
				err := c.ContainerPutFile(context.Background(), "cid-1", dest, "credentials", []byte("secret"), 0o400)
				require.Error(t, err)
				require.Contains(t, err.Error(), "tmpfs")
				reqs := rec.all()
				require.Len(t, reqs, 1, "only inspect runs before tmpfs destination is rejected")
				require.Equal(t, http.MethodGet, reqs[0].Method)
			})
		}
	})

	t.Run("HostConfig Tmpfs fallback rejected without Mounts entry", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/containers/cid-1/json" {
				jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true},"HostConfig":{"Tmpfs":{"/tmp":"rw,noexec,size=64m"}}}`)
				return
			}
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		})
		err := c.ContainerPutFile(context.Background(), "cid-1", "/tmp/rt", "credentials", []byte("secret"), 0o400)
		require.Error(t, err)
		require.Contains(t, err.Error(), "tmpfs")
		require.Len(t, rec.all(), 1)
	})

	t.Run("non-volume mount destination rejected", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/containers/cid-1/json" {
				jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true},"Mounts":[{"Type":"bind","Destination":"/mnt"}]}`)
				return
			}
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		})
		err := c.ContainerPutFile(context.Background(), "cid-1", "/mnt/data", "credentials", []byte("secret"), 0o400)
		require.Error(t, err)
		require.Contains(t, err.Error(), "unsupported")
		require.Len(t, rec.all(), 1)
	})

	t.Run("missing destination directory surfaces Docker 404", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-1/json":
				jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true},"Mounts":[{"Type":"volume","Destination":"/work"}]}`)
			case r.Method == http.MethodPut && r.URL.Path == "/containers/cid-1/archive":
				jsonResponse(w, http.StatusNotFound, `{"message":"Could not find file: /work/missing"}`)
			default:
				http.NotFound(w, r)
			}
		})
		err := c.ContainerPutFile(context.Background(), "cid-1", "/work/missing", "credentials", []byte("secret"), 0o400)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
		reqs := rec.all()
		require.Len(t, reqs, 2)
		require.Equal(t, http.MethodGet, reqs[0].Method)
		require.Equal(t, http.MethodPut, reqs[1].Method)
	})

	t.Run("PUT error surfaces", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json") {
				jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true},"Mounts":[{"Type":"volume","Destination":"/work"}]}`)
				return
			}
			jsonResponse(w, http.StatusInternalServerError, `{"message":"archive failed"}`)
		})
		err := c.ContainerPutFile(context.Background(), "cid-1", "/work", "secret", []byte("x"), 0o400)
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	})
}

func TestContainerSpecCapAddAndMountSourceSerialization(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusCreated, `{"Id":"cid-cap"}`)
	})
	spec := ContainerSpec{
		Image:   "alpine:3.22",
		CapAdd:  []string{"NET_RAW", "NET_ADMIN"},
		CapDrop: []string{"ALL"},
		Mounts: []Mount{
			{Type: "volume", Source: "rt-vm-data", Target: "/data"},
			{Type: "tmpfs", Target: "/tmp"},
		},
	}
	_, err := c.ContainerCreate(context.Background(), "", spec)
	require.NoError(t, err)
	req := rec.single(t)
	var body map[string]any
	require.NoError(t, json.Unmarshal(req.Body, &body))
	hc := body["HostConfig"].(map[string]any)
	require.Equal(t, []any{"NET_RAW", "NET_ADMIN"}, hc["CapAdd"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	mounts := hc["Mounts"].([]any)
	require.Len(t, mounts, 2)
	require.Equal(t, map[string]any{"Type": "volume", "Source": "rt-vm-data", "Target": "/data"}, mounts[0])
	_, hasSource := mounts[1].(map[string]any)["Source"]
	require.False(t, hasSource)

	badSpecs := []ContainerSpec{
		{Image: "alpine:3.22", Mounts: []Mount{{Type: "volume", Source: "../bad", Target: "/data"}}},
		{Image: "alpine:3.22", Mounts: []Mount{{Type: "volume", Source: "bad/source", Target: "/data"}}},
		{Image: "alpine:3.22", Mounts: []Mount{{Type: "volume", Source: "has space", Target: "/data"}}},
		{Image: "alpine:3.22", Mounts: []Mount{{Type: "tmpfs", Source: "vol", Target: "/tmp"}}},
	}
	for _, bad := range badSpecs {
		_, err := c.ContainerCreate(context.Background(), "", bad)
		require.Error(t, err, "spec %+v must be rejected", bad)
	}
	require.Len(t, rec.all(), 1, "invalid specs must not reach Docker")
}

package dind

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLabContainerStopIdempotency(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		wantErr bool
	}{
		{"success no content", http.StatusNoContent, false},
		{"already stopped 304", http.StatusNotModified, false},
		{"missing container surfaces 404", http.StatusNotFound, true},
		{"server error", http.StatusInternalServerError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			})
			err := c.ContainerStop(context.Background(), "cid-1", 1500*time.Millisecond)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			req := rec.single(t)
			require.Equal(t, http.MethodPost, req.Method)
			require.Equal(t, "/containers/cid-1/stop", req.Path)
			require.Equal(t, "2", req.Query.Get("t"), "timeout rounds up to whole seconds")
		})
	}
}

func TestLabContainerInspectJSON(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{
				"Id":"cid-1","Name":"/pwnix-lab-x",
				"Config":{"Image":"pwnix-lab-sliver:local","Labels":{"rt.m7.engagement":"eng-1"}},
				"State":{"Status":"running","Running":true,"ExitCode":0,"Health":{"Status":"starting"}}}`)
		})
		info, err := c.ContainerInspect(context.Background(), "cid-1")
		require.NoError(t, err)
		require.Equal(t, "cid-1", info.ID)
		require.Equal(t, "pwnix-lab-x", info.Name)
		require.Equal(t, "pwnix-lab-sliver:local", info.Image)
		require.Equal(t, "running", info.Status)
		require.True(t, info.Running)
		require.Equal(t, "starting", info.Health)
		require.Equal(t, "eng-1", info.Labels["rt.m7.engagement"])
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/containers/cid-1/json", req.Path)
	})

	t.Run("404 maps to ErrNotFound", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"No such container"}`)
		})
		_, err := c.ContainerInspect(context.Background(), "missing")
		require.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("missing Id fails closed", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Name":"/x"}`)
		})
		_, err := c.ContainerInspect(context.Background(), "cid-1")
		require.Error(t, err)
		require.Contains(t, err.Error(), "missing Id")
	})

	t.Run("nil labels normalized", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Id":"cid-1","State":{"Running":true}}`)
		})
		info, err := c.ContainerInspect(context.Background(), "cid-1")
		require.NoError(t, err)
		require.NotNil(t, info.Labels)
		require.Empty(t, info.Labels)
		require.Empty(t, info.Health)
		require.Nil(t, info.Mounts)
	})

	t.Run("mounts parsed and HostConfig Tmpfs fallback added", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{
				"Id":"cid-1","State":{"Running":true},
				"Mounts":[
					{"Type":"volume","Destination":"/work"},
					{"Type":"tmpfs","Destination":"/run"}
				],
				"HostConfig":{"Tmpfs":{"/tmp":"rw,noexec","/run":"rw"}}}`)
		})
		info, err := c.ContainerInspect(context.Background(), "cid-1")
		require.NoError(t, err)
		require.Equal(t, []ContainerMount{
			{Type: "tmpfs", Destination: "/run"},
			{Type: "tmpfs", Destination: "/tmp"},
			{Type: "volume", Destination: "/work"},
		}, info.Mounts)
	})
}

func TestLabContainerListFiltersAndJSON(t *testing.T) {
	t.Run("filters encoded and labels normalized", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `[
				{"Id":"c1","Names":["/a"],"Image":"img","State":"running","Status":"Up","Labels":{"rt.m7.engagement":"eng-1"}},
				{"Id":"c2"}]`)
		})
		filters := map[string][]string{
			"label":  {"rt.m7.engagement=eng-1"},
			"status": {"running"},
		}
		list, err := c.ContainerList(context.Background(), filters)
		require.NoError(t, err)
		require.Len(t, list, 2)
		require.Equal(t, []string{"/a"}, list[0].Names)
		require.Equal(t, map[string]string{"rt.m7.engagement": "eng-1"}, list[0].Labels)
		require.NotNil(t, list[1].Labels)
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/containers/json", req.Path)
		require.Equal(t, "1", req.Query.Get("all"))
		var encoded map[string][]string
		require.NoError(t, json.Unmarshal([]byte(req.Query.Get("filters")), &encoded))
		require.Equal(t, filters, encoded)
	})

	t.Run("no filters omits query", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `[]`)
		})
		list, err := c.ContainerList(context.Background(), nil)
		require.NoError(t, err)
		require.Empty(t, list)
		require.Equal(t, "1", rec.single(t).Query.Get("all"))
		require.Empty(t, rec.single(t).Query.Get("filters"))
	})

	t.Run("error status", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"list failed"}`)
		})
		_, err := c.ContainerList(context.Background(), nil)
		require.Error(t, err)
	})
}

func TestLabVolumeCreateJSON(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusCreated, `{"Name":"pwnix-lab-vol","Driver":"local","Labels":{"a":"b"}}`)
	})
	require.NoError(t, c.VolumeCreate(context.Background(), "pwnix-lab-vol", map[string]string{"a": "b"}))
	req := rec.single(t)
	require.Equal(t, http.MethodPost, req.Method)
	require.Equal(t, "/volumes/create", req.Path)
	require.Equal(t, "application/json", req.ContentType)
	var body map[string]any
	require.NoError(t, json.Unmarshal(req.Body, &body))
	require.Equal(t, "pwnix-lab-vol", body["Name"])
	require.Equal(t, "local", body["Driver"])
	require.Equal(t, map[string]any{"a": "b"}, body["Labels"])
}

func TestLabVolumeCreateConflictIsIdempotent(t *testing.T) {
	c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusConflict, `{"message":"volume already exists"}`)
	})
	require.NoError(t, c.VolumeCreate(context.Background(), "pwnix-lab-vol", nil))
}

func TestLabVolumeInspectJSONAnd404(t *testing.T) {
	t.Run("found", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Name":"pwnix-lab-vol","Driver":"local","Labels":{"a":"b"}}`)
		})
		info, found, err := c.VolumeInspect(context.Background(), "pwnix-lab-vol")
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, "pwnix-lab-vol", info.Name)
		require.Equal(t, "local", info.Driver)
		require.Equal(t, map[string]string{"a": "b"}, info.Labels)
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/volumes/pwnix-lab-vol", req.Path)
	})

	t.Run("404 is not found", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"no such volume"}`)
		})
		_, found, err := c.VolumeInspect(context.Background(), "missing")
		require.NoError(t, err)
		require.False(t, found)
	})

	t.Run("nil labels normalized", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusOK, `{"Name":"v"}`)
		})
		info, found, err := c.VolumeInspect(context.Background(), "v")
		require.NoError(t, err)
		require.True(t, found)
		require.NotNil(t, info.Labels)
	})

	t.Run("server error", func(t *testing.T) {
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusInternalServerError, `{"message":"boom"}`)
		})
		_, _, err := c.VolumeInspect(context.Background(), "v")
		require.Error(t, err)
	})
}

func TestLabVolumeListFiltersAndJSON(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusOK, `{"Volumes":[
			{"Name":"pwnix-lab-vol","Driver":"local","Labels":{"a":"b"}},
			{"Name":"anon"}]}`)
	})
	filters := map[string][]string{"label": {"a=b"}}
	list, err := c.VolumeList(context.Background(), filters)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, map[string]string{"a": "b"}, list[0].Labels)
	require.NotNil(t, list[1].Labels)
	req := rec.single(t)
	require.Equal(t, http.MethodGet, req.Method)
	require.Equal(t, "/volumes", req.Path)
	var encoded map[string][]string
	require.NoError(t, json.Unmarshal([]byte(req.Query.Get("filters")), &encoded))
	require.Equal(t, filters, encoded)
}

func TestLabVolumeRemoveForceAndIdempotency(t *testing.T) {
	for _, tc := range []struct {
		name    string
		force   bool
		status  int
		wantErr bool
	}{
		{"force", true, http.StatusNoContent, false},
		{"no force", false, http.StatusNoContent, false},
		{"missing is idempotent", true, http.StatusNotFound, false},
		{"server error", false, http.StatusInternalServerError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			})
			err := c.VolumeRemove(context.Background(), "pwnix-lab-vol", tc.force)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			req := rec.single(t)
			require.Equal(t, http.MethodDelete, req.Method)
			require.Equal(t, "/volumes/pwnix-lab-vol", req.Path)
			if tc.force {
				require.Equal(t, "1", req.Query.Get("force"))
			} else {
				require.Empty(t, req.Query.Get("force"))
			}
		})
	}
}

func TestLabVolumeInvalidNames(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {})
	for _, name := range []string{
		"", " ", "../etc", "a/../b", "-lead", ".hidden", "bad name", strings.Repeat("a", 129),
	} {
		_, _, err := c.VolumeInspect(context.Background(), name)
		require.Error(t, err, "inspect %q must reject", name)
		require.Error(t, c.VolumeRemove(context.Background(), name, false), "remove %q must reject", name)
		require.Error(t, c.VolumeCreate(context.Background(), name, nil), "create %q must reject", name)
	}
	// Create additionally rejects traversal segments inside an otherwise
	// pattern-valid name.
	require.Error(t, c.VolumeCreate(context.Background(), "a..b", nil))
	require.Empty(t, rec.all())
}

func TestLabAPIErrorBodyIsBounded(t *testing.T) {
	huge := strings.Repeat("x", maxErrorBody*4)
	c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, huge)
	})
	_, _, err := c.VolumeInspect(context.Background(), "pwnix-lab-vol")
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	require.Len(t, apiErr.Body, maxErrorBody)
}

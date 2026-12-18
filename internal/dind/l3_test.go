package dind

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestContainerCreateGatewayCapabilitiesDNSAndSysctls(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusCreated, `{"Id":"cid-gw"}`)
	})
	spec := ContainerSpec{
		Image:           "rtnet:local",
		CapAdd:          []string{"NET_ADMIN"},
		CapDrop:         []string{"ALL"},
		DNS:             []string{"172.30.1.2"},
		Sysctls:         map[string]string{"net.ipv4.ip_forward": "1"},
		NetworkMode:     "rt-l3-eng-1",
		NetworkStaticIP: "172.30.1.3",
		NetworkGateway:  "172.30.1.2",
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,size=16m"},
	}
	id, err := c.ContainerCreate(context.Background(), "gw", spec)
	require.NoError(t, err)
	require.Equal(t, "cid-gw", id)
	req := rec.single(t)
	var body map[string]any
	require.NoError(t, json.Unmarshal(req.Body, &body))
	hc := body["HostConfig"].(map[string]any)
	require.Equal(t, []any{"172.30.1.2"}, hc["Dns"])
	require.Equal(t, []any{"NET_ADMIN"}, hc["CapAdd"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, map[string]any{"net.ipv4.ip_forward": "1"}, hc["Sysctls"])
	require.Equal(t, true, hc["ReadonlyRootfs"])
	endpoint := body["NetworkingConfig"].(map[string]any)["EndpointsConfig"].(map[string]any)["rt-l3-eng-1"].(map[string]any)
	require.Equal(t, "172.30.1.2", endpoint["Gateway"])
	require.Equal(t, "172.30.1.3", endpoint["IPAMConfig"].(map[string]any)["IPv4Address"])
}

func TestContainerCreateMinimalOmitsGatewayFields(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusCreated, `{"Id":"cid-min"}`)
	})
	_, err := c.ContainerCreate(context.Background(), "", ContainerSpec{Image: "alpine:3.22"})
	require.NoError(t, err)
	req := rec.single(t)
	var body map[string]any
	require.NoError(t, json.Unmarshal(req.Body, &body))
	_, hasDNS := body["Dns"]
	require.False(t, hasDNS)
	hc := body["HostConfig"].(map[string]any)
	for _, key := range []string{"CapAdd", "Sysctls", "Dns"} {
		_, ok := hc[key]
		require.False(t, ok, "minimal payload must omit %s", key)
	}
}

func TestNetworkCreateWithOptions(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusCreated, `{"Id":"net-l3"}`)
	})
	id, err := c.NetworkCreateWithOptions(context.Background(), NetworkCreateOptions{
		Name:     "rt-l3-eng-1",
		Driver:   "bridge",
		Internal: true,
		Subnet:   "172.30.7.0/24",
		Gateway:  "172.30.7.1",
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: map[string]string{
			"rt.profile":      "l3",
			"rt.engagement":   "eng-1",
			"rt.segment_name": "rt-l3-eng-1",
			"rt.segment_id":   "eng-1",
			"rt.segment_cidr": "172.30.7.0/24",
		},
	})
	require.NoError(t, err)
	require.Equal(t, "net-l3", id)
	req := rec.single(t)
	require.Equal(t, http.MethodPost, req.Method)
	require.Equal(t, "/networks/create", req.Path)
	var body map[string]any
	require.NoError(t, json.Unmarshal(req.Body, &body))
	require.Equal(t, "rt-l3-eng-1", body["Name"])
	require.Equal(t, "bridge", body["Driver"])
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{
		"com.docker.network.bridge.enable_ip_masquerade": "false",
	}, body["Options"])
	labels := body["Labels"].(map[string]any)
	require.Equal(t, "l3", labels["rt.profile"])
	require.Equal(t, "eng-1", labels["rt.engagement"])
	ipam := body["IPAM"].(map[string]any)
	configs := ipam["Config"].([]any)
	require.Len(t, configs, 1)
	require.Equal(t, "172.30.7.0/24", configs[0].(map[string]any)["Subnet"])
	require.Equal(t, "172.30.7.1", configs[0].(map[string]any)["Gateway"])

	// Empty name and invalid options fail before request.
	_, err = c.NetworkCreateWithOptions(context.Background(), NetworkCreateOptions{})
	require.Error(t, err)
	require.Len(t, rec.all(), 1)
}

func TestNetworkConnectWithConfig(t *testing.T) {
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	err := c.NetworkConnectWithConfig(context.Background(), "rt-l3-eng-1", "rtnet-cid", EndpointConfig{
		Aliases:     []string{"rtnet"},
		IPv4Address: "172.30.7.2",
	})
	require.NoError(t, err)
	req := rec.single(t)
	require.Equal(t, http.MethodPost, req.Method)
	require.Equal(t, "/networks/rt-l3-eng-1/connect", req.Path)
	var body map[string]any
	require.NoError(t, json.Unmarshal(req.Body, &body))
	require.Equal(t, "rtnet-cid", body["Container"])
	ep := body["EndpointConfig"].(map[string]any)
	require.Equal(t, []any{"rtnet"}, ep["Aliases"])
	ipam := ep["IPAMConfig"].(map[string]any)
	require.Equal(t, "172.30.7.2", ipam["IPv4Address"])

	require.Error(t, c.NetworkConnectWithConfig(context.Background(), "", "cid", EndpointConfig{}))
	require.Error(t, c.NetworkConnectWithConfig(context.Background(), "net", "", EndpointConfig{}))
	require.Error(t, c.NetworkConnectWithConfig(context.Background(), "net", "cid", EndpointConfig{IPv4Address: "not-an-ip"}))
}

func TestNetworkListAndInspectDetails(t *testing.T) {
	networks := []map[string]any{
		{
			"Id":     "n1",
			"Name":   "rt-egress",
			"Driver": "bridge",
			"Labels": map[string]string{"rt.engagement": "eng-1"},
			"IPAM": map[string]any{
				"Config": []map[string]any{{"Subnet": "172.29.0.0/24", "Gateway": "172.29.0.1"}},
			},
		},
		{
			"Id":       "n2",
			"Name":     "rt-l3-eng-1",
			"Driver":   "bridge",
			"Internal": true,
			"Labels": map[string]string{
				"rt.profile":      "l3",
				"rt.engagement":   "eng-1",
				"rt.segment_cidr": "172.30.7.0/24",
			},
			"IPAM": map[string]any{
				"Config": []map[string]any{{"Subnet": "172.30.7.0/24"}},
			},
		},
	}
	c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/networks":
			_ = json.NewEncoder(w).Encode(networks)
		case "/networks/rt-l3-eng-1":
			_ = json.NewEncoder(w).Encode(networks[1])
		default:
			jsonResponse(w, http.StatusNotFound, `{"message":"network not found"}`)
		}
	})
	list, err := c.NetworkList(context.Background())
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "/networks", rec.all()[0].Path)
	require.Equal(t, http.MethodGet, rec.all()[0].Method)
	require.Equal(t, "rt-l3-eng-1", list[1].Name)
	require.True(t, list[1].Internal)
	require.Equal(t, []string{"172.30.7.0/24"}, list[1].Subnets)
	require.Equal(t, "l3", list[1].Labels["rt.profile"])

	info, found, err := c.NetworkInspectInfo(context.Background(), "rt-l3-eng-1")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "rt-l3-eng-1", info.Name)
	require.Equal(t, "eng-1", info.Labels["rt.engagement"])
	require.Equal(t, []string{"172.30.7.0/24"}, info.Subnets)
	require.Equal(t, "172.29.0.1", list[0].Gateways[0])

	_, found, err = c.NetworkInspectInfo(context.Background(), "missing")
	require.NoError(t, err)
	require.False(t, found)
}

func TestNetworkListErrors(t *testing.T) {
	c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusInternalServerError, `{"message":"list failed"}`)
	})
	_, err := c.NetworkList(context.Background())
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)

	cBad, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, http.StatusOK, `{not-json`)
	})
	_, err = cBad.NetworkList(context.Background())
	require.Error(t, err)
}

func makeTarBytes(t *testing.T, name string, data []byte, mode int64, uid, gid int) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg,
		Uid: uid, Gid: gid, ModTime: time.Unix(0, 0).UTC(),
	}))
	_, err := tw.Write(data)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func TestCopyFromContainerBoundedTar(t *testing.T) {
	tarBytes := makeTarBytes(t, "secret.txt", []byte("hello"), 0o400, 65532, 65532)
	t.Run("success", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tarBytes)
		})
		data, err := c.CopyFromContainer(context.Background(), "cid-1", "/work/out/result.json")
		require.NoError(t, err)
		require.Equal(t, tarBytes, data)
		req := rec.single(t)
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/containers/cid-1/archive", req.Path)
		require.Equal(t, "/work/out/result.json", req.Query.Get("path"))
	})

	t.Run("oversize fails closed", func(t *testing.T) {
		big := bytes.Repeat([]byte("x"), int(MaxCopyArchiveBytes)+1)
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(big)
		})
		_, err := c.CopyFromContainer(context.Background(), "cid-1", "/work/out/big")
		require.Error(t, err)
		require.Contains(t, err.Error(), "exceeds")
	})

	t.Run("exact limit succeeds", func(t *testing.T) {
		exact := bytes.Repeat([]byte("y"), int(MaxCopyArchiveBytes))
		c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(exact)
		})
		data, err := c.CopyFromContainer(context.Background(), "cid-1", "/work/out/exact")
		require.NoError(t, err)
		require.Len(t, data, int(MaxCopyArchiveBytes))
	})

	t.Run("status and argument errors", func(t *testing.T) {
		c, rec := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, http.StatusNotFound, `{"message":"no such file"}`)
		})
		_, err := c.CopyFromContainer(context.Background(), "cid-1", "/work/out/missing")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
		_, err = c.CopyFromContainer(context.Background(), "", "/work/out/x")
		require.Error(t, err)
		_, err = c.CopyFromContainer(context.Background(), "cid-1", "")
		require.Error(t, err)
		require.Len(t, rec.all(), 1)
	})
}

func TestBuildTarArchiveModesAndUIDGID(t *testing.T) {
	data, err := BuildTarArchive([]TarFile{
		{Name: "creds", Data: []byte("secret"), Mode: 0o400, UID: 65532, GID: 65532},
		{Name: "data.txt", Data: []byte("public"), Mode: 0o444, UID: 65532, GID: 65532},
	})
	require.NoError(t, err)
	tr := tar.NewReader(bytes.NewReader(data))
	var seen []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		seen = append(seen, hdr.Name)
		require.Equal(t, 65532, hdr.Uid)
		require.Equal(t, 65532, hdr.Gid)
		if hdr.Name == "creds" {
			require.Equal(t, int64(0o400), hdr.Mode)
		} else {
			require.Equal(t, int64(0o444), hdr.Mode)
		}
	}
	require.Equal(t, []string{"creds", "data.txt"}, seen)
	for _, bad := range []string{"", "/abs", "../escape", "a/../b", "a\x00b"} {
		_, err := BuildTarArchive([]TarFile{{Name: bad, Data: []byte("x"), Mode: 0o400}})
		require.Error(t, err, "name %q must be rejected", bad)
	}
}

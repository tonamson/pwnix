package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestStaticHandlerServesNextExport(t *testing.T) {
	webFS := fstest.MapFS{
		"en/providers.html": &fstest.MapFile{Data: []byte("<html>providers</html>")},
		"vi/providers.html": &fstest.MapFile{Data: []byte("<html>vi</html>")},
	}
	h := newStaticHandler(webFS)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/en/providers", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "providers")

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/vi/providers", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "vi")

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestStaticHandlerRootRedirectUsesPersistedLocale(t *testing.T) {
	webFS := fstest.MapFS{
		"en/providers.html": &fstest.MapFile{Data: []byte("<html>en</html>")},
		"vi/providers.html": &fstest.MapFile{Data: []byte("<html>vi</html>")},
	}
	h := newStaticHandler(webFS)

	cases := []struct {
		name     string
		cookie   *http.Cookie
		location string
	}{
		{name: "no cookie defaults to en", cookie: nil, location: "/en/providers"},
		{name: "vi cookie preserves locale", cookie: &http.Cookie{Name: "rt_locale", Value: "vi"}, location: "/vi/providers"},
		{name: "en cookie", cookie: &http.Cookie{Name: "rt_locale", Value: "en"}, location: "/en/providers"},
		{name: "invalid cookie falls back to en", cookie: &http.Cookie{Name: "rt_locale", Value: "xx"}, location: "/en/providers"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.cookie != nil {
				req.AddCookie(tc.cookie)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			require.Equal(t, http.StatusFound, rec.Code)
			require.Equal(t, tc.location, rec.Header().Get("Location"))
		})
	}
}

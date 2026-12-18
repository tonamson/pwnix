package main

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

const localeCookieName = "rt_locale"

// preferredLocale returns the persisted UI locale from the rt_locale cookie.
// Only supported locales are accepted; anything else falls back to English.
func preferredLocale(r *http.Request) string {
	cookie, err := r.Cookie(localeCookieName)
	if err != nil {
		return "en"
	}
	switch cookie.Value {
	case "en", "vi":
		return cookie.Value
	default:
		return "en"
	}
}

func newStaticHandler(webFS fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		if clean == "/" {
			http.Redirect(w, r, "/"+preferredLocale(r)+"/providers", http.StatusFound)
			return
		}
		name := strings.TrimPrefix(clean, "/")
		for _, c := range []string{name, name + ".html", name + "/index.html"} {
			data, err := fs.ReadFile(webFS, c)
			if err != nil {
				continue
			}
			if ct := mime.TypeByExtension(path.Ext(c)); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	})
}

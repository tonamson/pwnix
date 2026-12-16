package main

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

func newStaticHandler(webFS fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		if clean == "/" {
			http.Redirect(w, r, "/en/providers", http.StatusFound)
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

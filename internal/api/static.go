package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// static serves the built web interface. Its pages have paths of their own, which
// all start with the same file.
func static(files fs.FS) http.Handler {
	types := map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		asset := strings.HasPrefix(name, "assets/")
		if !asset && path.Ext(name) == "" {
			name = "index.html"
		}
		data, err := fs.ReadFile(files, name)
		if err != nil && name == "index.html" {
			http.Error(w, "The web interface isn't part of this binary. Build it with: make build", http.StatusNotFound)
			return
		}
		kind, ok := types[path.Ext(name)]
		if err != nil || !ok {
			http.NotFound(w, r)
			return
		}
		if asset {
			// Their names change with their content.
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write(data) //nolint:gosec // a file of the build, not input
	})
}

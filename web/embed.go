// Package web holds the built web interface. `make build` creates it from src.
package web

import (
	"embed"
	"io/fs"
)

// Without a build, dist has only a hidden file, which lets this compile.
//
//go:embed all:dist
var dist embed.FS

// Files returns the files that browsers load.
func Files() fs.FS {
	files, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // only if the name were invalid
	}
	return files
}

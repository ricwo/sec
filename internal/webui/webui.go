// Package webui holds the page `sec ui` serves. Its source is in /ui; the built
// files in dist are committed, so building sec needs no JavaScript tools. Run
// `make ui` to rebuild them.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed dist
var dist embed.FS

// Files is the built page.
func Files() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // the directory is embedded above
	}
	return sub
}

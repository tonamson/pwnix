// Package buildinfo exposes immutable build metadata injected at build time
// with -ldflags "-X pwnix/internal/buildinfo.Version=...".
package buildinfo

// Build metadata variables. Override with:
//
//	go build -ldflags "-X pwnix/internal/buildinfo.Version=v1.0.0 \
//	  -X pwnix/internal/buildinfo.Commit=<sha> \
//	  -X pwnix/internal/buildinfo.Date=<rfc3339>"
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// Info is the public GET /api/v1/version payload. It intentionally contains
// only build metadata.
type Info struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

// Current returns the build metadata for this binary.
func Current() Info {
	version := Version
	if version == "" {
		version = "dev"
	}
	commit := Commit
	if commit == "" {
		commit = "unknown"
	}
	date := Date
	if date == "" {
		date = "unknown"
	}
	return Info{Version: version, Commit: commit, Date: date}
}

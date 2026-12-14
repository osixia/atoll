// Package buildinfo identifies the running Atoll binary without invoking a tool.
package buildinfo

import "runtime/debug"

// version is the version of the product, given at build by
// -ldflags "-X github.com/osixia/atoll/contracts/buildinfo.version=…"
// (scripts/version.sh, Makefile).
var version string

// Version is the version of the product the binary was built as; without
// one, as with go run, dev+ the revision Go recorded, with .modified when
// the tree held uncommitted changes.
func Version() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	revision, modified := "", false
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			if len(setting.Value) >= 12 {
				revision = setting.Value[:12]
			}
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if revision == "" {
		return ""
	}
	if modified {
		revision += ".modified"
	}
	return "dev+" + revision
}

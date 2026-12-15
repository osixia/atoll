package main

import (
	"testing"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/transferfiles"
)

// The settings of a person are all of their space but the islets, and a
// download in progress never leaves (ARCHITECTURE.md 8.6).
func TestPortableSelectedSettingsAndDownloads(t *testing.T) {
	p := policybundle.Person{SourceIslets: map[string]string{"debian": "islet-00000001"}}
	for _, c := range []struct {
		path     string
		settings bool
		want     bool
	}{
		{"preferences.json", true, true},
		{"displays.json", true, true},
		{"catalogs/abc/catalog.json", true, true},
		{"displays.json", false, false},
		{"downloads", true, false},
		{"downloads/image.qcow2", true, false},
		{"islets/islet-00000001/disk.qcow2", false, true},
		{"islets/islet-00000002/disk.qcow2", true, false},
	} {
		if got := portableSelected(transferfiles.File{Path: c.path}, p, c.settings, []string{"debian"}); got != c.want {
			t.Errorf("%s with settings %v: %v, want %v", c.path, c.settings, got, c.want)
		}
	}
	if !isDownload("downloads/x") || isDownload("downloadsx") {
		t.Fatal("isDownload")
	}
}

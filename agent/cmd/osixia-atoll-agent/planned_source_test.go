package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// The source of the installation plan holds until the MDM gives another
// one, and again once it gives none; one that no longer reads downloads
// nothing, rather than from the server of the system.
func TestPlannedSource(t *testing.T) {
	dir := t.TempDir()
	installed := filepath.Join(dir, "system.url")
	if err := os.WriteFile(installed, []byte("https://updates.example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "update-source.json")
	if s := plannedSource(path); s != (policy.UpdateSource{}) {
		t.Fatalf("without a plan: %+v", s)
	}
	planned, given := testMirror(t, "https://miroir.example.org/atoll"), testMirror(t, "https://autre.example.org")
	raw, err := json.Marshal(planned)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ops := systemOperations{planned: plannedSource(path)}
	mdm := policy.Computer{UpdateSource: &policy.Setting[policy.UpdateSource]{Value: given}, Locked: map[string]policy.Lock{"updateSource": policy.LockAll}}
	if ops.chosen(policy.Computer{}) != planned || ops.chosen(mdm) != given {
		t.Fatalf("%v, %v", ops.chosen(policy.Computer{}).URL, ops.chosen(mdm).URL)
	}
	// Not locked by the MDM, a value counts for nothing.
	mdm.Locked = nil
	if ops.chosen(mdm) != planned {
		t.Fatal("a source the MDM did not give")
	}
	for name, raw := range map[string]string{
		"cut": string(raw[:len(raw)/2]), "empty": "", "unknown field": `{"url":"https://miroir.example.org","authority":"","key":""}`,
		"in clear": `{"url":"http://miroir.example.org","authority":""}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		ops := systemOperations{planned: plannedSource(path)}
		source := ops.chosen(policy.Computer{})
		if _, err := chosenSystemOrigin(installed, source, []byte("publication")); err == nil || source.Host() != "" {
			t.Errorf("%s: downloads from elsewhere: %+v", name, source)
		}
	}
}

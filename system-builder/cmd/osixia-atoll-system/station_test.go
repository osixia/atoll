package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestStationPackages(t *testing.T) {
	paths := map[string]string{
		"osixia-atoll-station":   "station",
		"osixia-atoll-ui":        "ui",
		"osixia-atoll-fetch":     "fetch",
		"osixia-atoll-vm-portal": "portal",
		"osixia-atoll-desktop":   "desktop",
	}
	control := map[string]string{
		"station": "osixia-atoll-station\nosixia-atoll-ui (>= 0.1.0~dev), osixia-atoll-vm-portal, systemd",
		"ui":      "osixia-atoll-ui\nosixia-atoll-fetch, libc6 (>= 2.38)",
		"portal":  "osixia-atoll-vm-portal\nosixia-atoll-fetch",
		"fetch":   "osixia-atoll-fetch\n",
	}
	fields := func(path string) (string, error) { return control[path], nil }
	got, err := stationClosure(paths, fields)
	if err != nil || !slices.Equal(got, []string{"station", "ui", "portal", "fetch"}) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"osixia-atoll-desktop\n", "osixia-atoll-ui\nosixia-atoll-fetch | other"} {
		control["ui"] = bad
		if _, err := stationClosure(paths, fields); err == nil {
			t.Fatal(bad)
		}
	}
	control["ui"] = "osixia-atoll-ui\n"
	delete(paths, "osixia-atoll-vm-portal")
	if _, err := stationClosure(paths, fields); err == nil {
		t.Fatal("missing portal accepted")
	}
}

func TestStationDuplicate(t *testing.T) {
	dir := t.TempDir()
	for _, version := range []string{"1", "2"} {
		if err := os.WriteFile(filepath.Join(dir, "osixia-atoll-station_"+version+"_all.deb"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := stationPackages(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "multiple packages") {
		t.Fatal("expected duplicate error, got", err)
	}
}

func TestStationDebianControl(t *testing.T) {
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb unavailable")
	}
	dir := t.TempDir()
	control := filepath.Join(dir, "pkg", "DEBIAN")
	if err := os.MkdirAll(control, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"station", "vm-portal", "desktop"} {
		pkg := "osixia-atoll-" + name
		data := "Package: " + pkg + "\nVersion: 1.0~dev\nArchitecture: all\nMaintainer: Osixia <atoll@example.org>\nDescription: test\n"
		if name == "station" {
			data += "Depends: systemd, osixia-atoll-vm-portal (>= 1.0~dev)\n"
		}
		if err := os.WriteFile(filepath.Join(control, "control"), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
		if b, err := exec.Command("dpkg-deb", "--build", filepath.Dir(control), dir).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, b)
		}
	}
	got, err := stationPackages(context.Background(), dir)
	if err != nil || !slices.Equal(got, []string{filepath.Join(dir, "osixia-atoll-station_1.0~dev_all.deb"), filepath.Join(dir, "osixia-atoll-vm-portal_1.0~dev_all.deb")}) {
		t.Fatal(got, err)
	}
}

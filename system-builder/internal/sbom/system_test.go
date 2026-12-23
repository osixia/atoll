package sbom

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const atollLine = "installed\tosixia-atoll-ui\t1.2\tamd64\tosixia-atoll\t1.2\n"

func writeInventory(t *testing.T, tree, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(tree, "usr/share/doc", name, "sbom.cdx.json")
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSystemInventory(t *testing.T) {
	tree := t.TempDir()
	for _, name := range []string{"osixia-atoll-ui", "osixia-atoll-agent"} {
		b := New("application", name, "1.2")
		b.Components = []Component{
			{Type: "file", Name: "usr/bin/" + name, Hashes: []Digest{{"SHA-256", strings.Repeat("a", 64)}}},
			{Type: "library", Group: "go", Name: "stdlib", Version: "go1.26", PURL: "pkg:golang/golang.org/stdlib@go1.26"},
		}
		data, err := b.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		writeInventory(t, tree, name, data)
	}
	lines := []string{atollLine, strings.Replace(atollLine, "-ui", "-agent", 1),
		"installed\tlinux-image-amd64\t6.1-1+b1\tamd64\tlinux\t6.1-1\n",
		"config-files\tremoved\t1\tall\tremoved\t1\n"}
	data, err := System(tree, "2026.1", strings.Join(lines, ""), false)
	if err != nil {
		t.Fatal(err)
	}
	var b Document
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	if b.Metadata.Component.Version != "2026.1" || b.Metadata.Component.Type != "operating-system" || len(b.Components) != 6 {
		t.Fatalf("%+v", b)
	}
	kernel := b.Components[0]
	if kernel.Group != "deb" || kernel.Version != "6.1-1+b1" || kernel.Properties[2].Value != "6.1-1" || b.Components[3].Group != "go" || b.Components[4].Group != "osixia-atoll-agent" {
		t.Fatal(b.Components)
	}
	again, err := System(tree, "2026.1", lines[2]+lines[1]+lines[0], false)
	if err != nil || !bytes.Equal(again, data) {
		t.Fatal("unstable inventory", err)
	}
}

func TestSystemRefusesIncompleteInventory(t *testing.T) {
	tree := t.TempDir()
	if _, err := System(tree, "1", atollLine, false); err == nil {
		t.Fatal("missing inventory accepted")
	}
	if data, err := System(tree, "1", atollLine, true); err != nil || !bytes.Contains(data, []byte("missing")) {
		t.Fatal("development omission not marked", err)
	}
	for _, line := range []string{"", "installed\tx", strings.Replace(atollLine, "installed", "unpacked", 1), strings.Replace(atollLine, "-ui", "-../x", 1), atollLine + atollLine} {
		if _, err := System(tree, "1", line, true); err == nil {
			t.Fatalf("accepted %q", line)
		}
	}
	for _, bad := range []Document{New("application", "osixia-atoll-ui", "1.3"), New("application", "osixia-atoll-agent", "1.2"), New("application", "osixia-atoll-ui", "1.2")} {
		if bad.Metadata.Component.Version == "1.2" && bad.Metadata.Component.Name == "osixia-atoll-ui" {
			bad.Components = []Component{{Type: "file", Name: "../outside"}}
		}
		data, err := bad.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		writeInventory(t, tree, "osixia-atoll-ui", data)
		if _, err := System(tree, "1", atollLine, true); err == nil {
			t.Fatal("bad inventory accepted")
		}
	}
}

func TestTargetPackageQuery(t *testing.T) {
	if _, err := exec.LookPath("dpkg-query"); err != nil {
		t.Skip("dpkg-query unavailable")
	}
	tree := t.TempDir()
	status := "Package: example\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1:2.0-1+b1\nSource: example-src (1:2.0-1)\nMaintainer: Osixia <atoll@example.org>\nDescription: test\n\n"
	if err := os.WriteFile(filepath.Join(tree, "status"), []byte(status), 0644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("dpkg-query", "--admindir="+tree, "-W", "-f="+QueryFormat).Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "installed\texample\t1:2.0-1+b1\tamd64\texample-src\t1:2.0-1\n" {
		t.Fatalf("%q", out)
	}
	if _, err := System(tree, "1", string(out), false); err != nil {
		t.Fatal(err)
	}
}

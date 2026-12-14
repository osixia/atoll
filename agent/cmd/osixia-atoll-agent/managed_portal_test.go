package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortalPolicyRevokesOpenPage(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "destroyed")
	virsh := `#!/bin/sh
case "$4" in
    domstats) printf "Domain: 'osixia-atoll-portal'\n  state.state=%s\n  state.reason=1\n" "$PORTAL_TEST_STATE" ;;
    destroy) touch "$PORTAL_TEST_MARKER" ;;
    *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(virsh), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("PORTAL_TEST_MARKER", marker)

	// A VM libvirt says is off is left alone.
	t.Setenv("PORTAL_TEST_STATE", "5")
	(&portalVM{}).close()
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a stopped portal VM was destroyed")
	}
	t.Setenv("PORTAL_TEST_STATE", "1")

	refused := false
	p := &portalVM{open: true, display: &isletPilotDisplay{enabled: true}, refused: func() bool { return refused }}
	p.closeIfRefused()
	if !p.isOpen() || !p.display.enabled {
		t.Fatal("the allowed page was closed")
	}
	refused = true
	p.closeIfRefused()
	if p.isOpen() || p.display.enabled {
		t.Fatal("the forbidden page stayed open")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the portal VM was not stopped: %v", err)
	}
	if err := p.openPage(context.Background(), "http://example.test/"); err == nil {
		t.Fatal("the forbidden page reopened")
	}
}

// The snapshot is found by its exact name, not inside another one.
func TestHasLine(t *testing.T) {
	if !hasLine([]byte("first\nready\n"), "ready") || !hasLine([]byte(" ready \n"), "ready") {
		t.Fatal("the line was not found")
	}
	if hasLine([]byte("not-ready\nready-old\n"), "ready") || hasLine(nil, "ready") {
		t.Fatal("a line that only contains the value matched")
	}
}

// The address goes to the VM as one line of its variables: only plain HTTP,
// bounded, without a line break that would add a variable.
func TestPortalAddress(t *testing.T) {
	for _, ok := range []string{"http://detectportal.firefox.com/success.txt", "http://a.example/test?x=1"} {
		if _, err := portalAddress(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://a.example/", "file:///etc/passwd", "http://", "http://a.example/\nprofile=x", "http://a.example/\r", "http://a.example/" + strings.Repeat("a", 600)} {
		if _, err := portalAddress(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPortalOpening(t *testing.T) {
	entry, err := portalOpening("42", [][2]string{{"profile", "portal"}, {"start_url", "http://a.example/"}})
	if err != nil || len(entry) != portalVars || !bytes.HasPrefix(entry, []byte("42\nprofile=portal\nstart_url=http://a.example/\n\n")) {
		t.Fatalf("entry %q, %v", entry[:60], err)
	}
	if _, err := portalOpening("1", [][2]string{{"start_url", "a\nb"}}); err == nil {
		t.Fatal("a line break in a value accepted")
	}
}

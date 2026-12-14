package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/netvm"
)

// The NetworkManager of the computer gets the test of the policy, read
// again only when it changed; without test, none.
func TestHostConnectivityFollowsThePolicy(t *testing.T) {
	dir := t.TempDir()
	connectivityConf = filepath.Join(dir, "NetworkManager/conf.d/91-osixia-atoll-connectivity.conf")
	if err := os.Mkdir(filepath.Join(dir, "NetworkManager"), 0o755); err != nil {
		t.Fatal(err)
	}
	reloads := 0
	h := &hostConnectivity{on: true, reload: func(context.Context) error { reloads++; return nil }}
	r := netvm.Rules{PortalURL: "http://a.example/test", PortalAnswer: "ok"}
	for range 2 {
		if err := h.apply(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(connectivityConf); string(b) != "[connectivity]\nenabled=true\nuri=http://a.example/test\nresponse=ok\ninterval=300\n" || reloads != 1 {
		t.Fatalf("%q, %d reloads", b, reloads)
	}
	if err := h.apply(context.Background(), netvm.Rules{}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(connectivityConf); string(b) != "[connectivity]\nenabled=false\n" || reloads != 2 {
		t.Fatalf("%q, %d reloads", b, reloads)
	}
	if info, err := os.Stat(connectivityConf); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("not readable by all: %v %v", info.Mode(), err)
	}
	// The Osixia Atoll session over, in an added session: the file goes,
	// the Linux keeps its own test; back, the test of the policy again.
	if err := h.setOn(context.Background(), false, r); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(connectivityConf); !os.IsNotExist(err) || reloads != 3 {
		t.Fatalf("the file stays off the session: %v, %d reloads", err, reloads)
	}
	if err := h.setOn(context.Background(), true, r); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(connectivityConf); !strings.Contains(string(b), "enabled=true") || reloads != 4 {
		t.Fatalf("%q, %d reloads", b, reloads)
	}
}

// Started off a session, the agent takes away the file an earlier one left.
func TestHostConnectivityOffTakesAwayAnEarlierFile(t *testing.T) {
	dir := t.TempDir()
	connectivityConf = filepath.Join(dir, "NetworkManager/conf.d/91-osixia-atoll-connectivity.conf")
	if err := os.MkdirAll(filepath.Dir(connectivityConf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(connectivityConf, []byte("[connectivity]\nenabled=false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &hostConnectivity{reload: func(context.Context) error { return nil }}
	if err := h.apply(context.Background(), netvm.Rules{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(connectivityConf); !os.IsNotExist(err) {
		t.Fatalf("an earlier file kept: %v", err)
	}
}

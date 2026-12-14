package main

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The layout is kept as it is, 64 KiB at most, on our ISO only.
func TestDisplays(t *testing.T) {
	d := &displays{path: filepath.Join(t.TempDir(), "displays.json")}
	base := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	call := withDisplays(base, d, true)
	ctx := context.Background()
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_READ_DISPLAYS}); r.Error != "" || len(r.Displays) != 0 {
		t.Fatalf("read before any: %v", r)
	}
	layout := []byte(`{"layouts":{}}`)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_DISPLAYS, Displays: layout}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_READ_DISPLAYS}); !bytes.Equal(r.Displays, layout) {
		t.Fatalf("read %q", r.Displays)
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_DISPLAYS, Displays: make([]byte, maxDisplays+1)}); r.Error == "" {
		t.Fatal("too large kept")
	}
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_READ_DISPLAYS}); !bytes.Equal(r.Displays, layout) {
		t.Fatal("layout lost by a refusal")
	}
	if r := withDisplays(base, d, false)(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_READ_DISPLAYS}); r.Error == "" || len(r.Displays) != 0 {
		t.Fatal("served in an added session")
	}
}

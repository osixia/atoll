package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The retention is written for journald, reloaded and applied at once only
// when it changes; unchanged at the start, journald read it then; a failed
// reload is tried again; never through a link, never a value not offered.
func TestJournalRetention(t *testing.T) {
	dir := t.TempDir()
	days := 365
	var calls []string
	reloadErr := error(nil)
	r := &journalRetention{path: filepath.Join(dir, "91-osixia-atoll-retention.conf"), days: func() int { return days },
		reload: func(context.Context) error { calls = append(calls, "reload"); return reloadErr },
		vacuum: func(_ context.Context, d int) error { calls = append(calls, "vacuum"); return nil }}
	ctx := context.Background()
	read := func() string {
		data, err := os.ReadFile(r.path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	r.apply(ctx)
	if !strings.Contains(read(), "[Journal]\nMaxRetentionSec=365d\n") || strings.Join(calls, ",") != "reload,vacuum" {
		t.Fatalf("first: %q %v", read(), calls)
	}
	if info, _ := os.Stat(r.path); info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", info.Mode())
	}
	calls = nil
	r.apply(ctx)
	if len(calls) != 0 {
		t.Fatalf("unchanged: %v", calls)
	}
	// A new start of the agent, the file kept: journald read it.
	r.loaded = 0
	r.apply(ctx)
	if len(calls) != 0 {
		t.Fatalf("start: %v", calls)
	}
	days, reloadErr = 90, errors.New("refused")
	r.apply(ctx)
	if !strings.Contains(read(), "MaxRetentionSec=90d\n") || strings.Join(calls, ",") != "reload" {
		t.Fatalf("reload failed: %q %v", read(), calls)
	}
	calls, reloadErr = nil, nil
	r.apply(ctx)
	if strings.Join(calls, ",") != "reload,vacuum" {
		t.Fatalf("tried again: %v", calls)
	}
	calls, days = nil, 30
	r.apply(ctx)
	if len(calls) != 0 || !strings.Contains(read(), "=90d\n") {
		t.Fatalf("not offered: %q %v", read(), calls)
	}
	days = 180
	os.Remove(r.path)
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), r.path); err != nil {
		t.Fatal(err)
	}
	r.apply(ctx)
	if len(calls) != 0 {
		t.Fatalf("through a link: %v", calls)
	}
	if _, err := os.Lstat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Fatal("written through a link")
	}
}

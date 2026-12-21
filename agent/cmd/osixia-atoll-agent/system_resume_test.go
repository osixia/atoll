package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/upower"
)

type interruptedSystemReader struct{}

func (interruptedSystemReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestSystemResume(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("fallback=%t", fallback), func(t *testing.T) {
			ctx := t.Context()
			root := filepath.Join(t.TempDir(), "resume")
			const name = "uki/image"
			const content = "abcdefghij"
			hash := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
			calls := 0
			get := func(_ context.Context, file string, limit, offset int64) (io.ReadCloser, int64, error) {
				calls++
				if file != name || limit != 16 {
					t.Fatal(file, limit)
				}
				switch calls {
				case 1:
					if offset != 0 {
						t.Fatal(offset)
					}
					return io.NopCloser(io.MultiReader(strings.NewReader(content[:4]), interruptedSystemReader{})), 0, nil
				case 2:
					if offset != 4 {
						t.Fatal(offset)
					}
					if fallback {
						offset = 0
					}
					return io.NopCloser(strings.NewReader(content[offset:])), offset, nil
				default:
					t.Fatal("downloaded a complete file twice")
					return nil, 0, nil
				}
			}
			start := func(doc string) *systemResume {
				r := &systemResume{root: root, get: get, valid: func() bool { return true }}
				if err := r.start([]byte(doc)); err != nil {
					t.Fatal(err)
				}
				return r
			}
			r := start("one")
			if err := r.transfer(ctx, t.TempDir(), name, 16, hash); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal(err)
			}
			for _, credit := range []int64{4, 10} {
				r = start("one")
				if got := r.credit(name, 16); got != credit {
					t.Fatal(got)
				}
				dir := t.TempDir()
				if err := r.transfer(ctx, dir, name, 16, hash); err != nil {
					t.Fatal(err)
				}
				if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != content {
					t.Fatal(string(b), err)
				}
				if err := os.RemoveAll(dir); err != nil {
					t.Fatal(err)
				}
			}
			if calls != 2 {
				t.Fatal(calls)
			}
			if err := os.WriteFile(r.path(name), []byte("abcdefghix"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := r.transfer(ctx, t.TempDir(), name, 16, hash); err == nil {
				t.Fatal("altered file accepted")
			}
			if err := os.WriteFile(r.path(name)+".part", []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			start("two")
			if _, err := os.Stat(r.dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("old version retained", err)
			}
		})
	}
}

func TestSystemResumeRefusesLinksAndRevocation(t *testing.T) {
	r := &systemResume{root: filepath.Join(t.TempDir(), "cache"), valid: func() bool { return true }}
	if err := r.start([]byte("one")); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(victim, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	part := r.path("object") + ".part"
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		if err := link(victim, part); err != nil {
			t.Fatal(err)
		}
		if err := r.transfer(t.Context(), t.TempDir(), "object", 10, ""); err == nil {
			t.Fatal("link accepted")
		}
		if err := os.Remove(part); err != nil {
			t.Fatal(err)
		}
	}
	r.valid = func() bool { return false }
	if err := r.transfer(t.Context(), t.TempDir(), "object", 10, ""); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Exercise the actual archive representation even on development systems
// whose OSTree lacks the signing backend used in TestSecondSystemDeployment.
func TestSystemResumeArchive(t *testing.T) {
	if _, err := exec.LookPath("ostree"); err != nil {
		t.Skip("requires ostree")
	}
	ctx := t.Context()
	src, dst, tree := t.TempDir(), t.TempDir(), t.TempDir()
	run := func(repo string, args ...string) string {
		cmd := exec.CommandContext(ctx, "ostree", append(args, "--repo="+repo)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal(args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	for _, repo := range []string{src, dst} {
		run(repo, "init", "--mode=archive")
	}
	if err := os.WriteFile(filepath.Join(tree, "file"), []byte(strings.Repeat("data", 1024)), 0600); err != nil {
		t.Fatal(err)
	}
	commit := run(src, "commit", "--generate-sizes", "--branch=test", "--tree=dir="+tree, "--subject=test")
	objects, err := signedInventory(ctx, src, commit)
	if err != nil {
		t.Fatal(err)
	}
	cut, resumed := false, false
	r := &systemResume{root: filepath.Join(t.TempDir(), "cache"), valid: func() bool { return true },
		get: func(_ context.Context, name string, limit, offset int64) (io.ReadCloser, int64, error) {
			data, err := os.ReadFile(filepath.Join(src, name))
			if err != nil || int64(len(data)) != limit {
				t.Fatal(name, len(data), limit, err)
			}
			if strings.HasSuffix(name, ".filez") {
				if !cut {
					cut = true
					return io.NopCloser(io.MultiReader(strings.NewReader(string(data[:5])), interruptedSystemReader{})), 0, nil
				}
				if offset != 5 {
					t.Fatal(offset)
				}
				resumed = true
			}
			return io.NopCloser(strings.NewReader(string(data[offset:]))), offset, nil
		}}
	if err := r.start([]byte(commit)); err != nil {
		t.Fatal(err)
	}
	for _, obj := range objects {
		want := obj.sum
		if obj.ext == "filez" {
			want = ""
		}
		send := func() error { return r.transfer(ctx, dst, obj.relative(), obj.archived, want) }
		err := send()
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = send()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !resumed {
		t.Fatal("missing compressed object")
	}
	if err := os.RemoveAll(r.root); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join("objects", commit[:2], commit[2:]+".commit")
	content, err := os.ReadFile(filepath.Join(src, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dst, name)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, name), content, 0600); err != nil {
		t.Fatal(err)
	}
	run(dst, "fsck", "--quiet")
}

// A stalled download has no next chunk on which to recheck the battery.
func TestLowBatteryStopsTransferAndResumes(t *testing.T) {
	var ops systemOperations
	battery, _, _ := testGuard(t)
	battery.onLow = ops.stopTransfer
	battery.Update(onBattery(60))
	ctx, finish, ok := ops.begin(t.Context(), time.Minute, true)
	if !ok {
		t.Fatal("transfer unavailable")
	}
	const name = "uki/image"
	const content = "abcdefghij"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	root := filepath.Join(t.TempDir(), "resume")
	valid := func() bool { return !battery.isLow() }
	r := &systemResume{root: root, valid: valid}
	if err := r.start([]byte("manifest")); err != nil {
		t.Fatal(err)
	}
	in, out := io.Pipe()
	defer out.Close()
	r.get = func(ctx context.Context, _ string, _, _ int64) (io.ReadCloser, int64, error) {
		context.AfterFunc(ctx, func() { in.CloseWithError(context.Canceled) })
		return in, 0, nil
	}
	dir := t.TempDir()
	done := make(chan error, 1)
	go func() { done <- r.transfer(ctx, dir, name, 16, hash) }()
	if _, err := io.WriteString(out, content[:4]); err != nil {
		t.Fatal(err)
	}
	battery.Update(onBattery(15))
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("published partial file")
		}
	case <-time.After(2 * time.Second):
		finish()
		t.Fatal("still waiting on the network")
	}
	finish()
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Fatal("interrupted payload published")
	}
	battery.Update(upower.Reading{Measured: true, OnMains: true, Percentage: 15})
	resumed := &systemResume{root: root, valid: valid, get: func(_ context.Context, _ string, _, offset int64) (io.ReadCloser, int64, error) {
		if offset != 4 {
			t.Fatalf("resumed at %d", offset)
		}
		return io.NopCloser(strings.NewReader(content[offset:])), offset, nil
	}}
	if err := resumed.start([]byte("manifest")); err != nil {
		t.Fatal(err)
	}
	if err := resumed.transfer(t.Context(), dir, name, 16, hash); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != content {
		t.Fatal("bad resumed content", err)
	}
}

func TestLowBatteryLeavesSearchAndHandOffAlone(t *testing.T) {
	for _, transfer := range []bool{false, true} {
		var ops systemOperations
		ctx, finish, ok := ops.begin(t.Context(), time.Minute, transfer)
		if !ok {
			t.Fatal("operation unavailable")
		}
		if transfer {
			ops.endTransfer()
		}
		ops.stopTransfer()
		if ctx.Err() != nil {
			t.Fatal("interrupted a check or an isolated service")
		}
		ops.stop()
		if ctx.Err() == nil {
			t.Fatal("space closure ignored")
		}
		finish()
	}
}

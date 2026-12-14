package spacemove

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCopyOutPublishesOnlyACompleteCopy(t *testing.T) {
	dir := t.TempDir()
	from := filepath.Join(dir, "vault")
	final := filepath.Join(dir, "clear")
	stage := filepath.Join(dir, "stage")
	for _, p := range []string{from, stage, filepath.Join(final, agentDirectory), filepath.Join(from, agentDirectory)} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(from, "document"), []byte("work"), 0600)
	os.WriteFile(filepath.Join(from, agentDirectory, "settings"), []byte("root only"), 0600)
	os.Symlink(filepath.Join(from, "document"), filepath.Join(from, "link"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := CopyOut(ctx, from, stage, final, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if Pending(final) {
		t.Fatal("partial copy published")
	}
	if err := CopyOut(context.Background(), from, stage, final, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(from, "document")); string(b) != "work" {
		t.Fatal("source removed")
	}
	if Pending(final) {
		t.Fatal("copy published before commit")
	}
	if _, err := os.Stat(filepath.Join(stage, agentDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("private agent files copied")
	}
	backup, err := PublishOut(stage, final)
	if err != nil {
		t.Fatal(err)
	}
	if backup == "" || !Pending(final) {
		t.Fatal("copy missing")
	}
	if b, _ := os.ReadFile(filepath.Join(final, "link")); string(b) != "work" {
		t.Fatal("internal link not rebased")
	}
	if b, _ := os.ReadFile(filepath.Join(from, "document")); string(b) != "work" {
		t.Fatal("source lost after publication")
	}
}

func TestPublishOutRefusesUnsettledClearData(t *testing.T) {
	dir := t.TempDir()
	final := filepath.Join(dir, "clear")
	stage := filepath.Join(dir, "stage")
	os.Mkdir(final, 0700)
	os.Mkdir(stage, 0700)
	os.WriteFile(filepath.Join(final, "work"), []byte("keep"), 0600)
	if _, err := PublishOut(stage, final); err == nil {
		t.Fatal("overwrote pending work")
	}
	if b, _ := os.ReadFile(filepath.Join(final, "work")); string(b) != "keep" {
		t.Fatal("pending work lost")
	}
}

func BenchmarkCopyOut(b *testing.B) {
	dir := b.TempDir()
	from := filepath.Join(dir, "vault")
	os.Mkdir(from, 0700)
	data := make([]byte, 1<<20)
	f, err := os.Create(filepath.Join(from, "disk.raw"))
	if err != nil {
		b.Fatal(err)
	}
	for range 64 {
		if _, err := f.Write(data); err != nil {
			b.Fatal(err)
		}
	}
	f.Sync()
	f.Close()
	b.SetBytes(64 << 20)
	b.ResetTimer()
	for range b.N {
		stage, err := os.MkdirTemp(dir, "stage-")
		if err != nil {
			b.Fatal(err)
		}
		if err := CopyOut(context.Background(), from, stage, filepath.Join(dir, "clear"), nil); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		os.RemoveAll(stage)
		b.StartTimer()
	}
}

func TestCopyOutRebasesDisksAfterPublication(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	from := filepath.Join(dir, "vault")
	stage := filepath.Join(dir, "stage")
	final := filepath.Join(dir, "clear")
	for _, p := range []string{from, stage} {
		os.Mkdir(p, 0700)
	}
	base := filepath.Join(from, "base.qcow2")
	top := filepath.Join(from, "top.qcow2")
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(qemuImg, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %s %v", args, out, err)
		}
	}
	run("create", "-f", "qcow2", base, "16M")
	run("create", "-f", "qcow2", "-F", "qcow2", "-b", base, top)
	if err := CopyOut(context.Background(), from, stage, final, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOut(stage, final); err != nil {
		t.Fatal(err)
	}
	run("check", "-f", "qcow2", filepath.Join(final, "top.qcow2"))
	out, err := exec.Command(qemuImg, "info", "--output=json", "-f", "qcow2", filepath.Join(final, "top.qcow2")).Output()
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Backing string `json:"backing-filename"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		t.Fatal(err)
	}
	if info.Backing != filepath.Join(final, "base.qcow2") {
		t.Fatalf("backing: %s", info.Backing)
	}
}

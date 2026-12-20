package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The settings follow the space: in clear without vault, carried into the
// vault once it opens, none while it is closed.
func TestPersonalSpace(t *testing.T) {
	root := t.TempDir()
	state := &agentv1.VaultState{Available: true}
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState { return state })
	p.clear, p.vaults = filepath.Join(root, "people"), filepath.Join(root, "spaces")
	for _, dir := range []string{filepath.Join(p.clear, "p1"), filepath.Join(p.vaults, "p1")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var files personaldir.Files
	reloads := 0
	p.reload = []func(personaldir.Files){func(f personaldir.Files) { files, reloads = f, reloads+1 }}
	ctx := context.Background()

	if !p.beforeFirstOpening() {
		t.Fatal("first opening already consumed")
	}
	// Without vault: the space in clear.
	p.follow(ctx)
	if reloads != 1 || files.Write(archipelagosFile, []byte("kept")) != nil {
		t.Fatalf("clear: %d reloads", reloads)
	}
	p.follow(ctx)
	if reloads != 1 {
		t.Fatal("read again without a change")
	}
	// The vault made and open: what was kept goes along.
	state = &agentv1.VaultState{Available: true, Exists: true, Open: true}
	p.follow(ctx)
	if b, err := files.Read(archipelagosFile, 64); reloads != 2 || err != nil || string(b) != "kept" {
		t.Fatalf("vault: %q, %v, %d reloads", b, err, reloads)
	}
	if _, err := os.Stat(filepath.Join(p.vaults, "p1", personaldir.Name, archipelagosFile)); err != nil {
		t.Fatal(err)
	}
	// Nothing of it left in clear.
	if _, err := os.Lstat(filepath.Join(p.clear, "p1", personaldir.Name)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("settings left in clear: %v", err)
	}
	// Closed: none, the values of the computer.
	state = &agentv1.VaultState{Available: true, Exists: true}
	p.follow(ctx)
	if p.beforeFirstOpening() {
		t.Fatal("closing the vault restored the first keyboard exception")
	}
	if _, err := files.Read(archipelagosFile, 64); reloads != 3 || !errors.Is(err, fs.ErrNotExist) || !errors.Is(files.Write(archipelagosFile, nil), personaldir.ErrClosed) {
		t.Fatalf("closed: %v, %d reloads", err, reloads)
	}
}

// A reload may ask whether the space is open (the rules of the network, the
// Bluetooth) without waiting for the follow that calls it.
func TestPersonalSpaceReloadAsksOpen(t *testing.T) {
	root := t.TempDir()
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState { return &agentv1.VaultState{Available: true} })
	p.clear, p.vaults = filepath.Join(root, "people"), filepath.Join(root, "spaces")
	if err := os.MkdirAll(filepath.Join(p.clear, "p1"), 0o700); err != nil {
		t.Fatal(err)
	}
	open := false
	p.reload = []func(personaldir.Files){func(personaldir.Files) { open = p.Open() && p.Files() != nil }}
	done := make(chan struct{})
	go func() { p.follow(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow waits for itself")
	}
	if !open {
		t.Fatal("not open in the reload")
	}
}

func TestPersonalSpaceRemovalCarriesPrivateSettings(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	state := &agentv1.VaultState{Available: true, Exists: true, Open: true}
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState { return state })
	p.clear, p.vaults = filepath.Join(root, "people"), filepath.Join(root, "spaces")
	for _, dir := range []string{filepath.Join(p.clear, "p1"), filepath.Join(p.vaults, "p1")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var files personaldir.Files
	p.reload = []func(personaldir.Files){func(next personaldir.Files) { files = next }}
	p.follow(ctx)
	if err := files.Write("rules.json", []byte("kept")); err != nil {
		t.Fatal(err)
	}
	release, err := p.prepareRemoval(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Open() {
		t.Fatal("readers not released before unmount")
	}
	state = &agentv1.VaultState{Available: true}
	release()
	p.follow(ctx)
	if b, err := files.Read("rules.json", 64); err != nil || string(b) != "kept" {
		t.Fatalf("settings: %s %v", b, err)
	}
}

func TestPersonalSpacePauseKeepsTheSameSettings(t *testing.T) {
	ctx := context.Background()
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState {
		return &agentv1.VaultState{Available: true, Exists: true, Open: true}
	})
	p.vaults = t.TempDir()
	if err := os.Mkdir(filepath.Join(p.vaults, "p1"), 0700); err != nil {
		t.Fatal(err)
	}
	reloads := 0
	var files personaldir.Files
	p.reload = []func(personaldir.Files){func(f personaldir.Files) { files = f; reloads++ }}
	p.follow(ctx)
	if err := files.Write("rules.pb", []byte("kept")); err != nil {
		t.Fatal(err)
	}
	before := files
	p.SetPaused(true)
	p.follow(ctx)
	p.reloadCurrent()
	if !p.Open() || p.Files() != before || reloads != 1 {
		t.Fatal("pausing replaced the person's settings by defaults")
	}
	if _, err := files.Read("rules.pb", 64); !errors.Is(err, personaldir.ErrPaused) {
		t.Fatalf("read paused settings: %v", err)
	}
	if err := files.Write("rules.pb", []byte("changed")); !errors.Is(err, personaldir.ErrPaused) {
		t.Fatalf("write paused settings: %v", err)
	}
	if _, err := p.referenceSpace("p1"); !errors.Is(err, personaldir.ErrPaused) {
		t.Fatalf("private image access: %v", err)
	}
	if _, err := p.prepareRemoval(ctx); !errors.Is(err, personaldir.ErrPaused) {
		t.Fatalf("vault removal: %v", err)
	}
	p.SetPaused(false)
	if b, err := files.Read("rules.pb", 64); err != nil || string(b) != "kept" || reloads != 2 || files != before {
		t.Fatalf("resumed settings: %q, %v, %d reloads", b, err, reloads)
	}
	if err := files.Write("rules.pb", []byte("after")); err != nil {
		t.Fatal(err)
	}
	if err := p.dir.Close(); err != nil {
		t.Fatal(err)
	}
}

// The service of the vaults not answering, the vault is not known: closed,
// even with a space in clear left beside it, which never opens in its place.
func TestPersonalSpaceVaultNotKnown(t *testing.T) {
	root := t.TempDir()
	state := &agentv1.VaultState{}
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState { return state })
	p.clear, p.vaults = filepath.Join(root, "people"), filepath.Join(root, "spaces")
	if err := os.MkdirAll(filepath.Join(p.clear, "p1", personaldir.Name), 0o700); err != nil {
		t.Fatal(err)
	}
	p.follow(context.Background())
	if p.Open() {
		t.Fatal("open while the vault is not known")
	}
}

// A vault opened at a start, the space in clear left from before: its
// settings are carried, the vault's own kept, then removed from clear; a
// managed islet not carried yet stays there, and goes at the next time.
func TestPersonalSpaceRetiresTheSpaceInClear(t *testing.T) {
	root := t.TempDir()
	state := &agentv1.VaultState{Available: true, Exists: true, Open: true}
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState { return state })
	p.clear, p.vaults = filepath.Join(root, "people"), filepath.Join(root, "spaces")
	old, vault := filepath.Join(p.clear, "p1", personaldir.Name), filepath.Join(p.vaults, "p1", personaldir.Name)
	islet := filepath.Join(old, "islets", "islet-00000001")
	for _, dir := range []string{islet, filepath.Join(old, "islets", "islet-00000002"), vault} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for path, data := range map[string]string{
		filepath.Join(old, "wifi.pb"): "clear", filepath.Join(old, archipelagosFile): "clear",
		filepath.Join(vault, archipelagosFile): "vault", filepath.Join(islet, "disk.qcow2"): "disk",
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(old, "link")); err != nil {
		t.Fatal(err)
	}
	p.follow(context.Background())
	for name, want := range map[string]string{"wifi.pb": "clear", archipelagosFile: "vault"} {
		if b, err := os.ReadFile(filepath.Join(vault, name)); err != nil || string(b) != want {
			t.Fatalf("%s in the vault: %q, %v", name, b, err)
		}
	}
	for _, gone := range []string{"wifi.pb", archipelagosFile, "link", filepath.Join("islets", "islet-00000002")} {
		if _, err := os.Lstat(filepath.Join(old, gone)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s left in clear: %v", gone, err)
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "kept" {
		t.Fatal("the target of a link removed")
	}
	if _, err := os.Stat(filepath.Join(islet, "disk.qcow2")); err != nil {
		t.Fatalf("an islet not carried removed: %v", err)
	}
	// Carried since: the next time, nothing left.
	if err := os.Remove(filepath.Join(islet, "disk.qcow2")); err != nil {
		t.Fatal(err)
	}
	vaultDir, err := personaldir.OpenReadOnly(filepath.Join(p.vaults, "p1"), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer vaultDir.Close()
	if err := personaldir.Retire(filepath.Join(p.clear, "p1"), os.Getuid(), vaultDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(old); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("folder left in clear: %v", err)
	}
}

// Before the vault closes, the folder of the space is let go, the settings
// those of the computer; after, followed again: in the vault still open
// when it did not close.
func TestPersonalSpaceReleaseForTheClosing(t *testing.T) {
	root := t.TempDir()
	state := &agentv1.VaultState{Available: true, Exists: true, Open: true}
	p := newPersonalSpace(os.Getuid(), func() string { return "p1" }, func(context.Context) *agentv1.VaultState { return state })
	p.clear, p.vaults = filepath.Join(root, "people"), filepath.Join(root, "spaces")
	for _, dir := range []string{filepath.Join(p.clear, "p1"), filepath.Join(p.vaults, "p1")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var files personaldir.Files
	p.reload = []func(personaldir.Files){func(f personaldir.Files) { files = f }}
	ctx := context.Background()
	p.follow(ctx)
	if !p.Open() {
		t.Fatal("vault not followed")
	}
	done := p.release(ctx)
	if p.Open() || !errors.Is(files.Write(archipelagosFile, nil), personaldir.ErrClosed) {
		t.Fatal("space still held for the closing")
	}
	// Not closed: the vault again.
	done()
	if !p.Open() || files.Write(archipelagosFile, []byte("x")) != nil {
		t.Fatal("vault not followed again")
	}
	// Closed: none.
	done = p.release(ctx)
	state = &agentv1.VaultState{Available: true, Exists: true}
	done()
	if p.Open() {
		t.Fatal("closed vault followed")
	}
}

package spacemove

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

type machines struct {
	ids, open []string
}

func (m *machines) Using(context.Context, string) ([]string, []string, error) {
	return m.ids, m.open, nil
}

func TestMove(t *testing.T) {
	base := t.TempDir()
	from, to := filepath.Join(base, "space"), filepath.Join(base, "vault")
	os.MkdirAll(filepath.Join(from, "islets", "debian"), 0o700)
	os.Mkdir(to, 0o700)
	os.WriteFile(filepath.Join(from, "preferences.json"), []byte(`{"theme":"dark"}`), 0o600)
	// A sparse file: a few bytes at its end.
	sparse := filepath.Join(from, "islets", "debian", "uefi-vars.fd")
	f, _ := os.Create(sparse)
	f.WriteAt([]byte("end"), 64<<20)
	f.Close()
	os.Symlink("preferences.json", filepath.Join(from, "link"))
	m := &machines{ids: []string{"debian"}, open: []string{"debian"}}
	if err := Move(context.Background(), m, from, to, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("open islet: %v", err)
	}
	if !Pending(from) || Pending(to) {
		t.Fatal("moved while open")
	}
	m.open = nil
	var told []int64
	if err := Move(context.Background(), m, from, to, func(done, total int64) { told = append(told, done) }); err != nil {
		t.Fatal(err)
	}
	if Pending(from) {
		t.Fatal("left behind")
	}
	if b, _ := os.ReadFile(filepath.Join(to, "preferences.json")); string(b) != `{"theme":"dark"}` {
		t.Fatalf("preferences: %q", b)
	}
	info, err := os.Stat(filepath.Join(to, "islets", "debian", "uefi-vars.fd"))
	if err != nil || info.Size() != 64<<20+3 || info.Sys().(*syscall.Stat_t).Blocks*512 > 1<<20 {
		t.Fatalf("sparse file: %v %v", info, err)
	}
	if link, _ := os.Readlink(filepath.Join(to, "link")); link != "preferences.json" {
		t.Fatalf("link: %q", link)
	}
}

// The agent has already carried its settings. Its protected source must not
// block the copy or its cleanup, and its destination must not be overwritten
// or traversed by the disk inspection. This also holds on a retry.
func TestMoveLeavesAgentSettings(t *testing.T) {
	base := t.TempDir()
	from, to := filepath.Join(base, "clear"), filepath.Join(base, "vault")
	for _, space := range []string{from, to} {
		private := filepath.Join(space, agentDirectory)
		if err := os.MkdirAll(private, 0o700); err != nil {
			t.Fatal(err)
		}
		// Invalid QCOW2: traversing this folder during rebase would fail.
		if err := os.WriteFile(filepath.Join(private, "private.qcow2"), []byte(space), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(private, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(private, 0o700)
	}
	if Pending(from) {
		t.Fatal("agent settings alone request a move")
	}
	if err := os.WriteFile(filepath.Join(from, "preferences.json"), []byte("preferences"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !Pending(from) {
		t.Fatal("personal files not detected")
	}
	for range 2 {
		if err := Move(context.Background(), &machines{}, from, to, nil); err != nil {
			t.Fatal(err)
		}
		if Pending(from) {
			t.Fatal("move still pending")
		}
	}
	for _, space := range []string{from, to} {
		private := filepath.Join(space, agentDirectory)
		info, err := os.Stat(private)
		if err != nil || info.Mode().Perm() != 0 {
			t.Fatalf("private directory changed: %v, %v", info, err)
		}
		os.Chmod(private, 0o700)
		data, err := os.ReadFile(filepath.Join(private, "private.qcow2"))
		if err != nil || string(data) != space {
			t.Fatalf("private contents changed: %q, %v", data, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(to, "preferences.json"))
	if err != nil || string(data) != "preferences" {
		t.Fatalf("personal file not moved: %q, %v", data, err)
	}
}

// A disk on top of another of the space lies on its copy after the move.
func TestMoveRebases(t *testing.T) {
	if _, err := os.Stat(qemuImg); err != nil {
		t.Skip("no qemu-img")
	}
	base := t.TempDir()
	from, to := filepath.Join(base, "space"), filepath.Join(base, "vault")
	dir := filepath.Join(from, "islets", "frozen")
	os.MkdirAll(dir, 0o700)
	os.Mkdir(to, 0o700)
	reference, disk := filepath.Join(dir, "reference.qcow2"), filepath.Join(dir, "disk.qcow2")
	for _, args := range [][]string{{"create", "-q", "-f", "qcow2", reference, "1M"}, {"create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", reference, disk}} {
		if out, err := exec.Command(qemuImg, args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if err := Move(context.Background(), &machines{}, from, to, nil); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(qemuImg, "info", "--output=json", filepath.Join(to, "islets", "frozen", "disk.qcow2")).Output()
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Backing string `json:"backing-filename"`
	}
	json.Unmarshal(out, &info)
	if info.Backing != filepath.Join(to, "islets", "frozen", "reference.qcow2") {
		t.Fatalf("backing: %q", info.Backing)
	}
}

// The ext4 of a vault has lost+found at its root, root's only: moving into
// the vault, and copying out of it to remove the code, leave it alone.
func TestLostFoundOfTheVault(t *testing.T) {
	base := t.TempDir()
	clear, vault, stage := filepath.Join(base, "clear"), filepath.Join(base, "vault"), filepath.Join(base, "stage")
	lost := filepath.Join(vault, lostFound)
	for _, p := range []string{clear, stage, lost} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(clear, "preferences.json"), []byte("preferences"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lost, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(lost, 0o700)
	if Pending(vault) {
		t.Fatal("lost+found alone is something to move")
	}
	if err := Move(context.Background(), &machines{}, clear, vault, nil); err != nil {
		t.Fatal(err)
	}
	if Pending(clear) {
		t.Fatal("move still pending")
	}
	if err := CopyOut(context.Background(), vault, stage, clear, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(stage, lostFound)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("lost+found copied out of the vault")
	}
	if b, _ := os.ReadFile(filepath.Join(stage, "preferences.json")); string(b) != "preferences" {
		t.Fatalf("personal file not copied out: %q", b)
	}
}

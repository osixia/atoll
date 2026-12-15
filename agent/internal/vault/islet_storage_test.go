package vault

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

func TestPublishIsletStorageRefusesClosedVault(t *testing.T) {
	v := New()
	v.Images = t.TempDir()
	v.Spaces = t.TempDir()
	v.IsletMounts = t.TempDir()
	v.Owner = uint32(os.Geteuid())
	v.Mounted = func(string) (bool, error) { return false, nil }
	if err := os.WriteFile(v.image("alice"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	r := &vaultv1.Request{
		Operation: vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE,
		Uid:       testUID, Person: "alice",
		ManagedStorage: &vaultv1.ManagedStorage{Id: "islet-00000001", Uid: 64991, Gid: 109},
	}
	out, err := v.Do(context.Background(), r)
	if !errors.Is(err, personaldir.ErrClosed) || out.Outcome != vaultv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("closed vault: %v, %v", out, err)
	}
}

func TestCloseKeepsVaultOpenWhenIsletMountIsBusy(t *testing.T) {
	v, f := newFake(t)
	v.IsletMounts = t.TempDir()
	do(t, v, vaultv1.Operation_OPERATION_CREATE, "secret")
	mount := filepath.Join(v.IsletMounts, "p1", "islet-00000001")
	if err := os.MkdirAll(mount, 0700); err != nil {
		t.Fatal(err)
	}
	f.mounts[mount] = true
	unmount := v.Unmount
	busy := true
	v.Unmount = func(dir string) error {
		if dir == mount && busy {
			return unix.EBUSY
		}
		return unmount(dir)
	}
	if r := do(t, v, vaultv1.Operation_OPERATION_CLOSE, ""); r.Outcome != vaultv1.Outcome_OUTCOME_BUSY || !r.Open {
		t.Fatalf("close while islet is busy: %v", r)
	}
	busy = false
	if r := do(t, v, vaultv1.Operation_OPERATION_CLOSE, ""); r.Outcome != vaultv1.Outcome_OUTCOME_DONE || r.Open {
		t.Fatalf("close after islet stops: %v", r)
	}
	if _, err := os.Stat(mount); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published path remained: %v", err)
	}
}

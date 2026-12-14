package main

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

func firmwareArchive(t *testing.T, entries ...tar.Header) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, h := range entries {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := w.Write(bytes.Repeat([]byte{1}, int(h.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return &b
}

// The archive of the other islet is read strictly: known names, regular
// files, bounded sizes; the state is replaced only when all of it is there.
func TestReadFirmwareIsStrict(t *testing.T) {
	dir := t.TempDir()
	r := &vaultv1.ManagedBackup{Disk: filepath.Join(dir, "disk.qcow2"), Nvram: filepath.Join(dir, nvramFile), Tpm: filepath.Join(dir, "tpm")}
	for _, bad := range [][]tar.Header{
		{{Name: "../escape", Typeflag: tar.TypeReg, Size: 1}},
		{{Name: "tpm/../../escape", Typeflag: tar.TypeReg, Size: 1}},
		{{Name: nvramFile, Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}},
		{{Name: nvramFile, Typeflag: tar.TypeReg, Size: maxNVRAM + 1}},
		{{Name: "tpm/state", Typeflag: tar.TypeReg, Size: 1}},
	} {
		if err := readFirmware(r, firmwareArchive(t, bad...)); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
		if _, err := os.Stat(r.Nvram); !os.IsNotExist(err) {
			t.Fatalf("state written from %+v", bad)
		}
	}
	good := firmwareArchive(t, tar.Header{Name: nvramFile, Typeflag: tar.TypeReg, Size: 4}, tar.Header{Name: "tpm/tpm2-00.permall", Typeflag: tar.TypeReg, Size: 3})
	if err := readFirmware(r, good); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(r.Tpm, "tpm2-00.permall")); err != nil || info.Size() != 3 {
		t.Fatalf("TPM state: %v", err)
	}
	if info, err := os.Stat(r.Nvram); err != nil || info.Size() != 4 {
		t.Fatalf("boot variables: %v", err)
	}
}

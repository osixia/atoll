package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

// The EFI partition: loader.conf until Secure Boot is to be on, an empty
// random seed that systemd-boot neither renews nor uses.
func TestBootFilesLoader(t *testing.T) {
	esp, dir := t.TempDir(), t.TempDir()
	if err := noRandomSeed(esp); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(esp, "loader/random-seed")
	if st, err := os.Stat(seed); err != nil || st.Size() != 0 || st.Mode().Perm()&0o222 != 0 {
		t.Fatalf("random seed: %v, %v", st, err)
	}
	if _, err := os.Stat(systemdBoot); err != nil {
		t.Skip("no systemd-boot here")
	}
	esp = t.TempDir()
	source := filepath.Join(dir, "source.efi")
	if err := os.WriteFile(source, []byte("uki"), 0o644); err != nil {
		t.Fatal(err)
	}
	uki := installmedia.UKI{Name: "atoll.efi", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("uki")))}
	if err := bootFiles(esp, uki, source); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(esp, loaderConf)
	if got, err := os.ReadFile(path); err != nil || string(got) != installmedia.LoaderConf {
		t.Fatalf("loader.conf: %q, %v", got, err)
	}
	if err := withoutLoaderConf(esp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("loader.conf left: %v", err)
	}
}

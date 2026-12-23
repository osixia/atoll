package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/orgfile"
)

// -authenticated-disk goes in the file, without an MDM; without the
// option, nothing is asked.
func TestAuthenticatedDiskOption(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, err := range []error{
		newAuthority([]string{"-name", "Essai", path("ca.key")}),
		keygen([]string{path("sign.key")}),
		certify([]string{"-ca", path("ca.key"), "-pub", path("sign.pub"), "-name", "Essai", "-out", path("sign.crt")}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, asked := range []bool{false, true} {
		args := []string{"-key", path("sign.key"), "-certificate", path("sign.crt"), "-authority", path("ca.crt"), "-out", path("file")}
		if asked {
			args = append(args, "-authenticated-disk")
		}
		if err := file(args); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path("file"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := orgfile.Accept(raw, time.Now())
		if err != nil || f.AuthenticatedDisk != asked || f.Mdm != nil {
			t.Fatal(f, err)
		}
	}
}

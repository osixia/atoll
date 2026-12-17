package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policybundle"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

func orgFile(t *testing.T, key, former ed25519.PrivateKey, signed time.Time) *candidate {
	t.Helper()
	org := &enrollmentv1.Organization{SigningKey: key.Public().(ed25519.PublicKey)}
	raw, err := orgfile.Sign(org, key, former, signed)
	if err != nil {
		t.Fatal(err)
	}
	f, err := orgfile.Read(raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &candidate{f, raw}
}

func TestOrganizationFor(t *testing.T) {
	newKey := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, b, c := newKey(), newKey(), newKey()
	now := time.Now()
	sealed := orgFile(t, a, nil, now)
	same := orgFile(t, a, nil, now)
	rotated := orgFile(t, b, a, now)
	other := orgFile(t, c, nil, now)
	twice := orgFile(t, c, b, now)
	older := orgFile(t, a, nil, now.Add(-time.Hour))

	for name, tc := range map[string]struct {
		sealed, beside, want *candidate
	}{
		"nothing":      {nil, nil, nil},
		"sealed alone": {sealed, nil, sealed},
		"beside alone": {nil, other, other},
		"same key":     {sealed, same, same},
		"key changed":  {sealed, rotated, rotated},
	} {
		got, err := organizationFor(tc.sealed, tc.beside)
		if err != nil || got != tc.want {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, beside := range map[string]*candidate{"other key": other, "two changes": twice, "older": older} {
		if _, err := organizationFor(sealed, beside); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestKeepOrganization(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	org := orgFile(t, k, nil, time.Now())
	sealedDir, data := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(sealedDir, "catalogs/a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sealedDir, "catalogs/a/c"), []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := keepOrganization(data, org, sealedDir); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(data, installmedia.OrganizationDataDir)
	if b, err := os.ReadFile(filepath.Join(dir, orgfile.Name)); err != nil || string(b) != string(org.Raw) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "catalogs/a/c")); err != nil || string(b) != "c" {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatal(st, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "export")); err == nil {
		t.Fatal("export made up")
	}
	// A link is never carried to the computer.
	other := t.TempDir()
	if err := os.Symlink("/etc/shadow", filepath.Join(sealedDir, "catalogs/link")); err != nil {
		t.Fatal(err)
	}
	if err := keepOrganization(other, org, sealedDir); err == nil {
		t.Fatal("link copied")
	}
}

func TestVolumes(t *testing.T) {
	sys := t.TempDir()
	for _, d := range []string{"sdb/sdb1", "sdb/sdb2", "sdb/queue", "sdc/queue"} {
		if err := os.MkdirAll(filepath.Join(sys, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(volumes(sys, "sdb"), ","); got != "sdb1,sdb2" {
		t.Fatal(got)
	}
	if got := strings.Join(volumes(sys, "sdc"), ","); got != "sdc" {
		t.Fatal(got)
	}
}

// The window shows the name of the organization of the export the file
// designates, read only when it is that one.
func TestOrganizationShown(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	sealedDir := t.TempDir()
	manifest, _, err := policybundle.SealArchive(policybundle.Archive{Purpose: "restore", Organization: &policy.Organization{Name: "Orga"}}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(sealedDir, installmedia.OrganizationExportDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sealedDir, installmedia.OrganizationExportDir, orgfile.ExportManifest), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	shown := func(print []byte) string {
		org := &enrollmentv1.Organization{SigningKey: k.Public().(ed25519.PublicKey), ExportManifest: print}
		raw, err := orgfile.Sign(org, k, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		f, err := orgfile.Read(raw, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return organizationShown(&candidate{f, raw}, sealedDir).Name
	}
	print := sha256.Sum256(manifest)
	other := sha256.Sum256([]byte("other"))
	if got := shown(print[:]); got != "Orga" {
		t.Fatal(got)
	}
	if got := shown(other[:]); got != "" {
		t.Fatal("another export read", got)
	}
	if got := shown(nil); got != "" {
		t.Fatal(got)
	}
}

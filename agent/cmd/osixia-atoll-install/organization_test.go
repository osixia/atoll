package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policybundle"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// orgFile is a file naming authorities, signed by signer.
func orgFile(t *testing.T, authorities [][]byte, signer orgca.Signer, signed time.Time) *candidate {
	t.Helper()
	org := &enrollmentv1.Organization{Authorities: authorities}
	raw, err := orgfile.Sign(org, signer, signed)
	if err != nil {
		t.Fatal(err)
	}
	f, err := orgfile.Read(raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &candidate{f, raw}
}

// A file beside an ISO that seals one replaces it only when signed by a
// key that a CA the sealed one names certifies, and not older
// (ARCHITECTURE.md 6.0, « Installation depuis notre ISO »).
func TestOrganizationFor(t *testing.T) {
	a, b, c := orgcatest.New(), orgcatest.New(), orgcatest.New()
	now := time.Now()
	sealed := orgFile(t, a.Authorities(), a.Signer, now)
	same := orgFile(t, a.Authorities(), a.Signer, now)
	// A key replaced, certified by the same CA.
	replaced := orgFile(t, a.Authorities(), a.NewSigner(), now)
	// The CA changed: named beside the former, signed by a key of the
	// former; then by a key of the new alone.
	both := orgFile(t, [][]byte{a.Authority.Certificate, b.Authority.Certificate}, a.Signer, now)
	onlyNew := orgFile(t, b.Authorities(), b.Signer, now)
	other := orgFile(t, c.Authorities(), c.Signer, now)
	// Naming the CA of the sealed one, its key certified by another.
	claims := orgFile(t, [][]byte{c.Authority.Certificate, a.Authority.Certificate}, c.Signer, now)
	older := orgFile(t, a.Authorities(), a.Signer, now.Add(-time.Hour))

	for name, tc := range map[string]struct {
		sealed, beside, want *candidate
	}{
		"nothing":      {nil, nil, nil},
		"sealed alone": {sealed, nil, sealed},
		"beside alone": {nil, other, other},
		"same key":     {sealed, same, same},
		"key replaced": {sealed, replaced, replaced},
		"CA changing":  {sealed, both, both},
	} {
		got, err := organizationFor(tc.sealed, tc.beside)
		if err != nil || got != tc.want {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, beside := range map[string]*candidate{"other CA": other, "claims the CA": claims, "new CA alone": onlyNew, "older": older} {
		if _, err := organizationFor(sealed, beside); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestKeepOrganization(t *testing.T) {
	k := orgcatest.New()
	org := orgFile(t, k.Authorities(), k.Signer, time.Now())
	sealedDir, data := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(sealedDir, "export/a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sealedDir, "export/a/c"), []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := keepOrganization(data, org, sealedDir); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(data, installmedia.OrganizationDataDir)
	if b, err := os.ReadFile(filepath.Join(dir, orgfile.Name)); err != nil || string(b) != string(org.Raw) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "export/a/c")); err != nil || string(b) != "c" {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatal(st, err)
	}
	// A link is never carried to the computer.
	other := t.TempDir()
	if err := os.Symlink("/etc/shadow", filepath.Join(sealedDir, "export/link")); err != nil {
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
	k := orgcatest.New()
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
		org := &enrollmentv1.Organization{Authorities: k.Authorities(), ExportManifest: print}
		raw, err := orgfile.Sign(org, k.Signer, time.Now())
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

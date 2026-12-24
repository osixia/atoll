package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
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
	return &candidate{File: f, Raw: raw}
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

// exportFile is an organization file that designates the export of print,
// read in dir.
func exportFile(t *testing.T, k *orgcatest.Org, print []byte, dir string, sealed bool) *candidate {
	t.Helper()
	raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: k.Authorities(), ExportManifest: print}, k.Signer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f, err := orgfile.Read(raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &candidate{File: f, Raw: raw, Dir: dir, Sealed: sealed}
}

// writeExport writes in dir an export folder of the organization name:
// its manifest, a file and the stream of a document of a person. It gives
// the print of the manifest and the name of the stream.
func writeExport(t *testing.T, dir, name string) ([]byte, string) {
	t.Helper()
	background := []byte("le fond de " + name)
	bgSum := sha256.Sum256(background)
	document := bytes.Repeat([]byte("lettre "), 200_000)
	docSum := sha256.Sum256(document)
	bg, doc := hex.EncodeToString(bgSum[:]), hex.EncodeToString(docSum[:])
	a := policybundle.Archive{Purpose: "restore", Organization: &policy.Organization{Name: name, Background: policy.FileRef(bg)},
		People: []policybundle.Person{{Key: "lucie", Name: "Lucie", Settings: true, Files: []transferfiles.File{{Path: "Documents/lettre.txt", Print: doc, Size: int64(len(document))}}}}}
	manifest, bundle, err := policybundle.SealArchive(a, "", false)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := bundle.SealFile(bg, background)
	if err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	if err := bundle.SealStream(doc, int64(len(document)), bytes.NewReader(document), &stream); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(dir, installmedia.OrganizationExportDir)
	if err := os.MkdirAll(export, 0o755); err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string][]byte{orgfile.ExportManifest: manifest, bg + policybundle.FileExt: sealed, doc + ".stream": stream.Bytes()} {
		if err := os.WriteFile(filepath.Join(export, file), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	print := sha256.Sum256(manifest)
	return print[:], doc + ".stream"
}

// keptExport is the print of the manifest of the export kept in data.
func keptExport(data string) []byte {
	b, err := os.ReadFile(filepath.Join(data, installmedia.OrganizationDataDir, installmedia.OrganizationExportDir, orgfile.ExportManifest))
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(b)
	return sum[:]
}

// The export folder kept is the one beside the file followed: that of the
// ISO for the sealed file, that of its key for a file on a key; copied
// whole, each file checked, its progress told by whole percents.
func TestKeepOrganization(t *testing.T) {
	k := orgcatest.New()
	ctx := context.Background()
	sealedDir, keyDir := t.TempDir(), t.TempDir()
	sealedPrint, _ := writeExport(t, sealedDir, "Orga")
	keyPrint, _ := writeExport(t, keyDir, "Orga changée")
	for name, org := range map[string]*candidate{
		"sealed": exportFile(t, k, sealedPrint, sealedDir, true),
		"key":    exportFile(t, k, keyPrint, keyDir, false),
	} {
		export, err := exportOf(org)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data := t.TempDir()
		var told []int
		if err := keepOrganization(ctx, data, org, export, func(p int) { told = append(told, p) }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		export.Close()
		if !bytes.Equal(keptExport(data), org.ExportManifest) {
			t.Fatalf("%s: not the folder beside the file", name)
		}
		dir := filepath.Join(data, installmedia.OrganizationDataDir)
		if b, err := os.ReadFile(filepath.Join(dir, orgfile.Name)); err != nil || !bytes.Equal(b, org.Raw) {
			t.Fatalf("%s: file not kept: %v", name, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 2 {
			t.Fatalf("%s: left %v", name, entries)
		}
		if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatal(st, err)
		}
		// Told from 0 to 100, a whole percent each time at most, then
		// ended.
		if len(told) < 4 || told[0] != 0 || told[len(told)-2] != 100 || told[len(told)-1] != -1 || len(told) > 103 {
			t.Fatalf("%s: progress %v", name, told)
		}
		for i := 1; i < len(told)-1; i++ {
			if told[i] <= told[i-1] {
				t.Fatalf("%s: progress %v", name, told)
			}
		}
	}
	// Without an export, the file alone.
	data := t.TempDir()
	org := exportFile(t, k, nil, keyDir, false)
	if export, err := exportOf(org); err != nil || export != nil {
		t.Fatal(export, err)
	}
	if err := keepOrganization(ctx, data, org, nil, func(int) { t.Fatal("progress without a copy") }); err != nil {
		t.Fatal(err)
	}
	if keptExport(data) != nil {
		t.Fatal("an export kept")
	}
}

// A folder that is not the one the file designates is refused before
// anything is written, and says what to do.
func TestExportRefused(t *testing.T) {
	k := orgcatest.New()
	keyDir := t.TempDir()
	print, stream := writeExport(t, keyDir, "Orga")
	other := sha256.Sum256([]byte("another export"))
	refused := func(name string, org *candidate, want error, kind installv1.StopKind) {
		t.Helper()
		export, err := exportOf(org)
		if err == nil {
			export.Close()
			t.Fatalf("%s: accepted", name)
		}
		if want != nil && !errors.Is(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
		var s *stopError
		if !errors.As(exportStop(org.Sealed, err), &s) || s.Kind != kind || s.Text == "" {
			t.Fatalf("%s: %v", name, s)
		}
	}
	refused("no folder", exportFile(t, k, print, t.TempDir(), false), errExportMissing, installv1.StopKind_STOP_KIND_ORGANIZATION_FILE)
	refused("no folder on the ISO", exportFile(t, k, print, t.TempDir(), true), errExportMissing, installv1.StopKind_STOP_KIND_KEY)
	refused("another folder", exportFile(t, k, other[:], keyDir, false), errExportOther, installv1.StopKind_STOP_KIND_ORGANIZATION_FILE)
	org := exportFile(t, k, print, keyDir, false)
	path := filepath.Join(keyDir, installmedia.OrganizationExportDir, stream)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() error{
		"short":   func() error { return os.WriteFile(path, whole[:len(whole)-1], 0o644) },
		"long":    func() error { return os.WriteFile(path, append(bytes.Clone(whole), 0), 0o644) },
		"missing": func() error { return os.Remove(path) },
		"link": func() error {
			os.Remove(path)
			return os.Symlink("/etc/shadow", path)
		},
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		refused(name, org, nil, installv1.StopKind_STOP_KIND_ORGANIZATION_FILE)
		os.Remove(path)
		if err := os.WriteFile(path, whole, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The place of the export folder is counted before anything is written:
// what its manifest names, each file at its bound, a sparse file at the
// size its copy takes; nothing else of the folder, never listed.
func TestExportRoom(t *testing.T) {
	k := orgcatest.New()
	size := func(org *candidate) int64 {
		t.Helper()
		export, err := exportOf(org)
		if err != nil {
			t.Fatal(err)
		}
		defer export.Close()
		return export.size()
	}
	keyDir := t.TempDir()
	print, stream := writeExport(t, keyDir, "Orga")
	folder := filepath.Join(keyDir, installmedia.OrganizationExportDir)
	org := exportFile(t, k, print, keyDir, false)
	var want int64 = policybundle.MaxSealedFile
	for _, name := range []string{orgfile.ExportManifest, stream} {
		st, err := os.Stat(filepath.Join(folder, name))
		if err != nil {
			t.Fatal(err)
		}
		want += st.Size()
	}
	if got := size(org); got != want {
		t.Fatalf("%d bytes, not %d", got, want)
	}
	// The files the manifest does not name are not copied: not counted.
	for i := range 2000 {
		if err := os.WriteFile(filepath.Join(folder, fmt.Sprintf("autre-%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/", filepath.Join(folder, "lien")); err != nil {
		t.Fatal(err)
	}
	if got := size(org); got != want {
		t.Fatalf("%d bytes with files not named, not %d", got, want)
	}
	// A manifest over its bound, so with too many files, is refused.
	long := t.TempDir()
	if err := os.Mkdir(filepath.Join(long, installmedia.OrganizationExportDir), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := bytes.Repeat([]byte(" "), orgfile.MaxExportManifest+1)
	if err := os.WriteFile(filepath.Join(long, installmedia.OrganizationExportDir, orgfile.ExportManifest), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(manifest)
	if _, err := exportOf(exportFile(t, k, sum[:], long, false)); err == nil {
		t.Fatal("manifest over its bound accepted")
	}
	// The folder itself a link, or a named file a special one.
	linked := t.TempDir()
	if err := os.Symlink(folder, filepath.Join(linked, installmedia.OrganizationExportDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := exportOf(exportFile(t, k, print, linked, false)); err == nil {
		t.Fatal("folder followed by a link")
	}
	if err := os.Remove(filepath.Join(folder, stream)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(folder, stream), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := exportOf(org); err == nil {
		t.Fatal("pipe accepted")
	}
	// A sparse file on the key is counted at its size, copied whole.
	const large = 100 << 30
	name := strings.Repeat("ab", sha256.Size)
	a := policybundle.Archive{Purpose: "restore", People: []policybundle.Person{{Key: "lucie", Name: "Lucie", Settings: true,
		Files: []transferfiles.File{{Path: "Documents/film.bin", Print: name, Size: large}}}}}
	manifest, bundle, err := policybundle.SealArchive(a, "", false)
	if err != nil {
		t.Fatal(err)
	}
	sparse := t.TempDir()
	folder = filepath.Join(sparse, installmedia.OrganizationExportDir)
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, orgfile.ExportManifest), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(folder, name+".stream"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(bundle.StreamSize(large)), f.Close()); err != nil {
		t.Fatal(err)
	}
	sum = sha256.Sum256(manifest)
	if got, want := size(exportFile(t, k, sum[:], sparse, false)), int64(len(manifest))+bundle.StreamSize(large); got != want {
		t.Fatalf("sparse: %d bytes, not %d", got, want)
	}
	// Never an overflow; no folder, nothing.
	huge := policybundle.Part{Kind: policybundle.PartStream, Size: math.MaxInt64 / 2}
	if got := (&exportSource{parts: []policybundle.Part{huge, huge, huge}}).size(); got != math.MaxInt64 {
		t.Fatal(got)
	}
	if got := (*exportSource)(nil).size(); got != 0 {
		t.Fatal(got)
	}
}

// What is copied to data fits in it, its own structures aside, or the
// installation stops before writing.
func TestCheckRoom(t *testing.T) {
	const data = 32 << 30
	const free = 31<<30 - 256<<20 - 2<<30 // 2 GiB stay free
	for _, c := range []struct {
		name             string
		export, catalogs int64
		text             string
	}{
		{"nothing", 0, 0, ""},
		{"export just fits", free, 0, ""},
		{"export too large", free + 1, 0, "réglages de l’organisation"},
		{"largest export", math.MaxInt64, 1, "réglages de l’organisation"},
		{"catalogues just fit", 0, free, ""},
		{"catalogues too large", 0, free + 1, "îlots de la clé USB"},
		{"both just fit", 10 << 30, free - 10<<30, ""},
		{"both too large", 10 << 30, free - 10<<30 + 1, "îlots de la clé USB"},
	} {
		err := checkRoom(data, c.export, c.catalogs)
		var s *stopError
		if c.text == "" && err != nil || c.text != "" && (!errors.As(err, &s) || s.Written || s.Title != "Il manque de la place" || !strings.Contains(s.Text, c.text)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A file altered at its size, or a copy interrupted, leaves nothing kept:
// neither the folder nor the file, nor the copy begun.
func TestKeepOrganizationInterrupted(t *testing.T) {
	k := orgcatest.New()
	keyDir := t.TempDir()
	print, stream := writeExport(t, keyDir, "Orga")
	org := exportFile(t, k, print, keyDir, false)
	nothingKept := func(name string, data string) {
		t.Helper()
		if entries, _ := os.ReadDir(filepath.Join(data, installmedia.OrganizationDataDir)); len(entries) != 0 {
			t.Fatalf("%s: left %v", name, entries)
		}
	}
	// Interrupted.
	export, err := exportOf(org)
	if err != nil {
		t.Fatal(err)
	}
	defer export.Close()
	ctx, cancel := context.WithCancel(context.Background())
	data := t.TempDir()
	var last int
	err = keepOrganization(ctx, data, org, export, func(p int) {
		last = p
		if p > 0 {
			cancel()
		}
	})
	if err == nil {
		t.Fatal("interrupted, kept")
	}
	if last != -1 {
		t.Fatal("progress not ended", last)
	}
	nothingKept("interrupted", data)
	// Altered at its size, after the check.
	path := filepath.Join(keyDir, installmedia.OrganizationExportDir, stream)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	data = t.TempDir()
	err = keepOrganization(context.Background(), data, org, export, func(int) {})
	var s *stopError
	if !errors.As(err, &s) || s.Kind != installv1.StopKind_STOP_KIND_ORGANIZATION_FILE {
		t.Fatal("altered, kept", err)
	}
	nothingKept("altered", data)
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
		return organizationShown(&candidate{File: f, Raw: raw}, sealedDir).Name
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

package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/distribution"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/ui/internal/catalogs"
	"github.com/osixia/atoll/ui/internal/islets"
)

// keptCatalog signs, in a new folder, a catalog of publisher proposing the
// islet debian, its file beside it.
func keptCatalog(t *testing.T, publisher string, key ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	body := []byte("le disque de Debian")
	sum := sha256.Sum256(body)
	print := hex.EncodeToString(sum[:])
	c := catalog.Catalog{Format: catalog.Format, Publisher: publisher, Name: "Atelier", Generated: time.Now().UTC().Truncate(time.Second), Items: []catalog.Item{{
		ID: "debian", Islet: "debian", Name: "Debian", Version: "1", System: "linux", Architecture: "amd64", Size: int64(len(body)), SHA256: print, Limits: isletfile.Limits{NoRemoval: true},
		Parts: []catalog.Part{{Size: int64(len(body)), SHA256: print, URLs: []string{"debian.atoll"}}}}}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	printIndex := sha256.Sum256(raw)
	for name, b := range map[string][]byte{installmedia.KeptAvailability: append(printIndex[:], 1), catalog.File: raw, catalog.SignatureFile: catalog.Sign(raw, key), "debian.atoll": body} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// keptReader reads dirs as osixia-atoll-agent gives the catalogs of the
// computer, counting what is read of the islets' files.
func keptReader(dirs []string, islets *int) func(context.Context, string, string, uint64, uint32) ([]byte, error) {
	return func(_ context.Context, busID, p string, offset uint64, length uint32) ([]byte, error) {
		index, name, _ := strings.Cut(p, "/")
		n, err := strconv.Atoi(index)
		if busID != installmedia.KeptCatalogsBus || err != nil || n >= len(dirs) {
			return nil, os.ErrNotExist
		}
		if strings.HasSuffix(name, isletfile.Extension) {
			*islets++
		}
		b, err := os.ReadFile(filepath.Join(dirs[n], name))
		if err != nil || offset >= uint64(len(b)) {
			return nil, err
		}
		return b[offset:min(uint64(len(b)), offset+uint64(length))], nil
	}
}

func trustPublisher(t *testing.T, publisher string) ed25519.PrivateKey {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(nil)
	saved := distribution.Catalogs
	t.Cleanup(func() { distribution.Catalogs = saved })
	// Without an address: its islets come as files, nothing downloaded.
	distribution.Catalogs = []distribution.Catalog{{Name: "Atelier", Publisher: publisher, Key: hex.EncodeToString(public)}}
	return private
}

// The catalogs of the computer are offered in « Ajouter un îlot », as one
// of a key, their islets to copy, not to download: one that no key trusted
// signed is left out, without a failure shown. Looking adds nothing.
func TestComputerCatalogsOffered(t *testing.T) {
	key := trustPublisher(t, "atelier")
	_, untrusted, _ := ed25519.GenerateKey(nil)
	read := 0
	store := &islets.Store{Dir: t.TempDir()}
	p := &API{app: &App{Islets: store, Catalogs: &catalogs.Catalogs{State: t.TempDir(),
		ReadKey: keptReader([]string{keptCatalog(t, "atelier", untrusted), keptCatalog(t, "atelier", key)}, &read)}}}
	got, err := p.CatalogIslets()
	if err != nil {
		t.Fatal(err)
	}
	var computer []CatalogGroup
	for _, g := range got.Catalogs {
		if strings.HasPrefix(g.Source, catalogComputer) {
			computer = append(computer, g)
		}
	}
	if len(computer) != 1 || computer[0].Source != catalogComputer+"1" || !computer[0].Computer || computer[0].Removable || computer[0].Failure != "" ||
		computer[0].Name != "Atelier" || len(computer[0].Islets) != 1 || computer[0].Islets[0].Name != "Debian" || computer[0].Islets[0].Limits != (isletfile.Limits{NoRemoval: true}) {
		t.Fatalf("%+v", got)
	}
	if read != 0 || len(store.List()) != 0 {
		t.Fatalf("looking read %d files, added %d islets", read, len(store.List()))
	}
}

// A required islet is taken from a catalog of the computer before any
// other, one that no key trusted signed ignored; it is still looked for in
// the others when the computer has none of it.
func TestRequiredFromComputer(t *testing.T) {
	_, trusted, _ := ed25519.GenerateKey(nil)
	_, untrusted, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "atelier", Public: trusted.Public().(ed25519.PublicKey)}}
	read := 0
	a := &App{Catalogs: &catalogs.Catalogs{State: t.TempDir(),
		ReadKey: keptReader([]string{keptCatalog(t, "atelier", untrusted), keptCatalog(t, "atelier", trusted)}, &read)}}
	online := keptCatalog(t, "atelier", trusted)
	var sources []namedSource
	for _, k := range a.Catalogs.ComputerCatalogs(context.Background()) {
		sources = append(sources, namedSource{id: catalogComputer + k.Dir, Source: catalogs.Source{Key: k, Keys: keys}})
	}
	sources = append(sources, namedSource{id: catalogHere, Source: catalogs.Source{Dir: online, Keys: keys}})
	found, unread := a.requiredIn(context.Background(), sources, "atelier", "debian", catalog.Latest)
	if unread || len(found) != 2 || found[0].src.id != catalogComputer+"1" || found[1].src.id != catalogHere || found[0].item.Islet != "debian" {
		t.Fatalf("%+v %v", found, unread)
	}
	// Another islet: in none, and no catalog left unread.
	if found, unread := a.requiredIn(context.Background(), sources, "atelier", "ubuntu", catalog.Latest); unread || len(found) != 0 {
		t.Fatalf("%+v %v", found, unread)
	}
	if read != 0 {
		t.Fatalf("finding read %d files", read)
	}
}

func TestComputerCatalogPartialMirror(t *testing.T) {
	key := trustPublisher(t, "atelier")
	dir := keptCatalog(t, "atelier", key)
	raw, err := os.ReadFile(filepath.Join(dir, catalog.File))
	if err != nil {
		t.Fatal(err)
	}
	var c catalog.Catalog
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	c.Items[0].Tags = []string{"13"}
	next := c.Items[0]
	next.Tags = nil
	next.Version = "2"
	next.Parts = []catalog.Part{{Size: next.Size, SHA256: next.SHA256, URLs: []string{"next.atoll"}}}
	c.Items = append(c.Items, next)
	raw, err = json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	print := sha256.Sum256(raw)
	for name, b := range map[string][]byte{catalog.File: raw, catalog.SignatureFile: catalog.Sign(raw, key), installmedia.KeptAvailability: append(print[:], 1, 0)} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := 0
	a := &App{Islets: &islets.Store{Dir: t.TempDir()}, Catalogs: &catalogs.Catalogs{State: t.TempDir(), ReadKey: keptReader([]string{dir}, &read)}}
	got, err := (&API{app: a}).CatalogIslets()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range got.Catalogs {
		if !g.Computer {
			continue
		}
		if len(g.Islets) != 1 || !g.Islets[0].Download || len(g.Islets[0].Tags) != 1 || g.Islets[0].Tags[0].Download || read != 0 {
			t.Fatal(g, read)
		}
		return
	}
	t.Fatal("partial mirror not listed")
}

func TestCatalogTransferMixedParents(t *testing.T) {
	a := &App{Islets: &islets.Store{Dir: t.TempDir()}}
	base := catalog.Item{ID: "base", Version: "1", Name: "Base", Architecture: "amd64", Size: 50, Disk: strings.Repeat("a", 64)}
	child := catalog.Item{ID: "child", Version: "1", Name: "Child", Architecture: "amd64", Size: 10, From: &isletfile.Parent{Name: base.Name, Version: base.Version, SHA256: base.Disk}}
	index := catalog.Catalog{Items: []catalog.Item{base, child}}
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	for _, tc := range []struct {
		flags []byte
		size  int64
		ids   string
	}{{[]byte{1, 1}, 60, ""}, {[]byte{1, 0}, 10, "child"}, {[]byte{0, 1}, 50, "base"}, {[]byte{0, 0}, 60, "basechild"}} {
		reader := &catalogs.Catalogs{ReadKey: func(context.Context, string, string, uint64, uint32) ([]byte, error) {
			return append(sum[:], tc.flags...), nil
		}}
		status, err := reader.Availability(t.Context(), catalogs.Source{Key: &catalogs.KeyDir{BusID: installmedia.KeptCatalogsBus, Dir: "0"}}, catalogs.Signed{Catalog: index, Raw: raw})
		if err != nil {
			t.Fatal(err)
		}
		size, items := a.catalogTransfer(index, child, status)
		ids := ""
		for _, it := range items {
			ids += it.ID
		}
		if size != tc.size || ids != tc.ids {
			t.Fatalf("%v: %d bytes for %s", tc.flags, size, ids)
		}
	}
}
